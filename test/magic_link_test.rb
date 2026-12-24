# frozen_string_literal: true

require_relative "test_helper"
require "digest"
require "json"

# Magic links with PKCE (1.12.1): the kept verifier, the caller's own one, the six-digit code.
class MagicLinkTest < Minitest::Test
  STORE_KEY = "foxlogin:pk_live_eu_x:magic"
  CB = "https://a.example/cb"
  SEND = "/v1/client/sign_in/magic_link"
  VERIFY = "/v1/client/sign_in/magic_link/verify"
  CODE = "/v1/client/sign_in/magic_link/code"
  LINK = "https://a.example/cb?fox_magic=fxm_1&fox_region=TR"
  PARAMS = { "fox_magic" => "fxm_1", "fox_region" => "TR" }.freeze
  MINUTE = 60_000
  MagicLink = FoxLogin::Frontend::MagicLink
  SIGNED_IN = { "user" => Support::USER }.merge(Support.token_pair(1)).freeze
  MFA = { "status" => "mfa_required", "mfa_token" => "mfa_1" }.freeze

  def setup
    @storage = FoxLogin::MemoryStorage.new
    @routes = {
      "/v1/client/locate" => { body: { "region" => "TR", "host" => "https://tr.auth.foxlogin.app" } },
      SEND => { status: 202, body: { "status" => "link_sent" } },
      VERIFY => { body: SIGNED_IN },
      CODE => { body: SIGNED_IN }
    }
    @http = Support::MockTransport.new(@routes)
  end

  def fox(storage = @storage)
    FoxLogin::Client.new(publishable_key: "pk_live_eu_x", storage: storage, transport: @http)
  end

  def refuse(path, code)
    @routes[path] = { status: 400, body: { "error" => { "code" => code, "message" => "no" } } }
  end

  # The last body sent to +path+.
  def sent(path)
    call = @http.calls.reverse.find { |c| c.path == path }
    refute_nil call, "nothing was sent to #{path}"
    assert_equal "tr.auth.foxlogin.app", URI.parse(call.url).host
    call.json_body
  end

  def kept
    JSON.parse(@storage.get(STORE_KEY))
  end

  # Moves the last request +ms+ milliseconds into the past.
  def age(ms)
    k = kept
    @storage.set(STORE_KEY, JSON.generate("v" => k["v"], "at" => k["at"] - ms))
  end

  def s256(verifier)
    Digest::SHA256.base64digest(verifier).tr("+/", "-_").delete("=")
  end

  def assert_code(code, &block)
    e = assert_raises(FoxLogin::Error, &block)
    assert_equal code, e.code
    e
  end

  def send_link(client = fox)
    assert_equal({ "status" => "link_sent" }, client.send_magic_link(email: "a@b.com", redirect_uri: CB))
  end

  def test_challenge_is_the_rfc_7636_one
    # RFC 7636, Appendix B.
    assert_equal "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                 FoxLogin::Frontend::Hosted.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
    pkce = FoxLogin::Client.create_pkce
    assert_match(/\A[A-Za-z0-9_-]{43}\z/, pkce["verifier"])
    assert_equal s256(pkce["verifier"]), pkce["challenge"]
    refute_equal pkce["verifier"], FoxLogin::Client.create_pkce["verifier"]
  end

  def test_send_keeps_a_verifier_and_sends_its_challenge
    before = (Time.now.to_f * 1000).to_i
    send_link
    assert_equal %w[v at], kept.keys
    assert_equal 43, kept["v"].length
    assert_includes before..(Time.now.to_f * 1000).to_i, kept["at"]
    assert_equal({ "email" => "a@b.com", "redirect_uri" => CB, "code_challenge" => s256(kept["v"]) }, sent(SEND))
  end

  def test_the_verifier_is_kept_before_the_request
    refuse(SEND, "rate_limited")
    assert_code("rate_limited") { fox.send_magic_link(email: "a@b.com", redirect_uri: CB) }
    assert_equal s256(kept["v"]), sent(SEND)["code_challenge"]
  end

  def test_asking_again_keeps_the_verifier_for_15_more_minutes
    send_link
    first = kept["v"]
    age(14 * MINUTE)
    old = kept["at"]
    send_link
    assert_equal first, kept["v"]
    assert_operator kept["at"], :>=, old + 14 * MINUTE
    assert_equal s256(first), sent(SEND)["code_challenge"]
  end

  def test_an_expired_verifier_is_replaced_and_not_sent
    send_link
    first = kept["v"]
    age(15 * MINUTE)
    refuse(VERIFY, "invalid_link")
    assert_code("invalid_link") { fox.sign_in_with_magic_link(token: "fxm_1", region: "TR") }
    assert_equal({ "token" => "fxm_1" }, sent(VERIFY))
    send_link
    refute_equal first, kept["v"]
    assert_equal s256(kept["v"]), sent(SEND)["code_challenge"]
  end

  def test_a_malformed_value_counts_as_none
    now = (Time.now.to_f * 1000).to_i
    v = "a" * 43
    ["", "not json", "null", "[]", '"text"', "{}", %({"v":1,"at":#{now}}), %({"v":"","at":#{now}}),
     %({"v":"too-short","at":#{now}}), %({"v":"#{v}"}), %({"v":"#{v}","at":"#{now}"}), %({"v":"#{v}","at":true}),
     %({"v":"#{v}\\n","at":#{now}})].each do |raw|
      @http.calls.clear
      @storage.set(STORE_KEY, raw)
      assert_code("magic_link_not_started") { fox.sign_in_with_magic_link_code(email: "a@b.com", code: "123456") }
      assert_empty @http.calls, raw
      send_link
      assert_equal s256(kept["v"]), sent(SEND)["code_challenge"], raw
    end
  end

  def test_the_link_sends_the_verifier_and_clears_it_on_success
    calls = {
      "handle_redirect" => ->(c) { c.handle_redirect(LINK, state: "kept-for-something-else") },
      "handle_magic_link_redirect" => ->(c) { c.handle_magic_link_redirect(PARAMS) },
      "feature function" => ->(c) { MagicLink.handle_magic_link_redirect(c, LINK) },
      "sign_in_with_magic_link" => ->(c) { c.sign_in_with_magic_link(token: "fxm_1", region: "TR") }
    }
    { "signed_in" => SIGNED_IN, "mfa_required" => MFA }.each do |status, answer|
      @routes[VERIFY] = { body: answer }
      calls.each do |name, call|
        send_link
        verifier = kept["v"]
        assert_equal status, call.call(fox)["status"], name
        assert_equal({ "token" => "fxm_1", "code_verifier" => verifier }, sent(VERIFY), name)
        assert_nil @storage.get(STORE_KEY), name
      end
    end
  end

  def test_the_link_keeps_the_verifier_on_an_error
    send_link
    before = @storage.get(STORE_KEY)
    %w[link_other_browser invalid_link].each do |code|
      refuse(VERIFY, code)
      assert_equal 400, assert_code(code) { fox.handle_redirect(LINK) }.status
      assert_equal before, @storage.get(STORE_KEY)
    end
    @routes[VERIFY] = { body: SIGNED_IN }
    assert_equal "signed_in", fox.handle_redirect(LINK)["status"]
  end

  def test_a_client_that_did_not_ask_sends_no_verifier
    refuse(VERIFY, "link_other_browser")
    other = fox(FoxLogin::MemoryStorage.new)
    assert_code("link_other_browser") { other.handle_redirect(LINK) }
    assert_equal({ "token" => "fxm_1" }, sent(VERIFY))
    assert_nil other.user
  end

  def test_the_code_signs_in_with_the_verifier
    { "signed_in" => SIGNED_IN, "mfa_required" => MFA }.each do |status, answer|
      send_link
      verifier = kept["v"]
      refuse(CODE, "invalid_code")
      assert_code("invalid_code") { fox.sign_in_with_magic_link_code(email: "a@b.com", code: "000000") }
      assert_equal verifier, kept["v"]
      @routes[CODE] = { body: answer }
      assert_equal status, fox.sign_in_with_magic_link_code(email: "a@b.com", code: "482913")["status"]
      assert_equal({ "email" => "a@b.com", "code" => "482913", "code_verifier" => verifier }, sent(CODE))
      assert_nil @storage.get(STORE_KEY)
    end
  end

  def test_the_code_without_a_verifier_sends_nothing
    e = assert_code("magic_link_not_started") { fox.sign_in_with_magic_link_code(email: "a@b.com", code: "482913") }
    assert_equal 0, e.status
    refute e.retryable
    assert_equal "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.", e.message
    assert_empty @http.calls

    send_link
    age(15 * MINUTE)
    count = @http.calls.length
    assert_code("magic_link_not_started") { fox.sign_in_with_magic_link_code(email: "a@b.com", code: "482913") }
    assert_equal count, @http.calls.length
  end

  def test_the_callers_own_verifier_stores_and_clears_nothing
    pkce = FoxLogin::Client.create_pkce
    own = pkce["verifier"]
    fox.send_magic_link(email: "a@b.com", redirect_uri: CB, code_challenge: pkce["challenge"])
    assert_equal pkce["challenge"], sent(SEND)["code_challenge"]
    assert_nil @storage.get(STORE_KEY)

    # A verifier the client keeps for its own request is neither used nor removed.
    send_link
    before = @storage.get(STORE_KEY)
    fox.handle_magic_link_redirect(LINK, code_verifier: own)
    assert_equal({ "token" => "fxm_1", "code_verifier" => own }, sent(VERIFY))
    fox.sign_in_with_magic_link(token: "fxm_2", region: "TR", code_verifier: own)
    assert_equal({ "token" => "fxm_2", "code_verifier" => own }, sent(VERIFY))
    fox.sign_in_with_magic_link_code(email: "a@b.com", code: "482913", code_verifier: own)
    assert_equal({ "email" => "a@b.com", "code" => "482913", "code_verifier" => own }, sent(CODE))
    assert_equal before, @storage.get(STORE_KEY)
  end

  # Every form 1.12.0 took still works now that the method has a keyword.
  def test_the_redirect_takes_parameters_with_and_without_braces
    [fox, nil].each do |client|
      call = client ? client.method(:handle_magic_link_redirect) : ->(*a, **k) { MagicLink.handle_magic_link_redirect(fox, *a, **k) }
      assert_equal "signed_in", call.call(PARAMS)["status"]
      assert_equal "signed_in", call.call("fox_magic" => "fxm_1", "fox_region" => "TR")["status"]
      assert_equal "signed_in", call.call(fox_magic: "fxm_1", fox_region: "TR")["status"]
      assert_nil call.call({})
      assert_nil call.call("page" => "2")
      assert_raises(ArgumentError) { call.call }
      assert_raises(ArgumentError) { call.call(PARAMS, "fox_magic" => "fxm_1") }
    end
  end

  def test_the_feature_functions_work_in_a_class_that_includes_the_module
    page = Class.new do
      include FoxLogin::Frontend::MagicLink
      def ask(fox) = send_magic_link(fox, email: "a@b.com", redirect_uri: CB)
      def back(fox) = handle_magic_link_redirect(fox, PARAMS)
      def code(fox) = sign_in_with_magic_link_code(fox, email: "a@b.com", code: "482913")
    end.new
    assert_equal "link_sent", page.ask(fox)["status"]
    assert_equal "signed_in", page.back(fox)["status"]
    page.ask(fox)
    assert_equal "signed_in", page.code(fox)["status"]
  end

  def test_the_feature_functions_work_on_the_core_client
    core = -> { FoxLogin::Frontend.new(publishable_key: "pk_live_eu_x", storage: @storage, transport: @http) }
    MagicLink.send_magic_link(core.call, email: "a@b.com", redirect_uri: CB)
    verifier = kept["v"]
    assert_equal "signed_in", MagicLink.sign_in_with_magic_link_code(core.call, email: "a@b.com", code: "482913")["status"]
    assert_equal verifier, sent(CODE)["code_verifier"]
  end
end
