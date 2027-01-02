# frozen_string_literal: true

require_relative "test_helper"
require "digest"

# SDK contract 0.10 client calls against a fake two-region server: EU at eu.auth.foxlogin.app,
# TR at tr.auth.foxlogin.app. Every call is checked for its host, path, method and body.
class ClientV010Test < Minitest::Test
  EU = "https://eu.auth.foxlogin.app"
  TR = "https://tr.auth.foxlogin.app"
  TR_USER = Support::USER.merge("id" => "usr_tr_1", "region" => "TR", "country" => "TR").freeze

  # Answers "METHOD host/path" routes and records every call.
  class Regions
    Call = Struct.new(:method, :url, :host_path, :headers, :body) do
      def json
        body ? JSON.parse(body) : nil
      end
    end

    attr_reader :calls, :routes
    attr_accessor :app_config

    def initialize
      @routes = {}
      @calls = []
      @app_config = { "regions" => { "hosts" => { "EU" => EU, "TR" => TR }, "countries" => { "TR" => "TR" }, "default" => "EU" } }
    end

    def route(method, host_path, status, body)
      @routes["#{method} #{host_path}"] = { status: status, body: body }
    end

    def call(method, url, headers: {}, body: nil)
      uri = URI.parse(url)
      host_path = "#{uri.host}#{uri.path}"
      return respond(200, @app_config) if uri.path == "/v1/client/app"
      # No discovery document (SDK contract 0.11): the built-in hosts and paths. Not recorded.
      return respond(404, { "error" => { "code" => "not_found", "message" => "no" } }) if uri.path == FoxLogin::Discovery::PATH

      @calls << Call.new(method, url, host_path, headers, body)
      answer = @routes["#{method} #{host_path}"]
      return respond(404, { "error" => { "code" => "not_found", "message" => "no route #{method} #{host_path}" } }) unless answer

      respond(answer[:status], answer[:body])
    end

    def last(host_path)
      @calls.reverse.find { |c| c.host_path == host_path } || raise("no call to #{host_path}; sent: #{@calls.map(&:host_path)}")
    end

    private

    def respond(status, body)
      FoxLogin::HttpResponse.new(status: status, body: body.nil? ? nil : JSON.generate(body))
    end
  end

  def setup
    @server = Regions.new
  end

  def fox(storage: nil)
    FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: @server, storage: storage)
  end

  def tr_session(n)
    { "user" => TR_USER }.merge(Support.token_pair(n))
  end

  def wrong_region
    { "error" => { "code" => "wrong_region", "message" => "x", "details" => { "region" => "TR", "host" => TR } } }
  end

  def refused(code, &block)
    error = assert_raises(FoxLogin::Error, &block)
    assert_equal code, error.code, error.message
    error
  end

  def signed_in_tr
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in", 200, tr_session(1))
    client = fox
    client.sign_in(email: "ayse@anka.com.tr", password: "pw")
    client
  end

  def test_sign_up_in_steps_follows_wrong_region_and_keeps_the_host
    @server.app_config["regions"]["countries"] = {}
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/sign_up/start", 409, wrong_region)
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_up/start", 202, { "status" => "verification_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_up/code", 200, { "status" => "code_valid" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_up/complete", 201, tr_session(1))

    client = fox
    assert_equal({ "status" => "verification_sent" }, client.start_sign_up(email: "ayse@anka.com.tr", country: "TR"))
    assert_equal({ "email" => "ayse@anka.com.tr", "country" => "TR" }, @server.last("tr.auth.foxlogin.app/v1/client/sign_up/start").json)
    assert_equal({ "status" => "code_valid" }, client.check_sign_up_code(email: "ayse@anka.com.tr", code: "123456"))

    result = client.complete_sign_up(email: "ayse@anka.com.tr", code: "123456", password: "correct horse battery",
                                     name: "Ayşe", profile: { "phone" => "+905321234567" })
    assert_equal "signed_in", result["status"]
    assert_equal "usr_tr_1", client.user["id"]
    assert_equal({ "email" => "ayse@anka.com.tr", "code" => "123456", "password" => "correct horse battery",
                   "name" => "Ayşe", "profile" => { "phone" => "+905321234567" } },
                 @server.last("tr.auth.foxlogin.app/v1/client/sign_up/complete").json)
    refute_includes @server.calls.map(&:host_path), "eu.auth.foxlogin.app/v1/client/locate"

    count = @server.calls.size
    assert_equal 0, refused("invalid_email") { client.start_sign_up(email: "ayse@anka", country: "TR") }.status
    refused("invalid_field") { client.complete_sign_up(email: "a@b.com", code: "1", password: "p", profile: { "phone" => "0532" }) }
    assert_equal count, @server.calls.size, "nothing sent for invalid input"
  end

  def test_password_reset_by_link
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "EU", "host" => EU })
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/password_reset", 202, { "status" => "link_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/password_reset/link/check", 200, { "status" => "valid" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/password_reset/link/confirm", 200, tr_session(2))

    client = fox
    assert_equal({ "status" => "link_sent" }, client.start_password_reset(email: "a@b.com", redirect_url: "https://app.test/reset"))
    assert_equal({ "email" => "a@b.com", "redirect_url" => "https://app.test/reset" },
                 @server.last("eu.auth.foxlogin.app/v1/client/password_reset").json)
    assert_equal({ "status" => "valid" }, client.check_password_reset_link(token: "prt_tr_abc"))
    assert_equal "signed_in", client.confirm_password_reset_link(token: "prt_tr_abc", password: "new password 123")["status"]
    assert_equal({ "token" => "prt_tr_abc", "password" => "new password 123" },
                 @server.last("tr.auth.foxlogin.app/v1/client/password_reset/link/confirm").json)
    assert_equal "at2", client.get_token
  end

  def test_step_up_replaces_the_access_token_and_keeps_the_refresh_token
    refused("signed_out") { fox.step_up(password: "pw") }

    client = signed_in_tr
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/step_up", 200,
                  { "access_token" => "at_fresh", "token_type" => "Bearer", "expires_in" => 600,
                    "auth_time" => 1_797_000_000, "amr" => ["pwd"], "mfa" => false })
    assert_equal({ "auth_time" => 1_797_000_000, "amr" => ["pwd"], "mfa" => false }, client.step_up(password: "pw"))
    call = @server.last("tr.auth.foxlogin.app/v1/client/step_up")
    assert_equal "Bearer at1", call.headers["authorization"]
    assert_equal({ "password" => "pw" }, call.json)
    assert_equal "at_fresh", client.get_token

    @server.route("POST", "tr.auth.foxlogin.app/v1/client/token", 200, Support.token_pair(5))
    client.refresh
    assert_equal({ "refresh_token" => "rt1" }, @server.last("tr.auth.foxlogin.app/v1/client/token").json, "the refresh token stays")

    count = @server.calls.size
    assert_equal 0, refused("invalid_field") { client.step_up(password: "pw", code: "123456") }.status
    refused("invalid_field") { client.step_up }
    assert_equal count, @server.calls.size

    @server.route("POST", "tr.auth.foxlogin.app/v1/client/step_up", 200,
                  { "access_token" => "at_mfa", "expires_in" => 600, "auth_time" => 1_797_000_100, "amr" => ["otp"], "mfa" => true })
    assert client.step_up(code: "123456")["mfa"]
    assert_equal({ "code" => "123456" }, @server.last("tr.auth.foxlogin.app/v1/client/step_up").json)
  end

  def test_invitations_follow_the_tokens_region
    info = { "status" => "pending", "application" => { "id" => "app_1", "name" => "Anka" }, "email" => "ayse@anka.com.tr",
             "country" => "TR", "inviter_name" => "Mehmet", "password" => { "allowed" => true, "required" => true } }
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/invitations/lookup", 409, wrong_region)
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/invitations/lookup", 200, info)
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/invitations/accept", 201, tr_session(3))

    client = fox
    assert_equal info, client.lookup_invitation(token: "fit_eu_abc")
    assert_equal %w[eu.auth.foxlogin.app/v1/client/invitations/lookup tr.auth.foxlogin.app/v1/client/invitations/lookup],
                 @server.calls.map(&:host_path)
    assert_equal "signed_in", client.accept_invitation(token: "fit_tr_abc", password: "correct horse battery", name: "Ayşe")["status"]
    assert_equal({ "token" => "fit_tr_abc", "password" => "correct horse battery", "name" => "Ayşe" },
                 @server.last("tr.auth.foxlogin.app/v1/client/invitations/accept").json)
  end

  def test_social_providers_and_redirect_errors
    client = fox
    assert_match(/\A#{Regexp.escape("#{EU}/v1/oauth/github/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&state=s1")}&code_challenge=[\w-]{43}&code_challenge_method=S256\z/,
                 client.oauth_sign_in_url(provider: "github", redirect_uri: "https://app.test/cb", state: "s1"))
    %w[microsoft apple].each do |provider|
      assert_includes client.oauth_sign_in_url(provider: provider, redirect_uri: "https://app.test/cb"), "/v1/oauth/#{provider}/start?"
    end
    assert_includes client.google_sign_in_url(redirect_uri: "https://app.test/cb"), "/v1/oauth/google/start?"
    bad = refused("invalid_provider") { client.oauth_sign_in_url(provider: "facebook", redirect_uri: "https://app.test/cb") }
    assert_equal 0, bad.status
    assert_equal "provider", bad.details["field"]

    denied = refused("access_denied") { client.handle_redirect({ "fox_error" => "access_denied", "state" => "s1" }, state: "s1") }
    assert_equal "The sign-in did not finish (access_denied).", denied.message
    refute denied.retryable
    refute refused("email_not_verified") { client.handle_redirect("https://app.test/cb?fox_error=email_not_verified&state=s1") }.retryable
    assert refused("provider_error") { client.handle_redirect({ "fox_error" => "provider_error", "state" => "s1" }) }.retryable
    refused("invalid_state") { client.handle_redirect({ "fox_code" => "c", "state" => "other" }, state: "s1") }
    assert_nil client.handle_redirect({ "page" => "2" })
    assert_empty @server.calls
  end

  def test_magic_links_sign_in_at_the_links_region_with_the_kept_verifier_not_the_state
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/magic_link", 202, { "status" => "link_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify", 200, tr_session(4))

    client = fox
    assert_equal({ "status" => "link_sent" }, client.send_magic_link(email: "ayse@anka.com.tr", redirect_uri: "https://app.test/magic"))
    sent = @server.last("tr.auth.foxlogin.app/v1/client/sign_in/magic_link").json
    challenge = sent["code_challenge"]
    assert_equal({ "email" => "ayse@anka.com.tr", "redirect_uri" => "https://app.test/magic", "code_challenge" => challenge }, sent)

    result = client.handle_redirect("https://app.test/magic?fox_magic=mlt_abc&fox_region=TR", state: "kept-elsewhere")
    assert_equal "signed_in", result["status"]
    verify = @server.last("tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify").json
    assert_equal %w[token code_verifier], verify.keys
    assert_equal "mlt_abc", verify["token"]
    assert_equal challenge, Digest::SHA256.base64digest(verify["code_verifier"]).tr("+/", "-_").delete("=")
    assert_equal "at4", client.get_token
  end

  def test_sms_second_factor
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in", 200,
                  { "status" => "mfa_required", "mfa_token" => "mfa_1", "factors" => %w[totp sms passkey] })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/mfa/sms", 202, { "status" => "code_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/mfa", 200, tr_session(1))

    client = fox
    assert_equal({ "status" => "mfa_required", "mfa_token" => "mfa_1", "factors" => %w[totp sms passkey] },
                 client.sign_in(email: "ayse@anka.com.tr", password: "pw"))
    assert_equal({ "status" => "code_sent" }, client.send_mfa_sms_code(mfa_token: "mfa_1"))
    assert_equal({ "mfa_token" => "mfa_1" }, @server.last("tr.auth.foxlogin.app/v1/client/sign_in/mfa/sms").json)
    assert_equal "usr_tr_1", client.verify_mfa(mfa_token: "mfa_1", code: "123456", factor: "sms")["id"]
    assert_equal({ "mfa_token" => "mfa_1", "code" => "123456", "factor" => "sms" },
                 @server.last("tr.auth.foxlogin.app/v1/client/sign_in/mfa").json)

    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/setup", 202, { "status" => "code_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/enable", 200, { "phone" => "+905321234567" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/send", 202, { "status" => "code_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/remove", 204, nil)

    assert_equal({ "status" => "code_sent" }, client.setup_sms_mfa(phone: "+90 532 123 45 67"))
    setup = @server.last("tr.auth.foxlogin.app/v1/client/mfa/sms/setup")
    assert_equal({ "phone" => "+905321234567" }, setup.json)
    assert_equal "Bearer at1", setup.headers["authorization"]
    assert_equal({ "phone" => "+905321234567", "user" => nil }, client.enable_sms_mfa(code: "111111"))
    assert_equal({ "status" => "code_sent" }, client.send_sms_mfa_code)
    assert_nil client.remove_sms_mfa(code: "222222")
    assert_equal({ "code" => "222222" }, @server.last("tr.auth.foxlogin.app/v1/client/mfa/sms/remove").json)

    count = @server.calls.size
    refused("invalid_field") { client.setup_sms_mfa(phone: "0532 123") }
    assert_equal count, @server.calls.size
  end

  def test_sms_setup_during_a_required_two_factor_sign_in_stores_the_session
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in", 200,
                  { "status" => "mfa_setup_required", "mfa_token" => "mfa_s", "factors" => %w[totp sms] })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/setup", 202, { "status" => "code_sent" })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/mfa/sms/enable", 200, { "phone" => "+905321234567" }.merge(tr_session(6)))

    client = fox
    assert_equal "mfa_setup_required", client.sign_in(email: "ayse@anka.com.tr", password: "pw")["status"]
    client.setup_sms_mfa(phone: "+905321234567", mfa_token: "mfa_s")
    assert_equal({ "phone" => "+905321234567", "mfa_token" => "mfa_s" }, @server.last("tr.auth.foxlogin.app/v1/client/mfa/sms/setup").json)
    assert_equal "usr_tr_1", client.enable_sms_mfa(code: "123456", mfa_token: "mfa_s")["user"]["id"]
    assert_equal "at6", client.get_token
  end

  def test_passkeys
    client = signed_in_tr
    options = { "challenge" => "Y2g", "rp" => { "id" => "app.test", "name" => "Anka" } }
    passkey = { "id" => "pk_1", "name" => "iPhone", "backed_up" => true, "created_at" => "2026-12-10T00:00:00Z", "last_used_at" => nil }
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/passkeys/register/start", 200,
                  { "passkey_token" => "pkt_1", "options" => options, "expires_in" => 300 })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/passkeys/register/finish", 201, passkey)
    @server.route("GET", "tr.auth.foxlogin.app/v1/client/passkeys", 200, { "data" => [passkey] })
    @server.route("PATCH", "tr.auth.foxlogin.app/v1/client/passkeys/pk_1", 200, passkey.merge("name" => "Work phone"))
    @server.route("DELETE", "tr.auth.foxlogin.app/v1/client/passkeys/pk_1", 204, nil)

    assert_equal({ "passkey_token" => "pkt_1", "options" => options, "expires_in" => 300 }, client.start_passkey_registration)
    credential = { "id" => "cred", "type" => "public-key", "response" => { "clientDataJSON" => "e30" } }
    assert_equal passkey, client.finish_passkey_registration(passkey_token: "pkt_1", credential: JSON.generate(credential), name: "iPhone")
    finish = @server.last("tr.auth.foxlogin.app/v1/client/passkeys/register/finish")
    assert_equal({ "passkey_token" => "pkt_1", "credential" => credential, "name" => "iPhone" }, finish.json)
    assert_equal "Bearer at1", finish.headers["authorization"]

    assert_equal [passkey], client.list_passkeys
    assert_nil @server.last("tr.auth.foxlogin.app/v1/client/passkeys").body
    assert_equal "Work phone", client.rename_passkey(id: "pk_1", name: "Work phone")["name"]
    assert_equal({ "name" => "Work phone" }, @server.last("tr.auth.foxlogin.app/v1/client/passkeys/pk_1").json)
    assert_nil client.delete_passkey(id: "pk_1")
    assert_equal "DELETE", @server.calls.last.method

    count = @server.calls.size
    refused("invalid_field") { client.finish_passkey_registration(passkey_token: "pkt_1", credential: "not json") }
    refused("invalid_field") { client.finish_passkey_registration(passkey_token: "pkt_1", credential: {}) }
    assert_equal count, @server.calls.size
  end

  def test_passkey_sign_in_and_passkey_as_second_factor
    credential = { "id" => "cred", "type" => "public-key", "response" => { "signature" => "c2ln" } }
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/sign_in/passkey", 200,
                  { "passkey_token" => "pkt_s", "options" => { "challenge" => "Y2g" }, "expires_in" => 300 })
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/sign_in/passkey/verify", 200, tr_session(7))

    client = fox
    assert_equal "pkt_s", client.start_passkey_sign_in["passkey_token"]
    assert_equal "signed_in", client.finish_passkey_sign_in(passkey_token: "pkt_s", credential: credential)["status"]
    assert_equal "usr_tr_1", client.user["id"]
    assert_equal({ "passkey_token" => "pkt_s", "credential" => credential },
                 @server.last("eu.auth.foxlogin.app/v1/client/sign_in/passkey/verify").json)

    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in", 200,
                  { "status" => "mfa_required", "mfa_token" => "mfa_p", "factors" => ["passkey"] })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey", 200,
                  { "passkey_token" => "pkt_m", "options" => { "challenge" => "bQ" }, "expires_in" => 300 })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey/verify", 200, tr_session(8))

    other = fox
    other.sign_in(email: "ayse@anka.com.tr", password: "pw")
    assert_equal "pkt_m", other.start_passkey_mfa(mfa_token: "mfa_p")["passkey_token"]
    assert_equal({ "mfa_token" => "mfa_p" }, @server.last("tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey").json)
    assert_equal "usr_tr_1", other.finish_passkey_mfa(mfa_token: "mfa_p", passkey_token: "pkt_m", credential: credential)["id"]
    assert_equal({ "mfa_token" => "mfa_p", "passkey_token" => "pkt_m", "credential" => credential },
                 @server.last("tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey/verify").json)
    assert_equal "at8", other.get_token
  end

  def test_hosted_pages_with_pkce_and_state
    pkce = FoxLogin::Client.create_pkce
    assert_match(/\A[A-Za-z0-9_-]{43}\z/, pkce["verifier"])
    assert_equal [Digest::SHA256.digest(pkce["verifier"])].pack("m0").tr("+/", "-_").delete("="), pkce["challenge"]
    refute_equal pkce["verifier"], FoxLogin::Client.create_pkce["verifier"]

    client = fox
    url = URI.parse(client.hosted_sign_in_url(redirect_uri: "https://app.test/cb", state: "st", code_challenge: pkce["challenge"],
                                              page: "sign-up", locale: "tr"))
    assert_equal "eu.auth.foxlogin.app", url.host
    assert_equal "/hosted/sign-up", url.path
    assert_equal({ "publishable_key" => "pk_live_eu_x", "redirect_uri" => "https://app.test/cb", "state" => "st",
                   "code_challenge" => pkce["challenge"], "code_challenge_method" => "S256", "locale" => "tr" },
                 URI.decode_www_form(url.query).to_h)
    assert_includes client.hosted_sign_in_url(redirect_uri: "https://app.test/cb", state: "st", code_challenge: "c"), "/hosted/sign-in?"
    refused("invalid_field") { client.hosted_sign_in_url(redirect_uri: "https://app.test/cb", state: "st", code_challenge: "c", page: "admin") }
    refused("invalid_state") { client.hosted_sign_in_url(redirect_uri: "https://app.test/cb", state: "", code_challenge: "c") }

    kept = { state: "st", code_verifier: pkce["verifier"], redirect_uri: "https://app.test/cb" }
    assert_nil client.handle_hosted_redirect({ "state" => "st" }, **kept)
    refused("invalid_state") { client.handle_hosted_redirect({ "code" => "hc_1", "state" => "forged", "fox_region" => "TR" }, **kept) }
    refused("invalid_state") { client.handle_hosted_redirect({ "code" => "hc_1", "fox_region" => "TR" }, **kept) }
    assert_empty @server.calls, "nothing sent before the state matches"
    assert_nil client.hosted_sign_out_url(redirect_uri: "https://app.test/bye")

    @server.route("POST", "tr.auth.foxlogin.app/v1/client/hosted/token", 200, tr_session(9))
    result = client.handle_hosted_redirect("https://app.test/cb?code=hc_1&state=st&fox_region=TR", **kept)
    assert_equal "signed_in", result["status"]
    assert_equal({ "code" => "hc_1", "code_verifier" => pkce["verifier"], "redirect_uri" => "https://app.test/cb" },
                 @server.last("tr.auth.foxlogin.app/v1/client/hosted/token").json)
    assert_equal "at9", client.get_token

    assert_equal "#{TR}/hosted/sign-out?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fapp.test%2Fbye&session_id=ses_1&state=o",
                 client.hosted_sign_out_url(redirect_uri: "https://app.test/bye", state: "o")

    @server.route("POST", "tr.auth.foxlogin.app/v1/client/hosted/token", 400,
                  { "error" => { "code" => "invalid_grant", "message" => "x", "details" => { "reason" => "code_verifier_mismatch" } } })
    error = refused("invalid_grant") do
      client.exchange_hosted_code(code: "hc_2", code_verifier: "v", redirect_uri: "https://app.test/cb", region: "TR")
    end
    assert_equal "code_verifier_mismatch", error.details["reason"]
  end

  def test_the_session_id_survives_storage
    storage = FoxLogin::MemoryStorage.new
    @server.route("POST", "eu.auth.foxlogin.app/v1/client/locate", 200, { "region" => "TR", "host" => TR })
    @server.route("POST", "tr.auth.foxlogin.app/v1/client/sign_in", 200, tr_session(1))
    fox(storage: storage).sign_in(email: "ayse@anka.com.tr", password: "pw")

    assert_includes fox(storage: storage).hosted_sign_out_url(redirect_uri: "https://app.test/bye"), "session_id=ses_1"
  end
end
