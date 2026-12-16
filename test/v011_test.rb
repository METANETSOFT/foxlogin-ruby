# frozen_string_literal: true

require_relative "test_helper"

# SDK contract 0.11 additions: sign-in with a username, locate by username, and the
# management calls tokens.verify, applications.update, token_alg and organization.claim_link.
class V011Test < Minitest::Test
  EU = "https://eu.auth.foxlogin.app"
  TR = "https://tr.auth.foxlogin.app"
  TR_USER = Support::USER.merge("id" => "usr_tr_1", "region" => "TR", "country" => "TR").freeze

  def client(routes = {}, username: true)
    app = { "sign_in" => { "password" => true, "username" => username },
            "regions" => { "hosts" => { "EU" => EU, "TR" => TR } } }
    @transport = Support::MockTransport.new({ "/v1/client/app" => { body: app } }.merge(routes))
    FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: @transport)
  end

  def calls(path)
    @transport.calls.select { |c| c.path == path }
  end

  def session
    { "user" => TR_USER }.merge(Support.token_pair(1))
  end

  def test_sign_in_with_a_username_locates_by_username_and_sends_identifier
    fox = client(
      {
        "/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
        "/v1/client/sign_in" => { body: session }
      }
    )
    assert fox.username_sign_in?
    result = fox.sign_in(identifier: "ayse", password: "pw")
    assert_equal "signed_in", result["status"]
    assert_equal "usr_tr_1", fox.user["id"]

    locate = calls("/v1/client/locate").last
    assert_equal({ "username" => "ayse" }, locate.json_body)
    sign_in = calls("/v1/client/sign_in").last
    assert sign_in.url.start_with?(TR), sign_in.url
    assert_equal({ "identifier" => "ayse", "password" => "pw" }, sign_in.json_body)
  end

  def test_an_identifier_with_an_at_is_located_by_email
    fox = client(
      {
        "/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
        "/v1/client/sign_in" => { body: session }
      }
    )
    fox.sign_in(identifier: "ayse@anka.com.tr", password: "pw")
    assert_equal({ "email" => "ayse@anka.com.tr" }, calls("/v1/client/locate").last.json_body)
    assert_equal({ "identifier" => "ayse@anka.com.tr", "password" => "pw" }, calls("/v1/client/sign_in").last.json_body)
  end

  def test_username_sign_in_off_does_not_locate_by_username
    fox = client({ "/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
                   "/v1/client/sign_in" => { body: session } }, username: false)
    refute fox.username_sign_in?
    fox.sign_in(identifier: "ayse", password: "pw")
    refute(calls("/v1/client/locate").any? { |c| c.json_body.key?("username") })
    assert_equal({ "identifier" => "ayse", "password" => "pw" }, calls("/v1/client/sign_in").last.json_body)
  end

  def test_sign_in_with_email_still_sends_email
    fox = client({ "/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
                 "/v1/client/sign_in" => { body: session } })
    fox.sign_in(email: "ece@anka.com.tr", password: "pw")
    assert_equal({ "email" => "ece@anka.com.tr", "password" => "pw" }, calls("/v1/client/sign_in").last.json_body)
  end

  def test_sign_in_needs_exactly_one_of_email_and_identifier
    fox = client({})
    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.sign_in(password: "pw") }.code
    error = assert_raises(FoxLogin::Error) { fox.sign_in(email: "a@b.co", identifier: "a", password: "pw") }
    assert_equal "invalid_field", error.code
    assert_empty calls("/v1/client/sign_in")
  end

  def test_wrong_username_answers_like_a_wrong_password
    fox = client(
      {
        "/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
        "/v1/client/sign_in" => { status: 401, body: { "error" => { "code" => "invalid_credentials", "message" => "no" } } }
      }
    )
    error = assert_raises(FoxLogin::Error) { fox.sign_in(identifier: "nobody", password: "pw") }
    assert_equal 401, error.status
    assert_equal "invalid_credentials", error.code
  end

  def test_locate_by_username
    fox = client({ "/v1/client/locate" => { body: { "region" => "TR", "host" => TR } } })
    assert_equal({ "region" => "TR", "host" => TR }, fox.locate(username: "ayse"))
    assert_equal({ "username" => "ayse" }, calls("/v1/client/locate").last.json_body)
    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.locate(username: "a", email: "a@b.co") }.code
  end

  # ---- Management ----

  def admin(routes = {}, key: "sk_live_eu_x")
    @transport = Support::MockTransport.new(routes)
    FoxLogin::Admin.new(secret_key: key, base_url: "https://api.test", transport: @transport)
  end

  def sent
    call = @transport.calls.last
    "#{call.method} #{URI.parse(call.url).request_uri}"
  end

  def test_tokens_verify
    claims = { "sub" => "usr_eu_1", "app" => "app_1", "rgn" => "EU" }
    fox = admin({ "/v1/applications/app_1/tokens/verify" => { body: { "valid" => true, "alg" => "ML-DSA-44", "claims" => claims } } })
    result = fox.tokens.verify("app_1", "eyJ.a.b")
    assert_equal "POST /v1/applications/app_1/tokens/verify", sent
    assert_equal({ "token" => "eyJ.a.b" }, @transport.calls.last.json_body)
    assert_equal "Bearer sk_live_eu_x", @transport.calls.last.headers["authorization"]
    refute @transport.calls.last.headers.key?("origin")
    assert result["valid"]
    assert_equal "ML-DSA-44", result["alg"]
    assert_equal claims, result["claims"]
  end

  def test_tokens_verify_refused
    fox = admin({ "/v1/applications/app_1/tokens/verify" => {
                  status: 401, body: { "error" => { "code" => "invalid_token", "message" => "no" } }
                } })
    error = assert_raises(FoxLogin::Error) { fox.tokens.verify("app_1", "bad") }
    assert_equal 401, error.status
    assert_equal "invalid_token", error.code
  end

  def test_create_application_with_token_alg
    fox = admin({ "/v1/applications" => { status: 201, body: { "id" => "app_1", "token_alg" => "ML-DSA-44" } } },
                key: "fk_live_x")
    app = fox.applications.create(name: "Anka", region: "TR", token_alg: "ML-DSA-44")
    assert_equal "POST /v1/applications", sent
    assert_equal "ML-DSA-44", @transport.calls.last.json_body["token_alg"]
    assert_equal "ML-DSA-44", app["token_alg"]

    fox.applications.create(name: "Anka", region: "TR")
    refute @transport.calls.last.json_body.key?("token_alg")
  end

  def test_update_application_username_sign_in
    fox = admin({ "/v1/applications/app_1" => { body: { "id" => "app_1", "sign_in" => { "username" => true } } } })
    app = fox.applications.update("app_1", sign_in: { username: true })
    assert_equal "PATCH /v1/applications/app_1", sent
    assert_equal({ "sign_in" => { "username" => true } }, @transport.calls.last.json_body)
    assert app["sign_in"]["username"]
  end

  def test_update_application_security_settings
    fox = admin({ "/v1/applications/app_1" => { body: { "id" => "app_1" } } })
    fox.applications.update(
      "app_1",
      password: { min_length: 12, require_symbol: true, leaked_check: true },
      lockout: { enabled: true, max_attempts: 5, window_minutes: 15, lock_minutes: 30 },
      session: { lifetime_minutes: 1440, idle_timeout_minutes: nil },
      block_disposable_email: true,
      allowed_origins: [],
      mfa: { policy: "required" },
      captcha: { enabled: true }
    )
    assert_equal "PATCH /v1/applications/app_1", sent
    assert_equal(
      {
        "password" => { "min_length" => 12, "require_symbol" => true, "leaked_check" => true },
        "lockout" => { "enabled" => true, "max_attempts" => 5, "window_minutes" => 15, "lock_minutes" => 30 },
        "session" => { "lifetime_minutes" => 1440, "idle_timeout_minutes" => nil },
        "block_disposable_email" => true,
        "allowed_origins" => [],
        "mfa" => { "policy" => "required" },
        "captcha" => { "enabled" => true }
      },
      @transport.calls.last.json_body
    )
  end

  def test_update_application_username_field_off
    fox = admin({ "/v1/applications/app_1" => {
                  status: 400, body: { "error" => { "code" => "username_field_off", "message" => "no" } }
                } })
    error = assert_raises(FoxLogin::Error) { fox.applications.update("app_1", sign_in: { username: true }) }
    assert_equal "username_field_off", error.code
  end

  def test_organization_claim_link
    fox = admin({ "/v1/claim-link" => { body: { "claim_url" => "https://dashboard.foxlogin.app/claim/ct_1" } } },
                key: "fk_live_x")
    assert_equal({ "claim_url" => "https://dashboard.foxlogin.app/claim/ct_1" }, fox.organization.claim_link)
    assert_equal "POST /v1/claim-link", sent
    assert_equal "Bearer fk_live_x", @transport.calls.last.headers["authorization"]
  end

  def test_organization_claim_link_already_claimed
    fox = admin({ "/v1/claim-link" => { status: 409, body: { "error" => { "code" => "already_claimed", "message" => "no" } } } },
                key: "fk_live_x")
    assert_equal "already_claimed", assert_raises(FoxLogin::Error) { fox.organization.claim_link }.code
  end

  def test_new_operations_resolve_through_the_discovery_document
    %w[applications.tokens.verify applications.update organization.claim_link].each do |name|
      assert_equal "management", FoxLogin::Discovery::BUILTIN_OPERATIONS.fetch(name)["server"]
    end
  end
end
