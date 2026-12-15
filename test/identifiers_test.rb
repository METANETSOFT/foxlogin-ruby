# frozen_string_literal: true

require_relative "test_helper"
require "base64"

# Flexible sign-in identifiers: users with an email, a phone number and/or a username (email
# may be missing), sign-up / sign-in / reset with any of them, guests, the "requirements"
# sign-in outcome and its restricted token, identifier management, and the server side
# (identifiers on users, labels, links.verify, req-claim rejection).
class IdentifiersTest < Minitest::Test
  EU = "https://eu.auth.foxlogin.app"
  TR = "https://tr.auth.foxlogin.app"
  IDENTIFIERS = { "email" => "optional", "phone" => "optional", "username" => "optional", "guest" => true,
                  "default_calling_code" => "90" }.freeze

  PHONE_USER = Support::USER.merge(
    "id" => "usr_tr_2", "region" => "TR", "country" => "TR", "email" => nil, "email_verified" => false,
    "phone" => "+905321234567", "phone_verified" => true, "username" => "ece",
    "identifiers" => [
      { "id" => "idn_1", "kind" => "phone", "value" => "+905321234567", "verified" => true,
        "verified_at" => "2026-12-13T10:00:00Z", "primary" => true, "source" => "user", "state" => "active" },
      { "id" => "idn_2", "kind" => "username", "value" => "ece", "verified" => true,
        "verified_at" => "2026-12-13T10:00:00Z", "primary" => true, "source" => "user", "state" => "active" }
    ]
  ).freeze

  REQUIREMENTS = {
    "status" => "requirements",
    "requirements" => %w[data_required verification_required],
    "details" => { "fields" => ["name"], "identifiers" => ["email"],
                   "verify" => [{ "id" => "idn_1", "kind" => "phone", "value" => "+905321234567" }] },
    "requirements_token" => "rq1",
    "user" => PHONE_USER
  }.merge(Support.token_pair(1).merge("access_token" => "rq1")).freeze

  def client(routes = {}, identifiers = IDENTIFIERS)
    app = { "sign_in" => { "password" => true, "username" => true },
            "regions" => { "hosts" => { "EU" => EU, "TR" => TR }, "countries" => { "TR" => "TR" }, "default" => "EU" } }
    app["identifiers"] = identifiers if identifiers
    @transport = Support::MockTransport.new({ "/v1/client/app" => { body: app } }.merge(routes))
    FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: @transport)
  end

  def calls(path)
    @transport.calls.select { |c| c.path == path }
  end

  def session(user = PHONE_USER, n = 1)
    { "user" => user }.merge(Support.token_pair(n))
  end

  def error_body(code, status, details = {})
    { status: status, body: { "error" => { "code" => code, "message" => code, "details" => details } } }
  end

  # ---- Models ----

  def test_a_user_without_email_keeps_phone_username_and_identifiers
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: session },
                 "/v1/client/profile" => { body: PHONE_USER })
    result = fox.sign_in(identifier: "+90 532 123 45 67", password: "pw")
    assert_equal "signed_in", result["status"]
    user = fox.user
    assert_nil user["email"]
    assert_equal false, user["email_verified"]
    assert_equal "+905321234567", user["phone"]
    assert_equal true, user["phone_verified"]
    assert_equal "ece", user["username"]
    assert_equal %w[phone username], user["identifiers"].map { |i| i["kind"] }
    assert_equal({ "phone" => "+905321234567" }, calls("/v1/client/locate").last.json_body, "a phone is located by phone")
    assert calls("/v1/client/sign_in").last.url.start_with?(TR)
    assert_nil fox.get_profile["email"]
  end

  def test_identifier_settings_come_from_the_app_or_default_for_older_servers
    assert_equal IDENTIFIERS, client.identifier_settings
    old = client({}, nil).identifier_settings
    assert_equal "required", old["email"]
    assert_equal "off", old["phone"]
    assert_equal false, old["guest"]
  end

  # ---- Sign-up ----

  def test_sign_up_with_a_phone_sends_a_code_by_sms_and_verifies_with_the_phone
    fox = client("/v1/client/sign_up" => { status: 202, body: { "status" => "verification_sent", "channel" => "phone" } },
                 "/v1/client/sign_up/verify" => { body: session })
    assert_equal({ "status" => "verification_sent", "channel" => "phone" },
                 fox.sign_up(phone: "+90 (532) 123-45-67", country: "TR"))
    sent = calls("/v1/client/sign_up").last
    assert sent.url.start_with?(TR)
    assert_equal({ "phone" => "+905321234567", "country" => "TR" }, sent.json_body, "no password, no labels")

    fox.verify_sign_up(phone: "+905321234567", code: "123456")
    verify = calls("/v1/client/sign_up/verify").last
    assert verify.url.start_with?(TR), "the sign-up host is remembered"
    assert_equal({ "phone" => "+905321234567", "code" => "123456" }, verify.json_body)
    assert_empty calls("/v1/client/locate")
    assert_equal "usr_tr_2", fox.user["id"]
  end

  def test_sign_up_with_only_a_username_signs_in_at_once
    fox = client("/v1/client/sign_up" => { body: session })
    result = fox.sign_up(username: "ece", password: "correct horse", country: "TR")
    assert_equal "signed_in", result["status"]
    assert_equal "at1", fox.get_token
    assert_equal({ "username" => "ece", "password" => "correct horse", "country" => "TR" },
                 calls("/v1/client/sign_up").last.json_body)
  end

  def test_sign_up_checks_identifiers_before_sending
    fox = client
    { "missing_identifier" => -> { fox.sign_up(password: "pw", country: "TR") },
      "invalid_phone" => -> { fox.sign_up(phone: "0532 123", country: "TR") },
      "invalid_username" => -> { fox.sign_up(username: "a@b", country: "TR") },
      "invalid_email" => -> { fox.sign_up(email: "a@b", country: "TR") } }.each do |code, call|
      error = assert_raises(FoxLogin::Error) { call.call }
      assert_equal code, error.code
      assert_equal 0, error.status
    end
    assert_empty calls("/v1/client/sign_up")
  end

  def test_labels_at_sign_up_are_refused_by_the_server
    fox = client("/v1/client/sign_up" => error_body("labels_not_allowed", 400))
    error = assert_raises(FoxLogin::Error) { fox.sign_up(email: "a@b.com", password: "pw", country: "DE") }
    assert_equal FoxLogin::ErrorCodes::LABELS_NOT_ALLOWED, error.code
    refute calls("/v1/client/sign_up").last.json_body.key?("labels")
  end

  def test_guest_sign_up
    fox = client("/v1/client/sign_up/guest" => { body: session(PHONE_USER.merge("username" => "guest-a1b2c")) })
    assert_equal "guest-a1b2c", fox.sign_up_as_guest(country: "TR")["user"]["username"]
    guest = calls("/v1/client/sign_up/guest").last
    assert guest.url.start_with?(TR)
    assert_equal({ "country" => "TR" }, guest.json_body)

    off = client("/v1/client/sign_up/guest" => error_body("guest_disabled", 403))
    assert_equal FoxLogin::ErrorCodes::GUEST_DISABLED, assert_raises(FoxLogin::Error) { off.sign_up_as_guest(country: "DE") }.code
  end

  def test_sign_up_in_steps_with_a_phone_and_username_only_complete
    fox = client("/v1/client/sign_up/start" => { status: 202, body: { "status" => "verification_sent", "channel" => "phone" } },
                 "/v1/client/sign_up/code" => { body: { "status" => "code_valid" } },
                 "/v1/client/sign_up/complete" => { status: 201, body: session })
    assert_equal({ "status" => "verification_sent", "channel" => "phone" },
                 fox.start_sign_up(phone: "+905321234567", country: "TR"))
    assert_equal({ "phone" => "+905321234567", "country" => "TR" }, calls("/v1/client/sign_up/start").last.json_body)
    assert_equal({ "status" => "code_valid" }, fox.check_sign_up_code(phone: "+905321234567", code: "1"))
    fox.complete_sign_up(phone: "+905321234567", code: "1", password: "pw", username: "ece")
    assert_equal({ "phone" => "+905321234567", "code" => "1", "password" => "pw", "username" => "ece" },
                 calls("/v1/client/sign_up/complete").last.json_body)

    other = client("/v1/client/sign_up/complete" => { status: 201, body: session })
    other.complete_sign_up(username: "ece", password: "pw", country: "TR")
    done = calls("/v1/client/sign_up/complete").last
    assert done.url.start_with?(TR)
    assert_equal({ "username" => "ece", "password" => "pw", "country" => "TR" }, done.json_body)
    assert_equal "missing_identifier", assert_raises(FoxLogin::Error) { other.complete_sign_up(password: "pw") }.code
  end

  # ---- Sign-in, codes, reset, locate ----

  def test_codes_and_password_reset_with_an_identifier
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in/code" => { status: 202, body: { "status" => "code_sent" } },
                 "/v1/client/sign_in/code/verify" => { body: session },
                 "/v1/client/password_reset" => { status: 202, body: { "status" => "code_sent" } },
                 "/v1/client/password_reset/confirm" => { body: session(PHONE_USER, 2) })
    assert_equal({ "status" => "code_sent" }, fox.send_sign_in_code(identifier: "05321234567"))
    assert_equal({ "identifier" => "05321234567" }, calls("/v1/client/locate").last.json_body,
                 "a national number is located as an identifier (the server applies the calling code)")
    assert calls("/v1/client/sign_in/code").last.url.start_with?(TR)
    assert_equal "signed_in", fox.verify_sign_in_code(identifier: "05321234567", code: "111111")["status"]
    assert_equal({ "identifier" => "05321234567", "code" => "111111" }, calls("/v1/client/sign_in/code/verify").last.json_body)

    assert_equal({ "status" => "code_sent" }, fox.start_password_reset(identifier: "05321234567"))
    assert_equal({ "identifier" => "05321234567" }, calls("/v1/client/password_reset").last.json_body)
    fox.confirm_password_reset(identifier: "05321234567", code: "2", password: "new pw")
    assert_equal({ "identifier" => "05321234567", "code" => "2", "password" => "new pw" },
                 calls("/v1/client/password_reset/confirm").last.json_body)
    assert_equal 1, calls("/v1/client/locate").size, "located once per identifier"
    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.send_sign_in_code }.code
  end

  def test_locate_takes_an_identifier
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } })
    assert_equal "TR", fox.locate(identifier: "ece")["region"]
    assert_equal({ "identifier" => "ece" }, calls("/v1/client/locate").last.json_body)
    assert_raises(FoxLogin::Error) { fox.locate(identifier: "ece", username: "ece") }
  end

  # ---- Requirements ----

  def test_a_requirements_outcome_is_not_a_session
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: REQUIREMENTS },
                 "/v1/client/profile" => lambda { |call|
                   { body: call.method == "PATCH" ? PHONE_USER.merge("name" => "Ece") : PHONE_USER }
                 },
                 "/v1/client/requirements/complete" => { body: session(PHONE_USER.merge("name" => "Ece"), 2) })
    states = []
    fox.on_change { |s| states << s[:status] }
    result = fox.sign_in(identifier: "ece", password: "pw")
    assert_equal "requirements", result["status"]
    assert_equal %w[data_required verification_required], result["requirements"]
    assert_equal ["name"], result["details"]["fields"]
    assert_equal ["email"], result["details"]["identifiers"]
    assert_equal "idn_1", result["details"]["verify"].first["id"]
    assert_equal "rq1", result["requirements_token"]
    assert_operator result["expires_in"], :>, 0
    assert_nil fox.get_token, "the restricted token is never the session"
    assert_equal "rq1", fox.requirements_token
    assert_equal :requirements, fox.state[:status]
    assert_equal [:requirements], states

    # The profile works with the restricted token, at the user's region.
    fox.get_profile
    fox.update_profile(name: "Ece")
    profile_calls = calls("/v1/client/profile")
    assert(profile_calls.all? { |c| c.headers["authorization"] == "Bearer rq1" && c.url.start_with?(TR) })
    assert_equal({ "name" => "Ece" }, profile_calls.last.json_body)

    done = fox.complete_requirements
    assert_equal "signed_in", done["status"]
    complete = calls("/v1/client/requirements/complete").last
    assert_equal "Bearer rq1", complete.headers["authorization"]
    assert complete.url.start_with?(TR)
    assert_equal "at2", fox.get_token
    assert_nil fox.pending_requirements
    assert_equal :signed_in, fox.state[:status]
  end

  def test_complete_requirements_still_owed_raises_and_updates_what_is_left
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: REQUIREMENTS },
                 "/v1/client/requirements/complete" => error_body(
                   "requirements_pending", 403,
                   { "requirements" => ["verification_required"], "details" => { "fields" => [], "identifiers" => [] } }
                 ))
    fox.sign_in(identifier: "ece", password: "pw")
    error = assert_raises(FoxLogin::Error) { fox.complete_requirements }
    assert_equal FoxLogin::ErrorCodes::REQUIREMENTS_PENDING, error.code
    assert_equal ["verification_required"], error.requirements
    assert_equal ["verification_required"], fox.pending_requirements["requirements"]
    assert_nil fox.get_token

    fresh = client
    assert_equal "signed_out", assert_raises(FoxLogin::Error) { fresh.complete_requirements }.code
  end

  def test_an_expired_restricted_token_is_refreshed_before_completing
    expired = REQUIREMENTS.merge("expires_in" => 0)
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: expired },
                 "/v1/client/token" => { body: Support.token_pair(3) })
    fox.sign_in(identifier: "ece", password: "pw")
    assert_equal "signed_in", fox.complete_requirements["status"]
    assert_equal({ "refresh_token" => "rt1" }, calls("/v1/client/token").last.json_body)
    assert_empty calls("/v1/client/requirements/complete")
    assert_equal "at3", fox.get_token
  end

  def test_a_second_factor_answer_with_requirements_raises_requirements_pending
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: { "status" => "mfa_required", "mfa_token" => "mfa_1" } },
                 "/v1/client/sign_in/mfa" => { body: REQUIREMENTS })
    assert_equal "mfa_required", fox.sign_in(identifier: "ece", password: "pw")["status"]
    error = assert_raises(FoxLogin::Error) { fox.verify_mfa(mfa_token: "mfa_1", code: "123456") }
    assert_equal "requirements_pending", error.code
    assert_equal 403, error.status
    assert_equal "rq1", fox.requirements_token
    assert_nil fox.get_token
  end

  def test_a_refresh_that_answers_requirements_ends_the_full_session
    fox = client("/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
                 "/v1/client/sign_in" => { body: session(PHONE_USER, 1).merge("expires_in" => 10) },
                 "/v1/client/token" => { body: REQUIREMENTS.reject { |k, _| k == "user" } })
    fox.sign_in(identifier: "ece", password: "pw")
    assert_nil fox.get_token
    assert_equal :requirements, fox.state[:status]
    assert_equal "rq1", fox.requirements_token
    fox.sign_out
    assert_nil fox.pending_requirements
  end

  # ---- Identifier management ----

  def test_identifier_change_flow
    fox = client(
      "/v1/client/locate" => { body: { "region" => "TR", "host" => TR } },
      "/v1/client/sign_in" => { body: session },
      "/v1/client/identifiers" => { body: { "identifiers" => PHONE_USER["identifiers"],
                                            "factors" => { "totp" => true, "passkey" => false, "recovery_codes" => true },
                                            "frozen" => false } },
      "/v1/client/identifiers/changes" => { status: 201, body: { "change" => { "id" => "chg_1", "action" => "change", "kind" => "phone",
                                                                               "steps" => [{ "step" => "factor", "done" => false },
                                                                                           { "step" => "new_code", "done" => false, "sent" => false }],
                                                                               "factors" => ["totp"], "expires_at" => "x" } } },
      # Legacy: only changes started before 2026-12-15 carry an old_code step.
      "/v1/client/identifiers/changes/chg_1/old_code" => { body: { "change" => { "id" => "chg_1" } } },
      "/v1/client/identifiers/changes/chg_1/passkey/options" => { body: { "passkey_token" => "pkt_1", "options" => {} } },
      "/v1/client/identifiers/changes/chg_1/factor" => { body: { "change" => { "id" => "chg_1" } } },
      "/v1/client/identifiers/changes/chg_1/resend" => { body: { "status" => "code_sent" } },
      "/v1/client/identifiers/changes/chg_1/confirm" => { body: { "user" => PHONE_USER.merge("phone" => "+905329999999"),
                                                                  "identifiers" => [] } },
      "/v1/client/identifiers/changes/chg_2" => { status: 204 },
      "/v1/client/identifiers/idn_9/primary" => { body: { "identifiers" => [] } },
      "/v1/client/identifiers/dispute" => { body: { "status" => "frozen", "dispute_id" => "dsp_1" } },
      "/v1/client/identifiers/disputes/dsp_1/restore" => { body: { "user" => PHONE_USER } }
    )
    fox.sign_in(identifier: "ece", password: "pw")

    listed = fox.list_identifiers
    assert_equal false, listed["frozen"]
    assert_equal "phone", listed["identifiers"].first["kind"]

    change = fox.start_identifier_change(action: "change", kind: "phone", identifier_id: "idn_1",
                                         value: "+90 532 999 99 99")["change"]
    assert_equal "chg_1", change["id"]
    assert_equal %w[factor new_code], change["steps"].map { |s| s["step"] }
    assert_equal({ "action" => "change", "kind" => "phone", "identifier_id" => "idn_1", "value" => "+905329999999" },
                 calls("/v1/client/identifiers/changes").last.json_body)
    fox.submit_old_code("chg_1", code: "111111") # deprecated, legacy changes only
    assert_equal({ "code" => "111111" }, @transport.calls.last.json_body)
    assert_equal "pkt_1", fox.passkey_options_for_change("chg_1")["passkey_token"]
    fox.submit_factor("chg_1", totp: "222222")
    assert_equal({ "totp" => "222222" }, @transport.calls.last.json_body)
    fox.submit_factor("chg_1", passkey_token: "pkt_1", credential: '{"id":"cred"}')
    assert_equal({ "passkey_token" => "pkt_1", "credential" => { "id" => "cred" } }, @transport.calls.last.json_body)
    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.submit_factor("chg_1") }.code
    assert_equal "invalid_field",
                 assert_raises(FoxLogin::Error) { fox.submit_factor("chg_1", totp: "1", recovery_code: "r") }.code
    fox.resend_identifier_change_code("chg_1")
    fox.confirm_identifier_change("chg_1", code: "333333")
    assert_equal({ "code" => "333333" }, @transport.calls.last.json_body)
    assert_equal "+905329999999", fox.user["phone"], "the stored user is updated"
    assert_nil fox.cancel_identifier_change("chg_2")
    assert_equal "DELETE", @transport.calls.last.method
    fox.make_identifier_primary("idn_9")

    authed = @transport.calls.select { |c| c.path.start_with?("/v1/client/identifiers") && !c.path.end_with?("/dispute") }
    assert(authed.all? { |c| c.headers["authorization"] == "Bearer at1" && c.url.start_with?(TR) })

    fox.dispute_identifier_change(token: "dsp_tok")
    dispute = @transport.calls.last
    assert_nil dispute.headers["authorization"]
    assert_equal({ "token" => "dsp_tok" }, dispute.json_body)
    fox.restore_identifier_dispute("dsp_1", recovery_code: "abcd-efgh")
    assert_equal({ "recovery_code" => "abcd-efgh" }, @transport.calls.last.json_body)

    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.start_identifier_change(action: "x", kind: "phone") }.code
    assert_equal "invalid_field", assert_raises(FoxLogin::Error) { fox.start_identifier_change(action: "add", kind: "fax") }.code
  end

  def test_identifier_change_errors_carry_their_codes
    {
      ["strong_factor_required", 403, { "factors" => %w[totp passkey recovery_code] }] => FoxLogin::ErrorCodes::STRONG_FACTOR_REQUIRED,
      ["identifiers_frozen", 423, {}] => FoxLogin::ErrorCodes::IDENTIFIERS_FROZEN,
      ["identifier_taken", 409, { "kind" => "phone" }] => FoxLogin::ErrorCodes::IDENTIFIER_TAKEN,
      ["last_identifier", 409, {}] => FoxLogin::ErrorCodes::LAST_IDENTIFIER,
      ["required_identifier", 409, {}] => FoxLogin::ErrorCodes::REQUIRED_IDENTIFIER,
      ["plan_limit", 402, {}] => FoxLogin::ErrorCodes::PLAN_LIMIT
    }.each do |(code, status, details), constant|
      fox = client("/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
                   "/v1/client/sign_in" => { body: session(Support::USER) },
                   "/v1/client/identifiers/changes" => error_body(code, status, details))
      fox.sign_in(identifier: "a@b.com", password: "pw")
      error = assert_raises(FoxLogin::Error) { fox.start_identifier_change(action: "add", kind: "phone", value: "+905321234567") }
      assert_equal constant, error.code
      assert_equal status, error.status
      assert_equal %w[totp passkey recovery_code], error.factors if code == "strong_factor_required"
    end
  end

  def test_profile_changes_of_identifiers_answer_identifier_change_2fa_required
    details = { "field" => "phone", "factors" => %w[totp], "steps" => %w[factor new_code] }
    fox = client("/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
                 "/v1/client/sign_in" => { body: session(Support::USER) },
                 "/v1/client/profile" => error_body("identifier_change_2fa_required", 409, details))
    fox.sign_in(email: "a@b.com", password: "pw")
    error = assert_raises(FoxLogin::Error) { fox.update_profile(profile: { "phone" => "+905321234567" }) }
    assert_equal FoxLogin::ErrorCodes::IDENTIFIER_CHANGE_2FA_REQUIRED, error.code
    assert_equal "identifier_change_2fa_required", error.code
    assert_equal 409, error.status
    assert_equal details, error.details
    assert_equal %w[totp], error.factors
  end

  def test_identifier_management_needs_a_sign_in
    assert_equal "signed_out", assert_raises(FoxLogin::Error) { client.list_identifiers }.code
  end

  # ---- Server: token verification ----

  def signed(claims)
    key = Ed25519::SigningKey.generate
    x = Base64.urlsafe_encode64(key.verify_key.to_bytes, padding: false)
    keys = { "keys" => [{ "kty" => "OKP", "crv" => "Ed25519", "x" => x, "kid" => "eu-v1", "alg" => "EdDSA", "use" => "sig" }] }
    now = Time.now.to_i
    base = { "iss" => "https://api.foxlogin.app", "sub" => "usr_eu_1", "rgn" => "EU", "app" => "app_1", "sid" => "ses_1",
             "labels" => {}, "iat" => now, "exp" => now + 600 }
    [JWT.encode(base.merge(claims), key, "EdDSA", { kid: "eu-v1" }), keys]
  end

  def test_a_token_with_a_req_claim_is_refused
    token, keys = signed("req" => ["data_required"])
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(token, keys: keys, application_id: "app_1") }
    assert_equal "requirements_pending", error.code
    assert_equal 403, error.status
    assert_equal ["data_required"], error.requirements

    token, keys = signed("req" => [])
    assert_equal "usr_eu_1", FoxLogin.verify_token(token, keys: keys, multi_app: true)["sub"]
  end

  def test_identifier_claims_are_optional
    token, keys = signed("phone_number" => "+905321234567", "phone_number_verified" => true, "preferred_username" => "ece")
    claims = FoxLogin.verify_token(token, keys: keys, multi_app: true)
    refute claims.key?("email")
    refute claims.key?("email_verified")
    assert_equal "+905321234567", claims["phone_number"]
    assert_equal true, claims["phone_number_verified"]
    assert_equal "ece", claims["preferred_username"]
  end

  # ---- Server: management ----

  def admin(routes)
    @transport = Support::MockTransport.new(routes)
    FoxLogin::Server.new(secret_key: "sk_live_eu_x", base_url: "https://api.test", transport: @transport)
  end

  def test_create_a_user_with_a_phone_or_username
    a = admin("/v1/applications/app_1/users" => ->(call) { { status: 201, body: PHONE_USER.merge("x" => call.json_body) } })
    a.users.create("app_1", phone: "+905321234567", country: "TR", phone_verified: true)
    assert_equal({ "country" => "TR", "labels" => {}, "phone" => "+905321234567", "phone_verified" => true },
                 @transport.calls.last.json_body)
    a.users.create("app_1", username: "ece", country: "TR")
    assert_equal({ "country" => "TR", "labels" => {}, "username" => "ece" }, @transport.calls.last.json_body)
    error = assert_raises(FoxLogin::Error) { a.users.create("app_1", country: "TR") }
    assert_equal "missing_identifier", error.code
    assert_equal 2, @transport.calls.size
  end

  def test_update_list_search_and_labels
    a = admin(
      "/v1/applications/app_1/users/usr_eu_1" => error_body("identifier_change_required", 409, { "field" => "email" }),
      "/v1/applications/app_1/users" => { body: { "data" => [], "has_more" => false, "next_cursor" => nil } },
      "/v1/applications/app_1/users/search" => { body: { "data" => [] } },
      "/v1/applications/app_1/users/usr_eu_1/labels" => ->(call) { { body: call.json_body } }
    )
    error = assert_raises(FoxLogin::Error) { a.users.update("app_1", "usr_eu_1", email: "new@b.com") }
    assert_equal "identifier_change_required", error.code
    assert_equal "PATCH", @transport.calls.last.method

    a.users.list("app_1", email_verified: false, phone_verified: false, limit: 10)
    assert_equal "email_verified=false&phone_verified=false&limit=10", URI.parse(@transport.calls.last.url).query
    a.users.search("app_1", filter: { "phone_verified" => false }, fields: %w[id phone])
    assert_equal({ "filter" => { "phone_verified" => false }, "fields" => %w[id phone] }, @transport.calls.last.json_body)

    labels = { "plan" => "pro", "roles" => %w[owner] }
    assert_equal labels, a.users.set_labels("app_1", "usr_eu_1", labels)
    assert_equal "PUT", @transport.calls.last.method
    assert_equal labels, @transport.calls.last.json_body
  end

  def test_owner_identifier_endpoints
    base = "/v1/applications/app_1/users/usr_eu_1"
    a = admin(
      "#{base}/identifiers" => lambda { |call|
        if call.method == "GET"
          { body: { "data" => PHONE_USER["identifiers"] } }
        else
          { status: 202, body: { "status" => "approval_requested", "request" => { "id" => "apr_1" } } }
        end
      },
      "#{base}/identifiers/idn_1" => ->(call) { call.method == "DELETE" ? { status: 204 } : { body: { "id" => "idn_1" } } },
      "#{base}/unfreeze" => { body: { "frozen" => false } }
    )
    assert_equal 2, a.users.identifiers("app_1", "usr_eu_1")["data"].size
    answer = a.users.add_identifier("app_1", "usr_eu_1", kind: "email", value: "a@b.com")
    assert_equal "approval_requested", answer["status"]
    assert_equal({ "kind" => "email", "value" => "a@b.com" }, @transport.calls.last.json_body)
    a.users.update_identifier("app_1", "usr_eu_1", "idn_1", primary: true)
    assert_equal ["PATCH", { "primary" => true }], [@transport.calls.last.method, @transport.calls.last.json_body]
    assert_nil a.users.delete_identifier("app_1", "usr_eu_1", "idn_1")
    assert_equal false, a.users.unfreeze("app_1", "usr_eu_1")["frozen"]
    assert_equal "POST", @transport.calls.last.method
  end

  def test_links_verify
    a = admin("/v1/links/verify" => lambda { |call|
      if call.json_body["token"] == "stale"
        error_body("link_stale", 410)
      else
        { body: { "valid" => true, "user_id" => "usr_eu_1", "identifier" => { "kind" => "email", "value" => "a@b.com" } } }
      end
    })
    r = a.links.verify("mlt_1", expect_email: "a@b.com", expect_user_id: "usr_eu_1")
    assert_equal true, r["valid"]
    assert_equal "https://api.test/v1/links/verify", @transport.calls.last.url
    assert_equal({ "token" => "mlt_1", "expect_email" => "a@b.com", "expect_user_id" => "usr_eu_1" }, @transport.calls.last.json_body)
    a.links.verify("mlt_2")
    assert_equal({ "token" => "mlt_2" }, @transport.calls.last.json_body)
    error = assert_raises(FoxLogin::Error) { a.links.verify("stale") }
    assert_equal FoxLogin::ErrorCodes::LINK_STALE, error.code
    assert_equal 410, error.status
  end

  def test_server_side_token_verify_refuses_a_req_claim
    a = admin("/v1/applications/app_1/tokens/verify" => { body: { "valid" => true, "alg" => "EdDSA",
                                                                   "claims" => { "sub" => "usr_eu_1", "req" => ["data_required"] } } })
    assert_equal "requirements_pending", assert_raises(FoxLogin::Error) { a.tokens.verify("app_1", "t") }.code
  end
end
