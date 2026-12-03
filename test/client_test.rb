# frozen_string_literal: true

require_relative "test_helper"

class ClientTest < Minitest::Test
  def test_region_comes_from_the_publishable_key
    assert_equal "tr", FoxLogin.region_from_publishable_key("pk_live_tr_abc")

    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::MockTransport.new)
    assert_equal "https://eu.auth.foxlogin.app", fox.base_url

    assert_raises(FoxLogin::Error) { FoxLogin.region_from_publishable_key("pk_live_abc") }
  end

  def test_sign_in_stores_the_session_and_sends_the_publishable_key
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER, **Support.token_pair(1) } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    states = []
    fox.on_change { |s| states << s[:status] }

    result = fox.sign_in(email: "a@b.com", password: "pw")
    assert_equal "signed_in", result["status"]
    assert_equal "usr_eu_1", result["user"]["id"]
    assert_equal "pk_live_eu_x", transport.calls[0].headers["x-fox-publishable-key"]
    assert_equal "at1", fox.get_token
    assert_equal [:signed_in], states
  end

  def test_concurrent_get_token_calls_share_one_refresh
    n = 1
    mutex = Mutex.new
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER, **Support.token_pair(1, expires_in: 30) } },
      "/v1/client/token" => lambda { |_call|
        sleep 0.05
        mutex.synchronize { n += 1 }
        { body: Support.token_pair(n) }
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    fox.sign_in(email: "a@b.com", password: "pw")

    results = Array.new(3)
    threads = Array.new(3) { |i| Thread.new { results[i] = fox.get_token } }
    threads.each(&:join)

    assert_equal %w[at2 at2 at2], results
    assert_equal 1, transport.calls.count { |c| c.path == "/v1/client/token" }
  end

  def test_invalid_refresh_token_signs_out
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER, **Support.token_pair(1, expires_in: 1) } },
      "/v1/client/token" => { status: 401, body: { "error" => { "code" => "invalid_refresh_token", "message" => "x" } } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    fox.sign_in(email: "a@b.com", password: "pw")

    assert_nil fox.get_token
    assert_equal :signed_out, fox.state[:status]
  end

  def test_errors_carry_code_status_and_retry_after
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => {
        status: 429,
        headers: { "retry-after" => "60" },
        body: { "error" => { "code" => "rate_limited", "message" => "slow", "retryable" => true } }
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_tr_x", transport: transport)

    error = assert_raises(FoxLogin::Error) { fox.sign_in(email: "a@b.com", password: "pw") }
    assert_equal "rate_limited", error.code
    assert_in_delta 60, error.retry_after
    assert_equal 429, error.status
  end

  def test_sign_up_always_resolves_to_verification_sent
    transport = Support::MockTransport.new(
      "/v1/client/sign_up" => { status: 202, body: { "status" => "verification_sent" } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    result = fox.sign_up(email: "a@b.com", password: "pw", country: "DE")
    assert_equal({ "status" => "verification_sent" }, result)
    assert_equal "DE", transport.calls[0].json_body["country"]
  end

  def test_passwordless_and_reset_calls_hit_the_right_paths_and_store_the_session
    transport = Support::MockTransport.new(
      "/v1/client/sign_in/email_code" => { status: 202, body: { "status" => "code_sent" } },
      "/v1/client/sign_in/email_code/verify" => { body: { "user" => Support::USER, **Support.token_pair(7) } },
      "/v1/client/password_reset" => { status: 202, body: { "status" => "code_sent" } },
      "/v1/client/password_reset/confirm" => { body: { "user" => Support::USER, **Support.token_pair(8) } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_tr_x", transport: transport)

    assert_equal({ "status" => "code_sent" }, fox.send_sign_in_code(email: "a@b.com"))
    fox.sign_in_with_code(email: "a@b.com", code: "123456")
    assert_equal "at7", fox.get_token

    assert_equal({ "status" => "code_sent" }, fox.start_password_reset(email: "a@b.com"))
    fox.confirm_password_reset(email: "a@b.com", code: "654321", password: "new-password")
    assert_equal "at8", fox.get_token

    assert_equal "tr.auth.foxlogin.app", URI.parse(transport.calls[0].url).host
  end

  def test_mfa_required_is_returned_nothing_stored_and_verify_mfa_finishes_sign_in
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "status" => "mfa_required", "mfa_token" => "mfa_abc" } },
      "/v1/client/sign_in/mfa" => lambda { |call|
        if call.json_body["mfa_token"] == "mfa_abc" && call.json_body["code"] == "123456"
          { body: { "user" => Support::USER, **Support.token_pair(9) } }
        else
          { body: {} }
        end
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)

    result = fox.sign_in(email: "a@b.com", password: "pw")
    assert_equal({ "status" => "mfa_required", "mfa_token" => "mfa_abc" }, result)
    assert_equal :signed_out, fox.state[:status]

    user = fox.verify_mfa(mfa_token: result["mfa_token"], code: "123456")
    assert_equal "usr_eu_1", user["id"]
    assert_equal "at9", fox.get_token
  end

  def test_sign_out_clears_locally_even_if_the_server_call_fails
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER, **Support.token_pair(1) } },
      "/v1/client/sign_out" => { status: 500, body: { "error" => { "code" => "boom", "message" => "x" } } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    fox.sign_in(email: "a@b.com", password: "pw")
    fox.sign_out
    assert_equal :signed_out, fox.state[:status]
  end

  APP_CONFIG = {
    "id" => "app_1", "name" => "A", "region" => "EU",
    "sign_in" => { "password" => true, "email_code" => false },
    "providers" => { "google" => { "enabled" => true } },
    "user_fields" => { "fields" => { "username" => { "mode" => "required", "editable" => true } }, "custom" => [] },
    "country_restriction" => { "mode" => "all", "countries" => [] }
  }.freeze

  def test_google_start_url_code_exchange_country_step_and_app_config
    transport = Support::MockTransport.new(
      "/v1/client/oauth/token" => lambda { |call|
        { body: call.json_body["code"] == "fx1" ? { "user" => Support::USER, **Support.token_pair(7) } : {} }
      },
      "/v1/client/oauth/complete" => { body: { "user" => Support::USER.merge("country" => "TR"), **Support.token_pair(8) } },
      "/v1/client/app" => { body: APP_CONFIG }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)

    url = URI.parse(fox.google_sign_in_url(redirect_uri: "https://a.example/cb", state: "s1", country: "TR"))
    assert_equal "https://eu.auth.foxlogin.app/v1/oauth/google/start", "#{url.scheme}://#{url.host}#{url.path}"
    query = URI.decode_www_form(url.query).to_h
    assert_equal({ "publishable_key" => "pk_live_eu_x", "redirect_uri" => "https://a.example/cb",
                   "state" => "s1", "country" => "TR" }, query)
    refute_includes fox.google_sign_in_url(redirect_uri: "https://a.example/cb"), "state="

    assert_equal "signed_in", fox.exchange_google_code(code: "fx1")["status"]
    assert_equal "at7", fox.get_token
    assert_equal "pk_live_eu_x", transport.calls[0].headers["x-fox-publishable-key"]
    assert_equal "TR", fox.complete_google_sign_up(ticket: "fxc_1", country: "TR")["user"]["country"]
    assert_equal({ "ticket" => "fxc_1", "country" => "TR" }, transport.calls[1].json_body)

    app = fox.get_app_config
    assert_equal false, app["sign_in"]["email_code"]
    assert_equal "required", app["user_fields"]["fields"]["username"]["mode"]
    assert_equal "GET", transport.calls[2].method
  end

  def test_sign_up_sends_profile_and_field_errors_expose_details
    transport = Support::MockTransport.new(
      "/v1/client/sign_up" => lambda { |call|
        if call.json_body["profile"]["username"] == "ayse"
          { status: 202, body: { "status" => "verification_sent" } }
        else
          { status: 409, body: { "error" => { "code" => "field_taken", "message" => "Taken", "details" => { "field" => "username" } } } }
        end
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    fox.sign_up(email: "a@b.com", password: "pw", country: "TR", profile: { "username" => "ayse", "plan" => "pro" })
    assert_equal({ "username" => "ayse", "plan" => "pro" }, transport.calls[0].json_body["profile"])
    err = assert_raises(FoxLogin::Error) do
      fox.sign_up(email: "b@b.com", password: "pw", country: "TR", profile: { "username" => "taken" })
    end
    assert_equal 409, err.status
    assert_equal "field_taken", err.code
    assert_equal "username", err.details["field"]
  end
end
