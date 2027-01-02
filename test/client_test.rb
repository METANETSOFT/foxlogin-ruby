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
    assert_equal "DE", transport.calls.find { |c| c.path == "/v1/client/sign_up" }.json_body["country"]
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
    assert_equal 43, query.delete("code_challenge").length
    assert_equal "S256", query.delete("code_challenge_method")
    assert_equal({ "publishable_key" => "pk_live_eu_x", "redirect_uri" => "https://a.example/cb",
                   "state" => "s1", "country" => "TR" }, query)
    assert_includes fox.google_sign_in_url(redirect_uri: "https://a.example/cb"), "state="

    assert_equal "signed_in", fox.exchange_google_code(code: "fx1")["status"]
    assert_equal "at7", fox.get_token
    assert_equal "pk_live_eu_x", transport.calls[0].headers["x-fox-publishable-key"]
    assert_equal "TR", fox.complete_google_sign_up(ticket: "fxc_1", country: "TR")["user"]["country"]
    assert_equal({ "ticket" => "fxc_1", "country" => "TR" },
                 transport.calls.find { |c| c.path == "/v1/client/oauth/complete" }.json_body)

    app = fox.get_app_config
    assert_equal false, app["sign_in"]["email_code"]
    assert_equal "required", app["user_fields"]["fields"]["username"]["mode"]
    assert_equal "GET", transport.calls.find { |c| c.path == "/v1/client/app" }.method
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
    assert_equal({ "username" => "ayse", "plan" => "pro" },
                 transport.calls.find { |c| c.path == "/v1/client/sign_up" }.json_body["profile"])
    err = assert_raises(FoxLogin::Error) do
      fox.sign_up(email: "b@b.com", password: "pw", country: "TR", profile: { "username" => "taken" })
    end
    assert_equal 409, err.status
    assert_equal "field_taken", err.code
    assert_equal "username", err.details["field"]
  end

  def test_profile_read_and_update_with_the_access_token
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER, **Support.token_pair(1) } },
      "/v1/client/profile" => lambda { |call|
        if call.method == "PATCH"
          { body: Support::USER.merge("name" => call.json_body["name"], "profile" => call.json_body["profile"]) }
        else
          { body: Support::USER.merge("profile" => { "username" => "a" }) }
        end
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    err = assert_raises(FoxLogin::Error) { fox.get_profile }
    assert_equal "signed_out", err.code
    assert_equal 401, err.status

    fox.sign_in(email: "a@b.com", password: "pw")
    states = []
    fox.on_change { |s| states << s[:status] }
    assert_equal "a", fox.get_profile["profile"]["username"]
    user = fox.update_profile(name: "Ece", profile: { "username" => "ece" })
    assert_equal "Ece", user["name"]
    assert_equal "ece", fox.user["profile"]["username"]
    assert_equal %i[signed_in signed_in], states

    call = transport.calls.last
    assert_equal "PATCH", call.method
    assert_equal "Bearer at1", call.headers["authorization"]
    assert_equal({ "name" => "Ece", "profile" => { "username" => "ece" } }, call.json_body)
    assert_equal "eu.auth.foxlogin.app", URI.parse(call.url).host
  end

  REGIONS_CONFIG = {
    "regions" => {
      "hosts" => { "EU" => "https://eu.auth.foxlogin.app", "TR" => "https://tr.auth.foxlogin.app" },
      "countries" => { "TR" => "TR" },
      "default" => "EU"
    }
  }.freeze

  # Records "host/path" for every call and answers like a two-region server.
  class RegionTransport
    attr_reader :hosts

    TR_USER = Support::USER.merge("id" => "usr_tr_1", "region" => "TR", "country" => "TR").freeze

    def initialize(config: REGIONS_CONFIG)
      @config = config
      @hosts = []
    end

    def call(method, url, headers: {}, body: nil)
      uri = URI.parse(url)
      # No discovery document (SDK contract 0.11): the built-in hosts and paths. Not recorded.
      return json({ "error" => { "code" => "not_found", "message" => "no" } }, 404) if uri.path == FoxLogin::Discovery::PATH

      @hosts << "#{uri.host}#{uri.path}"
      data = body ? JSON.parse(body) : nil
      tr = uri.host.start_with?("tr.")
      case uri.path
      when "/v1/client/app" then json(@config)
      when "/v1/client/sign_up"
        if tr
          json({ "status" => "verification_sent" }, 202)
        else
          json({ "error" => { "code" => "wrong_region", "message" => "x",
                              "details" => { "region" => "TR", "host" => "https://tr.auth.foxlogin.app" } } }, 409)
        end
      when "/v1/client/sign_up/verify", "/v1/client/sign_in"
        tr ? json({ "user" => TR_USER, **Support.token_pair(3) }) : json({ "error" => { "code" => "invalid_credentials", "message" => "x" } }, 401)
      when "/v1/client/locate"
        region = data["email"].end_with?(".tr") ? "TR" : "EU"
        json({ "region" => region, "host" => "https://#{region.downcase}.auth.foxlogin.app" })
      when "/v1/client/token" then json(Support.token_pair(4))
      when "/v1/client/sign_out" then FoxLogin::HttpResponse.new(status: 204)
      else json({ "error" => { "code" => "not_found", "message" => "x" } }, 404)
      end
    end

    private

    def json(body, status = 200)
      FoxLogin::HttpResponse.new(status: status, body: JSON.generate(body))
    end
  end

  def test_multi_region_sign_up_goes_to_the_country_region_and_sign_in_to_the_address_region
    transport = RegionTransport.new
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    assert_equal "TR", fox.region_for_country("tr")
    assert_equal "EU", fox.region_for_country("DE")

    fox.sign_up(email: "ayse@anka.com.tr", password: "correct horse battery", country: "tr")
    assert_includes transport.hosts, "tr.auth.foxlogin.app/v1/client/sign_up"
    refute_includes transport.hosts, "eu.auth.foxlogin.app/v1/client/sign_up", "never sent to the wrong region"
    assert_equal 1, transport.hosts.count("eu.auth.foxlogin.app/v1/client/app"), "app config is cached"

    fox.verify_sign_up(email: "ayse@anka.com.tr", code: "123456")
    assert_includes transport.hosts, "tr.auth.foxlogin.app/v1/client/sign_up/verify"
    refute_includes transport.hosts, "eu.auth.foxlogin.app/v1/client/locate", "the sign-up host is remembered"
    assert_equal "TR", fox.user["region"]
    fox.refresh
    assert_includes transport.hosts, "tr.auth.foxlogin.app/v1/client/token", "refresh at the session's region"
    fox.sign_out
    assert_includes transport.hosts, "tr.auth.foxlogin.app/v1/client/sign_out"

    fresh = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    fresh.sign_in(email: "ayse@anka.com.tr", password: "correct horse battery")
    assert_includes transport.hosts, "eu.auth.foxlogin.app/v1/client/locate"
    assert_equal "usr_tr_1", fresh.user["id"]

    err = assert_raises(FoxLogin::Error) { fresh.sign_up(email: "not-an-email", password: "x" * 10, country: "DE") }
    assert_equal "invalid_email", err.code
    assert_equal 0, err.status
    assert_equal "email", err.details["field"]
    err = assert_raises(FoxLogin::Error) do
      fresh.sign_up(email: "a@b.co", password: "x" * 10, country: "DE", profile: { "phone" => "0532 123" })
    end
    assert_equal "invalid_field", err.code
    assert_equal "phone", err.details["field"]
  end

  def test_wrong_region_sign_up_is_retried_once_at_the_answered_host
    transport = RegionTransport.new(config: { "regions" => { "hosts" => {}, "countries" => {}, "default" => "EU" } })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    assert_equal({ "status" => "verification_sent" },
                 fox.sign_up(email: "ayse@anka.com.tr", password: "correct horse battery", country: "TR"))
    sign_ups = transport.hosts.select { |h| h.end_with?("/v1/client/sign_up") }
    assert_equal ["eu.auth.foxlogin.app/v1/client/sign_up", "tr.auth.foxlogin.app/v1/client/sign_up"], sign_ups
  end

  def test_region_host_overrides_and_google_code_exchanged_at_fox_region
    transport = Support::MockTransport.new(
      "/v1/client/oauth/token" => { body: { "user" => Support::USER.merge("region" => "TR"), **Support.token_pair(5) } },
      "/v1/client/token" => { body: Support.token_pair(6) }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport,
                               region_hosts: { "tr" => "http://localhost:8082/" })
    fox.exchange_google_code(code: "fx1", region: "tr")
    assert_equal "http://localhost:8082/v1/client/oauth/token", transport.calls[0].url
    fox.refresh
    assert_equal "http://localhost:8082/v1/client/token", transport.calls.last.url
  end

  def test_check_availability_posts_to_the_entry_host
    transport = Support::MockTransport.new(
      "/v1/client/check" => lambda { |call|
        { body: { "field" => call.json_body["field"], "value" => call.json_body["value"], "available" => true } }
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_tr_x", transport: transport)
    result = fox.check_availability(field: "username", value: "ece")
    assert_equal true, result["available"]
    assert_equal "https://tr.auth.foxlogin.app/v1/client/check", transport.calls[0].url
    assert_equal({ "field" => "username", "value" => "ece" }, transport.calls[0].json_body)
  end

  def test_validators
    assert_equal true, FoxLogin.valid_email?("ayse@anka.com.tr")
    assert_equal false, FoxLogin.valid_email?("ayse@anka")
    assert_equal false, FoxLogin.valid_email?("a b@c.de")
    assert_equal false, FoxLogin.valid_email?("a@b..co")
    assert_equal "+905321234567", FoxLogin.normalize_phone("+90 (532) 123-45-67")
    assert_equal false, FoxLogin.valid_phone?("05321234567"), "needs + and the country code"
    assert_equal true, FoxLogin.valid_phone?("+1 415 555 2671")
    assert_equal true, FoxLogin.valid_username?("ece_k")
    assert_equal false, FoxLogin.valid_username?("ec")
    assert_equal false, FoxLogin.valid_username?("a@b")
  end
  def test_two_factor_required_by_the_application_setup_and_enable_with_the_mfa_token_finish_the_sign_in
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "status" => "mfa_setup_required", "mfa_token" => "mfa_s1" } },
      "/v1/client/mfa/totp/setup" => lambda { |call|
        { status: call.json_body["mfa_token"] == "mfa_s1" ? 200 : 401,
          body: { "secret" => "ABC", "otpauth_url" => "otpauth://totp/x" } }
      },
      "/v1/client/mfa/totp/enable" => lambda { |call|
        ok = call.json_body["mfa_token"] == "mfa_s1" && call.json_body["code"] == "123456"
        { body: ok ? { "recovery_codes" => [], "user" => Support::USER, **Support.token_pair(9) } : {} }
      },
      "/v1/client/mfa/totp/disable" => { status: 204 }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport,
                               region_hosts: { "EU" => "https://eu.auth.foxlogin.app" })
    result = fox.sign_in(email: "a@b.com", password: "pw")
    assert_equal({ "status" => "mfa_setup_required", "mfa_token" => "mfa_s1" }, result)
    assert_equal :signed_out, fox.state[:status]

    assert_equal({ "secret" => "ABC", "otpauth_url" => "otpauth://totp/x" }, fox.setup_totp(mfa_token: "mfa_s1"))
    done = fox.enable_totp(code: "123456", mfa_token: "mfa_s1")
    assert_equal [], done["recovery_codes"]
    assert_equal Support::USER["id"], done["user"]["id"]
    assert_equal "at9", fox.get_token

    # Signed in: the same calls use the access token.
    assert_nil fox.disable_totp(code: "654321")
    disable = transport.calls.last
    assert_equal "/v1/client/mfa/totp/disable", disable.path
    assert_equal "Bearer at9", disable.headers["authorization"]
    assert_equal({ "code" => "654321" }, disable.json_body)
  end

  def test_two_factor_calls_need_a_signed_in_user_without_an_mfa_token
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::MockTransport.new)
    err = assert_raises(FoxLogin::Error) { fox.setup_totp }
    assert_equal "signed_out", err.code
  end

  def test_google_profile_required_carries_the_fields_and_complete_google_sign_up_sends_them
    transport = Support::MockTransport.new(
      "/v1/client/oauth/complete" => lambda { |call|
        profile = call.json_body["profile"] || {}
        if profile["username"] == "ada"
          { body: { "user" => Support::USER.merge("profile" => { "username" => "ada" }), **Support.token_pair(5) } }
        else
          { body: {} }
        end
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    r = fox.handle_redirect("https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s", state: "s")
    assert_equal({ "status" => "profile_required", "ticket" => "fxc_2", "fields" => %w[username phone], "country" => "DE" }, r)

    err = assert_raises(FoxLogin::Error) do
      fox.complete_google_sign_up(ticket: "fxc_2", profile: { "username" => "ada", "phone" => "0532" })
    end
    assert_equal "invalid_field", err.code
    assert_empty transport.calls

    s = fox.complete_google_sign_up(ticket: "fxc_2", profile: { "username" => "ada", "phone" => "+905321112233" })
    assert_equal "ada", s["user"]["profile"]["username"]
    complete = transport.calls.select { |c| c.path == "/v1/client/oauth/complete" }.last
    refute complete.json_body.key?("country"), "country is optional"

    # A params Hash works too; no country -> nil.
    r = fox.handle_redirect({ "fox_status" => "profile_required", "fox_ticket" => "fxc_3", "fox_fields" => "username", "state" => "s" }, state: "s")
    assert_equal({ "status" => "profile_required", "ticket" => "fxc_3", "fields" => ["username"], "country" => nil }, r)
  end

  def test_handle_redirect_country_required_errors_state_and_code_exchange
    transport = Support::MockTransport.new(
      "/v1/client/oauth/token" => { body: { "user" => Support::USER.merge("region" => "TR"), **Support.token_pair(4) } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport,
                               region_hosts: { "TR" => "http://localhost:8082" })
    assert_nil fox.handle_redirect("https://a.example/cb?x=1")
    assert_equal({ "status" => "country_required", "ticket" => "fxc_1" },
                 fox.handle_redirect("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_1&state=s", state: "s"))
    err = assert_raises(FoxLogin::Error) { fox.handle_redirect("https://a.example/cb?fox_error=access_denied") }
    assert_equal "access_denied", err.code
    assert_equal false, err.retryable
    err = assert_raises(FoxLogin::Error) do
      fox.handle_redirect("https://a.example/cb?fox_code=fx1&state=other", state: "mine")
    end
    assert_equal "invalid_state", err.code
    assert_empty transport.calls

    r = fox.handle_redirect("https://a.example/cb?fox_code=fx1&fox_region=TR&state=mine", state: "mine")
    assert_equal "signed_in", r["status"]
    assert_equal "http://localhost:8082/v1/client/oauth/token", transport.calls[0].url
    assert_equal({ "code" => "fx1" }, transport.calls[0].json_body)
  end

  def test_check_ip_reads_the_ip_country_decision
    transport = Support::MockTransport.new(
      "/v1/client/ip" => { body: { "country" => "US", "sign_up_allowed" => false, "sign_in_allowed" => true, "ip_check" => true } }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    assert_equal({ "country" => "US", "sign_up_allowed" => false, "sign_in_allowed" => true, "ip_check" => true },
                 fox.check_ip)
    assert_equal "GET", transport.calls[0].method
    assert_equal "https://eu.auth.foxlogin.app/v1/client/ip", transport.calls[0].url
    assert_equal "pk_live_eu_x", transport.calls[0].headers["x-fox-publishable-key"]
  end

  def test_sms_sign_in_locates_by_phone_sends_and_verifies
    transport = Support::MockTransport.new(
      "/v1/client/locate" => lambda { |call|
        { body: call.json_body["phone"] == "+905321234567" ? { "region" => "TR", "host" => "https://tr.auth.foxlogin.app" } : {} }
      },
      "/v1/client/sign_in/sms" => { status: 202, body: { "status" => "code_sent" } },
      "/v1/client/sign_in/sms/verify" => lambda { |call|
        if call.json_body["code"] == "123456"
          { body: { "user" => Support::USER.merge("region" => "TR"), **Support.token_pair(3) } }
        else
          { body: {} }
        end
      }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    err = assert_raises(FoxLogin::Error) { fox.send_sms_code(phone: "0532") }
    assert_equal "invalid_field", err.code
    assert_equal "phone", err.details["field"]
    assert_empty transport.calls

    assert_equal({ "status" => "code_sent" }, fox.send_sms_code(phone: "+90 532 123 45 67"))
    send = transport.calls.find { |c| c.path == "/v1/client/sign_in/sms" }
    assert send.url.start_with?("https://tr.auth.foxlogin.app")
    assert_equal({ "phone" => "+905321234567" }, send.json_body)

    r = fox.sign_in_with_sms(phone: "+905321234567", code: "123456")
    assert_equal "signed_in", r["status"]
    assert_equal "at3", fox.get_token
    verify = transport.calls.find { |c| c.path == "/v1/client/sign_in/sms/verify" }
    assert verify.url.start_with?("https://tr.auth.foxlogin.app")
    assert_equal 1, transport.calls.count { |c| c.path == "/v1/client/locate" }, "the located host is cached"
  end
end
