# frozen_string_literal: true

require_relative "test_helper"

# Calls after sign-in go to the region the account lives in. Two regions
# answer; the publishable key is an EU key (the entry host is EU) and the
# account lives in TR. A TR access token is not valid at the EU host (each
# region signs with its own key), so EU answers every call made with it
# 401 invalid_token, as the server does.
class AccountRegionTest < Minitest::Test
  KEY = "pk_live_eu_x"
  EU = "eu.auth.foxlogin.app"
  TR = "tr.auth.foxlogin.app"

  # A fake EU + TR network. With +wrong_region+ EU answers 409 wrong_region instead of 401.
  class TwoRegions
    attr_reader :calls

    def initialize(wrong_region: false)
      @wrong_region = wrong_region
      @calls = []
    end

    def signed_in_hosts
      @calls.select { |_, signed| signed }.map(&:first)
    end

    def call(method, url, headers: {}, body: nil)
      uri = URI.parse(url)
      path = uri.path
      # No discovery document (SDK contract 0.11): the built-in hosts and paths. Not recorded.
      return FoxLogin::HttpResponse.new(status: 404, body: nil) if path == FoxLogin::Discovery::PATH

      signed = headers.key?("authorization") || ["/v1/client/token", "/v1/client/sign_out"].include?(path)
      @calls << [uri.host, signed]
      status, answer = respond(method, uri.host, path, signed)
      FoxLogin::HttpResponse.new(status: status, body: answer.nil? ? nil : JSON.generate(answer))
    end

    private

    def respond(method, host, path, signed)
      return [200, { "id" => "app_1", "regions" => { "hosts" => { "EU" => "https://#{EU}", "TR" => "https://#{TR}" },
                                                     "countries" => { "TR" => "TR" }, "default" => "EU" } }] if path == "/v1/client/app"
      return [200, { "region" => "TR", "host" => "https://#{TR}" }] if path == "/v1/client/locate"

      if host == EU && signed
        return [409, { "error" => { "code" => "wrong_region", "message" => "other region",
                                    "details" => { "region" => "TR", "host" => "https://#{TR}" } } }] if @wrong_region

        return [401, { "error" => { "code" => "invalid_token", "message" => "invalid" } }]
      end
      return [500, { "error" => { "code" => "unexpected_host", "message" => "#{path} reached #{host}" } }] unless host == TR

      case "#{method} #{path}"
      when "POST /v1/client/sign_in" then [200, { "status" => "mfa_required", "mfa_token" => "mfa_1", "factors" => ["totp"] }]
      when "POST /v1/client/sign_in/mfa" then [200, { "user" => AccountRegionTest.user }.merge(AccountRegionTest.pair(1))]
      when "GET /v1/client/profile", "PATCH /v1/client/profile" then [200, AccountRegionTest.user]
      when "POST /v1/client/step_up"
        [200, { "session_id" => "ses_tr_1", "access_token" => AccountRegionTest.token(2), "expires_in" => 600,
                "auth_time" => 1, "amr" => ["pwd"], "mfa" => false }]
      when "POST /v1/client/mfa/totp/setup" then [200, { "secret" => "S", "otpauth_url" => "otpauth://x" }]
      when "POST /v1/client/mfa/totp/enable" then [200, { "recovery_codes" => ["r1"] }]
      when "POST /v1/client/mfa/sms/setup", "POST /v1/client/mfa/sms/send" then [202, { "status" => "code_sent" }]
      when "POST /v1/client/passkeys/register/start"
        [200, { "passkey_token" => "pkt_1", "options" => { "publicKey" => {} }, "expires_in" => 300 }]
      when "GET /v1/client/passkeys" then [200, { "data" => [] }]
      when "POST /v1/client/token" then [200, AccountRegionTest.pair(3)]
      when "POST /v1/client/sign_out" then [204, nil]
      else [404, { "error" => { "code" => "not_found", "message" => "#{method} #{path}" } }]
      end
    end
  end

  def self.b64(s)
    [s].pack("m0").tr("+/", "-_").delete("=")
  end

  def self.token(n)
    "#{b64('{"alg":"EdDSA","kid":"tr-v1"}')}.#{b64("{\"sub\":\"usr_tr_1\",\"rgn\":\"TR\",\"n\":#{n}}")}.sig"
  end

  def self.user(region: "TR", id: "usr_tr_1")
    { "id" => id, "region" => region, "email" => "elif@example.com", "email_verified" => true, "country" => "TR",
      "status" => "active", "labels" => {}, "created_at" => "2026-12-02T00:00:00Z" }
  end

  def self.pair(n)
    { "session_id" => "ses_tr_1", "access_token" => token(n), "refresh_token" => "rt#{n}", "token_type" => "Bearer",
      "expires_in" => 600 }
  end

  # A session as an earlier version stored it.
  def stored(host: nil, user: self.class.user, access_token: self.class.token(0))
    data = { "user" => user, "refresh_token" => "rt0", "access_token" => access_token,
             "expires_at" => Time.now.to_f + 600, "session_id" => "ses_tr_1" }
    data["host"] = host if host
    storage = FoxLogin::MemoryStorage.new
    storage.set("foxlogin:#{KEY}", JSON.generate(data))
    storage
  end

  def use_account(fox)
    fox.get_profile
    fox.update_profile(name: "Elif K.")
    fox.step_up(password: "pw")
    fox.setup_totp
    fox.enable_totp(code: "123456")
    fox.setup_sms_mfa(phone: "+905321234567")
    fox.send_sms_mfa_code
    fox.start_passkey_registration
    fox.list_passkeys
    refute_nil fox.refresh, "refresh keeps the session"
    assert_equal :signed_in, fox.state[:status]
    fox.sign_out
  end

  def test_a_tr_account_signed_in_through_the_eu_key_uses_tr_for_every_call_after_sign_in
    net = TwoRegions.new
    fox = FoxLogin::Client.new(publishable_key: KEY, transport: net)
    assert_equal "mfa_required", fox.sign_in(email: "elif@example.com", password: "pw")["status"]
    fox.verify_mfa(mfa_token: "mfa_1", code: "123456")
    assert_equal "https://#{TR}", fox.account_host
    use_account(fox)
    assert_operator net.signed_in_hosts.size, :>=, 11
    assert_equal [TR], net.signed_in_hosts.uniq
  end

  def test_a_stored_tr_session_whose_host_is_the_eu_entry_host_is_used_at_tr
    net = TwoRegions.new
    use_account(FoxLogin::Client.new(publishable_key: KEY, transport: net, storage: stored(host: "https://#{EU}")))
    assert_equal [TR], net.signed_in_hosts.uniq
  end

  def test_without_a_region_on_the_user_the_token_rgn_then_the_usr_id_names_the_region
    [self.class.token(0), "opaque"].each do |access|
      net = TwoRegions.new
      fox = FoxLogin::Client.new(publishable_key: KEY, transport: net,
                                 storage: stored(user: self.class.user(region: ""), access_token: access))
      fox.step_up(password: "pw")
      fox.setup_totp
      assert_equal [TR, TR], net.signed_in_hosts, access
    end
  end

  def test_a_usr_id_with_a_server_number_names_the_region_too
    # User ids name the server that made them (usr_tr1_...); older ids the region only.
    %w[usr_tr1_k3j9ab usr_tr12_k3j9ab usr_tr_k3j9ab].each do |id|
      net = TwoRegions.new
      fox = FoxLogin::Client.new(publishable_key: KEY, transport: net,
                                 storage: stored(user: self.class.user(region: "", id: id), access_token: "opaque"))
      fox.step_up(password: "pw")
      assert_equal [TR], net.signed_in_hosts, id
    end
  end

  def test_a_call_after_sign_in_follows_409_wrong_region_once_and_remembers_the_host
    net = TwoRegions.new(wrong_region: true)
    storage = stored(host: "https://#{EU}", user: self.class.user(region: "", id: "usr_1"), access_token: "opaque")
    fox = FoxLogin::Client.new(publishable_key: KEY, transport: net, storage: storage)
    fox.step_up(password: "pw")
    assert_equal [EU, TR], net.signed_in_hosts
    fox.setup_totp
    assert_equal [EU, TR, TR], net.signed_in_hosts
    assert_equal "https://#{TR}", fox.account_host
    # Remembered across restarts.
    assert_equal "https://#{TR}", FoxLogin::Client.new(publishable_key: KEY, transport: net, storage: storage).account_host

    # Another error is not retried.
    plain = TwoRegions.new
    other = FoxLogin::Client.new(publishable_key: KEY, transport: plain,
                                 storage: stored(host: "https://#{EU}", user: self.class.user(region: "", id: "usr_1"),
                                                 access_token: "opaque"))
    err = assert_raises(FoxLogin::Error) { other.step_up(password: "pw") }
    assert_equal "invalid_token", err.code
    assert_equal [EU], plain.signed_in_hosts
  end

  def test_an_eu_account_with_a_base_url_override_stays_on_that_host
    transport = Support::MockTransport.new("/v1/client/mfa/totp/setup" => { body: { "secret" => "S", "otpauth_url" => "otpauth://x" } })
    fox = FoxLogin::Client.new(publishable_key: KEY, base_url: "http://localhost:8081/", transport: transport,
                               storage: stored(user: self.class.user(region: "EU", id: "usr_eu_1")))
    assert_equal "S", fox.setup_totp["secret"]
    assert_equal ["http://localhost:8081/v1/client/mfa/totp/setup"], transport.calls.map(&:url)
  end
end
