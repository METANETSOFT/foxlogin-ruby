# frozen_string_literal: true

require_relative "test_helper"
require "open3"
require "rbconfig"

# The frontend / server split: FoxLogin::Frontend is the core, each feature
# is its own file of functions that take the client, FoxLogin::Client has
# everything, FoxLogin::Server is the Management API client.
class SplitTest < Minitest::Test
  EU = "https://eu.auth.foxlogin.app"
  LIB = File.expand_path("../lib", __dir__)
  FEATURE_METHODS = %i[start_passkey_registration google_sign_in_url oauth_sign_in_url send_magic_link
                       sign_in_with_magic_link_code setup_totp
                       send_sms_code hosted_sign_in_url accept_invitation lookup_invitation step_up
                       list_identifiers start_identifier_change].freeze

  # Loads +requires+ in a fresh Ruby and returns what it loaded: paths under lib/, base names otherwise.
  def loaded_by(*requires)
    script = "#{requires.map { |r| "require #{r.dump}" }.join('; ')}; lib = #{LIB.dump}; " \
             'puts $LOADED_FEATURES.map { |f| f.start_with?("#{lib}/") ? f.delete_prefix("#{lib}/") : File.basename(f) }'
    out, status = Open3.capture2e(RbConfig.ruby, "-I", LIB, "-e", script)
    assert status.success?, out
    out.split("\n")
  end

  def test_frontend_core_has_no_feature_methods
    fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_x")
    %i[sign_up start_sign_up sign_in send_sign_in_code verify_mfa start_password_reset get_token refresh
       get_profile sign_out locate check_availability check_ip request get_discovery].each do |m|
      assert_respond_to fox, m
    end
    (FEATURE_METHODS + [:handle_redirect]).each { |m| refute_respond_to fox, m, m }
  end

  def test_client_is_the_frontend_with_every_feature
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x")
    assert_kind_of FoxLogin::Frontend, fox
    (FEATURE_METHODS + %i[handle_redirect handle_magic_link_redirect handle_hosted_redirect]).each do |m|
      assert_respond_to fox, m, m
    end
    assert_equal FoxLogin::Frontend::Social::PROVIDERS, FoxLogin::Client::SOCIAL_PROVIDERS
    assert_equal 43, FoxLogin::Client.create_pkce["verifier"].length
  end

  def test_feature_functions_take_the_core_client_first
    transport = Support::MockTransport.new(
      "/v1/client/locate" => { body: { "region" => "EU", "host" => EU } },
      "/v1/client/sign_in/sms" => { body: { "status" => "code_sent" } }
    )
    fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_x", transport: transport)
    assert_equal({ "status" => "code_sent" }, FoxLogin::Frontend::Sms.send_sms_code(fox, phone: "+90 532 123 45 67"))
    sent = transport.calls.find { |c| c.path == "/v1/client/sign_in/sms" }
    assert_equal({ "phone" => "+905321234567" }, sent.json_body)

    error = assert_raises(FoxLogin::Error) { FoxLogin::Frontend::Passkeys.list_passkeys(fox) }
    assert_equal "signed_out", error.code

    url = FoxLogin::Frontend::Social.oauth_sign_in_url(fox, provider: "github", redirect_uri: "https://a.example/cb")
    assert url.start_with?("#{EU}/v1/oauth/github/start?")
  end

  def test_social_redirect_ignores_magic_links_magic_link_handles_them_client_does_both
    fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_x", transport: Support::MockTransport.new)
    assert_nil FoxLogin::Frontend::Social.handle_redirect(fox, "https://a.example/cb?fox_magic=t&fox_region=EU")
    assert_nil FoxLogin::Frontend::MagicLink.handle_magic_link_redirect(fox, "https://a.example/cb?fox_code=c")

    transport = Support::MockTransport.new(
      "/v1/client/sign_in/magic_link/verify" => { body: { "user" => Support::USER }.merge(Support.token_pair(1)) }
    )
    full = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    assert_equal "signed_in", full.handle_redirect("https://a.example/cb?fox_magic=mlt_1&fox_region=EU")["status"]
    assert_equal({ "token" => "mlt_1" }, transport.calls.last.json_body)
    assert_equal({ "status" => "country_required", "ticket" => "fxc_1" },
                 full.handle_redirect("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_1&state=s", state: "s"))
  end

  def test_server_is_the_admin_client
    assert_same FoxLogin::Server, FoxLogin::Admin
    assert_equal "FoxLogin::Server", FoxLogin::Admin.name
    assert_kind_of FoxLogin::Server, FoxLogin::Admin.new(secret_key: "sk_live_eu_x", base_url: "https://api.test")
  end

  def test_requiring_the_frontend_loads_no_feature_and_no_server_code
    files = loaded_by("foxlogin/frontend")
    assert_includes files, "foxlogin/frontend.rb"
    refute(files.any? { |f| f.start_with?("foxlogin/frontend/") }, files.inspect)
    %w[foxlogin/client.rb foxlogin/admin.rb foxlogin/server.rb foxlogin/jwks_cache.rb ed25519.rb].each do |f|
      refute_includes files, f
    end

    sms_only = loaded_by("foxlogin/frontend/sms")
    assert_includes sms_only, "foxlogin/frontend/sms.rb"
    refute_includes sms_only, "foxlogin/frontend/passkeys.rb"
  end

  def test_requiring_the_server_loads_no_frontend_code
    files = loaded_by("foxlogin/server")
    assert_includes files, "foxlogin/admin.rb"
    refute(files.any? { |f| f.start_with?("foxlogin/frontend") || f == "foxlogin/client.rb" }, files.inspect)
  end
end
