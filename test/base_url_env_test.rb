# frozen_string_literal: true

require_relative "test_helper"
require "base64"

# FOXLOGIN_BASE_URL: the deployment root where the discovery document is read.
# Precedence: explicit base_url / discovery_url > FOXLOGIN_BASE_URL > built-in hosts.
class BaseUrlEnvTest < Minitest::Test
  FIXTURE = File.expand_path("fixtures/foxlogin-configuration.json", __dir__)
  REGION = "https://eu-auth-env.foxlogin.app"

  def setup
    FoxLogin::Discovery.clear_shared
    FoxLogin.clear_jwks_cache
    @old_env = ENV.fetch("FOXLOGIN_BASE_URL", nil)
  end

  def teardown
    if @old_env.nil? then ENV.delete("FOXLOGIN_BASE_URL") else ENV["FOXLOGIN_BASE_URL"] = @old_env end
    FoxLogin::Discovery.clear_shared
  end

  # Today's document served from +root+, with the EU region on a host of its own.
  def doc(root)
    d = JSON.parse(File.read(FIXTURE))
    d["issuer"] = root
    d["management_api"] = root
    d["regions"]["EU"]["host"] = REGION
    d["regions"]["EU"]["jwks_uri"] = "#{REGION}/.well-known/jwks.json"
    d["jwks_uris"] = ["#{REGION}/.well-known/jwks.json"]
    d
  end

  def app_config
    { "id" => "app_1", "name" => "A", "region" => "EU", "sign_in" => { "password" => true },
      "providers" => {}, "user_fields" => { "fields" => {}, "custom" => [] } }
  end

  def test_env_base_url_is_trimmed_and_empty_means_unset
    assert_nil FoxLogin::Discovery.env_base_url({})
    assert_nil FoxLogin::Discovery.env_base_url({ "FOXLOGIN_BASE_URL" => "  " })
    assert_equal "https://api-env.foxlogin.app",
                 FoxLogin::Discovery.env_base_url({ "FOXLOGIN_BASE_URL" => " https://api-env.foxlogin.app// " })
  end

  def test_client_reads_the_discovery_document_from_the_env_and_uses_its_region_hosts
    ENV["FOXLOGIN_BASE_URL"] = "https://api-env.foxlogin.app/"
    f = Support::FakeFox.new(doc("https://api-env.foxlogin.app"), { "GET eu-auth-env.foxlogin.app/v1/client/app" => [200, app_config] })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f)
    assert_equal "app_1", fox.get_app_config["id"]
    assert_equal ["api-env.foxlogin.app"], f.doc_hosts
    assert_equal ["eu-auth-env.foxlogin.app/v1/client/app"], f.api
  end

  def test_explicit_discovery_url_wins_over_the_env
    ENV["FOXLOGIN_BASE_URL"] = "https://api-env.foxlogin.app"
    f = Support::FakeFox.new(doc("https://api-other.foxlogin.app"), { "GET eu-auth-env.foxlogin.app/v1/client/app" => [200, app_config] })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f, discovery_url: "https://api-other.foxlogin.app")
    fox.get_app_config
    assert_equal ["api-other.foxlogin.app"], f.doc_hosts
  end

  def test_explicit_base_url_wins_over_the_env_for_admin
    ENV["FOXLOGIN_BASE_URL"] = "https://api-env.foxlogin.app"
    f = Support::FakeFox.new(doc("https://mgmt.foxlogin.app"), { "GET /v1/applications" => [200, { "data" => [] }] })
    FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f, base_url: "https://mgmt.foxlogin.app").applications.list
    assert_equal ["mgmt.foxlogin.app"], f.doc_hosts
    assert_equal ["mgmt.foxlogin.app/v1/applications"], f.api
  end

  def test_admin_uses_the_env_as_base
    ENV["FOXLOGIN_BASE_URL"] = "https://api-env2.foxlogin.app/"
    # The document names another management host; the env base still wins for management calls.
    f = Support::FakeFox.new(doc("https://api.foxlogin.app"), { "GET /v1/applications" => [200, { "data" => [] }] })
    FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f).applications.list
    assert_equal ["api-env2.foxlogin.app"], f.doc_hosts
    assert_equal ["api-env2.foxlogin.app/v1/applications"], f.api
  end

  def test_verify_token_reads_the_document_from_the_env
    ENV["FOXLOGIN_BASE_URL"] = "https://api-env.foxlogin.app"
    signing_key = Ed25519::SigningKey.generate
    jwk = { "kty" => "OKP", "crv" => "Ed25519", "kid" => "env-v1", "alg" => "EdDSA", "use" => "sig",
            "x" => Base64.urlsafe_encode64(signing_key.verify_key.to_bytes, padding: false) }
    f = Support::FakeFox.new(doc("https://api-env.foxlogin.app"),
                             { "GET eu-auth-env.foxlogin.app/.well-known/jwks.json" => [200, { "keys" => [jwk] }] })
    now = Time.now.to_i
    token = JWT.encode({ "iss" => "https://api-env.foxlogin.app", "sub" => "usr_1", "rgn" => "EU", "app" => "app_1",
                         "iat" => now, "exp" => now + 600 }, signing_key, "EdDSA", { kid: "env-v1" })
    assert_equal "usr_1", FoxLogin.verify_token(token, transport: f, multi_app: true)["sub"]
    assert_equal ["api-env.foxlogin.app"], f.doc_hosts
  end

  def test_empty_env_is_ignored
    ENV["FOXLOGIN_BASE_URL"] = "  "
    f = Support::FakeFox.new(JSON.parse(File.read(FIXTURE)), { "GET eu.auth.foxlogin.app/v1/client/app" => [200, app_config] })
    FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f).get_app_config
    assert_equal ["eu.auth.foxlogin.app"], f.doc_hosts
    f2 = Support::FakeFox.new(JSON.parse(File.read(FIXTURE)), { "GET /v1/applications" => [200, { "data" => [] }] })
    FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f2).applications.list
    assert_equal ["api.foxlogin.app"], f2.doc_hosts
  end
end
