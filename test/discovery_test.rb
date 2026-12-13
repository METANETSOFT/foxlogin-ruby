# frozen_string_literal: true

require_relative "test_helper"
require "base64"

# SDK contract 0.11: hosts and paths come from the discovery document
# (GET /.well-known/foxlogin-configuration, docs/discovery.md).
class DiscoveryTest < Minitest::Test
  FIXTURE = File.expand_path("fixtures/foxlogin-configuration.json", __dir__)

  def setup
    FoxLogin::Discovery.clear_shared
    FoxLogin.clear_jwks_cache
  end

  # A document as the server builds it today, from api/openapi.yaml.
  def today
    JSON.parse(File.read(FIXTURE))
  end

  # Today's document plus a region US that no gem release knows, on a host of its own.
  def with_us_region
    d = today
    jwks = "https://us-east.auth.foxlogin.app/.well-known/jwks.json"
    d["regions"]["US"] = { "host" => "https://us-east.auth.foxlogin.app", "jwks_uri" => jwks, "status" => "active" }
    d["jwks_uris"] << jwks
    d
  end

  def user(region)
    { "id" => "usr_#{region.downcase}_1", "region" => region, "email" => "sam@example.com", "email_verified" => true,
      "name" => "Sam", "country" => "US", "status" => "active", "labels" => {}, "created_at" => "2026-12-11T00:00:00Z",
      "last_sign_in_at" => nil }
  end

  def session(user, n = 1)
    { "user" => user, "session_id" => "ses_1", "access_token" => "at#{n}", "refresh_token" => "rt#{n}",
      "token_type" => "Bearer", "expires_in" => 600 }.compact
  end

  def app_config
    { "id" => "app_1", "name" => "A", "region" => "US", "sign_in" => { "password" => true },
      "providers" => {}, "user_fields" => { "fields" => {}, "custom" => [] } }
  end

  # Sets the discovery clock of a client (or a Discovery); returns later(seconds after now).
  def clock(x)
    d = x.is_a?(FoxLogin::Discovery) ? x : x.instance_variable_get(:@discovery)
    t0 = Time.now.to_i
    now = t0
    d.clock = -> { now }
    ->(seconds) { now = t0 + seconds }
  end

  def code
    yield
    "no error"
  rescue FoxLogin::Error => e
    e.code
  end

  def test_a_new_region_in_the_document_is_used_for_the_accounts_calls
    f = Support::FakeFox.new(with_us_region, {
      "POST eu.auth.foxlogin.app/v1/client/locate" => [200, { "region" => "US", "host" => "https://us-east.auth.foxlogin.app" }],
      "POST us-east.auth.foxlogin.app/v1/client/sign_in" => [200, session(user("US"))],
      "GET us-east.auth.foxlogin.app/v1/client/profile" => [200, user("US")],
      "POST us-east.auth.foxlogin.app/v1/client/token" => [200, session(nil, 2)]
    })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f)
    fox.sign_in(email: "sam@example.com", password: "pw")
    assert_equal "https://us-east.auth.foxlogin.app", fox.account_host
    fox.get_profile
    assert_equal "at2", fox.refresh
    assert_equal %w[eu.auth.foxlogin.app/v1/client/locate us-east.auth.foxlogin.app/v1/client/sign_in
                    us-east.auth.foxlogin.app/v1/client/profile us-east.auth.foxlogin.app/v1/client/token], f.api
    # Read once, from the publishable key's region; every later call used the copy.
    assert_equal ["eu.auth.foxlogin.app"], f.doc_hosts
  end

  def test_a_publishable_key_of_a_region_the_gem_does_not_know
    f = Support::FakeFox.new(with_us_region, { "GET us-east.auth.foxlogin.app/v1/client/app" => [200, app_config] })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_us_x", transport: f, discovery_url: "https://api.foxlogin.app")
    assert_equal "app_1", fox.get_app_config["id"]
    assert_equal ["api.foxlogin.app"], f.doc_hosts
  end

  def test_a_path_moved_in_the_document_is_used_by_typed_methods_and_url_builders
    d = today
    d["operations"]["client.sign_in"] = { "method" => "POST", "path" => "/v2/client/sign_in", "server" => "region" }
    d["operations"]["hosted.sign_in"] = { "method" => "GET", "path" => "/pages/sign-in", "server" => "hosted" }
    d["regions"]["EU"]["host"] = "https://eu2.auth.foxlogin.app"
    f = Support::FakeFox.new(d, {
      "POST /v1/client/locate" => [200, { "region" => "EU", "host" => "https://eu2.auth.foxlogin.app" }],
      "POST eu2.auth.foxlogin.app/v2/client/sign_in" => [200, session(user("EU"))]
    })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f)
    fox.sign_in(email: "a@example.com", password: "pw")
    assert_equal "usr_eu_1", fox.user["id"]
    url = URI.parse(fox.hosted_sign_in_url(redirect_uri: "https://app.example/cb", state: "s", code_challenge: "c"))
    assert_equal "eu2.auth.foxlogin.app/pages/sign-in", "#{url.host}#{url.path}"
  end

  def test_request_reaches_operations_this_gem_has_no_method_for
    d = today
    d["operations"]["client.widgets.get"] = { "method" => "GET", "path" => "/v1/client/widgets/{widget_id}", "server" => "region" }
    d["operations"]["users.notes.add"] = { "method" => "POST", "path" => "/v1/applications/{app_id}/users/{user_id}/notes",
                                           "server" => "management" }
    f = Support::FakeFox.new(d, {
      "POST /v1/client/locate" => [200, { "region" => "EU", "host" => "https://eu.auth.foxlogin.app" }],
      "POST /v1/client/sign_in" => [200, session(user("EU"))],
      "GET eu.auth.foxlogin.app/v1/client/widgets/w%201" =>
        ->(c) { [200, { "id" => "w 1", "auth" => c.headers["authorization"], "q" => c.uri.query }] },
      "POST api.foxlogin.app/v1/applications/app_1/users/usr_eu_1/notes" =>
        ->(c) { [201, { "text" => JSON.parse(c.body)["text"], "auth" => c.headers["authorization"] }] }
    })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f)
    fox.sign_in(email: "a@example.com", password: "pw")
    assert_equal({ "id" => "w 1", "auth" => "Bearer at1", "q" => "expand=all" },
                 fox.request("client.widgets.get", params: { widget_id: "w 1" }, query: { expand: "all" }))

    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f)
    assert_equal({ "text" => "hi", "auth" => "Bearer sk_live_eu_x" },
                 admin.request("users.notes.add", params: { app_id: "app_1", user_id: "usr_eu_1" }, body: { text: "hi" }))
    # The document is public: the secret key is never sent to read it.
    f.docs.each { |c| assert_nil c.headers["authorization"] }
    assert_equal "wrong_server", code { fox.request("users.notes.add", params: { app_id: "a", user_id: "u" }) }
    assert_equal "missing_parameter", code { admin.request("users.notes.add", params: { app_id: "a" }) }
    assert_equal "unknown_operation", code { admin.request("nothing.here") }
    assert_equal "https://eu.auth.foxlogin.app/v1/oauth/github/start", fox.operation_url("oauth.start", params: { provider: "github" })
  end

  def test_typed_management_methods_take_host_and_path_from_the_document
    d = today
    d["management_api"] = "https://mgmt.foxlogin.app"
    d["operations"]["users.get"] = { "method" => "GET", "path" => "/v2/apps/{app_id}/people/{user_id}", "server" => "management" }
    f = Support::FakeFox.new(d, { "GET mgmt.foxlogin.app/v2/apps/app_1/people/usr%2F1" => [200, user("EU")] })
    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f)
    assert_equal "usr_eu_1", admin.users.get("app_1", "usr/1")["id"]
    assert_equal ["api.foxlogin.app"], f.doc_hosts
  end

  def test_discovery_down_without_a_copy_uses_the_built_ins
    f = Support::FakeFox.new(nil, {
      "POST eu.auth.foxlogin.app/v1/client/sign_in" => [200, session(user("EU"))],
      "POST /v1/client/locate" => [404, {}]
    })
    f.doc_status = 503
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f)
    fox.sign_in(email: "a@example.com", password: "pw")
    assert_equal :signed_in, fox.state[:status]
    assert_equal "https://api.foxlogin.app", fox.get_discovery["management_api"]
    # A failed read is not repeated for every call.
    assert_equal 1, f.docs.size

    # A network error (not an HTTP answer) is the same.
    down = Support::FakeFox.new
    down.network_error = true
    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: down)
    assert_equal "not_found", code { admin.users.get("app_1", "u1") }
    assert_equal ["api.foxlogin.app/v1/applications/app_1/users/u1"], down.api
  end

  def test_discovery_down_after_a_good_read_keeps_the_last_copy_also_from_storage
    routes = {
      "POST /v1/client/locate" => [200, { "region" => "US", "host" => "https://us-east.auth.foxlogin.app" }],
      "POST us-east.auth.foxlogin.app/v1/client/sign_in" => [200, session(user("US"))],
      "GET us-east.auth.foxlogin.app/v1/client/profile" => [200, user("US")]
    }
    f = Support::FakeFox.new(with_us_region, routes)
    storage = FoxLogin::MemoryStorage.new
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: f, storage: storage)
    later = clock(fox)
    fox.sign_in(email: "sam@example.com", password: "pw")
    f.doc_status = 503
    later.call(301) # older than max-age: revalidated, which fails
    fox.get_profile
    fox.get_profile
    assert_equal ["us-east.auth.foxlogin.app"] * 3, f.api.drop(1).map { |c| c.split("/").first }
    assert_equal 2, f.docs.size
    assert_equal "https://us-east.auth.foxlogin.app", fox.get_discovery["regions"]["US"]["host"]

    # A new process, Fox Login still down: the copy in storage.
    down = Support::FakeFox.new(nil, routes)
    down.doc_status = 503
    again = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: down, storage: storage)
    assert_equal "https://us-east.auth.foxlogin.app", again.get_discovery["regions"]["US"]["host"]
    assert_equal "https://us-east.auth.foxlogin.app/v1/client/profile", again.operation_url("client.profile.get", region: "US")
  end

  def test_a_document_naming_a_host_outside_foxlogin_app_is_refused
    ["https://eu.auth.foxlogin.app.evil.example", "https://evil.example", "http://eu.auth.foxlogin.app",
     "https://user@eu.auth.foxlogin.app"].each do |evil|
      %w[region management jwks].each do |part|
        d = today
        case part
        when "region" then d["regions"]["EU"]["host"] = evil
        when "management" then d["management_api"] = evil
        when "jwks" then d["jwks_uris"] = ["#{evil}/.well-known/jwks.json"]
        end
        used = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::FakeFox.new(d)).get_discovery
        refute used["regions"].key?("EU"), "#{part} #{evil}"
        assert_equal "https://api.foxlogin.app", used["management_api"]
      end
    end

    # After a good copy, a tampered one is not taken.
    f = Support::FakeFox.new(with_us_region)
    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f, discovery_url: "https://api.foxlogin.app/")
    later = clock(admin)
    assert_equal "https://us-east.auth.foxlogin.app", admin.get_discovery["regions"]["US"]["host"]
    f.doc["regions"]["US"]["host"] = "https://collector.example"
    f.etag = "v2"
    later.call(301)
    assert_equal "https://us-east.auth.foxlogin.app", admin.get_discovery["regions"]["US"]["host"]
    assert_equal 2, f.docs.size
  end

  def test_other_hosts_only_when_allowed_and_http_only_for_localhost
    local = today
    local["management_api"] = "http://localhost:8080"
    local["regions"]["EU"]["host"] = "http://localhost:8081"
    local["regions"]["EU"]["jwks_uri"] = "http://localhost:8081/.well-known/jwks.json"
    local["jwks_uris"] = [local["regions"]["EU"]["jwks_uri"]]
    # Not allowed: refused.
    refute FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::FakeFox.new(local))
                           .get_discovery["regions"].key?("EU")
    # A custom base_url trusts its own host (all ports of it).
    ip = { "country" => "DE", "sign_up_allowed" => true, "sign_in_allowed" => true, "ip_check" => false }
    f = Support::FakeFox.new(local, { "GET localhost:8081/v1/client/ip" => [200, ip] })
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", base_url: "http://localhost:8081", transport: f)
    assert_equal "http://localhost:8081", fox.get_discovery["regions"]["EU"]["host"]
    assert_equal "DE", fox.check_ip["country"]
    assert_equal "http://localhost:8081/.well-known/foxlogin-configuration", f.docs.first.url
    # allowed_hosts: https anywhere listed; http still only on localhost.
    staging = today
    staging["regions"]["EU"]["host"] = "https://eu.auth.staging.example"
    assert_equal "https://eu.auth.staging.example",
                 FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::FakeFox.new(staging),
                                      allowed_hosts: ["eu.auth.staging.example"]).get_discovery["regions"]["EU"]["host"]
    staging["regions"]["EU"]["host"] = "http://eu.auth.staging.example"
    refute FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: Support::FakeFox.new(staging),
                                allowed_hosts: ["eu.auth.staging.example"]).get_discovery["regions"].key?("EU")
    # The host check itself: a look-alike suffix is refused.
    policy = FoxLogin::HostPolicy.new
    assert policy.allows?("https://foxlogin.app")
    refute policy.allows?("https://notfoxlogin.app")
  end

  def test_etag_revalidation_after_max_age_and_304_keeps_the_copy
    f = Support::FakeFox.new(with_us_region, { "GET api.foxlogin.app/v1/applications" => [200, { "data" => [] }] })
    f.cache_control = "public, max-age=60"
    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", transport: f,
                                discovery_url: "https://api.foxlogin.app/.well-known/foxlogin-configuration")
    later = clock(admin)
    admin.applications.list
    later.call(59)
    admin.applications.list
    assert_equal 1, f.docs.size, "fresh for max-age=60"
    later.call(61)
    admin.applications.list
    assert_equal 2, f.docs.size
    assert_nil f.docs[0].headers["if-none-match"]
    assert_equal "\"v1\"", f.docs[1].headers["if-none-match"]
    # 304: the copy stays and is fresh again.
    assert_equal "https://us-east.auth.foxlogin.app", admin.get_discovery["regions"]["US"]["host"]
    later.call(91)
    admin.applications.list
    assert_equal 2, f.docs.size
    # A changed document (new ETag) replaces the copy on the next revalidation.
    f.etag = "v2"
    f.doc = today
    later.call(123)
    refute admin.get_discovery["regions"].key?("US")
  end

  def test_verify_token_uses_the_documents_key_sets_and_issuer
    signing_key = Ed25519::SigningKey.generate
    jwk = { "kty" => "OKP", "crv" => "Ed25519", "kid" => "us-v1", "alg" => "EdDSA", "use" => "sig",
            "x" => Base64.urlsafe_encode64(signing_key.verify_key.to_bytes, padding: false) }
    f = Support::FakeFox.new(today, {
      "GET eu.auth.foxlogin.app/.well-known/jwks.json" => [200, { "keys" => [] }],
      "GET tr.auth.foxlogin.app/.well-known/jwks.json" => [200, { "keys" => [] }],
      "GET us-east.auth.foxlogin.app/.well-known/jwks.json" => [200, { "keys" => [jwk] }]
    })
    now = Time.now.to_i
    sign = lambda do |issuer, kid = "us-v1"|
      JWT.encode({ "iss" => issuer, "sub" => "usr_us_1", "rgn" => "US", "app" => "app_1", "iat" => now, "exp" => now + 600 },
                 signing_key, "EdDSA", { kid: kid })
    end
    token = sign.call("https://id.foxlogin.app")
    later = clock(FoxLogin::Discovery.shared(FoxLogin::Discovery::DEFAULT_BASE_URL, FoxLogin::HostPolicy.new([nil], []), f))
    # Today's document has no US region: the key is unknown.
    assert_equal "invalid_token", code { FoxLogin.verify_token(token, transport: f) }
    # The region is added: an unknown kid reads the document again (once its copy is older than
    # the 30 s cooldown), then its key sets.
    f.doc = with_us_region
    f.doc["issuer"] = "https://id.foxlogin.app"
    f.etag = "v2"
    later.call(31)
    assert_equal "usr_us_1", FoxLogin.verify_token(token, transport: f, multi_app: true)["sub"]
    assert_includes f.api, "us-east.auth.foxlogin.app/.well-known/jwks.json"
    # The issuer is the document's: the default one is now refused, an explicit option wins.
    other = sign.call("https://api.foxlogin.app")
    assert_equal "invalid_token", code { FoxLogin.verify_token(other, transport: f) }
    assert_equal "usr_us_1", FoxLogin.verify_token(other, transport: f, issuer: "https://api.foxlogin.app", multi_app: true)["sub"]
    # An unknown kid within 30 s of the last read does not read the document again.
    reads = f.docs.size
    assert_equal "invalid_token", code { FoxLogin.verify_token(sign.call("https://id.foxlogin.app", "nobody"), transport: f) }
    assert_equal reads, f.docs.size
  end
end
