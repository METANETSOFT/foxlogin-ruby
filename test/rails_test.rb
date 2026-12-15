# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/web_tokens"

begin
  require "rails"
  require "action_controller/railtie"
  require "rack/test"
  require "foxlogin/rails"
rescue LoadError
  # Rails is not in the default bundle: BUNDLE_GEMFILE=gemfiles/frameworks.gemfile bundle exec rake test
end

if defined?(FoxLogin::Rails::Authentication)
  class FoxRailsTestApp < Rails::Application
    config.eager_load = false
    config.logger = Logger.new(nil)
    config.secret_key_base = "test" * 16
    config.hosts.clear if config.respond_to?(:hosts)
    config.foxlogin.application_id = WebTokens::APP
    config.foxlogin.keys = WebTokens::KEYS
  end
  FoxRailsTestApp.initialize!

  class FoxApplicationController < ActionController::API
    include FoxLogin::Rails::Authentication
  end

  class FoxMeController < FoxApplicationController
    require_fox_auth except: :maybe
    require_fox_auth roles: ["admin"], only: :admin
    optional_fox_auth only: :maybe

    def show = render(json: { id: fox_user["sub"] })
    def admin = render(json: { ok: true, admin: fox_role?("admin") })
    def maybe = render(json: { id: fox_user&.fetch("sub") })
  end

  FoxRailsTestApp.routes.draw do
    get "/me" => "fox_me#show"
    get "/admin" => "fox_me#admin"
    get "/maybe" => "fox_me#maybe"
  end

  class RailsIntegrationTest < Minitest::Test
    include Rack::Test::Methods

    def app = FoxRailsTestApp

    def bearer(token) = header("Authorization", "Bearer #{token}")

    def json = JSON.parse(last_response.body)

    def test_valid_token_attaches_the_user
      bearer(WebTokens.token)
      get "/me"
      assert_equal [200, { "id" => "usr_eu_1" }], [last_response.status, json]
    end

    def test_cookie_is_read_too
      set_cookie "foxlogin_token=#{WebTokens.token}"
      get "/me"
      assert_equal({ "id" => "usr_eu_1" }, json)
    end

    def test_missing_and_invalid_token_is_401
      get "/me"
      assert_equal 401, last_response.status
      assert_equal({ "error" => { "code" => "signed_out", "message" => "Sign in first." } }, json)
      assert_match(/\ABearer/, last_response.headers["www-authenticate"] || last_response.headers["WWW-Authenticate"])
      bearer("a.b.c")
      get "/me"
      assert_equal [401, "invalid_token"], [last_response.status, json["error"]["code"]]
    end

    def test_role_check_is_403
      bearer(WebTokens.token)
      get "/admin"
      assert_equal [403, "forbidden"], [last_response.status, json["error"]["code"]]
      bearer(WebTokens.token({ "role" => ["admin"] }))
      get "/admin"
      assert_equal [200, { "ok" => true, "admin" => true }], [last_response.status, json]
    end

    def test_optional_auth
      get "/maybe"
      assert_equal({ "id" => nil }, json)
      bearer(WebTokens.token)
      get "/maybe"
      assert_equal({ "id" => "usr_eu_1" }, json)
    end
  end
else
  class RailsIntegrationTest < Minitest::Test
    def test_rails_not_installed
      skip "Rails is not installed (BUNDLE_GEMFILE=gemfiles/frameworks.gemfile)"
    end
  end
end
