# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/web_tokens"
require "foxlogin/rack"

# No rack gem needed: the middleware is called with plain env hashes.
class RackMiddlewareTest < Minitest::Test
  APP = ->(env) { [200, { "content-type" => "application/json" }, [JSON.generate("id" => env["foxlogin.user"]&.fetch("sub"))]] }

  def call(env = {}, **options)
    status, headers, body = FoxLogin::Rack::Middleware.new(APP, **WebTokens::OPTIONS, **options).call(env)
    [status, headers, JSON.parse(body.join)]
  end

  def bearer(token) = { "HTTP_AUTHORIZATION" => "Bearer #{token}" }

  def test_valid_token_attaches_the_user
    assert_equal [200, { "id" => "usr_eu_1" }], call(bearer(WebTokens.token), required: true).values_at(0, 2)
    assert_equal({ "id" => "usr_eu_1" }, call({ "HTTP_COOKIE" => "foxlogin_token=#{WebTokens.token}" }, required: true)[2])
  end

  def test_missing_and_invalid_token_is_401
    status, headers, body = call({}, required: true)
    assert_equal 401, status
    assert_equal({ "error" => { "code" => "signed_out", "message" => "Sign in first." } }, body)
    assert_match(/\ABearer/, headers["www-authenticate"])
    status, _, body = call(bearer("a.b.c"), required: true)
    assert_equal [401, "invalid_token"], [status, body["error"]["code"]]
    status, _, body = call(bearer(WebTokens.token({}, app: "app_x", aud: "app_x")), required: true)
    assert_equal [401, "wrong_application"], [status, body["error"]["code"]]
  end

  def test_role_check_is_403
    status, _, body = call(bearer(WebTokens.token), required: true, roles: ["admin"])
    assert_equal [403, "forbidden"], [status, body["error"]["code"]]
    assert_equal 200, call(bearer(WebTokens.token({ "role" => "admin" })), required: true, roles: ["admin"])[0]
  end

  def test_optional_by_default
    assert_equal [200, { "id" => nil }], call({}).values_at(0, 2)
  end

  def test_helpers_for_per_route_checks
    env = bearer(WebTokens.token)
    FoxLogin::Rack::Middleware.new(->(_) { [200, {}, []] }, **WebTokens::OPTIONS).call(env)
    assert_equal "usr_eu_1", FoxLogin::Rack.user(env)["sub"]
    refute FoxLogin::Rack.role?(env, "admin")
    assert_equal 403, FoxLogin::Rack.refusal(env, roles: ["admin"])[0]
    assert_equal 401, FoxLogin::Rack.refusal({})[0]
  end

  def test_unknown_option_is_refused
    assert_raises(ArgumentError) { FoxLogin::Rack::Middleware.new(APP, aplication_id: "x") }
  end
end
