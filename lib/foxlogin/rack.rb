# frozen_string_literal: true

require "json"
require_relative "web_auth"

# foxlogin/rack: a Rack middleware that verifies the Fox Login access token. Not loaded by
# <tt>require "foxlogin"</tt>; it speaks the Rack protocol and needs no gem beyond foxlogin.
# Works with any Rack app (Sinatra, Roda, Hanami, Rails).
#
#   require "foxlogin/rack"
#
#   use FoxLogin::Rack::Middleware, application_id: "app_...", required: true
#   # in the app: env["foxlogin.user"]["sub"]   (FoxLogin::Rack.user(env))
#
#   # Sinatra, per route (middleware without required: true; the user is nil when signed out):
#   get "/api/admin" do
#     halt(*FoxLogin::Rack.refusal(env, roles: ["admin"])) unless FoxLogin::Rack.role?(env, "admin")
#     json id: FoxLogin::Rack.user(env)["sub"]
#   end
#
# The token is read from <tt>Authorization: Bearer ...</tt>, else from the +foxlogin_token+
# cookie. Options are those of FoxLogin.verify_token (+application_id:+, +multi_app:+,
# +keys:+, ...) plus +cookie_name:+, +roles:+ and +role_label:+. With <tt>required: true</tt> a
# request without a valid token is answered 401 <tt>{"error": {"code", "message"}}</tt> (403
# without one of +roles:+); otherwise <tt>env["foxlogin.user"]</tt> is nil and the request goes
# on (<tt>env["foxlogin.error"]</tt> holds the reason).
module FoxLogin
  module Rack
    # The env key of the verified claims (nil when signed out).
    USER_KEY = "foxlogin.user"
    # The env key of the FoxLogin::Error when there is no valid token (or role).
    ERROR_KEY = "foxlogin.error"

    module_function

    # The claims the middleware set for this request, or nil.
    def user(env)
      env[USER_KEY]
    end

    # +true+ when the request's token has one of +roles+ (in <tt>labels["role"]</tt>).
    def role?(env, *roles, label: WebAuth::DEFAULT_ROLE_LABEL)
      claims = env[USER_KEY]
      !claims.nil? && WebAuth.role?(claims, roles.flatten, label)
    end

    # The Rack response <tt>[status, headers, body]</tt> for a FoxLogin::Error.
    def error_response(error)
      [error.status.to_i.positive? ? error.status : 401, WebAuth.error_headers(error), [JSON.generate(WebAuth.error_body(error))]]
    end

    # The 401 (signed out / bad token) or 403 (no role) response for this request, e.g. for
    # Sinatra's +halt+.
    def refusal(env, roles: nil)
      error = env[ERROR_KEY] || (env[USER_KEY] ? WebAuth.forbidden(roles) : WebAuth.signed_out)
      error_response(error)
    end

    # Verifies the request's token: <tt>[claims, nil]</tt> or <tt>[nil, error]</tt>.
    def authenticate(env, **options)
      options = WebAuth.check_options!(options)
      token = WebAuth.token_of(env["HTTP_AUTHORIZATION"], env["HTTP_COOKIE"], options[:cookie_name])
      WebAuth.authenticate(token, options)
    end

    # Sets <tt>env["foxlogin.user"]</tt>; with <tt>required: true</tt> refuses requests without
    # a valid token (or role) instead of calling the app.
    class Middleware
      def initialize(app, required: false, **options)
        @app = app
        @required = required
        @options = WebAuth.check_options!(options)
      end

      def call(env)
        claims, error = Rack.authenticate(env, **@options)
        env[USER_KEY] = claims
        env[ERROR_KEY] = error
        return Rack.error_response(error) if error && @required

        @app.call(env)
      end
    end
  end
end
