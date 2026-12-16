# frozen_string_literal: true

require "rails/railtie"
require "active_support/concern"
require_relative "web_auth"
require_relative "rack"

# foxlogin/rails: a Railtie (configuration) and a controller concern that verify the Fox Login
# access token. Not loaded by <tt>require "foxlogin"</tt>; in a Gemfile:
#
#   gem "foxlogin", require: ["foxlogin", "foxlogin/rails"]
#
#   # config/application.rb (or an initializer)
#   config.foxlogin.application_id = "app_..."
#
#   class ApplicationController < ActionController::API   # or ::Base
#     include FoxLogin::Rails::Authentication
#   end
#
#   class MeController < ApplicationController
#     require_fox_auth                                   # before_action; only:/except: work
#     require_fox_auth roles: ["admin"], only: :destroy  # 403 without labels["role"] "admin"
#     def show = render(json: { id: fox_user["sub"] })
#   end
#
# The token is read from <tt>Authorization: Bearer ...</tt>, else from the +foxlogin_token+
# cookie. Options are those of FoxLogin.verify_token (+application_id:+, +multi_app:+,
# +keys:+, ...) plus +cookie_name:+, +roles:+ and +role_label:+; each one not given is read from
# <tt>config.foxlogin</tt>. Without a valid token the answer is 401
# <tt>{"error": {"code", "message"}}</tt>; without one of +roles:+ 403. The Rack middleware
# (foxlogin/rack) works in Rails too: <tt>config.middleware.use FoxLogin::Rack::Middleware</tt>.
module FoxLogin
  module Rails
    # Adds <tt>config.foxlogin</tt> (ActiveSupport::OrderedOptions) for the defaults.
    class Railtie < ::Rails::Railtie
      config.foxlogin = ActiveSupport::OrderedOptions.new
    end

    # The options in <tt>config.foxlogin</tt> (an empty hash outside a Rails application).
    def self.config_options
      app = ::Rails.respond_to?(:application) ? ::Rails.application : nil
      configured = app&.config.respond_to?(:foxlogin) ? app.config.foxlogin : nil
      return {} if configured.nil?

      configured.to_h.transform_keys(&:to_sym).slice(*WebAuth::OPTIONS)
    end

    # The controller concern: +require_fox_auth+ / +optional_fox_auth+ (class methods that add a
    # before_action), +fox_user+ and +fox_role?+.
    module Authentication
      extend ActiveSupport::Concern

      class_methods do
        # A before_action that answers 401 without a valid token (403 without one of +roles:+)
        # and sets +fox_user+. Fox Login options and before_action options (+only:+, +except:+,
        # +if:+, +unless:+) may be mixed.
        def require_fox_auth(**options)
          fox_before_action(false, options)
        end

        # A before_action that sets +fox_user+ to the claims, or nil without a valid token.
        def optional_fox_auth(**options)
          fox_before_action(true, options)
        end

        private

        def fox_before_action(optional, options)
          filter = options.slice(:only, :except, :if, :unless, :prepend)
          prepend = filter.delete(:prepend)
          fox = WebAuth.check_options!(options.except(:only, :except, :if, :unless, :prepend))
          callback = ->(controller) { controller.send(:fox_authenticate!, fox, optional) }
          prepend ? prepend_before_action(callback, **filter) : before_action(callback, **filter)
        end
      end

      # The verified claims of this request (nil when signed out or not checked).
      def fox_user
        @fox_user
      end

      # +true+ when the signed-in user's token has one of +roles+ (in <tt>labels["role"]</tt>).
      def fox_role?(*roles, label: WebAuth::DEFAULT_ROLE_LABEL)
        !@fox_user.nil? && WebAuth.role?(@fox_user, roles.flatten, label)
      end

      private

      def fox_authenticate!(options, optional)
        o = FoxLogin::Rails.config_options.merge(options)
        token = WebAuth.token_of(request.authorization, request.headers["Cookie"], o[:cookie_name])
        claims, error = WebAuth.authenticate(token, o)
        @fox_user = claims
        request.env[FoxLogin::Rack::USER_KEY] = claims
        return if error.nil? || optional

        WebAuth.error_headers(error).each { |name, value| response.headers[name] = value unless name == "content-type" }
        render json: WebAuth.error_body(error), status: error.status.to_i.positive? ? error.status : 401
      end
    end
  end
end
