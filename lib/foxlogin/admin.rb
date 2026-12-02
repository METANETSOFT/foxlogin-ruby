# frozen_string_literal: true

require "uri"

module FoxLogin
  # Management API client for your backend.
  #
  # Pass a secret key (+sk_live_…+) for one application, or an organization API key
  # (+fk_live_…+) for all applications. +secret_key:+ and +api_key:+ are the same option;
  # +secret_key:+ wins when both are given. Creating applications needs an organization key.
  #
  #   fox = FoxLogin::Admin.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
  #   user = fox.users.create("app_...", email: "mehmet@anka.com.tr", country: "TR")
  #
  #   org = FoxLogin::Admin.new(api_key: ENV.fetch("FOXLOGIN_API_KEY")) # fk_live_...
  #   app = org.applications.create(name: "Anka Market", region: "TR")
  class Admin
    attr_reader :applications, :users

    # @raise [FoxLogin::Error] code +invalid_api_key+ when the key starts with neither +sk_+ nor +fk_+
    def initialize(api_key: nil, secret_key: nil, base_url: nil, transport: nil)
      key = secret_key.nil? ? api_key : secret_key
      unless key.to_s.start_with?("sk_", "fk_")
        raise FoxLogin::Error.new(
          status: 0,
          code: "invalid_api_key",
          message: "Use a secret key (sk_live_…) or an organization API key (fk_live_…)."
        )
      end

      @key = key
      @base = (base_url || ISSUER).sub(%r{/\z}, "")
      @transport = transport || NetHttpTransport.new
      @applications = Applications.new(self)
      @users = Users.new(self)
    end

    # @api private
    def call(method, path, body = Http::NO_BODY)
      Http.request(
        @transport,
        method,
        "#{@base}/v1#{path}",
        headers: { "authorization" => "Bearer #{@key}" },
        json_body: body
      )
    end

    class Applications
      def initialize(admin)
        @admin = admin
      end

      def create(name:, region:, sector: nil, user_countries: nil, country_restriction: nil)
        @admin.call(
          "POST",
          "/applications",
          {
            name: name,
            region: region,
            sector: sector,
            user_countries: user_countries || [],
            country_restriction: country_restriction
          }
        )
      end

      def list
        @admin.call("GET", "/applications")
      end

      def get(app_id)
        @admin.call("GET", "/applications/#{URI.encode_www_form_component(app_id)}")
      end
    end

    class Users
      def initialize(admin)
        @admin = admin
      end

      def create(app_id, email:, country:, name: nil, labels: nil, password: nil, email_verified: false)
        @admin.call(
          "POST",
          "/applications/#{URI.encode_www_form_component(app_id)}/users",
          {
            email: email,
            country: country,
            name: name,
            labels: labels || {},
            password: password,
            email_verified: email_verified
          }
        )
      end

      def get(app_id, user_id)
        @admin.call(
          "GET",
          "/applications/#{URI.encode_www_form_component(app_id)}/users/#{URI.encode_www_form_component(user_id)}"
        )
      end
    end
  end
end
