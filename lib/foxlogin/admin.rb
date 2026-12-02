# frozen_string_literal: true

require "uri"

module FoxLogin
  # Management API client for your backend.
  #
  #   fox = FoxLogin::Admin.new(api_key: ENV.fetch("FOXLOGIN_API_KEY"))
  #   app = fox.applications.create(name: "Anka Market", region: "TR")
  #   user = fox.users.create(app["id"], email: "mehmet@anka.com.tr", country: "TR")
  class Admin
    attr_reader :applications, :users

    def initialize(api_key:, base_url: nil, transport: nil)
      unless api_key.to_s.start_with?("fk_")
        raise FoxLogin::Error.new(status: 0, code: "invalid_api_key", message: "Use a tenant API key (fk_live_...).")
      end

      @key = api_key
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
