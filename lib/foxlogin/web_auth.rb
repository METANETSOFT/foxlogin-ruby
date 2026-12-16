# frozen_string_literal: true

require_relative "server"

module FoxLogin
  # Internal: reading and verifying the access token of an incoming request, shared by the
  # framework integrations (foxlogin/rack, foxlogin/rails). Standard library and
  # foxlogin/server only: no web framework is loaded here.
  module WebAuth
    # The cookie the integrations read the access token from by default.
    DEFAULT_COOKIE = "foxlogin_token"
    # The label the +roles:+ option is compared with by default.
    DEFAULT_ROLE_LABEL = "role"
    # The keyword arguments of FoxLogin.verify_token an integration passes on.
    VERIFY_OPTIONS = %i[application_id multi_app keys jwks_url transport algorithm issuer discovery_url allowed_hosts].freeze
    # The options of the integrations themselves.
    OPTIONS = (VERIFY_OPTIONS + %i[cookie_name roles role_label]).freeze

    BEARER = /\ABearer[ \t]+([A-Za-z0-9._~+\/-]+=*)[ \t]*\z/i

    module_function

    # The token of <tt>Authorization: Bearer <token></tt>, or nil.
    def bearer_of(header)
      BEARER.match(header.to_s)&.[](1)
    end

    # The value of one cookie of a +Cookie+ header, or nil.
    def cookie_of(header, name)
      return nil if header.nil? || header.empty?

      header.split(";").each do |part|
        key, sep, value = part.partition("=")
        next if sep.empty? || key.strip != name

        v = value.strip
        v = v[1..-2] if v.length >= 2 && v.start_with?('"') && v.end_with?('"')
        # Percent-decoded like JS decodeURIComponent ("+" stays "+").
        v = v.b.gsub(/%[0-9A-Fa-f]{2}/) { |m| m[1, 2].hex.chr }.force_encoding(Encoding::UTF_8)
        return v.empty? || !v.valid_encoding? ? nil : v
      end
      nil
    end

    # The access token of a request: the +Authorization+ header first, then the cookie
    # (+cookie_name+, default +foxlogin_token+; +false+ reads the header only).
    def token_of(authorization, cookie, cookie_name = nil)
      token = bearer_of(authorization)
      return token if token
      return nil if cookie_name == false

      cookie_of(cookie, cookie_name.is_a?(String) ? cookie_name : DEFAULT_COOKIE)
    end

    # Refuses unknown option names early (a typo would otherwise fail every request).
    def check_options!(options)
      unknown = options.keys.map(&:to_sym) - OPTIONS
      raise ArgumentError, "Unknown Fox Login option(s): #{unknown.join(", ")}." unless unknown.empty?

      options.transform_keys(&:to_sym)
    end

    # +true+ when the token's <tt>labels[label]</tt> (a string or a list of strings) holds at
    # least one of +roles+. Labels are set by your backend (Management API +set_labels+).
    def role?(claims, roles, label = DEFAULT_ROLE_LABEL)
      wanted = Array(roles).map(&:to_s)
      labels = claims.is_a?(Hash) ? claims["labels"] : nil
      return false if wanted.empty? || !labels.is_a?(Hash)

      have = Array(labels[label.to_s]).grep(String)
      wanted.any? { |r| have.include?(r) }
    end

    def signed_out
      FoxLogin::Error.new(status: 401, code: "signed_out", message: "Sign in first.")
    end

    def forbidden(roles)
      FoxLogin::Error.new(status: 403, code: "forbidden", message: "You do not have the role this needs.",
                          details: { "roles" => Array(roles).map(&:to_s) })
    end

    # <tt>[claims, nil]</tt>, or <tt>[nil, error]</tt> to answer with: 401 for a missing or bad
    # token, 403 for a sign-in with pending requirements or without one of <tt>options[:roles]</tt>.
    def authenticate(token, options)
      return [nil, signed_out] if token.nil? || token.empty?

      verify = options.slice(*VERIFY_OPTIONS).compact
      begin
        claims = FoxLogin.verify_token(token, **verify)
      rescue FoxLogin::Error => e
        return [nil, e]
      rescue StandardError
        return [nil, FoxLogin::Error.new(status: 401, code: "invalid_token", message: "Invalid token.")]
      end
      roles = Array(options[:roles]).map(&:to_s)
      return [nil, forbidden(roles)] if !roles.empty? && !role?(claims, roles, options[:role_label] || DEFAULT_ROLE_LABEL)

      [claims, nil]
    end

    # The JSON body of an error answer, in the shape of Fox Login's own errors.
    def error_body(error)
      { "error" => { "code" => error.code, "message" => error.message } }
    end

    def error_headers(error)
      headers = { "content-type" => "application/json", "cache-control" => "no-store" }
      headers["www-authenticate"] = 'Bearer realm="foxlogin"' if error.status == 401
      headers
    end
  end
end
