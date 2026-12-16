# frozen_string_literal: true

require "json"
require "uri"

module FoxLogin
  # The host check of the discovery document: +https+ on +foxlogin.app+ or a name under it; or a
  # host the developer trusted (+allowed_hosts:+, the host of a custom +base_url:+ /
  # +discovery_url:+), which may use +http+ only on +localhost+, +127.0.0.1+ and +::1+.
  # @api private
  class HostPolicy
    LOCAL = %w[localhost 127.0.0.1 ::1].freeze

    # +explicit+: URLs whose host names are trusted. +allowed_hosts+: host names, or origins
    # (<tt>"http://localhost:8081"</tt>).
    def initialize(explicit = [], allowed_hosts = [])
      @hostnames = []
      @origins = []
      Array(explicit).each do |url|
        next unless url.is_a?(String) && !url.empty?

        host = HostPolicy.parse(url)&.host
        @hostnames << HostPolicy.bare(host) if host && !host.empty?
      end
      Array(allowed_hosts).each do |entry|
        value = entry.to_s.strip.downcase
        next if value.empty?

        if value.include?("://")
          origin = HostPolicy.origin(value)
          @origins << origin if origin
        else
          @hostnames << HostPolicy.bare(value)
        end
      end
    end

    # A key for sharing a discovery client between equal policies.
    def key
      "#{@hostnames.join(',')}|#{@origins.join(',')}"
    end

    def self.parse(url)
      URI.parse(url)
    rescue URI::Error
      nil
    end

    def self.bare(host)
      host.to_s.downcase.delete_prefix("[").delete_suffix("]")
    end

    def self.origin(url)
      uri = parse(url)
      return nil unless uri.is_a?(URI::Generic) && uri.scheme && uri.host && !uri.host.empty?

      scheme = uri.scheme.downcase
      host = bare(uri.host)
      host = "[#{host}]" if host.include?(":")
      port = uri.port
      port = nil if port == uri.default_port || (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
      "#{scheme}://#{host}#{port ? ":#{port}" : ''}"
    end

    def allows?(url)
      return false unless url.is_a?(String) && !url.empty?

      uri = HostPolicy.parse(url)
      return false unless uri.is_a?(URI::Generic) && uri.scheme && uri.host && uri.userinfo.nil?

      scheme = uri.scheme.downcase
      host = HostPolicy.bare(uri.host)
      return false if host.empty? || host.match?(/[\s@]/)
      return true if scheme == "https" && (host == "foxlogin.app" || host.end_with?(".foxlogin.app"))
      return false unless @hostnames.include?(host) || @origins.include?(HostPolicy.origin(url))
      return true if scheme == "https"

      scheme == "http" && LOCAL.include?(host)
    end
  end

  # The discovery document (SDK contract 0.11): <tt>GET /.well-known/foxlogin-configuration</tt>
  # says which regions exist, their hosts, the key sets, and the method, path and kind of server
  # of every operation. The SDK reads it so that a region or path added later is reached without
  # updating the gem.
  #
  # The document is read on first use and kept in memory (and, for the end-user client, in its
  # session storage) for its +max-age+. After that the call that finds the copy stale revalidates
  # it with +If-None-Match+ (+304+ keeps the copy). A read that fails, or a document that fails
  # the checks, never fails a call: the last good copy is used, and without one the built-in
  # hosts and paths.
  class Discovery
    PATH = "/.well-known/foxlogin-configuration"
    DEFAULT_BASE_URL = "https://api.foxlogin.app"
    # The environment variable that names the deployment's root (e.g. staging), where the
    # document is served. Precedence: explicit +base_url:+ / +discovery_url:+ > this > built-in.
    BASE_URL_ENV = "FOXLOGIN_BASE_URL"

    # +FOXLOGIN_BASE_URL+ from the environment, trimmed and without trailing slashes; +nil+ when
    # unset or empty. It names the deployment root (<tt>https://api-staging.foxlogin.app</tt>).
    def self.env_base_url(env = ENV)
      value = env[BASE_URL_ENV].to_s.strip
      value.empty? ? nil : value.sub(%r{/+\z}, "")
    end
    DEFAULT_MAX_AGE = 300
    # A failed read is not repeated for this long (not in the spec).
    RETRY_AFTER_FAILURE = 60
    FETCH_TIMEOUT = 5

    # The operations this gem wraps, with today's paths.
    BUILTIN_OPERATIONS = {
      "applications.create" => { "method" => "POST", "path" => "/v1/applications", "server" => "management" },
      "applications.get" => { "method" => "GET", "path" => "/v1/applications/{app_id}", "server" => "management" },
      "applications.list" => { "method" => "GET", "path" => "/v1/applications", "server" => "management" },
      "applications.providers.get" => { "method" => "GET", "path" => "/v1/applications/{app_id}/providers/{provider}", "server" => "management" },
      "applications.providers.list" => { "method" => "GET", "path" => "/v1/applications/{app_id}/providers", "server" => "management" },
      "applications.providers.set" => { "method" => "PUT", "path" => "/v1/applications/{app_id}/providers/{provider}", "server" => "management" },
      "applications.tokens.verify" => { "method" => "POST", "path" => "/v1/applications/{app_id}/tokens/verify", "server" => "management" },
      "applications.update" => { "method" => "PATCH", "path" => "/v1/applications/{app_id}", "server" => "management" },
      "client.app" => { "method" => "GET", "path" => "/v1/client/app", "server" => "region" },
      "client.check" => { "method" => "POST", "path" => "/v1/client/check", "server" => "region" },
      "client.hosted.authorize" => { "method" => "POST", "path" => "/v1/client/hosted/authorize", "server" => "region" },
      "client.hosted.token" => { "method" => "POST", "path" => "/v1/client/hosted/token", "server" => "region" },
      "client.invitations.accept" => { "method" => "POST", "path" => "/v1/client/invitations/accept", "server" => "region" },
      "client.invitations.lookup" => { "method" => "POST", "path" => "/v1/client/invitations/lookup", "server" => "region" },
      "client.ip" => { "method" => "GET", "path" => "/v1/client/ip", "server" => "region" },
      "client.locate" => { "method" => "POST", "path" => "/v1/client/locate", "server" => "region" },
      "client.mfa.sms.enable" => { "method" => "POST", "path" => "/v1/client/mfa/sms/enable", "server" => "region" },
      "client.mfa.sms.remove" => { "method" => "POST", "path" => "/v1/client/mfa/sms/remove", "server" => "region" },
      "client.mfa.sms.send" => { "method" => "POST", "path" => "/v1/client/mfa/sms/send", "server" => "region" },
      "client.mfa.sms.setup" => { "method" => "POST", "path" => "/v1/client/mfa/sms/setup", "server" => "region" },
      "client.mfa.totp.disable" => { "method" => "POST", "path" => "/v1/client/mfa/totp/disable", "server" => "region" },
      "client.mfa.totp.enable" => { "method" => "POST", "path" => "/v1/client/mfa/totp/enable", "server" => "region" },
      "client.mfa.totp.setup" => { "method" => "POST", "path" => "/v1/client/mfa/totp/setup", "server" => "region" },
      "client.oauth.complete" => { "method" => "POST", "path" => "/v1/client/oauth/complete", "server" => "region" },
      "client.oauth.link" => { "method" => "POST", "path" => "/v1/client/oauth/link", "server" => "region" },
      "client.oauth.link.start" => { "method" => "POST", "path" => "/v1/client/oauth/link/start", "server" => "region" },
      "client.oauth.token" => { "method" => "POST", "path" => "/v1/client/oauth/token", "server" => "region" },
      "client.passkeys.delete" => { "method" => "DELETE", "path" => "/v1/client/passkeys/{passkey_id}", "server" => "region" },
      "client.passkeys.list" => { "method" => "GET", "path" => "/v1/client/passkeys", "server" => "region" },
      "client.passkeys.register.finish" => { "method" => "POST", "path" => "/v1/client/passkeys/register/finish", "server" => "region" },
      "client.passkeys.register.start" => { "method" => "POST", "path" => "/v1/client/passkeys/register/start", "server" => "region" },
      "client.passkeys.update" => { "method" => "PATCH", "path" => "/v1/client/passkeys/{passkey_id}", "server" => "region" },
      "client.password.change" => { "method" => "POST", "path" => "/v1/client/password", "server" => "region" },
      "client.password_reset" => { "method" => "POST", "path" => "/v1/client/password_reset", "server" => "region" },
      "client.password_reset.confirm" => { "method" => "POST", "path" => "/v1/client/password_reset/confirm", "server" => "region" },
      "client.password_reset.link.check" => { "method" => "POST", "path" => "/v1/client/password_reset/link/check", "server" => "region" },
      "client.password_reset.link.confirm" => { "method" => "POST", "path" => "/v1/client/password_reset/link/confirm", "server" => "region" },
      "client.profile.get" => { "method" => "GET", "path" => "/v1/client/profile", "server" => "region" },
      "client.profile.update" => { "method" => "PATCH", "path" => "/v1/client/profile", "server" => "region" },
      "client.sessions.list" => { "method" => "GET", "path" => "/v1/client/sessions", "server" => "region" },
      "client.sessions.revoke" => { "method" => "DELETE", "path" => "/v1/client/sessions/{session_id}", "server" => "region" },
      "client.sessions.revoke_others" => { "method" => "POST", "path" => "/v1/client/sessions/revoke_others", "server" => "region" },
      "client.sign_in" => { "method" => "POST", "path" => "/v1/client/sign_in", "server" => "region" },
      "client.sign_in.email_code" => { "method" => "POST", "path" => "/v1/client/sign_in/email_code", "server" => "region" },
      "client.sign_in.email_code.verify" => { "method" => "POST", "path" => "/v1/client/sign_in/email_code/verify", "server" => "region" },
      "client.sign_in.magic_link" => { "method" => "POST", "path" => "/v1/client/sign_in/magic_link", "server" => "region" },
      "client.sign_in.magic_link.code" => { "method" => "POST", "path" => "/v1/client/sign_in/magic_link/code", "server" => "region" },
      "client.sign_in.magic_link.verify" => { "method" => "POST", "path" => "/v1/client/sign_in/magic_link/verify", "server" => "region" },
      "client.sign_in.mfa" => { "method" => "POST", "path" => "/v1/client/sign_in/mfa", "server" => "region" },
      "client.sign_in.mfa.passkey" => { "method" => "POST", "path" => "/v1/client/sign_in/mfa/passkey", "server" => "region" },
      "client.sign_in.mfa.passkey.verify" => { "method" => "POST", "path" => "/v1/client/sign_in/mfa/passkey/verify", "server" => "region" },
      "client.sign_in.mfa.sms" => { "method" => "POST", "path" => "/v1/client/sign_in/mfa/sms", "server" => "region" },
      "client.sign_in.passkey" => { "method" => "POST", "path" => "/v1/client/sign_in/passkey", "server" => "region" },
      "client.sign_in.passkey.verify" => { "method" => "POST", "path" => "/v1/client/sign_in/passkey/verify", "server" => "region" },
      "client.sign_in.sms" => { "method" => "POST", "path" => "/v1/client/sign_in/sms", "server" => "region" },
      "client.sign_in.sms.verify" => { "method" => "POST", "path" => "/v1/client/sign_in/sms/verify", "server" => "region" },
      "client.sign_out" => { "method" => "POST", "path" => "/v1/client/sign_out", "server" => "region" },
      "client.sign_up" => { "method" => "POST", "path" => "/v1/client/sign_up", "server" => "region" },
      "client.sign_up.code" => { "method" => "POST", "path" => "/v1/client/sign_up/code", "server" => "region" },
      "client.sign_up.complete" => { "method" => "POST", "path" => "/v1/client/sign_up/complete", "server" => "region" },
      "client.sign_up.start" => { "method" => "POST", "path" => "/v1/client/sign_up/start", "server" => "region" },
      "client.sign_up.verify" => { "method" => "POST", "path" => "/v1/client/sign_up/verify", "server" => "region" },
      "client.step_up" => { "method" => "POST", "path" => "/v1/client/step_up", "server" => "region" },
      "client.token.refresh" => { "method" => "POST", "path" => "/v1/client/token", "server" => "region" },
      "discovery.get" => { "method" => "GET", "path" => "/.well-known/foxlogin-configuration", "server" => "management" },
      "hosted.reset_password" => { "method" => "GET", "path" => "/hosted/reset-password", "server" => "hosted" },
      "hosted.sign_in" => { "method" => "GET", "path" => "/hosted/sign-in", "server" => "hosted" },
      "hosted.sign_out" => { "method" => "GET", "path" => "/hosted/sign-out", "server" => "hosted" },
      "hosted.sign_up" => { "method" => "GET", "path" => "/hosted/sign-up", "server" => "hosted" },
      "invitations.create" => { "method" => "POST", "path" => "/v1/applications/{app_id}/invitations", "server" => "management" },
      "invitations.create_bulk" => { "method" => "POST", "path" => "/v1/applications/{app_id}/invitations/bulk", "server" => "management" },
      "invitations.get" => { "method" => "GET", "path" => "/v1/applications/{app_id}/invitations/{invitation_id}", "server" => "management" },
      "invitations.list" => { "method" => "GET", "path" => "/v1/applications/{app_id}/invitations", "server" => "management" },
      "invitations.resend" => { "method" => "POST", "path" => "/v1/applications/{app_id}/invitations/{invitation_id}/resend", "server" => "management" },
      "invitations.revoke" => { "method" => "POST", "path" => "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", "server" => "management" },
      "keys.jwks" => { "method" => "GET", "path" => "/.well-known/jwks.json", "server" => "management" },
      "oauth.google.start" => { "method" => "GET", "path" => "/v1/oauth/google/start", "server" => "hosted" },
      "oauth.start" => { "method" => "GET", "path" => "/v1/oauth/{provider}/start", "server" => "hosted" },
      "organization.claim_link" => { "method" => "POST", "path" => "/v1/claim-link", "server" => "management" },
      "users.batch" => { "method" => "POST", "path" => "/v1/applications/{app_id}/users/batch", "server" => "management" },
      "users.create" => { "method" => "POST", "path" => "/v1/applications/{app_id}/users", "server" => "management" },
      "users.get" => { "method" => "GET", "path" => "/v1/applications/{app_id}/users/{user_id}", "server" => "management" },
      "users.passkeys.delete" => { "method" => "DELETE", "path" => "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", "server" => "management" },
      "users.passkeys.list" => { "method" => "GET", "path" => "/v1/applications/{app_id}/users/{user_id}/passkeys", "server" => "management" },
      "users.list" => { "method" => "GET", "path" => "/v1/applications/{app_id}/users", "server" => "management" },
      "users.search" => { "method" => "POST", "path" => "/v1/applications/{app_id}/users/search", "server" => "management" },
      "users.update" => { "method" => "PATCH", "path" => "/v1/applications/{app_id}/users/{user_id}", "server" => "management" },
      "users.labels.set" => { "method" => "PUT", "path" => "/v1/applications/{app_id}/users/{user_id}/labels", "server" => "management" },
    }.each_value(&:freeze).freeze

    attr_reader :url

    def initialize(base, policy, transport, store: nil)
      @url = Discovery.url_of(base)
      @policy = policy
      @transport = transport
      @store = store
      @store_key = "foxlogin:discovery:#{@url}"
      @copy = nil
      @failed_at = nil
      @restored = false
      @now = -> { Time.now.to_f }
      @mutex = Mutex.new
    end

    # Keyed by the transport's object_id (never reused in Ruby), the address and the policy.
    @shared = {}
    @shared_mutex = Mutex.new

    class << self
      # One discovery client per transport, address and host policy (memory only), so every
      # verify_token and admin client in a process shares the copy.
      def shared(base, policy, transport)
        @shared_mutex.synchronize do
          @shared["#{transport.object_id}|#{url_of(base)}|#{policy.key}"] ||= new(base, policy, transport)
        end
      end

      # Forgets every shared copy (tests).
      def clear_shared
        @shared_mutex.synchronize { @shared.clear }
      end

      def url_of(base)
        b = base.to_s.sub(%r{/+\z}, "")
        b.end_with?(PATH) ? b : "#{b}#{PATH}"
      end

      # The transport for reading the document when none is injected: 5 second timeouts.
      def default_transport
        @default_transport ||= NetHttpTransport.new(open_timeout: FETCH_TIMEOUT, read_timeout: FETCH_TIMEOUT)
      end

      def builtin_region_host(region)
        "https://#{region.to_s.downcase}.auth.foxlogin.app"
      end

      # Today's hosts and paths. Regions are not listed: any region is
      # <tt>https://<code>.auth.foxlogin.app</tt>.
      def builtin_document
        {
          "version" => 1,
          "issuer" => ISSUER,
          "management_api" => DEFAULT_BASE_URL,
          "callback" => "https://callback.foxlogin.app",
          "default_region" => "EU",
          "regions" => {},
          "jwks_uris" => [DEFAULT_JWKS_URL],
          "operations" => BUILTIN_OPERATIONS
        }
      end

      # The document, normalized, when this gem can use it: version 1, every host passing the
      # host check, the fields it needs present. A malformed operation entry is skipped (the
      # built-in one, if any, is used for it). nil otherwise.
      def check(raw, policy)
        return nil unless raw.is_a?(Hash) && raw["version"] == 1
        return nil unless policy.allows?(raw["management_api"]) && raw["regions"].is_a?(Hash) && raw["operations"].is_a?(Hash)

        regions = {}
        raw["regions"].each do |code, reg|
          return nil unless reg.is_a?(Hash) && policy.allows?(reg["host"])

          entry = { "host" => reg["host"].sub(%r{/+\z}, "") }
          if reg.key?("jwks_uri")
            return nil unless policy.allows?(reg["jwks_uri"])

            entry["jwks_uri"] = reg["jwks_uri"]
          end
          entry["status"] = reg["status"] if reg["status"].is_a?(String)
          regions[code.to_s.upcase] = entry
        end
        jwks = raw.fetch("jwks_uris", [])
        return nil unless jwks.is_a?(Array) && jwks.all? { |u| policy.allows?(u) }

        operations = {}
        raw["operations"].each do |name, op|
          next unless op.is_a?(Hash) && op["method"].is_a?(String) && op["path"].is_a?(String) &&
                      op["path"].start_with?("/") && op["server"].is_a?(String)

          entry = { "method" => op["method"].upcase, "path" => op["path"], "server" => op["server"] }
          entry["also"] = op["also"].grep(String) if op["also"].is_a?(Array)
          operations[name.to_s] = entry
        end
        issuer = raw["issuer"]
        doc = {
          "version" => 1,
          "issuer" => issuer.is_a?(String) && !issuer.empty? ? issuer : ISSUER,
          "management_api" => raw["management_api"].sub(%r{/+\z}, ""),
          "regions" => regions,
          "jwks_uris" => jwks,
          "operations" => operations
        }
        doc["callback"] = raw["callback"] if raw["callback"].is_a?(String)
        doc["default_region"] = raw["default_region"].upcase if raw["default_region"].is_a?(String)
        doc
      end

      def max_age_of(cache_control)
        m = /(?:\A|,)\s*max-age\s*=\s*"?(\d+)"?/i.match(cache_control.to_s)
        m ? m[1].to_i : DEFAULT_MAX_AGE
      end

      # An operation: from the document, else the built-in table. Raises +unknown_operation+.
      def operation(doc, name)
        op = doc["operations"][name.to_s] || BUILTIN_OPERATIONS[name.to_s]
        return op if op

        raise FoxLogin::Error.new(status: 0, code: "unknown_operation",
                                  message: "The discovery document has no operation \"#{name}\".")
      end

      # The path with +{name}+ placeholders filled in from +params+ (URL-encoded) and +query+
      # appended. Raises +missing_parameter+.
      def fill_path(op, params = {}, query = {})
        params = (params || {}).transform_keys(&:to_s)
        path = op["path"].gsub(/\{([^}]+)\}/) do
          name = Regexp.last_match(1)
          value = params[name]
          if value.nil? || value.to_s.empty?
            raise FoxLogin::Error.new(status: 0, code: "missing_parameter",
                                      message: "The operation needs the path parameter \"#{name}\".",
                                      details: { "field" => name })
          end
          URI.encode_www_form_component(value.to_s).gsub("+", "%20")
        end
        query = (query || {}).reject { |_, v| v.nil? }.to_h { |k, v| [k.to_s, v.to_s] }
        query.empty? ? path : "#{path}?#{URI.encode_www_form(query)}"
      end

      # Where a typed method's call goes: the built-in operation its method and path are,
      # looked up in the document (method, and path re-filled with the same, already encoded,
      # values; query kept). A path that is no built-in operation is sent as it is.
      # Returns [method, path].
      def resolve(doc, method, path)
        bare, query = path.split("?", 2)
        reverse.each do |m, regex, name|
          next unless m == method.to_s.upcase

          values = regex.match(bare)
          next unless values

          op = operation(doc, name)
          missing = false
          filled = op["path"].gsub(/\{([^}]+)\}/) do
            key = Regexp.last_match(1)
            if values.names.include?(key)
              values[key]
            else
              missing = true
              ""
            end
          end
          # The document's path needs a value the built-in one does not carry.
          return [method, path] if missing

          return [op["method"], query ? "#{filled}?#{query}" : filled]
        end
        [method, path]
      end

      # A URL made with a built-in path, with the document's method and path. Returns [method, url].
      def relocate(doc, method, url)
        m = %r{\A([a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]+)(.*)\z}.match(url)
        return [method, url] unless m

        new_method, path = resolve(doc, method, m[2].empty? ? "/" : m[2])
        [new_method, "#{m[1]}#{path}"]
      end

      private

      def reverse
        @reverse ||= BUILTIN_OPERATIONS.map do |name, op|
          pattern = Regexp.escape(op["path"]).gsub(/\\\{([^}]+?)\\\}/) { "(?<#{Regexp.last_match(1)}>[^/]+)" }
          [op["method"], Regexp.new("\\A#{pattern}\\z"), name, op["path"].count("{")]
        end.sort_by.with_index { |e, i| [e[3], i] }.map { |e| e.first(3) }.freeze
      end
    end

    # Replaces the clock (seconds, a Float or Integer). For tests.
    def clock=(callable)
      @now = callable
    end

    # The document without reading it: the last good copy, else the built-ins.
    def current
      @mutex.synchronize { @copy ? @copy["doc"] : Discovery.builtin_document }
    end

    # The document to use now: read first when there is no copy, revalidated when the copy is
    # older than its +max-age+. Never raises.
    def get
      @mutex.synchronize do
        restore
        if @copy.nil?
          refresh_locked if may_retry?
        elsif @now.call - @copy["fetched_at"] >= @copy["max_age"] && may_retry?
          refresh_locked
        end
        @copy ? @copy["doc"] : Discovery.builtin_document
      end
    end

    # Reads the document again unless the copy is younger than +seconds+. Never raises.
    def refresh_if_older(seconds)
      @mutex.synchronize do
        restore
        refresh_locked if (@copy.nil? || @now.call - @copy["fetched_at"] >= seconds) && may_retry?
      end
    end

    # Reads (or revalidates) the document now. Never raises.
    def refresh
      @mutex.synchronize { refresh_locked }
    end

    private

    def may_retry?
      @failed_at.nil? || @now.call - @failed_at >= RETRY_AFTER_FAILURE
    end

    def restore
      return if @restored

      @restored = true
      return if @store.nil? || @copy

      kept = JSON.parse(@store.get(@store_key).to_s)
      return unless kept.is_a?(Hash) && kept["fetched_at"].is_a?(Numeric) && kept["max_age"].is_a?(Integer)

      doc = Discovery.check(kept["doc"], @policy)
      return unless doc

      etag = kept["etag"].is_a?(String) ? kept["etag"] : nil
      @copy = { "doc" => doc, "etag" => etag, "fetched_at" => kept["fetched_at"], "max_age" => kept["max_age"] }
    rescue StandardError
      nil
    end

    def refresh_locked
      headers = { "accept" => "application/json" }
      headers["if-none-match"] = @copy["etag"] if @copy && @copy["etag"]
      begin
        response = @transport.call("GET", @url, headers: headers, body: nil)
      rescue StandardError
        @failed_at = @now.call
        return
      end
      max_age = Discovery.max_age_of(response.header("cache-control"))
      if response.status == 304 && @copy
        @copy = @copy.merge("fetched_at" => @now.call, "max_age" => max_age)
      else
        doc = response.status == 200 ? Discovery.check(parse(response.body), @policy) : nil
        unless doc
          @failed_at = @now.call
          return
        end
        etag = response.header("etag")
        @copy = { "doc" => doc, "etag" => etag.is_a?(String) && !etag.empty? ? etag : nil,
                  "fetched_at" => @now.call, "max_age" => max_age }
      end
      @failed_at = nil
      persist
    end

    def parse(body)
      JSON.parse(body.to_s)
    rescue JSON::ParserError
      nil
    end

    def persist
      @store&.set(@store_key, JSON.generate(@copy))
    rescue StandardError
      nil # A broken store is not a reason to fail.
    end
  end
end
