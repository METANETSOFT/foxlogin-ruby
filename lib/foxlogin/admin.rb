# frozen_string_literal: true

require "uri"

require_relative "version"
require_relative "constants"
require_relative "errors"
require_relative "http"
require_relative "discovery"

module FoxLogin
  # Management API client for your backend (server only, never in a browser
  # or app): <tt>require "foxlogin/server"</tt>. FoxLogin::Admin is the same
  # class under its earlier name.
  #
  # Pass a secret key (+sk_live_…+) for one application, or an organization API key
  # (+fk_live_…+) for all applications. +secret_key:+ and +api_key:+ are the same option;
  # +secret_key:+ wins when both are given. Creating applications needs an organization key.
  #
  #   fox = FoxLogin::Server.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
  #   user = fox.users.create("app_...", email: "mehmet@anka.com.tr", country: "TR")
  #
  #   org = FoxLogin::Server.new(api_key: ENV.fetch("FOXLOGIN_API_KEY")) # fk_live_...
  #   app = org.applications.create(name: "Anka Market", region: "TR")
  #   app["token_alg"] # "EdDSA" or "ML-DSA-44": pass it to FoxLogin.verify_token(algorithm:)
  class Server
    attr_reader :applications, :users, :invitations, :providers, :tokens, :organization, :links

    # @raise [FoxLogin::Error] code +invalid_api_key+ when the key starts with neither +sk_+ nor +fk_+
    #
    # Hosts and paths come from the discovery document (FoxLogin::Discovery). +base_url:+ pins the
    # Management API host (and reads the document there), +discovery_url:+ reads it elsewhere,
    # +allowed_hosts:+ lets it name hosts outside foxlogin.app. Without +base_url:+ and
    # +discovery_url:+ the +FOXLOGIN_BASE_URL+ environment variable is the base.
    def initialize(api_key: nil, secret_key: nil, base_url: nil, transport: nil, discovery_url: nil, allowed_hosts: nil)
      key = secret_key.nil? ? api_key : secret_key
      unless key.to_s.start_with?("sk_", "fk_")
        raise FoxLogin::Error.new(
          status: 0,
          code: "invalid_api_key",
          message: "Use a secret key (sk_live_…) or an organization API key (fk_live_…)."
        )
      end

      @key = key
      # Explicit base_url wins; then FOXLOGIN_BASE_URL (unless discovery_url is given).
      base = base_url.to_s.strip.empty? ? nil : base_url.to_s
      base ||= Discovery.env_base_url if discovery_url.to_s.strip.empty?
      @base = base&.sub(%r{/+\z}, "")
      @transport = transport || NetHttpTransport.new
      @discovery = Discovery.shared(discovery_url || @base || Discovery::DEFAULT_BASE_URL,
                                    HostPolicy.new([@base, discovery_url], allowed_hosts || []),
                                    transport || Discovery.default_transport)
      @applications = Applications.new(self)
      @users = Users.new(self)
      @invitations = Invitations.new(self)
      @providers = Providers.new(self)
      @tokens = Tokens.new(self)
      @organization = Organization.new(self)
      @links = Links.new(self)
    end

    # @api private
    def self.app_path(app_id, rest = "")
      "/applications/#{URI.encode_www_form_component(app_id)}#{rest}"
    end

    # @api private
    def call(method, path, body = Http::NO_BODY)
      doc = @discovery.get
      method, full = Discovery.resolve(doc, method, "/v1#{path}")
      Http.request(@transport, method, "#{host(doc)}#{full}",
                   headers: { "authorization" => "Bearer #{@key}" }, json_body: body)
    end

    # The discovery document in use (see Client#get_discovery).
    def get_discovery
      @discovery.get
    end

    # Sends any Management API operation of the discovery document by its name (+operationId+
    # in the API reference), also one newer than this gem, with the key as Bearer. +{name}+
    # placeholders of its path come from +params+ (URL-encoded); +query+ is added and +body+
    # sent as JSON. An end-user operation raises +wrong_server+.
    #
    #   admin.request("users.sessions.revoke_all", params: { app_id: "app_...", user_id: "usr_..." })
    def request(operation, params: {}, query: {}, body: Http::NO_BODY)
      doc = @discovery.get
      op = Discovery.operation(doc, operation)
      unless op["server"] == "management"
        raise FoxLogin::Error.new(status: 0, code: "wrong_server",
                                  message: "\"#{operation}\" is not a Management API operation (server \"#{op['server']}\").",
                                  details: { "server" => op["server"] })
      end
      Http.request(@transport, op["method"], "#{host(doc)}#{Discovery.fill_path(op, params, query)}",
                   headers: { "authorization" => "Bearer #{@key}" }, json_body: body.nil? ? Http::NO_BODY : body)
    end

    private

    def host(doc)
      @base || doc["management_api"]
    end

    public

    class Applications
      def initialize(admin)
        @admin = admin
      end

      # Creates an application (organization key only). +token_alg+ is the algorithm its
      # session tokens are signed with: "EdDSA" (the default) or "ML-DSA-44"; sent only when given.
      def create(name:, region:, sector: nil, user_countries: nil, country_restriction: nil, token_alg: nil)
        body = {
          name: name,
          region: region,
          sector: sector,
          user_countries: user_countries || [],
          country_restriction: country_restriction
        }
        body[:token_alg] = token_alg if token_alg
        @admin.call("POST", "/applications", body)
      end

      # Changes an application's settings (<tt>PATCH /v1/applications/{app_id}</tt>); only
      # what you pass is sent. +sign_in: { username: true }+ lets users sign in with their
      # username as well as their email; it needs the +username+ user field on
      # (+400 username_field_off+ otherwise).
      #
      #   admin.applications.update("app_...", sign_in: { username: true })
      #
      # Every setting the API accepts goes under its API name, among them the security
      # settings (objects are merged key by key):
      # +password:+ (+min_length+, +require_digit+, +require_mixed_case+, +require_symbol+,
      # +leaked_check+), +lockout:+ (+enabled+, +max_attempts+, +window_minutes+,
      # +lock_minutes+), +session:+ (+lifetime_minutes+, +idle_timeout_minutes+; +nil+ turns the
      # idle timeout off), +block_disposable_email:+, +allowed_origins:+ (browser origins that may
      # use the publishable key, at most 20; replaces the list, +[]+ allows every origin), +mfa:+,
      # +identifiers:+, +sign_up:+, +password_reset:+, +captcha:+, +passkeys:+,
      # +country_restriction:+, +sms:+ and +hosted:+.
      #
      #   admin.applications.update("app_...", lockout: { enabled: true, max_attempts: 5 },
      #                             block_disposable_email: true, allowed_origins: ["https://shop.example"])
      def update(app_id, **fields)
        @admin.call("PATCH", Server.app_path(app_id), fields)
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

      # Creates a user with at least one identifier: +email:+, +phone:+ (international format)
      # and/or +username:+ (+missing_identifier+, status 0, nothing sent, without any).
      # Owner-set values start unverified unless +email_verified:+ / +phone_verified:+ is true.
      # +labels+ is a Hash; each value is a String or an Array of Strings
      # (<tt>{ "store" => "kadikoy", "roles" => %w[owner staff] }</tt>). Only what you pass is
      # sent (+labels+ always, +{}+ by default).
      #
      #   admin.users.create("app_...", phone: "+905321234567", country: "TR", phone_verified: true)
      def create(app_id, country:, email: nil, phone: nil, username: nil, name: nil, labels: nil, password: nil,
                 email_verified: nil, phone_verified: nil, profile: nil)
        if [email, phone, username].all? { |v| v.nil? || v.to_s.strip.empty? }
          raise FoxLogin::Error.new(status: 0, code: "missing_identifier",
                                    message: "Give at least one of email, phone or username.",
                                    details: { "identifiers" => %w[email phone username] })
        end

        body = { country: country, labels: labels || {} }
        { email: email, phone: phone, username: username, name: name, password: password, profile: profile,
          email_verified: email_verified, phone_verified: phone_verified }.each do |key, value|
          body[key] = value unless value.nil?
        end
        @admin.call("POST", "/applications/#{URI.encode_www_form_component(app_id)}/users", body)
      end

      # Changes a user's name or profile values (<tt>PATCH …/users/{user_id}</tt>); only what
      # you pass is sent, +nil+ removes a value. Email, phone and username are not changed here
      # (+409 identifier_change_required+): use #add_identifier, #update_identifier and
      # #delete_identifier, which change them directly (no codes, no second factor).
      #
      #   admin.users.update("app_...", "usr_tr_...", name: "Ayşe", profile: { "plan" => "pro" })
      def update(app_id, user_id, **fields)
        @admin.call("PATCH", user_path(app_id, user_id), fields)
      end

      # Users of the application from every region, filtered by the query parameters of
      # <tt>GET …/users</tt> (+q+, +email+, +status+, +label+, +region+, +country+, +mfa+,
      # +email_verified+, +phone_verified+, +active_since+, +created_since+, +sort+, +count+,
      # +limit+, +cursor+). Returns {"data", "has_more", "next_cursor", "partial",
      # "regions_unavailable"}.
      #
      #   admin.users.list("app_...", email_verified: false) # who has not verified their email
      #   admin.users.list("app_...", phone_verified: false, limit: 100)
      def list(app_id, **filters)
        query = filters.reject { |_, v| v.nil? || v.to_s.empty? }.flat_map do |k, v|
          Array(v).map { |item| [k.to_s, item.to_s] }
        end
        path = Server.app_path(app_id, "/users")
        path += "?#{URI.encode_www_form(query)}" unless query.empty?
        @admin.call("GET", path)
      end

      # Finds users with a +filter+ (<tt>POST …/users/search</tt>): every condition must match,
      # alternatives go in +any+; <tt>{ "email_verified" => false }</tt> and
      # <tt>{ "phone_verified" => false }</tt> find unverified users. +options+ are +fields+,
      # +sort+, +limit+, +cursor+.
      def search(app_id, filter: {}, **options)
        @admin.call("POST", Server.app_path(app_id, "/users/search"), { filter: filter }.merge(options))
      end

      # Replaces all of the user's labels (<tt>PUT …/users/{user_id}/labels</tt>; +{}+ removes
      # them) and returns them. Users cannot pick labels themselves: show the choices in your
      # app and call this from your backend.
      #
      #   admin.users.set_labels("app_...", "usr_tr_...", { "plan" => "pro", "roles" => %w[owner] })
      def set_labels(app_id, user_id, labels)
        @admin.call("PUT", user_path(app_id, user_id, "/labels"), labels || {})
      end

      # The user's sign-in identifiers: {"data" => [{"id", "kind", "value", "verified",
      # "verified_at", "primary", "source", "state"}]} (as the server answers).
      def identifiers(app_id, user_id)
        @admin.call("GET", user_path(app_id, user_id, "/identifiers"))
      end

      # Adds an identifier (+kind+ "email", "phone" or "username"). It starts unverified
      # (source +owner+) and the user's channels are told. Extra +fields+ (e.g. +primary+) are
      # sent as given. A Support-role key may get +202+
      # {"status" => "approval_requested", "request"} instead: an owner or admin approves it.
      def add_identifier(app_id, user_id, kind:, value:, **fields)
        @admin.call("POST", user_path(app_id, user_id, "/identifiers"), { kind: kind, value: value }.merge(fields))
      end

      # Changes an identifier (+value+, +primary+...; only what you pass). May answer
      # {"status" => "approval_requested", "request"} like #add_identifier.
      def update_identifier(app_id, user_id, identifier_id, **fields)
        @admin.call("PATCH", identifier_path(app_id, user_id, identifier_id), fields)
      end

      # Deletes an identifier: nil, or {"status" => "approval_requested", "request"}.
      # +409 last_identifier+ / +required_identifier+ when it may not go.
      def delete_identifier(app_id, user_id, identifier_id)
        @admin.call("DELETE", identifier_path(app_id, user_id, identifier_id))
      end

      # Unfreezes the identifiers of a user a dispute froze (+423 identifiers_frozen+ before).
      def unfreeze(app_id, user_id)
        @admin.call("POST", user_path(app_id, user_id, "/unfreeze"))
      end

      def get(app_id, user_id)
        @admin.call(
          "GET",
          "/applications/#{URI.encode_www_form_component(app_id)}/users/#{URI.encode_www_form_component(user_id)}"
        )
      end

      # Several users at once (up to 100 ids, across regions). Returns
      # {"data" => [users], "not_found" => [ids no region has],
      # "regions_unavailable" => [regions that could not be asked],
      # "partial" => true when one was missing}.
      def batch(app_id, ids)
        @admin.call("POST", Server.app_path(app_id, "/users/batch"), { ids: Array(ids) })
      end

      # A user's passkeys: {"data" => [{"id", "name", "backed_up", "created_at", "last_used_at"}]}.
      def passkeys(app_id, user_id)
        @admin.call("GET", Server.app_path(app_id, "/users/#{URI.encode_www_form_component(user_id)}/passkeys"))
      end

      def user_path(app_id, user_id, rest = "")
        Server.app_path(app_id, "/users/#{URI.encode_www_form_component(user_id)}#{rest}")
      end
      private :user_path

      def identifier_path(app_id, user_id, identifier_id)
        user_path(app_id, user_id, "/identifiers/#{URI.encode_www_form_component(identifier_id)}")
      end
      private :identifier_path

      # Removes one of a user's passkeys.
      def delete_passkey(app_id, user_id, passkey_id)
        @admin.call(
          "DELETE",
          Server.app_path(app_id, "/users/#{URI.encode_www_form_component(user_id)}/passkeys/" \
                                 "#{URI.encode_www_form_component(passkey_id)}")
        )
        nil
      end
    end

    # Invitations: Fox Login emails a link (+fit_...+ token) to your page,
    # where Client#accept_invitation creates the account.
    class Invitations
      def initialize(admin)
        @admin = admin
      end

      # Invites one person. +409 invitation_exists+ or +email_exists+ when the
      # address is already invited or has an account. Each value of +labels+ is a
      # String or an Array of Strings.
      def create(app_id, email:, country:, name: nil, profile: nil, labels: nil, redirect_url: nil,
                 expires_in_days: nil, inviter_name: nil)
        body = { email: email, country: country }
        body[:name] = name if name
        body[:profile] = profile if profile
        body.merge!(options(labels, redirect_url, expires_in_days, inviter_name))
        @admin.call("POST", Server.app_path(app_id, "/invitations"), body)
      end

      # Invites many people with the same country and options. Returns
      # {"data" => [{"email", "status", "invitation", "error"}], "created", "failed"}.
      def bulk(app_id, emails:, country:, labels: nil, redirect_url: nil, expires_in_days: nil, inviter_name: nil)
        body = { emails: Array(emails), country: country }.merge(options(labels, redirect_url, expires_in_days, inviter_name))
        @admin.call("POST", Server.app_path(app_id, "/invitations/bulk"), body)
      end

      # Invitations, newest first, filtered by +status+ ("pending", "accepted",
      # "revoked", "expired") and +email+. Returns {"data", "next_cursor",
      # "partial", "regions_unavailable", "counts"}; pass "next_cursor" as
      # +cursor+ for the next page.
      def list(app_id, status: nil, email: nil, limit: nil, cursor: nil)
        query = { "status" => status, "email" => email, "limit" => limit, "cursor" => cursor }
                .reject { |_, v| v.nil? || v.to_s.empty? }
                .transform_values(&:to_s)
        path = Server.app_path(app_id, "/invitations")
        path += "?#{URI.encode_www_form(query)}" unless query.empty?
        @admin.call("GET", path)
      end

      def get(app_id, invitation_id)
        @admin.call("GET", Server.app_path(app_id, "/invitations/#{URI.encode_www_form_component(invitation_id)}"))
      end

      # Revokes a pending invitation: its link stops working.
      def revoke(app_id, invitation_id)
        @admin.call("POST", Server.app_path(app_id, "/invitations/#{URI.encode_www_form_component(invitation_id)}/revoke"))
      end

      # Emails a pending invitation again.
      def resend(app_id, invitation_id)
        @admin.call("POST", Server.app_path(app_id, "/invitations/#{URI.encode_www_form_component(invitation_id)}/resend"))
      end

      private

      def options(labels, redirect_url, expires_in_days, inviter_name)
        out = {}
        out[:labels] = labels if labels
        out[:redirect_url] = redirect_url if redirect_url
        out[:expires_in_days] = expires_in_days if expires_in_days
        out[:inviter_name] = inviter_name if inviter_name
        out
      end
    end

    # Checks a session token on Fox Login's side. Server only: never call it from a browser or
    # an app (a request carrying +Origin+ or +Sec-Fetch-Site+ is refused with
    # +403 secret_key_in_browser+). A fallback for a platform that cannot check an algorithm
    # itself; FoxLogin.verify_token (local, no request) stays the default. Like local
    # verification it does not check whether the session was revoked.
    class Tokens
      def initialize(admin)
        @admin = admin
      end

      # Returns {"valid" => true, "alg", "claims"}; an invalid token raises FoxLogin::Error
      # (status 401). Needs the +users:read+ scope.
      #
      #   result = admin.tokens.verify("app_...", bearer_token)
      #   result["claims"]["sub"] # => "usr_eu_..."
      #
      # A token of a sign-in that still has requirements (+req+ claim) is not a signed-in user:
      # Fox Login answers +403 requirements_pending+, and an answer whose claims still carry
      # +req+ raises the same.
      def verify(app_id, token)
        result = @admin.call("POST", Server.app_path(app_id, "/tokens/verify"), { token: token })
        req = result.is_a?(Hash) && result["claims"].is_a?(Hash) ? Array(result["claims"]["req"]) : []
        req = req.reject { |r| r.nil? || r.to_s.empty? }.map(&:to_s)
        unless req.empty?
          raise FoxLogin::Error.new(status: 403, code: "requirements_pending",
                                    message: "This sign-in still has requirements to meet; the token is not a signed-in user.",
                                    details: { "requirements" => req })
        end
        result
      end
    end

    # Links Fox Login sent (magic links, password reset, verification, invitations, dispute
    # links) are bound to their user and address: once either changes the link is stale.
    class Links
      def initialize(admin)
        @admin = admin
      end

      # Checks a link token on your backend (secret key only) before acting on it:
      # {"valid" => true, "user_id", "identifier"}, or FoxLogin::Error +link_stale+ (410) when
      # the user or the address changed or the user is gone. +expect_email:+ /
      # +expect_user_id:+ also require that address / user.
      #
      #   admin.links.verify(token, expect_user_id: "usr_tr_...")
      def verify(token, expect_email: nil, expect_user_id: nil)
        body = { token: token }
        body[:expect_email] = expect_email unless expect_email.nil?
        body[:expect_user_id] = expect_user_id unless expect_user_id.nil?
        @admin.call("POST", "/links/verify", body)
      end
    end

    # The organization of the key (organization API key only).
    class Organization
      def initialize(admin)
        @admin = admin
      end

      # For an organization an AI agent opened over MCP: a link a person opens to take it
      # over. Returns {"claim_url"}; +409 already_claimed+, +404 not_agent_account+.
      def claim_link
        @admin.call("POST", "/claim-link")
      end
    end

    # Social sign-in providers of an application ("google", "microsoft",
    # "github", "apple"). Secrets are never returned: "secret_set" says
    # whether one is stored.
    class Providers
      CREDENTIAL_KEYS = %w[client_id client_secret services_id team_id key_id private_key].freeze

      def initialize(admin)
        @admin = admin
      end

      # {"data" => [providers]}.
      def list(app_id)
        @admin.call("GET", Server.app_path(app_id, "/providers"))
      end

      def get(app_id, provider)
        @admin.call("GET", Server.app_path(app_id, "/providers/#{URI.encode_www_form_component(provider)}"))
      end

      # Turns a provider on or off and sets its +mode+ ("platform": Fox Login's
      # own app, Google only; "custom": the application's own client) and
      # +credentials+ (+client_id+, +client_secret+; for Apple +services_id+,
      # +team_id+, +key_id+, +private_key+). Only what you pass is sent. Read
      # secrets from the environment, e.g. <tt>ENV.fetch("GITHUB_CLIENT_SECRET")</tt>.
      def update(app_id, provider, enabled: nil, mode: nil, credentials: nil)
        body = {}
        body[:enabled] = enabled unless enabled.nil?
        body[:mode] = mode if mode
        if credentials
          body[:credentials] = credentials.transform_keys(&:to_s).slice(*CREDENTIAL_KEYS).transform_values(&:to_s)
        end
        @admin.call("PUT", Server.app_path(app_id, "/providers/#{URI.encode_www_form_component(provider)}"), body)
      end
    end
  end

  # The Management API client under its earlier name: the same class as FoxLogin::Server.
  Admin = Server
end
