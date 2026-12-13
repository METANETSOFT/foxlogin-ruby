# frozen_string_literal: true

require "json"
require "time"
require "uri"

require_relative "version"
require_relative "constants"
require_relative "errors"
require_relative "region"
require_relative "validate"
require_relative "http"
require_relative "storage"
require_relative "discovery"

module FoxLogin
  # The frontend core (publishable key): sign-up (one call or in steps),
  # password and email-code sign-in, password reset, the second sign-in step
  # with a code (#verify_mfa), tokens and refresh, profile, the user's own
  # sessions (#request), sign-out, locate / availability / IP checks and the
  # discovery document. One instance per application.
  #
  #   require "foxlogin/frontend"
  #
  #   fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_...")
  #   fox.sign_up(email: email, password: password, country: "TR")
  #   fox.verify_sign_up(email: email, code: code)
  #   token = fox.get_token # send to your backend as "Bearer <token>"
  #
  # Every other feature is its own file of functions that take the client
  # first; it is loaded only when required:
  #
  #   require "foxlogin/frontend/social"      # FoxLogin::Frontend::Social
  #   require "foxlogin/frontend/magic_link"  # FoxLogin::Frontend::MagicLink
  #   require "foxlogin/frontend/passkeys"    # FoxLogin::Frontend::Passkeys
  #   require "foxlogin/frontend/mfa"         # FoxLogin::Frontend::Mfa
  #   require "foxlogin/frontend/sms"         # FoxLogin::Frontend::Sms
  #   require "foxlogin/frontend/hosted"      # FoxLogin::Frontend::Hosted
  #   require "foxlogin/frontend/invitations" # FoxLogin::Frontend::Invitations
  #
  # FoxLogin::Client is this class with every feature as a method.
  #
  # Users are stored in their country's region. The client sends each call
  # to the right region host: sign-up to the country's region, sign-in and
  # codes to the region that has the address (asked via
  # <tt>/v1/client/locate</tt>), every call after sign-in to the region the
  # account lives in (#account_host).
  class Frontend
    # +host+ is a host a region named for this account with 409
    # +wrong_region+ (+host_region+ is set then). Without +host_region+ it is
    # the host the sign-in went to, kept by older versions and not used: calls
    # after sign-in go to the host of the account's region.
    # +session_id+ is nil for sessions stored before 0.10.0.
    Stored = Struct.new(:user, :refresh_token, :access_token, :expires_at, :host, :session_id, :host_region)

    # Unset marker for optional keyword arguments where +nil+ means "remove".
    UNSET = Object.new.freeze
    private_constant :UNSET

    # The entry region host (from the publishable key, or +base_url:+).
    attr_reader :base_url

    # +base_url+ overrides the entry region host and +region_hosts+ the host
    # of each region, e.g. <tt>{"EU" => "http://localhost:8081", "TR" =>
    # "http://localhost:8082"}</tt> (tests, self-hosting).
    #
    # Hosts and paths come from the discovery document (#get_discovery), read
    # from +discovery_url+, else +base_url+, else the +FOXLOGIN_BASE_URL+
    # environment variable (the deployment root), else the publishable key's region
    # host. +allowed_hosts+ (<tt>["auth.example.com", "http://localhost:8081"]</tt>)
    # lets it name hosts outside foxlogin.app.
    def initialize(publishable_key:, base_url: nil, storage: nil, transport: nil, region_hosts: nil,
                   discovery_url: nil, allowed_hosts: nil)
      @key = publishable_key
      @explicit_base = base_url.nil? || base_url.to_s.empty? ? nil : base_url.to_s.sub(%r{/+\z}, "")
      @base_url = @explicit_base || Discovery.builtin_region_host(FoxLogin.region_from_publishable_key(publishable_key))
      @host_overrides = (region_hosts || {}).each_with_object({}) do |(region, host), h|
        h[region.to_s.upcase] = host.to_s.sub(%r{/\z}, "")
      end
      # The region of the publishable key ("EU" for pk_live_eu_...).
      @entry_region = publishable_key.to_s[/\Apk_(?:live|test)_([a-z]{2})_/, 1].to_s.upcase
      @config = nil
      @email_hosts = {}
      @mfa_hosts = {}
      @storage = storage || MemoryStorage.new
      @transport = transport || NetHttpTransport.new
      # FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
      # then come from the document (it is not the entry region host). Explicit options win.
      env = base_url.to_s.strip.empty? && discovery_url.to_s.strip.empty? ? Discovery.env_base_url : nil
      @discovery = Discovery.new(discovery_url || env || @base_url,
                                 HostPolicy.new([base_url, discovery_url, env], allowed_hosts || []),
                                 transport || Discovery.default_transport, store: @storage)
      @storage_key = "foxlogin:#{publishable_key[0, 24]}"

      @mutex = Mutex.new
      @refresh_cv = ConditionVariable.new
      @refreshing = false
      @refresh_result = nil
      @refresh_error = nil
      @listeners = []
      @session = nil

      raw = @storage.get(@storage_key)
      if raw
        begin
          @session = load_session(raw)
        rescue StandardError
          @storage.remove(@storage_key)
        end
      end
    end

    # {status: :signed_in, user: user} or {status: :signed_out}.
    def state
      session = @mutex.synchronize { @session }
      session ? { status: :signed_in, user: session.user } : { status: :signed_out }
    end

    # The signed-in user, or nil.
    def user
      @mutex.synchronize { @session&.user }
    end

    # Called on sign-in, refresh and sign-out. Returns the listener, which
    # can be passed to #off_change.
    def on_change(listener = nil, &block)
      listener ||= block
      @mutex.synchronize { @listeners << listener }
      listener
    end

    def off_change(listener)
      @mutex.synchronize { @listeners.delete(listener) }
    end

    # The application's public configuration (GET /v1/client/app): name,
    # region, which sign-in methods are on ("sign_in"; <tt>"username" => true</tt> when users
    # may sign in with their username, see #username_sign_in?), the providers and
    # the user fields the sign-up form should show ("user_fields", each
    # with mode "off" / "optional" / "required") and "regions" (hosts per
    # region and the country -> region map). Returns the parsed Hash. The
    # answer is cached; a failed fetch is not.
    def get_app_config
      cached = @mutex.synchronize { @config }
      return cached if cached

      config = http("GET", "#{entry_host}/v1/client/app", headers: { "x-fox-publishable-key" => @key })
      @mutex.synchronize { @config ||= config }
    end

    # Which region a country's users are stored in, e.g. "TR" or "EU" (from
    # the application's map; without one TR -> "TR", every other country ->
    # "EU").
    #
    #   fox.region_for_country("tr") # => "TR"
    #   fox.region_for_country("DE") # => "EU"
    def region_for_country(country)
      regions = app_regions
      c = country.to_s.strip.upcase
      countries = regions["countries"].is_a?(Hash) ? regions["countries"] : {}
      region = countries[c] || regions["default"]
      region.is_a?(String) && !region.empty? ? region : (c == "TR" ? "TR" : "EU")
    end

    # Is this username or phone number valid and still free in the
    # application (all regions)? +field+ is "username" or "phone". Use it
    # while the user types in a sign-up or profile form. Email addresses
    # can't be checked (that would reveal which addresses have accounts).
    # Returns {"field" => ..., "value" => normalised value, "available" => true/false}.
    def check_availability(field:, value:)
      post("/v1/client/check", { field: field.to_s, value: value })
    end

    # Always resolves to {"status" => "verification_sent"}, even when the
    # address already has an account. +profile+ holds the values of the
    # application's user fields (see #get_app_config). The request goes to
    # the region of +country+. A malformed email raises FoxLogin::Error
    # +invalid_email+, a malformed profile phone +invalid_field+ (status 0,
    # nothing sent).
    def sign_up(email:, password:, country:, name: nil, profile: nil)
      unless FoxLogin.valid_email?(email)
        raise FoxLogin::Error.new(status: 0, code: "invalid_email", message: "Enter a valid email address.",
                                  details: { "field" => "email" })
      end
      phone = profile_phone(profile)
      raise invalid_phone_error if phone.is_a?(String) && !phone.strip.empty? && FoxLogin.normalize_phone(phone).nil?

      body = { email: email, password: password, country: country }
      body[:name] = name if name
      body[:profile] = profile if profile
      # The user is stored in their country's region: send the sign-up there.
      host = host_of(region_for_country(country))
      begin
        post("/v1/client/sign_up", body, host)
      rescue FoxLogin::Error => e
        raise unless e.code == "wrong_region" && e.details["host"].is_a?(String)

        host = @host_overrides[e.details["region"].to_s.upcase] || e.details["host"].sub(%r{/\z}, "")
        post("/v1/client/sign_up", body, host)
      end
      @mutex.synchronize { @email_hosts[email_key(email)] = host }
      { "status" => "verification_sent" }
    end

    def verify_sign_up(email:, code:)
      complete_sign_in("/v1/client/sign_up/verify", { email: email, code: code }, host_for_email(email))
    end

    # Signs in with a password. Pass +identifier:+ (the email, or the username where the
    # application's <tt>sign_in.username</tt> is on; sent as +identifier+) or +email:+ (sent as
    # +email+, as before). A wrong or unknown username answers like a wrong password
    # (+401 invalid_credentials+). Returns {"status" => "signed_in", "user"} or
    # "mfa_required" / "mfa_setup_required" with an +mfa_token+.
    #
    #   fox.sign_in(identifier: "ece", password: password)
    #   fox.sign_in(email: "ece@anka.com.tr", password: password)
    def sign_in(password:, email: nil, identifier: nil)
      if email.nil? == identifier.nil?
        raise FoxLogin::Error.new(status: 0, code: "invalid_field", message: "Give the email or an identifier, not both.",
                                  details: { "field" => "identifier" })
      end
      return complete_sign_in("/v1/client/sign_in", { email: email, password: password }, host_for_email(email)) if email

      complete_sign_in("/v1/client/sign_in", { identifier: identifier, password: password }, host_for_identifier(identifier))
    end

    # The region of the user with this email, phone number or username (pass exactly one):
    # {"region" => "TR", "host" => "https://tr.auth.foxlogin.app"}. Fox Login answers without
    # telling whether the user exists. The sign-in methods locate by themselves; this is for
    # apps that want the region first.
    def locate(email: nil, phone: nil, username: nil)
      given = { email: email, phone: phone, username: username }.compact
      unless given.size == 1
        raise FoxLogin::Error.new(status: 0, code: "invalid_field", message: "Give one of email, phone or username.",
                                  details: { "field" => "username" })
      end

      post("/v1/client/locate", given)
    end

    # Is username sign-in on (<tt>sign_in.username</tt> of #get_app_config)? false when the
    # configuration cannot be read.
    def username_sign_in?
      config = get_app_config
      config.is_a?(Hash) && config["sign_in"].is_a?(Hash) && config["sign_in"]["username"] == true
    rescue FoxLogin::Error
      false
    end

    # Second step when a sign-in-shaped call returned mfa_required: a TOTP,
    # recovery or SMS code. +factor+ names it ("totp", "recovery", or "sms"
    # after #send_mfa_sms_code); left out, the server decides. Sent to the
    # region that issued +mfa_token+. Stores the session.
    def verify_mfa(mfa_token:, code:, factor: nil)
      host = @mutex.synchronize { @mfa_hosts[mfa_token] } || entry_host
      body = { mfa_token: mfa_token, code: code }
      body[:factor] = factor if factor && !factor.to_s.empty?
      session = post("/v1/client/sign_in/mfa", body, host)
      @mutex.synchronize { @mfa_hosts.delete(mfa_token) }
      save(session["user"], session, host)
      session["user"]
    end

    # Emails a sign-in code. Always resolves to {"status" => "code_sent"}.
    def send_sign_in_code(email:)
      post("/v1/client/sign_in/email_code", { email: email }, host_for_email(email))
    end

    # Signs in with the emailed code (passwordless).
    def sign_in_with_code(email:, code:)
      complete_sign_in("/v1/client/sign_in/email_code/verify", { email: email, code: code }, host_for_email(email))
    end

    # Emails a password reset. When the application resets by link
    # (<tt>get_app_config["password_reset"]["method"] == "link"</tt>), the
    # email links to +redirect_url+ (one of the application's redirect URLs)
    # with a +prt_...+ token: read it there and call
    # #confirm_password_reset_link. Resolves to {"status" => "code_sent"} (or
    # "link_sent").
    def start_password_reset(email:, redirect_url: nil)
      body = { email: email }
      body[:redirect_url] = redirect_url if redirect_url && !redirect_url.empty?
      status_of(post("/v1/client/password_reset", body, host_for_email(email)), "code_sent")
    end

    # Sets the new password with the emailed code, ends all other sessions
    # and signs in.
    def confirm_password_reset(email:, code:, password:)
      complete_sign_in("/v1/client/password_reset/confirm", { email: email, code: code, password: password },
                       host_for_email(email))
    end

    # The visitor's IP country and whether the application lets them sign up
    # / sign in from there (dashboard: Login settings > General > only listed
    # countries + IP check). Use it to explain before the form; the server
    # enforces it anyway (+ip_country_not_allowed+, 403). Returns
    # {"country" => "US" or nil, "sign_up_allowed" => bool,
    # "sign_in_allowed" => bool, "ip_check" => bool}.
    def check_ip
      r = http("GET", "#{entry_host}/v1/client/ip", headers: { "x-fox-publishable-key" => @key })
      r = {} unless r.is_a?(Hash)
      {
        "country" => r["country"],
        "sign_up_allowed" => r["sign_up_allowed"],
        "sign_in_allowed" => r["sign_in_allowed"],
        "ip_check" => r["ip_check"]
      }
    end

    # A valid access token, refreshed first when it expires within 60
    # seconds; nil when signed out. Concurrent calls share one refresh
    # (refresh tokens rotate, so two parallel refreshes would end the
    # session).
    def get_token
      session = @mutex.synchronize { @session }
      return nil unless session
      return session.access_token if session.expires_at - Time.now.to_f > 60

      refresh
    end

    # Forces a refresh. Signs out on an invalid refresh token. Only one
    # refresh runs at a time; other callers block and share its result.
    def refresh
      owner = false
      @mutex.synchronize do
        if @refreshing
          @refresh_cv.wait(@mutex) while @refreshing
        else
          @refreshing = true
          owner = true
        end
      end

      unless owner
        error, result = @mutex.synchronize { [@refresh_error, @refresh_result] }
        raise error if error

        return result
      end

      begin
        result = do_refresh
        @mutex.synchronize do
          @refresh_result = result
          @refresh_error = nil
        end
        result
      rescue StandardError => e
        @mutex.synchronize do
          @refresh_error = e
          @refresh_result = nil
        end
        raise
      ensure
        @mutex.synchronize do
          @refreshing = false
          @refresh_cv.broadcast
        end
      end
    end

    # The signed-in user, fresh from the server, with their profile. Raises
    # FoxLogin::Error +signed_out+ (401) when nobody is signed in.
    def get_profile
      token = get_token
      raise signed_out_error unless token

      user = at_account_host("GET", "/v1/client/profile", token)
      update_stored_user(user)
      user
    end

    # The signed-in user changes their own details: +name+ and the
    # application's user fields marked "user can edit" (+profile+). +nil+ (or
    # "") removes a value unless the field is required; leave an argument out
    # to keep it. Errors: +field_not_editable+, +missing_field+,
    # +invalid_field+ (400), +field_taken+ (409); <tt>details["field"]</tt>
    # names the field. Returns the updated user.
    #
    #   fox.update_profile(name: "Ece", profile: { "username" => "ece" })
    def update_profile(name: UNSET, profile: UNSET)
      token = get_token
      raise signed_out_error unless token

      body = {}
      body[:name] = name unless UNSET.equal?(name)
      body[:profile] = profile unless UNSET.equal?(profile)
      user = at_account_host("PATCH", "/v1/client/profile", token, body)
      update_stored_user(user)
      user
    end

    # Ends the session on the server and locally.
    def sign_out
      session = @mutex.synchronize { @session }
      host = session_host
      clear
      return unless session

      begin
        post("/v1/client/sign_out", { refresh_token: session.refresh_token }, host)
      rescue FoxLogin::Error
        # already signed out locally; the server session expires on its own
      end
    end

    # ---- Sign-up in steps (SDK contract 0.10) ----

    # Sign-up in steps, step 1: emails a code to the address. Always resolves
    # to {"status" => "verification_sent"}, also when the address already has
    # an account. Goes to the region of +country+ (following one
    # +wrong_region+ answer). A malformed email raises +invalid_email+
    # (status 0, nothing sent).
    def start_sign_up(email:, country:)
      unless FoxLogin.valid_email?(email)
        raise FoxLogin::Error.new(status: 0, code: "invalid_email", message: "Enter a valid email address.",
                                  details: { "field" => "email" })
      end

      body = { email: email, country: country }
      host = host_of(region_for_country(country))
      begin
        result = post("/v1/client/sign_up/start", body, host)
      rescue FoxLogin::Error => e
        host = wrong_region_host(e) || raise
        result = post("/v1/client/sign_up/start", body, host)
      end
      @mutex.synchronize { @email_hosts[email_key(email)] = host }
      status_of(result, "verification_sent")
    end

    # Step 2 (optional): is the emailed code right? Resolves to
    # {"status" => "code_valid"}; the code stays usable for #complete_sign_up.
    def check_sign_up_code(email:, code:)
      status_of(post("/v1/client/sign_up/code", { email: email, code: code }, host_for_email(email)), "code_valid")
    end

    # Step 3: creates the account with the code and the password (plus +name+
    # and the application's user fields in +profile+) and signs in, like
    # #sign_in. A malformed profile phone raises +invalid_field+ (status 0).
    def complete_sign_up(email:, code:, password:, name: nil, profile: nil)
      check_profile_phone(profile)
      body = { email: email, code: code, password: password }
      body[:name] = name if name
      body[:profile] = profile if profile
      complete_sign_in("/v1/client/sign_up/complete", body, host_for_email(email))
    end

    # ---- Password reset by link ----

    # Whether the token of a password reset link (+prt_...+) is still usable:
    # {"status" => "valid"}. Sent to the region the token names.
    def check_password_reset_link(token:)
      status_of(post("/v1/client/password_reset/link/check", { token: token }, host_of_token(token, "prt")), "valid")
    end

    # Sets the new password with the token of a reset link, ends all other
    # sessions and signs in (like #sign_in).
    def confirm_password_reset_link(token:, password:)
      complete_sign_in("/v1/client/password_reset/link/confirm", { token: token, password: password },
                       host_of_token(token, "prt"))
    end

    # The host of the region the signed-in user's account lives in (the
    # entry host when signed out). For your own calls to the end-user API
    # with #get_token.
    def account_host
      session_host
    end

    # The discovery document in use: which regions exist, their hosts and
    # every operation's method, path and kind of server (Hash). Read on first
    # use and kept for its max-age; the built-in hosts and paths when Fox
    # Login could not be reached.
    def get_discovery
      @discovery.get
    end

    # Sends any end-user operation of the discovery document by its name
    # (+operationId+ in the API reference), also one newer than this gem.
    # +{name}+ placeholders of its path come from +params+ (URL-encoded);
    # +query+ is added and +body+ sent as JSON. It goes to +region+'s host,
    # else the signed-in account's region (with the access token as Bearer,
    # following one 409 +wrong_region+), else the publishable key's. A
    # Management API operation raises +wrong_server+.
    #
    #   fox.request("client.sessions.list")
    def request(operation, params: {}, query: {}, body: Http::NO_BODY, region: nil)
      op = Discovery.operation(@discovery.get, operation)
      unless op["server"] == "region"
        raise FoxLogin::Error.new(status: 0, code: "wrong_server",
                                  message: "\"#{operation}\" is not an end-user API operation (server \"#{op['server']}\").",
                                  details: { "server" => op["server"] })
      end
      path = Discovery.fill_path(op, params, query)
      body = Http::NO_BODY if body.nil?
      headers = { "x-fox-publishable-key" => @key }
      if region && !region.to_s.strip.empty?
        return http(op["method"], "#{host_of(region)}#{path}", headers: headers, json_body: body, typed: false)
      end

      token = get_token
      return http(op["method"], "#{entry_host}#{path}", headers: headers, json_body: body, typed: false) unless token

      at_account_host(op["method"], path, token, body, typed: false)
    end

    # The URL of an operation the browser opens (+hosted+ operations such as
    # "hosted.sign_in" or "oauth.start"): at +region+'s host, else the
    # signed-in account's, else the publishable key's.
    def operation_url(operation, params: {}, query: {}, region: nil)
      op = Discovery.operation(@discovery.get, operation)
      path = Discovery.fill_path(op, params, query)
      host = region && !region.to_s.strip.empty? ? host_of(region) : session_host
      "#{host}#{path}"
    end

    private

    # The publishable key's region host (or +base_url+).
    def entry_host
      @entry_region.empty? ? @base_url : host_of(@entry_region)
    end

    # A request; a typed method's built-in path goes where the discovery
    # document puts its operation.
    def http(method, url, headers:, json_body: Http::NO_BODY, typed: true)
      method, url = Discovery.relocate(@discovery.get, method, url) if typed
      Http.request(@transport, method, url, headers: headers, json_body: json_body)
    end

    # A URL a builder made with a built-in path, with the document's path.
    def page_url(url)
      Discovery.relocate(@discovery.get, "GET", url)[1]
    end

    # {"status" => the server's status, or +default+}.
    def status_of(result, default)
      { "status" => result.is_a?(Hash) && result["status"].is_a?(String) ? result["status"] : default }
    end

    # The host of the region a token names (+prt_tr_...+, +fit_eu_...+), or the entry host.
    def host_of_token(token, prefix)
      match = /\A(prt|fit)_([a-z]{2})_/.match(token.to_s)
      match && match[1] == prefix ? host_of(match[2]) : entry_host
    end

    # The host to retry at for a 409 +wrong_region+ answer, or nil.
    def wrong_region_host(error)
      host = error.details["host"]
      return nil unless error.code == "wrong_region" && host.is_a?(String) && !host.empty?

      @host_overrides[error.details["region"].to_s.upcase] || host.sub(%r{/\z}, "")
    end

    def check_profile_phone(profile)
      phone = profile_phone(profile)
      raise invalid_phone_error if phone.is_a?(String) && !phone.strip.empty? && FoxLogin.normalize_phone(phone).nil?
    end

    # A call for the signed-in user, at their region. Raises +signed_out+ (401) without a session.
    def authed(method, path, body = Http::NO_BODY)
      token = get_token
      raise signed_out_error unless token

      at_account_host(method, path, token, body)
    end

    # Posts a sign-in-shaped request and returns either
    # {"status" => "signed_in", "user" => user} (and stores the session) or
    # {"status" => "mfa_required" | "mfa_setup_required", "mfa_token" => token}
    # (stores nothing).
    def complete_sign_in(path, body, host = nil)
      host ||= entry_host
      result = post(path, body, host)
      if %w[mfa_required mfa_setup_required].include?(result["status"])
        @mutex.synchronize { @mfa_hosts[result["mfa_token"]] = host }
        out = { "status" => result["status"], "mfa_token" => result["mfa_token"] }
        out["factors"] = result["factors"].grep(String) if result["factors"].is_a?(Array)
        return out
      end

      # The session belongs to the user's region (a Google sign-up may be created elsewhere).
      user = result["user"]
      region = user.is_a?(Hash) ? user["region"] : nil
      save(user, result, region.is_a?(String) && !region.empty? ? host_of(region) : host)
      { "status" => "signed_in", "user" => user }
    end

    # The application's "regions" block, or {} when the config can't be fetched.
    def app_regions
      config = get_app_config
      config.is_a?(Hash) && config["regions"].is_a?(Hash) ? config["regions"] : {}
    rescue FoxLogin::Error
      {}
    end

    # Host of a region: an override (+region_hosts+; +base_url+ for the
    # publishable key's region), the discovery document, the application's
    # map, or https://<region>.auth.foxlogin.app.
    def host_of(region)
      r = region.to_s.upcase
      return @host_overrides[r] if @host_overrides[r]
      return @explicit_base if r == @entry_region && @explicit_base

      region_entry = @discovery.get["regions"][r]
      return region_entry["host"] if region_entry && region_entry["host"].is_a?(String) && !region_entry["host"].empty?
      # The application's map is read from this host: it cannot name it.
      return Discovery.builtin_region_host(r) if r == @entry_region

      hosts = app_regions["hosts"]
      host = hosts.is_a?(Hash) ? hosts[r] : nil
      host.is_a?(String) && !host.empty? ? host.sub(%r{/\z}, "") : "https://#{r.downcase}.auth.foxlogin.app"
    end

    # The region host where this address signs in (asks Fox Login once per
    # address and caches it). Fox Login answers without telling whether the
    # address has an account.
    def host_for_email(email)
      key = email_key(email)
      known = @mutex.synchronize { @email_hosts[key] }
      return known if known

      begin
        located = post("/v1/client/locate", { email: email })
      rescue FoxLogin::Error => e
        raise if %w[rate_limited invalid_publishable_key].include?(e.code)

        return entry_host # older servers: single region
      end
      return entry_host unless located.is_a?(Hash) && located["region"].is_a?(String) && located["host"].is_a?(String)

      host = @host_overrides[located["region"].upcase] || located["host"].sub(%r{/\z}, "")
      @mutex.synchronize { @email_hosts[key] = host }
      host
    end

    # The region host for a sign-in +identifier+: an email (has an "@") is located by email; a
    # username is located by username when the application's <tt>sign_in.username</tt> is on,
    # else by email like before. Cached per identifier.
    def host_for_identifier(identifier)
      return host_for_email(identifier) if identifier.to_s.include?("@") || !username_sign_in?

      key = "username:#{identifier.to_s.strip.downcase}"
      known = @mutex.synchronize { @email_hosts[key] }
      return known if known

      begin
        located = post("/v1/client/locate", { username: identifier })
      rescue FoxLogin::Error => e
        raise if %w[rate_limited invalid_publishable_key].include?(e.code)

        return entry_host
      end
      return entry_host unless located.is_a?(Hash) && located["region"].is_a?(String) && located["host"].is_a?(String)

      host = @host_overrides[located["region"].upcase] || located["host"].sub(%r{/\z}, "")
      @mutex.synchronize { @email_hosts[key] = host }
      host
    end

    # The region host of the user with this phone number (SMS sign-in),
    # located once per number like #host_for_email.
    def host_for_phone(phone)
      key = "phone:#{FoxLogin.normalize_phone(phone) || phone.to_s.strip}"
      known = @mutex.synchronize { @email_hosts[key] }
      return known if known

      begin
        located = post("/v1/client/locate", { phone: phone })
      rescue FoxLogin::Error => e
        raise if %w[rate_limited invalid_publishable_key].include?(e.code)

        return entry_host
      end
      return entry_host unless located.is_a?(Hash) && located["region"].is_a?(String) && located["host"].is_a?(String)

      host = @host_overrides[located["region"].upcase] || located["host"].sub(%r{/\z}, "")
      @mutex.synchronize { @email_hosts[key] = host }
      host
    end

    # Query parameters of a redirect URL (String) or a params Hash, as a
    # Hash with String keys and String values.
    def redirect_params(url_or_params)
      if url_or_params.respond_to?(:to_unsafe_h)
        url_or_params = url_or_params.to_unsafe_h
      end
      if url_or_params.is_a?(Hash)
        return url_or_params.each_with_object({}) { |(k, v), h| h[k.to_s] = v.nil? ? nil : v.to_s }
      end

      query = URI.parse(url_or_params.to_s).query
      query ? URI.decode_www_form(query).to_h : {}
    end

    def profile_phone(profile)
      return nil unless profile.is_a?(Hash)

      profile.key?("phone") ? profile["phone"] : profile[:phone]
    end

    def invalid_phone_error
      FoxLogin::Error.new(status: 0, code: "invalid_field",
                          message: "phone: an international number such as +905321234567.",
                          details: { "field" => "phone" })
    end

    def email_key(email)
      email.to_s.strip.downcase
    end

    # Host of the region the signed-in account lives in: every call after
    # sign-in (refresh, sign-out, profile, password, sessions, MFA, step-up,
    # passkeys, SMS) goes there, whichever host the sign-in went to. A host
    # learned from 409 +wrong_region+ wins. The entry host when signed out.
    def session_host
      session = @mutex.synchronize { @session }
      return entry_host unless session
      return session.host if session.host && session.host_region

      region = account_region(session)
      return session.host || entry_host unless region
      host_of(region)
    end

    # The region the signed-in account lives in: the user's +region+, else
    # the +rgn+ claim of the access token, else the region in the user id
    # (<tt>usr_tr_...</tt>). nil when none names one.
    def account_region(session)
      user = session.user.is_a?(Hash) ? session.user : {}
      region = user["region"]
      return region.upcase if region.is_a?(String) && !region.strip.empty?

      rgn = rgn_of_token(session.access_token)
      return rgn if rgn

      user["id"].to_s[/\Ausr_([a-z]{2})_/, 1]&.upcase
    end

    # The +rgn+ claim of a JWT (read, not verified); nil when it has none.
    def rgn_of_token(token)
      part = token.to_s.split(".")[1]
      return nil unless part

      claims = JSON.parse((part + ("=" * (-part.length % 4))).tr("-_", "+/").unpack1("m").force_encoding("UTF-8"))
      rgn = claims.is_a?(Hash) ? claims["rgn"] : nil
      rgn.is_a?(String) && !rgn.strip.empty? ? rgn.upcase : nil
    rescue ArgumentError, EncodingError, JSON::ParserError
      nil
    end

    # A call after sign-in at the account's host (+token+ nil sends no
    # Authorization); follows one 409 +wrong_region+ and remembers the host it
    # names.
    def at_account_host(method, path, token, body = Http::NO_BODY, typed: true)
      headers = { "x-fox-publishable-key" => @key }
      headers["authorization"] = "Bearer #{token}" if token
      begin
        http(method, "#{session_host}#{path}", headers: headers, json_body: body, typed: typed)
      rescue FoxLogin::Error => e
        host = wrong_region_host(e) || raise
        region = e.details["region"].to_s.upcase
        session = @mutex.synchronize do
          next nil unless @session

          @session = @session.dup.tap do |s|
            s.host = host
            s.host_region = region.empty? ? "?" : region
          end
        end
        @storage.set(@storage_key, dump_session(session)) if session
        http(method, "#{host}#{path}", headers: headers, json_body: body, typed: typed)
      end
    end

    # The publishable key (sent as +x-fox-publishable-key+).
    def publishable_key
      @key
    end

    # The stored session (Stored), or nil.
    def current_session
      @mutex.synchronize { @session }
    end

    # The host that issued +mfa_token+ (the entry host when unknown).
    def mfa_host(mfa_token)
      @mutex.synchronize { @mfa_hosts[mfa_token] } || entry_host
    end

    # Like #mfa_host, and forgets the token (its sign-in has finished).
    def take_mfa_host(mfa_token)
      @mutex.synchronize { @mfa_hosts.delete(mfa_token) } || entry_host
    end

    # A step-up answer: replaces the stored access token (the refresh token stays).
    def replace_access_token(answer)
      session = @mutex.synchronize do
        next nil unless @session

        @session = Stored.new(@session.user, @session.refresh_token, answer["access_token"],
                              Time.now.to_f + answer["expires_in"].to_i, @session.host,
                              answer["session_id"].is_a?(String) && !answer["session_id"].empty? ? answer["session_id"] : @session.session_id,
                              @session.host_region)
      end
      @storage.set(@storage_key, dump_session(session)) if session
    end

    def signed_out_error
      FoxLogin::Error.new(status: 401, code: "signed_out", message: "Sign in first.")
    end

    def update_stored_user(user)
      session = @mutex.synchronize do
        next nil unless @session

        @session = Stored.new(user, @session.refresh_token, @session.access_token, @session.expires_at, @session.host,
                              @session.session_id, @session.host_region)
      end
      return unless session

      @storage.set(@storage_key, dump_session(session))
      emit
    end

    def do_refresh
      session = @mutex.synchronize { @session }
      return nil unless session

      begin
        pair = at_account_host("POST", "/v1/client/token", nil, { refresh_token: session.refresh_token })
      rescue FoxLogin::Error => e
        if e.status == 401
          clear
          return nil
        end
        raise
      end
      save(session.user, pair)
      pair["access_token"]
    end

    def post(path, body, host = nil)
      http("POST", "#{host || entry_host}#{path}", headers: { "x-fox-publishable-key" => @key }, json_body: body)
    end

    def save(user, token_pair, host = nil)
      session = @mutex.synchronize do
        @session = Stored.new(
          user,
          token_pair["refresh_token"],
          token_pair["access_token"],
          Time.now.to_f + token_pair["expires_in"],
          host || @session&.host,
          token_pair["session_id"].is_a?(String) && !token_pair["session_id"].empty? ? token_pair["session_id"] : @session&.session_id,
          # A new sign-in (host given) drops a host learned from wrong_region.
          host ? nil : @session&.host_region
        )
      end
      @storage.set(@storage_key, dump_session(session))
      emit
    end

    def clear
      had = @mutex.synchronize do
        existed = !@session.nil?
        @session = nil
        existed
      end
      @storage.remove(@storage_key)
      emit if had
    end

    def emit
      current = state
      listeners = @mutex.synchronize { @listeners.dup }
      listeners.each { |listener| listener.call(current) }
    end

    def dump_session(session)
      JSON.generate(
        "user" => session.user,
        "refresh_token" => session.refresh_token,
        "access_token" => session.access_token,
        "expires_at" => session.expires_at,
        "host" => session.host,
        "session_id" => session.session_id,
        "host_region" => session.host_region
      )
    end

    def load_session(raw)
      data = JSON.parse(raw)
      host_region = data["host_region"].is_a?(String) && !data["host_region"].empty? ? data["host_region"] : nil
      Stored.new(data["user"], data["refresh_token"], data["access_token"], data["expires_at"], data["host"],
                 data["session_id"], host_region)
    end
    # Lets the feature files (FoxLogin::Frontend::Social, ...) call the
    # client's private helpers. Not part of the public API.
    module Internals
      %i[
        post http page_url entry_host host_of host_of_token host_for_email host_for_phone wrong_region_host
        complete_sign_in authed at_account_host get_token save status_of redirect_params check_profile_phone
        profile_phone invalid_phone_error signed_out_error session_host publishable_key current_session
        mfa_host take_mfa_host replace_access_token
      ].each do |name|
        define_singleton_method(name) { |fox, *args, **kwargs, &block| fox.__send__(name, *args, **kwargs, &block) }
      end
    end
    private_constant :Internals
  end
end
