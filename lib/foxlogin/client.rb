# frozen_string_literal: true

require "json"
require "time"
require "uri"

module FoxLogin
  # End-user client: sign-up, sign-in, sessions. One instance per
  # application.
  #
  #   fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_...")
  #   fox.sign_up(email: email, password: password, country: "TR")
  #   fox.verify_sign_up(email: email, code: code)
  #   token = fox.get_token # send to your backend as "Bearer <token>"
  #
  # Users are stored in their country's region. The client sends each call
  # to the right region host: sign-up to the country's region, sign-in and
  # codes to the region that has the address (asked via
  # <tt>/v1/client/locate</tt>), session calls (refresh, sign-out, 2FA,
  # profile) to the user's region.
  class Client
    # +host+ is the user's region host: refresh, sign-out and profile calls go there.
    Stored = Struct.new(:user, :refresh_token, :access_token, :expires_at, :host)

    # Unset marker for optional keyword arguments where +nil+ means "remove".
    UNSET = Object.new.freeze
    private_constant :UNSET

    # The entry region host (from the publishable key, or +base_url:+).
    attr_reader :base_url

    # +base_url+ overrides the entry region host and +region_hosts+ the host
    # of each region, e.g. <tt>{"EU" => "http://localhost:8081", "TR" =>
    # "http://localhost:8082"}</tt> (tests, self-hosting).
    def initialize(publishable_key:, base_url: nil, storage: nil, transport: nil, region_hosts: nil)
      @key = publishable_key
      @base_url = (base_url || "https://#{FoxLogin.region_from_publishable_key(publishable_key)}.auth.foxlogin.app")
                  .sub(%r{/\z}, "")
      @host_overrides = (region_hosts || {}).each_with_object({}) do |(region, host), h|
        h[region.to_s.upcase] = host.to_s.sub(%r{/\z}, "")
      end
      @config = nil
      @email_hosts = {}
      @mfa_hosts = {}
      @storage = storage || MemoryStorage.new
      @transport = transport || NetHttpTransport.new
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
    # region, which sign-in methods are on ("sign_in"), the providers and
    # the user fields the sign-up form should show ("user_fields", each
    # with mode "off" / "optional" / "required") and "regions" (hosts per
    # region and the country -> region map). Returns the parsed Hash. The
    # answer is cached; a failed fetch is not.
    def get_app_config
      cached = @mutex.synchronize { @config }
      return cached if cached

      config = Http.request(@transport, "GET", "#{@base_url}/v1/client/app", headers: { "x-fox-publishable-key" => @key })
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

    def sign_in(email:, password:)
      complete_sign_in("/v1/client/sign_in", { email: email, password: password }, host_for_email(email))
    end

    # Second step when a sign-in-shaped call returned mfa_required: a TOTP
    # or recovery code. Sent to the region that issued +mfa_token+. Stores
    # the session.
    def verify_mfa(mfa_token:, code:)
      host = @mutex.synchronize { @mfa_hosts[mfa_token] } || @base_url
      session = post("/v1/client/sign_in/mfa", { mfa_token: mfa_token, code: code }, host)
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

    # Emails a password reset code. Always resolves to {"status" => "code_sent"}.
    def start_password_reset(email:)
      post("/v1/client/password_reset", { email: email }, host_for_email(email))
    end

    # Sets the new password with the emailed code, ends all other sessions
    # and signs in.
    def confirm_password_reset(email:, code:, password:)
      complete_sign_in("/v1/client/password_reset/confirm", { email: email, code: code, password: password },
                       host_for_email(email))
    end

    # The URL that starts Google sign-in; redirect the browser to it.
    # +redirect_uri+ must be one of the application's redirect URLs. Fox
    # Login picks the Google app itself (its own, or the application's own
    # when set up in the dashboard), so the URL is the same in both modes.
    # Keep +state+ in the user's session and compare it on return.
    def google_sign_in_url(redirect_uri:, state: nil, country: nil)
      query = { "publishable_key" => @key, "redirect_uri" => redirect_uri }
      query["state"] = state if state && !state.empty?
      query["country"] = country if country && !country.empty?
      "#{@base_url}/v1/oauth/google/start?#{URI.encode_www_form(query)}"
    end

    # On the redirect URI: exchanges the +fox_code+ query parameter for a
    # session; returns "signed_in", "mfa_required" or "mfa_setup_required"
    # like #sign_in (#handle_redirect does this and the other cases for you). When the
    # return carries fox_status=country_required and +fox_ticket+ instead,
    # ask the user's country and call #complete_google_sign_up; +fox_error+
    # means the sign-in did not finish. Pass the +fox_region+ query
    # parameter as +region+: the code is exchanged at that region's host.
    def exchange_google_code(code:, region: nil)
      host = region && !region.to_s.empty? ? host_of(region) : @base_url
      complete_sign_in("/v1/client/oauth/token", { code: code }, host)
    end

    # On the redirect URI: reads the Fox Login query parameters (pass the
    # full URL, or the query parameters as a Hash such as Rails' +params+)
    # and finishes what they ask for. Returns +nil+ when they are not a Fox
    # Login return; otherwise
    # - signs in (+fox_code+, exchanged at +fox_region+): "signed_in",
    #   "mfa_required" or "mfa_setup_required" like #sign_in;
    # - {"status" => "country_required", "ticket" => ...}: ask the user's
    #   country, then call #complete_google_sign_up;
    # - {"status" => "profile_required", "ticket" => ..., "fields" => [...],
    #   "country" => "DE" or nil}: the application requires fields Google
    #   does not give; ask for them (and the country when nil), then call
    #   #complete_google_sign_up.
    # +fox_error+ raises FoxLogin::Error with that code. Pass the +state+ you
    # kept in the user's session as +state:+; a different one raises
    # +invalid_state+.
    def handle_redirect(url_or_params, state: nil)
      q = redirect_params(url_or_params)
      return nil unless q.key?("fox_code") || q.key?("fox_status") || q.key?("fox_error")

      if state && !state.to_s.empty? && q["state"] != state.to_s
        raise FoxLogin::Error.new(status: 400, code: "invalid_state",
                                  message: "The sign-in did not start in this browser. Start again.")
      end
      err = q["fox_error"]
      if err && !err.empty?
        raise FoxLogin::Error.new(status: 400, code: err, message: "Google sign-in did not finish (#{err}).",
                                  retryable: err != "access_denied")
      end
      case q["fox_status"]
      when "country_required"
        return { "status" => "country_required", "ticket" => q["fox_ticket"] || "" }
      when "profile_required"
        country = q["fox_country"]
        return { "status" => "profile_required", "ticket" => q["fox_ticket"] || "",
                 "fields" => (q["fox_fields"] || "").split(",").reject(&:empty?),
                 "country" => country && !country.empty? ? country : nil }
      end
      exchange_google_code(code: q["fox_code"], region: q["fox_region"])
    end

    # New Google user: creates the account and signs in. +country+ is needed
    # unless the redirect carried one (+profile_required+ with a country);
    # +profile+ holds the required fields from +profile_required+ (and
    # optional ones). Field errors (+missing_field+, +invalid_field+,
    # +field_taken+) can be fixed and sent again with the same ticket. A
    # malformed profile phone raises +invalid_field+ before sending.
    def complete_google_sign_up(ticket:, country: nil, profile: nil)
      phone = profile_phone(profile)
      raise invalid_phone_error if phone.is_a?(String) && !phone.strip.empty? && FoxLogin.normalize_phone(phone).nil?

      body = { ticket: ticket }
      body[:country] = country if country
      body[:profile] = profile if profile
      complete_sign_in("/v1/client/oauth/complete", body)
    end

    # The visitor's IP country and whether the application lets them sign up
    # / sign in from there (dashboard: Login settings > General > only listed
    # countries + IP check). Use it to explain before the form; the server
    # enforces it anyway (+ip_country_not_allowed+, 403). Returns
    # {"country" => "US" or nil, "sign_up_allowed" => bool,
    # "sign_in_allowed" => bool, "ip_check" => bool}.
    def check_ip
      r = Http.request(@transport, "GET", "#{@base_url}/v1/client/ip", headers: { "x-fox-publishable-key" => @key })
      r = {} unless r.is_a?(Hash)
      {
        "country" => r["country"],
        "sign_up_allowed" => r["sign_up_allowed"],
        "sign_in_allowed" => r["sign_in_allowed"],
        "ip_check" => r["ip_check"]
      }
    end

    # Starts two-factor setup: returns {"secret" => ..., "otpauth_url" =>
    # "otpauth://..."} (show the URL as a QR code). For the signed-in user,
    # or with +mfa_token+ from +mfa_setup_required+ during a sign-in in an
    # application that requires 2FA. Not active until #enable_totp.
    def setup_totp(mfa_token: nil)
      r = mfa_call("/v1/client/mfa/totp/setup", {}, mfa_token) || {}
      { "secret" => r["secret"], "otpauth_url" => r["otpauth_url"] }
    end

    # Turns 2FA on with the first code from the authenticator app. Returns
    # {"recovery_codes" => [...], "user" => user or nil}: the one-time
    # recovery codes (empty when the application turned them off), show
    # them once. With +mfa_token+ the waiting sign-in finishes too: the
    # session is stored and "user" is the signed-in user.
    def enable_totp(code:, mfa_token: nil)
      r = mfa_call("/v1/client/mfa/totp/enable", { code: code }, mfa_token) || {}
      user = nil
      if mfa_token && r["user"] && r["access_token"]
        host = @mutex.synchronize { @mfa_hosts.delete(mfa_token) } || @base_url
        save(r["user"], r, host)
        user = r["user"]
      end
      { "recovery_codes" => r["recovery_codes"] || [], "user" => user }
    end

    # Turns 2FA off for the signed-in user; needs a current code (or a
    # recovery code).
    def disable_totp(code:)
      mfa_call("/v1/client/mfa/totp/disable", { code: code })
      nil
    end

    # SMS sign-in, step 1: sends a 6-digit code to the user with this phone
    # number (international format, e.g. "+905321234567"). Always resolves
    # to {"status" => "code_sent"}, also when no account has the number.
    # Needs SMS sign-in turned on for the application. A malformed number
    # raises +invalid_field+ (status 0, nothing sent).
    def send_sms_code(phone:)
      normalized = FoxLogin.normalize_phone(phone)
      raise invalid_phone_error unless normalized

      post("/v1/client/sign_in/sms", { phone: normalized }, host_for_phone(normalized))
    end

    # SMS sign-in, step 2: the code from the SMS signs the user in (or asks
    # for 2FA), like #sign_in.
    def sign_in_with_sms(phone:, code:)
      normalized = FoxLogin.normalize_phone(phone) || phone
      complete_sign_in("/v1/client/sign_in/sms/verify", { phone: normalized, code: code },
                       host_for_phone(normalized))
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

      user = Http.request(@transport, "GET", "#{session_host}/v1/client/profile",
                          headers: { "authorization" => "Bearer #{token}" })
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
      user = Http.request(@transport, "PATCH", "#{session_host}/v1/client/profile",
                          headers: { "authorization" => "Bearer #{token}" }, json_body: body)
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

    private

    # Posts a sign-in-shaped request and returns either
    # {"status" => "signed_in", "user" => user} (and stores the session) or
    # {"status" => "mfa_required" | "mfa_setup_required", "mfa_token" => token}
    # (stores nothing).
    def complete_sign_in(path, body, host = @base_url)
      result = post(path, body, host)
      if %w[mfa_required mfa_setup_required].include?(result["status"])
        @mutex.synchronize { @mfa_hosts[result["mfa_token"]] = host }
        return { "status" => result["status"], "mfa_token" => result["mfa_token"] }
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

    # Host of a region: an override, the application's map, or
    # https://<region>.auth.foxlogin.app.
    def host_of(region)
      r = region.to_s.upcase
      return @host_overrides[r] if @host_overrides[r]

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

        return @base_url # older servers: single region
      end
      return @base_url unless located.is_a?(Hash) && located["region"].is_a?(String) && located["host"].is_a?(String)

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

        return @base_url
      end
      return @base_url unless located.is_a?(Hash) && located["region"].is_a?(String) && located["host"].is_a?(String)

      host = @host_overrides[located["region"].upcase] || located["host"].sub(%r{/\z}, "")
      @mutex.synchronize { @email_hosts[key] = host }
      host
    end

    # A 2FA call with the access token, or (during a sign-in) with the setup
    # +mfa_token+ in the body, sent to the host that issued it.
    def mfa_call(path, body, mfa_token = nil)
      if mfa_token
        host = @mutex.synchronize { @mfa_hosts[mfa_token] } || @base_url
        return post(path, body.merge(mfa_token: mfa_token), host)
      end
      token = get_token
      raise signed_out_error unless token

      Http.request(@transport, "POST", "#{session_host}#{path}",
                   headers: { "x-fox-publishable-key" => @key, "authorization" => "Bearer #{token}" },
                   json_body: body)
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

    # Host of the signed-in user's region (entry host when signed out).
    def session_host
      session = @mutex.synchronize { @session }
      return @base_url unless session
      return session.host if session.host

      region = session.user.is_a?(Hash) ? session.user["region"] : nil
      region.is_a?(String) && !region.empty? ? host_of(region) : @base_url
    end

    def signed_out_error
      FoxLogin::Error.new(status: 401, code: "signed_out", message: "Sign in first.")
    end

    def update_stored_user(user)
      session = @mutex.synchronize do
        next nil unless @session

        @session = Stored.new(user, @session.refresh_token, @session.access_token, @session.expires_at, @session.host)
      end
      return unless session

      @storage.set(@storage_key, dump_session(session))
      emit
    end

    def do_refresh
      session = @mutex.synchronize { @session }
      return nil unless session

      begin
        pair = post("/v1/client/token", { refresh_token: session.refresh_token }, session_host)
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

    def post(path, body, host = @base_url)
      Http.request(
        @transport,
        "POST",
        "#{host}#{path}",
        headers: { "x-fox-publishable-key" => @key },
        json_body: body
      )
    end

    def save(user, token_pair, host = nil)
      session = @mutex.synchronize do
        @session = Stored.new(
          user,
          token_pair["refresh_token"],
          token_pair["access_token"],
          Time.now.to_f + token_pair["expires_in"],
          host || @session&.host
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
        "host" => session.host
      )
    end

    def load_session(raw)
      data = JSON.parse(raw)
      Stored.new(data["user"], data["refresh_token"], data["access_token"], data["expires_at"], data["host"])
    end
  end
end
