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
  class Client
    Stored = Struct.new(:user, :refresh_token, :access_token, :expires_at)

    attr_reader :base_url

    def initialize(publishable_key:, base_url: nil, storage: nil, transport: nil)
      @key = publishable_key
      @base_url = (base_url || "https://#{FoxLogin.region_from_publishable_key(publishable_key)}.auth.foxlogin.app")
                  .sub(%r{/\z}, "")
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
    # with mode "off" / "optional" / "required"). Returns the parsed Hash.
    def get_app_config
      Http.request(@transport, "GET", "#{@base_url}/v1/client/app", headers: { "x-fox-publishable-key" => @key })
    end

    # Always resolves to {"status" => "verification_sent"}, even when the
    # address already has an account. +profile+ holds the values of the
    # application's user fields (see #get_app_config).
    def sign_up(email:, password:, country:, name: nil, profile: nil)
      body = { email: email, password: password, country: country }
      body[:name] = name if name
      body[:profile] = profile if profile
      post("/v1/client/sign_up", body)
    end

    def verify_sign_up(email:, code:)
      complete_sign_in("/v1/client/sign_up/verify", { email: email, code: code })
    end

    def sign_in(email:, password:)
      complete_sign_in("/v1/client/sign_in", { email: email, password: password })
    end

    # Second step when a sign-in-shaped call returned mfa_required: a TOTP
    # or recovery code. Stores the session.
    def verify_mfa(mfa_token:, code:)
      session = post("/v1/client/sign_in/mfa", { mfa_token: mfa_token, code: code })
      save(session["user"], session)
      session["user"]
    end

    # Emails a sign-in code. Always resolves to {"status" => "code_sent"}.
    def send_sign_in_code(email:)
      post("/v1/client/sign_in/email_code", { email: email })
    end

    # Signs in with the emailed code (passwordless).
    def sign_in_with_code(email:, code:)
      complete_sign_in("/v1/client/sign_in/email_code/verify", { email: email, code: code })
    end

    # Emails a password reset code. Always resolves to {"status" => "code_sent"}.
    def start_password_reset(email:)
      post("/v1/client/password_reset", { email: email })
    end

    # Sets the new password with the emailed code, ends all other sessions
    # and signs in.
    def confirm_password_reset(email:, code:, password:)
      complete_sign_in("/v1/client/password_reset/confirm", { email: email, code: code, password: password })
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
    # session; returns "signed_in" or "mfa_required" like #sign_in. When the
    # return carries fox_status=country_required and +fox_ticket+ instead,
    # ask the user's country and call #complete_google_sign_up; +fox_error+
    # means the sign-in did not finish.
    def exchange_google_code(code:)
      complete_sign_in("/v1/client/oauth/token", { code: code })
    end

    # New Google user: creates the account in the chosen country and signs in.
    def complete_google_sign_up(ticket:, country:)
      complete_sign_in("/v1/client/oauth/complete", { ticket: ticket, country: country })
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

    # Ends the session on the server and locally.
    def sign_out
      session = @mutex.synchronize { @session }
      clear
      return unless session

      begin
        post("/v1/client/sign_out", { refresh_token: session.refresh_token })
      rescue FoxLogin::Error
        # already signed out locally; the server session expires on its own
      end
    end

    private

    # Posts a sign-in-shaped request and returns either
    # {"status" => "signed_in", "user" => user} (and stores the session) or
    # {"status" => "mfa_required", "mfa_token" => token} (stores nothing).
    def complete_sign_in(path, body)
      result = post(path, body)
      return { "status" => "mfa_required", "mfa_token" => result["mfa_token"] } if result["status"] == "mfa_required"

      save(result["user"], result)
      { "status" => "signed_in", "user" => result["user"] }
    end

    def do_refresh
      session = @mutex.synchronize { @session }
      return nil unless session

      begin
        pair = post("/v1/client/token", { refresh_token: session.refresh_token })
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

    def post(path, body)
      Http.request(
        @transport,
        "POST",
        "#{@base_url}#{path}",
        headers: { "x-fox-publishable-key" => @key },
        json_body: body
      )
    end

    def save(user, token_pair)
      session = Stored.new(
        user,
        token_pair["refresh_token"],
        token_pair["access_token"],
        Time.now.to_f + token_pair["expires_in"]
      )
      @mutex.synchronize { @session = session }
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
        "expires_at" => session.expires_at
      )
    end

    def load_session(raw)
      data = JSON.parse(raw)
      Stored.new(data["user"], data["refresh_token"], data["access_token"], data["expires_at"])
    end
  end
end
