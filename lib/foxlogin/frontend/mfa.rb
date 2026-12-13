# frozen_string_literal: true

require_relative "../frontend"

module FoxLogin
  class Frontend
    # Two-factor authentication: the authenticator app (TOTP), the SMS second
    # factor and step-up. Functions that take the client first:
    #
    #   require "foxlogin/frontend/mfa"
    #
    #   FoxLogin::Frontend::Mfa.setup_totp(fox)
    #
    # The second sign-in step with a code is in the core:
    # Frontend#verify_mfa.
    module Mfa
      module_function

      # Starts two-factor setup: returns {"secret" => ..., "otpauth_url" =>
      # "otpauth://..."} (show the URL as a QR code). For the signed-in user,
      # or with +mfa_token+ from +mfa_setup_required+ during a sign-in in an
      # application that requires 2FA. Not active until #enable_totp.
      def setup_totp(fox, mfa_token: nil)
        r = mfa_call(fox, "/v1/client/mfa/totp/setup", {}, mfa_token) || {}
        { "secret" => r["secret"], "otpauth_url" => r["otpauth_url"] }
      end

      # Turns 2FA on with the first code from the authenticator app. Returns
      # {"recovery_codes" => [...], "user" => user or nil}: the one-time
      # recovery codes (empty when the application turned them off), show
      # them once. With +mfa_token+ the waiting sign-in finishes too: the
      # session is stored and "user" is the signed-in user.
      def enable_totp(fox, code:, mfa_token: nil)
        r = mfa_call(fox, "/v1/client/mfa/totp/enable", { code: code }, mfa_token) || {}
        { "recovery_codes" => r["recovery_codes"] || [], "user" => finish_waiting_sign_in(fox, r, mfa_token) }
      end

      # Turns 2FA off for the signed-in user; needs a current code (or a
      # recovery code).
      def disable_totp(fox, code:)
        mfa_call(fox, "/v1/client/mfa/totp/disable", { code: code })
        nil
      end

      # Texts the code during a sign-in that returned +mfa_required+ with "sms"
      # in its "factors". Then call <tt>verify_mfa(mfa_token:, code:, factor: "sms")</tt>.
      def send_mfa_sms_code(fox, mfa_token:)
        result = Internals.post(fox, "/v1/client/sign_in/mfa/sms", { mfa_token: mfa_token }, Internals.mfa_host(fox, mfa_token))
        Internals.status_of(fox, result, "code_sent")
      end

      # Starts SMS two-factor setup: texts a code to +phone+. For the signed-in
      # user, or with the +mfa_token+ of +mfa_setup_required+. A malformed number
      # raises +invalid_field+ (status 0, nothing sent).
      def setup_sms_mfa(fox, phone:, mfa_token: nil)
        normalized = FoxLogin.normalize_phone(phone)
        raise Internals.invalid_phone_error(fox) unless normalized

        Internals.status_of(fox, mfa_call(fox, "/v1/client/mfa/sms/setup", { phone: normalized }, mfa_token), "code_sent")
      end

      # Turns SMS two-factor on with the texted code. Returns {"phone", "user"};
      # with +mfa_token+ the waiting sign-in finishes too (the session is
      # stored) and "user" is the signed-in user.
      def enable_sms_mfa(fox, code:, mfa_token: nil)
        r = mfa_call(fox, "/v1/client/mfa/sms/enable", { code: code }, mfa_token) || {}
        { "phone" => r["phone"], "user" => finish_waiting_sign_in(fox, r, mfa_token) }
      end

      # Texts a code to the signed-in user's two-factor phone (for
      # #remove_sms_mfa or #step_up).
      def send_sms_mfa_code(fox)
        Internals.status_of(fox, mfa_call(fox, "/v1/client/mfa/sms/send", {}), "code_sent")
      end

      # Turns SMS two-factor off for the signed-in user; needs a current code.
      def remove_sms_mfa(fox, code:)
        mfa_call(fox, "/v1/client/mfa/sms/remove", { code: code })
        nil
      end

      # The signed-in user confirms it is them with their +password+ or a
      # second-factor +code+ (TOTP, recovery or SMS; exactly one). The stored
      # access token is replaced with a fresh one whose +auth_time+ (and
      # +mfa_time+ for a code) is now; the refresh token stays. Call it when your
      # backend answers +step_up_required+ (FoxLogin.require_fresh_auth), then
      # send the request again. Returns {"auth_time", "amr", "mfa"}. Both or
      # neither raises +invalid_field+ (status 0, nothing sent).
      def step_up(fox, password: nil, code: nil)
        has_password = password.is_a?(String) && !password.empty?
        has_code = code.is_a?(String) && !code.empty?
        if has_password == has_code
          raise FoxLogin::Error.new(status: 0, code: "invalid_field", message: "Give the password or a code, not both.",
                                    details: { "field" => has_password ? "code" : "password" })
        end

        r = Internals.authed(fox, "POST", "/v1/client/step_up", has_password ? { password: password } : { code: code }) || {}
        Internals.replace_access_token(fox, r) if r["access_token"].is_a?(String) && !r["access_token"].empty?
        { "auth_time" => r["auth_time"], "amr" => Array(r["amr"]).grep(String), "mfa" => r["mfa"] == true }
      end

      # A 2FA call with the access token, or (during a sign-in) with the setup
      # +mfa_token+ in the body, sent to the host that issued it.
      def mfa_call(fox, path, body, mfa_token = nil)
        if mfa_token
          return Internals.post(fox, path, body.merge(mfa_token: mfa_token), Internals.mfa_host(fox, mfa_token))
        end

        Internals.authed(fox, "POST", path, body)
      end
      private_class_method :mfa_call

      # With +mfa_token+ and a session in +r+: stores it and returns the user.
      def finish_waiting_sign_in(fox, r, mfa_token)
        return nil unless mfa_token && r["user"] && (r["access_token"] || r["requirements_token"])

        Internals.save_session_answer(fox, r, Internals.take_mfa_host(fox, mfa_token))
      end
      private_class_method :finish_waiting_sign_in
    end
  end
end
