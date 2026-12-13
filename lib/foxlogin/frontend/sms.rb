# frozen_string_literal: true

require_relative "../frontend"

module FoxLogin
  class Frontend
    # Sign-in with a code sent by SMS. Functions that take the client first:
    #
    #   require "foxlogin/frontend/sms"
    #
    #   FoxLogin::Frontend::Sms.send_sms_code(fox, phone: "+905321234567")
    #   FoxLogin::Frontend::Sms.sign_in_with_sms(fox, phone: "+905321234567", code: code)
    #
    # The SMS second factor is in FoxLogin::Frontend::Mfa.
    module Sms
      module_function

      # Step 1: sends a 6-digit code to the user with this phone number
      # (international format, e.g. "+905321234567"). Always resolves to
      # {"status" => "code_sent"}, also when no account has the number. Needs
      # SMS sign-in turned on for the application. A malformed number raises
      # +invalid_field+ (status 0, nothing sent).
      def send_sms_code(fox, phone:)
        normalized = FoxLogin.normalize_phone(phone)
        raise Internals.invalid_phone_error(fox) unless normalized

        Internals.post(fox, "/v1/client/sign_in/sms", { phone: normalized }, Internals.host_for_phone(fox, normalized))
      end

      # Step 2: the code from the SMS signs the user in (or asks for 2FA),
      # like Frontend#sign_in.
      def sign_in_with_sms(fox, phone:, code:)
        normalized = FoxLogin.normalize_phone(phone) || phone
        Internals.complete_sign_in(fox, "/v1/client/sign_in/sms/verify", { phone: normalized, code: code },
                                   Internals.host_for_phone(fox, normalized))
      end
    end
  end
end
