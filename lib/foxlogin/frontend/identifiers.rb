# frozen_string_literal: true

require "json"
require "uri"

require_relative "../frontend"

module FoxLogin
  class Frontend
    # The signed-in user's sign-in identifiers (emails, phone numbers,
    # usernames): list them, add, change or delete one, make one primary, and
    # the dispute link of a change. Functions that take the client first:
    #
    #   require "foxlogin/frontend/identifiers"
    #
    #   ids = FoxLogin::Frontend::Identifiers.list_identifiers(fox)
    #   change = FoxLogin::Frontend::Identifiers.start_identifier_change(fox, action: "add", kind: "phone",
    #                                                                     value: "+905321234567")["change"]
    #
    # A change runs in steps (<tt>change["steps"]</tt>, each {"step", "done"}),
    # then #confirm_identifier_change. Adding or changing an email or phone:
    # +factor+ (an authenticator code, a recovery code or a passkey; SMS and
    # email codes never count), then +new_code+ (a code sent to the new value
    # once the factor is done). Deleting any identifier, or adding or changing
    # a username: +factor+ only. No code goes to the old value: the strong
    # factor proves the account. Any add / change / delete needs an
    # authenticator app, a passkey or recovery codes first (+403
    # strong_factor_required+, <tt>details["factors"]</tt>), except the first
    # email or phone of an account with no verified channel, or a kind the
    # application requires and the account lacks (+new_code+ only; a
    # username: nothing). Changes started before 2026-12-15 may still carry a
    # legacy +old_code+ step (deprecated #submit_old_code).
    # Other answers: +409 identifier_taken+, +last_identifier+,
    # +required_identifier+, +423 identifiers_frozen+ (a dispute froze the
    # account), +402 plan_limit+.
    #
    # Works with the restricted token of a sign-in that still has
    # requirements too (adding or verifying what +data_required+ /
    # +verification_required+ asks).
    module Identifiers
      ACTIONS = %w[add change delete].freeze
      KINDS = Frontend::IDENTIFIER_KINDS

      module_function

      # {"identifiers" => [{"id", "kind", "value", "verified", "verified_at", "primary",
      # "source", "state"}], "factors" => {"totp", "passkey", "recovery_codes"}, "frozen" => bool}.
      def list_identifiers(fox)
        Internals.authed_any(fox, "GET", "/v1/client/identifiers")
      end

      # Starts adding (+value:+), changing (+identifier_id:+ and +value:+) or deleting
      # (+identifier_id:+) an identifier of +kind+ ("email", "phone", "username"). Returns
      # {"change" => {"id", "action", "kind", "steps", "factors", "expires_at"}}; steps are
      # +factor+ then +new_code+ (email, phone) or +factor+ only (delete, username). Bad +action:+ / +kind:+ raise
      # +invalid_field+ (status 0, nothing sent).
      def start_identifier_change(fox, action:, kind:, identifier_id: nil, value: nil)
        check_choice("action", action, ACTIONS)
        check_choice("kind", kind, KINDS)
        body = { action: action.to_s, kind: kind.to_s }
        body[:identifier_id] = identifier_id unless identifier_id.nil?
        unless value.nil?
          body[:value] = kind.to_s == "phone" ? (FoxLogin.normalize_phone(value) || value) : value
        end
        Internals.authed_any(fox, "POST", "/v1/client/identifiers/changes", body)
      end

      # DEPRECATED: the code sent to the old value (the legacy step +old_code+). The server no
      # longer creates an +old_code+ step; only changes started before 2026-12-15 carry one.
      # Kept working for those; new changes run +factor+ then +new_code+ (email, phone) or
      # +factor+ only (delete, username).
      def submit_old_code(fox, change_id, code:)
        Internals.authed_any(fox, "POST", change_path(change_id, "/old_code"), { code: code })
      end

      # Passkey options for the +factor+ step: {"passkey_token", "options"}. Run the options
      # through the platform's passkey API, then #submit_factor with +passkey_token:+ and
      # +credential:+.
      def passkey_options_for_change(fox, change_id)
        Internals.authed_any(fox, "POST", change_path(change_id, "/passkey/options"))
      end

      # The independent factor (step +factor+): +totp:+ (authenticator code), +recovery_code:+,
      # or +passkey_token:+ with +credential:+ (Hash or JSON String). When the old code and the
      # factor are done, Fox Login sends the code to the new value.
      def submit_factor(fox, change_id, totp: nil, recovery_code: nil, passkey_token: nil, credential: nil)
        Internals.authed_any(fox, "POST", change_path(change_id, "/factor"),
                             factor_body(fox, totp, recovery_code, passkey_token, credential))
      end

      # Applies the change, with the code sent to the new value (+code:+; none for a username or
      # a delete). Returns {"user", "identifiers"} and updates the stored user.
      def confirm_identifier_change(fox, change_id, code: nil)
        body = code.nil? ? {} : { code: code }
        result = Internals.authed_any(fox, "POST", change_path(change_id, "/confirm"), body)
        Internals.update_stored_user(fox, result["user"]) if result.is_a?(Hash) && result["user"].is_a?(Hash)
        result
      end

      # Sends the code of the current step again.
      def resend_identifier_change_code(fox, change_id)
        Internals.authed_any(fox, "POST", change_path(change_id, "/resend"))
      end

      # Cancels a change that is not applied yet.
      def cancel_identifier_change(fox, change_id)
        Internals.authed_any(fox, "DELETE", change_path(change_id))
      end

      # Makes a verified extra identifier the primary one of its kind.
      def make_identifier_primary(fox, identifier_id)
        Internals.authed_any(fox, "POST", "/v1/client/identifiers/#{URI.encode_www_form_component(identifier_id)}/primary")
      end

      # The dispute link of a change notice ("this wasn't me"): +token:+ from the link. No
      # sign-in needed. Freezes the account's identifiers until the user restores them
      # (#restore_identifier_dispute) or the owner unfreezes the account.
      def dispute_identifier_change(fox, token:)
        body = { token: token }
        begin
          Internals.post(fox, "/v1/client/identifiers/dispute", body)
        rescue FoxLogin::Error => e
          Internals.post(fox, "/v1/client/identifiers/dispute", body, Internals.wrong_region_host(fox, e) || raise)
        end
      end

      # Puts the old value back and unfreezes the account, proven with a factor the user had
      # before the change (+totp:+, +recovery_code:+ or +passkey_token:+ with +credential:+).
      def restore_identifier_dispute(fox, dispute_id, totp: nil, recovery_code: nil, passkey_token: nil, credential: nil)
        Internals.authed_any(fox, "POST",
                             "/v1/client/identifiers/disputes/#{URI.encode_www_form_component(dispute_id)}/restore",
                             factor_body(fox, totp, recovery_code, passkey_token, credential))
      end

      def change_path(change_id, rest = "")
        "/v1/client/identifiers/changes/#{URI.encode_www_form_component(change_id)}#{rest}"
      end
      private_class_method :change_path

      def check_choice(field, value, allowed)
        return if allowed.include?(value.to_s)

        raise FoxLogin::Error.new(status: 0, code: "invalid_field", message: "#{field}: one of #{allowed.join(', ')}.",
                                  details: { "field" => field })
      end
      private_class_method :check_choice

      # {totp:} | {recovery_code:} | {passkey_token:, credential:}: exactly one factor.
      def factor_body(fox, totp, recovery_code, passkey_token, credential)
        passkey = passkey_token.nil? && credential.nil? ? nil : true
        Internals.one_of!(fox, totp: totp, recovery_code: recovery_code, passkey_token: passkey)
        return { totp: totp } unless totp.nil?
        return { recovery_code: recovery_code } unless recovery_code.nil?

        { passkey_token: passkey_token, credential: credential_hash(credential) }
      end
      private_class_method :factor_body

      def credential_hash(credential)
        credential = JSON.parse(credential) if credential.is_a?(String)
        return credential if credential.is_a?(Hash) && !credential.empty?

        raise JSON::ParserError
      rescue JSON::ParserError
        raise FoxLogin::Error.new(status: 0, code: "invalid_field",
                                  message: "credential: the authenticator's answer must be a JSON object.",
                                  details: { "field" => "credential" })
      end
      private_class_method :credential_hash
    end
  end
end
