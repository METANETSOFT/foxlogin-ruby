# frozen_string_literal: true

require "json"
require "uri"
require_relative "../frontend"

module FoxLogin
  class Frontend
    # Passkeys (WebAuthn). Functions that take the client first:
    #
    #   require "foxlogin/frontend/passkeys"
    #
    #   FoxLogin::Frontend::Passkeys.list_passkeys(fox)
    #
    # Ruby runs on the server: the browser runs the WebAuthn prompt with
    # "options" (<tt>navigator.credentials.create({ publicKey: options })</tt>
    # or <tt>.get(...)</tt>) and posts the credential's JSON
    # (<tt>credential.toJSON()</tt>) back; pass it as a Hash or a JSON String.
    module Passkeys
      module_function

      # Step 1 of the signed-in user adding a passkey: {"passkey_token",
      # "options", "expires_in"}.
      def start_passkey_registration(fox)
        Internals.authed(fox, "POST", "/v1/client/passkeys/register/start")
      end

      # Step 2: the authenticator's answer. Without +name+ the server names the
      # passkey. Returns the passkey ({"id", "name", "backed_up", "created_at",
      # "last_used_at"}).
      def finish_passkey_registration(fox, passkey_token:, credential:, name: nil)
        body = { passkey_token: passkey_token, credential: credential_hash(credential) }
        body[:name] = name if name && !name.empty?
        Internals.authed(fox, "POST", "/v1/client/passkeys/register/finish", body)
      end

      # The signed-in user's passkeys (an Array).
      def list_passkeys(fox)
        r = Internals.authed(fox, "GET", "/v1/client/passkeys")
        r.is_a?(Hash) && r["data"].is_a?(Array) ? r["data"] : []
      end

      # Renames one of the signed-in user's passkeys; returns it.
      def rename_passkey(fox, id:, name:)
        Internals.authed(fox, "PATCH", "/v1/client/passkeys/#{URI.encode_www_form_component(id)}", { name: name })
      end

      # Removes one of the signed-in user's passkeys.
      def delete_passkey(fox, id:)
        Internals.authed(fox, "DELETE", "/v1/client/passkeys/#{URI.encode_www_form_component(id)}")
        nil
      end

      # Starts a sign-in with a passkey, with no email typed: {"passkey_token",
      # "options", "expires_in"}.
      def start_passkey_sign_in(fox)
        Internals.http(fox, "POST", "#{Internals.entry_host(fox)}/v1/client/sign_in/passkey",
                       headers: { "x-fox-publishable-key" => Internals.publishable_key(fox) })
      end

      # Sends the authenticator's answer and signs the user in, like Frontend#sign_in.
      def finish_passkey_sign_in(fox, passkey_token:, credential:)
        Internals.complete_sign_in(fox, "/v1/client/sign_in/passkey/verify",
                                   { passkey_token: passkey_token, credential: credential_hash(credential) },
                                   Internals.entry_host(fox))
      end

      # The request options for the user's passkey during a sign-in that
      # returned +mfa_required+ with "passkey" in its "factors".
      def start_passkey_mfa(fox, mfa_token:)
        Internals.post(fox, "/v1/client/sign_in/mfa/passkey", { mfa_token: mfa_token }, Internals.mfa_host(fox, mfa_token))
      end

      # Uses the passkey as the second factor: finishes the sign-in, stores the
      # session and returns the user (+requirements_pending+ when the sign-in
      # still owes something, see Frontend#complete_requirements).
      def finish_passkey_mfa(fox, mfa_token:, passkey_token:, credential:)
        host = Internals.mfa_host(fox, mfa_token)
        body = { mfa_token: mfa_token, passkey_token: passkey_token, credential: credential_hash(credential) }
        session = Internals.post(fox, "/v1/client/sign_in/mfa/passkey/verify", body, host)
        Internals.take_mfa_host(fox, mfa_token)
        Internals.save_session_answer(fox, session, host)
      end

      # The authenticator's answer as a Hash (from a Hash or a JSON String).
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
