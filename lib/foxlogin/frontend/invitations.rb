# frozen_string_literal: true

require_relative "../frontend"

module FoxLogin
  class Frontend
    # Invitation links (+fit_...+ tokens). Functions that take the client first:
    #
    #   require "foxlogin/frontend/invitations"
    #
    #   info = FoxLogin::Frontend::Invitations.lookup_invitation(fox, token: params[:token])
    #   FoxLogin::Frontend::Invitations.accept_invitation(fox, token: params[:token], password: password)
    module Invitations
      module_function

      # What an invitation link (+fit_...+ token) invites to: "application"
      # ({"id", "name"}), "email" (already verified), "country", "name",
      # "profile", "inviter_name", "labels" (each value a String or an Array of
      # Strings, as on "user"), "redirect_url", "expires_at",
      # "password" ({"allowed", "required"}) and "user_fields". Sent to the
      # region the token names (following one +wrong_region+ answer).
      def lookup_invitation(fox, token:)
        begin
          Internals.post(fox, "/v1/client/invitations/lookup", { token: token }, Internals.host_of_token(fox, token, "fit"))
        rescue FoxLogin::Error => e
          Internals.post(fox, "/v1/client/invitations/lookup", { token: token }, Internals.wrong_region_host(fox, e) || raise)
        end
      end

      # Accepts an invitation: creates the account (the email is already
      # verified) and signs in, like Frontend#sign_in. +password+ when the
      # invitation asks for one. A malformed profile phone raises +invalid_field+.
      def accept_invitation(fox, token:, password: nil, name: nil, profile: nil)
        Internals.check_profile_phone(fox, profile)
        body = { token: token }
        body[:password] = password if password
        body[:name] = name if name
        body[:profile] = profile if profile
        begin
          Internals.complete_sign_in(fox, "/v1/client/invitations/accept", body, Internals.host_of_token(fox, token, "fit"))
        rescue FoxLogin::Error => e
          Internals.complete_sign_in(fox, "/v1/client/invitations/accept", body, Internals.wrong_region_host(fox, e) || raise)
        end
      end
    end
  end
end
