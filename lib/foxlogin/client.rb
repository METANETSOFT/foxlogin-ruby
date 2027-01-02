# frozen_string_literal: true

require_relative "frontend"
require_relative "frontend/social"
require_relative "frontend/magic_link"
require_relative "frontend/passkeys"
require_relative "frontend/mfa"
require_relative "frontend/sms"
require_relative "frontend/hosted"
require_relative "frontend/invitations"
require_relative "frontend/identifiers"

module FoxLogin
  # The frontend client with every feature as a method: FoxLogin::Frontend
  # (sign-up, sign-in, tokens, profile, sessions) plus social sign-in, magic
  # links, passkeys, two-factor, SMS sign-in, hosted pages, invitations and
  # identifier management.
  # Each method is the same-named function of a feature module
  # (<tt>fox.list_passkeys</tt> is
  # <tt>FoxLogin::Frontend::Passkeys.list_passkeys(fox)</tt>).
  #
  #   fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_...")
  #   fox.sign_up(email: email, password: password, country: "TR")
  #   fox.verify_sign_up(email: email, code: code)
  #   token = fox.get_token # send to your backend as "Bearer <token>"
  #
  # For less code loaded, require "foxlogin/frontend" and only the feature
  # files the application uses.
  class Client < Frontend
    # The social sign-in providers #oauth_sign_in_url accepts.
    SOCIAL_PROVIDERS = Frontend::Social::PROVIDERS
    # The pages Fox Login hosts (#hosted_sign_in_url).
    HOSTED_PAGES = Frontend::Hosted::PAGES

    # Feature module => the methods it adds, each forwarding with the client
    # as the first argument.
    FEATURES = {
      Frontend::Social => %i[google_sign_in_url oauth_sign_in_url exchange_google_code complete_google_sign_up],
      Frontend::MagicLink => %i[send_magic_link sign_in_with_magic_link sign_in_with_magic_link_code
                                handle_magic_link_redirect],
      Frontend::Passkeys => %i[start_passkey_registration finish_passkey_registration list_passkeys rename_passkey
                               delete_passkey start_passkey_sign_in finish_passkey_sign_in start_passkey_mfa
                               finish_passkey_mfa],
      Frontend::Mfa => %i[setup_totp enable_totp disable_totp send_mfa_sms_code setup_sms_mfa enable_sms_mfa
                          send_sms_mfa_code remove_sms_mfa step_up],
      Frontend::Sms => %i[send_sms_code sign_in_with_sms],
      Frontend::Hosted => %i[hosted_sign_in_url exchange_hosted_code handle_hosted_redirect hosted_sign_out_url],
      Frontend::Invitations => %i[lookup_invitation accept_invitation],
      Frontend::Identifiers => %i[list_identifiers start_identifier_change submit_old_code passkey_options_for_change
                                  submit_factor confirm_identifier_change resend_identifier_change_code
                                  cancel_identifier_change make_identifier_primary dispute_identifier_change
                                  restore_identifier_dispute]
    }.freeze
    private_constant :FEATURES

    FEATURES.each do |feature, names|
      names.each do |name|
        define_method(name) { |*args, **kwargs, &block| feature.public_send(name, self, *args, **kwargs, &block) }
      end
    end

    # On the redirect URI, for every social provider and for magic links:
    # a magic link (+fox_magic+) signs in like
    # Frontend::MagicLink.handle_magic_link_redirect, with the verifier
    # #send_magic_link kept and not with +state+ (+link_other_browser+ in
    # another browser than the one that asked; when your application kept the
    # verifier itself, call #handle_magic_link_redirect with it first);
    # anything else is Frontend::Social.handle_redirect. Returns +nil+ when
    # the parameters are not a Fox Login return.
    def handle_redirect(url_or_params, state: nil, code_verifier: nil)
      Frontend::MagicLink.handle_magic_link_redirect(self, url_or_params) ||
        Frontend::Social.handle_redirect(self, url_or_params, state: state, code_verifier: code_verifier)
    end

    # A random PKCE code verifier and its S256 challenge, for the hosted pages
    # and for magic links (Frontend::Hosted.create_pkce).
    def self.create_pkce
      Frontend::Hosted.create_pkce
    end
  end
end
