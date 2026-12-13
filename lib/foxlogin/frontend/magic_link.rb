# frozen_string_literal: true

require_relative "../frontend"

module FoxLogin
  class Frontend
    # Sign-in links by email. Functions that take the client first:
    #
    #   require "foxlogin/frontend/magic_link"
    #
    #   FoxLogin::Frontend::MagicLink.send_magic_link(fox, email: email, redirect_uri: cb)
    #   # on the redirect URI:
    #   FoxLogin::Frontend::MagicLink.handle_magic_link_redirect(fox, request.url)
    module MagicLink
      module_function

      # Emails a sign-in link. +redirect_uri+ is your page the link returns to
      # (one of the application's redirect URLs), with +fox_magic+ and
      # +fox_region+ in the query: #handle_magic_link_redirect signs in there.
      # Always resolves to {"status" => "link_sent"}.
      def send_magic_link(fox, email:, redirect_uri:)
        result = Internals.post(fox, "/v1/client/sign_in/magic_link", { email: email, redirect_uri: redirect_uri },
                                Internals.host_for_email(fox, email))
        Internals.status_of(fox, result, "link_sent")
      end

      # Signs in with the token of a magic link (+fox_magic+) at the region it
      # names (+fox_region+; left out, the entry host). No state check.
      def sign_in_with_magic_link(fox, token:, region: nil)
        host = region && !region.to_s.strip.empty? ? Internals.host_of(fox, region) : Internals.entry_host(fox)
        Internals.complete_sign_in(fox, "/v1/client/sign_in/magic_link/verify", { token: token }, host)
      end

      # On the redirect URI of a magic link: pass the URL or the query
      # parameters. Returns +nil+ unless they carry +fox_magic+; otherwise
      # signs in at +fox_region+ without a state check (the link may be
      # opened in another browser than the one that asked for it), like
      # Frontend#sign_in.
      def handle_magic_link_redirect(fox, url_or_params)
        q = Internals.redirect_params(fox, url_or_params)
        magic = q["fox_magic"]
        return nil if magic.nil? || magic.empty?

        sign_in_with_magic_link(fox, token: magic, region: q["fox_region"])
      end
    end
  end
end
