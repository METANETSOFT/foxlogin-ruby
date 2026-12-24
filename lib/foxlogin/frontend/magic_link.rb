# frozen_string_literal: true

require "json"

require_relative "../frontend"
require_relative "hosted"

module FoxLogin
  class Frontend
    # Sign-in links by email, and the six-digit code of the same email for a
    # link opened on another device. A link only signs in the browser that
    # asked for it (PKCE, S256). Functions that take the client first:
    #
    #   require "foxlogin/frontend/magic_link"
    #
    #   FoxLogin::Frontend::MagicLink.send_magic_link(fox, email: email, redirect_uri: cb)
    #   # on the redirect URI:
    #   FoxLogin::Frontend::MagicLink.handle_magic_link_redirect(fox, request.url)
    module MagicLink
      NOT_GIVEN = Object.new.freeze
      private_constant :NOT_GIVEN

      # The PKCE verifier #send_magic_link keeps in the client's storage.
      module Verifier
        # A magic link lives 15 minutes; its verifier is kept that long after the last request.
        LIFE_MS = 15 * 60_000
        NAME = "magic"

        module_function

        # The live kept verifier or a new one, kept from now.
        def keep(fox)
          verifier = live(fox) || Hosted.create_pkce["verifier"]
          Internals.keep_value(fox, NAME, JSON.generate("v" => verifier, "at" => now_ms))
          verifier
        end

        # Yields the caller's verifier, else the kept one (nil without a live
        # one). The kept one is removed when the sign-in succeeds; an error
        # keeps it for another try.
        def use(fox, own)
          own = nil if own.to_s.empty?
          result = yield(own || live(fox))
          Internals.keep_value(fox, NAME, nil) unless own
          result
        end

        # The kept verifier; nil when there is none, it is malformed or 15
        # minutes have passed.
        def live(fox)
          raw = Internals.kept_value(fox, NAME)
          kept = raw && JSON.parse(raw)
          return nil unless kept.is_a?(Hash)

          verifier = kept["v"]
          at = kept["at"]
          return nil unless verifier.is_a?(String) && verifier.match?(/\A[A-Za-z0-9._~-]{43,128}\z/) && at.is_a?(Numeric)

          now_ms - at < LIFE_MS ? verifier : nil
        rescue JSON::ParserError
          nil
        end

        def now_ms
          (Time.now.to_f * 1000).to_i
        end
      end
      private_constant :Verifier

      module_function

      # Emails a sign-in link. +redirect_uri+ is your page the link returns to
      # (one of the application's redirect URLs), with +fox_magic+ and
      # +fox_region+ in the query: #handle_magic_link_redirect signs in there.
      # Always resolves to {"status" => "link_sent"}.
      #
      # The link works once, for 15 minutes, and only for the visitor who
      # asked: the SDK keeps a PKCE verifier in the client's +storage+ and
      # sends its challenge. Asking again keeps the verifier, so an earlier
      # link still works. The email also carries a six-digit code for
      # #sign_in_with_magic_link_code.
      #
      # A client holds one verifier. When one client serves several visitors
      # (a web backend), keep the verifier yourself: pass the "challenge" of
      # Hosted.create_pkce as +code_challenge+ (nothing is stored then), keep
      # the "verifier" in the visitor's own session and pass it as
      # +code_verifier+ when they return.
      def send_magic_link(fox, email:, redirect_uri:, code_challenge: nil)
        host = Internals.host_for_email(fox, email)
        challenge = code_challenge.to_s
        challenge = Hosted.pkce_challenge(Verifier.keep(fox)) if challenge.empty?
        result = Internals.post(fox, "/v1/client/sign_in/magic_link",
                                { email: email, redirect_uri: redirect_uri, code_challenge: challenge }, host)
        Internals.status_of(fox, result, "link_sent")
      end

      # Signs in with the token of a magic link (+fox_magic+) at the region it
      # names (+fox_region+; left out, the entry host), with the verifier
      # #send_magic_link kept, or +code_verifier+ when your application kept
      # it.
      #
      # Opened by somebody who did not ask for the link, it raises
      # +link_other_browser+ (400): nobody is signed in and the link stays
      # usable in the browser that asked.
      def sign_in_with_magic_link(fox, token:, region: nil, code_verifier: nil)
        host = region && !region.to_s.strip.empty? ? Internals.host_of(fox, region) : Internals.entry_host(fox)
        Verifier.use(fox, code_verifier) do |verifier|
          body = { token: token }
          body[:code_verifier] = verifier if verifier
          Internals.complete_sign_in(fox, "/v1/client/sign_in/magic_link/verify", body, host)
        end
      end

      # For an email opened on another device: the six-digit code from the same
      # email, typed into the browser that asked for the link, signs that
      # browser in. Returns the same as Frontend#sign_in.
      #
      # Raises +magic_link_not_started+ (status 0, nothing is sent) when there
      # is no live verifier and no +code_verifier+ was passed, +invalid_code+
      # for a wrong code and +too_many_wrong_codes+ (wait +retry_after+
      # seconds; the link itself keeps working).
      def sign_in_with_magic_link_code(fox, email:, code:, code_verifier: nil)
        Verifier.use(fox, code_verifier) do |verifier|
          unless verifier
            raise FoxLogin::Error.new(status: 0, code: "magic_link_not_started",
                                      message: "This browser did not ask for a sign-in link, or asked more than 15 " \
                                               "minutes ago. Send a new link.")
          end

          Internals.complete_sign_in(fox, "/v1/client/sign_in/magic_link/code",
                                     { email: email, code: code, code_verifier: verifier },
                                     Internals.host_for_email(fox, email))
        end
      end

      # On the redirect URI of a magic link: pass the URL or the query
      # parameters. Returns +nil+ unless they carry +fox_magic+; otherwise
      # signs in at +fox_region+ like #sign_in_with_magic_link, with the
      # verifier the client kept or +code_verifier+. Opened in another browser
      # than the one that asked, it raises +link_other_browser+: nobody is
      # signed in and the link stays usable.
      def handle_magic_link_redirect(fox, url_or_params = NOT_GIVEN, code_verifier: nil, **params)
        # Parameters written without braces ("fox_magic" => ...) arrive as keywords.
        if url_or_params.equal?(NOT_GIVEN)
          raise ArgumentError, "pass the URL or the query parameters" if params.empty?

          url_or_params = params
        elsif !params.empty?
          raise ArgumentError, "unknown keywords: #{params.keys.map(&:inspect).join(", ")}"
        end
        q = Internals.redirect_params(fox, url_or_params)
        magic = q["fox_magic"]
        return nil if magic.nil? || magic.empty?

        sign_in_with_magic_link(fox, token: magic, region: q["fox_region"], code_verifier: code_verifier)
      end
    end
  end
end
