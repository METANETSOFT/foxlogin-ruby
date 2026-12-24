# frozen_string_literal: true

require "digest"
require "openssl"
require "securerandom"
require "uri"
require_relative "../frontend"

module FoxLogin
  class Frontend
    # The sign-in pages Fox Login hosts (PKCE). Functions that take the client
    # first:
    #
    #   require "foxlogin/frontend/hosted"
    #
    #   pkce = FoxLogin::Frontend::Hosted.create_pkce
    #   url = FoxLogin::Frontend::Hosted.hosted_sign_in_url(fox, redirect_uri: cb, state: state,
    #                                                       code_challenge: pkce["challenge"])
    #   # on the redirect URI:
    #   FoxLogin::Frontend::Hosted.handle_hosted_redirect(fox, request.url, state: state,
    #                                                     code_verifier: pkce["verifier"], redirect_uri: cb)
    module Hosted
      # The pages Fox Login hosts (#hosted_sign_in_url).
      PAGES = %w[sign-in sign-up reset-password].freeze

      module_function

      # A random PKCE code verifier (43 characters) and its S256 challenge:
      # {"verifier", "challenge"}, for the hosted pages and for magic links.
      # Keep the verifier (in the user's session) until the return.
      def create_pkce
        verifier = SecureRandom.urlsafe_base64(32, false)
        { "verifier" => verifier, "challenge" => pkce_challenge(verifier) }
      end

      # The S256 challenge of a PKCE verifier (RFC 7636): base64url, no padding.
      def pkce_challenge(verifier) # :nodoc:
        [Digest::SHA256.digest(verifier)].pack("m0").tr("+/", "-_").delete("=")
      end

      # The URL of a page Fox Login hosts for the application; redirect the
      # browser to it. +page+ is "sign-in" (default), "sign-up" or
      # "reset-password"; +locale+ "en", "tr" or "de". Keep +state+ (required)
      # and the PKCE verifier; the page returns to +redirect_uri+ with "code",
      # "state" and "fox_region" for #handle_hosted_redirect.
      def hosted_sign_in_url(fox, redirect_uri:, state:, code_challenge:, page: "sign-in", locale: nil)
        page = page.to_s.empty? ? "sign-in" : page.to_s
        unless PAGES.include?(page)
          raise FoxLogin::Error.new(status: 0, code: "invalid_field",
                                    message: "page must be sign-in, sign-up or reset-password.",
                                    details: { "field" => "page" })
        end
        if state.to_s.empty?
          raise FoxLogin::Error.new(status: 0, code: "invalid_state",
                                    message: "state is required: keep it and compare it on return.")
        end

        query = { "publishable_key" => Internals.publishable_key(fox), "redirect_uri" => redirect_uri, "state" => state,
                  "code_challenge" => code_challenge, "code_challenge_method" => "S256" }
        query["locale"] = locale if locale && !locale.empty?
        Internals.page_url(fox, "#{Internals.entry_host(fox)}/hosted/#{page}?#{URI.encode_www_form(query)}")
      end

      # Exchanges the code a hosted page returned for a session at the region in
      # "fox_region" (+region+; left out, the entry host), like Frontend#sign_in.
      # A refused code is +invalid_grant+ (400) with <tt>details["reason"]</tt>.
      def exchange_hosted_code(fox, code:, code_verifier:, redirect_uri:, region: nil)
        host = region && !region.to_s.strip.empty? ? Internals.host_of(fox, region) : Internals.entry_host(fox)
        Internals.complete_sign_in(fox, "/v1/client/hosted/token",
                                   { code: code, code_verifier: code_verifier, redirect_uri: redirect_uri }, host)
      end

      # On the page a hosted page returns to: pass its URL or query params and
      # what you kept. Returns +nil+ without a "code"; raises +invalid_state+
      # (400) unless the returned "state" equals +state+ (compared in constant
      # time, before anything is sent); otherwise exchanges the code at
      # "fox_region" and signs in.
      def handle_hosted_redirect(fox, url_or_params, state:, code_verifier:, redirect_uri:)
        q = Internals.redirect_params(fox, url_or_params)
        code = q["code"]
        return nil if code.nil? || code.empty?

        returned = q["state"]
        kept = state.to_s
        unless !kept.empty? && returned.is_a?(String) && returned.bytesize == kept.bytesize &&
               OpenSSL.fixed_length_secure_compare(returned, kept)
          raise FoxLogin::Error.new(status: 400, code: "invalid_state",
                                    message: "The sign-in did not start in this browser. Start again.")
        end

        exchange_hosted_code(fox, code: code, code_verifier: code_verifier, redirect_uri: redirect_uri, region: q["fox_region"])
      end

      # The URL of the hosted sign-out page for the current session, at the
      # user's region; nil when nobody is signed in or the stored session has
      # no id (stored before 0.10.0).
      def hosted_sign_out_url(fox, redirect_uri:, state: nil, locale: nil)
        session = Internals.current_session(fox)
        return nil unless session && session.session_id.is_a?(String) && !session.session_id.empty?

        query = { "publishable_key" => Internals.publishable_key(fox), "redirect_uri" => redirect_uri,
                  "session_id" => session.session_id }
        query["state"] = state if state && !state.empty?
        query["locale"] = locale if locale && !locale.empty?
        Internals.page_url(fox, "#{Internals.session_host(fox)}/hosted/sign-out?#{URI.encode_www_form(query)}")
      end
    end
  end
end
