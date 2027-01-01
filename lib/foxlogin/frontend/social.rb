# frozen_string_literal: true

require "json"
require "securerandom"
require "uri"
require_relative "../frontend"
require_relative "hosted"

module FoxLogin
  class Frontend
    # Sign-in with Google, Microsoft, GitHub and Apple, and the page the
    # provider returns to. Functions that take the client first:
    #
    #   require "foxlogin/frontend"
    #   require "foxlogin/frontend/social"
    #
    #   fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_...")
    #   url = FoxLogin::Frontend::Social.oauth_sign_in_url(fox, provider: "github", redirect_uri: cb, state: state)
    #   # on the redirect URI:
    #   FoxLogin::Frontend::Social.handle_redirect(fox, request.url, state: session[:fox_state])
    #
    # Magic-link returns are FoxLogin::Frontend::MagicLink.handle_magic_link_redirect;
    # FoxLogin::Client#handle_redirect does both.
    module Social
      # The social sign-in providers #oauth_sign_in_url accepts.
      PROVIDERS = %w[google microsoft github apple].freeze

      # The state and PKCE verifier of a started sign-in, kept in the client's
      # storage for 15 minutes after the last start.
      module Pending
        LIFE_MS = 15 * 60_000
        NAME = "social"

        module_function

        # {"s" => state, "v" => verifier} while live, else nil.
        def live(fox)
          raw = Internals.kept_value(fox, NAME)
          kept = raw && JSON.parse(raw)
          return nil unless kept.is_a?(Hash) && kept["s"].is_a?(String) && kept["v"].is_a?(String) && kept["at"].is_a?(Numeric)

          now_ms - kept["at"] < LIFE_MS ? kept : nil
        rescue JSON::ParserError
          nil
        end

        # [state, code_challenge] of a start URL. A live pair is reused, so a
        # page with one URL per provider button keeps all of them valid.
        def start(fox, state)
          kept = live(fox)
          state = state.to_s
          state = kept ? kept["s"] : SecureRandom.urlsafe_base64(24) if state.empty?
          verifier = kept ? kept["v"] : Hosted.create_pkce["verifier"]
          Internals.keep_value(fox, NAME, JSON.generate("s" => state, "v" => verifier, "at" => now_ms))
          [state, Hosted.pkce_challenge(verifier)]
        end

        def forget(fox)
          Internals.keep_value(fox, NAME, nil)
        end

        def now_ms
          (Time.now.to_f * 1000).to_i
        end
      end
      private_constant :Pending

      module_function

      # The URL that starts Google sign-in; redirect the browser to it.
      # +redirect_uri+ must be one of the application's redirect URLs. Fox
      # Login picks the Google app itself (its own, or the application's own
      # when set up in the dashboard), so the URL is the same in both modes.
      #
      # The URL always carries +state+ and an S256 +code_challenge+: the SDK
      # makes them (or uses your +state+) and keeps them 15 minutes for
      # #handle_redirect. A web backend with many visitors keeps its own per
      # visitor: pass +state+ and +code_challenge+ (Hosted.create_pkce) here,
      # and +state+ and +code_verifier+ on return; nothing is stored then.
      def google_sign_in_url(fox, redirect_uri:, state: nil, country: nil, code_challenge: nil)
        oauth_sign_in_url(fox, provider: "google", redirect_uri: redirect_uri, state: state, country: country,
                               code_challenge: code_challenge)
      end

      # The URL that starts sign-in with +provider+ ("google", "microsoft",
      # "github" or "apple"); redirect the browser to it. The return is handled
      # by #handle_redirect the same way for every provider. Any other provider
      # raises +invalid_provider+ (status 0, <tt>details["field"] == "provider"</tt>).
      def oauth_sign_in_url(fox, provider:, redirect_uri:, state: nil, country: nil, code_challenge: nil)
        provider = provider.to_s
        unless PROVIDERS.include?(provider)
          raise FoxLogin::Error.new(status: 0, code: "invalid_provider",
                                    message: "Provider must be one of: google, microsoft, github, apple.",
                                    details: { "field" => "provider" })
        end
        query = { "publishable_key" => Internals.publishable_key(fox), "redirect_uri" => redirect_uri }
        if code_challenge.to_s.empty?
          state, code_challenge = Pending.start(fox, state)
        elsif state.to_s.empty?
          raise FoxLogin::Error.new(status: 0, code: "invalid_state", message: "Pass state together with code_challenge.")
        end
        query["state"] = state
        query["code_challenge"] = code_challenge
        query["code_challenge_method"] = "S256"
        query["country"] = country if country && !country.empty?
        Internals.page_url(fox, "#{Internals.entry_host(fox)}/v1/oauth/#{provider}/start?#{URI.encode_www_form(query)}")
      end

      # On the redirect URI: exchanges the +fox_code+ query parameter for a
      # session; returns "signed_in", "mfa_required" or "mfa_setup_required"
      # like Frontend#sign_in (#handle_redirect does this and the other cases
      # for you). Pass the +fox_region+ query parameter as +region+: the code
      # is exchanged at that region's host. Sends +code_verifier+, or the one
      # the SDK kept. It does not check +state+: compare it yourself, or use
      # #handle_redirect.
      def exchange_google_code(fox, code:, region: nil, code_verifier: nil)
        kept = code_verifier.to_s.empty? ? Pending.live(fox) : nil
        host = region && !region.to_s.empty? ? Internals.host_of(fox, region) : Internals.entry_host(fox)
        verifier = kept ? kept["v"] : code_verifier.to_s
        body = { code: code }
        body[:code_verifier] = verifier unless verifier.empty?
        result = Internals.complete_sign_in(fox, "/v1/client/oauth/token", body, host)
        Pending.forget(fox) if kept
        result
      end

      # On the redirect URI of a social sign-in: reads the Fox Login query
      # parameters (pass the full URL, or the query parameters as a Hash such
      # as Rails' +params+) and finishes what they ask for. Returns +nil+ when
      # they are not a social sign-in return (a magic link, +fox_magic+, is
      # left to FoxLogin::Frontend::MagicLink.handle_magic_link_redirect);
      # otherwise
      # - signs in (+fox_code+, exchanged at +fox_region+): "signed_in",
      #   "mfa_required" or "mfa_setup_required" like Frontend#sign_in;
      # - {"status" => "country_required", "ticket" => ...}: ask the user's
      #   country, then call #complete_google_sign_up;
      # - {"status" => "profile_required", "ticket" => ..., "fields" => [...],
      #   "country" => "DE" or nil}: ask for the fields (and the country when
      #   nil), then call #complete_google_sign_up.
      # +fox_error+ raises FoxLogin::Error with that code (not retryable for
      # +access_denied+ and +email_not_verified+). The return's +state+ must
      # equal +state:+, or the one the SDK kept when it built the start URL;
      # otherwise, or when there is neither, it raises +invalid_state+.
      def handle_redirect(fox, url_or_params, state: nil, code_verifier: nil)
        q = Internals.redirect_params(fox, url_or_params)
        magic = q["fox_magic"]
        return nil if magic && !magic.empty?
        return nil unless q.key?("fox_code") || q.key?("fox_status") || q.key?("fox_error")

        expected = state.to_s
        expected = Pending.live(fox)&.fetch("s").to_s if expected.empty?
        refused = lambda do
          raise FoxLogin::Error.new(status: 400, code: "invalid_state",
                                    message: "The sign-in did not start in this browser. Start again.")
        end
        refused.call if !expected.empty? && q["state"] != expected
        err = q["fox_error"]
        if err && !err.empty?
          raise FoxLogin::Error.new(status: 400, code: err, message: "The sign-in did not finish (#{err}).",
                                    retryable: !%w[access_denied email_not_verified].include?(err))
        end
        refused.call if expected.empty?
        case q["fox_status"]
        when "country_required"
          return { "status" => "country_required", "ticket" => q["fox_ticket"] || "" }
        when "profile_required"
          country = q["fox_country"]
          return { "status" => "profile_required", "ticket" => q["fox_ticket"] || "",
                   "fields" => (q["fox_fields"] || "").split(",").reject(&:empty?),
                   "country" => country && !country.empty? ? country : nil }
        end
        exchange_google_code(fox, code: q["fox_code"], region: q["fox_region"], code_verifier: code_verifier)
      end

      # New Google user: creates the account and signs in. +country+ is needed
      # unless the redirect carried one (+profile_required+ with a country);
      # +profile+ holds the required fields from +profile_required+ (and
      # optional ones). Field errors (+missing_field+, +invalid_field+,
      # +field_taken+) can be fixed and sent again with the same ticket. A
      # malformed profile phone raises +invalid_field+ before sending.
      def complete_google_sign_up(fox, ticket:, country: nil, profile: nil)
        Internals.check_profile_phone(fox, profile)
        body = { ticket: ticket }
        body[:country] = country if country
        body[:profile] = profile if profile
        Internals.complete_sign_in(fox, "/v1/client/oauth/complete", body)
      end
    end
  end
end
