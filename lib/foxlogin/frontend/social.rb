# frozen_string_literal: true

require "uri"
require_relative "../frontend"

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

      module_function

      # The URL that starts Google sign-in; redirect the browser to it.
      # +redirect_uri+ must be one of the application's redirect URLs. Fox
      # Login picks the Google app itself (its own, or the application's own
      # when set up in the dashboard), so the URL is the same in both modes.
      # Keep +state+ in the user's session and compare it on return.
      def google_sign_in_url(fox, redirect_uri:, state: nil, country: nil)
        oauth_sign_in_url(fox, provider: "google", redirect_uri: redirect_uri, state: state, country: country)
      end

      # The URL that starts sign-in with +provider+ ("google", "microsoft",
      # "github" or "apple"); redirect the browser to it. The return is handled
      # by #handle_redirect the same way for every provider. Any other provider
      # raises +invalid_provider+ (status 0, <tt>details["field"] == "provider"</tt>).
      def oauth_sign_in_url(fox, provider:, redirect_uri:, state: nil, country: nil)
        provider = provider.to_s
        unless PROVIDERS.include?(provider)
          raise FoxLogin::Error.new(status: 0, code: "invalid_provider",
                                    message: "Provider must be one of: google, microsoft, github, apple.",
                                    details: { "field" => "provider" })
        end
        query = { "publishable_key" => Internals.publishable_key(fox), "redirect_uri" => redirect_uri }
        query["state"] = state if state && !state.empty?
        query["country"] = country if country && !country.empty?
        Internals.page_url(fox, "#{Internals.entry_host(fox)}/v1/oauth/#{provider}/start?#{URI.encode_www_form(query)}")
      end

      # On the redirect URI: exchanges the +fox_code+ query parameter for a
      # session; returns "signed_in", "mfa_required" or "mfa_setup_required"
      # like Frontend#sign_in (#handle_redirect does this and the other cases
      # for you). Pass the +fox_region+ query parameter as +region+: the code
      # is exchanged at that region's host.
      def exchange_google_code(fox, code:, region: nil)
        host = region && !region.to_s.empty? ? Internals.host_of(fox, region) : Internals.entry_host(fox)
        Internals.complete_sign_in(fox, "/v1/client/oauth/token", { code: code }, host)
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
      # +access_denied+ and +email_not_verified+). Pass the +state+ you kept in
      # the user's session as +state:+; a different one raises +invalid_state+.
      def handle_redirect(fox, url_or_params, state: nil)
        q = Internals.redirect_params(fox, url_or_params)
        magic = q["fox_magic"]
        return nil if magic && !magic.empty?
        return nil unless q.key?("fox_code") || q.key?("fox_status") || q.key?("fox_error")

        if state && !state.to_s.empty? && q["state"] != state.to_s
          raise FoxLogin::Error.new(status: 400, code: "invalid_state",
                                    message: "The sign-in did not start in this browser. Start again.")
        end
        err = q["fox_error"]
        if err && !err.empty?
          raise FoxLogin::Error.new(status: 400, code: err, message: "The sign-in did not finish (#{err}).",
                                    retryable: !%w[access_denied email_not_verified].include?(err))
        end
        case q["fox_status"]
        when "country_required"
          return { "status" => "country_required", "ticket" => q["fox_ticket"] || "" }
        when "profile_required"
          country = q["fox_country"]
          return { "status" => "profile_required", "ticket" => q["fox_ticket"] || "",
                   "fields" => (q["fox_fields"] || "").split(",").reject(&:empty?),
                   "country" => country && !country.empty? ? country : nil }
        end
        exchange_google_code(fox, code: q["fox_code"], region: q["fox_region"])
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
