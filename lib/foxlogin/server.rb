# frozen_string_literal: true

require "json"
require "openssl"
require "ed25519"

require_relative "version"
require_relative "constants"
require_relative "errors"
require_relative "http"
require_relative "discovery"
require_relative "jwks_cache"

# foxlogin/server: your backend only (secret or organization key).
#
#   require "foxlogin/server"
#
#   claims = FoxLogin.verify_token(bearer, application_id: "app_...")
#   fox = FoxLogin::Server.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
#   fox.users.get("app_...", claims["sub"])
#
# FoxLogin::Server (the Management API client; FoxLogin::Admin is the same
# class) and token verification (FoxLogin.verify_token,
# FoxLogin.require_fresh_auth). It does not load the frontend client.

module FoxLogin
  @jwks_cache = JwksCache.new
  @default_transport = NetHttpTransport.new

  LEEWAY = 60 # seconds
  # An unknown kid reads the discovery document again at most this often.
  UNKNOWN_KID_DOCUMENT_COOLDOWN = 30 # seconds
  ML_DSA_44_SIGNATURE_BYTES = 2420

  class << self
    # Verifies a session token on your backend without calling Fox Login for every request.
    #
    # The key is picked by the token's +kid+ and the token must use that key's own algorithm:
    # +EdDSA+ (Ed25519) or +ML-DSA-44+ (FIPS 204, JWK <tt>kty: "AKP"</tt>). Everything else
    # (+alg: none+, HS256, RS256...), tokens without +kid+ and tokens with +crit+ or +b64+ are
    # refused. ML-DSA-44 is checked by OpenSSL through Ruby's +openssl+ gem, which needs a gem
    # with OpenSSL::PKey.new_raw_public_key on OpenSSL 3.5 or later; without that an ML-DSA-44 token is refused
    # (+invalid_token+, saying ML-DSA-44 is not available), never accepted unchecked. Checks the
    # issuer, +exp+ and +nbf+ (60 second leeway), a non-empty +sub+ and, optionally, that the
    # token belongs to +application_id+.
    #
    # +algorithm:+ pins the application's signing algorithm (+"EdDSA"+ or +"ML-DSA-44"+, the
    # application's +token_alg+): a token signed with the other one is refused. Pass +keys:+ (a
    # JWKS document Hash, a list of JWKs, or a Hash of kid to an Ed25519::VerifyKey / JWK Hash)
    # to verify offline instead of fetching +jwks_url:+ (cached for an hour; an unknown kid
    # refetches it at most every 30 seconds).
    #
    # +application_id:+ is required by default (fox-operations#3960): every application in a
    # region signs with the same region key, so a valid signature alone never says which
    # application issued a token. The token's audience (+aud+, falling back to the legacy +app+
    # claim) must equal it, or verification raises +wrong_application+. Pass +multi_app: true+
    # instead for a backend that deliberately serves more than one of your own applications and
    # compares the audience itself; without either, verification raises
    # +missing_application_id+.
    #
    # Without +keys:+ or +jwks_url:+ the keys come from the discovery document (FoxLogin::Discovery):
    # the key set of every region it lists (+jwks_uris+), and the issuer is the document's
    # (+issuer:+ overrides it). An unknown kid reads the document again at most every 30 seconds,
    # so a key of a region added later is found. +discovery_url:+ reads the document elsewhere
    # (default: the +FOXLOGIN_BASE_URL+ environment variable, else https://api.foxlogin.app),
    # +allowed_hosts:+ lets it name hosts outside foxlogin.app.
    #
    # Each value of the +labels+ claim is a String or an Array of Strings.
    #
    # A token with a non-empty +req+ claim belongs to a sign-in that still has requirements
    # (missing data, an unverified identifier): it is never a signed-in user and raises
    # +requirements_pending+ (403, FoxLogin::Error#requirements).
    #
    # Returns the claims Hash (+sub+, +rgn+, +app+, +sid+, +labels+, and +amr+, +auth_time+,
    # +mfa+, +mfa_time+, +email+, +email_verified+, +phone_number+, +phone_number_verified+,
    # +preferred_username+ when the token has them; +email+ is absent for a user without one),
    # or raises FoxLogin::Error with code +invalid_token+, +wrong_application+,
    # +requirements_pending+, +jwks_fetch_failed+ or +invalid_option+ (an unknown
    # +algorithm:+, status 0).
    def verify_token(token, jwks_url: nil, application_id: nil, multi_app: false, keys: nil, transport: nil, algorithm: nil,
                     issuer: nil, discovery_url: nil, allowed_hosts: nil)
      if algorithm && !ALGORITHMS.include?(algorithm)
        raise FoxLogin::Error.new(status: 0, code: "invalid_option", message: "algorithm must be EdDSA or ML-DSA-44.",
                                  details: { "field" => "algorithm" })
      end

      parts = token.to_s.split(".", -1)
      raise invalid_token("Malformed token.") unless parts.size == 3

      header = decode_object(parts[0], "header")
      alg = header["alg"]
      # Refused before any key or signature is looked at, alg "none" included.
      raise invalid_token("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).") unless ALGORITHMS.include?(alg)
      raise invalid_token("The token uses an extension that is not supported.") if header.key?("crit") || header.key?("b64")

      kid = header["kid"]
      raise invalid_token("The token has no key id.") unless kid.is_a?(String) && !kid.empty?
      if algorithm && algorithm != alg
        raise invalid_token("The application's tokens are signed with #{algorithm}; this token uses #{alg}.")
      end

      key, expected_issuer = find_key(kid, keys, jwks_url, transport, issuer, discovery_url, allowed_hosts)
      raise invalid_token("The token's algorithm is not the algorithm of its key.") unless key.alg == alg

      signature = decode_part(parts[2], "signature")
      signing_input = "#{parts[0]}.#{parts[1]}"
      valid = alg == ML_DSA_44 ? ml_dsa_44_verify(key.key, signature, signing_input) : ed25519_verify(key.key, signature, signing_input)
      raise invalid_token("Signature verification failed.") unless valid

      claims = decode_object(parts[1], "payload")
      check_registered_claims(claims, expected_issuer)
      check_requirements(claims)

      if application_id
        audience = claims["aud"] || claims["app"]
        if audience != application_id
          raise FoxLogin::Error.new(status: 401, code: "wrong_application", message: "The token belongs to another application.")
        end
      elsif !multi_app
        raise FoxLogin::Error.new(
          status: 401,
          code: FoxLogin::ErrorCodes::MISSING_APPLICATION_ID,
          message: "Pass application_id: (or multi_app: true if this backend deliberately serves more than one of your applications)."
        )
      end

      claims
    end

    # Before a sensitive action: raises +step_up_required+ (status 403, <tt>details["factor"]</tt>
    # +"password"+ or +"mfa"+) unless the verified claims show a recent enough sign-in
    # (+max_age+ seconds since +auth_time+) and, with +mfa: true+ or +mfa_max_age+, a second
    # factor (+mfa_max_age+ seconds since +mfa_time+). Send it to the client, which calls
    # Client#step_up and sends the request again. A token without +auth_time+ is not fresh.
    #
    #   claims = FoxLogin.verify_token(token, application_id: "app_...")
    #   FoxLogin.require_fresh_auth(claims, max_age: 300)
    def require_fresh_auth(claims, max_age: nil, mfa: false, mfa_max_age: nil)
      now = Time.now.to_i
      if max_age && !recent?(claims["auth_time"], max_age, now)
        raise step_up_error("password", "Confirm it is you to continue.")
      end
      return unless mfa || mfa_max_age

      raise step_up_error("mfa", "This action needs two-factor authentication.") unless claims["mfa"] == true
      return unless mfa_max_age && !recent?(claims["mfa_time"], mfa_max_age, now)

      raise step_up_error("mfa", "Confirm your two-factor code to continue.")
    end

    # Parses a JWKS document (or a list of JWKs) into {kid => FoxLogin::VerificationKey}: Ed25519
    # (+OKP+) and ML-DSA-44 (+AKP+) keys; other and malformed keys are left out.
    def parse_jwks(jwks)
      Jwk.parse_set(jwks)
    end

    # Empties the in-memory JWKS cache (tests).
    def clear_jwks_cache
      @jwks_cache.clear
    end

    # Whether this Ruby can verify ML-DSA-44 (Ruby's openssl gem with
    # OpenSSL::PKey.new_raw_public_key on OpenSSL 3.5 or later).
    def ml_dsa_44_available?
      return @ml_dsa_44_available unless @ml_dsa_44_available.nil?

      @ml_dsa_44_available =
        begin
          OpenSSL::PKey.respond_to?(:new_raw_public_key) &&
            !OpenSSL::PKey.new_raw_public_key(ML_DSA_44, "\0".b * Jwk::ML_DSA_44_PUBLIC_KEY_BYTES).nil?
        rescue StandardError
          false
        end
    end

    # Raises +requirements_pending+ (403) for claims with a non-empty +req+ claim (a restricted
    # token of a sign-in that still has requirements).
    # @api private
    def check_requirements(claims)
      req = claims.is_a?(Hash) ? claims["req"] : nil
      list = req.is_a?(Array) ? req : [req]
      list = list.reject { |r| r.nil? || r.to_s.empty? }
      return if list.empty?

      raise FoxLogin::Error.new(status: 403, code: "requirements_pending",
                                message: "This sign-in still has requirements to meet; the token is not a signed-in user.",
                                details: { "requirements" => list.map(&:to_s) })
    end

    # @api private
    def invalid_token(message)
      FoxLogin::Error.new(status: 401, code: "invalid_token", message: message)
    end

    # Strict base64url without padding -> bytes, or nil.
    # @api private
    def base64url_decode(value)
      return nil unless value.is_a?(String) && value.match?(/\A[A-Za-z0-9_-]*\z/) && value.size % 4 != 1

      padded = value.tr("-_", "+/") + ("=" * ((4 - (value.size % 4)) % 4))
      padded.unpack1("m0")
    rescue ArgumentError
      nil
    end

    private

    def ed25519_verify(verify_key, signature, input)
      return false unless signature.bytesize == 64

      verify_key.verify(signature, input)
    rescue Ed25519::VerifyError, ArgumentError
      false
    end

    def ml_dsa_44_verify(public_key, signature, input)
      unless ml_dsa_44_available?
        raise invalid_token("ML-DSA-44 is not available in this Ruby (it needs an openssl gem with " \
                            "OpenSSL::PKey.new_raw_public_key on OpenSSL 3.5 or later; this one has openssl gem " \
                            "#{OpenSSL::VERSION} on #{OpenSSL::OPENSSL_LIBRARY_VERSION}), so this token cannot be verified.")
      end
      return false unless signature.bytesize == ML_DSA_44_SIGNATURE_BYTES

      # Pure ML-DSA with an empty context: no digest.
      OpenSSL::PKey.new_raw_public_key(ML_DSA_44, public_key).verify(nil, signature, input)
    rescue OpenSSL::PKey::PKeyError
      false
    end

    def check_registered_claims(claims, issuer)
      now = Time.now.to_i
      raise invalid_token("Unexpected issuer.") unless claims["iss"] == issuer

      exp = claims["exp"]
      raise invalid_token("The token has no expiry.") unless exp.is_a?(Integer)
      raise invalid_token("Token has expired.") if now - LEEWAY >= exp

      if claims.key?("nbf")
        nbf = claims["nbf"]
        raise invalid_token("The token is not valid yet.") unless nbf.is_a?(Integer) && nbf - LEEWAY <= now
      end
      sub = claims["sub"]
      raise invalid_token("The token has no subject.") unless sub.is_a?(String) && !sub.empty?
    end

    def decode_object(part, what)
      decoded = JSON.parse(decode_part(part, what))
      raise invalid_token("Malformed token #{what}.") unless decoded.is_a?(Hash)

      decoded
    rescue JSON::ParserError
      raise invalid_token("Malformed token #{what}.")
    end

    def decode_part(part, what)
      base64url_decode(part) || raise(invalid_token("Malformed token #{what}."))
    end

    # [key, issuer]. Without +keys:+ or +jwks_url:+ the key is looked up in the key set of every
    # region the discovery document lists, and the issuer is the document's.
    def find_key(kid, keys, jwks_url, transport, issuer, discovery_url, allowed_hosts)
      return [injected_key(keys, kid), issuer || ISSUER] if keys
      return [@jwks_cache.key_for(jwks_url, kid, transport || @default_transport), issuer || ISSUER] if jwks_url

      # Explicit discovery_url wins; then FOXLOGIN_BASE_URL; then the built-in host.
      env = discovery_url.to_s.strip.empty? ? Discovery.env_base_url : nil
      discovery = Discovery.shared(discovery_url || env || Discovery::DEFAULT_BASE_URL,
                                   HostPolicy.new([discovery_url, env], allowed_hosts || []),
                                   transport || Discovery.default_transport)
      doc = discovery.get
      key = key_in(doc["jwks_uris"], kid, transport || @default_transport)
      unless key
        # A key of a region added later: read the document again (at most every 30 s), then its
        # key sets.
        discovery.refresh_if_older(UNKNOWN_KID_DOCUMENT_COOLDOWN)
        doc = discovery.current
        key = key_in(doc["jwks_uris"], kid, transport || @default_transport)
      end
      raise invalid_token("Unknown key id.") unless key

      [key, issuer || doc["issuer"]]
    end

    # The key in any of these key sets. A set that cannot be read is skipped; when none holds the
    # key and one could not be read, that error is raised.
    def key_in(urls, kid, transport)
      error = nil
      (urls.empty? ? [DEFAULT_JWKS_URL] : urls).each do |url|
        found = begin
          @jwks_cache.find(url, kid, transport)
        rescue FoxLogin::Error => e
          error ||= e
          nil
        end
        return found if found
      end
      raise error if error

      nil
    end

    def injected_key(keys, kid)
      found = normalize_keys(keys)[kid]
      found || raise(invalid_token("Unknown key id."))
    end

    def normalize_keys(keys)
      if keys.is_a?(Array) || (keys.is_a?(Hash) && (keys["keys"].is_a?(Array) || keys[:keys].is_a?(Array)))
        return Jwk.parse_set(keys)
      end
      raise TypeError, "keys must be a JWKS document ({'keys' => [...]}), a list of JWKs or a Hash of kid to key" unless keys.is_a?(Hash)

      keys.each_with_object({}) do |(kid, raw), out|
        key = if raw.is_a?(Ed25519::VerifyKey)
                VerificationKey.new(EDDSA, raw)
              elsif raw.is_a?(Hash)
                Jwk.parse(raw.transform_keys(&:to_s))
              end
        out[kid.to_s] = key if key
      end
    end

    def recent?(at, limit, now)
      at.is_a?(Integer) && at.positive? && now - at <= limit
    end

    def step_up_error(factor, message)
      FoxLogin::Error.new(status: 403, code: "step_up_required", message: message, details: { "factor" => factor })
    end
  end
end

require_relative "admin"
