# frozen_string_literal: true

require "jwt"
require "jwt/eddsa"
require "ed25519"

module FoxLogin
  @jwks_cache = JwksCache.new
  @default_transport = NetHttpTransport.new

  class << self
    # Verifies a session token on your backend without calling Fox Login
    # for every request.
    #
    # EdDSA (Ed25519) only; rejects +alg: none+, +HS256+, +RS256+ and
    # anything else. Checks issuer and expiry (60 second leeway) and,
    # optionally, that the token belongs to +application_id+.
    #
    # Pass +keys:+ (a JWKS document Hash, or a Hash of kid to an
    # Ed25519::VerifyKey / JWK Hash) to verify offline in tests instead of
    # fetching +jwks_url:+.
    #
    # Returns the claims Hash, or raises FoxLogin::Error with code
    # +invalid_token+ or +wrong_application+.
    def verify_token(token, jwks_url: nil, application_id: nil, keys: nil, transport: nil)
      header = JWT.decode(token, nil, false).last

      unless ALGORITHMS.include?(header["alg"])
        raise FoxLogin::Error.new(
          status: 401,
          code: "invalid_token",
          message: "Unsupported algorithm: #{header["alg"].inspect}"
        )
      end

      verify_key =
        if keys
          key_for_injected(keys, header["kid"])
        else
          url = jwks_url || DEFAULT_JWKS_URL
          @jwks_cache.key_for(url, header["kid"], transport || @default_transport)
        end

      claims = JWT.decode(
        token,
        verify_key,
        true,
        algorithm: "EdDSA",
        iss: ISSUER,
        verify_iss: true,
        exp_leeway: 60,
        required_claims: %w[exp iss]
      ).first

      if application_id && claims["app"] != application_id
        raise FoxLogin::Error.new(
          status: 401,
          code: "wrong_application",
          message: "The token belongs to another application."
        )
      end

      claims
    rescue FoxLogin::Error
      raise
    rescue JWT::DecodeError, ArgumentError, TypeError => e
      raise FoxLogin::Error.new(status: 401, code: "invalid_token", message: e.message)
    end

    private

    def key_for_injected(keys, kid)
      normalized = normalize_keys(keys)
      found = kid ? normalized[kid.to_s] : nil
      found ||= normalized.values.first if normalized.size == 1
      unless found
        raise FoxLogin::Error.new(status: 401, code: "invalid_token", message: "No signing key for this token.")
      end

      found
    end

    def normalize_keys(keys)
      list = keys.is_a?(Hash) && keys["keys"].is_a?(Array) ? keys["keys"] : nil
      if list
        list.each_with_object({}) do |raw, out|
          kid = raw.is_a?(Hash) ? (raw["kid"] || raw[:kid]) : nil
          out[kid.to_s] = to_verify_key(raw) if kid
        end
      elsif keys.is_a?(Hash)
        keys.each_with_object({}) { |(kid, raw), out| out[kid.to_s] = to_verify_key(raw) }
      else
        raise TypeError, "keys must be a JWKS document ({'keys' => [...]}) or a Hash of kid to key"
      end
    end

    def to_verify_key(raw)
      return raw if raw.is_a?(Ed25519::VerifyKey)

      JWT::EdDSA::JWK::OKP.new(raw).verify_key
    end
  end
end
