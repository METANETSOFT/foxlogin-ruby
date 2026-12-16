# frozen_string_literal: true

require "json"
require "ed25519"

module FoxLogin
  # A verification key from a JSON Web Key Set: its algorithm (+EdDSA+ or +ML-DSA-44+) and the key
  # (an Ed25519::VerifyKey, or the raw 1,312-byte ML-DSA-44 public key).
  VerificationKey = Struct.new(:alg, :key)

  # Parses JSON Web Keys into verification keys. Not part of the public API.
  module Jwk
    ED25519_PUBLIC_KEY_BYTES = 32
    ML_DSA_44_PUBLIC_KEY_BYTES = 1312

    class << self
      # A JWKS document ({"keys" => [...]}) or a list of JWKs -> {kid => VerificationKey}. Keys of
      # other kinds, keys not for signing (+use+ other than "sig") and malformed keys are left out.
      def parse_set(jwks)
        list = if jwks.is_a?(Hash)
                 jwks["keys"] || jwks[:keys]
               elsif jwks.is_a?(Array)
                 jwks
               end
        Array(list).each_with_object({}) do |raw, out|
          next unless raw.is_a?(Hash)

          raw = raw.transform_keys(&:to_s)
          kid = raw["kid"]
          next unless kid.is_a?(String) && !kid.empty?

          key = parse(raw)
          out[kid] = key if key
        end
      end

      # One JWK (String keys) -> VerificationKey, or nil.
      def parse(jwk)
        return nil if jwk.key?("use") && jwk["use"] != "sig"

        alg = jwk["alg"]
        if jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519" && (!jwk.key?("alg") || alg == EDDSA || alg == "Ed25519")
          raw = FoxLogin.base64url_decode(jwk["x"])
          return VerificationKey.new(EDDSA, Ed25519::VerifyKey.new(raw)) if raw && raw.bytesize == ED25519_PUBLIC_KEY_BYTES
        elsif jwk["kty"] == "AKP" && alg == ML_DSA_44
          raw = FoxLogin.base64url_decode(jwk["pub"])
          return VerificationKey.new(ML_DSA_44, raw) if raw && raw.bytesize == ML_DSA_44_PUBLIC_KEY_BYTES
        end
        nil
      rescue ArgumentError
        nil
      end
    end
  end

  # Caches the verification keys of each JWKS URL for an hour. A token whose +kid+ is not in the
  # cached set fetches the set again, but not more often than every 30 seconds.
  class JwksCache
    DEFAULT_TTL = 3600 # seconds
    UNKNOWN_KID_COOLDOWN = 30 # seconds

    def initialize(ttl: DEFAULT_TTL)
      @ttl = ttl
      @mutex = Mutex.new
      @entries = {}
    end

    # The VerificationKey for +kid+, or raises +invalid_token+ ("Unknown key id.") or
    # +jwks_fetch_failed+.
    def key_for(url, kid, transport)
      find(url, kid, transport) || raise(FoxLogin.invalid_token("Unknown key id."))
    end

    # The VerificationKey for +kid+ in the set at +url+, or nil when the set has no such key.
    # Raises +jwks_fetch_failed+.
    def find(url, kid, transport)
      now = monotonic_now
      entry = @mutex.synchronize { @entries[url] }
      if entry && now - entry[:fetched_at] < @ttl
        found = entry[:keys][kid]
        return found if found
        # Tokens with made-up key ids must not make us hammer the JWKS endpoint.
        return nil if now - entry[:fetched_at] < UNKNOWN_KID_COOLDOWN
      end

      keys = fetch(url, transport)
      @mutex.synchronize { @entries[url] = { keys: keys, fetched_at: monotonic_now } }
      keys[kid]
    end

    def clear
      @mutex.synchronize { @entries.clear }
    end

    # Makes the cached set of +url+ older by +seconds+. For tests of the refetch cooldown and the
    # cache lifetime.
    # @api private
    def age(url, seconds)
      @mutex.synchronize do
        @entries[url][:fetched_at] -= seconds if @entries[url]
      end
    end

    private

    def fetch(url, transport)
      begin
        response = transport.call("GET", url, headers: { "accept" => "application/json" }, body: nil)
      rescue StandardError => e
        raise FoxLogin::Error.new(status: 0, code: "jwks_fetch_failed",
                                  message: "Could not fetch the JSON Web Key Set: #{e.message}", retryable: true)
      end
      unless response.status == 200
        raise FoxLogin::Error.new(status: response.status, code: "jwks_fetch_failed",
                                  message: "The JWKS endpoint returned HTTP #{response.status}.",
                                  retryable: response.status >= 500)
      end
      data = begin
        JSON.parse(response.body.to_s)
      rescue JSON::ParserError
        nil
      end
      unless data.is_a?(Hash)
        raise FoxLogin::Error.new(status: 0, code: "jwks_fetch_failed", message: "The JSON Web Key Set is not valid JSON.")
      end

      Jwk.parse_set(data)
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
