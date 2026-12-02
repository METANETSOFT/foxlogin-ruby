# frozen_string_literal: true

require "jwt"
require "jwt/eddsa"
require "ed25519"

module FoxLogin
  # Caches JWKS verify keys per URL for an hour; refetches once on an
  # unknown kid.
  class JwksCache
    DEFAULT_TTL = 3600 # seconds

    def initialize(ttl: DEFAULT_TTL)
      @ttl = ttl
      @mutex = Mutex.new
      @entries = {}
    end

    def key_for(url, kid, transport)
      now = monotonic_now
      entry = @mutex.synchronize { @entries[url] }
      if entry && (now - entry[:fetched_at] < @ttl)
        found = pick(entry[:keys], kid)
        return found if found
      end

      # No cache, expired, or unknown kid: (re)fetch once.
      keys = fetch(url, transport)
      @mutex.synchronize { @entries[url] = { keys: keys, fetched_at: now } }
      found = pick(keys, kid)
      return found if found

      raise FoxLogin::Error.new(
        status: 401,
        code: "invalid_token",
        message: "No signing key for kid=#{kid.inspect}."
      )
    end

    private

    def pick(keys, kid)
      return keys[kid] if kid

      keys.size == 1 ? keys.values.first : nil
    end

    def fetch(url, transport)
      response = transport.call("GET", url, headers: { "accept" => "application/json" }, body: nil)
      Http.raise_for_error(response)
      data = Http.parse_json(response) || {}
      keys = {}
      Array(data["keys"]).each do |raw|
        next unless raw.is_a?(Hash)

        kid = raw["kid"] || raw[:kid]
        next unless kid

        begin
          keys[kid.to_s] = JWT::EdDSA::JWK::OKP.new(raw).verify_key
        rescue StandardError
          next
        end
      end
      keys
    rescue FoxLogin::Error
      raise
    rescue StandardError => e
      raise FoxLogin::Error.new(
        status: 0,
        code: "network_error",
        message: "Could not fetch JWKS: #{e.message}",
        retryable: true
      )
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
