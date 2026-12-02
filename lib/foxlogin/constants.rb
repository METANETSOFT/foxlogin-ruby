# frozen_string_literal: true

module FoxLogin
  ISSUER = "https://api.foxlogin.app"
  DEFAULT_JWKS_URL = "#{ISSUER}/.well-known/jwks.json"
  ALGORITHMS = ["EdDSA"].freeze
end
