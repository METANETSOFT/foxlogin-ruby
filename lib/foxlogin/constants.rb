# frozen_string_literal: true

module FoxLogin
  ISSUER = "https://api.foxlogin.app"
  DEFAULT_JWKS_URL = "#{ISSUER}/.well-known/jwks.json"
  EDDSA = "EdDSA"
  ML_DSA_44 = "ML-DSA-44"
  # The token signing algorithms Fox Login uses; everything else is refused.
  ALGORITHMS = [EDDSA, ML_DSA_44].freeze
end
