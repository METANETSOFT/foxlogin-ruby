# frozen_string_literal: true

require "base64"

# Test-only: an Ed25519 key set and signed session tokens for the framework tests.
module WebTokens
  APP = "app_1"
  SIGNING_KEY = Ed25519::SigningKey.generate
  KEYS = {
    "keys" => [{ "kty" => "OKP", "crv" => "Ed25519", "x" => Base64.urlsafe_encode64(SIGNING_KEY.verify_key.to_bytes, padding: false),
                 "kid" => "eu-v1", "alg" => "EdDSA", "use" => "sig" }],
  }.freeze
  OPTIONS = { application_id: APP, keys: KEYS }.freeze

  module_function

  def token(labels = {}, **claims)
    now = Time.now.to_i
    payload = { "iss" => "https://api.foxlogin.app", "sub" => "usr_eu_1", "rgn" => "EU", "app" => APP, "aud" => APP,
                "sid" => "ses_1", "labels" => labels, "iat" => now, "exp" => now + 600 }.merge(claims.transform_keys(&:to_s))
    JWT.encode(payload, SIGNING_KEY, "EdDSA", { kid: "eu-v1" })
  end
end
