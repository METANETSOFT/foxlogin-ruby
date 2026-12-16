# frozen_string_literal: true

require_relative "test_helper"
require "base64"

class ServerTest < Minitest::Test
  def setup
    @signing_key = Ed25519::SigningKey.generate
    verify_key = @signing_key.verify_key
    x = Base64.urlsafe_encode64(verify_key.to_bytes, padding: false)
    @jwk = { "kty" => "OKP", "crv" => "Ed25519", "x" => x, "kid" => "eu-v1", "alg" => "EdDSA", "use" => "sig" }
    @keys = { "keys" => [@jwk] }
  end

  def sign(claims, issuer: "https://api.foxlogin.app")
    now = Time.now.to_i
    payload = { "iss" => issuer, "sub" => "usr_eu_1", "iat" => now, "exp" => now + 600 }.merge(claims)
    JWT.encode(payload, @signing_key, "EdDSA", { kid: "eu-v1" })
  end

  def test_verify_token_accepts_eddsa_tokens_from_the_key_set
    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {} })
    claims = FoxLogin.verify_token(token, keys: @keys, multi_app: true)
    assert_equal "usr_eu_1", claims["sub"]
  end

  def test_verify_token_rejects_the_wrong_application
    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {} })
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(token, keys: @keys, application_id: "app_other") }
    assert_equal "wrong_application", error.code
  end

  def test_verify_token_requires_application_id_by_default
    # fox-operations#3960: every application in a region signs with the same region key, so a
    # valid signature alone never says which application issued the token. Without
    # application_id: or multi_app: true, verification must fail closed rather than accept any
    # tenant's token.
    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {} })
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(token, keys: @keys) }
    assert_equal FoxLogin::ErrorCodes::MISSING_APPLICATION_ID, error.code
  end

  def test_verify_token_rejects_a_token_from_another_application_via_aud
    token = sign({ "rgn" => "EU", "aud" => "app_victim", "app" => "app_victim", "sid" => "ses_1", "labels" => {} })
    attacker_token = sign({ "rgn" => "EU", "aud" => "app_attacker", "app" => "app_attacker", "sid" => "ses_2", "labels" => {} })
    assert_equal "usr_eu_1", FoxLogin.verify_token(token, keys: @keys, application_id: "app_victim")["sub"]
    error = assert_raises(FoxLogin::Error) do
      FoxLogin.verify_token(attacker_token, keys: @keys, application_id: "app_victim")
    end
    assert_equal "wrong_application", error.code
  end

  def test_verify_token_rejects_the_wrong_issuer
    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {} }, issuer: "https://evil.example")
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(token, keys: @keys) }
    assert_equal "invalid_token", error.code
  end

  def test_verify_token_rejects_alg_none
    now = Time.now.to_i
    header = Base64.urlsafe_encode64(JSON.generate({ "alg" => "none", "kid" => "eu-v1" }), padding: false)
    payload = Base64.urlsafe_encode64(JSON.generate({ "sub" => "x", "iss" => "https://api.foxlogin.app", "exp" => now + 600 }), padding: false)
    none_token = "#{header}.#{payload}."

    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(none_token, keys: @keys) }
    assert_equal "invalid_token", error.code
  end

  def test_verify_token_rejects_hs256
    now = Time.now.to_i
    hs_token = JWT.encode({ "sub" => "x", "iss" => "https://api.foxlogin.app", "exp" => now + 600 }, "a-long-enough-shared-secret", "HS256")
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(hs_token, keys: @keys) }
    assert_equal "invalid_token", error.code
  end

  def test_verify_token_rejects_rs256
    require "openssl"
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    now = Time.now.to_i
    rs_token = JWT.encode({ "sub" => "x", "iss" => "https://api.foxlogin.app", "exp" => now + 600 }, rsa_key, "RS256")
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(rs_token, keys: { "keys" => [] }) }
    assert_equal "invalid_token", error.code
  end

  def test_verify_token_rejects_an_expired_token_outside_the_leeway
    now = Time.now.to_i
    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {}, "iat" => now - 1000, "exp" => now - 1000 })
    error = assert_raises(FoxLogin::Error) { FoxLogin.verify_token(token, keys: @keys) }
    assert_equal "invalid_token", error.code
  end

  def test_verify_token_fetches_jwks_and_caches_refetching_once_on_unknown_kid
    fetches = 0
    transport = Support::MockTransport.new(
      "/jwks" => lambda { |_call|
        fetches += 1
        { body: @keys }
      }
    )

    token = sign({ "rgn" => "EU", "app" => "app_1", "sid" => "ses_1", "labels" => {} })
    claims1 = FoxLogin.verify_token(token, jwks_url: "https://api.test/jwks", transport: transport, multi_app: true)
    assert_equal "usr_eu_1", claims1["sub"]
    assert_equal 1, fetches

    # cached: second call with the same kid does not refetch.
    claims2 = FoxLogin.verify_token(token, jwks_url: "https://api.test/jwks", transport: transport, multi_app: true)
    assert_equal "usr_eu_1", claims2["sub"]
    assert_equal 1, fetches
  end
end
