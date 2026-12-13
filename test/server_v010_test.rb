# frozen_string_literal: true

require_relative "test_helper"
require "base64"

# SDK contract 0.10 verification: key by kid, the key's own algorithm, ML-DSA-44 keys (through
# OpenSSL, failing closed where the runtime lacks it), the pinned algorithm, registered claims,
# the JWKS cache and require_fresh_auth.
class ServerV010Test < Minitest::Test
  FIXTURE = JSON.parse(File.read(File.join(__dir__, "fixtures", "rfc9964-ml-dsa-44.json")))

  def setup
    @signing = { "eu-v1" => Ed25519::SigningKey.generate, "eu-v2" => Ed25519::SigningKey.generate }
  end

  def b64(raw)
    Base64.urlsafe_encode64(raw, padding: false)
  end

  def okp(kid, extra = {})
    { "kty" => "OKP", "crv" => "Ed25519", "kid" => kid, "alg" => "EdDSA", "use" => "sig",
      "x" => b64(@signing[kid].verify_key.to_bytes) }.merge(extra)
  end

  def claims(extra = {})
    now = Time.now.to_i
    { "iss" => FoxLogin::ISSUER, "sub" => "usr_eu_1", "rgn" => "EU", "app" => "app_1", "sid" => "ses_1",
      "labels" => {}, "iat" => now, "exp" => now + 600 }.merge(extra)
  end

  def sign(payload, header: { "alg" => "EdDSA", "kid" => "eu-v1" }, with: "eu-v1")
    input = "#{b64(JSON.generate(header))}.#{b64(JSON.generate(payload))}"
    "#{input}.#{b64(@signing[with].sign(input))}"
  end

  def refused(code = "invalid_token", message = nil, &block)
    error = assert_raises(FoxLogin::Error, &block)
    assert_equal code, error.code, error.message
    assert_includes error.message, message if message
    error
  end

  def test_picks_the_key_by_kid_in_a_multi_key_set_and_reads_the_new_claims
    jwks = { "keys" => [okp("eu-v1"), okp("eu-v2"), FIXTURE["jwk"]] }
    token = sign(claims("amr" => %w[pwd totp], "auth_time" => 1_797_000_000, "mfa" => true, "mfa_time" => 1_797_000_100,
                        "email" => "a@b.com", "email_verified" => true),
                 header: { "alg" => "EdDSA", "kid" => "eu-v2", "typ" => "JWT" }, with: "eu-v2")
    got = FoxLogin.verify_token(token, keys: jwks, application_id: "app_1")
    assert_equal %w[pwd totp], got["amr"]
    assert_equal 1_797_000_000, got["auth_time"]
    assert_equal true, got["mfa"]
    assert_equal "a@b.com", got["email"]

    # Signed with eu-v1 but naming eu-v2: refused.
    swapped = sign(claims, header: { "alg" => "EdDSA", "kid" => "eu-v2" }, with: "eu-v1")
    refused("invalid_token", "Signature") { FoxLogin.verify_token(swapped, keys: jwks) }

    # A list of JWKs and a Hash of kid to Ed25519::VerifyKey work too.
    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims), keys: [okp("eu-v1")], multi_app: true)["sub"]
    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims), keys: { "eu-v1" => @signing["eu-v1"].verify_key }, multi_app: true)["sub"]
  end

  def test_ml_dsa_44_is_verified_by_openssl_or_fails_closed
    jwks = { "keys" => [FIXTURE["jwk"]] }
    key = FoxLogin.parse_jwks(jwks)[FIXTURE["jwk"]["kid"]]
    assert_equal "ML-DSA-44", key.alg
    assert_equal [FIXTURE["raw_public_key"]].pack("H*"), key.key

    if FoxLogin.ml_dsa_44_available?
      # The RFC 9964 example signs a text, not claims: the signature passes, the payload is refused.
      refused("invalid_token", "Malformed token payload") { FoxLogin.verify_token(FIXTURE["jws"], keys: jwks) }
      head, body, sig = FIXTURE["jws"].split(".")
      raw = Base64.urlsafe_decode64(sig + ("=" * ((4 - (sig.size % 4)) % 4)))
      raw.setbyte(0, raw.getbyte(0) ^ 1)
      tampered = "#{head}.#{body}.#{b64(raw)}"
      refused("invalid_token", "Signature verification failed") { FoxLogin.verify_token(tampered, keys: jwks) }
    else
      refused("invalid_token", "ML-DSA-44 is not available") { FoxLogin.verify_token(FIXTURE["jws"], keys: jwks) }
    end
  end

  def test_the_tokens_algorithm_must_be_its_keys_algorithm
    ml_kid = FIXTURE["jwk"]["kid"]
    jwks = { "keys" => [okp("eu-v1"), FIXTURE["jwk"]] }
    ed_on_ml = sign(claims, header: { "alg" => "EdDSA", "kid" => ml_kid })
    refused("invalid_token", "not the algorithm of its key") { FoxLogin.verify_token(ed_on_ml, keys: jwks) }
    ml_on_ed = sign(claims, header: { "alg" => "ML-DSA-44", "kid" => "eu-v1" })
    refused("invalid_token", "not the algorithm of its key") { FoxLogin.verify_token(ml_on_ed, keys: jwks) }

    odd = FoxLogin.parse_jwks("keys" => [
      okp("eu-v1", "alg" => "ML-DSA-44"),
      { "kty" => "AKP", "alg" => "EdDSA", "kid" => "x", "pub" => b64("a" * 1312) },
      { "kty" => "AKP", "alg" => "ML-DSA-44", "kid" => "short", "pub" => b64("abc") },
      okp("eu-v2", "use" => "enc"),
      { "kty" => "RSA", "kid" => "rsa", "n" => "AQAB", "e" => "AQAB" }
    ])
    assert_equal({}, odd)
  end

  def test_header_rules_and_the_pinned_algorithm
    jwks = { "keys" => [okp("eu-v1"), FIXTURE["jwk"]] }
    refused("invalid_token", "no key id") { FoxLogin.verify_token(sign(claims, header: { "alg" => "EdDSA" }), keys: jwks) }
    refused("invalid_token", "extension") do
      FoxLogin.verify_token(sign(claims, header: { "alg" => "EdDSA", "kid" => "eu-v1", "crit" => ["exp"] }), keys: jwks)
    end
    refused { FoxLogin.verify_token(sign(claims, header: { "alg" => "EdDSA", "kid" => "eu-v1", "b64" => false }), keys: jwks) }
    refused { FoxLogin.verify_token(sign(claims, header: { "alg" => "RS256", "kid" => "eu-v1" }), keys: jwks) }
    refused("invalid_token", "Malformed") { FoxLogin.verify_token("a.b", keys: jwks) }
    refused("invalid_token", "Unknown key id") do
      FoxLogin.verify_token(sign(claims, header: { "alg" => "EdDSA", "kid" => "nope" }), keys: jwks)
    end

    good = sign(claims)
    assert_equal "usr_eu_1", FoxLogin.verify_token(good, keys: jwks, algorithm: "EdDSA", multi_app: true)["sub"]
    refused("invalid_token", "The application's tokens are signed with ML-DSA-44; this token uses EdDSA.") do
      FoxLogin.verify_token(good, keys: jwks, algorithm: "ML-DSA-44")
    end
    bad = refused("invalid_option") { FoxLogin.verify_token(good, keys: jwks, algorithm: "RS256") }
    assert_equal 0, bad.status
    assert_equal "algorithm", bad.details["field"]
  end

  def test_registered_claims
    jwks = { "keys" => [okp("eu-v1")] }
    now = Time.now.to_i
    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims("exp" => now - 30)), keys: jwks, multi_app: true)["sub"]
    refused("invalid_token", "expired") { FoxLogin.verify_token(sign(claims("exp" => now - 90)), keys: jwks, multi_app: true) }
    refused("invalid_token", "not valid yet") { FoxLogin.verify_token(sign(claims("nbf" => now + 600)), keys: jwks, multi_app: true) }
    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims("nbf" => now + 30)), keys: jwks, multi_app: true)["sub"]
    refused("invalid_token", "subject") { FoxLogin.verify_token(sign(claims("sub" => "")), keys: jwks, multi_app: true) }
    refused("invalid_token", "expiry") { FoxLogin.verify_token(sign(claims.reject { |k, _| k == "exp" }), keys: jwks, multi_app: true) }
    refused("invalid_token", "expiry") { FoxLogin.verify_token(sign(claims("exp" => "soon")), keys: jwks, multi_app: true) }
  end

  def test_jwks_cache_refetch_cooldown_and_fetch_failures
    url = "https://jwks.test/v010.json"
    answers = [
      { body: { "keys" => [okp("eu-v1")] } },
      { body: { "keys" => [okp("eu-v1"), okp("eu-v2")] } },
      { status: 503, body: { "error" => "down" } }
    ]
    transport = Support::MockTransport.new("/v010.json" => ->(_call) { answers.shift })
    options = { jwks_url: url, transport: transport, multi_app: true }

    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims), **options)["sub"]
    assert_equal "usr_eu_1", FoxLogin.verify_token(sign(claims), **options)["sub"]
    assert_equal 1, transport.calls.size, "the key set is cached"

    v2 = sign(claims, header: { "alg" => "EdDSA", "kid" => "eu-v2" }, with: "eu-v2")
    refused("invalid_token", "Unknown key id") { FoxLogin.verify_token(v2, **options) }
    assert_equal 1, transport.calls.size, "no refetch within 30 seconds"

    FoxLogin.instance_variable_get(:@jwks_cache).age(url, 31)
    assert_equal "usr_eu_1", FoxLogin.verify_token(v2, **options)["sub"]
    assert_equal 2, transport.calls.size

    FoxLogin.clear_jwks_cache
    error = refused("jwks_fetch_failed") { FoxLogin.verify_token(v2, **options) }
    assert_equal 503, error.status
    assert error.retryable

    failing = Object.new
    def failing.call(*, **) = raise(IOError, "connection refused")
    error = refused("jwks_fetch_failed") { FoxLogin.verify_token(v2, jwks_url: "https://jwks.test/down", transport: failing) }
    assert_equal 0, error.status
    assert error.retryable
  end

  def test_require_fresh_auth
    now = Time.now.to_i
    FoxLogin.require_fresh_auth(claims("auth_time" => now - 60), max_age: 300)
    error = refused("step_up_required") { FoxLogin.require_fresh_auth(claims("auth_time" => now - 600), max_age: 300) }
    assert_equal 403, error.status
    assert_equal "password", error.details["factor"]
    assert_equal "Confirm it is you to continue.", error.message
    refused("step_up_required") { FoxLogin.require_fresh_auth(claims, max_age: 300) }

    no_mfa = refused("step_up_required") { FoxLogin.require_fresh_auth(claims("auth_time" => now), mfa: true) }
    assert_equal "mfa", no_mfa.details["factor"]
    assert_equal "This action needs two-factor authentication.", no_mfa.message
    FoxLogin.require_fresh_auth(claims("auth_time" => now, "mfa" => true, "mfa_time" => now - 10), mfa: true, mfa_max_age: 60)
    stale = refused("step_up_required") do
      FoxLogin.require_fresh_auth(claims("auth_time" => now, "mfa" => true, "mfa_time" => now - 600), mfa_max_age: 60)
    end
    assert_equal "mfa", stale.details["factor"]
    assert_equal "Confirm your two-factor code to continue.", stale.message
  end
end
