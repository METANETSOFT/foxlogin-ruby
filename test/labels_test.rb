# frozen_string_literal: true

require_relative "test_helper"
require "base64"

# Label values are a String or an Array of Strings, wherever labels appear.
class LabelsTest < Minitest::Test
  LISTS = { "store" => "kadikoy", "roles" => %w[owner staff], "none" => [] }.freeze
  PLAIN = { "store" => "kadikoy" }.freeze

  def invite(labels)
    { "status" => "pending", "application" => { "id" => "app_1", "name" => "Anka" }, "email" => "new@b.com",
      "country" => "DE", "name" => nil, "profile" => {}, "inviter_name" => nil, "labels" => labels,
      "redirect_url" => nil, "expires_at" => "2026-12-17T00:00:00Z",
      "password" => { "allowed" => true, "required" => false }, "user_fields" => { "fields" => {}, "custom" => [] } }
  end

  def decode_all(labels)
    transport = Support::MockTransport.new(
      "/v1/client/sign_in" => { body: { "user" => Support::USER.merge("labels" => labels), **Support.token_pair(1) } },
      "/v1/client/invitations/lookup" => { body: invite(labels) }
    )
    fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_x", transport: transport)
    user = fox.sign_in(email: "a@b.com", password: "pw")["user"]
    info = fox.lookup_invitation(token: "fit_eu_Q9x")

    key = Ed25519::SigningKey.generate
    x = Base64.urlsafe_encode64(key.verify_key.to_bytes, padding: false)
    keys = { "keys" => [{ "kty" => "OKP", "crv" => "Ed25519", "x" => x, "kid" => "eu-v1", "alg" => "EdDSA", "use" => "sig" }] }
    now = Time.now.to_i
    token = JWT.encode({ "iss" => "https://api.foxlogin.app", "sub" => "usr_eu_1", "rgn" => "EU", "app" => "app_1",
                         "sid" => "ses_1", "labels" => labels, "iat" => now, "exp" => now + 600 }, key, "EdDSA", { kid: "eu-v1" })
    [user["labels"], info["labels"], FoxLogin.verify_token(token, keys: keys, multi_app: true)["labels"]]
  end

  def test_a_list_valued_label_decodes_on_a_user_an_invitation_and_token_claims
    decode_all(LISTS).each do |labels|
      assert_equal LISTS, labels
      assert_equal %w[owner staff], labels["roles"]
      assert_equal "kadikoy", labels["store"]
    end
  end

  def test_a_string_valued_label_still_decodes
    decode_all(PLAIN).each { |labels| assert_equal PLAIN, labels }
  end

  def test_the_management_api_sends_and_returns_both_shapes
    transport = Support::MockTransport.new(
      "/v1/applications/app_1/users" => ->(call) { { status: 201, body: Support::USER.merge("labels" => call.json_body["labels"]) } },
      "/v1/applications/app_1/invitations" => lambda { |call|
        { status: 201, body: { "id" => "inv_eu_1", "email" => "new@b.com", "labels" => call.json_body["labels"], "status" => "pending" } }
      }
    )
    admin = FoxLogin::Admin.new(secret_key: "sk_live_eu_x", base_url: "https://api.test", transport: transport)
    assert_equal LISTS, admin.users.create("app_1", email: "a@b.com", country: "DE", labels: LISTS)["labels"]
    assert_equal LISTS, admin.invitations.create("app_1", email: "new@b.com", country: "DE", labels: LISTS)["labels"]
    assert_equal [LISTS, LISTS], transport.calls.map { |c| c.json_body["labels"] }
  end
end
