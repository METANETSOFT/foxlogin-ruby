# frozen_string_literal: true

require_relative "test_helper"

# SDK contract 0.10 management calls: users in batch, passkeys, invitations, providers.
class AdminV010Test < Minitest::Test
  INVITATION = {
    "id" => "inv_tr_1", "region" => "TR", "email" => "ayse@anka.com.tr", "country" => "TR", "name" => "Ayşe",
    "labels" => { "role" => "admin" }, "profile" => { "team" => "ops" }, "redirect_url" => "https://app.test/welcome",
    "inviter_name" => "Mehmet", "invited_by" => "key_1", "status" => "pending", "created_at" => "2026-12-10T00:00:00Z",
    "expires_at" => "2026-12-17T00:00:00Z", "sent_at" => "2026-12-10T00:00:00Z", "send_count" => 1,
    "accepted_at" => nil, "revoked_at" => nil, "user_id" => nil
  }.freeze

  def admin(routes)
    @transport = Support::MockTransport.new(routes)
    FoxLogin::Admin.new(secret_key: "sk_live_eu_x", base_url: "https://api.test", transport: @transport)
  end

  def sent
    call = @transport.calls.last
    "#{call.method} #{URI.parse(call.url).request_uri}"
  end

  def test_batch_users_and_the_applications_token_algorithm
    fox = admin(
      "/v1/applications/app_1/users/batch" => { body: { "data" => [Support::USER], "not_found" => ["usr_eu_404"],
                                                        "regions_unavailable" => ["TR"], "partial" => true } },
      "/v1/applications/app_1" => { body: { "id" => "app_1", "token_alg" => "ML-DSA-44" } }
    )
    batch = fox.users.batch("app_1", %w[usr_eu_1 usr_eu_404 usr_tr_1])
    assert_equal "POST /v1/applications/app_1/users/batch", sent
    assert_equal({ "ids" => %w[usr_eu_1 usr_eu_404 usr_tr_1] }, @transport.calls.last.json_body)
    assert_equal "usr_eu_1", batch["data"][0]["id"]
    assert_equal ["usr_eu_404"], batch["not_found"]
    assert batch["partial"]
    assert_equal "ML-DSA-44", fox.applications.get("app_1")["token_alg"]
  end

  def test_user_passkeys
    fox = admin(
      "/v1/applications/app_1/users/usr_eu_1/passkeys" => { body: { "data" => [{ "id" => "pk_1", "name" => "iPhone" }] } },
      "/v1/applications/app_1/users/usr_eu_1/passkeys/pk_1" => { status: 204 }
    )
    assert_equal "pk_1", fox.users.passkeys("app_1", "usr_eu_1")["data"][0]["id"]
    assert_equal "GET /v1/applications/app_1/users/usr_eu_1/passkeys", sent
    assert_nil @transport.calls.last.body
    assert_nil fox.users.delete_passkey("app_1", "usr_eu_1", "pk_1")
    assert_equal "DELETE /v1/applications/app_1/users/usr_eu_1/passkeys/pk_1", sent
  end

  def test_invitations
    fox = admin(
      "/v1/applications/app_1/invitations" => lambda { |call|
        if call.method == "GET"
          { body: { "data" => [INVITATION], "next_cursor" => "cur_2", "partial" => false, "regions_unavailable" => [],
                    "counts" => { "pending" => 1 } } }
        elsif call.json_body["email"] == "dup@anka.com.tr"
          { status: 409, body: { "error" => { "code" => "invitation_exists", "message" => "x" } } }
        else
          { status: 201, body: INVITATION }
        end
      },
      "/v1/applications/app_1/invitations/bulk" => { body: {
        "data" => [{ "email" => "ayse@anka.com.tr", "status" => "created", "invitation" => INVITATION, "error" => nil },
                   { "email" => "ali@anka.com.tr", "status" => "failed", "invitation" => nil,
                     "error" => { "code" => "email_exists", "message" => "x" } }],
        "created" => 1, "failed" => 1
      } },
      "/v1/applications/app_1/invitations/inv_tr_1" => { body: INVITATION },
      "/v1/applications/app_1/invitations/inv_tr_1/revoke" => { body: INVITATION.merge("status" => "revoked") },
      "/v1/applications/app_1/invitations/inv_tr_1/resend" => { body: INVITATION.merge("send_count" => 2) }
    )

    created = fox.invitations.create("app_1", email: "ayse@anka.com.tr", country: "TR", name: "Ayşe", profile: { "team" => "ops" },
                                              labels: { "role" => "admin" }, redirect_url: "https://app.test/welcome",
                                              expires_in_days: 7, inviter_name: "Mehmet")
    assert_equal "POST /v1/applications/app_1/invitations", sent
    assert_equal({ "email" => "ayse@anka.com.tr", "country" => "TR", "name" => "Ayşe", "profile" => { "team" => "ops" },
                   "labels" => { "role" => "admin" }, "redirect_url" => "https://app.test/welcome", "expires_in_days" => 7,
                   "inviter_name" => "Mehmet" }, @transport.calls.last.json_body)
    assert_equal "inv_tr_1", created["id"]

    bulk = fox.invitations.bulk("app_1", emails: %w[ayse@anka.com.tr ali@anka.com.tr], country: "TR", expires_in_days: 3)
    assert_equal({ "emails" => %w[ayse@anka.com.tr ali@anka.com.tr], "country" => "TR", "expires_in_days" => 3 },
                 @transport.calls.last.json_body)
    assert_equal [1, 1], [bulk["created"], bulk["failed"]]
    assert_equal "email_exists", bulk["data"][1]["error"]["code"]

    page = fox.invitations.list("app_1", status: "pending", email: "ayse@anka.com.tr", limit: 50)
    assert_equal "GET /v1/applications/app_1/invitations?status=pending&email=ayse%40anka.com.tr&limit=50", sent
    assert_equal "cur_2", page["next_cursor"]
    fox.invitations.list("app_1")
    assert_equal "GET /v1/applications/app_1/invitations", sent

    fox.invitations.get("app_1", "inv_tr_1")
    assert_equal "GET /v1/applications/app_1/invitations/inv_tr_1", sent
    assert_equal "revoked", fox.invitations.revoke("app_1", "inv_tr_1")["status"]
    assert_equal "POST /v1/applications/app_1/invitations/inv_tr_1/revoke", sent
    assert_equal 2, fox.invitations.resend("app_1", "inv_tr_1")["send_count"]
    assert_equal "POST /v1/applications/app_1/invitations/inv_tr_1/resend", sent

    error = assert_raises(FoxLogin::Error) { fox.invitations.create("app_1", email: "dup@anka.com.tr", country: "TR") }
    assert_equal "invitation_exists", error.code
    assert_equal 409, error.status
  end

  def test_providers
    github = { "provider" => "github", "enabled" => true, "mode" => "custom", "client_id" => "Iv1.abc", "secret_set" => true,
               "status" => "ready", "redirect_url" => "https://eu.auth.foxlogin.app/v1/oauth/github/callback", "shown_name" => nil }
    fox = admin(
      "/v1/applications/app_1/providers" => { body: { "data" => [github] } },
      "/v1/applications/app_1/providers/github" => { body: github },
      "/v1/applications/app_1/providers/apple" => { body: { "provider" => "apple", "team_id" => "TEAM123" } }
    )
    assert_equal "custom", fox.providers.list("app_1")["data"][0]["mode"]
    assert_equal "GET /v1/applications/app_1/providers", sent
    assert_equal "Iv1.abc", fox.providers.get("app_1", "github")["client_id"]

    fox.providers.update("app_1", "github", enabled: true, mode: "custom",
                                            credentials: { client_id: "Iv1.abc", client_secret: "test-secret-not-real" })
    assert_equal "PUT /v1/applications/app_1/providers/github", sent
    assert_equal({ "enabled" => true, "mode" => "custom",
                   "credentials" => { "client_id" => "Iv1.abc", "client_secret" => "test-secret-not-real" } },
                 @transport.calls.last.json_body)

    fox.providers.update("app_1", "apple", enabled: false, credentials: {
                           "services_id" => "app.test.signin", "team_id" => "TEAM123", "key_id" => "KEY123",
                           "private_key" => "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----", "unknown" => "dropped"
                         })
    assert_equal({ "enabled" => false, "credentials" => {
                   "services_id" => "app.test.signin", "team_id" => "TEAM123", "key_id" => "KEY123",
                   "private_key" => "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----"
                 } }, @transport.calls.last.json_body)
  end
end
