# frozen_string_literal: true

require_relative "test_helper"

class AdminTest < Minitest::Test
  def test_admin_client_sends_the_api_key_and_maps_409
    transport = Support::MockTransport.new(
      "/v1/applications/app_1/users" => lambda { |call|
        if call.json_body["email"] == "dup@b.com"
          { status: 409, body: { "error" => { "code" => "email_exists", "message" => "exists", "details" => { "user_id" => "usr_eu_9" } } } }
        else
          { status: 201, body: Support::USER }
        end
      }
    )
    admin = FoxLogin::Admin.new(api_key: "fk_live_x", base_url: "https://api.test", transport: transport)

    user = admin.users.create("app_1", email: "a@b.com", country: "DE")
    assert_equal "usr_eu_1", user["id"]
    assert_equal "Bearer fk_live_x", transport.calls[0].headers["authorization"]

    error = assert_raises(FoxLogin::Error) { admin.users.create("app_1", email: "dup@b.com", country: "DE") }
    assert_equal "email_exists", error.code
    assert_equal "usr_eu_9", error.details["user_id"]
  end

  def test_admin_rejects_a_non_tenant_api_key
    error = assert_raises(FoxLogin::Error) { FoxLogin::Admin.new(api_key: "pk_live_eu_x") }
    assert_equal "invalid_api_key", error.code
  end

  def test_applications_create_and_list
    application = {
      "id" => "app_1",
      "name" => "Anka Market",
      "region" => "TR",
      "multi_region" => false,
      "block" => "default",
      "sector" => nil,
      "user_countries" => [],
      "country_restriction" => { "mode" => "all", "countries" => [] },
      "publishable_key" => "pk_live_tr_x",
      "created_at" => "2026-12-02T00:00:00Z"
    }
    transport = Support::MockTransport.new(
      "/v1/applications" => lambda { |call|
        call.method == "POST" ? { status: 201, body: application } : { body: { "data" => [application] } }
      }
    )
    admin = FoxLogin::Admin.new(api_key: "fk_live_x", base_url: "https://api.test", transport: transport)

    created = admin.applications.create(name: "Anka Market", region: "TR")
    assert_equal "app_1", created["id"]

    listed = admin.applications.list
    assert_equal "app_1", listed["data"][0]["id"]
    assert_equal [], transport.calls[0].json_body["user_countries"]
  end
end
