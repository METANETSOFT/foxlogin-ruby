# frozen_string_literal: true

module Support
  USER = {
    "id" => "usr_eu_1",
    "region" => "EU",
    "email" => "a@b.com",
    "email_verified" => true,
    "name" => nil,
    "country" => "DE",
    "status" => "active",
    "labels" => {},
    "created_at" => "2026-12-02T00:00:00Z",
    "last_sign_in_at" => nil
  }.freeze

  def self.token_pair(n, expires_in: 600)
    {
      "session_id" => "ses_1",
      "access_token" => "at#{n}",
      "refresh_token" => "rt#{n}",
      "token_type" => "Bearer",
      "expires_in" => expires_in
    }
  end
end
