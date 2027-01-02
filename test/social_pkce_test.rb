# frozen_string_literal: true

require "test_helper"
require "foxlogin/frontend/social"

# fox-operations#4043: social sign-in always has state and PKCE, and a return
# this client did not start signs nobody in.
class SocialPkceTest < Minitest::Test
  Social = FoxLogin::Frontend::Social
  CB = "https://a.example/cb"

  def setup
    @fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_x")
  end

  def query(url)
    URI.decode_www_form(URI.parse(url).query).to_h
  end

  def assert_refused(url)
    err = assert_raises(FoxLogin::Error) { Social.handle_redirect(@fox, url) }
    assert_equal "invalid_state", err.code
  end

  def test_unstarted_and_foreign_returns_are_refused
    assert_refused("#{CB}?fox_code=attacker")
    assert_refused("#{CB}?fox_status=country_required&fox_ticket=t")
    Social.google_sign_in_url(@fox, redirect_uri: CB)
    assert_refused("#{CB}?fox_code=attacker")
    assert_refused("#{CB}?fox_code=attacker&state=guess")
  end

  def test_one_pair_for_all_buttons
    a = query(Social.google_sign_in_url(@fox, redirect_uri: CB))
    b = query(Social.oauth_sign_in_url(@fox, provider: "github", redirect_uri: CB))
    assert_equal a.values_at("state", "code_challenge"), b.values_at("state", "code_challenge")
    assert_equal "S256", a["code_challenge_method"]
    assert_equal 43, a["code_challenge"].length
    r = Social.handle_redirect(@fox, "#{CB}?fox_status=country_required&fox_ticket=t&state=#{a["state"]}")
    assert_equal "country_required", r["status"]
  end

  def test_backend_values_and_missing_state
    q = query(Social.google_sign_in_url(@fox, redirect_uri: CB, state: "s1", code_challenge: "c" * 43))
    assert_equal ["s1", "c" * 43], q.values_at("state", "code_challenge")
    err = assert_raises(FoxLogin::Error) { Social.google_sign_in_url(@fox, redirect_uri: CB, code_challenge: "c") }
    assert_equal "invalid_state", err.code
  end
end
