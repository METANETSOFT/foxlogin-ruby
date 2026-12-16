# frozen_string_literal: true

require_relative "test_helper"
require "open3"
require "rbconfig"
require "foxlogin/web_auth"

class WebAuthTest < Minitest::Test
  W = FoxLogin::WebAuth

  def test_bearer_and_cookie_parsing
    assert_equal "abc.def-_~", W.bearer_of("Bearer abc.def-_~")
    assert_equal "x", W.bearer_of("bearer  x ")
    assert_nil W.bearer_of("Basic abc")
    assert_equal "t.k+", W.cookie_of('a=1; foxlogin_token="t%2Ek+"', "foxlogin_token")
    assert_equal "c", W.token_of(nil, "foxlogin_token=c")
    assert_equal "h", W.token_of("Bearer h", "foxlogin_token=c")
    assert_nil W.token_of(nil, "foxlogin_token=c", false)
    assert_equal "c", W.token_of(nil, "mine=c", "mine")
  end

  def test_role_reads_string_and_list_labels
    assert W.role?({ "labels" => { "role" => "admin" } }, ["admin"])
    assert W.role?({ "labels" => { "role" => %w[viewer admin] } }, "admin")
    refute W.role?({ "labels" => { "role" => "viewer" } }, ["admin"])
    refute W.role?({ "labels" => {} }, ["admin"])
    assert W.role?({ "labels" => { "team" => "ops" } }, ["ops"], "team")
  end

  def test_unknown_options_are_refused
    assert_raises(ArgumentError) { W.check_options!(aplication_id: "x") }
  end

  def test_require_foxlogin_loads_no_web_framework
    lib = File.expand_path("../lib", __dir__)
    code = 'require "foxlogin"; require "foxlogin/server"; FoxLogin.method(:verify_token); ' \
           'bad = %w[Rails ActionController ActiveSupport Rack Sinatra].select { |c| Object.const_defined?(c) } + ' \
           '$LOADED_FEATURES.grep(%r{/(rack|rails|railties|actionpack|activesupport|sinatra)[-/]}); ' \
           'p bad; exit(bad.empty? ? 0 : 1)'
    out, status = Open3.capture2e(RbConfig.ruby, "-I", lib, "-e", code)
    assert status.success?, out
  end
end
