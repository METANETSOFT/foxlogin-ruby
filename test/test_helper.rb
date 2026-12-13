# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "foxlogin"
# The tests assume the built-in hosts; FOXLOGIN_BASE_URL is set per test where it is used.
ENV.delete("FOXLOGIN_BASE_URL")
require "minitest/autorun"
# Tests sign tokens with the jwt gem (a development dependency; the SDK verifies without it).
require "jwt"
require "jwt/eddsa"

require_relative "support/mock_transport"
require_relative "support/fixtures"
require_relative "support/fake_fox"
