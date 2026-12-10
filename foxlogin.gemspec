# frozen_string_literal: true

require_relative "lib/foxlogin/version"

Gem::Specification.new do |spec|
  spec.name = "foxlogin"
  spec.version = FoxLogin::VERSION
  spec.summary = "Fox Login SDK: sign-up, sign-in, sessions, token verification and the " \
                 "Management API. User data stays in its own region (EU, TR)."
  spec.description = spec.summary
  spec.authors = ["METANETSOFT"]
  spec.license = "MIT"
  spec.homepage = "https://foxlogin.app"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => "https://github.com/METANETSOFT/foxlogin-ruby",
    "bug_tracker_uri" => "https://github.com/METANETSOFT/foxlogin-ruby/issues",
    "changelog_uri" => "https://github.com/METANETSOFT/foxlogin-ruby/blob/main/CHANGELOG.md",
    "rubygems_mfa_required" => "true",
  }

  spec.files = Dir["lib/**/*.rb", "README.md", "CHANGELOG.md", "LICENSE"]
  spec.require_paths = ["lib"]

  spec.add_dependency "ed25519", "~> 1.3"

  spec.add_development_dependency "jwt", "~> 3.0"
  spec.add_development_dependency "jwt-eddsa", ">= 1.1", "< 3.0"
  spec.add_development_dependency "minitest", "~> 5.0"
  spec.add_development_dependency "rake", "~> 13.0"
end
