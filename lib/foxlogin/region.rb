# frozen_string_literal: true

module FoxLogin
  REGION_PATTERN = /\Apk_(?:live|test)_([a-z]{2})_/.freeze

  class << self
    # "pk_live_eu_..." -> "eu".
    def region_from_publishable_key(key)
      match = REGION_PATTERN.match(key.to_s)
      unless match
        raise FoxLogin::Error.new(
          status: 0,
          code: "invalid_publishable_key",
          message: "The publishable key must look like pk_live_<region>_..."
        )
      end
      match[1]
    end
  end
end
