# frozen_string_literal: true

module FoxLogin
  # Raised by every failing SDK call.
  #
  # +code+ is stable and meant for programs; +message+ is for people.
  class Error < StandardError
    attr_reader :status, :code, :message, :retryable, :retry_after, :region, :details

    def initialize(status:, code:, message:, retryable: false, retry_after: nil, region: nil, details: nil)
      super(message)
      # Kept separately so #message returns the plain text; Exception#message would call #to_s,
      # and #to_s below calls #message.
      @message = message
      @status = status
      @code = code
      @retryable = retryable
      @retry_after = retry_after
      @region = region
      @details = details || {}
    end

    def to_s
      "#{code} (status #{status}): #{message}"
    end
  end
end
