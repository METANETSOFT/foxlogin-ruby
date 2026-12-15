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

    # The open requirements of a +requirements_pending+ error (<tt>details["requirements"]</tt>).
    def requirements
      list = details["requirements"]
      list.is_a?(Array) ? list.grep(String) : []
    end

    # The factors a +strong_factor_required+ error names (<tt>details["factors"]</tt>:
    # "totp", "passkey", "recovery_code").
    def factors
      list = details["factors"]
      list.is_a?(Array) ? list.grep(String) : []
    end
  end

  # Stable FoxLogin::Error#code values of sign-in identifiers, requirements and links
  # (compare with <tt>error.code == FoxLogin::ErrorCodes::LINK_STALE</tt>). Codes not listed
  # here pass through unchanged.
  module ErrorCodes
    # 403: adding, changing or deleting an identifier needs an authenticator app, a passkey or
    # recovery codes first (FoxLogin::Error#factors).
    STRONG_FACTOR_REQUIRED = "strong_factor_required"
    # 410: the link no longer matches its user or address (changed or deleted since).
    LINK_STALE = "link_stale"
    # 403: the token belongs to a sign-in that still has requirements (FoxLogin::Error#requirements).
    REQUIREMENTS_PENDING = "requirements_pending"
    # 409: the value is used by another account of the application.
    IDENTIFIER_TAKEN = "identifier_taken"
    # 409 (Management API, <tt>users.update</tt>): email, phone and username change through
    # the identifier calls (+add_identifier+, ...; no codes, no 2FA), not the user update.
    IDENTIFIER_CHANGE_REQUIRED = "identifier_change_required"
    # 409 (end user, #update_profile): email, phone and username change through the identifier
    # change calls with a strong second factor. +details+: "field" ("email", "phone",
    # "username"), "factors" (the strong factors the account has, e.g. "totp", "passkey",
    # "recovery_code"; empty: set one up first; FoxLogin::Error#factors) and "steps"
    # (["factor", "new_code"]).
    IDENTIFIER_CHANGE_2FA_REQUIRED = "identifier_change_2fa_required"
    # 409: the account's last identifier cannot be deleted.
    LAST_IDENTIFIER = "last_identifier"
    # 409: the last identifier of a kind the application requires.
    REQUIRED_IDENTIFIER = "required_identifier"
    # 423: a dispute froze the account's identifiers.
    IDENTIFIERS_FROZEN = "identifiers_frozen"
    # 400: users cannot pick labels at sign-up.
    LABELS_NOT_ALLOWED = "labels_not_allowed"
    # 403: the application does not allow guest sign-up.
    GUEST_DISABLED = "guest_disabled"
    # 400: no identifier given.
    MISSING_IDENTIFIER = "missing_identifier"
    # 401: +application_id:+ (or +multi_app: true+) was not given to FoxLogin.verify_token.
    MISSING_APPLICATION_ID = "missing_application_id"
    # 402: the plan does not include this (guests, several values of a kind).
    PLAN_LIMIT = "plan_limit"
    # 422: a custom field is deleted only after 30 days off.
    CUSTOM_FIELD_NOT_DELETABLE = "custom_field_not_deletable"
    # 400: not an international phone number.
    INVALID_PHONE = "invalid_phone"
    # 400: not a valid username.
    INVALID_USERNAME = "invalid_username"
    # 400: not a valid email address.
    INVALID_EMAIL = "invalid_email"
  end
end
