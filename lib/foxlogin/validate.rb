# frozen_string_literal: true

module FoxLogin
  # Format checks to run before anything is sent. The API applies the same
  # rules (and decides), so these only give users a faster, clearer error.
  EMAIL_PATTERN = /\A[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+\z/.freeze
  PHONE_PATTERN = /\A\+[1-9]\d{6,14}\z/.freeze
  USERNAME_PATTERN = /\A[A-Za-z0-9_.-]{3,32}\z/.freeze

  class << self
    # Checks that +email+ looks like an email address: one <tt>@</tt>,
    # something before it, a domain with a dot after it, no spaces, at most
    # 254 characters (64 before the <tt>@</tt>). Surrounding spaces are
    # ignored. It does not prove the address exists: Fox Login sends a
    # 6-digit code for that.
    #
    #   FoxLogin.valid_email?("ayse@anka.com.tr") # => true
    #   FoxLogin.valid_email?("ayse@anka")        # => false (no dot in the domain)
    #   FoxLogin.valid_email?("a@b..co")          # => false (".." in the domain)
    def valid_email?(email)
      e = email.to_s.strip
      return false if e.length > 254

      at = e.rindex("@")
      return false if at.nil? || at < 1 || at > 64

      EMAIL_PATTERN.match?(e) && !e[at..].include?("..")
    end

    # Normalises a phone number to the international (E.164) form Fox Login
    # stores: spaces, dashes and brackets are removed. The number must start
    # with <tt>+</tt> and the country code (<tt>+90</tt> Türkiye,
    # <tt>+49</tt> Germany, <tt>+1</tt> USA...) followed by 7 to 15 digits in
    # total. Returns +nil+ when it can't be one.
    #
    #   FoxLogin.normalize_phone("+90 (532) 123-45-67") # => "+905321234567"
    #   FoxLogin.normalize_phone("0532 123 45 67")      # => nil (the country code is missing)
    def normalize_phone(phone)
      p = phone.to_s.strip.gsub(/[\s\-()]/, "")
      PHONE_PATTERN.match?(p) ? p : nil
    end

    # True when +phone+ has a <tt>+</tt>, a country code and 7 to 15 digits
    # (see ::normalize_phone).
    #
    #   FoxLogin.valid_phone?("+1 415 555 2671") # => true
    #   FoxLogin.valid_phone?("05321234567")     # => false (needs + and the country code)
    def valid_phone?(phone)
      !normalize_phone(phone).nil?
    end

    # Usernames: 3 to 32 characters of letters, digits, <tt>_</tt>,
    # <tt>.</tt> and <tt>-</tt>, no <tt>@</tt> (so a username never looks like
    # an email). Surrounding spaces are ignored. Unique in the application,
    # ignoring case: check with FoxLogin::Client#check_availability.
    #
    #   FoxLogin.valid_username?("ece_k") # => true
    #   FoxLogin.valid_username?("ec")    # => false (too short)
    #   FoxLogin.valid_username?("a@b")   # => false
    def valid_username?(username)
      USERNAME_PATTERN.match?(username.to_s.strip)
    end
  end
end
