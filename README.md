# foxlogin

Official Ruby SDK for [Fox Login](https://foxlogin.app): hosted login where each user's data
is stored in their own region (EU or Türkiye).

```sh
gem install foxlogin
# or, in a Gemfile:
gem "foxlogin"
```

Ruby 3.0+. Uses `net/http` (stdlib) with an injectable transport, and the `jwt` + `jwt-eddsa` +
`ed25519` gems for EdDSA token verification.

## Client: sign users in

```ruby
require "foxlogin"

# The region comes from the key: pk_live_tr_... talks to tr.auth.foxlogin.app.
fox = FoxLogin::Client.new(publishable_key: "pk_live_tr_...")

fox.sign_up(email: email, password: password, country: "TR", name: name) # always "verification_sent"
fox.verify_sign_up(email: email, code: code)                             # 6-digit code from the email

result = fox.sign_in(email: email, password: password)
user = if result["status"] == "mfa_required"
  code = gets.chomp
  fox.verify_mfa(mfa_token: result["mfa_token"], code: code)
else
  result["user"]
end

fox.on_change { |state| puts state[:status] }

# Send this to your backend; it refreshes itself before it expires.
token = fox.get_token

fox.sign_out
```

Passwordless sign-in and password reset return the same
`{"status" => "signed_in" | "mfa_required" | "mfa_setup_required"}` shape:

```ruby
fox.send_sign_in_code(email: email)                            # always "code_sent"
result = fox.sign_in_with_code(email: email, code: code)

fox.start_password_reset(email: email)                         # always "code_sent"
result = fox.confirm_password_reset(email: email, code: code, password: new_password)
```

Sessions live in memory by default (`FoxLogin::MemoryStorage`). Pass `storage:` with your own
object implementing `#get(key)`, `#set(key, value)` and `#remove(key)` to persist them.

`FoxLogin::Client` is thread-safe: concurrent `#get_token` calls from multiple threads share a
single in-flight refresh (`Mutex` + `ConditionVariable`), since refresh tokens rotate and two
parallel refreshes would otherwise end the session.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the client sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same for
every user.

```ruby
fox.region_for_country("TR") # => "TR"
# Tests or self-hosting: point regions at your own hosts.
fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_...",
                           region_hosts: { "EU" => "http://localhost:8081", "TR" => "http://localhost:8082" })
```

### Check input before sending

```ruby
FoxLogin.valid_email?("ayse@anka.com.tr")      # => true
FoxLogin.normalize_phone("+90 532 123 45 67")  # => "+905321234567" (the country code is required)
FoxLogin.valid_phone?("0532 123 45 67")        # => false
FoxLogin.valid_username?("ece")                # => true
fox.check_availability(field: "username", value: "ece") # => {"available" => true, ...}
```

`check_availability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `sign_up` raises `FoxLogin::Error` with code `invalid_email` or
`invalid_field` (`details["field"] == "phone"`) before sending a malformed email or phone.

### Sign in with Google

```ruby
# Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
state = SecureRandom.hex(16)                       # keep it in the user's session
redirect_to fox.google_sign_in_url(redirect_uri: "https://your.app/auth/callback", state: state)

# https://your.app/auth/callback — compare params["state"] first, then:
if params["fox_code"]
  # "signed_in" or "mfa_required"; the code is exchanged at the user's region (fox_region)
  result = fox.exchange_google_code(code: params["fox_code"], region: params["fox_region"])
elsif params["fox_status"] == "country_required"
  result = fox.complete_google_sign_up(ticket: params["fox_ticket"], country: "TR") # ask the user
elsif params["fox_error"]
  # e.g. "access_denied"
end
```

Or let `handle_redirect` read the parameters (a URL string or a params Hash) and do all of it:

```ruby
r = fox.handle_redirect(request.url, state: session[:fox_state]) # nil when not a Fox Login return
case r&.fetch("status")
when "country_required"
  fox.complete_google_sign_up(ticket: r["ticket"], country: "TR") # ask the user first
when "profile_required"
  # The application requires fields Google doesn't give (r["fields"], e.g. ["username"]).
  # Ask for them (and the country when r["country"] is nil); fix errors and send again.
  fox.complete_google_sign_up(ticket: r["ticket"], country: r["country"] || "TR",
                              profile: { "username" => "ada" })
when "mfa_required"
  fox.verify_mfa(mfa_token: r["mfa_token"], code: code)
end
```

`fox_error` raises `FoxLogin::Error` with that code; a different `state` raises `invalid_state`.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```ruby
# Dashboard > Login settings > SMS. Users need a phone number in their profile.
fox.send_sms_code(phone: "+905321234567")                  # always "code_sent"
result = fox.sign_in_with_sms(phone: "+905321234567", code: code)
```

A malformed number raises `invalid_field` before sending. The code is sent from, and checked
in, the region of the user with that number.

### Only some countries (IP check)

```ruby
# Dashboard > Login settings > General: "Only listed countries" + IP check (sign-up, sign-in).
ip = fox.check_ip # => {"country" => "US", "sign_up_allowed" => false, "sign_in_allowed" => true, "ip_check" => true}
puts "Sign-up is not available in your country." unless ip["sign_up_allowed"]
# The server refuses anyway with FoxLogin::Error code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```ruby
# The signed-in user turns 2FA on in their settings:
setup = fox.setup_totp                         # show setup["otpauth_url"] as a QR code
done = fox.enable_totp(code: code)             # first code from the app
done["recovery_codes"]                         # show them once
fox.disable_totp(code: code)

# Application policy "required" (dashboard > Login settings > 2FA): a user without 2FA sets
# it up during sign-in, before getting a session.
result = fox.sign_in(email: email, password: password)
if result["status"] == "mfa_setup_required"
  setup = fox.setup_totp(mfa_token: result["mfa_token"])
  done = fox.enable_totp(code: code, mfa_token: result["mfa_token"]) # signed in: done["user"]
end
```

`recovery_codes` is empty when the application turned recovery codes off.

### Sign-up fields

```ruby
app = fox.get_app_config   # sign-in methods, providers and user fields of the application
# app["user_fields"]["fields"]["username"]["mode"] == "required" -> show a required username input
fox.sign_up(email: email, password: password, country: "TR", profile: { "username" => "ayse", "plan" => "pro" })
```

A missing or invalid field raises `FoxLogin::Error` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `err.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403).

### Users edit their profile

```ruby
me = fox.get_profile
fox.update_profile(name: "Ece", profile: { "username" => "ece" }) # only "user can edit" fields
```

Both need a signed-in user (`signed_out`, 401, otherwise) and update the stored user. Errors:
`field_not_editable`, `missing_field`, `invalid_field` (400) and `field_taken` (409).

## Server: check tokens and manage users

```ruby
claims = FoxLogin.verify_token(bearer_token, application_id: "app_...")
# claims["sub"] = user id, claims["rgn"] = "TR", claims["labels"] = {"store" => "..."}

# A secret key (sk_live_...) belongs to one application. Copy it from the application's API keys tab.
admin = FoxLogin::Admin.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
user = admin.users.create("app_...", email: "mehmet@anka.com.tr", country: "TR")
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_...`, page "API keys" in the dashboard).
`api_key:` and `secret_key:` are the same option.

```ruby
org = FoxLogin::Admin.new(api_key: ENV.fetch("FOXLOGIN_API_KEY"))
app = org.applications.create(name: "Anka Market", region: "TR")
```

Keep both keys on your server. Never ship them to a browser or app.

`FoxLogin.verify_token` accepts only EdDSA (Ed25519) tokens issued by
`https://api.foxlogin.app`, caches the public keys for an hour and refetches them once when it
sees a new key id. Pass `keys:` to verify offline against a fixed JWKS document (useful in
tests).

### Rack middleware

```ruby
class FoxLoginAuth
  def initialize(app)
    @app = app
  end

  def call(env)
    header = env["HTTP_AUTHORIZATION"].to_s
    if header.start_with?("Bearer ")
      begin
        env["foxlogin.claims"] = FoxLogin.verify_token(header.sub("Bearer ", ""))
      rescue FoxLogin::Error => e
        return [401, { "content-type" => "application/json" }, [{ error: e.code }.to_json]]
      end
    end
    @app.call(env)
  end
end

use FoxLoginAuth
```

## Errors

Every failure raises `FoxLogin::Error` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, `invalid_token`,
`wrong_application`, ...), `message`, `retryable` and `retry_after` (seconds).

## Other languages

JavaScript/TypeScript, Python, Go, PHP, Java, .NET, Rust, Swift, Kotlin and Dart SDKs follow
the same contract: see [SDK-SPEC.md](../SDK-SPEC.md).

## License

MIT © METANETSOFT
