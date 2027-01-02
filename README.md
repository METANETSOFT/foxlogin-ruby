# foxlogin

Official Ruby SDK for [Fox Login](https://foxlogin.app): hosted login where each user's data
is stored in their own region (EU or Türkiye).

```sh
gem install foxlogin
# or, in a Gemfile:
gem "foxlogin"
```

Current release: 1.12.1 (SDK contract 0.11), `gem "foxlogin", "~> 1.12"`.

An AI agent can start without a key: the MCP server at `https://api.foxlogin.app/mcp` has the
tool `create_account`, which opens an organization; a person takes it over later through
`admin.organization.claim_link` (see below).

Ruby 3.0+. Uses `net/http` (stdlib) with an injectable transport, the `ed25519` gem for EdDSA
token verification and Ruby's `openssl` for ML-DSA-44 (see below).

## Two entry points: frontend and server

| Require | Runs in | Key | What it has |
|---|---|---|---|
| `require "foxlogin/frontend"` | the end-user side of your app | publishable `pk_live_…` | `FoxLogin::Frontend`: sign-up with an email, a phone or a username (one call or in steps), sign-in (password, email / SMS code), requirements (`complete_requirements`), password reset, the second step with a code (`verify_mfa`), tokens, profile, own sessions (`request`), sign-out, locate / availability / IP checks |
| `require "foxlogin/frontend/<feature>"` | the end-user side | publishable | one feature each, see below |
| `require "foxlogin/server"` | your backend only | secret `sk_live_…` or organization `fk_live_…` | `FoxLogin::Server` (Management API), `FoxLogin.verify_token`, `FoxLogin.require_fresh_auth` |

Each feature is a module of functions that take the client as their first argument, in its
own file. Ruby loads only the files you require, so a feature you do not require is never
loaded (`require "foxlogin/frontend"` loads neither the feature files nor the server code
and its `ed25519` dependency):

| Require | Module | Functions |
|---|---|---|
| `foxlogin/frontend/social` | `FoxLogin::Frontend::Social` | `google_sign_in_url`, `oauth_sign_in_url` (Google, Microsoft, GitHub, Apple), `handle_redirect`, `exchange_google_code`, `complete_google_sign_up` |
| `foxlogin/frontend/magic_link` | `FoxLogin::Frontend::MagicLink` | `send_magic_link`, `handle_magic_link_redirect`, `sign_in_with_magic_link`, `sign_in_with_magic_link_code` |
| `foxlogin/frontend/passkeys` | `FoxLogin::Frontend::Passkeys` | `start_passkey_sign_in`, `finish_passkey_sign_in`, `start_passkey_registration`, `finish_passkey_registration`, `list_passkeys`, `rename_passkey`, `delete_passkey`, `start_passkey_mfa`, `finish_passkey_mfa` |
| `foxlogin/frontend/mfa` | `FoxLogin::Frontend::Mfa` | `setup_totp`, `enable_totp`, `disable_totp`, `send_mfa_sms_code`, `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code`, `remove_sms_mfa`, `step_up` |
| `foxlogin/frontend/sms` | `FoxLogin::Frontend::Sms` | `send_sms_code`, `sign_in_with_sms` |
| `foxlogin/frontend/hosted` | `FoxLogin::Frontend::Hosted` | `create_pkce`, `hosted_sign_in_url`, `exchange_hosted_code`, `handle_hosted_redirect`, `hosted_sign_out_url` |
| `foxlogin/frontend/invitations` | `FoxLogin::Frontend::Invitations` | `lookup_invitation`, `accept_invitation` |
| `foxlogin/frontend/identifiers` | `FoxLogin::Frontend::Identifiers` | `list_identifiers`, `start_identifier_change`, `submit_old_code` (deprecated), `passkey_options_for_change`, `submit_factor`, `confirm_identifier_change`, `resend_identifier_change_code`, `cancel_identifier_change`, `make_identifier_primary`, `dispute_identifier_change`, `restore_identifier_dispute` |

`Social.handle_redirect` handles social returns only (it returns `nil` for a magic link);
`MagicLink.handle_magic_link_redirect` handles magic links only.

```ruby
# The end-user side
require "foxlogin/frontend"
require "foxlogin/frontend/social"

fox = FoxLogin::Frontend.new(publishable_key: "pk_live_eu_...")
fox.sign_in(identifier: identifier, password: password)
redirect_to FoxLogin::Frontend::Social.oauth_sign_in_url(fox, provider: "google",
                                                         redirect_uri: "https://your.app/auth/callback",
                                                         state: session[:fox_state])
# on /auth/callback:
FoxLogin::Frontend::Social.handle_redirect(fox, request.url, state: session[:fox_state])
```

```ruby
# Your backend
require "foxlogin/server"

claims = FoxLogin.verify_token(bearer, application_id: "app_...")
fox = FoxLogin::Server.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
user = fox.users.get("app_...", claims["sub"])
```

`require "foxlogin"` still loads everything. `FoxLogin::Client` stays: it is
`FoxLogin::Frontend` with every feature as a method (`fox.list_passkeys` instead of
`FoxLogin::Frontend::Passkeys.list_passkeys(fox)`), and its `handle_redirect` handles both
social returns and magic links. `FoxLogin::Admin` is the same class as `FoxLogin::Server`.
The examples below use `FoxLogin::Client` and `FoxLogin::Admin`.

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

### Sign in with an email, a phone number or a username

An application decides which identifiers its users have (`fox.identifier_settings`: `email`,
`phone` and `username`, each `"off"`, `"optional"` or `"required"`, plus
`default_calling_code`). A user needs at least one, and **email may be missing**: a user's
`"email"` is `nil` then, and `"phone"`, `"phone_verified"`, `"username"` and `"identifiers"`
(each `{"id", "kind", "value", "verified", "verified_at", "primary", "source", "state"}`)
describe the rest.

```ruby
fox.identifier_settings # => {"email" => "optional", "phone" => "optional", "username" => "optional", ...}

fox.sign_up(email: email, password: password, country: "TR")   # {"status" => "verification_sent", "channel" => "email"}
fox.sign_up(phone: "+905321234567", country: "TR")              # code by SMS, "channel" => "phone"; password optional
fox.verify_sign_up(phone: "+905321234567", code: code)          # signs in
fox.sign_up(username: "ece", password: password, country: "TR") # no code: signed in at once
# Guests: no client-side guest sign-up. Your server creates a username account
# (server.users.create(app_id, username:, password:, country:)); the app signs in with it.

# The sign-in box takes any of them; a national number gets the app's default_calling_code.
fox.sign_in(identifier: typed, password: password)  # "ece", "ece@anka.com.tr", "+905321234567", "0532 123 45 67"
fox.send_sign_in_code(identifier: typed)            # email code or SMS by kind: {"status" => "code_sent"}
fox.verify_sign_in_code(identifier: typed, code: code)
fox.start_password_reset(identifier: typed)         # a phone gets an SMS code
fox.confirm_password_reset(identifier: typed, code: code, password: new_password)
fox.locate(identifier: typed)                       # => {"region", "host"}
```

The steps flow takes `email:`, `phone:` or `identifier:` the same way
(`start_sign_up(phone:, country:)`, `check_sign_up_code(phone:, code:)`,
`complete_sign_up(phone:, code:, password:, username:)`; a username-only account is
`complete_sign_up(username:, password:, country:)` without a code). Every `email:` call keeps
working. Users cannot pick labels at sign-up any more (`400 labels_not_allowed`): see "Let users
choose a label" below.

### Requirements: a sign-in that still owes something

When a user signs in but a required field is missing (`data_required`), a required email or
phone is not verified (`verification_required`) or 2FA must be set up (`mfa_setup_required`),
the outcome is `"requirements"` instead of a session:

```ruby
r = fox.sign_in(identifier: typed, password: password)
if r["status"] == "requirements"
  r["requirements"]            # ["data_required", "verification_required"]
  r["details"]["fields"]       # missing user fields, e.g. ["name"]
  r["details"]["identifiers"]  # missing identifier kinds, e.g. ["email"]
  r["details"]["verify"]       # values to verify: [{"id", "kind", "value"}]
  fox.update_profile(name: "Ece")             # works with the restricted token
  fox.start_identifier_change(action: "add", kind: "email", value: "ece@anka.com.tr") # then confirm with the code
  fox.complete_requirements                   # => {"status" => "signed_in", "user" => ...}
end
```

`get_token` stays `nil` until then; the restricted token (`fox.requirements_token`,
`fox.pending_requirements`, `fox.state[:status] == :requirements`) only works for the profile,
identifier changes and `complete_requirements`, and your backend refuses it
(`requirements_pending`, 403). `complete_requirements` raises `requirements_pending` with
`err.requirements` while something is left. A second-factor step (`verify_mfa`,
`finish_passkey_mfa`) that ends in requirements raises `requirements_pending` and keeps them
for `complete_requirements`.

### Change sign-in identifiers

```ruby
fox.list_identifiers # {"identifiers" => [...], "factors" => {"totp", "passkey", "recovery_codes"}, "frozen" => false}

change = fox.start_identifier_change(action: "change", kind: "email", identifier_id: "idn_...",
                                     value: "new@anka.com.tr")["change"]
change["steps"]                                   # [{"step" => "factor", "done" => false}, {"step" => "new_code", ...}]
fox.submit_factor(change["id"], totp: totp_code)  # or recovery_code:, or passkey_token: + credential:
fox.confirm_identifier_change(change["id"], code: new_code) # {"user", "identifiers"}; the stored user is updated
fox.make_identifier_primary("idn_...")
fox.cancel_identifier_change(change["id"])
```

Email and phone: `factor`, then `new_code` (sent to the new value once the factor is done).
Deleting any identifier, or a username: `factor` only. No code goes to the old value. Adding,
changing or deleting an identifier needs an authenticator app, a passkey or recovery codes
first (`strong_factor_required`, 403, `err.factors`); SMS and email codes never count as the
factor. The first email or phone of an account with no verified channel, or a kind the
application requires and the account lacks, only needs the code to the new value.
`submit_old_code` is deprecated: only changes started before 2026-12-15 carry a legacy
`old_code` step. Other answers: `identifier_taken` (409), `last_identifier` and
`required_identifier` (409), `identifiers_frozen` (423), `plan_limit` (402). The old value gets
a notice with a dispute link: `fox.dispute_identifier_change(token:)` (no sign-in) freezes the
account, `fox.restore_identifier_dispute(dispute_id, totp: ...)` brings the old value back.
`update_profile` no longer changes email, phone or username: `identifier_change_2fa_required`
(409, `FoxLogin::ErrorCodes::IDENTIFIER_CHANGE_2FA_REQUIRED`) with `details` `field`, `factors`
(the strong factors the account has; empty: set one up first) and `steps`
(`["factor", "new_code"]`).

### Sign in with a username (SDK contract 0.11)

When the application turns on username sign-in (`sign_in.username`, which needs the `username`
user field), pass what the user typed as `identifier:`. A username is located by username, an
email by email; `email:` keeps working:

```ruby
fox.username_sign_in?                                  # get_app_config["sign_in"]["username"]
result = fox.sign_in(identifier: "ece", password: password) # or "ece@anka.com.tr"
fox.locate(username: "ece")                            # => {"region" => "TR", "host" => "https://tr.auth.foxlogin.app"}
```

A wrong or unknown username fails like a wrong password (`invalid_credentials`, 401).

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
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`account_host` names its host). Your code is the same for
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
addresses have accounts. `sign_up` raises `FoxLogin::Error` with code `invalid_email`,
`invalid_phone`, `invalid_username`, `missing_identifier` (none given) or `invalid_field`
(a profile phone, `details["field"] == "phone"`) before sending anything malformed.

### Sign in with Google

`state` and PKCE are mandatory. A client that serves one user (desktop app, command line) can leave
them to the SDK: `fox.google_sign_in_url(redirect_uri: cb)`, then `fox.handle_redirect(url)` on
the same client or storage. A return that cannot be checked raises `invalid_state`.

```ruby
# A web backend keeps state and the PKCE verifier in each visitor's own session.
# Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
state = SecureRandom.hex(16)
pkce = FoxLogin::Client.create_pkce
session[:fox_state], session[:fox_verifier] = state, pkce["verifier"]
redirect_to fox.google_sign_in_url(redirect_uri: "https://your.app/auth/callback", state: state,
                                   code_challenge: pkce["challenge"])

# https://your.app/auth/callback
result = fox.handle_redirect(request.url, state: session[:fox_state], code_verifier: session[:fox_verifier])
```

`exchange_google_code(code:, region:, code_verifier:)` still exchanges a `fox_code` you read
yourself; it does not check `state`, so compare that yourself.

Or let `handle_redirect` read the parameters (a URL string or a params Hash) and do all of it:

```ruby
r = fox.handle_redirect(request.url, state: session[:fox_state], code_verifier: session[:fox_verifier]) # nil when not a Fox Login return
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
app = fox.get_app_config   # sign-in methods, providers, user fields and identifiers of the application
# app["user_fields"]["fields"]["username"]["mode"] == "required" -> show a required username input
# modes are "off" / "optional" / "required" ("on" is read as "optional"); "email" is a field too,
# a custom field may carry "off_since". There is no "label_groups" any more.
fox.sign_up(email: email, password: password, country: "TR", profile: { "username" => "ayse", "plan" => "pro" })
```

A missing or invalid field raises `FoxLogin::Error` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `err.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403).

### Users edit their profile

```ruby
me = fox.get_profile
fox.update_profile(name: "Ece", profile: { "plan" => "pro" }) # only "user can edit" fields
```

Both need a signed-in user, or a sign-in waiting for requirements (`signed_out`, 401,
otherwise) and update the stored user. Errors: `field_not_editable`, `missing_field`,
`invalid_field` (400), `field_taken` and `identifier_change_2fa_required` (409; identifiers
change through `start_identifier_change` with a strong second factor; `details` `field`,
`factors`, `steps`).

### Sign-up in steps

When the application signs up in steps (`fox.get_app_config["sign_up"]["mode"] == "steps"`), the
email is confirmed before the password is chosen:

```ruby
fox.start_sign_up(email: email, country: "TR")            # always {"status" => "verification_sent"}
fox.check_sign_up_code(email: email, code: code)          # optional: {"status" => "code_valid"}
fox.complete_sign_up(email: email, code: code, password: password,
                     name: "Ayşe", profile: { "username" => "ayse" }) # like sign_in
```

The address goes to the region of `country` (one `wrong_region` answer is followed).

### Password reset by link

When `get_app_config["password_reset"]["method"] == "link"`, the email carries a link to your
page with a `prt_...` token instead of a code:

```ruby
fox.start_password_reset(email: email, redirect_url: "https://your.app/reset") # link_sent
fox.check_password_reset_link(token: params["token"])                         # {"status" => "valid"}
fox.confirm_password_reset_link(token: params["token"], password: new_password) # signs in
```

### Confirm it is you (step-up)

Your backend can ask for a recent sign-in before a sensitive action (`FoxLogin.require_fresh_auth`,
below). When it answers `step_up_required`:

```ruby
fox.step_up(password: password) # or code: totp_or_sms_code for factor "mfa"
# => {"auth_time" => ..., "amr" => ["pwd"], "mfa" => false}; the access token is replaced, the
#    refresh token stays. Send the request again.
```

### Invitations

Your backend invites people (`admin.invitations.create`); the email links to your page with a
`fit_...` token:

```ruby
invite = fox.lookup_invitation(token: params["token"])
# invite["email"], invite["application"]["name"], invite["password"]["required"], invite["user_fields"] ...
fox.accept_invitation(token: params["token"], password: password, name: "Ayşe")
```

### Microsoft, GitHub and Apple

```ruby
redirect_to fox.oauth_sign_in_url(provider: "github", # google, microsoft, github or apple
                                  redirect_uri: "https://your.app/auth/callback", state: session[:fox_state])
# The return is handled by handle_redirect exactly like Google.
```

Any other provider raises `invalid_provider` (status 0). A return with `fox_error` raises with
that code and the message "The sign-in did not finish (...)."; it is not retryable for
`access_denied` and `email_not_verified`.

### Magic links

The email has a link and a six-digit code. The link works once, for 15 minutes, and only in the
browser that asked for it (PKCE, S256). For that a random verifier has to be kept from the moment
the link is asked for until it comes back.

**A web backend (Rails, Sinatra):** one client serves many visitors, so keep the verifier yourself,
in the visitor's own server-side session:

```ruby
pkce = FoxLogin::Client.create_pkce
session[:magic_verifier] = pkce["verifier"]
fox.send_magic_link(email: email, redirect_uri: "https://your.app/auth/callback",
                    code_challenge: pkce["challenge"]) # link_sent; the SDK stores nothing

# On https://your.app/auth/callback?fox_magic=...&fox_region=..., for the same visitor:
result = fox.handle_magic_link_redirect(request.url, code_verifier: session[:magic_verifier]) # like sign_in
```

It returns `nil` for any other URL, so a page that also takes social returns calls it first and
`fox.handle_redirect(request.url, state: state)` after it. `sign_in_with_magic_link` takes
`code_verifier:` too.

**Do not share one client, or one storage, between visitors without `code_challenge:`.** The
client holds one verifier: one visitor's verifier would be used for another. The same is true for
the session: a client is signed in as one user.

**A program with one user (command line, desktop):** the SDK keeps the verifier for you, in the
client's `storage`. The person leaves the program to read the email, and it may have been closed
when the link opens it again, so pass a `storage:` that lasts (the default `MemoryStorage` does
not):

```ruby
fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_...", storage: my_file_storage) # get, set, remove
fox.send_magic_link(email: email, redirect_uri: "https://your.app/auth/callback") # link_sent
fox.handle_redirect(url) # the URL the link opened
```

The verifier stays for 15 minutes after the last request (`<session key>:magic`). Asking again
keeps it, so an earlier link still works.

**The email was opened on another device:** the person types the six-digit code from the same
email where they asked for the link.

```ruby
fox.sign_in_with_magic_link_code(email: email, code: "482913") # + code_verifier: if you keep it
```

`FoxLogin::Error` codes:

- `link_other_browser` (400): the link was opened in another browser than the one that asked for
  it. Nobody is signed in and the link stays usable: ask the person to open it in the browser
  where they asked for it, or to type the code there.
- `magic_link_not_started` (status 0, nothing is sent): the code was entered where no link was
  asked for in the last 15 minutes. Send a new link.
- `invalid_link`, `invalid_code` (400): wrong, already used or expired.

### Two-factor by SMS

```ruby
# Sign-in that returned mfa_required with "sms" in r["factors"]:
fox.send_mfa_sms_code(mfa_token: r["mfa_token"])
fox.verify_mfa(mfa_token: r["mfa_token"], code: code, factor: "sms")

# The signed-in user turns it on (or with mfa_token: during mfa_setup_required):
fox.setup_sms_mfa(phone: "+905321234567") # texts a code
fox.enable_sms_mfa(code: code)            # {"phone" => "+905321234567", "user" => nil}
fox.send_sms_mfa_code                     # a code for remove_sms_mfa or step_up
fox.remove_sms_mfa(code: code)
```

`mfa_required` and `mfa_setup_required` carry `"factors"` (`totp`, `sms`, `passkey`, `recovery`)
when the server sends them.

### Passkeys

Ruby runs on your server, so the browser runs the WebAuthn prompt: pass it `"options"`
(`navigator.credentials.create({ publicKey: options })` or `.get(...)`) and post
`credential.toJSON()` back. The credential is accepted as a Hash or a JSON String.

```ruby
c = fox.start_passkey_registration # {"passkey_token", "options", "expires_in"}
pk = fox.finish_passkey_registration(passkey_token: c["passkey_token"], credential: json, name: "iPhone")
fox.list_passkeys                  # [{"id", "name", "backed_up", "created_at", "last_used_at"}]
fox.rename_passkey(id: pk["id"], name: "Work phone")
fox.delete_passkey(id: pk["id"])

c = fox.start_passkey_sign_in      # sign in with a passkey, no email typed
fox.finish_passkey_sign_in(passkey_token: c["passkey_token"], credential: json)

c = fox.start_passkey_mfa(mfa_token: r["mfa_token"]) # "passkey" in r["factors"]
fox.finish_passkey_mfa(mfa_token: r["mfa_token"], passkey_token: c["passkey_token"], credential: json)
```

### Hosted pages

Fox Login can host the sign-in, sign-up and reset pages; your app gets a code back (PKCE S256
and state):

```ruby
pkce = FoxLogin::Client.create_pkce
session[:fox_hosted] = { state: SecureRandom.hex(16), code_verifier: pkce["verifier"],
                         redirect_uri: "https://your.app/auth/hosted" }
redirect_to fox.hosted_sign_in_url(redirect_uri: "https://your.app/auth/hosted",
                                   state: session[:fox_hosted][:state], code_challenge: pkce["challenge"],
                                   page: "sign-in", locale: "tr") # sign-in, sign-up or reset-password

# https://your.app/auth/hosted?code=...&state=...&fox_region=...
fox.handle_hosted_redirect(request.url, **session[:fox_hosted]) # invalid_state on a mismatch
redirect_to fox.hosted_sign_out_url(redirect_uri: "https://your.app/") # sign out there too
```

The code is exchanged at the region the page returned (`fox_region`), with
`POST /v1/client/hosted/token`.

## Server: check tokens and manage users

```ruby
claims = FoxLogin.verify_token(bearer_token, application_id: "app_...")
# claims["sub"] = user id, claims["rgn"] = "TR", claims["labels"] = {"store" => "..."}
# A token of a sign-in that still has requirements (non-empty "req" claim) is never a signed-in
# user: verify_token raises requirements_pending (403, err.requirements).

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

### Token algorithms (SDK contract 0.10)

Fox Login signs each application's tokens with EdDSA (Ed25519) or ML-DSA-44 (FIPS 204, JWK
`kty: "AKP"`, RFC 9964); the JWKS can hold several keys. `FoxLogin.verify_token` picks the key by
`kid`, requires the token's `alg` to be that key's algorithm, refuses tokens without `kid` and with
`crit` or `b64`, checks `iss`, `exp` (60 s leeway), `nbf` and `sub`, and caches the key set for an
hour (an unknown `kid` refetches it at most every 30 s). A failing JWKS endpoint raises
`jwks_fetch_failed`. Pass `keys:` (a JWKS document) to verify offline.

- Pin the application's algorithm (`admin.applications.get(app_id)["token_alg"]`) so a token
  signed with another algorithm is refused:

  ```ruby
  FoxLogin.verify_token(token, application_id: "app_...", algorithm: "EdDSA")
  ```

  Any value other than `"EdDSA"` or `"ML-DSA-44"` raises `invalid_option` (status 0).
- ML-DSA-44 is verified by OpenSSL through Ruby's `openssl` gem, which needs a gem with
  `OpenSSL::PKey.new_raw_public_key` on OpenSSL 3.5 or later (`FoxLogin.ml_dsa_44_available?`). Without it an ML-DSA-44 token is refused
  with `invalid_token` ("ML-DSA-44 is not available in this Ruby ..."); it is never accepted
  unchecked.

### Verify on Fox Login's side (SDK contract 0.11)

`FoxLogin.verify_token` checks tokens locally and stays the default. Where a platform cannot
check an algorithm itself, the server can ask Fox Login (scope `users:read`):

```ruby
r = admin.tokens.verify("app_...", bearer_token) # {"valid" => true, "alg" => "ML-DSA-44", "claims" => {...}}
# an invalid token raises FoxLogin::Error (401)
```

Server only: a request with an `Origin` or `Sec-Fetch-Site` header is refused
(`secret_key_in_browser`, 403), so never call it from a browser or an app. Like local
verification, it does not check whether the session was revoked.

### Require a recent sign-in

Claims carry `amr`, `auth_time`, `mfa`, `mfa_time`, `email` and `email_verified` when the token
has them (no `email` for a user without one), and, where the application turns identifier
claims on, `phone_number`, `phone_number_verified` and `preferred_username`:

```ruby
claims = FoxLogin.verify_token(token, application_id: "app_...")
FoxLogin.require_fresh_auth(claims, max_age: 300)                 # signed in within 5 minutes
FoxLogin.require_fresh_auth(claims, mfa: true, mfa_max_age: 300)  # fresh 2FA
# Otherwise FoxLogin::Error step_up_required (403), details["factor"] "password" or "mfa":
# return it to the client, which calls fox.step_up and tries again.
```

### Applications, users, invitations and providers

```ruby
admin.users.create("app_...", phone: "+905321234567", country: "TR", phone_verified: true) # email, phone and/or username
# A guest account: username, password and country only (no email or phone):
admin.users.create("app_...", username: "player_42", password: password, country: "TR")
admin.users.update("app_...", "usr_tr_...", name: "Ayşe") # identifiers: 409 identifier_change_required (use the identifier calls; no codes, no 2FA)
admin.users.list("app_...", email_verified: false)    # also phone_verified: false, q:, status:, limit:, cursor: ...
admin.users.search("app_...", filter: { "phone_verified" => false }, fields: %w[id phone])
admin.users.batch("app_...", %w[usr_eu_1 usr_tr_2]) # data, not_found, regions_unavailable, partial
admin.users.passkeys("app_...", "usr_eu_1")
admin.users.delete_passkey("app_...", "usr_eu_1", "pk_...")

inv = admin.invitations.create("app_...", email: "ayse@anka.com.tr", country: "TR", name: "Ayşe",
                                          labels: { "role" => "admin" }, redirect_url: "https://your.app/join",
                                          expires_in_days: 7)
admin.invitations.bulk("app_...", emails: [...], country: "TR")    # per-address results
admin.invitations.list("app_...", status: "pending", limit: 50)    # next_cursor, counts
admin.invitations.resend("app_...", inv["id"])
admin.invitations.revoke("app_...", inv["id"])

org.applications.create(name: "Anka Market", region: "TR", token_alg: "ML-DSA-44") # default "EdDSA"
admin.applications.update("app_...", sign_in: { username: true }) # 400 username_field_off without the username field
org.organization.claim_link # {"claim_url" => ...} for an organization an AI agent opened over MCP;
                            # 409 already_claimed, 404 not_agent_account

admin.providers.list("app_...") # google, microsoft, github, apple; secrets are never returned
admin.providers.update("app_...", "github", enabled: true, mode: "custom", # "platform" is Google only
                       credentials: { client_id: ENV.fetch("GITHUB_CLIENT_ID"),
                                      client_secret: ENV.fetch("GITHUB_CLIENT_SECRET") })
```

### A user's identifiers

```ruby
admin.users.identifiers("app_...", "usr_tr_...")
admin.users.add_identifier("app_...", "usr_tr_...", kind: "email", value: "ayse@anka.com.tr") # starts unverified
admin.users.update_identifier("app_...", "usr_tr_...", "idn_...", primary: true)
admin.users.delete_identifier("app_...", "usr_tr_...", "idn_...") # 409 last_identifier / required_identifier
admin.users.unfreeze("app_...", "usr_tr_...")                      # after a dispute froze them
```

The user's other channels are told first. A Support-role key gets
`{"status" => "approval_requested", "request" => {...}}` (202): an owner or admin approves it in
the dashboard.

### Let users choose a label

Users cannot pick labels at sign-up any more (`400 labels_not_allowed`). Show the choices in
your app, send the choice to your backend, and set it there with the secret key:

```ruby
# your backend, after checking the user's token
claims = FoxLogin.verify_token(bearer, application_id: "app_...")
plan = %w[free pro].include?(params[:plan]) ? params[:plan] : "free" # only values you offer
admin.users.set_labels("app_...", claims["sub"], { "plan" => plan }) # replaces all labels; {} removes them
```

The token carries the new labels from the next refresh.

### Check a link (stale links)

Magic links, password reset, verification, invitation and dispute links are bound to their user
and address. Before acting on one in your backend:

```ruby
admin.links.verify(token, expect_email: "ayse@anka.com.tr", expect_user_id: "usr_tr_...")
# => {"valid" => true, "user_id" => "usr_tr_...", "identifier" => {...}}
# FoxLogin::Error link_stale (410) when the address changed or the user is gone
```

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
        # requirements_pending (403): a sign-in that still owes something is not signed in.
        status = e.status == 403 ? 403 : 401
        return [status, { "content-type" => "application/json" }, [{ error: e.code }.to_json]]
      end
    end
    @app.call(env)
  end
end

use FoxLoginAuth
```

## Web frameworks: Rails, Rack (Sinatra)

`require "foxlogin"` loads no framework. The integrations are separate files you require
yourself, and the gem depends on no framework:

| Require | For | Needs |
|---|---|---|
| `require "foxlogin/rack"` | any Rack app: Sinatra, Roda, Hanami, Rails | nothing beyond foxlogin |
| `require "foxlogin/rails"` | Rails controllers (Railtie + concern) | your app's Rails |

Both read the token from `Authorization: Bearer <token>`, else from the `foxlogin_token` cookie
(`cookie_name:` another one, `cookie_name: false` the header only), verify it with
`FoxLogin.verify_token` and take its options (`application_id:` is required, or
`multi_app: true`), plus `roles: ["admin"]`: the token's `labels["role"]` (a string or a list;
`role_label:` another label) must hold one of them. Answers: 401 `{"error": {"code":
"signed_out" | "invalid_token" | "wrong_application", "message"}}`, 403 `forbidden` without the
role, 403 `requirements_pending`.

**Rails**:

```ruby
# Gemfile
gem "foxlogin", require: ["foxlogin", "foxlogin/rails"]

# config/application.rb
config.foxlogin.application_id = "app_..."

class ApplicationController < ActionController::API   # or ActionController::Base
  include FoxLogin::Rails::Authentication
end

class AccountsController < ApplicationController
  require_fox_auth                                    # a before_action: only:/except: work
  require_fox_auth roles: ["admin"], only: :destroy   # 403 without the role
  # optional_fox_auth: fox_user is nil when signed out

  def show
    render json: { id: fox_user["sub"] }              # fox_role?("admin") for your own checks
  end
end
```

**Rack and Sinatra**:

```ruby
require "foxlogin/rack"

# Every request must be signed in:
use FoxLogin::Rack::Middleware, application_id: "app_...", required: true
# env["foxlogin.user"]["sub"], or FoxLogin::Rack.user(env)

# Or check per route (Sinatra); without required: the user is nil when signed out:
use FoxLogin::Rack::Middleware, application_id: "app_..."
get "/api/admin" do
  halt(*FoxLogin::Rack.refusal(env, roles: ["admin"])) unless FoxLogin::Rack.role?(env, "admin")
  json id: FoxLogin::Rack.user(env)["sub"]
end
```

## Hosts and paths: the discovery document

The gem does not hard-code where Fox Login's servers are. On first use it reads the
deployment's discovery document, `GET /.well-known/foxlogin-configuration` (which regions
exist, their hosts, the key sets, and the method, path and kind of server of every
operation), and sends every call where the document says. A region or path added after this
version was released is used without updating the gem.

- **Cache.** The document is kept in memory (and, in `Client`, in the session storage) for
  its `max-age` (5 minutes). After that the next call revalidates it with `If-None-Match`
  before it is used; a `304` keeps the copy. `Admin` and `verify_token` share one copy per
  process and transport.
- **Fallback.** When Fox Login cannot be reached, or answers something that is not a usable
  document, calls go on with the last good copy, and without one with the built-in hosts and
  paths (today's). A failed read is retried after a minute, not on every call. Discovery
  never fails a sign-in by itself.
- **Host check.** A document is used only when every host in it is `https` on `foxlogin.app`
  or a name under it. Anything else (a tampered or misconfigured document) is ignored and the
  last good copy stays in use.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`FoxLogin::Client`, `FoxLogin::Admin`, `FoxLogin.verify_token`) reads the discovery document
  there and uses its region hosts, Management API and key sets, with no code change. The value
  is trimmed, an empty value is ignored and trailing `/` are removed; its host is trusted by the
  host check. An explicit `base_url:` or `discovery_url:` option wins over the variable.
- **Override (tests, self-hosting, staging).** `base_url:` reads the document from that host
  and trusts that host name; `discovery_url:` reads it from another address;
  `allowed_hosts: ["auth.example.com", "http://localhost:8081"]` lets the document name other
  hosts. `http` is accepted only for `localhost`, `127.0.0.1` and `::1`, and only when
  allowed this way. `region_hosts:` still pins a region's host.

```ruby
fox = FoxLogin::Client.new(publishable_key: "pk_live_eu_...", base_url: "http://localhost:8081")
doc = fox.get_discovery # the document in use (or the built-ins)

# Any operation by its name (operationId in the API reference), also one newer than the gem:
sessions = fox.request("client.sessions.list") # signed-in user's region
start = fox.operation_url("oauth.start", params: { provider: "github" })

admin = FoxLogin::Admin.new(secret_key: ENV.fetch("FOXLOGIN_SECRET_KEY"))
admin.request("users.sessions.revoke_all", params: { app_id: "app_...", user_id: "usr_..." })
```

`request` fills the `{name}` placeholders of the path from `params:` (URL-encoded), adds
`query:`, sends `body:` as JSON and raises `FoxLogin::Error` like the typed methods
(`unknown_operation`, `missing_parameter`, and `wrong_server` for an operation of the other
kind). `FoxLogin.verify_token` uses the document too: the key sets of every region
(`jwks_uris`) and its `issuer`; `jwks_url:`, `keys:` and `issuer:` still override them, and
`discovery_url:` / `allowed_hosts:` work as above.

## Errors

Every failure raises `FoxLogin::Error` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, `invalid_token`,
`wrong_application`, `jwks_fetch_failed`, `step_up_required`, `username_field_off`,
`secret_key_in_browser`, `already_claimed`, `not_agent_account`, ...), `message`, `retryable` and `retry_after` (seconds).

`FoxLogin::ErrorCodes` names the codes of identifiers, requirements and links:
`STRONG_FACTOR_REQUIRED` (403, `err.factors`), `LINK_STALE` (410), `REQUIREMENTS_PENDING` (403,
`err.requirements`), `IDENTIFIER_TAKEN`, `IDENTIFIER_CHANGE_REQUIRED`, `LAST_IDENTIFIER`,
`REQUIRED_IDENTIFIER` (409), `IDENTIFIERS_FROZEN` (423), `LABELS_NOT_ALLOWED`,
`MISSING_IDENTIFIER`, `INVALID_PHONE`, `INVALID_USERNAME` (400),
`PLAN_LIMIT` (402) and `CUSTOM_FIELD_NOT_DELETABLE` (422).

```ruby
rescue FoxLogin::Error => e
  show_authenticator_setup(e.factors) if e.code == FoxLogin::ErrorCodes::STRONG_FACTOR_REQUIRED
```

## Other languages

JavaScript/TypeScript, Python, Go, PHP, Java, .NET, Rust, Swift, Kotlin and Dart SDKs follow
the same contract: see [SDK-SPEC.md](../SDK-SPEC.md).

## License

MIT © METANETSOFT
