# foxlogin

Official Ruby SDK for [Fox Login](https://foxlogin.app): hosted login where each user's data
is stored in their own region (EU or Türkiye).

```sh
gem install foxlogin
# or, in a Gemfile:
gem "foxlogin"
```

Pre-release 0.11.0.beta.2 (SDK contract 0.11): `gem install foxlogin --pre`, or
`gem "foxlogin", "0.11.0.beta.2"`.

An AI agent can start without a key: the MCP server at `https://api.foxlogin.app/mcp` has the
tool `create_account`, which opens an organization; a person takes it over later through
`admin.organization.claim_link` (see below).

Ruby 3.0+. Uses `net/http` (stdlib) with an injectable transport, the `ed25519` gem for EdDSA
token verification and Ruby's `openssl` for ML-DSA-44 (see below).

## Two entry points: frontend and server

| Require | Runs in | Key | What it has |
|---|---|---|---|
| `require "foxlogin/frontend"` | the end-user side of your app | publishable `pk_live_…` | `FoxLogin::Frontend`: sign-up (one call or in steps), sign-in (password, email code), password reset, the second step with a code (`verify_mfa`), tokens, profile, own sessions (`request`), sign-out, locate / availability / IP checks |
| `require "foxlogin/frontend/<feature>"` | the end-user side | publishable | one feature each, see below |
| `require "foxlogin/server"` | your backend only | secret `sk_live_…` or organization `fk_live_…` | `FoxLogin::Server` (Management API), `FoxLogin.verify_token`, `FoxLogin.require_fresh_auth` |

Each feature is a module of functions that take the client as their first argument, in its
own file. Ruby loads only the files you require, so a feature you do not require is never
loaded (`require "foxlogin/frontend"` loads neither the feature files nor the server code
and its `ed25519` dependency):

| Require | Module | Functions |
|---|---|---|
| `foxlogin/frontend/social` | `FoxLogin::Frontend::Social` | `google_sign_in_url`, `oauth_sign_in_url` (Google, Microsoft, GitHub, Apple), `handle_redirect`, `exchange_google_code`, `complete_google_sign_up` |
| `foxlogin/frontend/magic_link` | `FoxLogin::Frontend::MagicLink` | `send_magic_link`, `handle_magic_link_redirect`, `sign_in_with_magic_link` |
| `foxlogin/frontend/passkeys` | `FoxLogin::Frontend::Passkeys` | `start_passkey_sign_in`, `finish_passkey_sign_in`, `start_passkey_registration`, `finish_passkey_registration`, `list_passkeys`, `rename_passkey`, `delete_passkey`, `start_passkey_mfa`, `finish_passkey_mfa` |
| `foxlogin/frontend/mfa` | `FoxLogin::Frontend::Mfa` | `setup_totp`, `enable_totp`, `disable_totp`, `send_mfa_sms_code`, `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code`, `remove_sms_mfa`, `step_up` |
| `foxlogin/frontend/sms` | `FoxLogin::Frontend::Sms` | `send_sms_code`, `sign_in_with_sms` |
| `foxlogin/frontend/hosted` | `FoxLogin::Frontend::Hosted` | `create_pkce`, `hosted_sign_in_url`, `exchange_hosted_code`, `handle_hosted_redirect`, `hosted_sign_out_url` |
| `foxlogin/frontend/invitations` | `FoxLogin::Frontend::Invitations` | `lookup_invitation`, `accept_invitation` |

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

```ruby
fox.send_magic_link(email: email, redirect_uri: "https://your.app/auth/callback") # link_sent
# On https://your.app/auth/callback?fox_magic=...&fox_region=...
fox.handle_redirect(request.url) # signs in; no state check (the link may open in another browser)
```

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
has them:

```ruby
claims = FoxLogin.verify_token(token, application_id: "app_...")
FoxLogin.require_fresh_auth(claims, max_age: 300)                 # signed in within 5 minutes
FoxLogin.require_fresh_auth(claims, mfa: true, mfa_max_age: 300)  # fresh 2FA
# Otherwise FoxLogin::Error step_up_required (403), details["factor"] "password" or "mfa":
# return it to the client, which calls fox.step_up and tries again.
```

### Applications, users, invitations and providers

```ruby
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

## Other languages

JavaScript/TypeScript, Python, Go, PHP, Java, .NET, Rust, Swift, Kotlin and Dart SDKs follow
the same contract: see [SDK-SPEC.md](../SDK-SPEC.md).

## License

MIT © METANETSOFT
