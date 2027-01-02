# Changelog

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `google_sign_in_url` / `oauth_sign_in_url` always send `state` and an S256 `code_challenge`.
  The SDK makes them (or takes your `state`) and keeps them 15 minutes; `handle_redirect` checks
  `state` and sends the verifier.
- **Behaviour change:** a provider return that cannot be checked raises `invalid_state`. If
  another client or process handles the return, keep `state` yourself and pass `state:`.
- Web backends: new `code_challenge:` of the URL functions (pass `state:` with it) and
  `code_verifier:` of `handle_redirect` and `exchange_google_code`. Make the pair with
  `FoxLogin::Client.create_pkce`.

## 1.12.1 — 24 December 2026

**Fixed: magic-link sign-in.** In 1.12.0 and earlier `send_magic_link` failed with
`400 invalid_code_challenge`, so nobody could sign in with a magic link. Fox Login ties a link to
the browser that asked for it (PKCE, S256), and this SDK did not send the PKCE values. Now it does.
Nothing breaks: existing calls keep their form.

- `send_magic_link` makes a verifier, keeps it in the client's `storage` for 15 minutes
  (`<session key>:magic`) and sends its challenge. `sign_in_with_magic_link`,
  `handle_magic_link_redirect` and `handle_redirect` send the verifier and remove it after the
  sign-in.
- New optional arguments for applications that keep the verifier themselves, as a web backend
  with many visitors must: `send_magic_link(code_challenge:)`, and `code_verifier:` of
  `sign_in_with_magic_link`, `sign_in_with_magic_link_code` and `handle_magic_link_redirect`. Make
  the pair with `FoxLogin::Client.create_pkce`. See "Magic links" in the README.
- New `sign_in_with_magic_link_code(email:, code:)`: the six-digit code from the same email, for
  a link opened on another device. Raises `magic_link_not_started` when this client did not ask
  for a link in the last 15 minutes.
- A link opened in another browser raises `link_other_browser`: nobody is signed in and the link
  stays usable. The documentation said such a link would sign in; it does not.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Stable release of SDK contract 0.11 plus everything below. In short:

- **Security (breaking):** `FoxLogin.verify_token` requires `application_id:` by default (fox-operations#3960); opt out only for
  deliberate multi-application backends.
- **Flexible sign-in identifiers:** email, phone (E.164) or username; email may be absent;
  sign-ins may answer `requirements`; identifier management and new error codes.
- **Identifier changes** need a strong second factor (`identifier_change_2fa_required`); the
  `old_code` step is deprecated.
- **Guest sign-up removed:** guests are ordinary username accounts your server creates.
- **`applications.update`** carries every application setting, including the security settings.
- **Framework integrations:** Rails and Rack / Sinatra, as opt-in modules.
- **Region from new user ids:** user ids that name the server that made them (`usr_eu1_…`,
  `usr_tr2_…`) route to that server's region, like the older `usr_eu_…` ids.
- **Releases:** a merge to `main` tags `v<version>` and publishes the GitHub Release
  automatically; work lands on the `staging` branch first.

### User ids with a server number

- The region of a signed-in account is read from its user id when neither the user's `region`
  nor the token's `rgn` claim names it. Ids now carry the number of the server that created
  the user (`usr_eu1_…`); both `usr_eu1_…` and the older `usr_eu_…` give `EU`. Malformed
  numbers (`usr_eu0_…`, `usr_eu01_…`) name no region.

### Application update carries every setting

- `applications.update` documents every setting it passes through, among them the security
  settings `password:`, `lockout:`, `session:`, `block_disposable_email:` and
  `allowed_origins:` (browser origins that may use the publishable key; replaces the list,
  `[]` allows every origin).

### Identifier changes need a strong second factor, not a code to the old value

- New `FoxLogin::ErrorCodes::IDENTIFIER_CHANGE_2FA_REQUIRED` (`identifier_change_2fa_required`):
  `update_profile` that would change email, phone or username now raises `409
  identifier_change_2fa_required` (was `identifier_change_required`) with `details` `field`,
  `factors` (strong factors the account has; empty: set one up first) and `steps`
  (`["factor", "new_code"]`). `identifier_change_required` stays the Management API code
  (`users.update`); the application owner changes identifiers directly with
  `users.add_identifier` / `update_identifier` / `delete_identifier` (no codes, no 2FA).
- Identifier changes run `factor` then `new_code` (email, phone) or `factor` only (delete,
  username); no code is sent to the old value.
- **Deprecated:** `submit_old_code` keeps working, but only changes started before 2026-12-15
  carry a legacy `old_code` step.

### Web framework integrations (Rails, Rack / Sinatra)

- New `require "foxlogin/rack"`: `FoxLogin::Rack::Middleware` (`env["foxlogin.user"]`,
  `required: true` answers 401/403) and helpers `FoxLogin::Rack.user`, `.role?`, `.refusal`
  for per-route checks (Sinatra). Plain Rack protocol: no extra gem.
- New `require "foxlogin/rails"`: a Railtie (`config.foxlogin.application_id = ...`) and the
  controller concern `FoxLogin::Rails::Authentication` (`require_fox_auth` /
  `optional_fox_auth` before_actions, `fox_user`, `fox_role?`).
- Neither is loaded by `require "foxlogin"`, and the gem gains no dependency (tested). Same
  behaviour as `foxlogin/express` & co. in the JS SDK: token from `Authorization: Bearer`,
  else the `foxlogin_token` cookie; 401 `{"error": {"code", "message"}}` without a valid token;
  new `roles:` option (the token's `labels["role"]`) answers 403 `forbidden`.
- Framework tests: `BUNDLE_GEMFILE=gemfiles/frameworks.gemfile bundle exec rake test`.

### Security fix (fox-operations#3960): `application_id:` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`FoxLogin.verify_token` only compared the token's application when a caller explicitly
passed `application_id:` — the default accepted *any* application's token. A free account
could mint a token on its own application, set labels like `{"role" => "admin"}` or a
spoofed `email`/`email_verified`, and a victim backend that forgot to pass
`application_id:` would accept it: privilege escalation / account takeover across tenants.
Fox Login's own servers were not affected.

- **Breaking:** `FoxLogin.verify_token` now raises `FoxLogin::Error` with code
  `"missing_application_id"` (401) by default unless the caller passes `application_id:`
  (recommended) or explicitly opts out with `multi_app: true` for a backend that
  deliberately serves more than one of its own applications and checks the token's
  `"app"`/`"aud"` claim itself.
- Tokens now also carry (or may carry) an `"aud"` claim identifying the application;
  `verify_token` checks `"aud"`, falling back to the legacy `"app"` claim for tokens signed
  before this change.

### Removed: guest sign-up

- `FoxLogin::Frontend#sign_up_as_guest` (`POST /v1/client/sign_up/guest`) and
  `FoxLogin::ErrorCodes::GUEST_DISABLED` are removed; `identifier_settings` no longer has a
  `"guest"` default (a `"guest"` key from older servers passes through and can be ignored).
  Guests are now ordinary username accounts your server creates with the secret key:
  `server.users.create(app_id, username: u, password: pw, country: "TR")` (no email or phone);
  the app then signs in with `sign_in(identifier: u, password: pw)`. An identifier's
  `"source"` may still be `"guest"` for older accounts.

### Flexible sign-in identifiers

Users sign in with an email, a phone number (E.164) or a username; email may be missing.

- Users: `"email"` may be `nil`; new `"phone"`, `"phone_verified"`, `"username"` and
  `"identifiers"` (`{"id", "kind", "value", "verified", "verified_at", "primary", "source",
  "state"}`); management users may also carry `"frozen"` and `"identifier_change"`. Token claims:
  `email` / `email_verified` are absent for a user without email; new optional
  `phone_number`, `phone_number_verified`, `preferred_username`.
- `sign_up(country:, email:, phone:, username:, password:, ...)`: any identifier, at least one;
  `password:` is optional. With an email or a phone it answers
  `{"status" => "verification_sent", "channel" => "email" | "phone"}`; with only a username it
  signs in at once (a sign-in outcome). `verify_sign_up`, `start_sign_up`,
  `check_sign_up_code` and `complete_sign_up` take `email:`, `phone:` or `identifier:`
  (`complete_sign_up(username:, country:)` for a username-only account).
- `send_sign_in_code(identifier:)` / `verify_sign_in_code(identifier:, code:)` (alias of
  `sign_in_with_code`; `POST /v1/client/sign_in/code[/verify]`), `start_password_reset(identifier:)`,
  `confirm_password_reset(identifier:, ...)`, `locate(identifier:)`. Every `email:` form keeps
  working. A sign-in `identifier:` is located by the sign-in box rule (email, `+` phone, else
  `identifier` on servers with identifiers).
- Requirements: a sign-in outcome `{"status" => "requirements", "requirements", "details"
  ({"fields", "identifiers", "verify"}), "requirements_token", "expires_in", "user"}` when the
  user still owes data, a verification or 2FA setup. No session is stored;
  `pending_requirements`, `requirements_token`, `state[:status] == :requirements`;
  `get_profile` / `update_profile` and the identifier calls work with the restricted token;
  `complete_requirements` (`POST /v1/client/requirements/complete`) gives the session.
- `identifier_settings` (the `identifiers` block of `GET /v1/client/app`).
- `require "foxlogin/frontend/identifiers"` (`FoxLogin::Frontend::Identifiers`, also methods
  of `FoxLogin::Client`): `list_identifiers`, `start_identifier_change`, `submit_old_code`,
  `passkey_options_for_change`, `submit_factor`, `confirm_identifier_change`,
  `resend_identifier_change_code`, `cancel_identifier_change`, `make_identifier_primary`,
  `dispute_identifier_change`, `restore_identifier_dispute`.
- `FoxLogin::ErrorCodes` constants and `FoxLogin::Error#requirements` / `#factors`:
  `strong_factor_required`, `link_stale`, `requirements_pending`, `identifier_taken`,
  `identifier_change_required`, `last_identifier`, `required_identifier`,
  `identifiers_frozen`, `labels_not_allowed`, `missing_identifier`,
  `plan_limit`, `custom_field_not_deletable`, `invalid_phone`, `invalid_username`.
- Server: `users.create(app_id, country:, email:, phone:, username:, email_verified:,
  phone_verified:, profile:, ...)`; `users.update`, `users.list` (filters such as
  `email_verified: false`, `phone_verified: false`), `users.search`, `users.set_labels`;
  `users.identifiers`, `add_identifier`, `update_identifier`, `delete_identifier`, `unfreeze`
  (`202 {"status" => "approval_requested", "request"}` for Support-role keys);
  `links.verify(token, expect_email:, expect_user_id:)` (`POST /v1/links/verify`, `410
  link_stale`). README recipe "Let users choose a label".

### Breaking changes

- `FoxLogin.verify_token` raises `requirements_pending` (403) for a token with a non-empty `req`
  claim (a sign-in that still has requirements), and so does `tokens.verify` when the answer's
  claims carry `req`. Such a token was accepted before.
- A sign-in can answer `"status" => "requirements"` (no session is stored); code that treats
  every non-MFA answer as signed in must check the status. `verify_mfa`, `finish_passkey_mfa`
  and the setup step that signs in raise `requirements_pending` in that case instead of
  returning the user. A refresh that answers requirements ends the full session
  (`get_token` returns `nil`, `state[:status] == :requirements`).
- `sign_up` and `start_sign_up` no longer require `email:` (one of `email:`, `phone:`,
  `username:`); `sign_up`'s `password:` is optional and no longer sent when `nil`. Without any
  identifier they raise `missing_identifier` (status 0); a malformed `phone:` raises
  `invalid_phone`, a malformed `username:` `invalid_username`.
- `verify_sign_up`, `check_sign_up_code`, `complete_sign_up`, `send_sign_in_code`,
  `sign_in_with_code`, `start_password_reset` and `confirm_password_reset` take `email:` as an
  optional keyword (one of `email:` / `identifier:` / `phone:` is required, `invalid_field`
  otherwise); positional use was never supported, keyword calls with `email:` are unchanged.
- `send_sign_in_code` returns `{"status" => ...}` only (it returned the raw answer).
- `users.create` takes `email:` as optional and sends only the arguments given
  (`email_verified` is no longer sent as `false` by default); it raises `missing_identifier`
  without email, phone or username.
- `get_app_config` no longer has `label_groups` (the server removed it) and users cannot pick
  labels at sign-up (`400 labels_not_allowed`); set labels from your backend with
  `users.set_labels`. `update_profile` and `users.update` answer `409
  identifier_change_required` for email, phone or username: use the identifier calls.
- `locate`'s argument error names `identifier` in `details["field"]` (was `username`).

### Entry points

- Frontend and server entry points. `require "foxlogin/frontend"` gives `FoxLogin::Frontend`,
  the core end-user client (sign-up, password and email-code sign-in, password reset,
  `verify_mfa`, tokens, profile, sessions, sign-out). Social sign-in, magic links, passkeys,
  two-factor, SMS sign-in, hosted pages and invitations are separate files of functions that
  take the client first (`require "foxlogin/frontend/passkeys"` →
  `FoxLogin::Frontend::Passkeys.list_passkeys(fox)`), loaded only when required.
  `Social.handle_redirect` handles social returns only; the new
  `MagicLink.handle_magic_link_redirect` handles magic links.
- `require "foxlogin/server"` gives `FoxLogin::Server` (the Management API client) and token
  verification without loading the frontend. `FoxLogin::Admin` is the same class.
- Unchanged for existing code: `require "foxlogin"` loads everything and `FoxLogin::Client`
  (now a subclass of `FoxLogin::Frontend`) keeps every method; it also gains
  `handle_magic_link_redirect`.
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for `Client`
  (region hosts come from the document), `Admin` (also the Management API base) and
  `verify_token`. Explicit `base_url:` / `discovery_url:` options win.

## 0.11.0.beta.2 — 2026-12-13

SDK contract 0.11, the rest of it.

- `Client#sign_in(identifier:, password:)` sends `{identifier, password}`: the email, or the
  username where the application's `sign_in.username` is on. An identifier without `@` is
  located by username when that is on. `sign_in(email:, password:)` keeps sending `email`.
- `Client#locate(email:/phone:/username:)` (`POST /v1/client/locate`) and
  `Client#username_sign_in?` (`sign_in.username` of `get_app_config`).
- `Admin#tokens.verify(app_id, token)` (`POST /v1/applications/{app_id}/tokens/verify`): server
  only, never from a browser or app; local `FoxLogin.verify_token` stays the default.
- `applications.create(..., token_alg:)` (`EdDSA` or `ML-DSA-44`, sent only when given),
  `applications.update(app_id, **fields)` (`PATCH`, e.g. `sign_in: { username: true }`) and
  `Admin#organization.claim_link` (`POST /v1/claim-link`).
- New error codes pass through as `FoxLogin::Error#code`: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp`
  (`create_account`, no key).

## 0.11.0.beta.1 — 2026-12-12

Pre-release for SDK contract 0.11.

- Hosts and paths come from the discovery document (`GET /.well-known/foxlogin-configuration`):
  region hosts, the management API, the key sets (`jwks_uris`), the issuer and the method, path
  and server of every operation. A region or path added after this release is used without an
  update. The document is cached for its `max-age` (memory; `Client` also keeps it in the
  session storage), revalidated with `If-None-Match`, and on failure the last good copy, then
  the built-in hosts and paths are used; a failed read is retried after 60 s. Discovery never
  fails a sign-in by itself.
- A document is used only if every host in it is `https` under `foxlogin.app`; otherwise it is
  ignored and the last good copy stays. New options `discovery_url:` and `allowed_hosts:` on
  `Client`, `Admin` and `FoxLogin.verify_token`; `base_url:` trusts its own host. `http` only
  for `localhost`, `127.0.0.1` and `::1`, and only when allowed.
- Calls after sign-in still go to the account's region, now with that region's host from the
  document (a region the gem does not know works too).
- New `request(operation, params:, query:, body:)` on `Client` and `Admin` for any operation by
  name; `Client#operation_url`; `get_discovery` on both. Typed methods and URL builders resolve
  through the same document. `Admin` without `base_url:` uses the document's management host.
- `verify_token` checks `iss` against the document's issuer (new `issuer:` option overrides); an
  unknown `kid` reads the document again at most every 30 s, then the key sets.

## 0.10.0.beta.1 — 2026-12-10

Pre-release for SDK contract 0.10.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `base_url:` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `account_host`: that host, for your own calls with the access token.
- Token verification: EdDSA and ML-DSA-44 (RFC 9964, JWK `kty: "AKP"`) keys in one JWKS; the key
  is chosen by `kid` and the token's `alg` must be that key's algorithm; tokens without `kid`, with
  `crit` or `b64` are refused; `nbf` and a non-empty `sub` are checked. New `algorithm:` option
  pins the application's algorithm (`invalid_option` for anything else). The JWKS is cached for
  an hour and an unknown `kid` refetches it at most every 30 s; a failing JWKS endpoint raises
  `jwks_fetch_failed` (status = HTTP status or 0, retryable on 5xx and network errors). `keys:`
  also takes a list of JWKs. ML-DSA-44 is verified by OpenSSL through Ruby's `openssl` gem (a gem
  with `OpenSSL::PKey.new_raw_public_key` on OpenSSL 3.5+, `FoxLogin.ml_dsa_44_available?`); without it ML-DSA-44 tokens fail closed
  (`invalid_token`). New `FoxLogin.parse_jwks` and `FoxLogin.clear_jwks_cache`.
- `FoxLogin.require_fresh_auth(claims, max_age:, mfa:, mfa_max_age:)` raises `step_up_required`
  (403, `details["factor"]` `password` or `mfa`). Claims may carry `amr`, `auth_time`, `mfa`,
  `mfa_time`, `email`, `email_verified`.
- The verifier no longer uses the `jwt` and `jwt-eddsa` gems: they are development dependencies
  now (the tests sign tokens with them). Require them yourself if your code uses them.
- Client: sign-up in steps (`start_sign_up`, `check_sign_up_code`, `complete_sign_up`); password
  reset by link (`start_password_reset(redirect_url:)`, `check_password_reset_link`,
  `confirm_password_reset_link`); `step_up`; invitations (`lookup_invitation`,
  `accept_invitation`); `oauth_sign_in_url` for Google, Microsoft, GitHub and Apple
  (`invalid_provider` otherwise); magic links (`send_magic_link`, `sign_in_with_magic_link`,
  `handle_redirect` reads `fox_magic`); SMS two-factor (`send_mfa_sms_code`, `verify_mfa(factor:)`,
  `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code`, `remove_sms_mfa`); passkeys
  (registration, list, rename, delete, sign-in and second factor); hosted pages
  (`Client.create_pkce`, `hosted_sign_in_url`, `exchange_hosted_code`, `handle_hosted_redirect`,
  `hosted_sign_out_url`). `mfa_required` / `mfa_setup_required` results carry `"factors"` when the
  server sends them; the stored session keeps its `session_id`. `start_password_reset` now returns
  `{"status" => ...}` only. `handle_redirect` errors read "The sign-in did not finish (...)." and
  are not retryable for `access_denied` and `email_not_verified`.
- Management: `users.batch`, `users.passkeys`, `users.delete_passkey`, `invitations` (`create`,
  `bulk`, `list`, `get`, `revoke`, `resend`) and `providers` (`list`, `get`, `update`).
  Applications carry `token_alg`.
- **Labels are a String or an Array of Strings.** Documented for the `labels` of users,
  invitations and token claims and for the `labels:` argument of `users.create`,
  `invitations.create` and `invitations.bulk`; the server sends an Array for a label group
  with `selection: multiple`. No code change: the Hashes were always passed through as
  received. New tests cover both shapes.

## 0.9.0 — 2026-12-04

Covers JS SDK 0.7.0–0.9.0 (this gem skipped 0.7.0 and 0.8.0).

- Two-factor: `setup_totp` (`{"secret", "otpauth_url"}`), `enable_totp(code:)`
  (`{"recovery_codes", "user"}`) and `disable_totp(code:)` for the signed-in user. Sign-in can
  return `mfa_setup_required` (application policy "required"); `setup_totp(mfa_token:)` and
  `enable_totp(code:, mfa_token:)` then finish the sign-in and store the session.
  `recovery_codes` is empty when the application turned them off.
- Google: new `handle_redirect(url_or_params, state:)` reads the return parameters and signs in,
  or returns `country_required` / `profile_required` (with `fields` and `country`, nil when
  unknown); raises on `fox_error` and on a different `state` (`invalid_state`).
  `complete_google_sign_up(ticket:, country: nil, profile: nil)`: `country` is optional when the
  redirect carried one; a malformed profile phone raises `invalid_field` before sending.
- `check_ip`: the visitor's IP country and whether the application allows sign-up and sign-in
  from there (`{"country", "sign_up_allowed", "sign_in_allowed", "ip_check"}`). The server
  refuses with `ip_country_not_allowed` (403).
- SMS sign-in: `send_sms_code(phone:)` (normalises the number, `invalid_field` when malformed,
  sends to the region of the user with that number) and `sign_in_with_sms(phone:, code:)`.

## 0.6.0 — 2026-12-04

This gem skipped 0.5.0; its profile calls ship here.

- Multi-region: users are stored in their country's region. `sign_up` sends to the region of
  `country` (and retries once at the host a `wrong_region` answer names); `sign_in`, email codes
  and password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile calls go
  to the session's region; `exchange_google_code(code:, region:)` exchanges at `fox_region`.
  New `region_for_country(country)` and the `region_hosts:` option. `get_app_config` is cached.
- `FoxLogin.valid_email?`, `FoxLogin.valid_phone?`, `FoxLogin.normalize_phone`,
  `FoxLogin.valid_username?` (international phone numbers with the country code) and
  `check_availability(field:, value:)` for usernames and phone numbers. `sign_up` rejects a
  malformed email (`invalid_email`) or phone (`invalid_field`) before sending.
- `get_profile` and `update_profile(name:, profile:)`: the signed-in user reads and changes
  their own details (only fields the application marks "user can edit").

## 0.4.0 — 2026-12-03

- Google sign-in: `google_sign_in_url(redirect_uri:, state:, country:)`,
  `exchange_google_code(code:)` (the `fox_code` on the redirect URI; returns `signed_in` or
  `mfa_required`) and `complete_google_sign_up(ticket:, country:)` for a new user whose country
  is needed. Works the same with Fox Login's Google app and with an application's own Google app.
- `get_app_config` returns the application's sign-in methods, providers and user fields;
  `sign_up` takes `profile:` with the values of those fields. The user hash's `"profile"` holds
  them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLogin::Error`; `details["field"]` names the field.

## 0.3.1 — 2026-12-02

- `FoxLogin::Admin` accepts per-application secret keys (`sk_live_…`) as well as organization
  API keys (`fk_live_…`). Other keys raise `FoxLogin::Error` with code `invalid_api_key`. New
  `secret_key:` keyword, same as `api_key:`.
- Fix: `FoxLogin::Error#message` returns the plain message. It used to recurse through `#to_s`
  and raise `SystemStackError`.

## 0.3.0 — 2026-12-02

- **Breaking:** `#sign_in`, `#verify_sign_up`, `#sign_in_with_code` and
  `#confirm_password_reset` now return `{"status" => "signed_in", "user" => user}` or
  `{"status" => "mfa_required", "mfa_token" => token}` instead of a user hash directly.
- Two-factor authentication: on `mfa_required` nothing is stored; call
  `#verify_mfa(mfa_token:, code:)` (`POST /v1/client/sign_in/mfa`) to finish the sign-in and
  store the session.
- Passwordless sign-in: `#send_sign_in_code(email:)` and `#sign_in_with_code(email:, code:)`.
- Password reset: `#start_password_reset(email:)` and
  `#confirm_password_reset(email:, code:, password:)`.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin::Client` (`Mutex`-based single-flight refresh) — sign-up with email
  code, sign-in, rotating sessions, `#get_token`, `#on_change`.
- `FoxLogin.verify_token` — EdDSA (Ed25519) only via the `jwt` + `jwt-eddsa` + `ed25519` gems,
  JWKS cache, injectable keys.
- `FoxLogin::Admin` — `applications` and `users` management API.
