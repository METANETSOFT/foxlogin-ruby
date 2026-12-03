# Changelog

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
