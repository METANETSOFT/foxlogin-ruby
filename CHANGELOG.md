# Changelog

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
