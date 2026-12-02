# Changelog

## 0.1.0 — 2026-12-02

- First release: `FoxLogin::Client` (`Mutex`-based single-flight refresh) — sign-up with email
  code, sign-in, rotating sessions, `#get_token`, `#on_change`.
- `FoxLogin.verify_token` — EdDSA (Ed25519) only via the `jwt` + `jwt-eddsa` + `ed25519` gems,
  JWKS cache, injectable keys.
- `FoxLogin::Admin` — `applications` and `users` management API.
