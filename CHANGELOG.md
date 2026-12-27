# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] - 2026-12-27

### Changed
- Supports laravel-rust 0.7.0 (`=0.7.0`). No API changes; nothing else was forced.

### Upgrading
- Use `laravel-socialite-apple = "0.5"` on laravel-rust 0.5.

## [0.5.0] - 2026-12-23

### Changed
- Supports laravel-rust 0.5.0 (`=0.5.0`). No API changes; nothing else was forced. 0.5.0's breaking changes (job dispatch returning an `Option`, `retry_on_lost_connection` removed, new `App` fields) don't touch the crate, which writes nothing to a database.

### Upgrading
- Use `laravel-socialite-apple = "0.4"` on laravel-rust 0.4.

## [0.4.0] - 2026-12-20

### Changed
- Supports laravel-rust 0.4.0 (`=0.4.0`). No API changes; nothing else was forced.

### Upgrading
- Use `laravel-socialite-apple = "0.3"` on laravel-rust 0.3.
- Remember-me cookies from laravel-rust 0.3 have no expiry date, so users remembered with `auth.login(&user).remember(true)` sign in again once their sessions expire.

## [0.3.0] - 2026-12-18

Released on 2026-12-18.

### Added
- `native_user` signs in an iOS app from the identity token and authorization code; set the bundle ID with the new `APPLE_BUNDLE_ID` variable.
- `exchange_web_code` exchanges a web authorization code later, outside the callback.
- `revoke` revokes a token, with `AppleClient` and `RevocationToken`.
- Added the packages.atomesh.io page as the crate's homepage on crates.io.

### Changed
- Calls to Apple time out after 10 seconds and follow no redirects or retries; the JWK checks are stricter. Apple's error code is kept in errors, but no other response text or user identifiers are logged.

### Upgrading
- Errors for Apple failures now carry only Apple's error code. `redirect` and `callback` are unchanged.

Thanks to @x-dragos (Dragos Burciu) for the native sign-in, exchange and revocation work (#1).

## [0.2.1] - 2026-12-10

### Changed
- Reorganized the source into folders and rewrote the README; no API changes.

## [0.2.0] - 2026-12-09

### Changed
- Requires `laravel-rust` 0.3.0. Stay on 0.1.x for `laravel-rust` 0.2. The crate's code and API
  are unchanged.

## [0.1.0] - 2026-12-08

First release: Sign in with Apple for `laravel-rust` 0.2.0.

[Unreleased]: https://github.com/riseno/laravel-socialite-apple/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/riseno/laravel-socialite-apple/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/riseno/laravel-socialite-apple/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/riseno/laravel-socialite-apple/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/riseno/laravel-socialite-apple/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/riseno/laravel-socialite-apple/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/riseno/laravel-socialite-apple/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/riseno/laravel-socialite-apple/releases/tag/v0.1.0
