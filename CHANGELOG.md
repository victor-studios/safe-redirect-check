# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- `auditRedirects`: a `timeoutMs` above 10 000 with the default policy was cut to 10 seconds. The whole time is now allowed.
- `maxResponseBytes`: a `HEAD` response was refused when its `Content-Length` was over the limit, although it has no body.
- `maxResponseBytes`: a response with a status outside 200-599, such as 999, made `fetch` throw a `RangeError`. It is now returned with its status.

## [0.2.2] - 2026-12-16

### Changed

- README: the decimal-IPv4 example is described in words instead of shown as a URL. npm's publish checks refused the README with that URL in it, so 0.2.1 was never published; this is the first version on npm.

## [0.2.1] - 2026-12-16

### Changed

- The npm package name is now `@victor-studios/safe-redirect-check`. npm refused the unscoped name `safe-redirect-check`, so 0.2.0 was never published; this is the first version on npm.

## [0.2.0] - 2026-12-16

### Changed

- Installing from GitHub (`npm install github:victor-studios/safe-redirect-check`) now builds the package through a `prepare` script, so the install is no longer empty.
- The npm package name is now `safe-redirect-check` instead of `@victor-studios/safe-redirect-check`. Nothing has been published under either name yet.
- Release workflow that publishes to npm with trusted publishing (OIDC) and provenance. See RELEASING.md.

### Added

- `maxResponseBytes` option for `createSafeFetch`. Bodies over the limit fail with the new `SsrfError` code `RESPONSE_TOO_LARGE`.
- `onHop` option for `auditRedirects`, called once per hop for progress reporting.
- Tests and a README section for using `createSafeAgent` with `undici.request` and with Node's global `fetch`.

### Fixed

- `createSafeAgent` (and the agent inside `createSafeFetch`) now refuses IP-literal hosts such as `http://127.0.0.1/`. Before, only names were checked at connection time, so an agent used on its own with undici's `fetch` could reach private literals.
- `timeoutMs` now ends when response headers arrive, as documented. Before, the timer kept running and could abort a body that was still being read.
- `auditRedirects`: an empty `expectedDomains` list now means "no expectation" instead of marking every chain `off_target`.

## [0.1.0] - 2026-12-15

### Added

- `safeFetch`, `createSafeFetch` and `createSafeAgent`: an undici-based fetch that checks the URL policy and every DNS answer at each redirect hop.
- `isPublicAddress`, `addressList` and `SsrfError`.
- `auditRedirects`: follows a redirect chain hop by hop and classifies the outcome, with affiliate-host and tracking-parameter labels.
- Entry points `@victor-studios/safe-redirect-check`, `/fetch` and `/audit`.
