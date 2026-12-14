# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-15

### Added

- `safeFetch`, `createSafeFetch` and `createSafeAgent`: an undici-based fetch that checks the URL policy and every DNS answer at each redirect hop.
- `isPublicAddress`, `addressList` and `SsrfError`.
- `auditRedirects`: follows a redirect chain hop by hop and classifies the outcome, with affiliate-host and tracking-parameter labels.
- Entry points `@victor-studios/safe-redirect-check`, `/fetch` and `/audit`.
