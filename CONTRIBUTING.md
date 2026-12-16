# Contributing

Thanks for helping. This is security code, so the bar for changes to the address rules and the redirect loop is high, and tests matter more than usual.

## Setup

```sh
git clone https://github.com/victor-studios/safe-redirect-check.git
cd safe-redirect-check
npm install
npm test
```

Before you open a pull request, run what CI runs:

```sh
npm run lint
npm run typecheck
npm test
npm run build
```

`npm run format` fixes formatting.

## Security issues

If you have found a way to make `safeFetch` or the default `auditRedirects` transport connect to a non-public address, **do not open a public issue or pull request**. Follow [SECURITY.md](SECURITY.md).

## Tests must not touch the network

No test may contact a real host or real DNS. The suite uses:

- `startServer()` in `test/helpers.ts`: an HTTP server on `127.0.0.1` with routes for redirects, loops, echoing requests, status codes and a route that never answers;
- `fakeDns(table)`: a `dns.lookup` replacement that answers from a table and fails every other name with `ENOTFOUND`;
- hostnames under `.test`, which cannot exist in public DNS;
- instances created with `allowAddresses: ["127.0.0.1/32"]` and `allowedPorts: "any"` so the guard lets the local server through.

When you test that something is refused, also assert that the server saw no request (`server.seen`) or that no lookup happened (`dns.calls`). A refusal that still connected is a bug.

## Changing the address rules

The ranges are in `src/address.ts`. For any change:

1. Cite the RFC or IANA registry entry in the pull request.
2. Add rows to both tables in `test/address.test.ts` (an address just inside and just outside the range).
3. Remember that IPv6 is an allow-list. Adding a range to "non-public" only matters inside `2000::/3`.

## Changing the default lists

- `DEFAULT_AFFILIATE_HOSTS` (in `src/audit.ts`) is deliberately short and generic. Additions need a public source showing the domain is a network's redirect domain. Do not add private, per-publisher or per-merchant tracking domains.
- `DEFAULT_TRACKING_PARAM_PATTERN`: keep it to parameters that are tracking by convention. Never put real click IDs, publisher IDs or tracking links in code, tests or docs; use `example.com`, `*.example` and `*.test` names with made-up values.

## Code style

TypeScript strict. The only runtime dependency is `undici`; please open an issue before proposing another. Add a line under "Unreleased" in `CHANGELOG.md` for user-visible changes.

By contributing you agree that your contribution is licensed under the Apache License 2.0, as described in section 5 of the [LICENSE](LICENSE). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Response times

This project is maintained by a small team. We aim to reply to every issue and pull request within 7 days, often sooner; a full review of a larger change can take longer. Small, focused pull requests with a test are the quickest to review and merge. For a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.
