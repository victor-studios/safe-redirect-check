# safe-redirect-check

[![CI](https://github.com/victor-studios/safe-redirect-check/actions/workflows/ci.yml/badge.svg)](https://github.com/victor-studios/safe-redirect-check/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@victor-studios/safe-redirect-check)](https://www.npmjs.com/package/@victor-studios/safe-redirect-check)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/victor-studios/safe-redirect-check/badge)](https://scorecard.dev/viewer/?uri=github.com/victor-studios/safe-redirect-check)

Two tools for code that fetches URLs it did not write: AI agents and MCP servers with a fetch tool, link previews, webhook senders and crawlers.

1. **An SSRF-safe `fetch`** that refuses to reach private, loopback, link-local or otherwise non-public addresses, at the first request and at every redirect hop. The check runs on the DNS answers the socket actually connects to, so a hostname cannot resolve to something else between the check and the connection.
2. **A redirect-chain auditor** that follows a link hop by hop and tells you what happened: where it ended, how many redirects, which hops were affiliate networks, which carried tracking parameters, and whether it failed by timeout, DNS, SSRF block, rate limit or HTTP error.

Built on [undici](https://github.com/nodejs/undici). Node 20.18.1 or newer. TypeScript types included.

## Install

```sh
npm install @victor-studios/safe-redirect-check
```

## Quick start: fetch a user-supplied URL

```ts
import { safeFetch, SsrfError } from "@victor-studios/safe-redirect-check/fetch";

try {
  const response = await safeFetch(userSuppliedUrl);
  console.log(response.status, await response.text());
} catch (error) {
  if (error instanceof SsrfError) {
    // error.code: "NON_PUBLIC_ADDRESS", "PROTOCOL_NOT_ALLOWED", "PORT_NOT_ALLOWED", ...
    console.warn(`refused: ${error.code} ${error.url}`);
  } else {
    throw error; // ordinary network error
  }
}
```

With the defaults, all of these are refused (so are IPv4 addresses written in decimal, octal or hex shorthand):

```ts
await safeFetch("http://169.254.169.254/latest/meta-data/"); // cloud metadata
await safeFetch("http://localhost/admin");                   // resolves to loopback
await safeFetch("http://[::ffff:10.0.0.1]/");                // IPv4-mapped IPv6
await safeFetch("https://example.com:8443/");                // port not 80 or 443
await safeFetch("file:///etc/passwd");                       // not http(s)
await safeFetch("https://public.example/r");                 // ...if it redirects to any of the above
```

## Quick start: audit a redirect chain

```ts
import { auditRedirects } from "@victor-studios/safe-redirect-check/audit";

const audit = await auditRedirects("https://go.network.example/click?id=123", {
  expectedDomains: ["shop.example"],
  affiliateHosts: ["network.example"],
});

console.log(audit.result);   // "ok"
console.log(audit.redirects); // 2
for (const hop of audit.hops) {
  console.log(hop.status, hop.url, hop.affiliateHost ?? "", hop.trackingParams.join(","));
}
// 302 https://go.network.example/click?id=123  network.example
// 301 https://shop.example/sale?utm_source=partner               utm_source
// 200 https://www.shop.example/sale?utm_source=partner           utm_source

if (audit.landing?.lostDeepLink) {
  console.warn("went through an affiliate network but landed on the bare homepage with no tracking");
}
```

`auditRedirects` never throws for network or HTTP problems; they are results:

| `result` | Meaning |
| --- | --- |
| `ok` | Final response was 2xx (or a 3xx without `Location`), on `expectedDomains` if you gave any. |
| `off_target` | The chain ended fine, but not on one of `expectedDomains`. |
| `blocked` | A hop was refused by the SSRF policy: private address, port, scheme, credentials. |
| `dns_error` | A host did not resolve. |
| `timeout` | A hop did not answer within `timeoutMs`. |
| `rate_limited` | HTTP 429, or a 403 carrying a known bot-protection header. |
| `http_error` | Connection failure, unparseable redirect, or a final status outside 200–399. |
| `redirect_loop`, `too_many_redirects` | As named. |
| `invalid_url` | The starting URL could not be parsed. |

Each `Hop` has `url`, `host`, `status`, `location`, `affiliateHost`, `trackingParams` and `downgrade` (https → http).

## A real example: nightly link check

```ts
import { auditRedirects } from "@victor-studios/safe-redirect-check";

const links = [
  { id: 1, url: "https://go.network.example/click?id=123", domains: ["shop.example"] },
  { id: 2, url: "https://other-shop.example/spring-sale", domains: ["other-shop.example"] },
];

for (const link of links) {
  const audit = await auditRedirects(link.url, { expectedDomains: link.domains, timeoutMs: 6000 });
  if (audit.result === "rate_limited" || audit.result === "timeout") continue; // try again tomorrow
  if (audit.result !== "ok" || audit.landing?.lostDeepLink) {
    console.log(`link ${link.id}: ${audit.result} ${audit.detail ?? "lost deep link"} (${audit.finalUrl})`);
  }
}
```

## API

### `@victor-studios/safe-redirect-check/fetch`

| Export | What it does |
| --- | --- |
| `safeFetch(url, init?)` | Fetch with the default policy and a shared connection pool. |
| `createSafeFetch(options?)` | Your own instance: `{ fetch, fetchHop, validateUrl, agent, close }`. |
| `createSafeAgent(policy?)` | Just the guarded undici `Agent`, to pass as `dispatcher` to undici's `fetch` or `request`. |
| `isPublicAddress(ip, rules?)` | `true` if an IP literal is on the public internet. |
| `addressList(entries)` | Build a `BlockList` from addresses and CIDR ranges. |
| `SsrfError` | Thrown on refusal. Has `code` and a credential-free `url`. |

Options for `createSafeFetch` (the policy part also applies to `createSafeAgent` and `auditRedirects`):

| Option | Default | Meaning |
| --- | --- | --- |
| `protocols` | `["http:", "https:"]` | Allowed URL schemes. |
| `allowedPorts` | `[80, 443]` | Allowed ports, or `"any"`. |
| `allowCredentials` | `false` | Allow `user:pass@host` URLs. |
| `allowAddresses` | `[]` | Addresses/CIDRs to treat as public, e.g. one internal service. |
| `blockAddresses` | `[]` | Extra addresses/CIDRs to refuse. Wins over `allowAddresses`. |
| `blockHosts` | `[]` | Hostnames to refuse before any lookup (subdomains too). |
| `lookup` | `dns.lookup` | Custom resolver. Its answers are still checked. |
| `maxRedirects` | `5` | Redirects followed by `fetch`. |
| `timeoutMs` | `10000` | Per-hop time limit until response headers. `0` disables. |
| `maxResponseBytes` | none | Largest body to accept, in bytes. A larger `Content-Length` is refused at once; otherwise reading past the limit errors the body stream. Both fail with `SsrfError` code `RESPONSE_TOO_LARGE`. Counted after content decoding. Applies to `fetch` and `fetchHop`. |

`init` is undici's `RequestInit` without `dispatcher`. `redirect: "manual"` and `"error"` work as in the standard.

When following redirects, `fetch` behaves like the fetch standard: a 303 (and a 301/302 after `POST`) becomes a `GET` without a body, and `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when the redirect goes to another origin.

### `@victor-studios/safe-redirect-check/audit`

`auditRedirects(url, options?) → Promise<RedirectAudit>`

| Option | Default | Meaning |
| --- | --- | --- |
| `expectedDomains` | none | Domains the chain should end on (subdomains match). |
| `affiliateHosts` | `DEFAULT_AFFILIATE_HOSTS` | Domains to label as affiliate hops. |
| `trackingParams` | `DEFAULT_TRACKING_PARAM_PATTERN` | A `RegExp` or a list of parameter names. |
| `maxRedirects` | `8` | |
| `timeoutMs` | `6000` | Per hop. |
| `method` | `"GET"` | Or `"HEAD"`. Only headers are read either way. |
| `userAgent` | `safe-redirect-check/0.1 (+repo URL)` | Sent on every hop. |
| `headers` | `{}` | Extra request headers. |
| `fetchHop` | guarded transport | Replace the function that performs one request. |
| `onHop` | none | `(hop, index) => void`, called once per hop in order, when its `status` and `location` are known (or after it failed, with `status: null`). For progress output. Gets a copy of the hop; anything it throws is ignored. |
| `signal` | none | Aborting it makes the call reject. |
| policy options | as above | `allowedPorts`, `allowAddresses`, `lookup`, ... |

### Using the agent directly

`createSafeAgent(policy?)` returns the undici `Agent` with the DNS guard. Pass it as `dispatcher`:

```ts
import { request } from "undici";
import { createSafeAgent } from "@victor-studios/safe-redirect-check/fetch";

const agent = createSafeAgent();
const { statusCode, body } = await request(url, { dispatcher: agent });
```

What the tests in `test/fetch.test.ts` show:

- **undici `fetch` and `request`** (the installed undici): supported. A private destination, by name or as an IP literal, fails with an error whose code (for `request`) or `cause.code` (for `fetch`) is `NON_PUBLIC_ADDRESS`, and nothing is sent to it.
- **Node's global `fetch`**: on Node 20, 22 and 24 in CI the agent works as its `dispatcher` and refuses private destinations, including redirect hops (`cause.code` is `NON_PUBLIC_ADDRESS`). But the global `fetch` runs on the undici bundled with Node, not the one this package installs, so this depends on the two versions staying compatible, and TypeScript needs a cast (`as unknown as RequestInit`). Prefer `createSafeFetch` if you need it to keep working across Node upgrades.

The agent on its own checks addresses only. The URL policy (`protocols`, `allowedPorts`, `allowCredentials`, `blockHosts`) and `maxRedirects` are applied by `createSafeFetch`, not by the agent, so with the agent alone a redirect can still go to another port or scheme as long as the address is public. Use `createSafeFetch` to get both.

`DEFAULT_AFFILIATE_HOSTS` is a short generic list of well-known network redirect domains. It is a starting point, not a registry: pass your own list for the networks you work with.

## In an AI agent or MCP server

A fetch tool takes its URL from the model, and the model takes it from whatever text it read. Treat that URL like any other untrusted input: give the tool a `createSafeFetch` instance, so the model cannot reach your cloud metadata endpoint, localhost or the internal network, directly or through a redirect.

```ts
import { createSafeFetch, SsrfError } from "@victor-studios/safe-redirect-check/fetch";

const { fetch } = createSafeFetch({ maxRedirects: 5, timeoutMs: 10_000, maxResponseBytes: 2_000_000 });

// The handler of a "fetch_url" tool. Refusals go back to the model as a plain result.
export async function fetchUrl({ url }: { url: string }) {
  try {
    const response = await fetch(url);
    return { status: response.status, text: await response.text() };
  } catch (error) {
    if (error instanceof SsrfError) return { error: `Refused: ${error.code}` };
    throw error;
  }
}
```

## How the SSRF protection works

1. **URL policy, before anything else.** Scheme, port, credentials and blocked hostnames are checked. If the host is an IP literal it is checked here, because the operating system never does a DNS lookup for a literal. By then the WHATWG URL parser has already rewritten decimal, hex and octal IPv4 forms in dotted notation.
2. **DNS guard, at connection time.** The undici `Agent` is given a custom `lookup`. It resolves the name, refuses the connection unless *every* answer is public, and passes the checked answers to the socket. There is no second lookup, so DNS rebinding between "check" and "use" has nothing to exploit. The same guard refuses an IP-literal host, so an agent from `createSafeAgent` is safe on its own, without the URL policy in front of it.
3. **Every redirect is a new request.** Redirects are followed by hand; each `Location` goes through steps 1 and 2 again.

What counts as public: for IPv4, everything outside the private, loopback, link-local, CGNAT, documentation, benchmarking, multicast and reserved ranges. For IPv6 the rule is an allow-list: only global unicast `2000::/3`, minus documentation, Teredo/IETF and 6to4 ranges. IPv4-mapped (`::ffff:a.b.c.d`), NAT64, unique-local and link-local addresses are therefore all refused.

## Limits you should know about

- **It protects the connection, not the response.** There is no content-type check. Set `maxResponseBytes` to cap the body size.
- **A proxy changes everything.** If you route requests through an HTTP proxy, the guarded socket connects to the proxy and the proxy decides the destination. This library does not read `HTTP_PROXY`.
- **HTTP(S) only.** It does not make other clients (database drivers, `git`, headless browsers) safe.
- **"Public" is not "harmless".** A public address can still be your own internet-facing admin panel. Use `blockHosts` and `blockAddresses` for those.
- **Replacing `fetchHop` in the auditor** removes the DNS guard for that call; the URL policy still applies.
- **The auditor does not run JavaScript** or follow `<meta refresh>` redirects. It sees HTTP redirects only.
- **Be polite.** The default User-Agent says what this is. If you change it to a browser string, you are responsible for respecting the target site's terms and robots rules.

## How it compares

SSRF protection:

- **[request-filtering-agent](https://github.com/azu/request-filtering-agent)** is an `http.Agent`/`https.Agent` that checks the address a request connects to after DNS lookup. It is the mature choice if you use axios, node-fetch or another `http.Agent`-based client, and it has more configuration around allowed addresses. Its README notes that Node's built-in `fetch` does not accept an `http.Agent`; this package covers that case by building on an undici `Agent`.
- **[ssrf-req-filter](https://github.com/y-mehta/ssrf-req-filter)** is likewise an agent for axios and node-fetch, smaller in scope.

Neither includes the fetch loop itself. Here the redirect following, per-hop URL policy (scheme, port, credentials, IP literals) and header stripping are part of the package, at the cost of depending on undici.

Link checking:

- **[linkinator](https://github.com/JustinBeckwith/linkinator)** and **[broken-link-checker](https://github.com/stevenvachon/broken-link-checker)** crawl pages and sites to find broken links, and **[lychee](https://github.com/lycheeverse/lychee)** does the same very fast in Rust, with flags to exclude private addresses. If you want to scan a website or a docs folder, use one of them; this package does not crawl or parse HTML.

`auditRedirects` is for a different job: you already have a list of outbound URLs (often user- or partner-supplied), and for each one you want the redirect chain itself as data, classified, and fetched without the checker being usable as an SSRF probe.

## Related

[safe-fetch-mcp](https://github.com/victor-studios/safe-fetch-mcp) (an MCP fetch server built on this package); [affiliate-stand-down](https://github.com/victor-studios/affiliate-stand-down) (detect affiliate referrals in a browser extension).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Licence

[Apache-2.0](LICENSE) © Victor Studios

Built by [Victor Studios](https://github.com/victor-studios). Documentation: [victor-studios.github.io/open-source](https://victor-studios.github.io/open-source/packages/safe-redirect-check).
