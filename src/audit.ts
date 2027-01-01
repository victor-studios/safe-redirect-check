import { errorCode, SsrfError } from "./errors.js";
import { createSafeFetch, DEFAULT_TIMEOUT_MS, defaultSafeFetch, type SafeFetch } from "./fetch.js";
import { type CompiledPolicy, compilePolicy, redactUrl, type SsrfPolicy, validateUrl } from "./policy.js";

export type { SsrfPolicy } from "./policy.js";

/**
 * How the chain ended.
 * - `ok`: a final 2xx/3xx-without-Location response (and on `expectedDomains`, if given)
 * - `invalid_url`: the starting URL could not be parsed
 * - `blocked`: a hop was refused by the SSRF policy (private address, port, scheme, credentials)
 * - `dns_error`: a host did not resolve
 * - `timeout`: a hop did not answer in time
 * - `rate_limited`: HTTP 429, or a 403 from a known bot-protection layer
 * - `http_error`: connection failure, or a final status outside 200-399
 * - `redirect_loop` / `too_many_redirects`
 * - `off_target`: the chain ended fine, but not on one of `expectedDomains`
 */
export type AuditResult =
  | "ok"
  | "invalid_url"
  | "blocked"
  | "dns_error"
  | "timeout"
  | "rate_limited"
  | "http_error"
  | "redirect_loop"
  | "too_many_redirects"
  | "off_target";

/** One request in the chain. */
export interface Hop {
  /** The URL requested (fragment removed). */
  url: string;
  /** Lowercase hostname without a leading "www.". */
  host: string;
  /** HTTP status, or null if no response arrived. */
  status: number | null;
  /** The raw Location header, if the response had one. */
  location: string | null;
  /** The affiliate-network domain this host matched, or null. */
  affiliateHost: string | null;
  /** Names of query parameters on this URL that look like tracking parameters. */
  trackingParams: string[];
  /** True when this hop was reached by a redirect from https to http. */
  downgrade: boolean;
}

export interface RedirectAudit {
  result: AuditResult;
  /** A short human-readable reason, or null for `ok`. */
  detail: string | null;
  /** Status of the last response received, or null. */
  status: number | null;
  /** The last URL that answered, or the URL that failed. Null only for `invalid_url`. */
  finalUrl: string | null;
  /** Number of redirects followed. */
  redirects: number;
  /** Every request made, in order. */
  hops: Hop[];
  /** True when any hop outside `expectedDomains` was on an affiliate-network domain. */
  passedAffiliate: boolean;
  /** Facts about where the chain ended. Null unless a final response arrived. */
  landing: {
    /** Whether the final host is one of `expectedDomains`. Null when none were given. */
    onExpectedDomain: boolean | null;
    /** True when the final URL is the bare homepage ("/") of an expected domain. */
    bareHomepage: boolean;
    /** Tracking parameter names on the final URL. */
    trackingParams: string[];
    /**
     * True when the chain went through an affiliate network but landed on the
     * bare homepage with no tracking parameter: the deep link, and possibly
     * the attribution, was lost on the way.
     */
    lostDeepLink: boolean;
  } | null;
}

/** The single-hop fetch the auditor needs. Global `fetch` and undici's `fetch` both fit. */
export type HopFetch = (
  url: string,
  init: {
    method: "GET" | "HEAD";
    redirect: "manual";
    signal: AbortSignal;
    headers: Record<string, string>;
  },
) => Promise<{
  status: number;
  headers: { get(name: string): string | null };
  body?: { cancel(): Promise<void> } | null;
}>;

/**
 * A short generic list of affiliate-network redirect domains. It is a starting
 * point, not a registry: pass your own list with `affiliateHosts`.
 */
export const DEFAULT_AFFILIATE_HOSTS: readonly string[] = [
  "anrdoezrs.net",
  "dpbolvw.net",
  "jdoqocy.com",
  "kqzyfj.com",
  "tkqlhce.com",
  "linksynergy.com",
  "awin1.com",
  "shareasale.com",
  "sjv.io",
  "pxf.io",
  "prf.hn",
  "skimresources.com",
  "viglink.com",
];

/** Query parameter names that count as tracking by default. */
export const DEFAULT_TRACKING_PARAM_PATTERN: RegExp =
  /^(utm_.+|gclid|fbclid|msclkid|aff|affid|aff_id|aff_sub\d*|affiliate|affiliate_id|click_?id|ref|referrer|tag|irclickid|cjevent|awc|sscid)$/i;

/** Sent by default. Honest about being a bot; override with `userAgent` if a target needs a browser string. */
export const DEFAULT_USER_AGENT =
  "safe-redirect-check/0.1 (+https://github.com/victor-studios/safe-redirect-check)";

export interface AuditOptions extends SsrfPolicy {
  /** Redirects to follow before giving up. Default 8. */
  maxRedirects?: number;
  /** Time allowed per hop, in milliseconds. Default 6000. */
  timeoutMs?: number;
  /** Request method. Default "GET": many servers answer HEAD differently. Only headers are read either way. */
  method?: "GET" | "HEAD";
  /** User-Agent header. Default {@link DEFAULT_USER_AGENT}. */
  userAgent?: string;
  /** Extra request headers. */
  headers?: Record<string, string>;
  /** Affiliate-network domains (subdomains match). Default {@link DEFAULT_AFFILIATE_HOSTS}. */
  affiliateHosts?: readonly string[];
  /** Which query parameter names count as tracking. Default {@link DEFAULT_TRACKING_PARAM_PATTERN}. */
  trackingParams?: RegExp | readonly string[];
  /**
   * Domains the chain is supposed to end on (subdomains match). When given, a
   * chain that ends elsewhere is `off_target`.
   */
  expectedDomains?: readonly string[];
  /**
   * The function that performs one request. Defaults to the SSRF-safe
   * transport built from the policy options above. If you replace it, DNS-level
   * protection is your job; the URL policy (scheme, port, credentials, IP
   * literals) is still applied to every hop.
   */
  fetchHop?: HopFetch;
  /**
   * Called once per hop, in order, as soon as the hop's `status` and `location`
   * are known, or after the request failed (then `status` is null). Useful for
   * progress output on long chains. It receives a copy of the hop. An exception
   * thrown here is ignored and does not change the audit result.
   */
  onHop?: (hop: Hop, index: number) => void;
  /** Aborts the whole audit. Unlike a per-hop timeout, this makes `auditRedirects` reject. */
  signal?: AbortSignal;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function normalizeHost(input: string): string | null {
  try {
    const host = new URL(input.includes("://") ? input : `https://${input}`).hostname
      .toLowerCase()
      .replace(/\.$/, "");
    if (!host) return null;
    return host.startsWith("www.") ? host.slice(4) : host;
  } catch {
    return null;
  }
}

function onDomain(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`);
}

function normalizeList(list: readonly string[]): string[] {
  return list.map(normalizeHost).filter((h): h is string => h !== null);
}

function classifyFailure(error: unknown, timedOut: boolean): { result: AuditResult; detail: string } {
  if (error instanceof SsrfError) return { result: "blocked", detail: error.message };
  const code = errorCode(error);
  const name = (error as { name?: string } | null)?.name;
  if (
    timedOut ||
    name === "TimeoutError" ||
    code === "UND_ERR_CONNECT_TIMEOUT" ||
    code === "UND_ERR_HEADERS_TIMEOUT" ||
    code === "ETIMEDOUT"
  ) {
    return { result: "timeout", detail: "Request timed out" };
  }
  if (code === "NON_PUBLIC_ADDRESS")
    return { result: "blocked", detail: "Host resolves to a non-public address" };
  if (code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "EAI_FAIL" || code === "ENODATA") {
    return { result: "dns_error", detail: "DNS lookup failed" };
  }
  return { result: "http_error", detail: code ? `Connection failed (${code})` : "Connection failed" };
}

/** Headers set by common bot-protection layers when they challenge or block a request. */
function isBotChallenge(headers: { get(name: string): string | null }): boolean {
  return (
    headers.get("cf-mitigated") === "challenge" ||
    headers.get("x-sucuri-block") !== null ||
    headers.get("x-datadome") !== null ||
    headers.get("x-amzn-waf-action") !== null
  );
}

/**
 * Follow a URL's redirect chain one hop at a time and report what happened.
 * Never throws for network or HTTP problems; those are results. It rejects
 * only when `options.signal` aborts, or for invalid options.
 */
export async function auditRedirects(url: string, options: AuditOptions = {}): Promise<RedirectAudit> {
  const maxRedirects = options.maxRedirects ?? 8;
  const timeoutMs = options.timeoutMs ?? 6_000;
  if (!Number.isInteger(maxRedirects) || maxRedirects < 0) {
    throw new RangeError("maxRedirects must be a non-negative integer");
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new RangeError("timeoutMs must be a positive number");

  const policy = compilePolicy(options);
  const usesDefaultPolicy =
    options.protocols === undefined &&
    options.allowedPorts === undefined &&
    options.allowCredentials === undefined &&
    options.allowAddresses === undefined &&
    options.blockAddresses === undefined &&
    options.blockHosts === undefined &&
    options.lookup === undefined;
  // With custom policy options and no transport of your own, the audit gets a
  // private guarded transport that enforces the same policy, closed when it ends.
  // So does one that allows more time per hop than the shared transport does.
  const sharedFits = usesDefaultPolicy && timeoutMs <= DEFAULT_TIMEOUT_MS;
  const own = !options.fetchHop && !sharedFits ? createSafeFetch(options) : null;
  const transport = own ?? (options.fetchHop ? null : defaultSafeFetch());
  const fetchHop: HopFetch =
    options.fetchHop ?? ((hopUrl, init) => (transport as SafeFetch).fetchHop(hopUrl, init));
  try {
    return await run(url, options, policy, fetchHop, maxRedirects, timeoutMs);
  } finally {
    await own?.close().catch(() => {});
  }
}

async function run(
  url: string,
  options: AuditOptions,
  policy: CompiledPolicy,
  fetchHop: HopFetch,
  maxRedirects: number,
  timeoutMs: number,
): Promise<RedirectAudit> {
  const affiliateHosts = normalizeList(options.affiliateHosts ?? DEFAULT_AFFILIATE_HOSTS);
  const expected = options.expectedDomains?.length ? normalizeList(options.expectedDomains) : null;
  const tracking = options.trackingParams ?? DEFAULT_TRACKING_PARAM_PATTERN;
  const trackingNames = tracking instanceof RegExp ? null : new Set(tracking.map((n) => n.toLowerCase()));
  const isTracking = (name: string): boolean => {
    if (trackingNames) return trackingNames.has(name.toLowerCase());
    const pattern = tracking as RegExp;
    pattern.lastIndex = 0;
    return pattern.test(name);
  };
  const trackingOn = (u: URL): string[] => [
    ...new Set(
      [...u.searchParams].filter(([name, value]) => value && isTracking(name)).map(([name]) => name),
    ),
  ];
  const isExpected = (host: string): boolean => expected?.some((d) => onDomain(host, d)) ?? false;

  const hops: Hop[] = [];
  let redirects = 0;
  let passedAffiliate = false;
  let lastStatus: number | null = null;
  let lastUrl: string | null = null;
  const finish = (
    result: AuditResult,
    detail: string | null,
    extra: Partial<RedirectAudit> = {},
  ): RedirectAudit => ({
    result,
    detail,
    status: lastStatus,
    finalUrl: lastUrl,
    redirects,
    hops,
    passedAffiliate,
    landing: null,
    ...extra,
  });

  let current: URL;
  try {
    current = validateUrl(url, policy);
  } catch (error) {
    if (error instanceof SsrfError && error.code === "INVALID_URL")
      return finish("invalid_url", error.message);
    if (error instanceof SsrfError) return finish("blocked", error.message, { finalUrl: error.url });
    throw error;
  }
  current.hash = "";

  const headers = { ...options.headers, "User-Agent": options.userAgent ?? DEFAULT_USER_AGENT };
  const visited = new Set<string>();
  let downgrade = false;

  for (;;) {
    const host = normalizeHost(current.href) ?? current.hostname;
    const affiliateHost = isExpected(host) ? null : (affiliateHosts.find((d) => onDomain(host, d)) ?? null);
    if (affiliateHost) passedAffiliate = true;
    const hop: Hop = {
      url: redactUrl(current),
      host,
      status: null,
      location: null,
      affiliateHost,
      trackingParams: trackingOn(current),
      downgrade,
    };
    const index = hops.push(hop) - 1;
    const report = (): void => {
      try {
        // A copy, so that the callback cannot edit the hop in the result.
        options.onHop?.({ ...hop, trackingParams: [...hop.trackingParams] }, index);
      } catch {
        // A progress callback must not change the audit.
      }
    };

    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
    let response: Awaited<ReturnType<HopFetch>>;
    try {
      response = await fetchHop(current.href, {
        method: options.method ?? "GET",
        redirect: "manual",
        signal,
        headers,
      });
    } catch (error) {
      // A caller-level abort is not a property of the link; let the caller see it.
      options.signal?.throwIfAborted();
      report();
      const { result, detail } = classifyFailure(error, timeout.aborted);
      return finish(result, detail, { status: null, finalUrl: hop.url });
    }

    visited.add(current.href);
    lastUrl = hop.url;
    lastStatus = hop.status = response.status;
    // Only headers are needed. Release the connection without buffering the body.
    void response.body?.cancel().catch(() => {});
    const location = response.headers.get("location");
    hop.location = location;
    report();

    if (REDIRECT_STATUSES.has(response.status) && location !== null) {
      if (redirects === maxRedirects)
        return finish("too_many_redirects", `More than ${maxRedirects} redirects`);
      let target: URL;
      try {
        target = validateUrl(location, policy, current);
      } catch (error) {
        if (error instanceof SsrfError && error.code === "INVALID_URL") {
          return finish("http_error", "Redirect target could not be parsed");
        }
        if (error instanceof SsrfError) return finish("blocked", `Redirect refused: ${error.message}`);
        throw error;
      }
      target.hash = "";
      if (visited.has(target.href)) return finish("redirect_loop", "The redirect chain loops");
      downgrade = current.protocol === "https:" && target.protocol === "http:";
      current = target;
      redirects += 1;
      continue;
    }

    const onExpected = expected === null ? null : isExpected(host);
    const bareHomepage = current.pathname === "/" && expected !== null && expected.includes(host);
    const landing = {
      onExpectedDomain: onExpected,
      bareHomepage,
      trackingParams: hop.trackingParams,
      lostDeepLink: passedAffiliate && bareHomepage && hop.trackingParams.length === 0,
    };

    if (response.status === 429 || (response.status === 403 && isBotChallenge(response.headers))) {
      return finish("rate_limited", "Rate limit or bot protection", { landing });
    }
    if (response.status < 200 || response.status >= 400) {
      return finish("http_error", `Unexpected HTTP status ${response.status}`, { landing });
    }
    if (onExpected === false) {
      return finish("off_target", "Final URL is outside the expected domains", { landing });
    }
    return finish("ok", null, { landing });
  }
}
