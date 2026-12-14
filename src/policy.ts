import type { LookupFunction } from "node:net";
import { isIP } from "node:net";
import { type AddressRules, addressList, isPublicAddress } from "./address.js";
import { SsrfError } from "./errors.js";

/** What a URL must look like, and which addresses it may resolve to. */
export interface SsrfPolicy {
  /** Allowed URL schemes. Default `["http:", "https:"]`. */
  protocols?: readonly string[];
  /**
   * Allowed ports, or "any". Default `[80, 443]`, so a user-supplied URL cannot
   * be pointed at an internal admin port on a public host.
   */
  allowedPorts?: readonly number[] | "any";
  /** Allow `user:password@host` URLs. Default false. */
  allowCredentials?: boolean;
  /** Addresses or CIDR ranges to treat as public, e.g. `["127.0.0.1/32"]` in tests. */
  allowAddresses?: readonly string[];
  /** Extra addresses or CIDR ranges to refuse. Wins over `allowAddresses`. */
  blockAddresses?: readonly string[];
  /** Hostnames to refuse before any lookup (subdomains too), e.g. `["internal.example.com"]`. */
  blockHosts?: readonly string[];
  /**
   * Replacement for `dns.lookup`, called with `{ all: true }`. Mainly for tests
   * and custom resolvers. Its answers still go through the address check.
   */
  lookup?: LookupFunction;
}

/** A policy with its lists compiled once. */
export interface CompiledPolicy {
  protocols: ReadonlySet<string>;
  allowedPorts: ReadonlySet<number> | "any";
  allowCredentials: boolean;
  blockHosts: readonly string[];
  rules: AddressRules;
  lookup: LookupFunction | undefined;
}

export function compilePolicy(policy: SsrfPolicy = {}): CompiledPolicy {
  return {
    protocols: new Set(policy.protocols ?? ["http:", "https:"]),
    allowedPorts: policy.allowedPorts === "any" ? "any" : new Set(policy.allowedPorts ?? [80, 443]),
    allowCredentials: policy.allowCredentials ?? false,
    blockHosts: (policy.blockHosts ?? []).map((h) => h.toLowerCase().replace(/\.$/, "")),
    rules: { allow: addressList(policy.allowAddresses), block: addressList(policy.blockAddresses) },
    lookup: policy.lookup,
  };
}

/** `https://host/path` without credentials, for error messages and logs. */
export function redactUrl(url: URL): string {
  if (!url.username && !url.password) return url.href;
  const copy = new URL(url.href);
  copy.username = "";
  copy.password = "";
  return copy.href;
}

/**
 * Parse and check a URL against the policy. Returns the parsed URL or throws an
 * {@link SsrfError}. An IP-literal host is checked here, because the operating
 * system never does a DNS lookup for it; a named host is checked again at
 * connection time by the lookup guard.
 */
export function validateUrl(input: string | URL, policy: CompiledPolicy, base?: URL): URL {
  let url: URL;
  try {
    url = new URL(typeof input === "string" ? input : input.href, base);
  } catch {
    throw new SsrfError("INVALID_URL", "The URL could not be parsed");
  }
  const shown = redactUrl(url);

  if (!policy.protocols.has(url.protocol)) {
    throw new SsrfError("PROTOCOL_NOT_ALLOWED", `Protocol ${url.protocol} is not allowed`, shown);
  }
  // Only http(s) URLs have a host the guards below understand.
  if (url.protocol !== "http:" && url.protocol !== "https:") return url;

  if (!policy.allowCredentials && (url.username || url.password)) {
    throw new SsrfError("CREDENTIALS_NOT_ALLOWED", "URLs with a username or password are not allowed", shown);
  }
  if (policy.allowedPorts !== "any") {
    const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
    if (!policy.allowedPorts.has(port)) {
      throw new SsrfError("PORT_NOT_ALLOWED", `Port ${port} is not allowed`, shown);
    }
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) throw new SsrfError("INVALID_URL", "The URL has no host", shown);
  if (policy.blockHosts.some((blocked) => host === blocked || host.endsWith(`.${blocked}`))) {
    throw new SsrfError("HOST_NOT_ALLOWED", `Host ${host} is not allowed`, shown);
  }

  // The WHATWG parser has already turned "2130706433", "0x7f.1" and "0177.0.0.1" into dotted IPv4.
  const literal = host.startsWith("[") ? host.slice(1, -1) : host;
  if (isIP(literal) !== 0 && !isPublicAddress(literal, policy.rules)) {
    throw new SsrfError("NON_PUBLIC_ADDRESS", `${literal} is not a public address`, shown);
  }
  return url;
}
