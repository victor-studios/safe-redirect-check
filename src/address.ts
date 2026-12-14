import { BlockList, isIP } from "node:net";

/** IPv4 ranges that are not on the public internet. */
const V4_NON_PUBLIC: readonly (readonly [string, number])[] = [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // documentation
  ["192.88.99.0", 24], // 6to4 relay anycast
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 3], // multicast, reserved, broadcast
];

/**
 * IPv6 is allow-listed: only global unicast (2000::/3) counts as public, minus
 * the special ranges inside it. Everything else (loopback, link-local, unique
 * local, IPv4-mapped, NAT64, multicast) is refused without listing each one.
 */
const V6_GLOBAL: readonly [string, number] = ["2000::", 3];
const V6_NON_PUBLIC: readonly (readonly [string, number])[] = [
  ["2001::", 23], // IETF protocol assignments, including Teredo
  ["2001:db8::", 32], // documentation
  ["2002::", 16], // 6to4
  ["3fff::", 20], // documentation
];

const nonPublic = new BlockList();
for (const [address, prefix] of V4_NON_PUBLIC) nonPublic.addSubnet(address, prefix, "ipv4");
for (const [address, prefix] of V6_NON_PUBLIC) nonPublic.addSubnet(address, prefix, "ipv6");
const globalV6 = new BlockList();
globalV6.addSubnet(V6_GLOBAL[0], V6_GLOBAL[1], "ipv6");

/** Extra allow and block lists layered over the built-in ranges. */
export interface AddressRules {
  allow?: BlockList | undefined;
  block?: BlockList | undefined;
}

/**
 * True when `address` is an IP literal on the public internet.
 * Anything that is not a valid IPv4 or IPv6 literal returns false.
 */
export function isPublicAddress(address: string, rules: AddressRules = {}): boolean {
  const ip = address.startsWith("[") && address.endsWith("]") ? address.slice(1, -1) : address;
  const version = isIP(ip);
  if (version === 0) return false;
  const family = version === 4 ? "ipv4" : "ipv6";
  try {
    if (rules.block?.check(ip, family)) return false;
    if (rules.allow?.check(ip, family)) return true;
    if (version === 4) return !nonPublic.check(ip, "ipv4");
    return globalV6.check(ip, "ipv6") && !nonPublic.check(ip, "ipv6");
  } catch {
    return false;
  }
}

/**
 * Build a BlockList from addresses and CIDR ranges such as "10.1.2.3",
 * "192.168.0.0/16" or "fd00::/8". Throws a TypeError on anything else.
 */
export function addressList(entries: readonly string[] | undefined): BlockList | undefined {
  if (!entries || entries.length === 0) return undefined;
  const list = new BlockList();
  for (const entry of entries) {
    const [address = "", prefixText, ...rest] = entry.trim().split("/");
    const version = isIP(address);
    if (version === 0 || rest.length > 0) throw new TypeError(`Not an IP address or CIDR range: ${entry}`);
    const family = version === 4 ? "ipv4" : "ipv6";
    if (prefixText === undefined) {
      list.addAddress(address, family);
      continue;
    }
    const prefix = Number(prefixText);
    const max = version === 4 ? 32 : 128;
    if (!/^\d{1,3}$/.test(prefixText) || prefix > max) {
      throw new TypeError(`Not an IP address or CIDR range: ${entry}`);
    }
    list.addSubnet(address, prefix, family);
  }
  return list;
}
