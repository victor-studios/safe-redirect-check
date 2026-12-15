import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { isIP, type LookupFunction } from "node:net";
import { buildConnector } from "undici";
import { isPublicAddress } from "./address.js";
import type { CompiledPolicy } from "./policy.js";

type LookupCallback = Parameters<LookupFunction>[2];

function fail(callback: LookupCallback, message: string, code: string, hostname: string): void {
  callback(Object.assign(new Error(message), { code, hostname }), "");
}

/**
 * A `lookup` for `net.connect`/`tls.connect` that resolves the name, refuses
 * the connection unless **every** answer is a public address, and hands the
 * checked answers straight to the socket. Because the socket connects to the
 * addresses that were checked, a second DNS answer cannot swap in a private
 * address between the check and the connection (DNS rebinding).
 */
export function createSafeLookup(policy: CompiledPolicy): LookupFunction {
  const resolve = (policy.lookup ?? dnsLookup) as LookupFunction;
  return (hostname, options, callback) => {
    resolve(hostname, { ...options, all: true }, (error, result, family) => {
      if (error) return callback(error, "");
      const addresses: LookupAddress[] = Array.isArray(result)
        ? result
        : result
          ? [{ address: result, family: family ?? 4 }]
          : [];
      if (addresses.length === 0) return fail(callback, `No addresses for ${hostname}`, "ENODATA", hostname);
      if (!addresses.every(({ address }) => isPublicAddress(address, policy.rules))) {
        return fail(callback, `${hostname} resolves to a non-public address`, "NON_PUBLIC_ADDRESS", hostname);
      }
      if (options.all) return callback(null, addresses);
      const first = addresses[0];
      if (!first) return fail(callback, `No addresses for ${hostname}`, "ENODATA", hostname);
      return callback(null, first.address, first.family);
    });
  };
}

/**
 * The connector for the guarded undici `Agent`. Hostnames go through
 * {@link createSafeLookup}. IP literals never reach a lookup (the socket
 * connects straight to them), so they are checked here; this is what keeps
 * `createSafeAgent` safe when it is used on its own, without `validateUrl`.
 */
export function createSafeConnector(policy: CompiledPolicy): buildConnector.connector {
  const connect = buildConnector({ lookup: createSafeLookup(policy) });
  return (options, callback) => {
    const host = options.hostname.startsWith("[") ? options.hostname.slice(1, -1) : options.hostname;
    if (isIP(host) !== 0 && !isPublicAddress(host, policy.rules)) {
      callback(
        Object.assign(new Error(`${host} is not a public address`), {
          code: "NON_PUBLIC_ADDRESS",
          hostname: host,
        }),
        null,
      );
      return;
    }
    connect(options, callback);
  };
}
