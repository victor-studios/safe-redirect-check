import { expect, it, vi } from "vitest";
import { auditRedirects, defaultSafeFetch, SsrfError, safeFetch } from "../src/index.js";

// The shared default instance uses the system resolver. Replace it so this file
// cannot reach real DNS: every name "resolves" to one public and one loopback address.
const lookups: string[] = [];
vi.mock("node:dns", () => ({
  lookup: (host: string, _options: unknown, callback: (error: null, addresses: unknown[]) => void) => {
    lookups.push(host);
    callback(null, [
      { address: "1.1.1.1", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ]);
  },
}));

it("safeFetch refuses a name whose DNS answers include a non-public address", async () => {
  const error = await safeFetch("https://rebind.test/").catch((e: unknown) => e);
  expect(error).toBeInstanceOf(SsrfError);
  expect((error as SsrfError).code).toBe("NON_PUBLIC_ADDRESS");
  expect(lookups).toContain("rebind.test");
});

it("safeFetch applies the default URL policy before any lookup", async () => {
  lookups.length = 0;
  for (const url of [
    "http://127.0.0.1/",
    "http://localhost:8080/",
    "file:///etc/hosts",
    "https://u:p@site.test/",
  ]) {
    await expect(safeFetch(url), url).rejects.toBeInstanceOf(SsrfError);
  }
  expect(lookups).toEqual([]);
});

it("auditRedirects blocks a redirect whose DNS answers include a non-public address", async () => {
  const guarded = defaultSafeFetch();
  const audit = await auditRedirects("https://go.network.test/link", {
    expectedDomains: ["merchant.test"],
    fetchHop: (url, init) =>
      url === "https://go.network.test/link"
        ? Promise.resolve(
            new Response(null, { status: 302, headers: { location: "https://merchant.test/" } }),
          )
        : guarded.fetchHop(url, init),
  });
  expect(audit).toMatchObject({ result: "blocked", redirects: 1, finalUrl: "https://merchant.test/" });
  expect(audit.hops).toHaveLength(2);
});
