import { request, fetch as undiciFetch } from "undici";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createSafeAgent, createSafeFetch, type SafeFetch, SsrfError } from "../src/index.js";
import { DNS_TABLE, fakeDns, startServer, type TestServer } from "./helpers.js";

let server: TestServer;
let dns: ReturnType<typeof fakeDns>;
/** Loopback allowed, any port: lets the tests reach the local server through the guard. */
let open: SafeFetch;
/** Default address rules with the fake DNS: loopback is refused like any private address. */
let strict: SafeFetch;

beforeAll(async () => {
  server = await startServer();
  dns = fakeDns(DNS_TABLE);
  open = createSafeFetch({
    lookup: dns,
    allowAddresses: ["127.0.0.1/32"],
    allowedPorts: "any",
    timeoutMs: 2000,
  });
  strict = createSafeFetch({ lookup: dns, allowedPorts: "any", timeoutMs: 2000 });
});
afterAll(async () => {
  await Promise.all([open.close(), strict.close()]);
  await server.close();
});
beforeEach(() => {
  server.seen.length = 0;
  dns.calls.length = 0;
});

async function refusal(promise: Promise<unknown>): Promise<SsrfError> {
  const error = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(SsrfError);
  return error as SsrfError;
}

describe("safe fetch: allowed requests", () => {
  it("fetches a host that resolves to an allowed address", async () => {
    const response = await open.fetch(server.url("site.test", "/ok"));
    expect(response.status).toBe(200);
    expect(await response.text()).toBe(`ok:site.test:${server.port}`);
    expect(dns.calls).toEqual(["site.test"]);
  });

  it("follows relative and absolute redirects", async () => {
    const response = await open.fetch(server.url("site.test", "/chain?n=3"));
    expect(response.status).toBe(200);
    expect(response.url).toBe(server.url("site.test", "/ok"));
    expect(server.seen.map((r) => r.url)).toEqual(["/chain?n=3", "/chain?n=2", "/chain?n=1", "/ok"]);

    const to = encodeURIComponent(server.url("other.test", "/sale"));
    const cross = await open.fetch(server.url("site.test", `/redirect?to=${to}`));
    expect(await cross.text()).toBe(`ok:other.test:${server.port}`);
  });

  it("accepts a URL object and passes ordinary options through", async () => {
    const response = await open.fetch(new URL(server.url("site.test", "/echo")), {
      method: "POST",
      headers: { "content-type": "text/plain", "x-test": "1" },
      body: "hello",
    });
    const seen = (await response.json()) as { method: string; body: string; headers: Record<string, string> };
    expect(seen).toMatchObject({ method: "POST", body: "hello", headers: { "x-test": "1" } });
  });
});

describe("safe fetch: refuses non-public destinations", () => {
  it.each([
    ["a private address", "internal.test"],
    ["the cloud metadata address", "metadata.test"],
    ["IPv6 loopback", "v6-loopback.test"],
    ["an IPv4-mapped IPv6 address", "v6-mapped.test"],
    ["a unique-local IPv6 address", "ula.test"],
    ["loopback, when it is not allow-listed", "site.test"],
  ])("refuses a name that resolves to %s", async (_label, host) => {
    const error = await refusal(strict.fetch(server.url(host, "/ok")));
    expect(error.code).toBe("NON_PUBLIC_ADDRESS");
    expect(error.url).toBe(server.url(host, "/ok"));
    expect(server.seen).toHaveLength(0);
  });

  it("guards https connections too: the name is refused before any TLS handshake", async () => {
    const error = await refusal(strict.fetch("https://internal.test/"));
    expect(error.code).toBe("NON_PUBLIC_ADDRESS");
    expect(dns.calls).toEqual(["internal.test"]);
  });

  it("refuses when any one of several DNS answers is private", async () => {
    const error = await refusal(strict.fetch(server.url("rebind.test", "/ok")));
    expect(error.code).toBe("NON_PUBLIC_ADDRESS");
    expect(dns.calls).toEqual(["rebind.test"]);
  });

  it("refuses a redirect to a private host without connecting to it", async () => {
    const to = encodeURIComponent(server.url("internal.test", "/ok"));
    const error = await refusal(open.fetch(server.url("site.test", `/redirect?to=${to}`)));
    expect(error.code).toBe("NON_PUBLIC_ADDRESS");
    expect(server.seen.map((r) => r.url)).toEqual([`/redirect?to=${to}`]);
    expect(dns.calls).toContain("internal.test");
  });

  it.each([
    ["http://169.254.169.254/latest/meta-data/", "NON_PUBLIC_ADDRESS"],
    ["http://10.0.0.5/", "NON_PUBLIC_ADDRESS"],
    ["http://[::1]/", "NON_PUBLIC_ADDRESS"],
    // The same private address written in ways a naive string check misses.
    ["http://[::ffff:10.0.0.5]/", "NON_PUBLIC_ADDRESS"],
    ["http://167772165/", "NON_PUBLIC_ADDRESS"],
    ["http://0x0a.0.0.5/", "NON_PUBLIC_ADDRESS"],
    ["http://012.0.0.5/", "NON_PUBLIC_ADDRESS"],
    ["http://10.5/", "NON_PUBLIC_ADDRESS"],
    ["file:///etc/passwd", "PROTOCOL_NOT_ALLOWED"],
    ["ftp://site.test/", "PROTOCOL_NOT_ALLOWED"],
    ["gopher://site.test/", "PROTOCOL_NOT_ALLOWED"],
    ["data:text/plain,hi", "PROTOCOL_NOT_ALLOWED"],
    ["javascript:alert(1)", "PROTOCOL_NOT_ALLOWED"],
    ["http://user:pass@site.test/", "CREDENTIALS_NOT_ALLOWED"],
  ])("refuses a redirect to %s", async (target, code) => {
    const error = await refusal(
      open.fetch(server.url("site.test", `/redirect?to=${encodeURIComponent(target)}`)),
    );
    expect(error.code).toBe(code);
    expect(server.seen).toHaveLength(1);
    // No lookup happened for the refused target (site.test itself may reuse a connection).
    expect(dns.calls.filter((host) => host !== "site.test")).toEqual([]);
  });

  it("never puts credentials in the error", async () => {
    const error = await refusal(open.fetch("http://user:hunter2@site.test/"));
    expect(error.url).toBe("http://site.test/");
    expect(error.message).not.toContain("hunter2");
  });

  it("refuses a host with no DNS answers and passes DNS failures through", async () => {
    await expect(open.fetch(server.url("empty.test", "/ok"))).rejects.toMatchObject({
      cause: { code: "ENODATA" },
    });
    await expect(open.fetch(server.url("nx.test", "/ok"))).rejects.toMatchObject({
      cause: { code: "ENOTFOUND" },
    });
  });
});

describe("safe fetch: URL policy", () => {
  it("allows only ports 80 and 443 by default", async () => {
    const defaults = createSafeFetch({ lookup: dns, allowAddresses: ["127.0.0.1/32"] });
    try {
      const error = await refusal(defaults.fetch(server.url("site.test", "/ok")));
      expect(error.code).toBe("PORT_NOT_ALLOWED");
      expect(dns.calls).toEqual([]);
      expect(() => defaults.validateUrl("https://site.test/")).not.toThrow();
      expect(() => defaults.validateUrl("http://site.test:80/")).not.toThrow();
      expect(() => defaults.validateUrl("https://site.test:8443/")).toThrow(SsrfError);
      expect(() => defaults.validateUrl("http://site.test:22/")).toThrow(SsrfError);
    } finally {
      await defaults.close();
    }
  });

  it("checks IP literals without a lookup and accepts public ones", () => {
    expect(strict.validateUrl("https://1.1.1.1/").hostname).toBe("1.1.1.1");
    expect(strict.validateUrl("https://[2606:4700:4700::1111]/").hostname).toBe("[2606:4700:4700::1111]");
    for (const loopback of [
      "127.0.0.1",
      "2130706433",
      "0x7f.0.0.1",
      "0177.0.0.1",
      "127.1",
      "[::ffff:127.0.0.1]",
    ]) {
      expect(() => strict.validateUrl(`http://${loopback}/`), loopback).toThrow(/not a public address/);
    }
    expect(() => strict.validateUrl("http://0/")).toThrow(SsrfError);
    expect(() => strict.validateUrl("not a url")).toThrow(SsrfError);
    expect(() => strict.validateUrl("http://")).toThrow(SsrfError);
  });

  it("supports blockHosts, blockAddresses, allowCredentials and custom protocols", async () => {
    const custom = createSafeFetch({
      lookup: dns,
      allowAddresses: ["127.0.0.0/8"],
      blockAddresses: ["127.0.0.1"],
      blockHosts: ["Other.Test."],
      allowCredentials: true,
      protocols: ["https:"],
    });
    try {
      expect(() => custom.validateUrl("https://other.test/")).toThrow(/Host other\.test is not allowed/);
      expect(() => custom.validateUrl("https://api.other.test/")).toThrow(SsrfError);
      expect(() => custom.validateUrl("https://notother.test/")).not.toThrow();
      expect(() => custom.validateUrl("http://site.test/")).toThrow(/Protocol http: is not allowed/);
      expect(() => custom.validateUrl("https://u:p@site.test/")).not.toThrow();
      expect(() => custom.validateUrl("https://127.0.0.2/")).not.toThrow();
      expect(() => custom.validateUrl("https://127.0.0.1/")).toThrow(SsrfError);
    } finally {
      await custom.close();
    }
  });

  it("rejects bad options", () => {
    expect(() => createSafeFetch({ maxRedirects: -1 })).toThrow(RangeError);
    expect(() => createSafeFetch({ timeoutMs: Number.NaN })).toThrow(RangeError);
    expect(() => createSafeFetch({ allowAddresses: ["nope"] })).toThrow(TypeError);
  });
});

describe("safe fetch: redirect handling", () => {
  it("stops after maxRedirects", async () => {
    const two = createSafeFetch({
      lookup: dns,
      allowAddresses: ["127.0.0.1"],
      allowedPorts: "any",
      maxRedirects: 2,
    });
    try {
      const error = await refusal(two.fetch(server.url("site.test", "/chain?n=5")));
      expect(error.code).toBe("TOO_MANY_REDIRECTS");
      expect(server.seen).toHaveLength(3);
      expect((await two.fetch(server.url("site.test", "/chain?n=2"))).status).toBe(200);
    } finally {
      await two.close();
    }
  });

  it("detects a redirect loop", async () => {
    const error = await refusal(open.fetch(server.url("site.test", "/loop")));
    expect(error.code).toBe("REDIRECT_LOOP");
    expect(server.seen).toHaveLength(1);
  });

  it("honours redirect: manual and redirect: error", async () => {
    const manual = await open.fetch(server.url("site.test", "/chain?n=1"), { redirect: "manual" });
    expect(manual.status).toBe(302);
    expect(manual.headers.get("location")).toBe("/ok");
    const error = await refusal(open.fetch(server.url("site.test", "/chain?n=1"), { redirect: "error" }));
    expect(error.code).toBe("INVALID_REDIRECT");

    const hop = await open.fetchHop(server.url("site.test", "/chain?n=1"));
    expect(hop.status).toBe(302);
  });

  it("drops Authorization and Cookie on a cross-origin redirect, keeps them on the same origin", async () => {
    const headers = { authorization: "Bearer test-token", cookie: "sid=1", "x-keep": "yes" };

    const same = await open.fetch(server.url("site.test", `/redirect?to=${encodeURIComponent("/echo")}`), {
      headers,
    });
    expect(((await same.json()) as { headers: Record<string, string> }).headers).toMatchObject(headers);

    const to = encodeURIComponent(server.url("other.test", "/echo"));
    const cross = await open.fetch(server.url("site.test", `/redirect?to=${to}`), { headers });
    const seen = ((await cross.json()) as { headers: Record<string, string> }).headers;
    expect(seen.authorization).toBeUndefined();
    expect(seen.cookie).toBeUndefined();
    expect(seen["x-keep"]).toBe("yes");
  });

  it.each([
    [301, "POST", "GET", ""],
    [302, "POST", "GET", ""],
    [303, "POST", "GET", ""],
    [303, "PUT", "GET", ""],
    [307, "POST", "POST", "payload"],
    [308, "POST", "POST", "payload"],
    [302, "PUT", "PUT", "payload"],
  ])("after a %i, %s becomes %s", async (status, method, expectedMethod, expectedBody) => {
    const to = encodeURIComponent("/echo");
    const response = await open.fetch(server.url("site.test", `/redirect?status=${status}&to=${to}`), {
      method,
      body: "payload",
      headers: { "content-type": "text/plain" },
    });
    const seen = (await response.json()) as { method: string; body: string; headers: Record<string, string> };
    expect(seen.method).toBe(expectedMethod);
    expect(seen.body).toBe(expectedBody);
    if (expectedBody === "") expect(seen.headers["content-type"]).toBeUndefined();
  });
});

describe("safe fetch: time limits", () => {
  it("times out a hop that never answers", async () => {
    const quick = createSafeFetch({
      lookup: dns,
      allowAddresses: ["127.0.0.1"],
      allowedPorts: "any",
      timeoutMs: 150,
    });
    try {
      await expect(quick.fetch(server.url("site.test", "/slow"))).rejects.toMatchObject({
        name: "TimeoutError",
      });
    } finally {
      await quick.agent.destroy();
    }
  });

  it("applies the time limit to response headers only, not to reading the body", async () => {
    const quick = createSafeFetch({
      lookup: dns,
      allowAddresses: ["127.0.0.1"],
      allowedPorts: "any",
      timeoutMs: 150,
    });
    try {
      const response = await quick.fetch(server.url("site.test", "/slow-body"));
      expect(await response.text()).toBe("ab");
    } finally {
      await quick.close();
    }
  });

  it("stops when the caller aborts", async () => {
    const controller = new AbortController();
    const pending = open.fetch(server.url("site.test", "/slow"), { signal: controller.signal });
    setTimeout(() => controller.abort(), 50);
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("maxResponseBytes", () => {
  let limited: SafeFetch;
  beforeAll(() => {
    limited = createSafeFetch({
      lookup: dns,
      allowAddresses: ["127.0.0.1/32"],
      allowedPorts: "any",
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    });
  });
  afterAll(() => limited.close());

  it.each([
    ["with Content-Length", ""],
    ["chunked", "&chunked=1"],
  ])("reads a body under the limit (%s)", async (_label, extra) => {
    const response = await limited.fetch(server.url("site.test", `/big?bytes=4096${extra}`));
    expect(response.status).toBe(200);
    expect(response.url).toBe(server.url("site.test", `/big?bytes=4096${extra}`));
    expect(response.headers.get("content-type")).toBe("text/plain");
    expect(await response.text()).toBe("x".repeat(4096));
  });

  it("keeps the final URL after redirects", async () => {
    const to = encodeURIComponent("/big?bytes=10");
    const response = await limited.fetch(server.url("site.test", `/redirect?to=${to}`));
    expect(response.url).toBe(server.url("site.test", "/big?bytes=10"));
    expect(await response.text()).toBe("x".repeat(10));
  });

  it("refuses a Content-Length over the limit before reading the body", async () => {
    const error = await refusal(limited.fetch(server.url("site.test", "/big?bytes=4097")));
    expect(error.code).toBe("RESPONSE_TOO_LARGE");
    expect(error.url).toBe(server.url("site.test", "/big?bytes=4097"));
  });

  it("applies to fetchHop too", async () => {
    const error = await refusal(limited.fetchHop(server.url("site.test", "/big?bytes=5000")));
    expect(error.code).toBe("RESPONSE_TOO_LARGE");
  });

  it("errors the body stream of a chunked response once it passes the limit", async () => {
    const response = await limited.fetch(server.url("site.test", "/big?bytes=20000&chunked=1"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-length")).toBeNull();
    const error = await refusal(response.text());
    expect(error.code).toBe("RESPONSE_TOO_LARGE");
  });

  it("has no limit by default", async () => {
    const response = await open.fetch(server.url("site.test", "/big?bytes=100000&chunked=1"));
    expect((await response.text()).length).toBe(100_000);
  });

  it("accepts a HEAD response whose Content-Length is over the limit, as it has no body", async () => {
    const response = await limited.fetch(server.url("site.test", "/big?bytes=100000"), { method: "HEAD" });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-length")).toBe("100000");
  });

  it("returns a status outside 200-599 instead of throwing", async () => {
    const url = server.url("site.test", "/status?code=999");
    const response = await limited.fetch(url);
    expect(response).toMatchObject({ status: 999, ok: false, url });
    expect(response.clone().clone()).toMatchObject({ status: 999, ok: false, url });
    expect(await response.text()).toBe("");
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])("rejects maxResponseBytes %s", (value) => {
    expect(() => createSafeFetch({ maxResponseBytes: value })).toThrow(RangeError);
  });
});

describe("createSafeAgent", () => {
  it("guards a plain undici fetch", async () => {
    const agent = createSafeAgent({ lookup: dns });
    try {
      await expect(
        undiciFetch(server.url("internal.test", "/ok"), { dispatcher: agent }),
      ).rejects.toMatchObject({
        cause: { code: "NON_PUBLIC_ADDRESS" },
      });
      expect(server.seen).toHaveLength(0);
    } finally {
      await agent.close();
    }
  });

  it.each(["http://127.0.0.1", "http://[::1]", "http://169.254.169.254", "http://10.0.0.5"])(
    "refuses the IP literal %s, which never reaches the DNS lookup",
    async (origin) => {
      const agent = createSafeAgent({ lookup: dns, allowedPorts: "any" });
      try {
        await expect(undiciFetch(`${origin}:${server.port}/ok`, { dispatcher: agent })).rejects.toMatchObject(
          {
            cause: { code: "NON_PUBLIC_ADDRESS" },
          },
        );
        expect(server.seen).toHaveLength(0);
      } finally {
        await agent.close();
      }
    },
  );

  it("still connects to an IP literal that the policy allows", async () => {
    const agent = createSafeAgent({ allowAddresses: ["127.0.0.1"] });
    try {
      const response = await undiciFetch(server.url("127.0.0.1", "/ok"), { dispatcher: agent });
      expect(response.status).toBe(200);
      await response.text();
    } finally {
      await agent.close();
    }
  });

  it("guards undici.request", async () => {
    const agent = createSafeAgent({ lookup: dns, allowAddresses: ["127.0.0.1/32"] });
    try {
      await expect(request(server.url("internal.test", "/ok"), { dispatcher: agent })).rejects.toMatchObject({
        code: "NON_PUBLIC_ADDRESS",
      });
      await expect(request(`http://10.0.0.5:${server.port}/ok`, { dispatcher: agent })).rejects.toMatchObject(
        {
          code: "NON_PUBLIC_ADDRESS",
        },
      );
      expect(server.seen).toHaveLength(0);

      const allowed = await request(server.url("site.test", "/ok"), { dispatcher: agent });
      expect(allowed.statusCode).toBe(200);
      expect(await allowed.body.text()).toBe(`ok:site.test:${server.port}`);
    } finally {
      await agent.close();
    }
  });

  // Node's global fetch runs on the undici bundled with Node, not the installed
  // one. These tests record that the installed Agent still works as its
  // dispatcher on the Node versions in CI (20, 22, 24).
  it("guards Node's global fetch, including redirect hops", async () => {
    const agent = createSafeAgent({ lookup: dns, allowAddresses: ["127.0.0.1/32"] });
    try {
      // @types/node types `dispatcher` with the bundled undici's types, which do
      // not match the installed undici's Agent, so TypeScript needs a cast.
      const init = { dispatcher: agent } as unknown as RequestInit;
      await expect(globalThis.fetch(server.url("internal.test", "/ok"), init)).rejects.toMatchObject({
        cause: { code: "NON_PUBLIC_ADDRESS" },
      });
      await expect(globalThis.fetch(`http://10.0.0.5:${server.port}/ok`, init)).rejects.toMatchObject({
        cause: { code: "NON_PUBLIC_ADDRESS" },
      });
      expect(server.seen).toHaveLength(0);

      const to = encodeURIComponent(server.url("internal.test", "/ok"));
      await expect(
        globalThis.fetch(server.url("site.test", `/redirect?to=${to}`), init),
      ).rejects.toMatchObject({
        cause: { code: "NON_PUBLIC_ADDRESS" },
      });
      expect(server.seen.map((r) => r.url)).toEqual([`/redirect?to=${to}`]);

      const allowed = await globalThis.fetch(server.url("site.test", "/ok"), init);
      expect(allowed.status).toBe(200);
      expect(await allowed.text()).toBe(`ok:site.test:${server.port}`);
    } finally {
      await agent.close();
    }
  });
});
