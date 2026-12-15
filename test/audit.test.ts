import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { auditRedirects, DEFAULT_USER_AGENT, type Hop, type HopFetch } from "../src/index.js";
import { DNS_TABLE, fakeDns, startServer, type TestServer } from "./helpers.js";

const merchant = "https://merchant.example";
const network = "https://go.network.example/link";
const base = { expectedDomains: ["merchant.example"], affiliateHosts: ["network.example"] };
const redirect = (target: string, status = 302) =>
  new Response(null, { status, headers: { location: target } });
const mock = () => vi.fn<HopFetch>();

describe("auditRedirects with an injected transport", () => {
  it("follows relative and absolute redirects with GET and records every hop", async () => {
    const fetchHop = mock()
      .mockResolvedValueOnce(redirect("/next"))
      .mockResolvedValueOnce(redirect(`${merchant}/sale?utm_source=newsletter`))
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const audit = await auditRedirects(network, { ...base, fetchHop });

    expect(audit).toMatchObject({
      result: "ok",
      detail: null,
      status: 200,
      redirects: 2,
      finalUrl: `${merchant}/sale?utm_source=newsletter`,
      passedAffiliate: true,
      landing: {
        onExpectedDomain: true,
        bareHomepage: false,
        trackingParams: ["utm_source"],
        lostDeepLink: false,
      },
    });
    expect(audit.hops).toEqual([
      {
        url: network,
        host: "go.network.example",
        status: 302,
        location: "/next",
        affiliateHost: "network.example",
        trackingParams: [],
        downgrade: false,
      },
      {
        url: "https://go.network.example/next",
        host: "go.network.example",
        status: 302,
        location: `${merchant}/sale?utm_source=newsletter`,
        affiliateHost: "network.example",
        trackingParams: [],
        downgrade: false,
      },
      {
        url: `${merchant}/sale?utm_source=newsletter`,
        host: "merchant.example",
        status: 200,
        location: null,
        affiliateHost: null,
        trackingParams: ["utm_source"],
        downgrade: false,
      },
    ]);

    for (const [, init] of fetchHop.mock.calls) {
      expect(init).toMatchObject({
        method: "GET",
        redirect: "manual",
        signal: expect.any(AbortSignal),
        headers: { "User-Agent": DEFAULT_USER_AGENT },
      });
    }
    // Each hop gets its own timeout.
    expect(fetchHop.mock.calls[0]?.[1].signal).not.toBe(fetchHop.mock.calls[1]?.[1].signal);
  });

  it("sends a custom user agent, headers and method", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    await auditRedirects(merchant, {
      fetchHop,
      userAgent: "my-checker/1.0",
      headers: { "Accept-Language": "de" },
      method: "HEAD",
    });
    expect(fetchHop.mock.calls[0]?.[1]).toMatchObject({
      method: "HEAD",
      headers: { "User-Agent": "my-checker/1.0", "Accept-Language": "de" },
    });
  });

  it.each(["subtrack.sjv.io", "jdoqocy.com", "www.awin1.com", "click.linksynergy.com"])(
    "labels %s as an affiliate hop from the default list and flags a lost deep link",
    async (host) => {
      const fetchHop = mock()
        .mockResolvedValueOnce(redirect("https://www.merchant.example/?locale=en"))
        .mockResolvedValueOnce(new Response(null, { status: 200 }));
      const audit = await auditRedirects(`https://${host}/link`, {
        expectedDomains: ["merchant.example"],
        fetchHop,
      });
      expect(audit).toMatchObject({
        result: "ok",
        redirects: 1,
        passedAffiliate: true,
        landing: { bareHomepage: true, trackingParams: [], lostDeepLink: true },
      });
      expect(audit.hops[0]?.affiliateHost).not.toBeNull();
    },
  );

  it.each(["?irclickid=tracked", "?utm_source=affiliate", "?aff_id=7", "sale"])(
    "does not flag a lost deep link when landing on %s",
    async (destination) => {
      const fetchHop = mock()
        .mockResolvedValueOnce(redirect(`${merchant}/${destination}`))
        .mockResolvedValueOnce(new Response(null, { status: 204 }));
      const audit = await auditRedirects(network, { ...base, fetchHop });
      expect(audit.result).toBe("ok");
      expect(audit.landing?.lostDeepLink).toBe(false);
    },
  );

  it("does not count the expected domain itself as an affiliate hop", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    const audit = await auditRedirects("https://awin1.com/", { expectedDomains: ["awin1.com"], fetchHop });
    expect(audit).toMatchObject({ result: "ok", passedAffiliate: false, landing: { lostDeepLink: false } });
  });

  it("accepts a direct page and a terminal 3xx without a Location header", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 304 }));
    expect(await auditRedirects(merchant, { ...base, fetchHop })).toMatchObject({
      result: "ok",
      status: 304,
      redirects: 0,
    });
  });

  it.each([
    [404, {}, "http_error"],
    [503, {}, "http_error"],
    [403, {}, "http_error"],
    [403, { "cf-mitigated": "challenge" }, "rate_limited"],
    [403, { "x-datadome": "protected" }, "rate_limited"],
    [403, { "x-amzn-waf-action": "challenge" }, "rate_limited"],
    [403, { "x-sucuri-block": "1" }, "rate_limited"],
    [429, {}, "rate_limited"],
  ] as const)("classifies HTTP %s with headers %j as %s", async (status, headers, result) => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status, headers }));
    expect(await auditRedirects(merchant, { ...base, fetchHop })).toMatchObject({ result, status });
  });

  it.each([
    ["ENOTFOUND", "dns_error"],
    ["EAI_AGAIN", "dns_error"],
    ["ENODATA", "dns_error"],
    ["UND_ERR_CONNECT_TIMEOUT", "timeout"],
    ["UND_ERR_HEADERS_TIMEOUT", "timeout"],
    ["ETIMEDOUT", "timeout"],
    ["NON_PUBLIC_ADDRESS", "blocked"],
    ["ECONNREFUSED", "http_error"],
    ["CERT_HAS_EXPIRED", "http_error"],
  ])("classifies the fetch failure %s as %s", async (code, result) => {
    const fetchHop = mock().mockRejectedValue(new TypeError("fetch failed", { cause: { code } }));
    const audit = await auditRedirects(merchant, { ...base, fetchHop });
    expect(audit).toMatchObject({ result, status: null, finalUrl: `${merchant}/`, landing: null });
    expect(audit.hops).toHaveLength(1);
    expect(audit.hops[0]?.status).toBeNull();
  });

  it("gives each hop the configured timeout and rejects when the caller aborts", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    try {
      const fetchHop = mock().mockRejectedValue(new DOMException("timed out", "TimeoutError"));
      expect((await auditRedirects(merchant, { fetchHop })).result).toBe("timeout");
      expect(timeout).toHaveBeenCalledWith(6_000);
      await auditRedirects(merchant, { fetchHop, timeoutMs: 1234 });
      expect(timeout).toHaveBeenCalledWith(1234);

      const stop = new AbortController();
      const interrupted = mock().mockImplementation(async () => {
        stop.abort();
        throw stop.signal.reason;
      });
      await expect(
        auditRedirects(merchant, { fetchHop: interrupted, signal: stop.signal }),
      ).rejects.toMatchObject({
        name: "AbortError",
      });
    } finally {
      timeout.mockRestore();
    }
  });

  it("follows at most maxRedirects redirects and detects loops", async () => {
    let index = 0;
    const fetchHop = mock().mockImplementation(async () => redirect(`/${++index}`));
    expect(await auditRedirects(merchant, { fetchHop })).toMatchObject({
      result: "too_many_redirects",
      redirects: 8,
    });
    expect(fetchHop).toHaveBeenCalledTimes(9);

    index = 0;
    fetchHop.mockClear();
    expect(await auditRedirects(merchant, { fetchHop, maxRedirects: 2 })).toMatchObject({
      result: "too_many_redirects",
      redirects: 2,
    });
    expect(fetchHop).toHaveBeenCalledTimes(3);

    fetchHop.mockReset().mockResolvedValue(redirect("/"));
    expect(await auditRedirects(merchant, { fetchHop })).toMatchObject({
      result: "redirect_loop",
      redirects: 0,
    });
    expect(fetchHop).toHaveBeenCalledTimes(1);

    fetchHop
      .mockReset()
      .mockResolvedValueOnce(redirect("/a"))
      .mockResolvedValueOnce(redirect("/b#frag"))
      .mockResolvedValueOnce(redirect("/a"));
    expect(await auditRedirects(merchant, { fetchHop })).toMatchObject({
      result: "redirect_loop",
      redirects: 2,
    });
  });

  it.each([
    "file:///data",
    "http://127.0.0.1/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://2130706433/",
    "http://user:pass@private.example/",
    "https://merchant.example:8080/",
    "javascript:alert(1)",
  ])("refuses to follow a redirect to %s even with a custom transport", async (target) => {
    const fetchHop = mock().mockResolvedValue(redirect(target));
    const audit = await auditRedirects(network, { ...base, fetchHop });
    expect(audit.result).toBe("blocked");
    expect(audit.detail).toMatch(/^Redirect refused: /);
    expect(audit.detail).not.toContain("user:pass");
    expect(fetchHop).toHaveBeenCalledTimes(1);
  });

  it("reports an unparseable Location as an http_error", async () => {
    const fetchHop = mock().mockResolvedValue(redirect("http://"));
    expect(await auditRedirects(merchant, { fetchHop })).toMatchObject({
      result: "http_error",
      detail: "Redirect target could not be parsed",
    });
  });

  it("refuses a bad starting URL without fetching", async () => {
    const fetchHop = mock();
    expect(await auditRedirects("not a url", { fetchHop })).toMatchObject({
      result: "invalid_url",
      finalUrl: null,
      hops: [],
    });
    expect(await auditRedirects("http://10.0.0.1/", { fetchHop })).toMatchObject({
      result: "blocked",
      hops: [],
    });
    expect(await auditRedirects("ftp://merchant.example/", { fetchHop })).toMatchObject({
      result: "blocked",
    });
    expect(fetchHop).not.toHaveBeenCalled();
  });

  it("reports off_target when the chain ends outside the expected domains", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    const audit = await auditRedirects("https://merchant.example.other.example/", { ...base, fetchHop });
    expect(audit).toMatchObject({ result: "off_target", landing: { onExpectedDomain: false } });
    // Without expectedDomains any 2xx is fine.
    expect(await auditRedirects("https://anything.example/", { fetchHop })).toMatchObject({
      result: "ok",
      landing: { onExpectedDomain: null, bareHomepage: false },
    });
  });

  it("treats an empty expectedDomains list as no expectation", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    expect(
      await auditRedirects("https://anything.example/", { expectedDomains: [], fetchHop }),
    ).toMatchObject({
      result: "ok",
      landing: { onExpectedDomain: null },
    });
  });

  it("flags an https to http downgrade", async () => {
    const fetchHop = mock()
      .mockResolvedValueOnce(redirect("http://merchant.example/sale"))
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const audit = await auditRedirects(`${merchant}/go`, { fetchHop });
    expect(audit.hops.map((h) => h.downgrade)).toEqual([false, true]);
  });

  it("takes tracking parameters as a list or a pattern, and ignores empty values", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    const url = `${merchant}/p?SubId=9&utm_source=x&gclid=&ref=home`;
    expect((await auditRedirects(url, { fetchHop })).hops[0]?.trackingParams).toEqual(["utm_source", "ref"]);
    expect(
      (await auditRedirects(url, { fetchHop, trackingParams: ["subid"] })).hops[0]?.trackingParams,
    ).toEqual(["SubId"]);
    const sticky = /^sub/gi;
    for (let i = 0; i < 3; i++) {
      expect(
        (await auditRedirects(url, { fetchHop, trackingParams: sticky })).hops[0]?.trackingParams,
      ).toEqual(["SubId"]);
    }
  });

  it("removes credentials and fragments from reported URLs", async () => {
    const fetchHop = mock().mockResolvedValue(new Response(null, { status: 200 }));
    const audit = await auditRedirects("https://user:secret@merchant.example/p#top", {
      fetchHop,
      allowCredentials: true,
    });
    expect(audit.finalUrl).toBe("https://merchant.example/p");
    expect(JSON.stringify(audit)).not.toContain("secret");
  });

  it("rejects bad options", async () => {
    await expect(auditRedirects(merchant, { maxRedirects: 1.5 })).rejects.toThrow(RangeError);
    await expect(auditRedirects(merchant, { timeoutMs: 0 })).rejects.toThrow(RangeError);
  });
});

describe("onHop", () => {
  it("sees every hop in order, after its status and location are known", async () => {
    const fetchHop = mock()
      .mockResolvedValueOnce(redirect("/next"))
      .mockResolvedValueOnce(redirect(`${merchant}/sale`, 301))
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const seen: [number | null, string | null, number][] = [];
    const onHop = vi.fn((hop: Hop, index: number) => {
      seen.push([hop.status, hop.location, index]);
    });
    const audit = await auditRedirects(network, { ...base, fetchHop, onHop });

    expect(audit.result).toBe("ok");
    expect(seen).toEqual([
      [302, "/next", 0],
      [301, `${merchant}/sale`, 1],
      [200, null, 2],
    ]);
    expect(onHop.mock.calls.map(([hop]) => hop)).toEqual(audit.hops);
  });

  it("sees the failed hop, with status null, on a DNS error", async () => {
    const fetchHop = mock()
      .mockResolvedValueOnce(redirect(merchant))
      .mockRejectedValueOnce(new TypeError("fetch failed", { cause: { code: "ENOTFOUND" } }));
    const onHop = vi.fn<(hop: Hop, index: number) => void>();
    const audit = await auditRedirects(network, { ...base, fetchHop, onHop });

    expect(audit.result).toBe("dns_error");
    expect(onHop).toHaveBeenCalledTimes(2);
    expect(onHop.mock.calls[1]).toEqual([expect.objectContaining({ url: `${merchant}/`, status: null }), 1]);
  });

  it("ignores a callback that throws or edits the hop", async () => {
    const respond = () =>
      mock()
        .mockResolvedValueOnce(redirect(`${merchant}/sale?utm_source=x`))
        .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const expected = await auditRedirects(network, { ...base, fetchHop: respond() });
    const audit = await auditRedirects(network, {
      ...base,
      fetchHop: respond(),
      onHop: (hop) => {
        hop.status = 999;
        hop.trackingParams.push("changed");
        throw new Error("progress display broke");
      },
    });
    expect(audit).toEqual(expected);
    expect(audit.result).toBe("ok");
  });
});

describe("auditRedirects end to end against a local server", () => {
  let server: TestServer;
  let dns: ReturnType<typeof fakeDns>;
  const policy = () => ({
    lookup: dns,
    allowAddresses: ["127.0.0.1/32"],
    allowedPorts: "any" as const,
    affiliateHosts: ["aff.test"],
    expectedDomains: ["shop.test"],
    timeoutMs: 2000,
  });

  beforeAll(async () => {
    server = await startServer();
    dns = fakeDns(DNS_TABLE);
  });
  afterAll(() => server.close());
  beforeEach(() => {
    server.seen.length = 0;
    dns.calls.length = 0;
  });

  it("walks a real chain through the guarded transport", async () => {
    const landing = server.url("www.shop.test", "/sale?utm_medium=affiliate");
    const audit = await auditRedirects(
      server.url("aff.test", `/redirect?to=${encodeURIComponent(landing)}`),
      policy(),
    );
    expect(audit).toMatchObject({
      result: "ok",
      status: 200,
      redirects: 1,
      finalUrl: landing,
      passedAffiliate: true,
      landing: {
        onExpectedDomain: true,
        bareHomepage: false,
        trackingParams: ["utm_medium"],
        lostDeepLink: false,
      },
    });
    expect(audit.hops.map((h) => [h.host, h.status, h.affiliateHost])).toEqual([
      ["aff.test", 302, "aff.test"],
      ["shop.test", 200, null],
    ]);
    expect(server.seen.map((r) => r.method)).toEqual(["GET", "GET"]);
    expect(server.seen[0]?.headers["user-agent"]).toBe(DEFAULT_USER_AGENT);
  });

  it("reports a lost deep link", async () => {
    const to = encodeURIComponent(server.url("shop.test", "/"));
    const audit = await auditRedirects(server.url("aff.test", `/redirect?to=${to}`), policy());
    expect(audit).toMatchObject({ result: "ok", landing: { bareHomepage: true, lostDeepLink: true } });
  });

  it("blocks a hop that resolves to a private address and never connects to it", async () => {
    const to = encodeURIComponent(server.url("internal.test", "/ok"));
    const audit = await auditRedirects(server.url("aff.test", `/redirect?to=${to}`), policy());
    expect(audit).toMatchObject({
      result: "blocked",
      status: null,
      redirects: 1,
      finalUrl: server.url("internal.test", "/ok"),
    });
    expect(server.seen).toHaveLength(1);
    expect(dns.calls).toContain("internal.test");
  });

  it("blocks loopback under the default address rules", async () => {
    const audit = await auditRedirects(server.url("shop.test", "/ok"), { lookup: dns, allowedPorts: "any" });
    expect(audit.result).toBe("blocked");
    expect(server.seen).toHaveLength(0);
  });

  it("reports DNS failures, HTTP errors, rate limits and timeouts", async () => {
    expect(await auditRedirects(server.url("nx.test", "/ok"), policy())).toMatchObject({
      result: "dns_error",
    });
    expect(await auditRedirects(server.url("shop.test", "/status?code=404"), policy())).toMatchObject({
      result: "http_error",
      status: 404,
      detail: "Unexpected HTTP status 404",
    });
    expect(await auditRedirects(server.url("shop.test", "/status?code=429"), policy())).toMatchObject({
      result: "rate_limited",
    });
    expect(
      await auditRedirects(
        server.url("shop.test", "/status?code=403&header=cf-mitigated:challenge"),
        policy(),
      ),
    ).toMatchObject({ result: "rate_limited", status: 403 });
    expect(
      await auditRedirects(server.url("shop.test", "/slow"), { ...policy(), timeoutMs: 150 }),
    ).toMatchObject({
      result: "timeout",
      status: null,
    });
  });

  it("reports loops and long chains", async () => {
    expect(await auditRedirects(server.url("shop.test", "/loop"), policy())).toMatchObject({
      result: "redirect_loop",
    });
    expect(
      await auditRedirects(server.url("shop.test", "/chain?n=5"), { ...policy(), maxRedirects: 3 }),
    ).toMatchObject({
      result: "too_many_redirects",
      redirects: 3,
    });
    expect(await auditRedirects(server.url("shop.test", "/chain?n=5"), policy())).toMatchObject({
      result: "ok",
      redirects: 5,
    });
  });
});
