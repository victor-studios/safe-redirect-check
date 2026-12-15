import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo, LookupFunction } from "node:net";

/** A `dns.lookup` stand-in answering from a table. Unknown names fail with ENOTFOUND, so no test can reach real DNS. */
export function fakeDns(table: Record<string, string[]>): LookupFunction & { calls: string[] } {
  const calls: string[] = [];
  const lookup: LookupFunction = (hostname, options, callback) => {
    calls.push(hostname);
    const answers = table[hostname];
    queueMicrotask(() => {
      if (!answers) {
        callback(
          Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: "ENOTFOUND", hostname }),
          "",
        );
        return;
      }
      const addresses = answers.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
      if (options.all) callback(null, addresses);
      else callback(null, addresses[0]?.address ?? "", addresses[0]?.family);
    });
  };
  return Object.assign(lookup, { calls });
}

export interface Seen {
  method: string;
  url: string;
  host: string;
  headers: IncomingMessage["headers"];
  body: string;
}

export interface TestServer {
  port: number;
  seen: Seen[];
  /** `http://<host>:<port><path>` */
  url(host: string, path: string): string;
  close(): Promise<void>;
}

/** A loopback HTTP server with a few routes for redirect and header tests. */
export async function startServer(): Promise<TestServer> {
  const seen: Seen[] = [];
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const host = req.headers.host ?? "";
      const url = new URL(req.url ?? "/", `http://${host}`);
      const entry: Seen = {
        method: req.method ?? "",
        url: req.url ?? "",
        host,
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      seen.push(entry);

      switch (url.pathname) {
        case "/":
        case "/ok":
        case "/sale":
          res.writeHead(200, { "content-type": "text/plain" }).end(`ok:${host}`);
          return;
        case "/redirect":
          res
            .writeHead(Number(url.searchParams.get("status") ?? 302), {
              location: url.searchParams.get("to") ?? "/ok",
            })
            .end();
          return;
        case "/chain": {
          const n = Number(url.searchParams.get("n") ?? 0);
          res.writeHead(302, { location: n > 1 ? `/chain?n=${n - 1}` : "/ok" }).end();
          return;
        }
        case "/loop":
          res.writeHead(302, { location: "/loop" }).end();
          return;
        case "/echo":
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(entry));
          return;
        case "/status": {
          const extra = url.searchParams.get("header");
          const headers: Record<string, string> = {};
          if (extra) {
            const [name = "", value = ""] = extra.split(":");
            headers[name] = value;
          }
          res.writeHead(Number(url.searchParams.get("code") ?? 500), headers).end();
          return;
        }
        case "/big": {
          // `bytes` bytes of "x". With `chunked=1` there is no Content-Length and
          // the body is sent in 1 KiB writes.
          const bytes = Number(url.searchParams.get("bytes") ?? 0);
          const body = Buffer.alloc(bytes, "x");
          if (url.searchParams.get("chunked") === "1") {
            res.writeHead(200, { "content-type": "text/plain" });
            for (let i = 0; i < bytes; i += 1024) res.write(body.subarray(i, i + 1024));
            res.end();
          } else {
            res.writeHead(200, { "content-type": "text/plain", "content-length": String(bytes) }).end(body);
          }
          return;
        }
        case "/slow-body":
          // Headers at once, the body 400 ms later.
          res.writeHead(200, { "content-type": "text/plain" });
          res.write("a");
          setTimeout(() => res.end("b"), 400);
          return;
        case "/slow":
          // Never answers; the socket is destroyed when the server closes.
          return;
        default:
          res.writeHead(404).end();
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    port,
    seen,
    url: (host, path) => `http://${host}:${port}${path}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** Names used across the tests. Only *.test names, which can never exist in public DNS. */
export const DNS_TABLE: Record<string, string[]> = {
  "site.test": ["127.0.0.1"],
  "other.test": ["127.0.0.1"],
  "aff.test": ["127.0.0.1"],
  "shop.test": ["127.0.0.1"],
  "www.shop.test": ["127.0.0.1"],
  "internal.test": ["10.0.0.5"],
  "metadata.test": ["169.254.169.254"],
  "rebind.test": ["8.8.8.8", "10.0.0.1"],
  "v6-loopback.test": ["::1"],
  "v6-mapped.test": ["::ffff:10.0.0.1"],
  "ula.test": ["fd12:3456:789a::1"],
  "empty.test": [],
};
