import { Agent, type RequestInit, Response, fetch as undiciFetch } from "undici";
import { errorCode, SsrfError } from "./errors.js";
import { createSafeConnector } from "./lookup.js";
import { type CompiledPolicy, compilePolicy, redactUrl, type SsrfPolicy, validateUrl } from "./policy.js";

export { addressList, isPublicAddress } from "./address.js";
export type { SsrfErrorCode } from "./errors.js";
export { SsrfError } from "./errors.js";
export type { SsrfPolicy } from "./policy.js";
export type { RequestInit, Response };

export interface SafeFetchOptions extends SsrfPolicy {
  /** Redirects to follow before giving up. Default 5. */
  maxRedirects?: number;
  /** Time allowed for each hop to return response headers, in milliseconds. Default 10 000. 0 disables it. */
  timeoutMs?: number;
  /**
   * Largest response body to accept, in bytes, counted as the body is read
   * (after any content decoding). A larger `Content-Length` is refused before
   * the body is read; otherwise reading past the limit errors the body stream.
   * Both fail with an {@link SsrfError} whose code is `RESPONSE_TOO_LARGE`.
   * Default: no limit.
   */
  maxResponseBytes?: number;
}

/** `fetch` options. `redirect` works as in the standard; the dispatcher is always the guarded one. */
export type SafeRequestInit = Omit<RequestInit, "dispatcher">;

export interface SafeFetch {
  /**
   * Fetch a URL, following redirects by hand so that every hop passes the URL
   * policy and the DNS guard. Throws {@link SsrfError} when a hop is refused.
   */
  fetch(input: string | URL, init?: SafeRequestInit): Promise<Response>;
  /** One request, never following redirects. The building block for redirect auditing. */
  fetchHop(input: string | URL, init?: SafeRequestInit): Promise<Response>;
  /** Parse and check a URL against this instance's policy without fetching it. */
  validateUrl(input: string | URL, base?: URL): URL;
  /** The undici Agent whose sockets go through the DNS guard. */
  readonly agent: Agent;
  /** Close the agent's connections. Call it when a short-lived process is done. */
  close(): Promise<void>;
}

/** Default for {@link SafeFetchOptions.timeoutMs}, and the limit of the shared default instance. */
export const DEFAULT_TIMEOUT_MS = 10_000;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
/** Headers that must not follow a redirect to another origin. */
const CROSS_ORIGIN_SECRETS = ["authorization", "cookie", "proxy-authorization"];
/** Headers that describe a body which a redirect turned into a GET no longer has. */
const BODY_HEADERS = [
  "content-length",
  "content-type",
  "content-encoding",
  "content-language",
  "content-location",
];

/** An undici Agent whose every connection is resolved and checked by the DNS guard. */
export function createSafeAgent(policy: SsrfPolicy = {}): Agent {
  return new Agent({ connect: createSafeConnector(compilePolicy(policy)) });
}

/** Build a fetch with its own policy and connection pool. */
export function createSafeFetch(options: SafeFetchOptions = {}): SafeFetch {
  const policy: CompiledPolicy = compilePolicy(options);
  const maxRedirects = options.maxRedirects ?? 5;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(maxRedirects) || maxRedirects < 0) {
    throw new RangeError("maxRedirects must be a non-negative integer");
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0)
    throw new RangeError("timeoutMs must be a non-negative number");
  const maxResponseBytes = options.maxResponseBytes;
  if (maxResponseBytes !== undefined && (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 0)) {
    throw new RangeError("maxResponseBytes must be a non-negative integer");
  }
  const limit = (response: Response): Response =>
    maxResponseBytes === undefined ? response : limitBody(response, maxResponseBytes);
  const agent = new Agent({ connect: createSafeConnector(policy) });

  async function hop(url: URL, init: SafeRequestInit): Promise<Response> {
    // The time limit covers the wait for response headers. It is cleared once
    // they arrive, so it does not cut off a body that is still being read.
    const timeout = new AbortController();
    const timer =
      timeoutMs > 0
        ? setTimeout(
            () => timeout.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")),
            timeoutMs,
          )
        : undefined;
    const signal = init.signal ? AbortSignal.any([init.signal, timeout.signal]) : timeout.signal;
    try {
      return await undiciFetch(url, { ...init, redirect: "manual", dispatcher: agent, signal });
    } catch (error) {
      if (errorCode(error) === "NON_PUBLIC_ADDRESS") {
        throw new SsrfError(
          "NON_PUBLIC_ADDRESS",
          `${url.hostname} resolves to a non-public address`,
          redactUrl(url),
        );
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async function fetchHop(input: string | URL, init: SafeRequestInit = {}): Promise<Response> {
    return limit(await hop(validateUrl(input, policy), init));
  }

  async function fetch(input: string | URL, init: SafeRequestInit = {}): Promise<Response> {
    const mode = init.redirect ?? "follow";
    let url = validateUrl(input, policy);
    let request: SafeRequestInit = { ...init };
    const visited = new Set<string>([url.href]);

    for (let redirects = 0; ; redirects++) {
      const response = await hop(url, request);
      const location = response.headers.get("location");
      if (mode === "manual" || !REDIRECT_STATUSES.has(response.status) || location === null) {
        return limit(response);
      }

      // The redirect body is not needed; release the connection.
      void response.body?.cancel().catch(() => {});
      if (mode === "error") {
        throw new SsrfError(
          "INVALID_REDIRECT",
          "The response redirected and redirect is set to error",
          redactUrl(url),
        );
      }
      if (redirects >= maxRedirects) {
        throw new SsrfError("TOO_MANY_REDIRECTS", `More than ${maxRedirects} redirects`, redactUrl(url));
      }

      let next: URL;
      try {
        next = validateUrl(location, policy, url);
      } catch (error) {
        if (error instanceof SsrfError && error.code === "INVALID_URL") {
          throw new SsrfError("INVALID_REDIRECT", "The redirect target could not be parsed", redactUrl(url));
        }
        throw error;
      }
      next.hash ||= url.hash;
      const method = (request.method ?? "GET").toUpperCase();
      const bodiless = method === "GET" || method === "HEAD";
      if (bodiless && visited.has(next.href)) {
        throw new SsrfError("REDIRECT_LOOP", "The redirect chain loops", redactUrl(next));
      }
      visited.add(next.href);

      request = redirectedRequest(request, response.status, method, url.origin !== next.origin);
      url = next;
    }
  }

  return {
    fetch,
    fetchHop,
    validateUrl: (input, base) => validateUrl(input, policy, base),
    agent,
    close: () => agent.close(),
  };
}

/**
 * Enforce a body size limit on a response. A `Content-Length` over the limit is
 * refused at once; otherwise the body is passed through a stream that errors
 * as soon as more than `max` bytes have been read.
 */
function limitBody(response: Response, max: number): Response {
  // A HEAD response states the size of a body that is never sent.
  if (response.body === null) return response;
  const tooLarge = () =>
    new SsrfError(
      "RESPONSE_TOO_LARGE",
      `The response body is larger than maxResponseBytes (${max})`,
      response.url ? redactUrl(new URL(response.url)) : null,
    );
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > max) {
    void response.body.cancel().catch(() => {});
    throw tooLarge();
  }

  let read = 0;
  const counter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      read += chunk.byteLength;
      if (read > max) controller.error(tooLarge());
      else controller.enqueue(chunk);
    },
  });
  // Servers can answer with a status such as 999, which the Response constructor refuses.
  const standard = response.status >= 200 && response.status <= 599;
  const limited = new Response(response.body.pipeThrough(counter), {
    status: standard ? response.status : 200,
    statusText: response.statusText,
    headers: response.headers,
  });
  return describeAs(limited, response);
}

/**
 * Give a constructed response, and every clone of it, the details of the real one:
 * a constructed Response has an empty url, redirected=false and a status from 200 to 599.
 */
function describeAs(copy: Response, { url, redirected, status, ok }: Response): Response {
  const clone = copy.clone.bind(copy);
  return Object.defineProperties(copy, {
    url: { value: url, enumerable: true },
    redirected: { value: redirected, enumerable: true },
    status: { value: status, enumerable: true },
    ok: { value: ok, enumerable: true },
    clone: { value: () => describeAs(clone(), copy) },
  });
}

/** The request to send after a redirect, following the fetch standard's rules. */
function redirectedRequest(
  request: SafeRequestInit,
  status: number,
  method: string,
  crossOrigin: boolean,
): SafeRequestInit {
  const headers = new Headers(request.headers as ConstructorParameters<typeof Headers>[0]);
  const next: SafeRequestInit = { ...request };

  const becomesGet =
    status === 303
      ? method !== "GET" && method !== "HEAD"
      : (status === 301 || status === 302) && method === "POST";
  if (becomesGet) {
    next.method = "GET";
    delete next.body;
    delete next.duplex;
    for (const name of BODY_HEADERS) headers.delete(name);
  }
  if (crossOrigin) {
    for (const name of CROSS_ORIGIN_SECRETS) headers.delete(name);
  }
  next.headers = [...headers];
  return next;
}

let shared: SafeFetch | undefined;

/**
 * Fetch with the default policy: http and https only, ports 80 and 443, no
 * credentials in the URL, public addresses only, at most 5 redirects.
 * Uses one shared connection pool; use {@link createSafeFetch} for other settings.
 */
export function safeFetch(input: string | URL, init?: SafeRequestInit): Promise<Response> {
  shared ??= createSafeFetch();
  return shared.fetch(input, init);
}

/** The shared default instance behind {@link safeFetch}. */
export function defaultSafeFetch(): SafeFetch {
  shared ??= createSafeFetch();
  return shared;
}
