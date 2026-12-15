/** Why a request was refused before or while connecting. */
export type SsrfErrorCode =
  | "INVALID_URL"
  | "PROTOCOL_NOT_ALLOWED"
  | "CREDENTIALS_NOT_ALLOWED"
  | "PORT_NOT_ALLOWED"
  | "HOST_NOT_ALLOWED"
  | "NON_PUBLIC_ADDRESS"
  | "TOO_MANY_REDIRECTS"
  | "REDIRECT_LOOP"
  | "INVALID_REDIRECT"
  | "RESPONSE_TOO_LARGE";

/** Thrown when the URL policy or the DNS guard refuses a request, or a response is over `maxResponseBytes`. */
export class SsrfError extends Error {
  override readonly name = "SsrfError";
  readonly code: SsrfErrorCode;
  /** The URL that was refused, when one could be parsed. Credentials are never included. */
  readonly url: string | null;

  constructor(code: SsrfErrorCode, message: string, url: string | null = null) {
    super(message);
    this.code = code;
    this.url = url;
  }
}

/** The `code` of an error or of its `cause`, as set by Node, undici and this library. */
export function errorCode(error: unknown): string | undefined {
  const e = error as { code?: unknown; cause?: { code?: unknown } } | null | undefined;
  const code = e?.cause?.code ?? e?.code;
  return typeof code === "string" ? code : undefined;
}
