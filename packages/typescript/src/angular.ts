import { utf8ToBytes } from "@noble/hashes/utils";
import { canonicalizeQuery } from "./canonical.js";
import { CalckSession } from "./session.js";

export interface AngularHttpRequestLike {
  method: string;
  url: string;
  body: unknown;
  clone(update: { setHeaders: Record<string, string> }): AngularHttpRequestLike;
}

/**
 * Factory for an Angular / Ionic functional HttpInterceptorFn.
 * Usage: `provideHttpClient(withInterceptors([createCalckInterceptor(() => session)]))`
 */
export function createCalckInterceptor(getSession: () => CalckSession | null) {
  return (req: AngularHttpRequestLike, next: (r: AngularHttpRequestLike) => unknown) => {
    const session = getSession();
    if (!session) return next(req);

    const urlObj = new URL(req.url, "http://localhost");
    const params: Array<[string, string]> = [];
    urlObj.searchParams.forEach((v, k) => params.push([k, v]));
    const sortedQuery = canonicalizeQuery(params);

    const bodyBytes =
      req.body instanceof Uint8Array
        ? req.body
        : req.body == null
          ? new Uint8Array(0)
          : utf8ToBytes(typeof req.body === "string" ? req.body : JSON.stringify(req.body));

    const ts = Math.floor(Date.now() / 1000);
    const { token, canonicalPayload } = session.signRequest(ts, req.method, urlObj.pathname, sortedQuery, bodyBytes);
    const prevHash = canonicalPayload.split("\n")[9];

    const signedReq = req.clone({
      setHeaders: {
        Authorization: token.toCompactString(),
        "X-Calck-Ts": String(ts),
        "X-Calck-Prev-Hash": prevHash,
      },
    });
    return next(signedReq);
  };
}
