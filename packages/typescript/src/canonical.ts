import { utf8ToBytes } from "@noble/hashes/utils";
import { sha256Hex } from "./crypto.js";

const UNRESERVED = /^[A-Za-z0-9\-._~]$/;

export function rfc3986Encode(input: string): string {
  const bytes = utf8ToBytes(input);
  let out = "";
  for (const b of bytes) {
    const ch = String.fromCharCode(b);
    if (UNRESERVED.test(ch)) {
      out += ch;
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

export function canonicalizeQuery(params: Array<[string, string]>): string {
  if (params.length === 0) return "";
  const encoded = params.map(([k, v]): [string, string] => [rfc3986Encode(k), rfc3986Encode(v)]);
  encoded.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return encoded.map(([k, v]) => `${k}=${v}`).join("&");
}

export function canonicalizeRawQuery(rawQuery: string): string {
  const trimmed = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (trimmed.length === 0) return "";
  const params: Array<[string, string]> = [];
  new URLSearchParams(trimmed).forEach((v, k) => params.push([k, v]));
  return canonicalizeQuery(params);
}

export function computePrevSigHash(sessionId: string, seq: number, prevSig?: string): string {
  if (seq === 1) {
    return sha256Hex(utf8ToBytes(sessionId));
  }
  return sha256Hex(utf8ToBytes(prevSig ?? ""));
}

export function buildCanonicalPayload(
  sessionId: string,
  epoch: number,
  seq: number,
  timestampUtcUnix: number,
  method: string,
  path: string,
  sortedQueryString: string,
  bodySha256Hex: string,
  prevSigSha256Hex: string
): string {
  const canonicalPath = path.length === 0 ? "/" : path;
  return [
    "calck-v1",
    sessionId,
    String(epoch),
    String(seq),
    String(timestampUtcUnix),
    method.toUpperCase(),
    canonicalPath,
    sortedQueryString,
    bodySha256Hex,
    prevSigSha256Hex,
  ].join("\n");
}
