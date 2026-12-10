// Install keys (SPEC.md section 11): one value for every site of an account. The gate reports the host it serves,
// answers Stilebase's proof itself, and decides with the site key Stilebase hands back for the key's primary site.

import { isRecord } from "./protocol.js";
import { hmacHex, parseSiteKey } from "./signing.js";

export const PROOF_PATH = "/.well-known/stilebase-verify.txt";
const NONCE = /^[A-Za-z0-9_-]{1,128}$/;
const SIGNATURE = /^[0-9a-f]{64}$/;
const DOMAIN_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const STATUSES = new Set(["ready", "verifying", "failed", "ignored", "claimed", "waiting"]);
export const MIN_RETRY_SECONDS = 30;
export const UNREADABLE_RETRY_SECONDS = 60;
export const MAX_RETRY_SECONDS = 86400; // a day: a later retry_seconds is read as a day

/** The key's id (with dashes) and secret in an install key (`sbi_<32 hex>_<64 hex>`), or null when it isn't one. */
export function parseInstallKey(key: string): { keyId: string; secret: string } | null {
  const match = /^sbi_([0-9a-f]{32})_([0-9a-f]{64})$/.exec(key.trim());
  if (!match) return null;
  const hex = match[1]!;
  const keyId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  return { keyId, secret: `sbisec_${match[2]!}` };
}

/** A request's host as the gate reports it: trimmed, lowercased, a default port and then a trailing dot dropped. */
export function normalizeHost(host: string): string {
  let value = host.trim().toLowerCase();
  for (const port of [":443", ":80"]) {
    if (value.endsWith(port) && (!value.startsWith("[") || value.endsWith(`]${port}`))) {
      value = value.slice(0, -port.length);
      break;
    }
  }
  if (!value.startsWith("[") && value.split(":").length === 2) {
    const [name, port] = value.split(":") as [string, string];
    return `${name.replace(/\.+$/, "")}:${port}`;
  }
  return value.replace(/\.+$/, "");
}

/** STILEBASE_DOMAIN: a bare domain (lowercased), or null when it isn't one. */
export function bareDomain(value: string): string | null {
  const domain = value.trim().toLowerCase();
  if (!domain || domain.length > 253) return null;
  const labels = domain.split(".");
  return labels.length >= 2 && labels.every((label) => DOMAIN_LABEL.test(label)) ? domain : null;
}

/** The body of the proof's answer when `path` is a valid challenge for `host`; null otherwise (the request goes on). */
export async function proofAnswer(secret: string, host: string, method: string, path: string): Promise<string | null> {
  const upper = method.toUpperCase();
  if ((upper !== "GET" && upper !== "HEAD") || !host) return null;
  const at = path.indexOf("?");
  if (at < 0 || path.slice(0, at) !== PROOF_PATH) return null;
  let n: string | null;
  let s: string | null;
  try {
    const query = new URLSearchParams(path.slice(at + 1));
    n = query.get("n");
    s = query.get("s");
  } catch {
    return null;
  }
  if (!n || !s || !NONCE.test(n) || !SIGNATURE.test(s)) return null;
  if (!sameText(await hmacHex(secret, `challenge:${host}:${n}`), s)) return null;
  return `stilebase-verify=${await hmacHex(secret, `verify:${host}:${n}`)}`;
}

/** The primary site an enroll answer names, the reported host's own site when it's `ready`, and when to ask again
 * about the host reported (SPEC.md section 11). */
export interface EnrollAnswer {
  primary: { host: string; gatewayId: string; secret: string; siteKey: string } | null;
  own: { gatewayId: string; secret: string; siteKey: string } | null;
  askAgainSeconds: number;
  /** false: not a JSON object with a known `status`, a failed call (its wait holds every enroll call of the key) */
  readable: boolean;
}

export function readEnrollAnswer(document: unknown): EnrollAnswer {
  if (!isRecord(document) || typeof document.status !== "string" || !STATUSES.has(document.status)) {
    return { primary: null, own: null, askAgainSeconds: UNREADABLE_RETRY_SECONDS, readable: false };
  }
  const retry = document.retry_seconds;
  const askAgainSeconds =
    typeof retry === "number" && Number.isFinite(retry)
      ? Math.min(MAX_RETRY_SECONDS, Math.max(MIN_RETRY_SECONDS, Math.ceil(retry)))
      : UNREADABLE_RETRY_SECONDS;
  return { primary: primaryOf(document.primary), own: document.status === "ready" ? siteOf(document) : null, askAgainSeconds, readable: true };
}

function siteOf(value: Record<string, unknown>): EnrollAnswer["own"] {
  if (typeof value.site_key !== "string" || typeof value.gateway_id !== "string") return null;
  const site = parseSiteKey(value.site_key);
  if (!site || site.gatewayId !== value.gateway_id.toLowerCase()) return null;
  return { gatewayId: site.gatewayId, secret: site.secret, siteKey: value.site_key.trim() };
}

function primaryOf(value: unknown): EnrollAnswer["primary"] {
  if (!isRecord(value) || typeof value.host !== "string" || typeof value.site_key !== "string" || typeof value.gateway_id !== "string") return null;
  const site = parseSiteKey(value.site_key);
  if (!site || site.gatewayId !== value.gateway_id.toLowerCase()) return null;
  return { host: value.host, gatewayId: site.gatewayId, secret: site.secret, siteKey: value.site_key.trim() };
}

/** A failed enroll call's wait: the answer's Retry-After (30 to 3600), else 60, or 3600 after a 401. */
export function failedRetrySeconds(status: number, retryAfter: string | null): number {
  const given = retryAfter !== null && /^\d+$/.test(retryAfter.trim()) ? Number(retryAfter.trim()) : null;
  if (given !== null) return Math.min(3600, Math.max(MIN_RETRY_SECONDS, given));
  return status === 401 ? 3600 : UNREADABLE_RETRY_SECONDS;
}

/** A random nonce for an enroll call: 32 lowercase hex. */
export function newNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Equal strings, compared without stopping at the first difference. */
function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
