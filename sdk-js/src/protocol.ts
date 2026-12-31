// What a gate says to Stilebase and how it reads the answers (SPEC.md). No decisions here: who's an agent, prices and
// payments are Stilebase's; conformance/vectors.json holds the cases every implementation must agree on.

/** The settings a gate runs on: GET /v1/gate/sites/{id}/settings (SPEC.md section 3). */
export interface GateSettings {
  settings_version: number;
  enabled: boolean;
  refresh_seconds: number;
  timeout_ms: number;
  settle_timeout_ms: number;
  breaker: { failures: number; open_seconds: number };
  remember_by: string[];
  cache_max_entries: number;
  strip_headers: string[];
  forward_cookies: string[];
  skip_paths: { prefixes: string[]; extensions: string[] };
  settle_after: { max_bytes: number };
}

/** What a gate needs to know about a request, whatever the framework. */
export interface GateRequest {
  method: string;
  /** The path with the query, as the framework gives it; never the host. */
  path: string;
  /** How the app was reached: "https" or "http" (sent as https while assumeHttps, behind a TLS-terminating proxy). */
  scheme: string;
  /** Every header as received, in order (names in any case). */
  headers: Array<[string, string]>;
  /** The host the request came to (Fetch-API runtimes: the URL's); otherwise the Host header is read. Install keys only. */
  host?: string | null;
  /** The visitor's address, as far as it can be trusted (see the ipHeader option). */
  ip?: string | null;
  /** What the edge knows (Cloudflare's request.cf): "HTTP/1.1", "HTTP/2"…, and the network's AS number. */
  httpProtocol?: string | null;
  asn?: number | null;
}

export const SETTINGS_VERSION = 1;
const ALWAYS_STRIPPED = ["cookie", "authorization", "proxy-authorization"];
const MAX_HEADERS = 100;

const DEFAULTS: GateSettings = {
  settings_version: SETTINGS_VERSION,
  enabled: true,
  refresh_seconds: 300,
  timeout_ms: 1000,
  settle_timeout_ms: 65_000,
  breaker: { failures: 5, open_seconds: 30 },
  remember_by: ["client_ip", "user-agent", "path"],
  cache_max_entries: 10_000,
  strip_headers: [],
  forward_cookies: [],
  skip_paths: { prefixes: [], extensions: [] },
  settle_after: { max_bytes: 10_485_760 },
};

/** A settings document from Stilebase (SPEC.md section 3, conformance `settings`): null when it isn't one this version
 * reads; otherwise every field that's missing or malformed takes its default. */
export function parseSettings(value: unknown): GateSettings | null {
  if (!isRecord(value) || value.settings_version !== SETTINGS_VERSION || typeof value.enabled !== "boolean") return null;
  const breaker = isRecord(value.breaker) ? value.breaker : {};
  const skip = isRecord(value.skip_paths) ? value.skip_paths : {};
  const settle = isRecord(value.settle_after) ? value.settle_after : {};
  return {
    settings_version: SETTINGS_VERSION,
    enabled: value.enabled,
    refresh_seconds: positive(value.refresh_seconds, DEFAULTS.refresh_seconds),
    timeout_ms: positive(value.timeout_ms, DEFAULTS.timeout_ms),
    settle_timeout_ms: positive(value.settle_timeout_ms, DEFAULTS.settle_timeout_ms),
    breaker: { failures: positive(breaker.failures, DEFAULTS.breaker.failures), open_seconds: positive(breaker.open_seconds, DEFAULTS.breaker.open_seconds) },
    remember_by: nonEmpty(strings(value.remember_by, DEFAULTS.remember_by), DEFAULTS.remember_by),
    cache_max_entries: positive(value.cache_max_entries, DEFAULTS.cache_max_entries),
    strip_headers: strings(value.strip_headers, []),
    forward_cookies: strings(value.forward_cookies, []),
    skip_paths: { prefixes: strings(skip.prefixes, []), extensions: strings(skip.extensions, []) },
    settle_after: { max_bytes: positive(settle.max_bytes, DEFAULTS.settle_after.max_bytes) },
  };
}

/** The settings when there are none to read (settling a payment whose settings were dropped meanwhile). */
export function defaultSettings(): GateSettings {
  return structuredClone(DEFAULTS);
}

function positive(value: unknown, fallback: number): number {
  return Number.isInteger(value) && (value as number) > 0 ? (value as number) : fallback;
}

function nonEmpty(list: string[], fallback: string[]): string[] {
  return list.length ? list : fallback; // a remember key of nothing would let one pass serve everyone
}

function strings(value: unknown, fallback: string[]): string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string") ? (value as string[]) : fallback;
}

/** Whether a request passes without asking (SPEC.md section 5): matched as the site's router will read it, so a page
 * can't pass for a file. No decoding: any percent-encoding, `;`, `\`, `..` or control character means "ask". */
export function skipped(path: string, skip: GateSettings["skip_paths"]): boolean {
  if (path.includes("#")) return false; // no client sends one, and servers differ on what follows it
  const bare = path.split("?")[0]!;
  if (/[%;\\]/.test(bare) || bare.includes("..") || [...bare].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)) return false;
  const lower = bare.toLowerCase();
  if (skip.prefixes.some((prefix) => prefix && lower.startsWith(prefix.toLowerCase()))) return true;
  const last = lower.slice(lower.lastIndexOf("/") + 1);
  return skip.extensions.some((ext) => ext && last.endsWith(ext.toLowerCase()) && last.length > ext.length);
}

// Headers some servers take the page from; read as they do, `X_Original_URL` and `X.Original.URL` being the same name.
const PAGE_HEADERS = new Set(["x-original-url", "x-rewrite-url"]);

/** Whether a header names a page other than the address asked for (SPEC.md section 5): Stilebase decides. */
export function namesAnotherPage(request: GateRequest): boolean {
  const path = withSlash(request.path);
  return request.headers.some(([name, value]) => PAGE_HEADERS.has(name.toLowerCase().replace(/[^a-z0-9]/g, "-")) && value !== path);
}

/** The value a remember key is the SHA-256 of (SPEC.md section 6, step 3): the remember_by fields joined with "\n". */
export function rememberMaterial(request: GateRequest, by: string[]): string {
  return by
    .map((field) => {
      if (field === "client_ip") return normalizeIp(request.ip) ?? "";
      if (field === "path") return withSlash(request.path);
      return header(request, field) ?? "";
    })
    .join("\n");
}

/** The request's payment header (PAYMENT-SIGNATURE, else the v1 X-PAYMENT); an empty one is none. */
export function paymentOf(request: GateRequest): string | null {
  return header(request, "payment-signature") || header(request, "x-payment") || null;
}

/** The decide body for a request (SPEC.md section 6, step 4; conformance decide_bodies). */
export function decideBody(request: GateRequest, settings: GateSettings, assumeHttps: boolean): Record<string, unknown> {
  // Credentials are never sent, whatever the settings say (strip_headers adds to these, never removes them).
  const strip = new Set([...ALWAYS_STRIPPED, ...settings.strip_headers.map((h) => h.toLowerCase())]);
  const headers: Array<[string, string]> = [];
  let credentials = false;
  for (const [name, value] of request.headers) {
    const lower = name.toLowerCase();
    if (lower === "cookie" || lower === "authorization") credentials = true;
    if (!strip.has(lower) && headers.length < MAX_HEADERS) headers.push([lower, value]);
  }
  const body: Record<string, unknown> = {
    request: { method: request.method.toUpperCase(), scheme: assumeHttps ? "https" : request.scheme.toLowerCase(), path: withSlash(request.path) },
    client_ip: normalizeIp(request.ip),
    headers,
    cookies: forwardedCookies(request, settings.forward_cookies),
    credentials,
  };
  const edge: Record<string, unknown> = {};
  if (request.asn != null) edge.asn = request.asn;
  if (request.httpProtocol != null) edge.http_protocol = request.httpProtocol;
  if (Object.keys(edge).length) body.edge = edge; // only the fields known
  return body;
}

function withSlash(path: string): string {
  return path.startsWith("/") ? path : `/${path}`;
}

function forwardedCookies(request: GateRequest, names: string[]): Record<string, string> {
  const wanted = new Set(names);
  const found: Record<string, string> = {};
  for (const [name, value] of request.headers) {
    if (name.toLowerCase() !== "cookie") continue;
    for (const pair of value.split(";")) {
      const at = pair.indexOf("=");
      if (at < 0) continue;
      const key = pair.slice(0, at).trim();
      if (wanted.has(key) && !(key in found)) found[key] = pair.slice(at + 1).trim();
    }
  }
  return found;
}

/** What Stilebase said, as a gate acts on it (SPEC.md section 6, step 5; conformance answers). */
export type Answer =
  | { kind: "pass"; rememberSeconds: number | null; responseHeaders: Record<string, string>; capture: Capture | null }
  | { kind: "respond"; status: number; headers: Record<string, string>; body: string }
  | { kind: "settle_after"; maxBytes: number; responseHeaders: Record<string, string>; capture: Capture | null }
  | { kind: "unknown_payment"; retryAfter: number }
  | { kind: "unusable" };

export interface Capture {
  token: string;
  maxBytes: number;
}

/** Reads decide's (or settle's) answer (SPEC.md section 6 step 5, conformance `answers`); anything a gate can't act on is
 * "unusable". */
export function readAnswer(status: number, body: unknown): Answer {
  if (status !== 200 || !isRecord(body)) return { kind: "unusable" };
  const capture = readCapture(body.capture);
  switch (body.action) {
    case "pass": {
      const headers = body.response_headers === undefined ? {} : stringRecord(body.response_headers);
      if (headers === null) return { kind: "unusable" };
      if (body.settle_after !== undefined) {
        if (!isRecord(body.settle_after)) return { kind: "unusable" }; // a field of the wrong type
        const max = body.settle_after.max_bytes;
        return Number.isInteger(max) && (max as number) > 0 ? { kind: "settle_after", maxBytes: max as number, responseHeaders: headers, capture } : { kind: "unusable" };
      }
      const seconds = isRecord(body.remember) ? body.remember.seconds : undefined;
      const remember = Number.isInteger(seconds) && (seconds as number) > 0 ? (seconds as number) : null;
      return { kind: "pass", rememberSeconds: remember, responseHeaders: headers, capture };
    }
    case "respond": {
      const headers = body.headers === undefined || body.headers === null ? {} : stringRecord(body.headers);
      const text = body.body === undefined ? "" : body.body;
      const ok = Number.isInteger(body.status) && (body.status as number) >= 200 && (body.status as number) <= 599;
      if (!ok || headers === null || typeof text !== "string") return { kind: "unusable" };
      return { kind: "respond", status: body.status as number, headers, body: text };
    }
    case "unknown_payment": {
      const after = body.retry_after;
      return { kind: "unknown_payment", retryAfter: Number.isInteger(after) && (after as number) >= 1 && (after as number) <= 3600 ? (after as number) : 5 };
    }
    default:
      return { kind: "unusable" };
  }
}

function readCapture(value: unknown): Capture | null {
  if (!isRecord(value) || typeof value.token !== "string" || !Number.isInteger(value.max_bytes) || (value.max_bytes as number) <= 0) return null;
  return { token: value.token, maxBytes: value.max_bytes as number };
}

/** Headers from Stilebase: null when a value isn't a string (a field of the wrong type); otherwise only those every
 * server accepts (SPEC.md section 6 step 5): a token name, a printable-ASCII value without surrounding space, and never
 * a hop-by-hop header or a length (the adapter sets the real one). */
function stringRecord(value: unknown): Record<string, string> | null {
  if (!isRecord(value)) return null;
  const entries = Object.entries(value);
  if (!entries.every(([, v]) => typeof v === "string")) return null;
  return Object.fromEntries(entries.filter(([name, v]) => acceptedHeader(name, v as string))) as Record<string, string>;
}

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HEADER_VALUE = /^(?:[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?)?$/;
const NEVER_SENT = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "content-length",
]);

export function acceptedHeader(name: string, value: string): boolean {
  return HEADER_NAME.test(name) && HEADER_VALUE.test(value) && !NEVER_SENT.has(name.toLowerCase());
}

export function header(request: GateRequest, name: string): string | null {
  const lower = name.toLowerCase();
  const found = request.headers.filter(([n]) => n.toLowerCase() === lower).map(([, v]) => v);
  return found.length ? found.join(", ") : null;
}

/** The visitor's address as the operators' lists hold it: trimmed; ::ffff:1.2.3.4 is 1.2.3.4 (conformance client_ips). */
export function normalizeIp(value: string | null | undefined): string | null {
  const trimmed = (value ?? "").trim();
  if (!trimmed) return null;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(trimmed);
  return mapped ? mapped[1]! : trimmed;
}

// The visitor's address from a header (SPEC.md section 4, conformance header_addresses).

/** An address or a range of them ("10.0.0.0/8", "fd00::/8", or one address), for trusted proxies. */
export interface Network {
  v6: boolean;
  base: bigint;
  bits: number;
}

const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);

/** The longest an address can be written (ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255). */
const MAX_ADDRESS = 45;
const ULA = 0x7en; // fc00::/7, IPv6's private addresses: their top 7 bits

/** An address as a number (IPv4-mapped IPv6 as IPv4), or null when it isn't one. */
export function parseIp(text: string | null | undefined): { v6: boolean; value: bigint } | null {
  const ip = normalizeIp(text);
  if (!ip || ip.length > MAX_ADDRESS) return null; // a visitor's long text never reaches a pattern
  if (IPV4.test(ip)) return { v6: false, value: ip.split(".").reduce((a, p) => (a << 8n) | BigInt(p), 0n) };
  if (!ip.includes(":") || !/^[0-9a-f:.]+$/i.test(ip)) return null;
  let groupsText = ip;
  const colon = ip.lastIndexOf(":");
  const tail = ip.slice(colon + 1);
  if (tail.includes(".")) {
    // an IPv4 tail (64:ff9b::1.2.3.4) is the last two groups
    if (!IPV4.test(tail)) return null;
    const v4 = tail.split(".").reduce((a, p) => (a << 8n) | BigInt(p), 0n);
    groupsText = `${ip.slice(0, colon + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = groupsText.split("::");
  if (halves.length > 2) return null;
  const groups = (half: string): string[] | null => {
    if (half === "") return [];
    const parts = half.split(":");
    return parts.every((g) => /^[0-9a-f]{1,4}$/i.test(g)) ? parts : null;
  };
  const left = groups(halves[0]!);
  const right = halves.length === 2 ? groups(halves[1]!) : [];
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const all = [...left, ...Array<string>(missing).fill("0"), ...right];
  return { v6: true, value: all.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n) };
}

/** Trusted proxies from a list (an array, or a string of entries separated by commas or spaces); entries that aren't
 * an address or a range, or too wide (IPv4 wider than /8, IPv6 than /32 or, private, /8), are left out. */
export function parseNetworks(given: string | readonly string[] | null | undefined, ignored: string[] = []): Network[] {
  const entries = typeof given === "string" ? given.split(/[\s,]+/) : (given ?? []);
  const networks: Network[] = [];
  for (const entry of entries) {
    if (typeof entry !== "string") {
      ignored.push(String(entry));
      continue;
    }
    if (!entry.trim()) continue;
    const network = parseNetwork(entry.trim());
    if (network) networks.push(network);
    else ignored.push(entry.trim());
  }
  return networks;
}

function parseNetwork(entry: string): Network | null {
  const [address, length, extra] = entry.split("/");
  const ip = parseIp(address);
  if (!ip || extra !== undefined) return null;
  if (length !== undefined && !/^(0|[1-9]\d{0,2})$/.test(length)) return null;
  const width = ip.v6 ? 128 : 32;
  // an IPv4-mapped range (::ffff:10.0.0.0/104) is the IPv4 range under it (10.0.0.0/8)
  const mapped = !ip.v6 && address!.includes(":");
  const bits = length === undefined ? width : Number(length) - (mapped ? 96 : 0);
  if (bits > width) return null;
  const shift = BigInt(width - bits);
  // Too wide would trust what the visitor writes: IPv4 /8 at most; IPv6 /32, or /8 inside its private fc00::/7.
  const floor = !ip.v6 ? 8 : bits >= 7 && ip.value >> 121n === ULA ? 8 : 32;
  if (bits < floor) return null;
  return { v6: ip.v6, base: (ip.value >> shift) << shift, bits };
}

function trusted(address: string, networks: readonly Network[]): boolean {
  const ip = parseIp(address);
  if (!ip) return false;
  return networks.some((n) => {
    if (n.v6 !== ip.v6) return false;
    const shift = BigInt((ip.v6 ? 128 : 32) - n.bits);
    return ip.value >> shift === n.base >> shift;
  });
}

/** CloudFront-Viewer-Address: ip:port (IPv6 too, without brackets; [ip]:port accepted), the port dropped. */
export function withoutPort(value: string): string | null {
  const v = value.trim();
  if (v.startsWith("[")) return /^\[([^\]]+)\](?::\d+)?$/.exec(v)?.[1] ?? null;
  const colon = v.lastIndexOf(":");
  if (colon <= 0 || !/^\d+$/.test(v.slice(colon + 1))) return null;
  return v.slice(0, colon);
}

/** The visitor's address from a header the owner's proxy or CDN sets (its lines joined with ", ", in order):
 * CloudFront-Viewer-Address without its port; from a list (X-Forwarded-For), walking from the right, the first entry
 * not among the trusted proxies (the entries before it are the visitor's to write), the leftmost when every one is.
 * Not an address: null. */
export function headerAddress(value: string | null | undefined, name: string, trustedProxies: readonly Network[] = []): string | null {
  if (value === null || value === undefined) return null;
  const address = (text: string | null | undefined): string | null => (parseIp(text) ? normalizeIp(text) : null);
  if (name.trim().toLowerCase() === "cloudfront-viewer-address") return value.includes(",") ? null : address(withoutPort(value));
  const entries = value.split(",").map((e) => e.trim());
  let i = entries.length - 1;
  while (i > 0 && trusted(entries[i]!, trustedProxies)) i--;
  return address(entries[i]);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// What a gate sends (SPEC.md section 10, conformance answers_sent): one place for every adapter.

/** The site's headers with each overlay's replacing same-name ones (case-insensitive); names lowercased, the order of
 * first appearance kept, a header the site repeats (set-cookie) kept as it is unless an overlay replaces it. */
export function mergeHeaders(site: Iterable<[string, string]>, ...overlays: Array<Record<string, string>>): Array<[string, string]> {
  const replaced = new Map<string, string>();
  for (const overlay of overlays) for (const [name, value] of Object.entries(overlay)) replaced.set(name.toLowerCase(), value);
  const sent: Array<[string, string]> = [];
  const done = new Set<string>();
  for (const [name, value] of site) {
    const lower = name.toLowerCase();
    if (!replaced.has(lower)) sent.push([lower, value]);
    else if (!done.has(lower)) {
      sent.push([lower, replaced.get(lower)!]);
      done.add(lower);
    }
  }
  for (const [name, value] of replaced) if (!done.has(name)) sent.push([name, value]);
  return sent;
}

/** Whether an answer with this status may carry a body: not 204, 205 or 304. */
export function bodyAllowed(status: number): boolean {
  return status !== 204 && status !== 205 && status !== 304;
}

/** A capture's headers: never the cookies the site sets. */
export function captureHeaders(headers: Iterable<[string, string]>): Array<[string, string]> {
  return [...headers].map(([n, v]) => [n.toLowerCase(), v] as [string, string]).filter(([n]) => n !== "set-cookie" && n !== "set-cookie2");
}

/** An answer the gate sends itself. */
export interface Sent {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const OWN = { "content-type": "application/json", "cache-control": "no-store" };

/** A payment whose outcome isn't known: never "not charged", never the page. */
export function unknownPaymentAnswer(retryAfter: number): Sent {
  return { status: 503, headers: { ...OWN, "retry-after": String(retryAfter) }, body: JSON.stringify({ error: "payment_outcome_unknown" }) };
}

/** A paid answer the gate can't hold (too large, a protocol switch): not settled. */
export function notPayableAnswer(): Sent {
  return { status: 502, headers: { ...OWN }, body: JSON.stringify({ error: "answer_not_payable" }) };
}

/** Stilebase's `respond`, never kept by a cache in front of the site. */
export function respondAnswer(status: number, headers: Record<string, string>, body: string): Sent {
  const merged = Object.fromEntries(mergeHeaders(Object.entries(headers), { "cache-control": "no-store" }));
  return { status, headers: merged, body: bodyAllowed(status) ? body : "" };
}

/** Keeps the first `max` bytes of what passes through and counts all of it (a capture's copy, a held answer). */
export class Copy {
  private readonly chunks: Uint8Array[] = [];
  private kept = 0;
  size = 0;

  constructor(readonly max: number) {}

  add(chunk: Uint8Array): void {
    this.size += chunk.byteLength;
    if (this.kept < this.max) {
      // A copy of the bytes (a Node Buffer's slice is a view the route may refill).
      const part = Uint8Array.prototype.slice.call(chunk, 0, this.max - this.kept);
      this.chunks.push(part);
      this.kept += part.byteLength;
    }
  }

  get truncated(): boolean {
    return this.size > this.max;
  }

  bytes(): Uint8Array {
    if (this.chunks.length === 1) return this.chunks[0]!; // already a copy: no second one
    const out = new Uint8Array(this.kept);
    let at = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, at);
      at += chunk.byteLength;
    }
    return out;
  }
}
