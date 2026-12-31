// The gate, framework-neutral (SPEC.md). It has no logic of its own: it forwards each request to Stilebase, does what
// the answer says, and lets the request through when anything goes wrong. A payment is settled only after the site
// answered (the adapter holds the answer); `capture` copies an answer for AgentView.

import {
  type Answer,
  type Capture,
  type GateRequest,
  type GateSettings,
  type Network,
  decideBody,
  defaultSettings,
  notPayableAnswer,
  respondAnswer,
  unknownPaymentAnswer,
  isRecord,
  parseSettings,
  parseIp,
  parseNetworks,
  paymentOf,
  readAnswer,
  captureHeaders,
  rememberMaterial,
  namesAnotherPage,
  skipped,
} from "./protocol.js";
import {
  type EnrollSite,
  bareDomain,
  failedRetrySeconds,
  listedDomain,
  newNonce,
  normalizeHost,
  parseDomains,
  parseInstallKey,
  proofAnswer,
  readEnrollAnswer,
  siteFor,
} from "./install.js";
import { base64Bytes, parseSiteKey, sha256Hex, signedHeaders } from "./signing.js";
import { PACKAGE, VERSION } from "./version.js";

export const DEFAULT_API_URL = "https://stilebase.com";
const SETTINGS_TIMEOUT_MS = 3_000;
const RETRY_WITHOUT_SETTINGS_MS = 30_000;
const MIN_REFRESH_MS = 30_000;
const CAPTURE_TIMEOUT_MS = 10_000;
const MAX_CAPTURES_WAITING = 20;
const UNKNOWN_RETRY_SECONDS = 5;
const EMPTY = new Uint8Array();
const MAX_ASKING = 1000;
// Install keys (SPEC.md section 11).
const ENROLL_EVERY_MS = 10_000; // at most one enroll call this often
const MAX_HOSTS = 8; // hosts kept while the key has no primary, the least often seen out
const MAX_DROPPED = 64; // dropped hosts whose wait is kept, should they come back
const COLLECT_HEADER = "stilebase-collect"; // AgentView's signed collector (SPEC.md section 4)
// A decision cut off by its budget isn't aborted: it runs on, at most this long, so the connection it was opening is
// there for the next request (aborting it would make every call after an idle spell start, and lose, a new handshake).
const KEEP_CONNECTING_MS = 5_000; // the late call in all (a handshake and a slow answer); few sockets held in an outage
const started = Date.now() - (globalThis.performance?.now() ?? 0);
/** Milliseconds on a clock that never goes back (performance.now), shaped like Date.now. */
const monotonic = () => (globalThis.performance ? started + globalThis.performance.now() : Date.now());

export interface GateOptions {
  /** The site key (sbk_…) or install key (sbi_…) from Stilebase. Default: the STILEBASE_KEY environment variable. */
  key?: string;
  /** With an install key: the site's domain, reported instead of each request's host. Default: STILEBASE_DOMAIN. */
  domain?: string;
  /** With an install key: the domains this gate serves, each decided with its own site (comma or space separated, or a
   * list). Default: STILEBASE_DOMAINS. */
  domains?: string | readonly string[];
  /** Stilebase's API. Default: STILEBASE_API_URL, else https://stilebase.com. */
  apiUrl?: string;
  /** Every request passes and nothing is asked. Default: STILEBASE_DISABLED=1. */
  disabled?: boolean;
  /** Send the scheme as https whatever the app sees (behind a TLS-terminating proxy). Default true. */
  assumeHttps?: boolean;
  /** Where the gate reports what went wrong. Default: a console warning, at most once a minute per message. */
  onError?: (error: Error) => void;
  /** For tests: the fetch to reach Stilebase with, and the clock (both for intervals and for signing). */
  fetch?: typeof fetch;
  now?: () => number;
}

/** What the adapter does with a request. */
export type GateDecision =
  | { action: "pass"; responseHeaders: Record<string, string>; capture: Capture | null }
  | { action: "respond"; status: number; headers: Record<string, string>; body: string }
  /** A verified payment: hold the site's answer (at most maxBytes of body), then call `settle` with it. The settled
   * answer gets responseHeaders and settle's own. */
  | { action: "hold"; maxBytes: number; responseHeaders: Record<string, string>; capture: Capture | null; ticket: Ticket };

/** An answer the gate makes itself. */
export interface Respond {
  action: "respond";
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** What `settle` says to do with the held answer. */
export type SettleDecision = { action: "send"; responseHeaders: Record<string, string> } | Respond;

/** A held decision's request, as `settle` needs it again. */
export interface Ticket {
  readonly body: Record<string, unknown>;
}

/** The copy `capture` sends: what the site answered, as it went out. */
export interface CapturedAnswer {
  status: number;
  headers: Array<[string, string]>;
  body: Uint8Array; // at most the capture's maxBytes
  size: number; // the whole body's bytes
  truncated: boolean;
  ttfbMs: number;
}

/** Lets a runtime keep background work running after the response: Workers' ctx.waitUntil. */
export type WaitUntil = (task: Promise<unknown>) => void;

export interface Gate {
  /** What to do with this request. Never throws. */
  check(request: GateRequest, waitUntil?: WaitUntil): Promise<GateDecision>;
  /** Settle a held payment now that the site answered. Never throws. */
  settle(ticket: Ticket, delivery: { status: number; body: Uint8Array }): Promise<SettleDecision>;
  /** The answer when a paid body is larger than the gate holds: 502, nothing settled. */
  tooLarge(): Respond;
  /** Send a captured answer in the background (one at a time; dropped when too many wait or it fails). */
  capture(capture: Capture, answer: CapturedAnswer, waitUntil?: WaitUntil): void;
  /** Report a problem the way the gate reports its own (onError, else a console warning at most once a minute). */
  report(error: unknown): void;
}

/** A gate for your site. Adapters (express, fetch) wrap it; use it directly for anything else. */
export function createGate(options: GateOptions = {}, adapter = "core"): Gate {
  return new SiteGate(options, adapter);
}

const PASS: GateDecision = { action: "pass", responseHeaders: {}, capture: null };

type Seen = Map<string, { due: number; seen: number }>;

/** The host to drop when there are too many: never the one just seen; the one seen least often, one already asked
 * about (waiting for its retry) before one due among those, then the least recently seen. */
function leastSeen(hosts: Seen, just: string, now: number): string {
  let out: string | null = null;
  let rank = Infinity;
  for (const [host, { due, seen }] of hosts) {
    if (host === just) continue;
    const r = seen * 2 + (due > now ? 0 : 1);
    if (r < rank) [out, rank] = [host, r];
  }
  return out!;
}

/** The host to report: a due one seen most often, the most recently seen of those (made-up hosts are seen once). */
function mostSeen(hosts: Seen, now: number): string | null {
  let out: string | null = null;
  let most = 0;
  for (const [host, { due, seen }] of hosts) {
    if (due <= now && seen >= most) [out, most] = [host, seen];
  }
  return out;
}

type Site = { gatewayId: string; secret: string };

const sameSite = (a: Site | null, b: Site | null) => a !== null && b !== null && a.gatewayId === b.gatewayId && a.secret === b.secret;

/** What a gate keeps per gateway (SPEC.md section 11, "Kept per gateway"): the site key it calls with, the settings,
 * the breaker, remembered passes and decisions in flight. */
class Lane {
  settings: GateSettings | null = null;
  settingsAt = 0;
  settingsLoading: Promise<void> | null = null;
  settingsLoadingAt = 0;
  settingsStarted = 0; // generations: the latest load started, and the newest whose answer applied
  settingsApplied = 0;
  failures = 0; // the breaker: decisions failed in a row, when it's open until, and a half-open probe out
  openUntil = 0;
  probeUntil = 0; // the half-open probe out, and until when it counts as alive (0: none)
  readonly remembered = new Map<string, number>(); // remember key -> expires (ms), oldest first
  readonly asking = new Map<string, { answer: Promise<Answer>; since: number }>(); // decisions in flight

  constructor(public site: Site) {}
}

/** Who holds a site: the primary (a site key's own site, or an install key's primary), or a listed domain
 * (STILEBASE_DOMAIN, STILEBASE_DOMAINS), with when to enroll it again and the refusals followed for it. */
interface Slot {
  host: string | null; // the primary's host once named; a listed domain
  site: Site | null;
  askAt: number; // when to enroll its host again
  refusedFor: Site | null; // the site key a refusal (401, 404) last enrolled again for: once each
  refusals: number; // refusals followed, counted: one during an enroll call wins over that call's retry
  unanswered: boolean; // a refusal followed, not yet answered by a readable enroll answer begun after it
}

const slot = (host: string | null, site: Site | null = null): Slot => ({ host, site, askAt: 0, refusedFor: null, refusals: 0, unanswered: false });

class SiteGate implements Gate {
  private readonly install: { keyId: string; secret: string } | null;
  private readonly domain: string | null;
  private readonly primary: Slot; // decides every request without a listed domain, unless STILEBASE_DOMAIN is set
  private readonly listed = new Map<string, Slot>(); // listed domain -> its slot, in the list's order
  private readonly names: string[] = []; // the listed domains
  private readonly sentDomains: string[] | null = null; // what enroll calls carry (STILEBASE_DOMAINS set)
  private readonly lanes = new Map<string, Lane>(); // gateway id -> what's kept for it
  private nextEnrollAt = 0; // after a failed enroll call: no enroll call, for any host, before this
  // reported host -> when to ask about it again and how often it was seen, least recently seen first
  private readonly hosts = new Map<string, { due: number; seen: number }>();
  private readonly droppedDue = new Map<string, number>(); // dropped host -> its wait, kept should it come back
  // what each hold was decided with (the site may change before it settles); never on the ticket, which a site may log
  private readonly ticketSites = new WeakMap<Ticket, { lane: Lane; site: Site }>();
  private readonly captureLanes = new WeakMap<Capture, Lane>(); // the gateway each capture was asked by
  private enrollAt = 0; // the last enroll call started
  private enrolling: Promise<void> | null = null;
  private firstEnroll: { done: Promise<void>; at: number } | null = null;
  private readonly api: string;
  private readonly client: string;
  private readonly fetch: typeof fetch;
  private readonly now: () => number; // intervals: a clock that never goes back
  private readonly wall: () => number; // signing: the time of day
  private readonly disabled: boolean;
  private readonly assumeHttps: boolean;
  private readonly warned = new Map<string, number>();
  private captureQueue: Array<() => Promise<void>> = [];
  private drain: { active: number } | null = null; // the capture drain running, and when it last made progress

  constructor(
    private readonly options: GateOptions,
    adapter: string,
  ) {
    const key = options.key ?? env("STILEBASE_KEY") ?? "";
    const site = parseSiteKey(key);
    this.primary = slot(null);
    if (site) this.hold(this.primary, site);
    this.install = site ? null : parseInstallKey(key);
    const domain = options.domain ?? env("STILEBASE_DOMAIN") ?? "";
    this.domain = this.install && domain.trim() ? bareDomain(domain) : null;
    const value = options.domains ?? env("STILEBASE_DOMAINS") ?? "";
    const chosen = this.install ? parseDomains(value) : { domains: [], ignored: 0 };
    const combined = this.domain ? parseDomains([this.domain, ...chosen.domains]) : chosen;
    const listed = combined.domains;
    const ignored = chosen.ignored + (this.domain ? combined.ignored : 0); // STILEBASE_DOMAIN first can push the 50th out
    // Set at all (even to nothing usable): several sites, so the primary, maybe another client's, is never taken.
    if (chosen.domains.length || chosen.ignored) this.sentDomains = listed;
    for (const name of listed) {
      this.names.push(name);
      this.listed.set(name, slot(name));
    }
    this.api = (options.apiUrl || env("STILEBASE_API_URL") || DEFAULT_API_URL).replace(/\/+$/, "");
    this.client = `${PACKAGE}/${VERSION} gate/${adapter}`;
    this.disabled = options.disabled ?? switchedOff(env("STILEBASE_DISABLED"));
    this.assumeHttps = options.assumeHttps !== false;
    // Never a redirect (signed headers mustn't go elsewhere; a redirect is an answer like any other non-200).
    const given = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.fetch = (input, init) => given(input, { ...init, redirect: "manual" });
    this.now = options.now ?? monotonic;
    this.wall = options.now ?? Date.now;
    if (!site && !this.install && !this.disabled) {
      this.report(new Error(key ? "STILEBASE_KEY isn't a site key (sbk_…) or an install key (sbi_…): every request passes" : "STILEBASE_KEY isn't set: every request passes"));
    }
    if (this.install && domain.trim() && !this.domain && !this.disabled) {
      this.report(new Error("STILEBASE_DOMAIN isn't a bare domain (like example.com): each request's host is reported instead"));
    }
    if (site && (typeof value === "string" ? value.trim() : value.length) && !this.disabled) {
      this.report(new Error("STILEBASE_DOMAINS needs an install key (sbi_…): every request is decided with this site key's site"));
    }
    if (ignored && !this.disabled) {
      this.report(new Error(`STILEBASE_DOMAINS: ${ignored} entries ignored (not bare domains like example.com, or past the 50th)`));
    }
  }

  async check(request: GateRequest, waitUntil?: WaitUntil): Promise<GateDecision> {
    const payment = safe(() => paymentOf(request), null);
    try {
      return await this.decide(request, payment !== null, waitUntil);
    } catch (error) {
      this.report(error);
      return payment !== null ? unknownPayment(UNKNOWN_RETRY_SECONDS) : PASS;
    }
  }

  private async decide(request: GateRequest, paying: boolean, waitUntil?: WaitUntil): Promise<GateDecision> {
    if (this.disabled) return PASS;
    let host: string | null = null;
    let wait = SETTINGS_TIMEOUT_MS + 500;
    let holder = this.primary;
    if (this.install) {
      // A listed domain is decided with its own site, never another's; any other host as before (SPEC.md section 11).
      const given = normalizeHost(request.host ?? request.headers.find(([name]) => name.toLowerCase() === "host")?.[1] ?? "");
      const listed = this.names.length ? listedDomain(given, this.names) : null;
      holder = listed !== null ? this.listed.get(listed)! : this.fallback();
      // Several sites, no STILEBASE_DOMAIN: a host not listed passes at once, never reported nor proved (a visitor
      // picks the Host: reporting it would let anyone add hosts to an account's site).
      if (holder === this.primary && this.sentDomains) return PASS;
      host = listed ?? this.domain ?? given;
      const proof = await proofAnswer(this.install.secret, host, request.method, request.path);
      if (proof !== null) return respond(200, { "content-type": "text/plain; charset=utf-8" }, proof);
      this.enroll(holder === this.primary ? host : null, holder, waitUntil);
      // A cold start waits for its first enroll call and then the settings, within SETTINGS_TIMEOUT_MS in all.
      const first = this.firstEnroll;
      const left = () => Math.max(0, SETTINGS_TIMEOUT_MS - (this.now() - first!.at));
      if (first && !holder.site && left() > 0) {
        await withinBudget(first.done, left());
        wait = left();
      }
    }
    const lane = holder.site ? this.lanes.get(holder.site.gatewayId) : undefined;
    if (!lane) return PASS;
    const settings = await this.loadedSettings(lane, waitUntil, wait);
    if (!settings || !settings.enabled) return PASS;
    if (!paying && !namesAnotherPage(request) && skipped(request.path, settings.skip_paths)) return PASS;
    // The breaker: open, everyone passes (payments 503); half open, one request asks and the rest wait it out.
    // A probe not finished within its budget (plus a second) was cancelled by its runtime: the next request probes.
    let probe = 0;
    if (lane.openUntil) {
      if (this.now() < lane.openUntil || this.now() < lane.probeUntil) return paying ? unknownPayment(UNKNOWN_RETRY_SECONDS) : PASS;
      probe = lane.probeUntil = this.now() + (paying ? settings.settle_timeout_ms : settings.timeout_ms) + 1000;
    }
    try {
      return await this.decided(lane, request, settings, paying, probe, host, waitUntil);
    } finally {
      if (probe && lane.probeUntil === probe) lane.probeUntil = 0;
    }
  }

  /** The slot deciding requests that aren't to a listed domain: STILEBASE_DOMAIN's own site, else the primary (which,
   * with STILEBASE_DOMAINS, never holds a site: those requests pass). */
  private fallback(): Slot {
    return this.domain ? this.listed.get(this.domain)! : this.primary;
  }

  /** The slots enroll answers fill. With STILEBASE_DOMAINS and no STILEBASE_DOMAIN, never the primary: a host not
   * listed passes (the primary may be another client's site) and is only reported. */
  private slots(): Slot[] {
    return this.domain || this.sentDomains ? [...this.listed.values()] : [this.primary, ...this.listed.values()];
  }

  /** The lane still kept for its gateway (not one left since). */
  private live(lane: Lane): boolean {
    return this.lanes.get(lane.site.gatewayId) === lane;
  }

  /** `probe`: this request is the half-open probe (its deadline), 0 if not; a stale probe's outcome isn't counted. */
  private async decided(
    lane: Lane,
    request: GateRequest,
    settings: GateSettings,
    paying: boolean,
    probe: number,
    host: string | null,
    waitUntil?: WaitUntil,
  ): Promise<GateDecision> {
    const site = lane.site;
    const bodyOf = () => withHost(decideBody(request, settings, this.assumeHttps), host);

    const key = await sha256Hex(rememberMaterial(request, settings.remember_by));
    // Requests alike share one decision while it's in flight: GETs and HEADs only, keyed with the method too. Never
    // Stilebase's AgentView collector (its pass is its own, and a visitor's 402 isn't its answer), nor a request
    // without an address (visitors without one aren't told apart).
    const method = request.method.toUpperCase();
    const collector = request.headers.some(([name]) => name.toLowerCase() === COLLECT_HEADER);
    // Nor one whose headers name another page: which page the site serves isn't known here.
    const named = namesAnotherPage(request);
    const alike = !paying && !collector && !named && parseIp(request.ip) !== null && (method === "GET" || method === "HEAD");
    const shared = alike ? `${method} ${key}` : null;
    if (!paying && !named) {
      const expires = lane.remembered.get(key);
      if (expires !== undefined && expires > this.now()) return PASS;
      if (expires !== undefined) lane.remembered.delete(key);
    }

    const budget = paying ? settings.settle_timeout_ms : settings.timeout_ms;
    let answer: Answer;
    let body: Record<string, unknown> | null = null;
    // A shared decision waiting longer than its budget is forgotten: the runtime may have cancelled it.
    let inFlight = shared && probe === 0 ? lane.asking.get(shared) : undefined;
    if (inFlight && this.now() - inFlight.since > budget) {
      lane.asking.delete(shared!);
      inFlight = undefined;
    }
    if (inFlight) {
      answer = await withinBudget(inFlight.answer, budget);
      if (answer.kind === "pass") answer = { ...answer, capture: null, rememberSeconds: null }; // only the asker remembers or captures
    } else {
      body = bodyOf();
      const asked = this.ask(site, `/v1/gate/sites/${site.gatewayId}/decide`, body, Math.max(budget, KEEP_CONNECTING_MS));
      if (shared) {
        // Entries a runtime left behind (cancelled leaders) are swept once there are many.
        if (lane.asking.size > MAX_ASKING) for (const [k, e] of lane.asking) if (this.now() - e.since > budget) lane.asking.delete(k);
        const entry = { answer: asked, since: this.now() };
        lane.asking.set(shared, entry);
        void asked.finally(() => lane.asking.get(shared) === entry && lane.asking.delete(shared));
      }
      const late = { kind: "unusable" } as const;
      answer = await withinBudget(asked, budget, late);
      if (answer === late) {
        // Past the budget: the request goes on without Stilebase; the call finishes in the background.
        this.report(new Error(`Stilebase didn't answer within ${budget} ms`));
        if (waitUntil) waitUntil(asked);
      }
      // A probe forgotten as stale (another has started since) counts nothing; nor does an answer for a site the gate
      // has since left (an install key's site changed while it was asked).
      if (this.live(lane) && (probe === 0 || lane.probeUntil === probe)) this.breaker(lane, answer.kind !== "unusable", settings);
    }

    switch (answer.kind) {
      case "pass": {
        // Only a plain pass is remembered: one with headers or a capture is asked again.
        const plain = !named && !answer.capture && Object.keys(answer.responseHeaders).length === 0;
        const current = this.live(lane); // a site left meanwhile: its pass is this request's alone
        if (answer.rememberSeconds && !paying && plain && current) this.remember(lane, key, answer.rememberSeconds, settings.cache_max_entries);
        if (answer.capture) this.captureLanes.set(answer.capture, lane);
        return { action: "pass", responseHeaders: answer.responseHeaders, capture: answer.capture };
      }
      case "respond":
        return respond(answer.status, answer.headers, answer.body);
      case "settle_after": {
        const maxBytes = Math.min(answer.maxBytes, settings.settle_after.max_bytes);
        const ticket: Ticket = { body: body ?? bodyOf() };
        this.ticketSites.set(ticket, { lane, site });
        if (answer.capture) this.captureLanes.set(answer.capture, lane);
        return { action: "hold", maxBytes, responseHeaders: answer.responseHeaders, capture: answer.capture, ticket };
      }
      case "unknown_payment":
        return unknownPayment(answer.retryAfter);
      default:
        return paying ? unknownPayment(UNKNOWN_RETRY_SECONDS) : PASS;
    }
  }

  async settle(ticket: Ticket, delivery: { status: number; body: Uint8Array }): Promise<SettleDecision> {
    try {
      // A ticket the gate didn't hand out (copied by an adapter): the default site's, as capture does.
      // Never with several sites: the default may be another client's.
      const fallback = this.sentDomains ? null : this.fallback().site;
      const lane = fallback ? this.lanes.get(fallback.gatewayId) : undefined;
      const held = this.ticketSites.get(ticket) ?? (lane ? { lane, site: lane.site } : undefined);
      if (!held) return unknownPayment(UNKNOWN_RETRY_SECONDS);
      const site = held.site;
      const settings = held.lane.settings ?? defaultSettings(); // dropped meanwhile: the payment is still settled
      const payload = { ...ticket.body, delivery: { status: delivery.status, size: delivery.body.byteLength, sha256: await sha256Hex(delivery.body) } };
      const answer = await this.ask(site, `/v1/gate/sites/${site.gatewayId}/settle`, payload, settings.settle_timeout_ms);
      // A settle_after in a settle answer is ignored: it's a pass.
      if (answer.kind === "pass" || answer.kind === "settle_after") return { action: "send", responseHeaders: answer.responseHeaders };
      if (answer.kind === "respond") return respond(answer.status, answer.headers, answer.body);
      return unknownPayment(answer.kind === "unknown_payment" ? answer.retryAfter : UNKNOWN_RETRY_SECONDS);
    } catch (error) {
      this.report(error);
      return unknownPayment(UNKNOWN_RETRY_SECONDS);
    }
  }

  tooLarge(): Respond {
    return { action: "respond", ...notPayableAnswer() };
  }

  capture(capture: Capture, answer: CapturedAnswer, waitUntil?: WaitUntil): void {
    try {
      // The gateway that asked for it, with its key now; a capture the gate didn't hand out: the default site's (never
      // with several sites: it may be another client's).
      const fallback = this.sentDomains ? null : this.fallback().site;
      const lane = this.captureLanes.get(capture) ?? (fallback ? this.lanes.get(fallback.gatewayId) : undefined);
      if (!lane || this.captureQueue.length >= MAX_CAPTURES_WAITING) return;
      const site = lane.site;
      const send = async () => {
        const payload = {
          token: capture.token,
          status: answer.status,
          headers: captureHeaders(answer.headers),
          body: base64Bytes(answer.body),
          size: answer.size,
          truncated: answer.truncated,
          ttfb_ms: Math.round(answer.ttfbMs),
        };
        const response = await this.post(site.secret, `/v1/gate/sites/${site.gatewayId}/captures`, payload, CAPTURE_TIMEOUT_MS);
        discard(response);
      };
      this.captureQueue.push(send);
      const drain = this.drainCaptures();
      if (waitUntil) waitUntil(drain);
    } catch (error) {
      this.report(error);
    }
  }

  private async drainCaptures(): Promise<void> {
    // A drain quiet for longer than a capture's timeout was cancelled by its runtime (Workers): start another.
    if (this.drain && this.now() - this.drain.active < CAPTURE_TIMEOUT_MS * 2) return;
    const drain = { active: this.now() };
    this.drain = drain;
    try {
      while (this.captureQueue.length && this.drain === drain) {
        const next = this.captureQueue.shift()!;
        await next().catch((error: unknown) => this.report(error)); // a failure is dropped, never retried
        drain.active = this.now();
      }
    } finally {
      if (this.drain === drain) this.drain = null;
    }
  }

  /** A signed call whose answer is read as SPEC.md section 6 says; any failure is "unusable". */
  private async ask(site: Site, path: string, payload: Record<string, unknown>, budgetMs: number): Promise<Answer> {
    try {
      const response = await this.post(site.secret, path, payload, budgetMs);
      if (response.status !== 200) {
        if (response.status === 401 || response.status === 404) this.refused(site);
        discard(response);
        return { kind: "unusable" };
      }
      this.accepted(site);
      return readAnswer(200, await response.json());
    } catch (error) {
      this.report(error);
      return { kind: "unusable" };
    }
  }

  private breaker(lane: Lane, usable: boolean, settings: GateSettings): void {
    if (usable) {
      lane.failures = 0;
      lane.openUntil = 0;
      return;
    }
    // The count stays when it opens: after open_seconds, the next request's outcome closes or reopens it.
    lane.failures += 1;
    if (lane.failures >= Math.max(1, settings.breaker.failures) || lane.openUntil) lane.openUntil = this.now() + settings.breaker.open_seconds * 1000;
  }

  private remember(lane: Lane, key: string, seconds: number, max: number): void {
    lane.remembered.delete(key);
    while (lane.remembered.size >= Math.max(1, max)) lane.remembered.delete(lane.remembered.keys().next().value!);
    lane.remembered.set(key, this.now() + seconds * 1000);
  }

  /** The settings: fetched on the first request, then in the background every refresh_seconds (SPEC.md section 3). */
  private async loadedSettings(lane: Lane, waitUntil?: WaitUntil, waitMs = SETTINGS_TIMEOUT_MS + 500): Promise<GateSettings | null> {
    // A load past its own timeout never ends (a runtime cancelled the request that started it): start another.
    const fresh = !lane.settingsLoading || this.now() - lane.settingsLoadingAt > SETTINGS_TIMEOUT_MS + 500;
    if (!lane.settingsAt) {
      if (fresh) this.background(this.startSettings(lane), waitUntil);
      if (waitMs > 0) await withinBudget(lane.settingsLoading!, waitMs);
      return lane.settings;
    }
    const every = lane.settings ? Math.max(lane.settings.refresh_seconds * 1000, MIN_REFRESH_MS) : RETRY_WITHOUT_SETTINGS_MS;
    if (fresh && this.now() - lane.settingsAt >= every) this.background(this.startSettings(lane), waitUntil);
    return lane.settings;
  }

  private startSettings(lane: Lane): Promise<void> {
    lane.settingsLoadingAt = this.now();
    const loading: Promise<void> = this.loadSettings(lane, ++lane.settingsStarted).finally(() => {
      if (lane.settingsLoading === loading) lane.settingsLoading = null;
    });
    return (lane.settingsLoading = loading);
  }

  /** A load's answer applies unless a newer load's already did; its failure counts only if it's the latest started. */
  private async loadSettings(lane: Lane, generation: number): Promise<void> {
    const applies = () => generation > lane.settingsApplied && ((lane.settingsApplied = generation), true);
    const site = lane.site;
    const path = `/v1/gate/sites/${site.gatewayId}/settings`;
    try {
      const headers = { ...(await signedHeaders(site.secret, "GET", path, EMPTY, this.wall())), "Stilebase-Client": this.client };
      const answer = await this.fetch(this.api + path, { headers, signal: AbortSignal.timeout(SETTINGS_TIMEOUT_MS) });
      if (answer.status !== 200) discard(answer);
      if (answer.status === 401 || answer.status === 404) this.refused(site);
      if (answer.status === 404) {
        if (!applies()) return;
        lane.settings = null; // the gateway was removed: everyone passes
        lane.settingsAt = this.now();
        throw new Error("Stilebase has no gateway for this site key (404): every request passes");
      }
      // Any other failure keeps the last good settings (a 401 after a rotated key, a 5xx, a timeout).
      if (answer.status !== 200) throw new Error(`Stilebase answered the settings ${answer.status}`);
      this.accepted(site);
      const document: unknown = await answer.json();
      if (!isRecord(document)) throw new Error("Stilebase's settings aren't a JSON object: keeping the last good ones");
      const settings = parseSettings(document);
      if (applies()) {
        lane.settings = settings; // settings this version can't read: everyone passes (SPEC.md section 3)
        lane.settingsAt = this.now();
      }
      if (!settings) throw new Error("Stilebase sent settings this version can't read: every request passes");
    } catch (error) {
      this.report(error);
      if (generation === lane.settingsStarted) lane.settingsAt = this.now(); // tried: retried when due
    }
  }

  /** Reports a host when one is due (SPEC.md section 11): one call at a time, at most every ENROLL_EVERY_MS. `seen`:
   * the request's host when the primary decides it (counted while there's no primary); `holder`: the request's slot. */
  private enroll(seen: string | null, holder: Slot, waitUntil?: WaitUntil): void {
    const now = this.now();
    if (seen && !this.primary.site) {
      const known = this.hosts.get(seen) ?? { due: this.droppedDue.get(seen) ?? 0, seen: 0 };
      this.hosts.delete(seen);
      this.hosts.set(seen, { due: known.due, seen: known.seen + 1 });
      if (this.hosts.size > MAX_HOSTS) {
        const out = leastSeen(this.hosts, seen, now);
        this.keepDropped(out, this.hosts.get(out)!.due);
        this.hosts.delete(out);
      }
    }
    if (now < this.nextEnrollAt) return;
    if (this.enrolling && now - this.enrollAt < SETTINGS_TIMEOUT_MS + 500) return;
    if (this.enrollAt && now - this.enrollAt < ENROLL_EVERY_MS) return;
    const target = this.enrollTarget(holder, now);
    if (target === null) return;
    this.enrollAt = now;
    const call: Promise<void> = this.enrollCall(target).finally(() => {
      if (this.enrolling === call) this.enrolling = null;
    });
    this.enrolling = call;
    this.firstEnroll ??= { done: call, at: now };
    this.background(call, waitUntil);
  }

  /** The host to report now: listed domains without a site (the request's own first), then those with one, then the
   * primary's host or, while there's no primary, the host seen most. */
  private enrollTarget(holder: Slot, now: number): string | null {
    const due = (s: Slot) => s.askAt <= now;
    for (const s of this.listed.values()) if (s.unanswered && due(s)) return s.host; // a refused site first
    if (holder !== this.primary && !holder.site && due(holder)) return holder.host;
    for (const s of this.listed.values()) if (!s.site && due(s)) return s.host;
    for (const s of this.listed.values()) if (s.site && due(s)) return s.host;
    if (this.domain || this.sentDomains) return null; // only listed domains are reported then
    if (this.primary.site) return this.primary.host && due(this.primary) ? this.primary.host : null;
    return mostSeen(this.hosts, now);
  }

  private async enrollCall(host: string): Promise<void> {
    const install = this.install!;
    let askAgain: number;
    let failed = true;
    // Each slot's refusals as the call starts: this call answers a refusal followed (if no newer one comes meanwhile).
    const before = new Map(this.slots().map((s) => [s, { refusals: s.refusals, unanswered: s.unanswered }]));
    const own = this.listed.get(host) ?? null; // the listed domain this call is about
    try {
      const path = `/v1/gate/keys/${install.keyId}/enroll`;
      const source = own ? "domain" : "request"; // a request's Host is the visitor's: never a first site alone
      const body = { host, nonce: newNonce(), source, ...(this.sentDomains ? { domains: this.sentDomains } : {}) };
      const response = await this.post(install.secret, path, body, SETTINGS_TIMEOUT_MS);
      if (response.status !== 200) {
        discard(response);
        askAgain = failedRetrySeconds(response.status, response.headers.get("retry-after"));
        this.report(new Error(`Stilebase answered the install key's enroll call ${response.status}`));
      } else {
        // A body that isn't JSON (a proxy's page, say) is unreadable like any other: its Retry-After still holds.
        const answer = readEnrollAnswer(await response.json().catch(() => undefined));
        failed = !answer.readable;
        askAgain = failed ? failedRetrySeconds(200, response.headers.get("retry-after")) : answer.askAgainSeconds;
        if (failed) this.report(new Error("Stilebase's answer to the install key's enroll call isn't one this version reads"));
        for (const [s, then] of before) {
          // The primary: the key's primary. A listed domain (STILEBASE_DOMAIN's included): its own site, never another.
          const named: EnrollSite | null =
            s === this.primary
              ? answer.primary
              : (siteFor(answer.sites, s.host!) ?? (s === own && answer.own ? { host: s.host!, ...answer.own } : null));
          // A listed domain's refusal is answered by its own call only: another's `sites` may not name it (its site
          // came through its twin's `ready`).
          const answers = !failed && then.unanswered && s.refusals === then.refusals && (s === this.primary || s === own);
          if (named) this.adopt(s, named);
          // The answer to a refusal names no site (its gateway archived, say): leave the one held. Only that answer: a
          // later one naming none (a domain re-verifying) changes nothing.
          else if (answers && s.site) this.leave(s);
          if (answers) s.unanswered = false;
        }
      }
    } catch (error) {
      askAgain = failedRetrySeconds(0, null);
      this.report(error);
    }
    const at = this.now() + askAgain * 1000;
    if (failed) this.nextEnrollAt = at; // Retry-After, or an hour after a 401: for the whole key
    const known = this.hosts.get(host);
    if (known) known.due = at;
    else if (!own && !this.domain && !this.primary.site) this.keepDropped(host, at); // dropped while it was asked
    for (const [s, then] of before) {
      // A refusal followed while this call was out (a key rotated meanwhile, say) wins over its retry: asked again.
      if (s.refusals !== then.refusals) continue;
      // Its own call; or, holding a site and due, any call (its answer named every listed site, and the primary); never
      // a refused one's: only its own call answers its refusal, so it stays due.
      const named = s.site && !s.unanswered && s.askAt <= this.now();
      if (s === own || named || (s === this.primary && s.site && host === s.host)) s.askAt = at;
    }
  }

  /** The slot decides with the site Stilebase named; a gateway no slot names any more is forgotten. */
  private adopt(holder: Slot, named: EnrollSite): void {
    // The same key kept as the same site: a refusal already followed for it isn't followed again.
    if (!sameSite(holder.site, named)) this.hold(holder, { gatewayId: named.gatewayId, secret: named.secret });
    if (holder === this.primary) holder.host = named.host;
  }

  /** No site for this slot now: its requests pass (the primary's: and the hosts seen are reported again). */
  private leave(holder: Slot): void {
    this.hold(holder, null);
    holder.refusedFor = null;
    holder.askAt = 0;
    if (holder === this.primary) holder.host = null;
  }

  /** Sets a slot's site: its gateway's lane made if new, given the newest key (every slot on it follows), and the lane
   * of a gateway no slot names any more dropped (with its settings, passes, breaker; a decision of it in flight then
   * decides its own request only). */
  private hold(holder: Slot, site: Site | null): void {
    const old = holder.site;
    holder.site = site;
    if (old?.gatewayId !== site?.gatewayId) holder.refusedFor = null; // another gateway: its refusals are followed
    if (site) {
      const lane = this.lanes.get(site.gatewayId);
      if (!lane) this.lanes.set(site.gatewayId, new Lane(site));
      else if (lane.site.secret !== site.secret) lane.site = site;
      for (const s of this.slots()) if (s.site && s.site.gatewayId === site.gatewayId && s.site.secret !== site.secret) s.site = site;
    }
    if (old && old.gatewayId !== site?.gatewayId && !this.slots().some((s) => s.site?.gatewayId === old.gatewayId)) {
      this.lanes.delete(old.gatewayId);
    }
  }

  private keepDropped(host: string, due: number): void {
    this.droppedDue.delete(host);
    this.droppedDue.set(host, due);
    if (this.droppedDue.size > MAX_DROPPED) this.droppedDue.delete(this.droppedDue.keys().next().value!);
  }

  /** A call with a site key of the install key's was refused (rotated, 401) or its site is gone (archived, 404): each
   * slot holding it enrolls again as soon as the key may (after a failed enroll call, its wait), once per key held. */
  private refused(site: Site): void {
    if (!this.install) return;
    for (const s of this.slots()) {
      if (!sameSite(s.site, site) || sameSite(s.refusedFor, site)) continue;
      s.refusedFor = site;
      s.refusals++;
      s.unanswered = true;
      s.askAt = 0;
    }
  }

  /** A call signed with the site's key was answered: a later refusal of that key is new, and followed. */
  private accepted(site: Site): void {
    for (const s of this.slots()) if (sameSite(s.refusedFor, site)) s.refusedFor = null;
  }

  /** A signed POST to Stilebase. */
  private async post(secret: string, path: string, payload: unknown, timeoutMs: number): Promise<Response> {
    const body = new TextEncoder().encode(JSON.stringify(payload));
    const headers = {
      "content-type": "application/json",
      "Stilebase-Client": this.client,
      ...(await signedHeaders(secret, "POST", path, body, this.wall())),
    };
    return this.fetch(this.api + path, { method: "POST", body, headers, signal: AbortSignal.timeout(timeoutMs) });
  }

  private background(task: Promise<unknown>, waitUntil?: WaitUntil): void {
    const quiet = task.then(
      () => undefined,
      (error: unknown) => this.report(error),
    );
    if (waitUntil) waitUntil(quiet);
  }

  report(error: unknown): void {
    const err = error instanceof Error ? error : new Error(String(error));
    try {
      if (this.options.onError) return this.options.onError(err);
      const now = this.now();
      if (now - (this.warned.get(err.message) ?? Number.NEGATIVE_INFINITY) < 60_000) return;
      if (this.warned.size >= 100) this.warned.clear();
      this.warned.set(err.message, now);
      console.warn(`[@stilebase/sdk] ${err.message}`);
    } catch {
      // a failing error handler mustn't break the site either
    }
  }
}

/** The decide body with the reported host (install keys only, SPEC.md section 11). */
function withHost(body: Record<string, unknown>, host: string | null): Record<string, unknown> {
  if (host) body.request = { ...(body.request as Record<string, unknown>), host };
  return body;
}

/** Stilebase's respond, as SPEC.md section 10 sends it. */
function respond(status: number, headers: Record<string, string>, body: string): Respond {
  return { action: "respond", ...respondAnswer(status, headers, body) };
}

/** A payment whose outcome isn't known: never "not charged", never the page. */
export function unknownPayment(retryAfter: number): Respond {
  return { action: "respond", ...unknownPaymentAnswer(retryAfter) };
}

/** A clientIp's answer: a string, or no address (a promise's rejection is handled, never left to stop the process). */
export function addressOf(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (value && typeof (value as { then?: unknown }).then === "function") (value as PromiseLike<unknown>).then(undefined, () => undefined);
  return null;
}

/** Trusted proxies (the ipHeader walk, SPEC.md section 4): the option, else STILEBASE_TRUSTED_PROXIES. */
export function trustedProxies(given: string | readonly string[] | undefined, fromEnv?: string | readonly string[], gate?: Gate): Network[] {
  const ignored: string[] = [];
  const networks = parseNetworks(given ?? fromEnv ?? env("STILEBASE_TRUSTED_PROXIES"), ignored);
  if (ignored.length) {
    const why = "not an address or range, or too wide: IPv4 wider than /8, IPv6 than /32 or, private, /8";
    gate?.report(new Error(`STILEBASE_TRUSTED_PROXIES: ignored ${ignored.map((e) => JSON.stringify(e)).join(", ")} (${why})`));
  }
  return networks;
}

/** Releases an answer's body the gate doesn't read (on Node an unread body holds its connection). */
function discard(answer: Response): void {
  answer.body?.cancel().catch(() => undefined);
}

function safe<T>(work: () => T, fallback: T): T {
  try {
    return work();
  } catch {
    return fallback;
  }
}

/** The promise's value, or `late` (by default an unusable answer) once `ms` have passed; the promise isn't cancelled. */
async function withinBudget<T>(promise: Promise<T>, ms: number, late: Answer = { kind: "unusable" }): Promise<T | Answer> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<Answer>((resolve) => {
    timer = setTimeout(() => resolve(late), ms);
  });
  try {
    return await Promise.race([promise, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/** STILEBASE_DISABLED: 1, true, yes or on. */
export function switchedOff(value: string | undefined): boolean {
  return ["1", "true", "yes", "on"].includes((value ?? "").trim().toLowerCase());
}

/** An environment variable where there is one (Node, Bun, Deno with permission); undefined elsewhere (Workers). */
function env(name: string): string | undefined {
  try {
    const value = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name];
    return typeof value === "string" ? value : undefined;
  } catch {
    return undefined;
  }
}

export { isRecord };
