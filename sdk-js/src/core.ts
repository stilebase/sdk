// The gate, framework-neutral (SPEC.md). It has no logic of its own: it forwards each request to Stilebase, does what
// the answer says, and lets the request through when anything goes wrong. A payment is settled only after the site
// answered (the adapter holds the answer); `capture` copies an answer for AgentView.

import {
  type Answer,
  type Capture,
  type GateRequest,
  type GateSettings,
  decideBody,
  defaultSettings,
  notPayableAnswer,
  respondAnswer,
  unknownPaymentAnswer,
  isRecord,
  parseSettings,
  paymentOf,
  readAnswer,
  captureHeaders,
  rememberMaterial,
  skipped,
} from "./protocol.js";
import { bareDomain, failedRetrySeconds, newNonce, normalizeHost, parseInstallKey, proofAnswer, readEnrollAnswer } from "./install.js";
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

class SiteGate implements Gate {
  private site: Site | null; // a site key's, or an install key's primary's once Stilebase names it
  private readonly install: { keyId: string; secret: string } | null;
  private readonly domain: string | null;
  private primaryHost: string | null = null;
  private primaryAskAt = 0; // when to enroll the primary's host again
  private refusedFor: Site | null = null; // the site key a refusal (401, 404) last enrolled again for: once each
  private refusals = 0; // refusals followed, counted: one during an enroll call wins over that call's retry
  private unanswered = false; // a refusal followed, not yet answered by a readable enroll answer begun after it
  private nextEnrollAt = 0; // after a failed enroll call: no enroll call, for any host, before this
  // reported host -> when to ask about it again and how often it was seen, least recently seen first
  private readonly hosts = new Map<string, { due: number; seen: number }>();
  private readonly droppedDue = new Map<string, number>(); // dropped host -> its wait, kept should it come back
  // the site each hold was decided for (an install key's primary may change before it settles); never on the ticket,
  // which a site may log
  private readonly ticketSites = new WeakMap<Ticket, Site>();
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
  private settings: GateSettings | null = null;
  private settingsAt = 0;
  private settingsLoading: Promise<void> | null = null;
  private settingsLoadingAt = 0;
  private settingsStarted = 0; // generations: the latest load started, and the newest whose answer applied
  private settingsApplied = 0;
  private failures = 0; // the breaker: decisions failed in a row, when it's open until, and a half-open probe out
  private openUntil = 0;
  private probeUntil = 0; // the half-open probe out, and until when it counts as alive (0: none)
  private readonly remembered = new Map<string, number>(); // remember key -> expires (ms), oldest first
  private readonly asking = new Map<string, { answer: Promise<Answer>; since: number }>(); // decisions in flight
  private readonly warned = new Map<string, number>();
  private captureQueue: Array<() => Promise<void>> = [];
  private drain: { active: number } | null = null; // the capture drain running, and when it last made progress

  constructor(
    private readonly options: GateOptions,
    adapter: string,
  ) {
    const key = options.key ?? env("STILEBASE_KEY") ?? "";
    this.site = parseSiteKey(key);
    this.install = this.site ? null : parseInstallKey(key);
    const domain = options.domain ?? env("STILEBASE_DOMAIN") ?? "";
    this.domain = this.install && domain.trim() ? bareDomain(domain) : null;
    this.api = (options.apiUrl || env("STILEBASE_API_URL") || DEFAULT_API_URL).replace(/\/+$/, "");
    this.client = `${PACKAGE}/${VERSION} gate/${adapter}`;
    this.disabled = options.disabled ?? switchedOff(env("STILEBASE_DISABLED"));
    this.assumeHttps = options.assumeHttps !== false;
    // Never a redirect (signed headers mustn't go elsewhere; a redirect is an answer like any other non-200).
    const given = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.fetch = (input, init) => given(input, { ...init, redirect: "manual" });
    this.now = options.now ?? monotonic;
    this.wall = options.now ?? Date.now;
    if (!this.site && !this.install && !this.disabled) {
      this.report(new Error(key ? "STILEBASE_KEY isn't a site key (sbk_…) or an install key (sbi_…): every request passes" : "STILEBASE_KEY isn't set: every request passes"));
    }
    if (this.install && domain.trim() && !this.domain && !this.disabled) {
      this.report(new Error("STILEBASE_DOMAIN isn't a bare domain (like example.com): each request's host is reported instead"));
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
    if (this.install) {
      host = this.reportedHost(request);
      const proof = await proofAnswer(this.install.secret, host, request.method, request.path);
      if (proof !== null) return respond(200, { "content-type": "text/plain; charset=utf-8" }, proof);
      this.enroll(host, waitUntil);
      // A cold start waits for its first enroll call and then the settings, within SETTINGS_TIMEOUT_MS in all.
      const first = this.firstEnroll;
      const left = () => Math.max(0, SETTINGS_TIMEOUT_MS - (this.now() - first!.at));
      if (first && !this.site && left() > 0) {
        await withinBudget(first.done, left());
        wait = left();
      }
    }
    if (!this.site) return PASS;
    const settings = await this.loadedSettings(waitUntil, wait);
    if (!settings || !settings.enabled) return PASS;
    if (!paying && skipped(request.path, settings.skip_paths)) return PASS;
    // The breaker: open, everyone passes (payments 503); half open, one request asks and the rest wait it out.
    // A probe not finished within its budget (plus a second) was cancelled by its runtime: the next request probes.
    let probe = 0;
    if (this.openUntil) {
      if (this.now() < this.openUntil || this.now() < this.probeUntil) return paying ? unknownPayment(UNKNOWN_RETRY_SECONDS) : PASS;
      probe = this.probeUntil = this.now() + (paying ? settings.settle_timeout_ms : settings.timeout_ms) + 1000;
    }
    try {
      return await this.decided(request, settings, paying, probe, host, waitUntil);
    } finally {
      if (probe && this.probeUntil === probe) this.probeUntil = 0;
    }
  }

  /** `probe`: this request is the half-open probe (its deadline), 0 if not; a stale probe's outcome isn't counted. */
  private async decided(
    request: GateRequest,
    settings: GateSettings,
    paying: boolean,
    probe: number,
    host: string | null,
    waitUntil?: WaitUntil,
  ): Promise<GateDecision> {
    const site = this.site!;
    const bodyOf = () => withHost(decideBody(request, settings, this.assumeHttps), host);

    const key = await sha256Hex(rememberMaterial(request, settings.remember_by));
    // Requests alike share one decision while it's in flight: GETs and HEADs only, keyed with the method too. Never
    // Stilebase's AgentView collector (its pass is its own, and a visitor's 402 isn't its answer).
    const method = request.method.toUpperCase();
    const collector = request.headers.some(([name]) => name.toLowerCase() === COLLECT_HEADER);
    const shared = !paying && !collector && (method === "GET" || method === "HEAD") ? `${method} ${key}` : null;
    if (!paying) {
      const expires = this.remembered.get(key);
      if (expires !== undefined && expires > this.now()) return PASS;
      if (expires !== undefined) this.remembered.delete(key);
    }

    const budget = paying ? settings.settle_timeout_ms : settings.timeout_ms;
    let answer: Answer;
    let body: Record<string, unknown> | null = null;
    // A shared decision waiting longer than its budget is forgotten: the runtime may have cancelled it.
    let inFlight = shared && probe === 0 ? this.asking.get(shared) : undefined;
    if (inFlight && this.now() - inFlight.since > budget) {
      this.asking.delete(shared!);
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
        if (this.asking.size > MAX_ASKING) for (const [k, e] of this.asking) if (this.now() - e.since > budget) this.asking.delete(k);
        const entry = { answer: asked, since: this.now() };
        this.asking.set(shared, entry);
        void asked.finally(() => this.asking.get(shared) === entry && this.asking.delete(shared));
      }
      const late = { kind: "unusable" } as const;
      answer = await withinBudget(asked, budget, late);
      if (answer === late) {
        // Past the budget: the request goes on without Stilebase; the call finishes in the background.
        this.report(new Error(`Stilebase didn't answer within ${budget} ms`));
        if (waitUntil) waitUntil(asked);
      }
      // A probe forgotten as stale (another has started since) counts nothing; nor does an answer for a site the gate
      // has since left (an install key's primary changed while it was asked).
      if (this.site === site && (probe === 0 || this.probeUntil === probe)) this.breaker(answer.kind !== "unusable", settings);
    }

    switch (answer.kind) {
      case "pass": {
        // Only a plain pass is remembered: one with headers or a capture is asked again.
        const plain = !answer.capture && Object.keys(answer.responseHeaders).length === 0;
        const current = this.site === site; // a site left meanwhile: its pass is this request's alone
        if (answer.rememberSeconds && !paying && plain && current) this.remember(key, answer.rememberSeconds, settings.cache_max_entries);
        return { action: "pass", responseHeaders: answer.responseHeaders, capture: answer.capture };
      }
      case "respond":
        return respond(answer.status, answer.headers, answer.body);
      case "settle_after": {
        const maxBytes = Math.min(answer.maxBytes, settings.settle_after.max_bytes);
        const ticket: Ticket = { body: body ?? bodyOf() };
        this.ticketSites.set(ticket, site);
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
      const site = this.ticketSites.get(ticket) ?? this.site;
      if (!site) return unknownPayment(UNKNOWN_RETRY_SECONDS);
      const settings = this.settings ?? defaultSettings(); // dropped meanwhile: the payment is still settled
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
      if (!this.site || this.captureQueue.length >= MAX_CAPTURES_WAITING) return; // the site it goes to: the current one
      const site = this.site;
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

  private breaker(usable: boolean, settings: GateSettings): void {
    if (usable) {
      this.failures = 0;
      this.openUntil = 0;
      return;
    }
    // The count stays when it opens: after open_seconds, the next request's outcome closes or reopens it.
    this.failures += 1;
    if (this.failures >= Math.max(1, settings.breaker.failures) || this.openUntil) this.openUntil = this.now() + settings.breaker.open_seconds * 1000;
  }

  private remember(key: string, seconds: number, max: number): void {
    this.remembered.delete(key);
    while (this.remembered.size >= Math.max(1, max)) this.remembered.delete(this.remembered.keys().next().value!);
    this.remembered.set(key, this.now() + seconds * 1000);
  }

  /** The settings: fetched on the first request, then in the background every refresh_seconds (SPEC.md section 3). */
  private async loadedSettings(waitUntil?: WaitUntil, waitMs = SETTINGS_TIMEOUT_MS + 500): Promise<GateSettings | null> {
    // A load past its own timeout never ends (a runtime cancelled the request that started it): start another.
    const fresh = !this.settingsLoading || this.now() - this.settingsLoadingAt > SETTINGS_TIMEOUT_MS + 500;
    if (!this.settingsAt) {
      if (fresh) this.background(this.startSettings(), waitUntil);
      if (waitMs > 0) await withinBudget(this.settingsLoading!, waitMs);
      return this.settings;
    }
    const every = this.settings ? Math.max(this.settings.refresh_seconds * 1000, MIN_REFRESH_MS) : RETRY_WITHOUT_SETTINGS_MS;
    if (fresh && this.now() - this.settingsAt >= every) this.background(this.startSettings(), waitUntil);
    return this.settings;
  }

  private startSettings(): Promise<void> {
    this.settingsLoadingAt = this.now();
    const loading: Promise<void> = this.loadSettings(++this.settingsStarted).finally(() => {
      if (this.settingsLoading === loading) this.settingsLoading = null;
    });
    return (this.settingsLoading = loading);
  }

  /** A load's answer applies unless a newer load's already did; its failure counts only if it's the latest started. */
  private async loadSettings(generation: number): Promise<void> {
    const applies = () => generation > this.settingsApplied && ((this.settingsApplied = generation), true);
    const site = this.site!;
    const path = `/v1/gate/sites/${site.gatewayId}/settings`;
    try {
      const headers = { ...(await signedHeaders(site.secret, "GET", path, EMPTY, this.wall())), "Stilebase-Client": this.client };
      const answer = await this.fetch(this.api + path, { headers, signal: AbortSignal.timeout(SETTINGS_TIMEOUT_MS) });
      if (answer.status !== 200) discard(answer);
      if (answer.status === 401 || answer.status === 404) this.refused(site);
      if (answer.status === 404) {
        if (!applies()) return;
        this.settings = null; // the gateway was removed: everyone passes
        this.settingsAt = this.now();
        throw new Error("Stilebase has no gateway for this site key (404): every request passes");
      }
      // Any other failure keeps the last good settings (a 401 after a rotated key, a 5xx, a timeout).
      if (answer.status !== 200) throw new Error(`Stilebase answered the settings ${answer.status}`);
      this.accepted(site);
      const document: unknown = await answer.json();
      if (!isRecord(document)) throw new Error("Stilebase's settings aren't a JSON object: keeping the last good ones");
      const settings = parseSettings(document);
      if (applies()) {
        this.settings = settings; // settings this version can't read: everyone passes (SPEC.md section 3)
        this.settingsAt = this.now();
      }
      if (!settings) throw new Error("Stilebase sent settings this version can't read: every request passes");
    } catch (error) {
      this.report(error);
      if (generation === this.settingsStarted) this.settingsAt = this.now(); // tried: retried when due
    }
  }

  /** The host this gate reports for a request (SPEC.md section 11): STILEBASE_DOMAIN, else the request's, normalized. */
  private reportedHost(request: GateRequest): string {
    if (this.domain) return this.domain;
    const given = request.host ?? request.headers.find(([name]) => name.toLowerCase() === "host")?.[1] ?? "";
    return normalizeHost(given);
  }

  /** Reports a host when one is due (SPEC.md section 11): one call at a time, at most every ENROLL_EVERY_MS. */
  private enroll(host: string, waitUntil?: WaitUntil): void {
    const now = this.now();
    if (host && !this.site) {
      const known = this.hosts.get(host) ?? { due: this.droppedDue.get(host) ?? 0, seen: 0 };
      this.hosts.delete(host);
      this.hosts.set(host, { due: known.due, seen: known.seen + 1 });
      if (this.hosts.size > MAX_HOSTS) {
        const out = leastSeen(this.hosts, host, now);
        this.keepDropped(out, this.hosts.get(out)!.due);
        this.hosts.delete(out);
      }
    }
    if (now < this.nextEnrollAt) return;
    if (this.enrolling && now - this.enrollAt < SETTINGS_TIMEOUT_MS + 500) return;
    if (this.enrollAt && now - this.enrollAt < ENROLL_EVERY_MS) return;
    let target: string | null = null;
    if (this.site) {
      if (this.primaryHost && now >= this.primaryAskAt) target = this.primaryHost;
    } else {
      target = mostSeen(this.hosts, now);
    }
    if (target === null) return;
    this.enrollAt = now;
    const call: Promise<void> = this.enrollCall(target).finally(() => {
      if (this.enrolling === call) this.enrolling = null;
    });
    this.enrolling = call;
    this.firstEnroll ??= { done: call, at: now };
    this.background(call, waitUntil);
  }

  private async enrollCall(host: string): Promise<void> {
    const install = this.install!;
    let askAgain: number;
    let failed = true;
    const refusals = this.refusals;
    const answering = this.unanswered; // this call answers the refusal followed (if no newer one comes meanwhile)
    try {
      const path = `/v1/gate/keys/${install.keyId}/enroll`;
      const source = this.domain ? "domain" : "request"; // a request's Host is the visitor's: never a first site alone
      const response = await this.post(install.secret, path, { host, nonce: newNonce(), source }, SETTINGS_TIMEOUT_MS);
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
        // With STILEBASE_DOMAIN the gate serves that domain's own site, never another site of the account.
        const named = this.domain ? answer.own && { host: this.domain, ...answer.own } : answer.primary;
        const answers = !failed && answering && this.refusals === refusals;
        if (named) this.adopt(named);
        // The answer to a refusal names no site (its gateway archived, say): leave the one held, and report the hosts
        // this gate serves again. Only that answer: a later one naming none (a domain re-verifying) changes nothing.
        else if (answers && this.site) this.leave();
        if (answers) this.unanswered = false;
      }
    } catch (error) {
      askAgain = failedRetrySeconds(0, null);
      this.report(error);
    }
    const at = this.now() + askAgain * 1000;
    if (failed) this.nextEnrollAt = at; // Retry-After, or an hour after a 401: for the whole key
    const known = this.hosts.get(host);
    if (known) known.due = at;
    else if (!this.site) this.keepDropped(host, at); // dropped while it was asked
    // A refusal followed while this call was out (a key rotated meanwhile, say) wins over its retry: asked again.
    if (this.refusals !== refusals) return;
    if (this.site && (host === this.primaryHost || this.primaryAskAt <= this.now())) this.primaryAskAt = at;
  }

  /** Decides with the primary Stilebase named; another gateway starts afresh (settings, remembered, breaker). */
  private adopt(primary: { host: string; gatewayId: string; secret: string }): void {
    if (this.site?.gatewayId !== primary.gatewayId) {
      this.settings = null;
      this.settingsAt = 0;
      this.settingsLoading = null;
      this.settingsApplied = ++this.settingsStarted; // a load for the old gateway never applies, nor marks a try
      this.remembered.clear();
      this.asking.clear();
      this.failures = 0;
      this.openUntil = 0;
      this.probeUntil = 0;
    }
    // The same key kept as the same site: a refusal already followed for it isn't followed again.
    if (this.site?.gatewayId !== primary.gatewayId || this.site.secret !== primary.secret) {
      this.site = { gatewayId: primary.gatewayId, secret: primary.secret };
    }
    this.primaryHost = primary.host;
  }

  /** No site for now: everyone passes, and the hosts seen are reported again (as before the first site). */
  private leave(): void {
    this.settings = null;
    this.settingsAt = 0;
    this.settingsLoading = null;
    this.settingsApplied = ++this.settingsStarted;
    this.remembered.clear();
    this.asking.clear();
    this.failures = 0;
    this.openUntil = 0;
    this.probeUntil = 0;
    this.site = null;
    this.refusedFor = null;
    this.primaryHost = null;
    this.primaryAskAt = 0;
  }

  private keepDropped(host: string, due: number): void {
    this.droppedDue.delete(host);
    this.droppedDue.set(host, due);
    if (this.droppedDue.size > MAX_DROPPED) this.droppedDue.delete(this.droppedDue.keys().next().value!);
  }

  /** A call with the install key's site key was refused (rotated, 401) or its site is gone (archived, 404): enroll
   * again as soon as the key may (after a failed enroll call, its wait), once for each site key held. */
  private refused(site: Site): void {
    if (!this.install || this.site !== site || this.refusedFor === site) return;
    this.refusedFor = site;
    this.refusals++;
    this.unanswered = true;
    this.primaryAskAt = 0;
  }

  /** A call signed with the site's key was answered: a later refusal of that key is new, and followed. */
  private accepted(site: Site): void {
    if (this.refusedFor === site) this.refusedFor = null;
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

  private report(error: unknown): void {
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

/** The visitor's address from a header your proxy sets: from a list (X-Forwarded-For) its last entry, the one your
 * proxy added; the ones before it are the visitor's to write. */
export function addressFrom(value: string | null | undefined): string | null {
  return value?.split(",").pop()?.trim() || null;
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
