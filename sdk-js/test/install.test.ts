// Install keys (SPEC.md section 11): the shared cases, and the gate's behaviour against a fake Stilebase.

import { beforeEach, describe, expect, it } from "vitest";

import vectors from "../../conformance/vectors.json";
import { createGate } from "../src/core.js";
import { bareDomain, failedRetrySeconds, normalizeHost, parseInstallKey, proofAnswer, readEnrollAnswer } from "../src/install.js";
import { signedHeaders } from "../src/signing.js";
import {
  API,
  BROWSER,
  DECIDE,
  ENROLL,
  FakeStilebase,
  GATEWAY_ID,
  GPTBOT,
  INSTALL_KEY,
  INSTALL_SECRET,
  KEY,
  NOW,
  PAID,
  PAYMENT_REQUIRED,
  PRIMARY,
  SETTINGS,
  SETTLE,
  request,
} from "./fake-stilebase.js";

describe("conformance: install keys", () => {
  it("reads install keys", () => {
    for (const v of vectors.install_keys.valid) expect(parseInstallKey(v.key)).toEqual({ keyId: v.key_id, secret: v.secret });
    for (const key of vectors.install_keys.invalid) expect(parseInstallKey(key)).toBeNull();
  });

  it.each(vectors.install_hosts.from_request)("reports $host as $reported", (v) => {
    expect(normalizeHost(v.host)).toBe(v.reported);
  });

  it("takes STILEBASE_DOMAIN only as a bare domain", () => {
    for (const v of vectors.install_hosts.domain_setting.valid) expect(bareDomain(v.value)).toBe(v.reported);
    for (const value of vectors.install_hosts.domain_setting.invalid) expect(bareDomain(value)).toBeNull();
  });

  it.each(vectors.challenges.answered)("answers the challenge for $host", async (v) => {
    const path = `/.well-known/stilebase-verify.txt?n=${encodeURIComponent(v.n)}&s=${v.s}`;
    expect(await proofAnswer(v.secret, v.host, "GET", path)).toBe(v.body);
    expect(await proofAnswer(v.secret, v.host, "HEAD", path)).toBe(v.body);
    expect(await proofAnswer(v.secret, v.host, "POST", path)).toBeNull();
  });

  it.each(vectors.challenges.passed_to_site)("passes $why to the site", async (v) => {
    const secret = vectors.install_keys.valid[0]!.secret;
    const path = `/.well-known/stilebase-verify.txt${v.query ? `?${v.query}` : ""}`;
    expect(await proofAnswer(secret, v.host, "GET", path)).toBeNull();
  });

  it.each(vectors.enroll_answers)("reads enroll answer %#", (v) => {
    const answer = readEnrollAnswer(v.answer);
    expect(answer.primary?.siteKey ?? null).toBe(v.site_key);
    expect(answer.askAgainSeconds).toBe(v.ask_again_seconds);
  });
});

describe("failed enroll calls", () => {
  it("wait for Retry-After within 30 to 3600 seconds, else 60, or 3600 after a 401", () => {
    expect(failedRetrySeconds(503, "120")).toBe(120);
    expect(failedRetrySeconds(503, "5")).toBe(30);
    expect(failedRetrySeconds(429, "99999")).toBe(3600);
    expect(failedRetrySeconds(503, "soon")).toBe(60);
    expect(failedRetrySeconds(401, null)).toBe(3600);
    expect(failedRetrySeconds(0, null)).toBe(60);
  });
});

let stilebase: FakeStilebase;
let now: number;
let errors: string[];
let background: Promise<unknown>[];
// Each check's background calls (enroll, settings) are collected, so `tick` waits for them rather than for a guess at
// how many turns signing and the fake's answer take.
const gate = (options: Parameters<typeof createGate>[0] = {}) => {
  const g = createGate({ key: INSTALL_KEY, apiUrl: API, fetch: stilebase.fetch, now: () => now, onError: (e) => errors.push(e.message), ...options });
  const check = g.check.bind(g);
  g.check = (request, waitUntil) => check(request, waitUntil ?? ((p: Promise<unknown>) => void background.push(p)));
  return g;
};
const at = (host: string, path = "/", headers: Record<string, string> = BROWSER) => request(path, { host, ...headers });
const tick = async () => {
  while (background.length > 0) await Promise.allSettled(background.splice(0));
  await new Promise((resolve) => setTimeout(resolve, 0));
};

beforeEach(() => {
  stilebase = new FakeStilebase();
  now = NOW;
  errors = [];
  background = [];
});

describe("a gate with an install key", () => {
  it("enrolls on its first request, signed with the install key, then decides with the primary", async () => {
    const g = gate();
    expect(await g.check(at("Example.COM:443", "/page", GPTBOT))).toMatchObject({ action: "respond", status: 402 });

    const [enroll, ...more] = stilebase.to(ENROLL);
    expect(more).toEqual([]);
    expect(enroll!.body).toEqual({ host: "example.com", nonce: expect.stringMatching(/^[0-9a-f]{32}$/) });
    const bytes = new TextEncoder().encode(JSON.stringify(enroll!.body));
    const signed = await signedHeaders(INSTALL_SECRET, "POST", ENROLL, bytes, NOW);
    expect(enroll!.headers.get("stilebase-signature")).toBe(signed["Stilebase-Signature"]);
    expect(stilebase.to(SETTINGS)).toHaveLength(1);
    expect(stilebase.to(DECIDE)[0]!.body!.request).toEqual({ method: "GET", scheme: "https", path: "/page", host: "example.com" });
  });

  it("decides every host with the primary, and records the host it came to", async () => {
    const g = gate();
    await g.check(at("example.com"));
    await g.check(at("staging.example.com", "/x", GPTBOT));
    const decides = stilebase.to(DECIDE);
    expect(decides.every((c) => c.path === DECIDE)).toBe(true);
    expect((decides.at(-1)!.body!.request as Record<string, unknown>).host).toBe("staging.example.com");
    expect(stilebase.to(ENROLL)).toHaveLength(1); // other hosts aren't reported once there's a primary
  });

  it("sends a new nonce with every enroll call", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 30 } });
    const g = gate();
    await g.check(at("example.com"));
    now += 30_000;
    await g.check(at("example.com"));
    await tick();
    const [first, second] = stilebase.to(ENROLL);
    expect(first!.body!.nonce).not.toBe(second!.body!.nonce);
  });

  it("lets everyone through while the key has no primary, asking again after retry_seconds", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 30 } });
    const g = gate();
    expect(await g.check(at("example.com", "/", GPTBOT))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    now += 15_000;
    await g.check(at("example.com", "/", GPTBOT));
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    now += 15_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    expect(stilebase.to(SETTINGS)).toHaveLength(0);
    expect(stilebase.to(DECIDE)).toHaveLength(0);
  });

  it("makes at most one enroll call every 10 seconds, reporting the host seen last", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 30 } });
    const g = gate();
    await g.check(at("a.example.com"));
    await g.check(at("b.example.com"));
    await g.check(at("c.example.com"));
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["a.example.com"]);
    now += 10_000;
    await g.check(at("d.example.com"));
    await tick();
    now += 10_000;
    await g.check(at("e.example.com"));
    await tick();
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["a.example.com", "d.example.com", "e.example.com"]);
  });

  it("keeps at most 8 hosts, the least recently seen dropped", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 3600 } });
    const g = gate();
    for (let i = 0; i <= 9; i++) await g.check(at(`h${i}.example.com`)); // within 10 s: only h0 reported
    for (let i = 0; i < 9; i++) {
      now += 10_000;
      await g.check(at("h9.example.com"));
      await tick();
    }
    // h8 and h9 pushed out h0 (asked already) and h1; the rest are asked, the most recently seen first.
    const reported = stilebase.to(ENROLL).map((c) => c.body!.host);
    expect(reported).toEqual(["h0", "h9", "h8", "h7", "h6", "h5", "h4", "h3", "h2"].map((h) => `${h}.example.com`));
  });

  it("answers Stilebase's proof itself, for the host reported, without calling Stilebase", async () => {
    const g = gate();
    const v = vectors.challenges.answered[0]!;
    const key = `sbi_${vectors.install_keys.valid[0]!.key_id.replaceAll("-", "")}_${v.secret.slice("sbisec_".length)}`;
    const proving = createGate({ key, apiUrl: API, fetch: stilebase.fetch, now: () => now, onError: () => undefined });
    const decision = await proving.check(at(v.host, `/.well-known/stilebase-verify.txt?n=${v.n}&s=${v.s}`));
    expect(decision).toEqual({
      action: "respond",
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      body: v.body,
    });
    expect(stilebase.to(DECIDE)).toHaveLength(0);
    // Without a valid challenge, the path is the site's.
    expect(await g.check(at("example.com", "/.well-known/stilebase-verify.txt"))).toMatchObject({ action: "pass" });
  });

  it("reports STILEBASE_DOMAIN, not the request's host, and refuses one that isn't a bare domain", async () => {
    await gate({ domain: "Shop.Example.com" }).check(at("10.0.0.5:8080"));
    expect(stilebase.to(ENROLL)[0]!.body!.host).toBe("shop.example.com");
    gate({ domain: "https://example.com" });
    expect(errors).toContain("STILEBASE_DOMAIN isn't a bare domain (like example.com): each request's host is reported instead");
  });

  it("enrolls again when its site key is refused, and decides with the new one", async () => {
    const rotated = `sbk_${GATEWAY_ID.replaceAll("-", "")}_${"ef".repeat(32)}`;
    const g = gate();
    await g.check(at("example.com"));
    stilebase.decide = () => ({ status: 401 });
    stilebase.enroll = () => ({ status: 200, body: { status: "ready", retry_seconds: 3600, gateway_id: GATEWAY_ID, site_key: rotated, primary: { ...PRIMARY, site_key: rotated } } });
    now += 1_000;
    await g.check(at("example.com", "/a"));
    now += 10_000;
    await g.check(at("example.com", "/b"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    stilebase.decide = () => ({ status: 200, body: { action: "pass" } });
    await g.check(at("example.com", "/c"));
    const last = stilebase.to(DECIDE).at(-1)!;
    const signed = await signedHeaders(`sbsec_${"ef".repeat(32)}`, "POST", DECIDE, new TextEncoder().encode(JSON.stringify(last.body)), now);
    expect(last.headers.get("stilebase-signature")).toBe(signed["Stilebase-Signature"]);
  });

  it("settles a held payment with the site it was decided for", async () => {
    stilebase.decide = () => ({ status: 200, body: { action: "pass", settle_after: { max_bytes: 1000 } } });
    const g = gate();
    const decision = await g.check(at("example.com", "/paid", PAID));
    expect(decision.action).toBe("hold");
    if (decision.action !== "hold") return;
    await g.settle(decision.ticket, { status: 200, body: new Uint8Array() });
    expect((stilebase.to(SETTLE)[0]!.body!.request as Record<string, unknown>).host).toBe("example.com");
  });

  it("lets a cold start through after 3 seconds, and decides once the enroll call answers", async () => {
    stilebase.enroll = () => ({ status: 200, delayMs: 2_900, body: { status: "ready", retry_seconds: 3600, primary: PRIMARY } });
    const ready = stilebase.settings;
    stilebase.settings = { ...(ready as { status: number; body: unknown }), delayMs: 300 };
    const g = createGate({ key: INSTALL_KEY, apiUrl: API, fetch: stilebase.fetch, onError: () => undefined });
    const started = Date.now();
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "pass" });
    expect(Date.now() - started).toBeLessThan(3_150);
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: PAYMENT_REQUIRED.status });
  }, 10_000);

  it("leaves request.host out with a site key", async () => {
    await createGate({ key: KEY, apiUrl: API, fetch: stilebase.fetch, now: () => now, onError: () => undefined }).check(at("example.com"));
    expect(stilebase.to(DECIDE)[0]!.body!.request).toEqual({ method: "GET", scheme: "https", path: "/" });
    expect(stilebase.to(ENROLL)).toHaveLength(0);
  });

  it("waits for a failed enroll call's Retry-After", async () => {
    stilebase.enroll = () => ({ status: 503, headers: { "retry-after": "120" } });
    const g = gate();
    await g.check(at("example.com"));
    now += 60_000;
    await g.check(at("example.com"));
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    now += 60_000;
    await g.check(at("example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
  });
});
