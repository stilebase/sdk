// Several sites behind one gate (SPEC.md section 11, "Several sites: STILEBASE_DOMAINS"): the shared cases, and the
// gate's behaviour against a fake Stilebase serving two gateways.

import { beforeEach, describe, expect, it } from "vitest";

import vectors from "../../conformance/vectors.json";
import { createGate } from "../src/core.js";
import { listedDomain, parseDomains, readEnrollAnswer, siteFor } from "../src/install.js";
import { API, BROWSER, DECIDE, ENROLL, FakeStilebase, GATEWAY_ID, GPTBOT, INSTALL_KEY, KEY, NOW, PAID, PAYMENT_REQUIRED, request } from "./fake-stilebase.js";

describe("conformance: STILEBASE_DOMAINS", () => {
  it.each(vectors.install_hosts.domains_setting)("reads the list $value", (v) => {
    expect(parseDomains(v.value)).toEqual({ domains: v.domains, ignored: v.ignored });
  });

  it.each(vectors.install_hosts.listed.cases)("finds $host's listed domain", (v) => {
    expect(listedDomain(v.host, vectors.install_hosts.listed.domains)).toBe(v.listed);
  });

  it.each(vectors.enroll_sites)("takes the sites: $why", (v) => {
    const sites = readEnrollAnswer(v.answer).sites;
    const found = Object.fromEntries(v.domains.flatMap((d) => [siteFor(sites, d)].filter((s) => s !== null).map((s) => [d, s.gatewayId])));
    expect(found).toEqual(v.sites);
  });
});

const B = "11111111-2222-4333-8444-555555555555";
const KEY_B = `sbk_${B.replaceAll("-", "")}_${"12".repeat(32)}`;
const SITE_A = { host: "a.com", gateway_id: GATEWAY_ID, site_key: KEY };
const SITE_B = { host: "b.com", gateway_id: B, site_key: KEY_B };
const B_PATH = `/v1/gate/sites/${B}`;

let stilebase: FakeStilebase;
let now: number;
let errors: string[];
let background: Promise<unknown>[];
let toB: Array<{ path: string; body: Record<string, unknown> | null }>;
let decideB: () => { status: number; body?: unknown };
let settingsB: { status: number; body?: unknown };

// Gateway A is the fake's own; B answers here.
const fetch: typeof globalThis.fetch = async (input, init) => {
  const path = new URL(String(input)).pathname;
  if (!path.startsWith(`${B_PATH}/`)) return stilebase.fetch(input, init);
  const raw = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : "";
  toB.push({ path, body: raw ? (JSON.parse(raw) as Record<string, unknown>) : null });
  const reply = path.endsWith("/settings")
    ? settingsB
    : path.endsWith("/decide")
      ? decideB()
      : { status: 200, body: { action: "pass", response_headers: { "payment-response": "b" } } };
  return new Response(reply.body === undefined ? null : JSON.stringify(reply.body), { status: reply.status, headers: { "content-type": "application/json" } });
};

const gate = (options: Parameters<typeof createGate>[0] = {}) => {
  const g = createGate({ key: INSTALL_KEY, apiUrl: API, fetch, now: () => now, onError: (e) => errors.push(e.message), ...options });
  const check = g.check.bind(g);
  g.check = (r, waitUntil) => check(r, waitUntil ?? ((p: Promise<unknown>) => void background.push(p)));
  return g;
};
const at = (host: string, path = "/", headers: Record<string, string> = BROWSER) => request(path, { host, ...headers });
const tick = async () => {
  while (background.length > 0) await Promise.allSettled(background.splice(0));
  await new Promise((resolve) => setTimeout(resolve, 0));
};
const enrollWith = (body: Record<string, unknown>) => {
  stilebase.enroll = () => ({ status: 200, body: { retry_seconds: 3600, ...body } });
};

beforeEach(() => {
  stilebase = new FakeStilebase();
  now = NOW;
  errors = [];
  background = [];
  toB = [];
  decideB = () => ({ status: 200, body: PAYMENT_REQUIRED });
  settingsB = stilebase.settings as { status: number; body: unknown };
});

describe("a gate with STILEBASE_DOMAINS", () => {
  it("sends its domains with every enroll call and decides each listed domain with its own site", async () => {
    enrollWith({ status: "verifying", retry_seconds: 30, primary: SITE_A, sites: [SITE_A, SITE_B] });
    const g = gate({ domains: "a.com, b.com" });
    expect(await g.check(at("b.com", "/page", GPTBOT))).toMatchObject({ action: "respond", status: 402 });
    expect(stilebase.to(ENROLL)[0]!.body).toEqual({
      host: "b.com",
      nonce: expect.stringMatching(/^[0-9a-f]{32}$/),
      source: "domain",
      domains: ["a.com", "b.com"],
    });
    expect(toB.filter((c) => c.path === `${B_PATH}/decide`)).toHaveLength(1);
    expect(stilebase.to(DECIDE)).toHaveLength(0);

    await g.check(at("www.a.com", "/x", GPTBOT)); // its twin
    expect((stilebase.to(DECIDE)[0]!.body!.request as Record<string, unknown>).host).toBe("a.com");
    expect(toB.filter((c) => c.path === `${B_PATH}/decide`)).toHaveLength(1);
  });

  it("never decides a listed domain without a site with the primary", async () => {
    enrollWith({ status: "verifying", retry_seconds: 30, primary: SITE_A, sites: [SITE_A] });
    const g = gate({ domains: ["a.com", "b.com"] });
    expect(await g.check(at("b.com", "/", GPTBOT))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    expect(stilebase.to(DECIDE)).toHaveLength(0);
    expect(toB).toHaveLength(0);
    // Asked about again when due, as the owner's own domain.
    now += 30_000;
    await g.check(at("b.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL).map((c) => [c.body!.host, c.body!.source])).toEqual([
      ["b.com", "domain"],
      ["b.com", "domain"],
    ]);
  });

  it("lets hosts it doesn't list through at once, never deciding nor reporting them", async () => {
    enrollWith({ status: "ready", gateway_id: GATEWAY_ID, site_key: KEY, primary: SITE_A, sites: [SITE_B] });
    const g = gate({ domains: "b.com" });
    expect(await g.check(at("other.com", "/", GPTBOT))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    await tick();
    now += 10_000;
    expect(await g.check(at("other.com", "/", GPTBOT))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    await tick();
    expect(stilebase.to(DECIDE)).toHaveLength(0);
    expect(stilebase.to(ENROLL)).toHaveLength(0); // a visitor picks the Host: never reported
  });

  it("with STILEBASE_DOMAIN too, decides other hosts with that domain's site, never the primary", async () => {
    enrollWith({ status: "verifying", primary: SITE_B, sites: [SITE_A, SITE_B] });
    const g = gate({ domain: "a.com", domains: "b.com" });
    expect(await g.check(at("other.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 });
    expect(stilebase.to(DECIDE)).toHaveLength(1); // A's
    expect(toB).toHaveLength(0);
    expect(stilebase.to(ENROLL)[0]!.body).toMatchObject({ host: "a.com", source: "domain", domains: ["a.com", "b.com"] });
  });

  it("keeps remembered passes and the breaker per site", async () => {
    enrollWith({ status: "verifying", primary: SITE_A, sites: [SITE_A, SITE_B] });
    decideB = () => ({ status: 200, body: { action: "pass", remember: { seconds: 600 } } });
    const g = gate({ domains: "a.com,b.com" });
    await g.check(at("a.com")); // a person: remembered on A
    await g.check(at("b.com")); // the same person on B: B is asked
    await g.check(at("b.com"));
    expect(stilebase.to(DECIDE)).toHaveLength(1);
    expect(toB.filter((c) => c.path === `${B_PATH}/decide`)).toHaveLength(1);

    stilebase.decide = () => ({ status: 500 });
    for (let i = 0; i < 5; i++) await g.check(at("a.com", `/${i}`, GPTBOT)); // A's breaker opens
    expect(await g.check(at("a.com", "/5", GPTBOT))).toMatchObject({ action: "pass" });
    expect(stilebase.to(DECIDE)).toHaveLength(6);
    decideB = () => ({ status: 200, body: PAYMENT_REQUIRED });
    expect(await g.check(at("b.com", "/6", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // B's is shut
  });

  it("enrolls a listed domain again when its site is gone, and lets it through when Stilebase names none", async () => {
    enrollWith({ status: "verifying", primary: SITE_A, sites: [SITE_A, SITE_B] });
    const g = gate({ domains: "a.com,b.com" });
    await g.check(at("b.com", "/", GPTBOT));
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    settingsB = { status: 404 }; // B archived
    enrollWith({ status: "verifying", primary: SITE_A, sites: [SITE_A] });
    now += 301_000; // B's settings due again
    await g.check(at("b.com", "/", GPTBOT));
    await tick();
    now += 10_000;
    await g.check(at("b.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["b.com", "b.com"]);
    const decided = toB.filter((c) => c.path === `${B_PATH}/decide`).length;
    expect(await g.check(at("b.com", "/", GPTBOT))).toMatchObject({ action: "pass" });
    expect(toB.filter((c) => c.path === `${B_PATH}/decide`)).toHaveLength(decided);
    expect(stilebase.to(DECIDE)).toHaveLength(0); // never the primary instead
  });

  it("settles a held payment with the listed site that decided it", async () => {
    enrollWith({ status: "verifying", primary: SITE_A, sites: [SITE_A, SITE_B] });
    decideB = () => ({ status: 200, body: { action: "pass", settle_after: { max_bytes: 1000 } } });
    const g = gate({ domains: "a.com,b.com" });
    const decision = await g.check(at("b.com", "/paid", PAID));
    expect(decision.action).toBe("hold");
    if (decision.action !== "hold") return;
    await g.settle(decision.ticket, { status: 200, body: new Uint8Array() });
    const settle = toB.find((c) => c.path === `${B_PATH}/settle`);
    expect((settle!.body!.request as Record<string, unknown>).host).toBe("b.com");
  });

  it("ignores entries that aren't bare domains, with a warning", async () => {
    enrollWith({ status: "verifying" });
    const g = gate({ domains: "a.com,https://b.com" });
    await g.check(at("a.com"));
    expect(errors).toContain("STILEBASE_DOMAINS: 1 entries ignored (not bare domains like example.com, or past the 50th)");
    expect(stilebase.to(ENROLL)[0]!.body!.domains).toEqual(["a.com"]);
  });

  it("is ignored with a site key", async () => {
    const g = createGate({ key: KEY, domains: "b.com", apiUrl: API, fetch, now: () => now, onError: () => undefined });
    await g.check(at("b.com", "/", GPTBOT));
    expect(stilebase.to(DECIDE)).toHaveLength(1);
    expect(toB).toHaveLength(0);
    expect(stilebase.to(ENROLL)).toHaveLength(0);
  });
});

describe("a gate with STILEBASE_DOMAINS (review)", () => {
  it("warns when STILEBASE_DOMAIN pushes the 50th listed domain out", async () => {
    const many = Array.from({ length: 50 }, (_, i) => `s${i}.com`).join(",");
    const g = gate({ domain: "main.com", domains: many });
    await g.check(at("main.com"));
    expect(errors).toContain("STILEBASE_DOMAINS: 1 entries ignored (not bare domains like example.com, or past the 50th)");
  });

  it("follows a new refusal of a key after leaving its gateway and coming back to it", () => {
    type Inner = {
      adopt(slot: unknown, named: { host: string; gatewayId: string; secret: string; siteKey: string }): void;
      refused(site: { gatewayId: string; secret: string }): void;
      primary: { askAt: number; site: { gatewayId: string; secret: string } | null };
    };
    const g = gate() as unknown as Inner;
    const siteG = { host: "a.com", gatewayId: GATEWAY_ID, secret: "sbsec_g", siteKey: "k" };
    const siteH = { host: "a.com", gatewayId: B, secret: "sbsec_h", siteKey: "k" };
    g.adopt(g.primary, siteG);
    g.refused(g.primary.site!);
    g.adopt(g.primary, siteH);
    g.adopt(g.primary, siteG); // back, with the same key
    g.primary.askAt = 1e15;
    g.refused(g.primary.site!);
    expect(g.primary.askAt).toBe(0); // followed: enrolled again at once
  });

  it("settles a ticket the gate didn't hand out with the default site, as before", async () => {
    stilebase.decide = () => ({ status: 200, body: { action: "pass", settle_after: { max_bytes: 1000 } } });
    const g = createGate({ key: KEY, apiUrl: API, fetch, now: () => now, onError: () => undefined });
    const decision = await g.check(at("a.com", "/paid", PAID));
    if (decision.action !== "hold") throw new Error("not held");
    const settled = await g.settle({ ...decision.ticket }, { status: 200, body: new Uint8Array() });
    expect(settled.action).toBe("send");
  });
});

describe("a gate with STILEBASE_DOMAINS (review 2)", () => {
  const WWW_B = { host: "www.b.com", gateway_id: B, site_key: KEY_B };

  it("never takes the primary when no entry of the list is usable", async () => {
    enrollWith({ status: "ready", gateway_id: GATEWAY_ID, site_key: KEY, primary: SITE_A });
    const g = gate({ domains: "https://a.com https://b.com" });
    expect(await g.check(at("b.com", "/", GPTBOT))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    await tick();
    expect(stilebase.to(DECIDE)).toHaveLength(0);
    expect(errors.some((e) => e.startsWith("STILEBASE_DOMAINS: 2 entries ignored"))).toBe(true);
  });

  it("keeps a site got through its twin when another domain's answer doesn't name it", async () => {
    stilebase.enroll = (body) => ({
      status: 200,
      body:
        body.host === "b.com"
          ? { status: "ready", retry_seconds: 3600, gateway_id: B, site_key: KEY_B, sites: [WWW_B] }
          : { status: "verifying", retry_seconds: 30, sites: [WWW_B] },
    });
    const g = gate({ domains: "a.com,b.com" });
    expect(await g.check(at("b.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // B, by its ready
    decideB = () => ({ status: 401 }); // B's key rotated
    now += 1_000;
    await g.check(at("b.com", "/1", GPTBOT));
    await tick();
    decideB = () => ({ status: 200, body: PAYMENT_REQUIRED });
    now += 10_000;
    await g.check(at("a.com", "/", GPTBOT)); // a.com has no site: due, but the refused b.com goes first
    await tick();
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["b.com", "b.com"]);
    expect(await g.check(at("b.com", "/2", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // still B
  });

  it("never settles a ticket it can't trace with another site", async () => {
    enrollWith({ status: "verifying", primary: SITE_A, sites: [SITE_A, SITE_B] });
    decideB = () => ({ status: 200, body: { action: "pass", settle_after: { max_bytes: 1000 } } });
    const g = gate({ domain: "a.com", domains: "b.com" });
    const decision = await g.check(at("b.com", "/paid", PAID));
    if (decision.action !== "hold") throw new Error("not held");
    expect(await g.settle({ ...decision.ticket }, { status: 200, body: new Uint8Array() })).toMatchObject({ action: "respond", status: 503 });
    expect(stilebase.to("/v1/gate/sites/" + GATEWAY_ID + "/settle")).toHaveLength(0);
  });
});

describe("a gate with STILEBASE_DOMAINS (review 3)", () => {
  it("decides a listed domain with a port as that domain", async () => {
    enrollWith({ status: "ready", gateway_id: GATEWAY_ID, site_key: KEY, sites: [SITE_A] });
    const g = gate({ domains: "a.com" });
    expect(await g.check(at("a.com:8443", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 });
    expect((stilebase.to(DECIDE)[0]!.body!.request as Record<string, unknown>).host).toBe("a.com");
  });

  it("warns that a site key ignores STILEBASE_DOMAINS", () => {
    createGate({ key: KEY, domains: "a.com,b.com", apiUrl: API, fetch, now: () => now, onError: (e) => errors.push(e.message) });
    expect(errors).toEqual(["STILEBASE_DOMAINS needs an install key (sbi_…): every request is decided with this site key's site"]);
  });

  it("never makes a host it doesn't list wait for a cold start", async () => {
    let release = () => undefined as void;
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 30 } });
    const slow: typeof fetch = (input, init) =>
      String(input).includes("/enroll") ? new Promise((done) => (release = () => done(fetch(input, init)))) : fetch(input, init);
    const g = createGate({ key: INSTALL_KEY, domains: "a.com", apiUrl: API, fetch: slow, now: () => now, onError: () => undefined });
    await g.check(at("a.com")); // starts the first enroll call, which hangs
    const started = Date.now();
    expect(await g.check(at("health.internal"))).toEqual({ action: "pass", responseHeaders: {}, capture: null });
    expect(Date.now() - started).toBeLessThan(500);
    release();
  });
});

describe("a gate with STILEBASE_DOMAINS (review 4)", () => {
  it("enrolls a refused twin again soon, though its sibling's call came first", async () => {
    let site = { gateway_id: GATEWAY_ID, site_key: KEY };
    stilebase.enroll = (body) => ({
      status: 200,
      body: { status: "ready", retry_seconds: 3600, ...site, sites: [{ host: "a.com", ...site }], primary: { host: body.host, ...site } },
    });
    const g = gate({ domains: "a.com,www.a.com" });
    await g.check(at("a.com", "/", GPTBOT));
    now += 10_000;
    await g.check(at("www.a.com", "/", GPTBOT)); // its own call: G, by its ready
    await tick();
    stilebase.decide = () => ({ status: 404, body: { error: "Unknown site" } }); // G archived
    site = { gateway_id: B, site_key: KEY_B };
    now += 1_000;
    await g.check(at("a.com", "/1", GPTBOT)); // refuses both
    await tick();
    now += 10_000;
    await g.check(at("a.com", "/2", GPTBOT)); // a.com's own call: B
    await tick();
    now += 10_000;
    await g.check(at("www.a.com", "/3", GPTBOT)); // www.a.com still due
    await tick();
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["a.com", "www.a.com", "a.com", "www.a.com"]);
    expect(await g.check(at("www.a.com", "/4", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // with B
  });
});
