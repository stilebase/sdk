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
    expect(enroll!.body).toEqual({ host: "example.com", nonce: expect.stringMatching(/^[0-9a-f]{32}$/), source: "request" });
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

  it("keeps at most 8 hosts, the least often seen dropped, and reports the one seen most", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 3600 } });
    const g = gate();
    await g.check(at("r0.example.com")); // reported at once
    for (let i = 0; i < 3; i++) await g.check(at("example.com"));
    for (let i = 1; i <= 20; i++) await g.check(at(`r${i}.example.com`)); // made-up hosts, each seen once
    now += 10_000;
    await g.check(at("r21.example.com"));
    await tick();
    // The real host, seen three times, outlasts twenty made-up ones and is asked about first.
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toEqual(["r0.example.com", "example.com"]);
    for (let i = 0; i < 7; i++) {
      now += 10_000;
      await g.check(at("r21.example.com"));
      await tick();
    }
    // Then the rest of the 8 kept, the most recently seen first among hosts seen as often; never more than 8.
    const reported = stilebase.to(ENROLL).map((c) => c.body!.host);
    expect(new Set(reported.slice(1)).size).toBe(reported.length - 1);
    expect(reported.slice(2, 4)).toEqual(["r21.example.com", "r20.example.com"]);
    expect(reported).toHaveLength(9);
    now += 10_000;
    await g.check(at("r21.example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(9); // all 8 asked: nothing due before the hour
  });

  it("finds the site's own host however often made-up hosts are sent", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "failed", retry_seconds: 3600 } });
    const g = gate();
    for (let round = 0; round < 2; round++) for (let i = 0; i < 8; i++) await g.check(at(`junk${i}.test`)); // each seen twice
    await tick();
    for (let k = 0; k < 12; k++) {
      now += 10_000;
      await g.check(at(`junk${k % 8}.test`));
      await g.check(at("example.com"));
      await tick();
    }
    expect(stilebase.to(ENROLL).map((c) => c.body!.host)).toContain("example.com");
  });

  it("with STILEBASE_DOMAIN, decides only with that domain's own site, never the key's primary", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 30, primary: PRIMARY } });
    const g = gate({ domain: "shop.example.com" });
    expect(await g.check(at("shop.example.com", "/", GPTBOT))).toMatchObject({ action: "pass" });
    expect(stilebase.to(DECIDE)).toHaveLength(0); // another site's primary isn't this one's
    stilebase.enroll = () => ({ status: 200, body: { status: "ready", retry_seconds: 3600, gateway_id: GATEWAY_ID, site_key: KEY, primary: { ...PRIMARY, host: "other.example.com" } } });
    now += 30_000;
    await g.check(at("shop.example.com", "/", GPTBOT));
    await tick();
    expect(await g.check(at("shop.example.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 });
    now += 3_600_000;
    await g.check(at("shop.example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL).at(-1)!.body!.host).toBe("shop.example.com"); // asked again about its own domain
  });

  it("never remembers a pass the old site gave after a switch to another", async () => {
    const other = "11111111-2222-4333-8444-555555555555";
    const otherKey = `sbk_${other.replaceAll("-", "")}_${"12".repeat(32)}`;
    const toOther: string[] = [];
    const settingsDocument = (stilebase.settings as { body: unknown }).body;
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (!path.startsWith(`/v1/gate/sites/${other}/`)) return stilebase.fetch(input, init);
      toOther.push(path);
      const body = path.endsWith("/settings") ? settingsDocument : PAYMENT_REQUIRED;
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    };
    const g = gate({ fetch });
    await g.check(at("example.com")); // gateway A
    stilebase.decide = () => ({ status: 200, delayMs: 50, body: { action: "pass", remember: { seconds: 600 } } }); // A watches
    stilebase.enroll = () => ({ status: 200, body: { status: "ready", retry_seconds: 3600, primary: { host: "example.com", gateway_id: other, site_key: otherKey } } });
    now += 3_600_000; // the primary due again: B is named while A's decide is out
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "pass" });
    await tick();
    now += 1_000;
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // asked again
    expect(toOther).toContain(`/v1/gate/sites/${other}/decide`);
  });

  it("with a revoked key, waits an hour however many calls are refused", async () => {
    const g = gate();
    await g.check(at("example.com"));
    stilebase.settings = { status: 401 };
    stilebase.decide = () => ({ status: 401 });
    stilebase.enroll = () => ({ status: 401 });
    for (let i = 0; i < 100; i++) {
      now += 31_000; // past every 30-second wait, for 50 minutes
      await g.check(at("example.com", "/", GPTBOT));
      await tick();
    }
    expect(stilebase.to(ENROLL)).toHaveLength(2); // the first, and one after the site key was refused
  });

  it("after a failed enroll call, asks about no host until its wait is over", async () => {
    stilebase.enroll = () => ({ status: 429, headers: { "retry-after": "600" } });
    const g = gate();
    for (let i = 0; i < 50; i++) {
      await g.check(at(`h${i % 5}.example.com`));
      await tick();
      now += 10_000; // 500 seconds in all
    }
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    now += 100_000;
    await g.check(at("h0.example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
  });

  it("asks about the site's own host no sooner than its retry_seconds, whatever other hosts come", async () => {
    stilebase.enroll = () => ({ status: 200, body: { status: "waiting", retry_seconds: 600, reason: "Add it?" } });
    const g = gate();
    await g.check(at("example.com"));
    await tick();
    for (let i = 0; i < 30; i++) {
      now += 5_000; // 150 seconds: two new made-up hosts every 10 seconds, and the site's own
      await g.check(at(`r${i}.example.com`));
      await g.check(at("example.com"));
      await tick();
    }
    expect(stilebase.to(ENROLL).filter((c) => c.body!.host === "example.com")).toHaveLength(1);
  });

  it.each([{ status: "surprise" }, "<html>Bad gateway</html>"])("takes an answer it can't read as a failed call, for every host (%s)", async (body) => {
    stilebase.enroll = () => ({ status: 200, body });
    const g = gate();
    await g.check(at("a.example.com"));
    await tick();
    for (let i = 0; i < 5; i++) {
      now += 10_000;
      await g.check(at(`h${i}.example.com`));
      await tick();
    }
    expect(stilebase.to(ENROLL)).toHaveLength(1); // a minute for the whole key
    now += 15_000;
    await g.check(at("h0.example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
  });

  it("keeps the Retry-After of an answer that isn't JSON", async () => {
    stilebase.enroll = () => ({ status: 200, body: "<html>Down for maintenance</html>", headers: { "retry-after": "900" } });
    const g = gate();
    await g.check(at("a.example.com"));
    await tick();
    for (let i = 0; i < 80; i++) {
      now += 10_000; // 800 seconds in all
      await g.check(at(`h${i % 5}.example.com`));
      await tick();
    }
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    now += 110_000;
    await g.check(at("h0.example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
  });

  it("follows a later refusal of a key it got back after one and that worked meanwhile", async () => {
    const g = gate();
    await g.check(at("example.com"));
    stilebase.decide = () => ({ status: 401 }); // refused, answered with the same key
    now += 1_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    now += 11_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    stilebase.decide = () => ({ status: 200, body: PAYMENT_REQUIRED }); // the key works
    now += 11_000;
    await g.check(at("example.com", "/", GPTBOT));
    stilebase.decide = () => ({ status: 401 }); // rotated later
    now += 11_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    now += 11_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(3); // followed at once, not an hour later
  });

  it("leaves its site only on the answer to a refusal, not on a later answer naming none", async () => {
    const g = gate();
    await g.check(at("example.com"));
    stilebase.decide = () => ({ status: 401 }); // a refusal, answered with the same key
    now += 1_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    now += 11_000; // enroll calls at most every 10 seconds
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    stilebase.decide = () => ({ status: 200, body: PAYMENT_REQUIRED });
    stilebase.enroll = () => ({ status: 200, body: { status: "verifying", retry_seconds: 600 } }); // later: none named
    now += 3_600_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(3);
    now += 1_000;
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 }); // kept
  });

  it("leaves its site when its key is refused and Stilebase names none now, and reports hosts again", async () => {
    const g = gate();
    await g.check(at("example.com"));
    stilebase.settings = { status: 404 }; // archived
    stilebase.enroll = () => ({ status: 200, body: { status: "waiting", retry_seconds: 600 } }); // no primary now
    now += 301_000;
    await g.check(at("example.com"));
    await tick();
    now += 1_000;
    await g.check(at("example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    const decides = stilebase.to(DECIDE).length;
    now += 11_000;
    expect(await g.check(at("shop.example.org", "/", GPTBOT))).toMatchObject({ action: "pass" });
    await tick();
    expect(stilebase.to(DECIDE)).toHaveLength(decides); // no site: nobody asked about
    expect(stilebase.to(ENROLL).at(-1)!.body!.host).toBe("shop.example.org"); // the host it serves, reported
  });

  it("asks again soon when its site key is refused while an enroll call is out", async () => {
    const g = gate();
    await g.check(at("example.com"));
    stilebase.enroll = () => ({ status: 200, delayMs: 50, body: { status: "ready", retry_seconds: 3600, gateway_id: GATEWAY_ID, site_key: KEY, primary: PRIMARY } });
    stilebase.decide = () => ({ status: 401 }); // rotated while the hourly call is out; its answer has the old key
    now += 3_600_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
    now += 10_000;
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(3); // not an hour later
  });

  it("enrolls again at once when its site is gone (404), not an hour later", async () => {
    const g = gate();
    await g.check(at("example.com"));
    expect(stilebase.to(ENROLL)).toHaveLength(1);
    stilebase.settings = { status: 404 };
    now += 301_000; // the settings due again
    await g.check(at("example.com"));
    await tick();
    now += 1_000;
    await g.check(at("example.com"));
    await tick();
    expect(stilebase.to(ENROLL)).toHaveLength(2);
  });

  it("after a switch to another site, a failed load of the old site's settings doesn't hold off the new one's", async () => {
    const other = "11111111-2222-4333-8444-555555555555";
    const otherKey = `sbk_${other.replaceAll("-", "")}_${"12".repeat(32)}`;
    const toOther: string[] = [];
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (!path.startsWith(`/v1/gate/sites/${other}/`)) return stilebase.fetch(input, init);
      toOther.push(path);
      const body = path.endsWith("/settings") ? settingsDocument : PAYMENT_REQUIRED;
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    };
    const settingsDocument = (stilebase.settings as { body: unknown }).body;
    const g = gate({ fetch });
    await g.check(at("example.com", "/", GPTBOT)); // gateway A, its settings loaded
    stilebase.settings = { status: 500, delayMs: 50 }; // A's next load fails, after the switch
    stilebase.enroll = () => ({ status: 200, body: { status: "ready", retry_seconds: 3600, primary: { host: "example.com", gateway_id: other, site_key: otherKey } } });
    now += 3_600_000; // the settings and the primary both due again
    await g.check(at("example.com", "/", GPTBOT));
    await tick();
    now += 1_000;
    expect(await g.check(at("example.com", "/", GPTBOT))).toMatchObject({ action: "respond", status: 402 });
    expect(toOther).toContain(`/v1/gate/sites/${other}/decide`);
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
    expect(stilebase.to(ENROLL)[0]!.body).toMatchObject({ host: "shop.example.com", source: "domain" });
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
    expect(JSON.stringify(decision)).not.toContain("sbsec_"); // a logged decision never shows the site's secret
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
