// Runs cases.json through the TypeScript SDK and writes its answers to js.json (tests/differential.rs compares the
// crate's with them). From sdk-js, after `npm ci`: `npx vite-node ../protocol-rs/tests/differential/generate.ts`.

import { createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bareDomain, normalizeHost, parseInstallKey, proofAnswer, readEnrollAnswer } from "../../../sdk-js/src/install.js";
import { decideBody, normalizeIp, parseSettings, readAnswer, type GateRequest } from "../../../sdk-js/src/protocol.js";
import { parseSiteKey, signedHeaders } from "../../../sdk-js/src/signing.js";

type Json = any; // the cases are untyped JSON, read field by field

const here = dirname(fileURLToPath(import.meta.url));
const cases: Json = JSON.parse(readFileSync(join(here, "cases.json"), "utf8"));
const encoder = new TextEncoder();

function text(value: Json): string {
  return typeof value === "string" ? value : value.repeat.repeat(value.times) + (value.then ?? "");
}

function nonce(name: string): string {
  const m = /^nonce(\d+)$/.exec(name);
  return m ? "a".repeat(Number(m[1])) : name;
}

function proofPath(secret: string, host: string, path: string): string {
  return path
    .replace(/\{(sig|SIG|sigpct):([^}]*)\}/g, (_, kind: string, n: string) => {
      const mac = createHmac("sha256", secret).update(`challenge:${host}:${nonce(n)}`).digest("hex");
      if (kind === "SIG") return mac.toUpperCase();
      if (kind === "sigpct") return [...mac].map((c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).join("");
      return mac;
    })
    .replace(/\{(nonce\d+)\}/g, (_, n: string) => nonce(n));
}

function headersOf(value: Json): Array<[string, string]> {
  if (Array.isArray(value)) return value as Array<[string, string]>;
  return Array.from({ length: value.generate }, (_, i) => [i % value.strip_every === 0 ? "x-strip" : `x-h${i}`, `v${i}`]);
}

function key(parsed: { gatewayId?: string; keyId?: string; secret: string } | null): Json {
  return parsed === null ? null : { id: parsed.gatewayId ?? parsed.keyId, secret: parsed.secret };
}

function answer(status: number, body: Json): Json {
  const read = readAnswer(status, body);
  const lower = (h: Record<string, string>) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
  switch (read.kind) {
    case "unusable":
      return { usable: false };
    case "unknown_payment":
      return { action: "unknown_payment", retry_after: read.retryAfter };
    case "respond": {
      const headers = lower(read.headers);
      delete headers["cache-control"];
      return { action: "respond", status: read.status, headers, body: [204, 205, 304].includes(read.status) ? null : read.body };
    }
    case "settle_after":
      return { action: "pass", headers: read.responseHeaders, settle_after: read.maxBytes, capture: read.capture && { token: read.capture.token, max_bytes: read.capture.maxBytes }, remember: null };
    case "pass":
      return { action: "pass", headers: read.responseHeaders, settle_after: null, capture: read.capture && { token: read.capture.token, max_bytes: read.capture.maxBytes }, remember: read.rememberSeconds };
  }
}

function enroll(document: Json): Json {
  const read = readEnrollAnswer(document);
  const site = (s: { host: string; gatewayId: string; siteKey: string }) => ({ host: s.host, gateway_id: s.gatewayId, site_key: s.siteKey });
  return {
    readable: read.readable,
    ask_again: read.askAgainSeconds,
    primary: read.primary && site(read.primary),
    own: read.own && { gateway_id: read.own.gatewayId, site_key: read.own.siteKey },
    sites: read.sites.map(site),
  };
}

function decide(c: Json): Json {
  const r = c.request;
  const request: GateRequest = { method: r.method, path: r.path, scheme: r.scheme, headers: headersOf(r.headers), ip: r.ip, asn: r.asn ?? null, httpProtocol: r.http_protocol ?? null };
  const settings = parseSettings(c.settings);
  if (!settings) throw new Error("settings");
  return decideBody(request, settings, c.assume_https);
}

async function main(): Promise<void> {
  const secret: string = cases.secret;
  const install: string = cases.install_secret;
  const signing = [];
  for (const c of cases.signing) {
    try {
      const h = await signedHeaders(text(c.secret ?? secret), c.method, c.path, encoder.encode(text(c.body)), c.timestamp * 1000);
      signing.push({ timestamp: h["Stilebase-Timestamp"], signature: h["Stilebase-Signature"] });
    } catch (error) {
      signing.push({ error: String(error) }); // WebCrypto refuses an empty HMAC key
    }
  }
  const proofs = [];
  for (const c of cases.proofs) proofs.push(await proofAnswer(install, c.host, c.method, proofPath(install, c.host, c.path)));
  const out = {
    signing,
    site_keys: cases.site_keys.map((k: string) => key(parseSiteKey(k))),
    install_keys: cases.install_keys.map((k: string) => key(parseInstallKey(k))),
    client_ips: cases.client_ips.map((ip: string | null) => normalizeIp(ip)),
    hosts: cases.hosts.map((h: string) => normalizeHost(h)),
    domains: cases.domains.map((d: Json) => bareDomain(text(d))),
    proofs,
    settings: cases.settings.map((d: Json) => parseSettings(d)),
    settings_large_numbers: cases.settings_large_numbers.map((d: Json) => parseSettings(d)),
    answers: cases.answers.map((c: Json) => answer(c.status, c.body)),
    decide_bodies: cases.decide_bodies.map(decide),
    enroll_answers: cases.enroll_answers.map(enroll),
  };
  writeFileSync(join(here, "js.json"), JSON.stringify(out, null, 1) + "\n");
  console.error(`wrote ${join(here, "js.json")}`);
}

await main();
