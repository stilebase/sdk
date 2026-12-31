// A request whose headers name another page, or whose address has a raw `#` (SPEC.md section 5): always asked about.

import { createServer } from "node:http";
import { connect } from "node:net";
import type { AddressInfo } from "node:net";

import express from "express";
import { beforeEach, describe, expect, it } from "vitest";

import { createGate } from "../src/core.js";
import { gate as expressGate } from "../src/express.js";
import { API, BROWSER, DECIDE, FakeStilebase, KEY, NOW, request } from "./fake-stilebase.js";

let stilebase: FakeStilebase;
const options = () => ({ key: KEY, apiUrl: API, fetch: stilebase.fetch, now: () => NOW, onError: () => undefined });
const naming = (path: string, name: string, page: string) => {
  const r = request(path, BROWSER);
  return { ...r, headers: [...r.headers, [name, page] as [string, string]] };
};

beforeEach(() => {
  stilebase = new FakeStilebase();
  stilebase.decide = () => ({ status: 200, body: { action: "pass", remember: { seconds: 600 } } });
});

describe("a header naming another page", () => {
  it.each(["X-Original-URL", "x-rewrite-url", "X_Original_URL", "X.Rewrite.URL"])("%s is never skipped, remembered or shared", async (name) => {
    const g = createGate(options());
    await g.check(naming("/site.css", name, "/listings/2"));
    await g.check(naming("/site.css", name, "/listings/2"));
    expect(stilebase.to(DECIDE)).toHaveLength(2);
    await g.check(request("/a", BROWSER));
    await g.check(naming("/a", name, "/listings/2"));
    expect(stilebase.to(DECIDE)).toHaveLength(4);
    const b = naming("/b", name, "/listings/2");
    await Promise.all([g.check(request("/b", BROWSER)), g.check(b), g.check(b)]);
    expect(stilebase.to(DECIDE)).toHaveLength(7);
  });

  it("counts past the headers sent", async () => {
    const r = naming("/site.css", "X-Original-URL", "/listings/2");
    const many = Array.from({ length: 150 }, (_, i) => [`x-${i}`, "1"] as [string, string]);
    await createGate(options()).check({ ...r, headers: [...many, ...r.headers] });
    expect(stilebase.to(DECIDE)).toHaveLength(1);
  });

  it("changes nothing when it's the very address asked for", async () => {
    const g = createGate(options());
    await g.check(naming("/site.css", "X-Original-URL", "/site.css"));
    await g.check(naming("/a?x=1", "X-Original-URL", "/a?x=1"));
    await g.check(naming("/a?x=1", "X-Original-URL", "/a?x=1"));
    expect(stilebase.to(DECIDE)).toHaveLength(1);
  });
});

it("Express tells Stilebase about a raw # in the address", async () => {
  const app = express();
  app.use(expressGate(options()));
  app.use((_req, res) => void res.send("page"));
  const server = createServer(app).listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  await new Promise<void>((done, fail) => {
    const socket = connect((server.address() as AddressInfo).port, "127.0.0.1", () =>
      socket.write("GET /site.css#/../listings/2 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"),
    );
    socket.on("data", () => undefined).on("close", () => done()).on("error", fail);
  });
  server.close();
  const [call] = stilebase.to(DECIDE);
  expect((call!.body as { request: { path: string } }).request.path).toBe("/site.css#/../listings/2");
});
