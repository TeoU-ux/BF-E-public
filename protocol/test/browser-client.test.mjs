import assert from "node:assert/strict";
import { test } from "node:test";
import { createClient, PROTOCOL_VERSION } from "../../client/src/api/generated/index.ts";

const info = {
  serverId: "server", bootId: "boot", protocolVersion: PROTOCOL_VERSION,
  supportedMajors: [1], securityEpoch: 2, appVersion: "0.1.0",
};
const metadata = { size: 3, modifiedAt: "2026-12-20T01:02:03.000Z" };
const preview = {
  ...metadata, content: "x\r\n", bomPresent: false, newline: "crlf",
  encoding: "utf-8", hash: "a".repeat(64), editable: true,
};

test("browser API matches server wrappers, pagination and encoded relative URLs", async (t) => {
  const roots = { roots: [{ rootId: "r", label: "Work", writable: false }] };
  const list = { entries: [{ name: "x", type: "file", ...metadata }], nextCursor: "a+b=" };
  const search = {
    results: [{ path: "src/x", ...metadata }], nextCursor: null, partial: true, visited: 20,
  };
  const ticket = { ticket: "b".repeat(43), expiresInSeconds: 60 };
  const responses = [info, roots, list, list, search, preview, ticket];
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(responses.shift()));
  const api = createClient(() => "canary");
  assert.deepEqual(await api.info(), info);
  assert.deepEqual(await api.roots(), roots);
  assert.deepEqual(await api.list("r", ""), list);
  assert.deepEqual(await api.list("r", "a & b/#", list.nextCursor), list);
  assert.deepEqual(await api.search("r", "a&b", "next"), search);
  assert.deepEqual(await api.file("r", "src/x"), preview);
  assert.deepEqual(await api.ticket(), ticket);
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [url] }) => url), [
    "/api/v1/info", "/api/v1/roots", "/api/v1/list?rootId=r&path=",
    "/api/v1/list?rootId=r&path=a+%26+b%2F%23&cursor=a%2Bb%3D",
    "/api/v1/search?rootId=r&name=a%26b&cursor=next",
    "/api/v1/file?rootId=r&path=src%2Fx", "/api/v1/bridge-ticket",
  ]);
  for (const { arguments: [url, init] } of fetch.mock.calls) {
    assert.equal(init.method, url.endsWith("bridge-ticket") ? "POST" : "GET");
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer canary");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    assert.equal(init.credentials, "omit");
  }
});

test("a missing token sends nothing; a changed token must pass the floor again", async (t) => {
  let token = null;
  const api = createClient(() => token);
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(
    token === "first" ? info : { ...info, securityEpoch: 0 },
  ));
  await assert.rejects(api.roots(), { status: 401, code: "AUTH_REQUIRED" });
  assert.equal(fetch.mock.callCount(), 0);
  token = "first";
  await api.info();
  token = "second";
  await assert.rejects(api.roots(), { status: 426, code: "VERSION_MISMATCH" });
  assert.deepEqual(fetch.mock.calls.map((call) => call.arguments[0]), ["/api/v1/info", "/api/v1/info"]);
});

test("HTTP and network errors preserve codes and status without echoing secrets", async (t) => {
  const api = createClient(() => "canary");
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: { code: "FORBIDDEN", message: "canary" } }, { status: 403 }));
  await assert.rejects(api.info(), (err) => {
    assert.equal(err.status, 403);
    assert.equal(err.code, "FORBIDDEN");
    assert.doesNotMatch(String(err), /canary/);
    return true;
  });
  fetch.mock.mockImplementation(async () => { throw new Error("canary"); });
  await assert.rejects(api.info(), { code: "NETWORK", status: 0 });
});

test("invalid responses fail closed, including nested entries and absolute paths", async (t) => {
  const api = createClient(() => "canary");
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(info));
  await api.info();
  const invalid = { code: "INVALID_RESPONSE", status: 200 };
  for (const [call, body] of [
    [api.roots, []],
    [() => api.list("r", ""), { entries: [{ ...metadata, type: "link", name: "x" }], nextCursor: null }],
    [() => api.search("r", "xx"), {
      results: [{ path: "C:/file", ...metadata }], nextCursor: null, partial: false, visited: 1,
    }],
    [() => api.file("r", "x"), { ...preview, encoding: "utf-16" }],
    [api.ticket, { expiresInSeconds: 60 }],
  ]) {
    fetch.mock.mockImplementation(async () => Response.json(body));
    await assert.rejects(call(), invalid);
  }
  fetch.mock.mockImplementation(async () => new Response("canary"));
  await assert.rejects(api.info(), invalid);
});
