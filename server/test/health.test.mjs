import assert from "node:assert/strict";
import { test } from "node:test";
import { buildApp } from "../dist/app.js";

test("GET /api/v1/health returns status and protocol version", async () => {
  const app = buildApp();
  try {
    const res = await app.inject({ method: "GET", url: "/api/v1/health" });
    assert.equal(res.statusCode, 200);
    const body = res.json();
    assert.equal(body.status, "ok");
    assert.deepEqual(body.protocolVersion, { major: 1, minor: 2 });
  } finally {
    await app.close();
  }
});

test("unknown routes are 404", async () => {
  const app = buildApp();
  try {
    const res = await app.inject({ method: "GET", url: "/nope?label=example-private-value" });
    assert.equal(res.statusCode, 404);
    assert.deepEqual(res.json(), { error: { code: "NOT_FOUND", message: "Request failed" } });
  } finally {
    await app.close();
  }
});

test("the health rate limit includes Retry-After", async () => {
  const app = buildApp();
  try {
    for (let count = 0; count < 600; count++) {
      assert.equal((await app.inject("/api/v1/health")).statusCode, 200);
    }
    const limited = await app.inject("/api/v1/health");
    assert.equal(limited.statusCode, 429);
    const seconds = Number(limited.headers["retry-after"]);
    assert.ok(Number.isInteger(seconds) && seconds >= 1 && seconds <= 60);
  } finally {
    await app.close();
  }
});
