import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { Server } from "node:http";
import { PassThrough } from "node:stream";
import { AdminAuth } from "../server/dist/admin-auth.js";
import { SingleInstanceLock } from "../server/dist/single-instance.js";
import { interactive, withBrowserDemo } from "./browser-demo.mjs";

test("launcher identifies the failing startup step without logging arguments, errors or pairing advice", () => {
  for (const [setup, expected] of [
    ["process.env.PWDEBUG='private-canary'", /PWDEBUG.*diagnostic logging/i],
    [`const { AdminAuth } = await import(${JSON.stringify(new URL("../server/dist/admin-auth.js", import.meta.url).href)});
      AdminAuth.prototype.enroll = async () => { throw new Error("private-canary"); };`, /temporary admin/i],
  ]) {
    const preload = `process.stdin.isTTY = process.stderr.isTTY = true; ${setup}`;
    const result = spawnSync(process.execPath, ["--import", `data:text/javascript,${encodeURIComponent(preload)}`,
      "scripts/browser-demo.mjs"], { cwd: new URL("../", import.meta.url), encoding: "utf8", timeout: 15_000 });
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stdout + result.stderr, /private-canary|pairing code|two-minute|at .+\.mjs:/);
    assert.match(result.stderr, expected);
  }
});

test("diagnostics are refused before loading Playwright", async t => {
  const previous = process.env.npm_config_pwdebug;
  t.after(() => {
    if (previous === undefined) delete process.env.npm_config_pwdebug;
    else process.env.npm_config_pwdebug = previous;
  });
  process.env.npm_config_pwdebug = "0";
  await assert.rejects(withBrowserDemo(true, () => {}), /diagnostic logging disabled/);
});

for (const stage of ["startup interruption", "bind failure", "shutdown interruption"]) {
  test(`demo removes temporary state after ${stage}`, async t => {
    let base;
    const acquire = SingleInstanceLock.prototype.acquire;
    t.mock.method(SingleInstanceLock.prototype, "acquire", function () {
      base = join(this.path, "../..");
      return acquire.call(this);
    });
    if (stage === "startup interruption") {
      t.mock.method(AdminAuth.prototype, "enroll", async () => { process.emit("SIGINT"); });
    }
    if (stage === "bind failure") {
      t.mock.method(Server.prototype, "listen", function () {
        process.nextTick(() => this.emit("error", Object.assign(new Error("Bind failed"), { code: "EACCES" })));
        return this;
      });
    }
    await assert.rejects(withBrowserDemo(true, async ({ page }) => {
      process.emit("SIGINT");
      await page.waitForEvent("close");
    }), stage === "bind failure" ? /Bind failed/ : /Demo interrupted/);
    assert.ok(base && !existsSync(base));
  });
}

test("interactive approval accepts the browser code on the terminal and exits on tab close", async t => {
  await withBrowserDemo(true, async fixture => {
    const { page } = fixture;
    const input = new PassThrough();
    const connected = Promise.withResolvers();
    t.mock.method(console, "log", line => {
      if (line.startsWith("Connected.")) connected.resolve();
    });
    const approval = interactive(fixture, input);
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await page.getByText("Waiting for approval").waitFor();
    input.write(`${await page.locator(".code").innerText()}\r`);
    await page.getByText("Fieldwork", { exact: true }).waitFor();
    // Let the launcher observe the live state before closing its tab.
    await Promise.race([connected.promise, approval]);
    await page.close();
    await approval;
  });
});

test("Edge: pair, browse, preview live edits, search, recover, revoke", { timeout: 90_000 }, async () => {
  let base;
  await withBrowserDemo(true, async ({ page, approve, revoke, project, dropConnections }) => {
    base = join(project, "..");
    const errors = [];
    page.on("pageerror", () => errors.push("browser error"));
    const fits = async () => assert.ok(await page.evaluate(() =>
      document.documentElement.scrollWidth <= innerWidth && document.body.scrollWidth <= innerWidth));
    const row = (name) => page.locator(".row").filter({ hasText: name });
    const live = page.locator('.live[data-state="online"]');
    const close = () => page.getByRole("button", { name: "Close preview" }).click();
    await fits();
    assert.equal((await page.request.get(new URL("/admin/session", page.url()).href)).status(), 404);
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await page.getByText("Waiting for approval").waitFor();
    await approve(await page.locator(".code").innerText());
    await live.waitFor();
    await row("Fieldwork").click();
    await row("Packing list.txt").click();
    await page.getByText("Compass", { exact: false }).waitFor();
    await fits();
    assert.equal(await page.evaluate(async () => {
      const { token } = JSON.parse(sessionStorage.getItem("bfe.browser.session"));
      const query = new URLSearchParams({ rootId: document.querySelector("select").value, path: "Fieldwork/Packing list.txt" });
      return (await fetch(`/api/v1/file?${query}`, {
        method: "PUT", headers: { Authorization: `Bearer ${token}` }, redirect: "error",
      })).status;
    }), 403);
    writeFileSync(join(project, "Fieldwork", "Packing list.txt"), "Updated on the PC\n");
    await page.getByText("File changed on your PC.").waitFor();
    await page.locator("dialog .notice button").click();
    await page.getByText("Updated on the PC").waitFor();
    await page.context().setOffline(true);
    dropConnections();
    await page.locator('.live[data-state="offline"]').waitFor({ state: "attached" });
    await page.getByText("Offline. This preview may be out of date. Reconnecting…").waitFor();
    writeFileSync(join(project, "Fieldwork", "Packing list.txt"), "Edited while disconnected\n");
    await page.context().setOffline(false);
    await live.waitFor();
    assert.equal(await page.locator("dialog").getByText(/Offline/).count(), 0);
    await page.locator("dialog .notice button").click();
    await page.getByText("Edited while disconnected").waitFor();
    await close();
    const search = page.getByRole("searchbox");
    await search.fill("Packing");
    await search.press("Enter");
    await page.getByRole("heading", { name: "Search results" }).waitFor();
    await row("Packing list.txt").waitFor();
    await page.getByRole("button", { name: "Clear search" }).click();
    await page.reload();
    await live.waitFor();
    await page.setViewportSize({ width: 320, height: 640 });
    await fits();
    await page.getByRole("combobox").selectOption({ label: "Reference" });
    await row("Map.bin").click();
    await page.getByText("Binary files can’t be previewed as text.").waitFor();
    await close();
    await page.context().setOffline(true);
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await page.getByRole("button", { name: "Retry" }).waitFor();
    await page.context().setOffline(false);
    await page.getByRole("button", { name: "Retry" }).click();
    await row("Map.bin").waitFor();
    await row("Blank.txt").click();
    await page.getByText("This file is empty.").waitFor();
    await close();
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.locator(".roots").getByRole("button", { name: "Projects" }).click();
    await row("Fieldwork").waitFor();
    await fits();
    await live.waitFor();
    await revoke();
    await page.getByRole("heading", { name: "Connect to your PC" }).waitFor();
    assert.equal(await page.evaluate(() => sessionStorage.length), 0);
    assert.deepEqual(errors, []);
  });
  assert.equal(existsSync(base), false);
});
