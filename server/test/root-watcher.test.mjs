import assert from "node:assert/strict";
import {
  linkSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { BridgeHub } from "../dist/bridge-hub.js";
import { PathGuard } from "../dist/pathguard.js";
import { RootWatcher } from "../dist/root-watcher.js";

function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), "bfe-watch-"));
  const dir = join(base, "root");
  const other = join(base, "other");
  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(other);
  const guard = new PathGuard();
  const root = guard.registerRoot({ path: dir, label: "first" });
  const second = guard.registerRoot({ path: other, label: "second" });
  const events = [];
  const watcher = new RootWatcher(guard, (event) => events.push(event));
  t.after(() => {
    watcher.close();
    rmSync(base, { recursive: true, force: true });
  });
  return { dir, other, guard, root, second, events, watcher };
}

async function waitFor(events, count) {
  const until = performance.now() + 5000;
  while (events.length < count && performance.now() < until) await delay(25);
  assert.equal(events.length, count);
}

test("PC edits coalesce for 250 ms and reach only the authorized bridge client", async (t) => {
  const { dir, guard, root, second } = fixture(t);
  const file = join(dir, "src", "hello.txt");
  writeFileSync(file, "initial");
  const hub = new BridgeHub({
    consumeTicket: (id) => ({
      deviceId: id, rootIds: [id], tokenClass: "apk", rightsEpoch: 1, securityEpoch: 1,
    }),
  });
  const watcher = new RootWatcher(guard, (event) => hub.publishEvent(event));
  t.after(() => { watcher.close(); hub.close(); });
  async function connect(id) {
    const events = [];
    let receive;
    hub.attach({
      sendText(text) {
        const frame = JSON.parse(text);
        if (frame.type === "event") events.push(frame);
      },
      close() {},
      onClose() {},
      onMessage(handler) { receive = handler; },
    }, id);
    await receive(JSON.stringify({ type: "hello", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" }));
    return events;
  }
  const allowed = await connect(root.id);
  const denied = await connect(second.id);
  watcher.setRoots([root]);
  writeFileSync(file, "change1");
  await delay(150);
  writeFileSync(file, "change2");
  const lastWrite = performance.now();
  watcher.setRoots([{ ...root }]);
  await waitFor(allowed, 1);
  assert.ok(performance.now() - lastWrite >= 250);
  await delay(400);
  assert.deepEqual(allowed, [{
    type: "event", seq: 1, bootId: "unknown", event: "file.changed",
    rootId: root.id, path: "src/hello.txt", kind: "modified",
  }]);
  assert.deepEqual(denied, []);
});

test("creates and deletes files in new directories; ignores short-lived files", async (t) => {
  const { dir, root, events, watcher } = fixture(t);
  watcher.setRoots([root]);
  mkdirSync(join(dir, "new"));
  const file = join(dir, "new", "file.txt");
  const temp = join(dir, "temp.txt");
  writeFileSync(file, "hello");
  writeFileSync(temp, "temp");
  await delay(150);
  unlinkSync(temp);
  await waitFor(events, 1);
  unlinkSync(file);
  await waitFor(events, 2);
  assert.deepEqual(events, ["created", "deleted"].map((kind) => ({
    event: "file.changed", rootId: root.id, path: "new/file.txt", kind,
  })));
});

test("no denied paths, junction traversal, hardlinks or spurious deletes on link swaps", async (t) => {
  const { dir, other, guard, root, events, watcher } = fixture(t);
  const outside = join(other, "external.txt");
  writeFileSync(outside, "initial");
  writeFileSync(join(dir, "src", "existing.txt"), "initial");
  const hard = join(dir, "link.txt");
  linkSync(outside, hard);
  symlinkSync(other, join(dir, "escape"), "junction");
  const checked = [];
  const watchDirectory = guard.watchDirectory.bind(guard);
  guard.watchDirectory = (config, path) => {
    checked.push(path);
    return watchDirectory(config, path);
  };
  watcher.setRoots([root]);
  for (const sub of [".Git", "Node_Modules", ".config/GH", ".docker", "ok/node_modules"]) {
    mkdirSync(join(dir, sub), { recursive: true });
    writeFileSync(join(dir, sub, "config.json"), "private");
  }
  for (const name of [".ENV.local", "src/a.pem", "a~1.txt"]) writeFileSync(join(dir, name), "private");
  writeFileSync(outside, "updated");
  writeFileSync(join(dir, "new.txt"), "temporary");
  await delay(150);
  linkSync(join(dir, "new.txt"), join(other, "alias.txt"));
  renameSync(join(dir, "src"), join(other, "moved"));
  symlinkSync(other, join(dir, "src"), "junction");
  writeFileSync(join(dir, "ok", "visible.txt"), "visible");
  await waitFor(events, 1);
  unlinkSync(hard);
  await delay(600);
  assert.deepEqual(events, [{
    event: "file.changed", rootId: root.id, path: "ok/visible.txt", kind: "created",
  }]);
  assert.ok(!checked.some((path) => /^(escape\/|src\/external|.*node_modules\/|\.git\/|\.config\/gh\/)/i.test(path)));
});

test("a directory replaced while the watcher was offline needs fresh approval", async (t) => {
  const { dir, other, guard, root, events, watcher } = fixture(t);
  const path = "src/original.txt";
  writeFileSync(join(dir, path), "original");
  assert.equal(guard.watchPathMissing(root, "src/absent.txt"), true);

  const original = join(other, "original-root");
  renameSync(dir, original);
  assert.equal(guard.watchPathMissing(root, path), false);
  mkdirSync(join(dir, "src"), { recursive: true });

  watcher.setRoots([root]);
  writeFileSync(join(dir, "src", "replacement.txt"), "replacement");
  assert.equal(guard.watchPathMissing(root, path), false);
  await delay(500);
  assert.deepEqual(events, []);

  renameSync(dir, join(other, "replacement-root"));
  renameSync(original, dir);
  await delay(150);
  writeFileSync(join(dir, path), "original changed");
  await waitFor(events, 1);
  assert.deepEqual(events, [{
    event: "file.changed", rootId: root.id, path, kind: "modified",
  }]);
});

test("only registered authorized roots are active; removal and close discard pending events", async (t) => {
  const { dir, other, root, second, events, watcher } = fixture(t);
  watcher.setRoots([root, { ...second, id: "unknown" }]);
  writeFileSync(join(dir, "pending.txt"), "first");
  writeFileSync(join(other, "ignored.txt"), "second");
  await delay(150);
  watcher.setRoots([second]);
  writeFileSync(join(other, "new.txt"), "hello");
  writeFileSync(join(dir, "ignored.txt"), "ignored");
  await waitFor(events, 1);
  writeFileSync(join(other, "new.txt"), "pending");
  await delay(150);
  watcher.close();
  watcher.close();
  watcher.setRoots([root]);
  writeFileSync(join(dir, "closed.txt"), "closed");
  await delay(500);
  assert.deepEqual(events, [{
    event: "file.changed", rootId: second.id, path: "new.txt", kind: "created",
  }]);
});
