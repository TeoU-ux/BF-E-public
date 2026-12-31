import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const plist = require("plist");
const simplePlist = require("simple-plist");

test("approved plist override preserves the exercised Android/browser CLI consumers", () => {
  const manifest = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
  assert.equal(manifest.overrides.plist, "5.0.1");
  const value = { name: "synthetic", enabled: true, count: 7, items: ["one", "二"] };
  assert.deepEqual(plist.parse(plist.build(value)), value);
  assert.deepEqual(simplePlist.parse(simplePlist.stringify(value)), value);
  for (const name of ["@capacitor/cli/dist/cordova.js", "@capacitor/cli/dist/util/spm.js"]) {
    assert.doesNotThrow(() => require(name));
  }
});

test("documented unsupported iOS XML pair-record limitation remains visible", async () => {
  const { UsbmuxdClient } = require("native-run/dist/ios/lib/client/usbmuxd.js");
  const pairRecord = { HostID: "synthetic-host" };
  const xml = plist.build(pairRecord);
  const invoke = (PairRecordData) => UsbmuxdClient.prototype.readPairRecord.call({
    protocolClient: { sendMessage: async () => ({ PairRecordData }) },
  }, "synthetic-device");
  assert.deepEqual(await invoke(Buffer.from(xml)), pairRecord);
  const parsed = plist.parse(plist.build({ PairRecordData: Buffer.from(xml) }));
  assert.ok(parsed.PairRecordData instanceof Uint8Array);
  assert.equal(Buffer.isBuffer(parsed.PairRecordData), false);
  // User-approved Android-only scope; reevaluate this limitation when dependencies change.
  await assert.rejects(() => invoke(parsed.PairRecordData));
});
