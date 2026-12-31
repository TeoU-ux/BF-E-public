import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

test("Android demo tools reject non-emulator targets before reaching the SDK", () => {
  for (const script of ["android-demo", "test-android-demo"]) {
    for (const target of ["physical-device", "127.0.0.1:5555", "emulator-5570 extra", "-d"]) {
      const result = spawnSync(process.execPath, [`scripts/${script}.mjs`, target], {
        cwd: new URL("../", import.meta.url),
        env: { ...process.env, ANDROID_HOME: "no-android-sdk" },
        encoding: "utf8", timeout: 5000,
      });
      assert.equal(result.status, 1);
      assert.match(result.stderr, /emulator serial/);
    }
  }
});

test("folder launcher pins local ADB, keeps names out of argv and cleans up interrupted input", () => {
  const preload = `
    import child from "node:child_process";
    import fs from "node:fs";
    import { syncBuiltinESMExports } from "node:module";
    import { PathGuard } from ${JSON.stringify(new URL("../server/dist/pathguard.js", import.meta.url).href)};
    fs.existsSync = () => true;
    PathGuard.prototype.previewRoot = ({ path }) => ({ canonicalPath: path, identity: "fixture" });
    PathGuard.prototype.listVerified = () => [{name: "private-canary", type: "file"}];
    child.execFileSync = (exe, args, opts) => {
      if (exe === "cmd.exe" || exe === "powershell.exe") return "";
      if (args.slice(0, 4).join(" ") !== "-H 127.0.0.1 -P 5037" ||
          opts.env.ADB_SERVER_SOCKET || opts.env.ADB_TRACE || args.join(" ").includes("private-canary")) {
        process.exit(9);
      }
      const command = args.slice(4).join(" ");
      if (command.startsWith("devices")) return "emulator-5572 device transport_id:77";
      if (command.includes("ro.kernel.qemu")) return "1";
      if (command.includes("ro.boot.qemu.avd_name")) return "Medium_Phone_API_37.0";
      if (command.includes("get-serialno")) return "emulator-5572";
      if (command.includes("install -r")) return "Success";
      if (opts.input) {
        if (!command.startsWith("-t 77 ") || !opts.input.includes("private-canary")) process.exit(8);
        console.log("transfer attempted");
        throw new Error("private-canary");
      }
      if (command.includes("rm -f") && command.includes(".part") && command.includes(".json")) console.log("cleanup called");
      return "";
    };
    syncBuiltinESMExports();
  `;
  const result = spawnSync(process.execPath, ["--import", `data:text/javascript,${encodeURIComponent(preload)}`,
    "scripts/android-demo.mjs", "--folder"], {
    cwd: new URL("../", import.meta.url),
    env: { ...process.env, BFE_DEMO_FOLDER: "C:\\DemoFolder", BFE_STATE_DIR: "", BFE_KEYSTORE: "", ADB_TRACE: "all", ADB_SERVER_SOCKET: "test" },
    encoding: "utf8", timeout: 10_000,
  });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /transfer attempted\s+cleanup called/);
  assert.match(result.stderr, /transferring the names/);
  assert.doesNotMatch(result.stderr, /private-canary/);
});
