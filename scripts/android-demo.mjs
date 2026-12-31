import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";

const sdk = process.env.ANDROID_HOME ?? join(process.env.LOCALAPPDATA, "Android", "Sdk");
const java = process.env.JAVA_HOME ?? "C:\\Program Files\\Android\\Android Studio\\jbr";
const adbPath = join(sdk, "platform-tools", "adb.exe");
const emulator = join(sdk, "emulator", "emulator.exe");
const names = process.argv[2] === "--folder";
const port = names ? "5572" : "5570";
const serial = names ? `emulator-${port}` : process.argv[2] ?? `emulator-${port}`;
const avd = "Medium_Phone_API_37.0";
const apk = "android/app/build/outputs/apk/debug/app-debug.apk";
const pkg = "app.bfe.client.debug";
const adbEnv = { ...process.env };
for (const key of Object.keys(adbEnv)) {
  if (/^(ADB_|ANDROID_ADB_|ANDROID_SERIAL$)/i.test(key)) delete adbEnv[key];
}
let target = ["-s", serial];
let stage = "checking Android tools";

function localAdb(args, input) {
  return execFileSync(adbPath, ["-H", "127.0.0.1", "-P", "5037", ...args], {
    env: adbEnv, input, encoding: "utf8", timeout: 150_000, stdio: "pipe",
  }).trim();
}

function adb(...args) {
  return localAdb([...target, ...args]);
}

function verifyNamesEmulator() {
  const transport = localAdb(["devices", "-l"]).match(/^emulator-5572\s+device\s+.*transport_id:(\d+)\s*$/m);
  if (!transport) throw new Error("Missing local emulator transport.");
  target = ["-t", transport[1]];
  const check = `
    $ErrorActionPreference = 'Stop'
    $owner = (Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 5573 -State Listen).OwningProcess
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$owner"
    if ($p.Name -ne 'qemu-system-x86_64.exe' -or
        $p.CommandLine -notmatch '(^|\\s)-read-only(\\s|$)' -or
        $p.CommandLine -notmatch '(^|\\s)-no-snapshot(\\s|$)' -or
        $p.CommandLine -notmatch '(^|\\s)-port\\s+5572(\\s|$)') { exit 1 }
  `;
  execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", check], { timeout: 15_000, stdio: "pipe" });
  if (adb("get-serialno") !== serial || adb("shell", "getprop", "ro.kernel.qemu") !== "1" ||
      adb("shell", "getprop", "ro.boot.qemu.avd_name") !== avd) {
    throw new Error("Unexpected emulator. Folder transfer refused.");
  }
}

async function openNames() {
  stage = "checking the approved folder";
  const { folderSnapshot, serveReader } = await import("./android-names.mjs");
  const { snapshot, read } = folderSnapshot();
  const input = JSON.stringify(snapshot);
  const action = `bfe.names.${randomUUID().replaceAll("-", "")}`;
  const base = `cache/${action}`;
  stage = "transferring the names to private emulator storage";
  // stdin only: keep names out of command lines, logs, shared storage and APKs.
  adb("shell", "am", "force-stop", pkg);
  try {
    localAdb([...target, "shell", "-T", "run-as", pkg, "sh", "-c",
      `'umask 077; cat > ${base}.part'`], input);
    if (adb("shell", "run-as", pkg, "stat", "-c", "%s", `${base}.part`) !== String(Buffer.byteLength(input))) {
      throw new Error("Incomplete transfer.");
    }
    adb("shell", "run-as", pkg, "mv", `${base}.part`, `${base}.json`);
    stage = "waiting for the viewer to confirm the list";
    adb("shell", "am", "start", "-W", "-a", action, "-n", `${pkg}/app.bfe.client.MainActivity`);
    adb("shell", "run-as", pkg, "sh", "-c",
      `'for i in $(seq 1 200); do [ -f ${base}.ok ] && exit 0; sleep 0.1; done; exit 1'`);
  } finally {
    adb("shell", "run-as", pkg, "rm", "-f", `${base}.part`, `${base}.json`, `${base}.ok`);
  }
  stage = "connecting the private emulator reader";
  // -U is a Unix domain socket inside the debug app's private directory.
  const pipe = spawn(adbPath, ["-H", "127.0.0.1", "-P", "5037", ...target, "shell", "-T",
    "run-as", pkg, "toybox", "nc", "-U", `${base}.sock`], { env: adbEnv, stdio: ["pipe", "pipe", "ignore"] });
  const stop = () => {
    pipe.stdin.destroy();
    pipe.stdout.destroy();
    pipe.kill();
  };
  pipe.once("error", stop);
  pipe.stdin.once("error", stop);
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  const timer = setTimeout(stop, 30_000);
  try {
    await serveReader(pipe.stdout, pipe.stdin, read, () => {
      clearTimeout(timer);
      stage = "reading a selection";
      console.log(`Demo folder ready on ${serial}: ${snapshot.rows.length} names${snapshot.partial ? " (partial)" : ""}.`);
      console.log("Keep this terminal open. Only tapped text files are read. Edits stay in the emulator until you close the viewer.");
    });
  } finally {
    clearTimeout(timer);
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    stop();
  }
}

async function launch() {
  if (process.argv.length > 3 || !/^emulator-\d+$/.test(serial)) throw new Error("Debug builds require an emulator serial.");
  if (names && (process.env.NODE_DEBUG || process.env.NODE_DEBUG_NATIVE || process.env.BFE_STATE_DIR || process.env.BFE_KEYSTORE)) {
    throw new Error("Use a demo shell without diagnostics or custom state.");
  }
  if (![adbPath, emulator, join(java, "bin", "java.exe")].every(existsSync)) {
    throw new Error("Install the Android SDK, emulator and Android Studio JBR. Check ANDROID_HOME and JAVA_HOME.");
  }
  const devices = localAdb(["devices"]);
  const present = devices.split(/\r?\n/).some(line => line.split(/\s+/)[0] === serial);
  if (!present && !names && process.argv[2]) throw new Error(`Start ${serial} before selecting it.`);
  if (!present && !execFileSync(emulator, ["-list-avds"], { encoding: "utf8" }).split(/\r?\n/).includes(avd)) {
    throw new Error(`Create ${avd} or run npm run demo:android -- emulator-PORT with a running emulator.`);
  }
  stage = "building the debug APK";
  const build = names ? "gradlew.bat --no-daemon --max-workers=2" : "gradlew.bat";
  execFileSync("cmd.exe", ["/d", "/c", `${build} --offline :app:assembleDebug --console=plain`], {
    cwd: "android", env: { ...process.env, ANDROID_HOME: sdk, JAVA_HOME: java }, stdio: "inherit",
  });
  stage = "starting the temporary emulator";
  if (!present) {
    console.log("Starting a temporary Android emulator. A cold boot can take two minutes.");
    const processHandle = spawn(emulator, ["-avd", avd, "-read-only", "-no-snapshot", "-port", port,
      "-no-audio", "-camera-front", "none", "-camera-back", "none"], { detached: true, stdio: "ignore", env: adbEnv });
    await new Promise((resolve, reject) => {
      processHandle.once("spawn", resolve);
      processHandle.once("error", reject);
    });
    processHandle.unref();
  }
  if (adb("wait-for-device", "shell", "getprop", "ro.kernel.qemu") !== "1") {
    throw new Error("Install refused. Select an Android emulator.");
  }
  adb("shell", 'until [ "$(getprop sys.boot_completed)" = 1 ]; do sleep 1; done');
  stage = "verifying the local read-only emulator";
  if (names) verifyNamesEmulator();
  stage = "installing the demo APK";
  if (!adb("install", "-r", apk).endsWith("Success")) throw new Error("Demo APK installation failed.");
  if (names) return openNames();
  const start = adb("shell", "am", "start", "-W", "-n", "app.bfe.client.debug/app.bfe.client.MainActivity");
  if (!start.includes("Status: ok")) throw new Error("Could not open BF&E Demo. Check the emulator screen.");
  console.log(`BF&E Demo opened on ${serial}. Sample changes reset when the app reloads.`);
}

launch().catch(error => {
  console.error("Android demo stopped.", names
    ? `Failed while ${stage}. Close the temporary demo emulator before retrying.`
    : error.message.split("\n")[0]);
  process.exitCode = 1;
});
