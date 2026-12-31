import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { copyFileSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, parse, win32 } from "node:path";
import { fileURLToPath } from "node:url";

export function sandboxConfiguration(bundlePath) {
  if (typeof bundlePath !== "string" || !/^[a-z]:\\/i.test(bundlePath)
      || !win32.isAbsolute(bundlePath) || /[\u0000-\u001f]/u.test(bundlePath)) {
    throw new Error("Sandbox requires an absolute local Windows bundle path.");
  }
  const escaped = bundlePath.replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;",
  })[char]);
  return `<Configuration>
  <Networking>Disable</Networking>
  <vGPU>Disable</vGPU>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>${escaped}</HostFolder>
      <SandboxFolder>C:\\BfeLab</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\BfeLab\\probe.ps1</Command>
  </LogonCommand>
</Configuration>
`;
}

export function prepareSandboxLab(destination) {
  if (!isAbsolute(destination)) throw new Error("Use a new absolute destination directory.");
  const config = sandboxConfiguration(join(destination, "bundle"));
  const drive = spawnSync("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", [
    "-NoProfile", "-NonInteractive", "-Command",
    "[Console]::Write([IO.DriveInfo]::new($env:BFE_LAB_VOLUME_ROOT).DriveType.ToString())",
  ], {
    encoding: "utf8", timeout: 15000, windowsHide: true,
    env: { ...process.env, BFE_LAB_VOLUME_ROOT: parse(destination).root },
  });
  assertLocalDestination(destination, drive.status === 0 ? drive.stdout.trim() : "Unknown");
  // Exclusive creation refuses existing user content; failed preparation is retained for inspection.
  mkdirSync(destination);
  const bundle = join(destination, "bundle");
  mkdirSync(bundle);
  for (const name of ["probe.ps1", "README.md"]) {
    const source = fileURLToPath(new URL(`./sandbox-lab/${name}`, import.meta.url));
    if (!lstatSync(source).isFile() || lstatSync(source).isSymbolicLink()) {
      throw new Error("Lab source must be a regular non-symlink file.");
    }
    copyFileSync(source, join(bundle, name));
  }
  writeFileSync(join(destination, "BFE-Metadata-Lab.wsb"), config, { flag: "wx" });
  const files = ["bundle/probe.ps1", "bundle/README.md", "BFE-Metadata-Lab.wsb"].map((path) => ({
    path,
    sha256: createHash("sha256").update(readFileSync(join(destination, path))).digest("hex"),
  }));
  const report = { launched: false, files };
  writeFileSync(join(destination, "manifest.json"), `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  return report;
}

export function assertLocalDestination(destination, driveType) {
  if (driveType !== "Fixed") throw new Error("Lab preparation requires a confirmed local fixed drive.");
  const ancestors = [];
  for (let ancestor = destination; ; ancestor = dirname(ancestor)) {
    ancestors.push(ancestor);
    if (dirname(ancestor) === ancestor) break;
  }
  for (const ancestor of ancestors.reverse()) {
    let stat;
    try { stat = lstatSync(ancestor); }
    catch (error) {
      if (error.code === "ENOENT") break;
      throw error;
    }
    if (stat.isSymbolicLink()) {
      throw new Error("Lab destination must not have redirected ancestors.");
    }
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error("Usage: node scripts/prepare-sandbox-lab.mjs NEW_ABSOLUTE_DIRECTORY");
  console.log(JSON.stringify(prepareSandboxLab(process.argv[2]), null, 2));
}
