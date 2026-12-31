import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { assertLocalDestination, prepareSandboxLab, sandboxConfiguration } from "../../scripts/prepare-sandbox-lab.mjs";

test("Sandbox config disables network and redirection with one read-only mapping", () => {
  const xml = sandboxConfiguration('C:\\Review & test\\bundle');
  for (const setting of [
    "Networking", "vGPU", "AudioInput", "VideoInput", "PrinterRedirection", "ClipboardRedirection",
  ]) {
    assert.ok(xml.includes(`<${setting}>Disable</${setting}>`), setting);
  }
  assert.equal((xml.match(/<MappedFolder>/g) ?? []).length, 1);
  assert.ok(xml.includes("<HostFolder>C:\\Review &amp; test\\bundle</HostFolder>"));
  assert.ok(xml.includes("<SandboxFolder>C:\\BfeLab</SandboxFolder>"));
  assert.ok(xml.includes("<ReadOnly>true</ReadOnly>"));
  assert.ok(xml.includes("-NoProfile -ExecutionPolicy Bypass -File C:\\BfeLab\\probe.ps1"));
  assert.doesNotMatch(xml, /-NoExit/i);
});

test("config refuses relative paths and XML control characters", () => {
  for (const path of ["relative", "C:\\unsafe\0", "C:\\unsafe\nfolder", "\\\\server\\share"]) {
    assert.throws(() => sandboxConfiguration(path));
  }
});

test("unknown and network drive classifications fail closed without filesystem access", () => {
  for (const driveType of ["Network", "Unknown", "", "Removable"]) {
    assert.throws(() => assertLocalDestination("Z:\\not-accessed", driveType), /confirmed local fixed/);
  }
});

test("redirected local ancestors are refused", { skip: process.platform !== "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "bfe-sandbox-junction-"));
  try {
    const target = join(root, "target");
    const redirect = join(root, "redirect");
    mkdirSync(target);
    symlinkSync(target, redirect, "junction");
    assert.throws(() => assertLocalDestination(join(redirect, "lab"), "Fixed"), /redirected/);
    assert.deepEqual(readdirSync(target), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("guest PowerShell parses and native shim compiles without invoking it",
  { skip: process.platform !== "win32" }, () => {
    const check = spawnSync("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", [
      "-NoProfile", "-NonInteractive", "-Command", `
        $ErrorActionPreference = 'Stop'
        $tokens = $null; $errors = $null
        $path = Join-Path $env:BFE_LAB_SOURCE 'scripts\\sandbox-lab\\probe.ps1'
        $null = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors.Count -ne 0) { throw 'PowerShell parse failed.' }
        $source = [IO.File]::ReadAllText($path)
        $match = [regex]::Match($source, "(?s)Add-Type -TypeDefinition @'\\r?\\n(.*?)\\r?\\n'@")
        if (-not $match.Success) { throw 'Native shim missing.' }
        Add-Type -TypeDefinition $match.Groups[1].Value
        [Console]::Write('PARSE_AND_COMPILE_ONLY')
      `,
    ], {
      encoding: "utf8", timeout: 30000, windowsHide: true,
      env: { ...process.env, BFE_LAB_SOURCE: fileURLToPath(new URL("../../", import.meta.url)) },
    });
    assert.equal(check.status, 0, check.stderr);
    assert.equal(check.stdout, "PARSE_AND_COMPILE_ONLY");
  });

test("guest audit ACL construction runs on synthetic descriptors in PowerShell 5.1",
  { skip: process.platform !== "win32" }, () => {
    const check = spawnSync("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", [
      "-NoProfile", "-NonInteractive", "-Command", `
        $ErrorActionPreference = 'Stop'
        Set-StrictMode -Version Latest
        $path = Join-Path $env:BFE_LAB_SOURCE 'scripts\\sandbox-lab\\probe.ps1'
        $source = [IO.File]::ReadAllText($path)
        $start = $source.IndexOf('function Get-RawAcl')
        $end = $source.IndexOf('# These are conservative accident guards')
        if ($start -lt 0 -or $end -le $start) { throw 'ACL construction block missing.' }
        . ([scriptblock]::Create($source.Substring($start, $end - $start)))
        $identity = @{ User = [Security.Principal.SecurityIdentifier]::new('S-1-5-18') }
        foreach ($sddl in @('O:SYG:SYD:(A;;FA;;;SY)', 'O:SYG:SYD:(A;;FA;;;SY)S:(AU;SA;FR;;;SY)')) {
          $before = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
          $originalCount = 0
          if ($null -ne $before.SystemAcl) { $originalCount = $before.SystemAcl.Count }
          $original = New-Object byte[] $before.BinaryLength
          $before.GetBinaryForm($original, 0)
          $expectedAcl = New-AuditAcl $before $identity.User $original
          $roundTrip = [Security.AccessControl.RawAcl]::new($expectedAcl, 0)
          if ($roundTrip.Count -ne ($originalCount + 1)) { throw 'Audit ACE not appended.' }
          $actual = $roundTrip[$roundTrip.Count - 1]
          if ($actual.AceQualifier -ne [Security.AccessControl.AceQualifier]::SystemAudit -or
              $actual.AccessMask -ne 2 -or $actual.SecurityIdentifier.Value -ne 'S-1-5-18' -or
              [int]$actual.AceFlags -ne 192) { throw 'Audit ACE differs.' }
          if ($null -ne $before.SystemAcl -and $before.SystemAcl.Count -ne $originalCount) { throw 'Descriptor changed.' }
        }
        $original[[BitConverter]::ToInt32($original, 12) + 1] = 1
        $before = [Security.AccessControl.RawSecurityDescriptor]::new($original, 0)
        try {
          $null = New-AuditAcl $before $identity.User $original
          throw 'Accepted lossy SACL round-trip.'
        } catch { if ($_.Exception.Message -cne 'Original SACL did not round-trip.') { throw } }
        [Console]::Write('SYNTHETIC_ACL_CONSTRUCTION_ONLY')
      `,
    ], {
      encoding: "utf8", timeout: 30000, windowsHide: true,
      env: { ...process.env, BFE_LAB_SOURCE: fileURLToPath(new URL("../../", import.meta.url)) },
    });
    assert.equal(check.status, 0, check.stderr);
    assert.equal(check.stdout, "SYNTHETIC_ACL_CONSTRUCTION_ONLY");
  });

test("guest comparison detects inherited ACE, owner, group, raw ACL, SACL and control drift without disclosing SIDs",
  { skip: process.platform !== "win32" }, () => {
    const check = spawnSync("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", [
      "-NoProfile", "-NonInteractive", "-Command", `
        $ErrorActionPreference = 'Stop'
        $source = [IO.File]::ReadAllText((Join-Path $env:BFE_LAB_SOURCE 'scripts\\sandbox-lab\\probe.ps1'))
        Set-StrictMode -Version Latest
        $start = $source.IndexOf('function Get-SaclParts')
        $end = $source.IndexOf('# These are conservative accident guards')
        if ($start -lt 0 -or $end -le $start) { throw 'Comparison functions missing.' }
        . ([scriptblock]::Create($source.Substring($start, $end - $start)))
        function Bytes([string] $sddl) {
          $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
          $data = New-Object byte[] $sd.BinaryLength
          $sd.GetBinaryForm($data, 0)
          return ,$data
        }
        $ogd = 'O:BAG:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)'
        $audit = 'S:(AU;SAFA;0x2;;;SY)'
        $before = Bytes $ogd
        $after = Bytes ($ogd + $audit)
        $expected = [Security.AccessControl.RawSecurityDescriptor]::new($after, 0).SystemAcl
        $acl = New-Object byte[] $expected.BinaryLength
        $expected.GetBinaryForm($acl, 0)
        $same = Compare-Descriptor $before $after $acl
        if (-not $same.preserved -or $same.flagsBefore -join ',' -cne '16,16') { throw 'Expected success.' }
        $drift = Compare-Descriptor $before (Bytes ($ogd.Replace(';ID;', ';;') + $audit)) $acl
        if ($drift.preserved -or $drift.daclSame -or $drift.ogdSame -or
            -not $drift.ownerSame -or -not $drift.groupSame -or -not $drift.saclExact -or
            $drift.flagsAfter -join ',' -cne '0,0') { throw 'Inherited ACE drift missed.' }
        if (($drift | ConvertTo-Json) -match 'S-1-|O:BA|;;;') { throw 'Private descriptor in report.' }
        $badCases = @($ogd, ($ogd.Replace('O:BA','O:SY') + $audit),
            ($ogd.Replace('G:SY','G:BA') + $audit), ($ogd + $audit.Replace('S:', 'S:P')),
            ($ogd + $audit.Replace('0x2','0x4')))
        if ($badCases.Count -ne 5) { throw 'Invalid drift fixtures.' }
        foreach ($bad in $badCases) {
          if ((Compare-Descriptor $before (Bytes $bad) $acl).preserved) { throw 'Descriptor drift accepted.' }
        }
        $raw = $after.Clone()
        $raw[[BitConverter]::ToInt32($raw, 16) + 1] = 1
        if ((Compare-Descriptor $before $raw $acl).preserved) { throw 'Raw DACL drift missed.' }
        if ((Get-SaclParts 'baseline' 0xA004) -ne 8 -or
            (Get-SaclParts 'named' 0xA004) -ne 0x40000008 -or
            (Get-SaclParts 'handle' 0xA004) -ne 0x40000008 -or
            (Get-SaclParts 'named' 0x8004) -ne 0x10000008 -or
            (Get-SaclParts 'handle' 0x8004) -ne 0x10000008) { throw 'Unsafe SACL selector.' }
        [Console]::Write('PRESERVATION_GATE_MANAGED_ONLY')
      `,
    ], {
      encoding: "utf8", timeout: 30000, windowsHide: true,
      env: { ...process.env, BFE_LAB_SOURCE: fileURLToPath(new URL("../../", import.meta.url)) },
    });
    assert.equal(check.status, 0, check.stderr);
    assert.equal(check.stdout, "PRESERVATION_GATE_MANAGED_ONLY");
  });

test("PowerShell comparison runs three fresh cases, retains failures and requires privilege restoration",
  { skip: process.platform !== "win32" }, () => {
    const root = mkdtempSync(join(tmpdir(), "bfe-lab-managed-"));
    try {
      const check = spawnSync("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", [
        "-NoProfile", "-NonInteractive", "-Command", `
          $ErrorActionPreference = 'Stop'
          Set-StrictMode -Version Latest
          $source = [IO.File]::ReadAllText((Join-Path $env:BFE_LAB_SOURCE 'scripts\\sandbox-lab\\probe.ps1'))
          function Block($first, $last) {
            $start = $source.IndexOf($first)
            $end = $source.IndexOf($last, $start)
            if ($start -lt 0 -or $end -le $start) { throw 'Comparison block missing.' }
            return [scriptblock]::Create($source.Substring($start, $end - $start))
          }
          $setup = Block '$result = [ordered]' '# These are conservative accident guards'
          $run = Block '    $baseline = $null' '} catch {'
          $cleanup = Block '    if ($nativeReady -and' ([string][char]10 + '}')
          $finish = Block 'if ($null -eq $result.blocker' 'try {'
          $identity = @{ User = [Security.Principal.SecurityIdentifier]::new('S-1-5-18') }
          Add-Type -TypeDefinition @'
using System;
namespace BfeSandboxLab {
    public static class Native {
        public static byte[] Before, After, Drift;
        public static string Scenario;
        public static int Calls;
        public static void SetPrivilege(IntPtr token, uint prior) { throw new Exception("sensitive"); }
        public static void CloseToken(IntPtr token) { throw new Exception("sensitive"); }
        public static byte[] ReadFull(string file) {
            if (Calls % 2 == 0) return Calls == 2 && Scenario == "unequal" ? Drift : Before;
            Calls++;
            return Calls == 2 && Scenario == "drift" ? Drift : After;
        }
        public static uint WriteSacl(string file, byte[] acl, uint parts, bool handle) {
            if (parts != (Calls == 0 ? 8u : 0x40000008u) || handle != (Calls == 4))
                throw new Exception("Unexpected dispatch");
            Calls++;
            return Calls == 3 && Scenario == "refused" ? 5u : 0u;
        }
    }
}
'@
          function Descriptor([string] $sddl) {
            $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
            $data = New-Object byte[] $sd.BinaryLength
            $sd.GetBinaryForm($data, 0)
            $data[3] = 0xA0
            return ,$data
          }
          $ogd = 'O:BAG:SYD:(A;ID;FA;;;BA)'
          $audit = 'S:(AU;SAFA;0x2;;;SY)'
          [BfeSandboxLab.Native]::Before = Descriptor $ogd
          [BfeSandboxLab.Native]::After = Descriptor ($ogd + $audit)
          [BfeSandboxLab.Native]::Drift = Descriptor ($ogd.Replace(';ID;', ';;') + $audit)
          foreach ($scenario in 'ok','drift','refused','unrestored','unequal') {
            . $setup
            $fixture = Join-Path $env:BFE_LAB_TEMP $scenario
            $null = New-Item -ItemType Directory -Path $fixture
            [BfeSandboxLab.Native]::Calls = 0
            [BfeSandboxLab.Native]::Scenario = $scenario
            try { . $run } catch {
              if ($scenario -ne 'unequal' -or $_.Exception.Message -notlike 'Initial fixture descriptors differ*' -or
                  [BfeSandboxLab.Native]::Calls -ne 2) { throw }
              continue
            }
            $result.privilegeRestored = $scenario -ne 'unrestored'
            . $finish
            $record = $result | ConvertTo-Json -Depth 6 | ConvertFrom-Json
            if ($scenario -eq 'unequal' -or $record.cases.Count -ne 3 -or
                ($record.cases.mode -join ',') -cne 'baseline,named,handle' -or
                [BfeSandboxLab.Native]::Calls -ne 6 -or
                ($record.status -eq 'CAPABILITY OBSERVED') -ne ($scenario -eq 'ok') -or
                $record.cases[2].check.flagsAfter[0] -ne 16) { throw "Bad report: $scenario" }
          }
          . $setup
          $nativeReady = $true; $token = [IntPtr]1; $prior = 0; $enabled = $true
          . $cleanup
          if ($result.privilegeRestored -or $result.blocker -notmatch 'RESTORE_FAILED.*CLOSE_FAILED' -or
              $result.blocker -match 'sensitive') { throw 'Cleanup failures not safely retained.' }
          if ($source.IndexOf('if ($enabled -and !$result.privilegeRestored) { exit 1 }') -lt 0 -or
              $source.IndexOf('if ($enabled -and !$result.privilegeRestored)') -gt $source.IndexOf('Read-Host')) {
            throw 'Unsafe prompt after restoration failure.'
          }
          [Console]::Write('SIMULATED_SETTERS_ONLY')
        `,
      ], {
        encoding: "utf8", timeout: 30000, windowsHide: true,
        env: { ...process.env, BFE_LAB_TEMP: root, BFE_LAB_SOURCE: fileURLToPath(new URL("../../", import.meta.url)) },
      });
      assert.equal(check.status, 0, check.stderr);
      assert.equal(check.stdout, "SIMULATED_SETTERS_ONLY");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

test("preparation copies only the reviewed probe and instructions, without launching",
  { skip: process.platform !== "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "bfe-sandbox-package-"));
  try {
    const destination = join(root, "lab");
    const report = prepareSandboxLab(destination);
    assert.deepEqual(readdirSync(destination).sort(), ["BFE-Metadata-Lab.wsb", "bundle", "manifest.json"]);
    assert.deepEqual(readdirSync(join(destination, "bundle")).sort(), ["README.md", "probe.ps1"]);
    assert.equal(report.launched, false);
    const manifest = JSON.parse(readFileSync(join(destination, "manifest.json"), "utf8"));
    assert.deepEqual(manifest.files.map(({ path }) => path), [
      "bundle/probe.ps1", "bundle/README.md", "BFE-Metadata-Lab.wsb",
    ]);
    for (const name of ["probe.ps1", "README.md"]) {
      assert.deepEqual(readFileSync(join(destination, "bundle", name)),
        readFileSync(new URL(`../../scripts/sandbox-lab/${name}`, import.meta.url)));
    }
    for (const entry of manifest.files) {
      assert.equal(entry.sha256,
        createHash("sha256").update(readFileSync(join(destination, entry.path))).digest("hex"));
    }
    const sentinel = join(destination, "keep.txt");
    writeFileSync(sentinel, "user work");
    assert.throws(() => prepareSandboxLab(destination));
    assert.equal(readFileSync(sentinel, "utf8"), "user work");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
