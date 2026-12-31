# Synthetic capability experiment only; never run against host or application data.
# Requires Windows PowerShell 5.1. No parameters or caller-selected paths.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    schema = 2
    status = 'NOT QUALIFIED'
    scope = 'Guest synthetic full-SACL read/write capability only'
    privilegeAssigned = $false
    privilegeEnabled = $false
    cases = @()
    privilegeRestored = $false
    blocker = $null
}

function Assert-NoReparse([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Reparse path refused.'
        }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory }
        else { $item = $item.Parent }
    }
}

function Get-SaclParts([ValidateSet('baseline','named','handle')] [string] $Mode, [int] $Control) {
    if ($Mode -eq 'baseline') { return 8 }
    # SE_SACL_PROTECTED is independent of whether the original SACL exists.
    if ($Control -band 0x2000) { return 0x40000008 }
    return 0x10000008
}

# Compare native ACL bytes, including fields a managed round-trip can normalize.
function Get-RawAcl([byte[]] $Bytes, [int] $Field) {
    $offset = [BitConverter]::ToInt32($Bytes, $Field)
    if ($offset -eq 0) { return $null }
    if ($offset -lt 20 -or $offset -gt $Bytes.Length - 8) { throw 'Invalid ACL offset.' }
    $size = [BitConverter]::ToUInt16($Bytes, $offset + 2)
    if ($size -lt 8 -or $size -gt $Bytes.Length - $offset) { throw 'Invalid ACL length.' }
    return [Convert]::ToBase64String($Bytes, $offset, $size)
}

function Compare-Descriptor([byte[]] $Original, [byte[]] $Readback, [byte[]] $ExpectedAcl) {
    $before = [Security.AccessControl.RawSecurityDescriptor]::new($Original, 0)
    $after = [Security.AccessControl.RawSecurityDescriptor]::new($Readback, 0)
    $sections = [Security.AccessControl.AccessControlSections]'Owner, Group, Access'
    $check = [ordered]@{
        controlBefore = [int]$before.ControlFlags
        controlAfter = [int]$after.ControlFlags
        flagsBefore = @(foreach ($entry in $before.DiscretionaryAcl) { [int]$entry.AceFlags })
        flagsAfter = @(foreach ($entry in $after.DiscretionaryAcl) { [int]$entry.AceFlags })
        ownerSame = $null -ne $before.Owner -and $before.Owner.Equals($after.Owner)
        groupSame = $null -ne $before.Group -and $before.Group.Equals($after.Group)
        daclSame = (Get-RawAcl $Original 16) -ceq (Get-RawAcl $Readback 16)
        ogdSame = $before.GetSddlForm($sections) -ceq $after.GetSddlForm($sections)
        saclExact = (Get-RawAcl $Readback 12) -ceq [Convert]::ToBase64String($ExpectedAcl)
    }
    # Only SE_SACL_PRESENT may be added. Inheritance and protection must survive.
    $check.preserved = $check.ownerSame -and $check.groupSame -and $check.daclSame -and
        $check.ogdSame -and $check.saclExact -and ($check.controlAfter -eq ($check.controlBefore -bor 16))
    return $check
}

function New-AuditAcl($before, $UserSid, [byte[]] $Original) {
    if ($null -eq $before.SystemAcl) {
        $sacl = [Security.AccessControl.RawAcl]::new(2, 1)
    } else {
        $saclBytes = New-Object byte[] $before.SystemAcl.BinaryLength
        $before.SystemAcl.GetBinaryForm($saclBytes, 0)
        if ((Get-RawAcl $Original 12) -cne [Convert]::ToBase64String($saclBytes)) {
            throw 'Original SACL did not round-trip.'
        }
        $sacl = [Security.AccessControl.RawAcl]::new($saclBytes, 0)
    }
    $flags = [Security.AccessControl.AceFlags]'SuccessfulAccess, FailedAccess'
    $ace = [Security.AccessControl.CommonAce]::new($flags,
        [Security.AccessControl.AceQualifier]::SystemAudit, 2, $UserSid, $false, $null)
    $sacl.InsertAce($sacl.Count, $ace)
    $expectedAcl = New-Object byte[] $sacl.BinaryLength
    $sacl.GetBinaryForm($expectedAcl, 0)
    return ,$expectedAcl
}

# These are conservative accident guards, NOT cryptographic Sandbox attestation.
# Refuse before Add-Type, token adjustment, fixture creation or result-file writes.
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.Name.Split('\')[-1] -cne 'WDAGUtilityAccount' -or
        $env:USERPROFILE -ine 'C:\Users\WDAGUtilityAccount' -or
        $PSCommandPath -ine 'C:\BfeLab\probe.ps1' -or
        $PSVersionTable.PSEdition -ne 'Desktop' -or
        $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1) {
        throw 'Not the expected Windows Sandbox account, guest path or PowerShell 5.1 runtime.'
    }
    Assert-NoReparse 'C:\BfeLab\probe.ps1'
} catch {
    $result.blocker = 'GUEST_GUARD_FAILED'
    $result | ConvertTo-Json -Compress | Write-Output
    Write-Output 'NOT QUALIFIED: outside expected guest environment; no probe performed.'
    exit 1
}

$token = [IntPtr]::Zero
$enabled = $false
$prior = [uint32]0
$nativeReady = $false
$stage = 'COMPILE'
try {
    # Only current-process token access, SeSecurityPrivilege and file SD APIs.
    # All handles/LocalAlloc descriptors have paired release paths.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace BfeSandboxLab {
    public static class Native {
        [StructLayout(LayoutKind.Sequential)]
        public struct Luid { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)]
        public struct Privilege { public uint Count; public Luid Id; public uint Attributes; }
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll")] static extern void SetLastError(uint error);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool LookupPrivilegeValue(string system, string name, out Luid luid);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr data,
                                               uint length, out uint needed);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool all,
            ref Privilege state, uint length, IntPtr previous, IntPtr needed);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        static extern uint GetNamedSecurityInfo(string path, int type, uint parts,
            out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl,
            out IntPtr descriptor);
        [DllImport("advapi32.dll")]
        static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        static extern uint SetNamedSecurityInfo(string path, int type, uint parts,
            IntPtr owner, IntPtr group, IntPtr dacl, byte[] sacl);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string path,
            uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,
            int kind, out long attributeTag, uint length);
        [DllImport("advapi32.dll")]
        static extern uint SetSecurityInfo(Microsoft.Win32.SafeHandles.SafeFileHandle file,
            int type, uint parts, IntPtr owner, IntPtr group, IntPtr dacl, byte[] sacl);
        static Luid SecurityLuid() {
            Luid id;
            if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out id))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return id;
        }
        public static IntPtr OpenToken() {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return token;
        }
        public static uint Inspect(IntPtr token) {
            uint size;
            GetTokenInformation(token, 3, IntPtr.Zero, 0, out size);
            if (size < 4 || size > 65536) throw new Exception("Invalid token privilege size.");
            IntPtr data = Marshal.AllocHGlobal((int)size);
            try {
                if (!GetTokenInformation(token, 3, data, size, out size))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                Luid wanted = SecurityLuid();
                int count = Marshal.ReadInt32(data);
                if (count < 0 || count > (size - 4) / 12)
                    throw new Exception("Invalid token privilege count.");
                for (int i = 0; i < count; i++) {
                    IntPtr entry = IntPtr.Add(data, 4 + i * 12);
                    Luid id = (Luid)Marshal.PtrToStructure(entry, typeof(Luid));
                    if (id.Low == wanted.Low && id.High == wanted.High)
                        return unchecked((uint)Marshal.ReadInt32(entry, 8));
                }
                throw new Exception("SeSecurityPrivilege is not assigned; no elevation attempted.");
            } finally { Marshal.FreeHGlobal(data); }
        }
        public static void SetPrivilege(IntPtr token, uint attributes) {
            Privilege state = new Privilege { Count=1, Id=SecurityLuid(), Attributes=attributes };
            SetLastError(0);
            bool ok = AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!ok || error != 0) throw new Win32Exception(error);
            if (Inspect(token) != attributes) throw new Exception("Privilege readback mismatch.");
        }
        public static byte[] ReadFull(string path) {
            IntPtr owner, group, dacl, sacl, sd = IntPtr.Zero;
            try {
                // 0xF = OWNER | GROUP | DACL | SACL, not LABEL (0x10).
                uint error = GetNamedSecurityInfo(path, 1, 0xF,
                    out owner, out group, out dacl, out sacl, out sd);
                if (error != 0) throw new Win32Exception((int)error);
                if (sd == IntPtr.Zero) throw new Exception("Missing full security descriptor.");
                uint length = GetSecurityDescriptorLength(sd);
                if (length < 20 || length > 65536) throw new Exception("Invalid descriptor size.");
                byte[] bytes = new byte[length];
                Marshal.Copy(sd, bytes, 0, (int)length);
                return bytes;
            } finally { if (sd != IntPtr.Zero) LocalFree(sd); }
        }
        public static uint WriteSacl(string path, byte[] acl, uint parts, bool byHandle) {
            if (parts != 0x40000008 && parts != 0x10000008 && (byHandle || parts != 8))
                throw new ArgumentException("Unexpected SACL selector.");
            if (!byHandle)
                return SetNamedSecurityInfo(path, 1, parts, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, acl);
            // READ_CONTROL | ACCESS_SYSTEM_SECURITY | FILE_READ_ATTRIBUTES, OPEN_EXISTING, no follow.
            using (var file = CreateFile(path, 0x01020080, 3, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero)) {
                if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                long tag;
                if (!GetFileInformationByHandleEx(file, 9, out tag, 8))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if ((tag & 0x410) != 0) throw new Exception("Directory or reparse file refused.");
                return SetSecurityInfo(file, 1, parts, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, acl);
            }
        }
        public static void CloseToken(IntPtr token) {
            if (!CloseHandle(token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
'@
    $nativeReady = $true
    $stage = 'TOKEN_INSPECTION'
    $token = [BfeSandboxLab.Native]::OpenToken()
    $prior = [BfeSandboxLab.Native]::Inspect($token)
    $result.privilegeAssigned = $true
    # Record restoration obligation BEFORE the call, including partial failure.
    $enabled = $true
    $stage = 'PRIVILEGE_ENABLE'
    [BfeSandboxLab.Native]::SetPrivilege($token, ($prior -bor 2))
    $result.privilegeEnabled = $true

    $stage = 'FIXTURE_DIRECTORY'
    $temp = 'C:\Users\WDAGUtilityAccount\AppData\Local\Temp'
    Assert-NoReparse $temp
    if (([IO.DriveInfo]::new('C:\')).DriveFormat -ne 'NTFS') {
        throw 'Synthetic fixture requires the guest C: NTFS volume.'
    }
    $fixture = Join-Path $temp ('BFE-Metadata-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $fixture -ItemType Directory
    Assert-NoReparse $fixture
    $baseline = $null
    foreach ($mode in 'baseline','named','handle') {
        $stage = "$mode-FIXTURE"
        $file = Join-Path $fixture ($mode + '.txt')
        $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes("BF&E synthetic metadata capability fixture`r`n")
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
        Assert-NoReparse $file
        $stage = "$mode-FULL_READ"
        $original = [BfeSandboxLab.Native]::ReadFull($file)
        $before = [Security.AccessControl.RawSecurityDescriptor]::new($original, 0)
        $stage = "$mode-PRECONDITION"
        if ($null -eq $baseline) {
            $baseline = [Convert]::ToBase64String($original)
            $inherited = @($before.DiscretionaryAcl | Where-Object { [int]$_.AceFlags -band 16 })
            if (!$inherited.Count) { throw 'No inherited DACL entries to test.' }
        } elseif ($baseline -cne [Convert]::ToBase64String($original)) {
            throw 'Initial fixture descriptors differ; comparison refused.'
        }
        $stage = "$mode-ACL_CONSTRUCTION"
        $parts = Get-SaclParts $mode ([int]$before.ControlFlags)
        $expectedAcl = New-AuditAcl $before $identity.User $original
        $case = [ordered]@{ mode = $mode; parts = $parts; setterCode = $null; check = $null; blocker = $null }
        $result.cases += $case
        $stage = "$mode-SETTER"
        $case.setterCode = [BfeSandboxLab.Native]::WriteSacl($file, $expectedAcl, $parts, ($mode -eq 'handle'))
        $stage = "$mode-READBACK"
        $readback = [BfeSandboxLab.Native]::ReadFull($file)
        $case.check = Compare-Descriptor $original $readback $expectedAcl
        if ($case.setterCode -ne 0) { $case.blocker = 'Setter failed.' }
        elseif (!$case.check.preserved) { $case.blocker = 'Descriptor mismatch.' }
        if ($case.blocker) { $result.blocker = 'One or more comparisons failed.' }
    }
} catch {
    $result.blocker = "$stage failed."
} finally {
    if ($nativeReady -and $token -ne [IntPtr]::Zero) {
        try {
            if ($enabled) { [BfeSandboxLab.Native]::SetPrivilege($token, $prior) }
            $result.privilegeRestored = $true
        } catch { $result.blocker = "$($result.blocker) RESTORE_FAILED".Trim() }
        try { [BfeSandboxLab.Native]::CloseToken($token) }
        catch { $result.blocker = "$($result.blocker) CLOSE_FAILED".Trim() }
    }
}

if ($null -eq $result.blocker -and $result.cases.Count -eq 3 -and $result.privilegeRestored) {
    $result.status = 'CAPABILITY OBSERVED'
}
try {
    $desktop = 'C:\Users\WDAGUtilityAccount\Desktop'
    Assert-NoReparse $desktop
    $output = Join-Path $desktop 'BFE-Lab-Results'
    if (-not (Test-Path -LiteralPath $output)) {
        $null = New-Item -Path $output -ItemType Directory
    }
    Assert-NoReparse $output
    $report = Join-Path $output ('probe-' + [guid]::NewGuid().ToString('N') + '.json')
    $json = $result | ConvertTo-Json -Depth 6
    $writer = [IO.StreamWriter]::new([IO.File]::Open($report,
        [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None))
    try { $writer.WriteLine($json) } finally { $writer.Dispose() }
    Write-Output "Guest-only JSON: $report"
} catch {
    $result.status = 'NOT QUALIFIED'
    $result.blocker = "$($result.blocker) REPORT_FAILED".Trim()
}
$result | ConvertTo-Json -Depth 6 | Write-Output
foreach ($case in $result.cases) {
    if ($null -eq $case.check) { continue }
    $c = $case.check
    Write-Output "$($case.mode): code=$($case.setterCode) preserved=$($c.preserved) SACL=$($c.saclExact) DACL=$($c.daclSame)"
    Write-Output "  control $($c.controlBefore) -> $($c.controlAfter); flags $($c.flagsBefore -join ',') -> $($c.flagsAfter -join ',')"
}
Write-Output "$($result.status); privilege restored=$($result.privilegeRestored); $($result.blocker)"
Write-Output 'This does NOT qualify safe-save, replacement, race safety, audit event delivery, or differing owner/group transfer.'
Write-Output 'Fixture and results stay in this guest. Screenshot now; closing Sandbox destroys them.'
if ($enabled -and !$result.privilegeRestored) { exit 1 }
try { $null = Read-Host 'Press Enter to finish the probe (does not close Sandbox)' }
catch { Write-Output 'Interactive input unavailable; use the guest JSON report.' }
if ($result.status -eq 'NOT QUALIFIED') { exit 1 }
exit 0
