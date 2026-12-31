# Offline Windows Sandbox metadata capability lab

**Preparation only. Nothing here launches Sandbox or grants host privileges.**
The companion bundle/config generator is maintained separately. Review its
configuration and payload before manually launching the generated `.wsb`.
Do not run `probe.ps1` on the host. Do not elevate the host, install dependencies,
download tools, or use real files, credentials, application state or keys.

## Manual use after review

1. Review the generated `.wsb`: networking, clipboard, printer, audio/video input
   and other unnecessary integrations must be disabled; the sole mapped folder
   must be a dedicated, synthetic-only payload directory, **read-only**, never
   the repository, user profile or a parent containing private data. Do not add a
   writable host results mapping.
2. Review that the only read-only payload mapping is **`C:\BfeLab`** and the
   launch command runs its `C:\BfeLab\probe.ps1` using Windows PowerShell 5.1
   with `-NoProfile -ExecutionPolicy Bypass -File`. `Bypass` applies
   only to this guest PowerShell process to avoid the default Restricted script
   policy; it is not a host or persistent policy change. Do not add `-NoExit`.
   The probe writes fixtures and results only in the guest, outside the
   mapped folder.
3. Only after explicit operator review, manually open the generated `.wsb`.
   The guest account must be `WDAGUtilityAccount`. No UAC/elevation, policy
   changes, account-right assignment or host ACL changes are part of this lab.
4. Capture the last console lines from the host: `baseline`, `named`, `handle`,
   their controls and flags, and the final status and privilege restoration.
   If a case is missing, include the blocker. Detailed schema 2 JSON stays
   on the guest Desktop in **`BFE-Lab-Results`**. Clipboard is disabled.
   If privilege restoration fails, the process exits without waiting for input.
   Check for a guest report; an early environment refusal leaves no file.
5. Closing the PowerShell probe is not Sandbox shutdown. Inspect the retained
   synthetic files if needed, then close Sandbox when finished. **Guest
   results and fixtures are lost when Sandbox closes.** No broad cleanup runs.

## What the probe actually establishes

- Refuses before native compilation, token adjustment or disk writes unless
  the current Windows identity, profile, exact guest script path and Windows
  PowerShell 5 runtime match the expected environment. Reparse-point ancestors
  of working/output paths are refused.
- Inspects the **current process token** for assigned `SeSecurityPrivilege`.
  If absent, it stops as **NOT QUALIFIED**, without assigning rights or
  attempting elevation. If assigned, it enables it only on that guest process,
  verifies the token state, and restores the original attributes in `finally`.
- Creates a unique guest-local temporary directory and a fresh `CreateNew`
  NTFS file for each case. All cases read **OWNER | GROUP | DACL | SACL
  (`0xF`)** through `GetNamedSecurityInfoW`. The first file must have inherited
  DACL entries. Each later file must start with the same descriptor bytes.
- Refuses before writing if the managed ACL representation changes any bytes
  of an existing SACL. Appends one explicit, non-inherited `SystemAudit` ACE for the guest user's SID,
  success and failure, `FILE_WRITE_DATA` (`0x2`). Only SACL is passed to the setter.
  No owner, group or DACL is supplied to either setter.

| Case | Setter | SACL selection |
|---|---|---|
| `baseline` | `SetNamedSecurityInfoW` | `0x8` alone, as in the original experiment |
| `named` | `SetNamedSecurityInfoW` | Explicit original protection |
| `handle` | `SetSecurityInfo` | Explicit original protection |

Explicit protection uses `0x40000008` for a protected SACL or `0x10000008`
for an unprotected one, from the original `SE_SACL_PROTECTED` flag, even if
the SACL was absent. Compare the first two rows for the effect of specifying
protection, and the last two for the effect of switching setters.

- Readback checks the native SACL bytes against the expected original-plus-ACE
  ACL, unchanged owner/group, raw DACL bytes and owner/group/DACL SDDL.
  Control flags must stay identical except for adding `SE_SACL_PRESENT`.
  The report shows ordered numeric DACL ACE flags (`16` is the inherited bit),
  without printing SIDs or raw descriptors. `code=0` means the setter succeeded;
  `preserved` describes the readback checks independently.
- A mismatch or nonzero setter code remains a failure while the next case runs.
  A setup or read exception interrupts the experiment. The probe emits
  **CAPABILITY OBSERVED** only after all three cases pass and privilege restoration succeeds;
  failures remain **NOT QUALIFIED**, with a blocker. JSON fields are partial
  observations when status is not qualified. Output write failure also prevents
  a successful exit. Result filenames are unique and never overwritten.

## Explicit limits

The identity/path guards prevent common accidental host execution; they are
**not tamper-proof Sandbox attestation**. Another Windows system configured to
imitate those values can pass them. Review and isolation of the `.wsb` are
essential. This script does not independently prove that networking/clipboard
are disabled or that mappings are read-only.

This is a minimal capability experiment, **not safe-save qualification**. It
does not replace files, test races, copy security descriptors between different
owners/groups, or prove production BF&E compatibility. Unchanged matching
owner/group is not ownership-transfer evidence. Audit-event generation or log
delivery is not tested and audit policy is not changed. No failure is treated as
an absent SACL or silently downgraded to a label/DACL-only pass.

The only native code is an embedded, inspectable C# P/Invoke shim compiled by
built-in `Add-Type`; no Node, package, server or network is required. Add-Type
may use the guest's compiler temporary files. Sandbox/runtime restrictions
that block compilation, privilege use or full SACL access are blockers, not
reasons to change host security. This preparation has not itself established
that an actual Sandbox run will pass.
