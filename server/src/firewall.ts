import { spawnSync } from "node:child_process";

export interface NetworkProfile {
  alias: string;
  name: string;
  category: string;
}

type Runner = (file: string, args: string[]) => { status: number; stdout: string };

const defaultRunner: Runner = (file, args) => {
  const result = spawnSync(file, args, { encoding: "utf8" });
  return { status: result.status ?? -1, stdout: result.stdout ?? "" };
};

/**
 * Idempotent firewall rule script (manual, elevated — docs/runbooks).
 * Guarded by a Get-NetFirewallRule check so re-runs are no-ops.
 */
export function buildFirewallRuleCommand(opts: { subnet: string; port: number }): string {
  return [
    `if (-not (Get-NetFirewallRule -DisplayName "BF&E API" -ErrorAction SilentlyContinue)) {`,
    `  New-NetFirewallRule -DisplayName "BF&E API" -Direction Inbound -Protocol TCP -LocalPort ${opts.port} -Profile Private -RemoteAddress ${opts.subnet} -Action Allow`,
    `}`,
  ].join("\n");
}

/** Parse `Get-NetConnectionProfile | ConvertTo-Json` output (object or array). */
export function parseNetworkProfiles(text: string): NetworkProfile[] {
  const trimmed = text.trim();
  if (trimmed.length === 0) return [];
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    const list = Array.isArray(parsed) ? parsed : [parsed];
    return list
      .filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
      .map((item) => ({
        alias: String(item.InterfaceAlias ?? item.alias ?? ""),
        name: String(item.Name ?? item.name ?? ""),
        // Get-NetConnectionProfile serializes NetworkCategory as an enum number:
        // 0 = Public, 1 = Private, 2 = DomainAuthenticated.
        category: (["Public", "Private", "DomainAuthenticated"] as const)[
          Number(item.NetworkCategory ?? item.category)
        ] ?? String(item.NetworkCategory ?? item.category ?? ""),
      }));
  } catch {
    return [];
  }
}

/** Read-only detection of the active network profile(s). Never elevates. */
export function detectNetworkProfiles(runner: Runner = defaultRunner): NetworkProfile[] {
  const result = runner("powershell.exe", [
    "-NoProfile",
    "-Command",
    "Get-NetConnectionProfile | Select-Object InterfaceAlias,Name,NetworkCategory | ConvertTo-Json",
  ]);
  if (result.status !== 0) return [];
  return parseNetworkProfiles(result.stdout);
}
