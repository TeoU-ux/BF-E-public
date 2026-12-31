import assert from "node:assert/strict";
import { test, describe } from "node:test";
import { buildFirewallRuleCommand, parseNetworkProfiles } from "../dist/firewall.js";

describe("firewall helpers", () => {
  test("rule command is idempotent, Private-profile and subnet-scoped", () => {
    const cmd = buildFirewallRuleCommand({ subnet: "192.168.1.0/24", port: 4700 });
    assert.match(cmd, /Get-NetFirewallRule/);
    assert.match(cmd, /New-NetFirewallRule/);
    assert.match(cmd, /-Profile Private/);
    assert.match(cmd, /-RemoteAddress 192\.168\.1\.0\/24/);
    assert.match(cmd, /-LocalPort 4700/);
  });

  test("parseNetworkProfiles handles single-object JSON output", () => {
    const profiles = parseNetworkProfiles(JSON.stringify({
      InterfaceAlias: "Wi-Fi",
      Name: "HomeNet",
      NetworkCategory: "Private",
    }));
    assert.equal(profiles.length, 1);
    assert.equal(profiles[0].category, "Private");
  });

  test("parseNetworkProfiles maps numeric NetworkCategory values", () => {
    const profiles = parseNetworkProfiles(JSON.stringify([
      { InterfaceAlias: "Wi-Fi", Name: "HomeNet", NetworkCategory: 1 },
      { InterfaceAlias: "Ethernet", Name: "CafeNet", NetworkCategory: 0 },
    ]));
    assert.equal(profiles[0].category, "Private");
    assert.equal(profiles[1].category, "Public");
  });

  test("parseNetworkProfiles handles empty output", () => {
    assert.deepEqual(parseNetworkProfiles(""), []);
    assert.deepEqual(parseNetworkProfiles("not json"), []);
  });
});
