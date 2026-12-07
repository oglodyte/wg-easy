import assert from "node:assert/strict";
import fs from "node:fs";
import { performance } from "node:perf_hooks";

import { execFile, withSecureInputFile } from "#server/utils/cmd";
import { parseRoutingPolicyJournal } from "#server/utils/routingPolicyJournal";
import { routingPolicyRuntimeFingerprint } from "#server/utils/routingPolicyRuntime";
import type { RegionalZone } from "#server/utils/regionalConntrack";
import { NativeRouting } from "#server/utils/nativeRouting";
import { normalizeRegionalSnapshot } from "#server/utils/regionalSnapshots";
import { RoutingExecutor } from "#server/utils/routingExecutor";
import { RoutingGuard } from "#server/utils/routingGuard";
import { renderRoutingPolicyLinux } from "#server/utils/routingPolicyLinux";
import { specializeRoutingPolicy } from "#server/utils/routingPolicyRuntime";
import { buildRoutingPolicyTransition } from "#server/utils/routingPolicyTransition";
import type { PolicySnapshot } from "#shared/types/routingPolicy";

const data = JSON.parse(fs.readFileSync("/tmp/lists.json", "utf8")) as {
  RU: string[];
  AX: string[];
};
const mode = process.argv[2]!;
const source = process.argv[3]!;
const dest = process.argv[4]!;
const devices = ["awgm", "awge", "awgb"];
const pubs = new Map<string, string>();
for (const iface of devices)
  pubs.set(
    iface,
    (await execFile("awg", ["show", iface, "peers"], { log: false })).trim(),
  );
const full = normalizeRegionalSnapshot("RU", data.RU),
  small = normalizeRegionalSnapshot("AX", data.AX);
function plan(state: string, retainedZones: readonly RegionalZone[] = []) {
  assert(
    [
      "none",
      "control",
      "ru",
      "both",
      "backup",
      "block",
      "host",
      "smallChange",
      "mixed",
    ].includes(state),
  );
  const codes = state === "ru" ? ["RU"] : ["RU", "AX"];
  const regional = state !== "none" && state !== "control";
  const references = [full, small];
  if (state === "smallChange")
    references[1] = normalizeRegionalSnapshot("AX", data.AX.slice(1));
  const fixture: PolicySnapshot = {
    interfaces: devices.map((interfaceId, i) => ({
      interfaceId,
      ipv4Cidr: ["10.239.2.0/29", "10.239.6.0/30", "10.239.7.0/30"][i]!,
    })),
    clients: devices.map((interfaceId, i) => ({
      id: i + 1,
      name: "traffic-lab",
      publicKey: pubs.get(interfaceId)!,
      interfaceId,
      ipv4Address: ["10.239.2.2", "10.239.6.2", "10.239.7.2"][i]!,
      enabled: true,
      serverAllowedIps: [],
    })),
    groups:
      state === "none"
        ? []
        : [
            {
              id: 1,
              name: "region",
              routingSlot: 1,
              enabled: true,
              natEnabled: state !== "mixed",
              allExitsDownPolicy: state === "host" ? "host" : "block",
              routedIpv4Prefixes:
                state === "control"
                  ? [
                      ...data.RU.slice(0, 62),
                      data.RU[Math.floor(data.RU.length / 2)]!,
                      data.RU.at(-1)!,
                    ]
                  : [],
              ...(regional ? { destinationCountries: codes } : {}),
              memberClientIds: [1],
              exits: [
                { clientId: 2, priority: 0, enabled: true },
                { clientId: 3, priority: 1, enabled: true },
              ],
            },
          ],
    regionalSnapshots: regional
      ? references.filter((s) => codes.includes(s.country))
      : [],
  };
  if (state === "mixed") {
    fixture.groups[0]!.exits = [{ clientId: 2, priority: 0, enabled: true }];
    fixture.groups = [
      ...fixture.groups,
      {
        id: 2,
        name: "manual override",
        routingSlot: 2,
        enabled: true,
        natEnabled: true,
        allExitsDownPolicy: "block",
        routedIpv4Prefixes: ["217.199.254.1/32"],
        memberClientIds: [1],
        exits: [{ clientId: 3, priority: 0, enabled: true }],
      },
    ];
  }
  const selected =
    state === "block" || state === "host" ? null : state === "backup" ? 3 : 2;
  return specializeRoutingPolicy(fixture, {
    retainedZones,
    selectedExitClientIds:
      state === "none"
        ? new Map()
        : state === "mixed"
          ? new Map([
              [1, 2],
              [2, 3],
            ])
          : new Map([[1, selected]]),
    enabledInterfaceIds: new Set(devices),
    upInterfaceIds: new Set(devices),
    enableIpv6: false,
    clientFirewall: { enableIpv6: false, interfaces: [], entries: [] },
  }).plan;
}
const timings = new Map<string, { count: number; totalMs: number }>();
const timed: typeof execFile = async (file, args = [], options) => {
  const started = performance.now();
  try {
    if (
      process.env.REGIONAL_LAB_DENY_NFT === "1" &&
      (file === "nft" || file.endsWith("wg-easy-regional-observe"))
    )
      throw new Error("native backend unavailable in manual-only test");
    return await execFile(file, args, options);
  } finally {
    const label =
      file === "ip"
        ? args.slice(0, 4).join(" ")
        : file === "nft"
          ? args.slice(0, 5).join(" ")
          : "";
    const key = file + " " + label;
    const v = timings.get(key) ?? { count: 0, totalMs: 0 };
    v.count++;
    v.totalMs += Math.round(performance.now() - started);
    timings.set(key, v);
  }
};
const executor = new RoutingExecutor(timed);
const native = new NativeRouting();
const journalFile = "/tmp/regional-lab-applied.json";
const prior = fs.existsSync(journalFile)
  ? JSON.parse(fs.readFileSync(journalFile, "utf8"))
  : null;
assert.equal(prior?.state ?? "none", source);
const before = prior
  ? parseRoutingPolicyJournal(prior.record).plan
  : plan("none");
if (mode === "loss") {
  await native.replace(
    "wg_easy_regions",
    null,
    [renderRoutingPolicyLinux(before).nativeClassifier!],
    false,
  );
} else if (mode === "restore") {
  const previous = renderRoutingPolicyLinux(before).nativeClassifier!;
  await native.replace("wg_easy_regions", previous, [null], false);
} else {
  assert.equal(mode, "apply");
  const after = plan(dest, before.regionalZones),
    from = renderRoutingPolicyLinux(before),
    to = renderRoutingPolicyLinux(after);
  const guard = buildRoutingPolicyTransition(before, after, {
    protectedPaths: [
      {
        direction: "input",
        inputInterface: "ssink",
        source: "10.239.4.2/32",
        destination: "10.239.4.1/32",
      },
    ],
  });
  await executor.prepare(to, { previousPlan: from, knownPlans: [from] });
  const closure = new RoutingGuard(timed);
  await closure.prepare(guard, null);
  timings.clear();
  const start = performance.now();
  const checkpoints: Record<string, number> = {};
  const mark = (name: string) => {
    checkpoints[name] = Math.round(performance.now() - start);
  };
  await closure.install(guard);
  mark("guard");
  for (const peer of after.peers.filter((p) => p.interfaceId !== "awgm")) {
    const current = before.peers.find((p) => p.clientId === peer.clientId)!;
    if (current.prefixes.join(",") === peer.prefixes.join(",")) continue;
    const conf = await execFile("awg", ["showconf", peer.interfaceId], {
      log: false,
    });
    const body = conf.replace(
      /^AllowedIPs = .*$/m,
      "AllowedIPs = " + peer.prefixes.join(", "),
    );
    if (body === conf)
      throw new Error(
        "Peer config did not contain the expected AllowedIPs line",
      );
    await withSecureInputFile(body, (path) =>
      execFile("awg", ["syncconf-delta", peer.interfaceId, path], {
        log: false,
      }),
    );
    const observed = await execFile(
      "awg",
      ["show", peer.interfaceId, "allowed-ips"],
      { log: false },
    );
    assert.deepEqual(
      observed.split(/\s+/).slice(1).sort(),
      [...peer.prefixes].sort(),
    );
  }
  mark("peers");
  await executor.apply(to, {
    ...(process.env.REGIONAL_TIMING_DETAIL === "1" ? { afterPhase: mark } : {}),
    previousPlan: from,
    guardedTransition: { guard, knownPlans: [from] },
  });
  await closure.remove(guard);
  await executor.verify(to, null);
  const record = {
    revision: (prior?.record.revision ?? 0) + 1,
    plan: after,
    fingerprint: routingPolicyRuntimeFingerprint(after),
  };
  fs.writeFileSync(
    journalFile + ".next",
    JSON.stringify({ state: dest, record }),
    { mode: 0o600 },
  );
  fs.renameSync(journalFile + ".next", journalFile);
  console.log(
    JSON.stringify({
      from: source,
      to: dest,
      verifiedMs: performance.now() - start,
      rss: process.memoryUsage().rss,
      checkpoints,
      timings: Object.fromEntries(timings),
    }),
  );
}
