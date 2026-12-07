// Run in a disposable network namespace with the exact production runtime tools.
import assert from "node:assert/strict";
import fs from "node:fs";
import { performance } from "node:perf_hooks";

import { execFile } from "#server/utils/cmd";
import { RoutingGuard } from "#server/utils/routingGuard";
import { buildRoutingPolicyTransition } from "#server/utils/routingPolicyTransition";
import { RoutingExecutor } from "#server/utils/routingExecutor";
import { NativeRouting, regionalClassifier } from "#server/utils/nativeRouting";
import { normalizeRegionalSnapshot } from "#server/utils/regionalSnapshots";
import { specializeRoutingPolicy } from "#server/utils/routingPolicyRuntime";
import { compileRoutingPolicy } from "#server/utils/routingPolicy";
import { renderRoutingPolicyLinux } from "#server/utils/routingPolicyLinux";
import type { PolicySnapshot } from "#shared/types/routingPolicy";

const inputs = JSON.parse(fs.readFileSync(0, "utf8")) as {
  RU: string[];
  AX: string[];
};
const snapshots = (["RU", "AX"] as const).map((c) =>
  normalizeRegionalSnapshot(c, inputs[c]),
);
const fixture: PolicySnapshot = {
  interfaces: [
    { interfaceId: "member0", ipv4Cidr: "10.72.1.0/24" },
    { interfaceId: "exit0", ipv4Cidr: "10.72.2.0/24" },
  ],
  clients: [1, 2, 3].map((id) => ({
    id,
    name: "lab",
    enabled: true,
    publicKey: "synthetic-" + id,
    interfaceId: id === 1 ? "member0" : "exit0",
    ipv4Address: id === 1 ? "10.72.1.2" : "10.72.2." + id,
    serverAllowedIps: [],
  })),
  groups: [
    {
      id: 1,
      name: "regional",
      enabled: true,
      natEnabled: true,
      allExitsDownPolicy: "block",
      routingSlot: 1,
      memberClientIds: [1],
      routedIpv4Prefixes: [],
      destinationCountries: ["RU", "AX"],
      exits: [
        { clientId: 2, enabled: true, priority: 0 },
        { clientId: 3, enabled: true, priority: 1 },
      ],
    },
  ],
  regionalSnapshots: snapshots,
};
const start = performance.now();
const proof = compileRoutingPolicy(fixture);
assert(proof.programs[0]?.cells.some((cell) => cell.origins?.includes("AX")));
const specialized = specializeRoutingPolicy(fixture, {
  enabledInterfaceIds: new Set(["member0", "exit0"]),
  upInterfaceIds: new Set(["member0", "exit0"]),
  enableIpv6: false,
  selectedExitClientIds: new Map([[1, 2]]),
  clientFirewall: { enableIpv6: false, interfaces: [], entries: [] },
});
const linux = renderRoutingPolicyLinux(specialized.plan);
assert.equal(linux.routes.filter((r) => r.type === "unicast").length, 8667);
assert.equal(linux.routes.filter((r) => r.type === "unreachable").length, 8667);
// Independently sweep the original provider boundaries. Include compiled cell
// and route boundaries so a spurious split or a prefix between two fixture
// ranges cannot escape the comparison.
const boundaries = new Map<
  number,
  { add: string[]; remove: string[]; routes: number }
>();
function boundary(point: number) {
  const entry = boundaries.get(point) ?? { add: [], remove: [], routes: 0 };
  boundaries.set(point, entry);
  return entry;
}
function endpoints(prefix: string) {
  const [ip, length] = prefix.split("/");
  const first = ip!
    .split(".")
    .reduce((value, octet) => value * 256 + Number(octet), 0);
  return [first, first + 2 ** (32 - Number(length))] as const;
}
const countries = new Map<string, string[]>();
for (const snapshot of snapshots) {
  for (const prefix of snapshot.prefixes) {
    if (!countries.has(prefix)) {
      const [start, end] = endpoints(prefix);
      boundary(start).add.push(prefix);
      boundary(end).remove.push(prefix);
      countries.set(prefix, []);
    }
    countries.get(prefix)!.push(snapshot.country);
  }
}
const cells = proof.programs[0]!.cells;
for (const cell of cells) {
  boundary(cell.start);
  boundary(cell.end);
}
for (const route of linux.routes.filter((r) => r.type === "unicast")) {
  const [start, end] = endpoints(route.prefix);
  boundary(start).routes++;
  boundary(end).routes--;
}
boundary(0);
boundary(2 ** 32);
const points = [...boundaries.keys()].sort((a, b) => a - b);
const active = new Set<string>();
let cellIndex = 0,
  routeCount = 0;
for (const point of points) {
  const event = boundaries.get(point)!;
  for (const prefix of event.remove) active.delete(prefix);
  for (const prefix of event.add) active.add(prefix);
  routeCount += event.routes;
  while (cellIndex < cells.length && cells[cellIndex]!.end <= point)
    cellIndex++;
  const candidate = cells[cellIndex];
  const cell = candidate && candidate.start <= point ? candidate : undefined;
  const longest = [...active].sort(
    (a, b) => Number(b.split("/")[1]) - Number(a.split("/")[1]),
  )[0];
  assert.equal(cell?.originalPrefix, longest);
  assert.equal(cell?.groupId, longest ? 1 : undefined);
  if (longest)
    assert.deepEqual(
      [...(cell!.origins ?? [])].sort(),
      [...countries.get(longest)!].sort(),
    );
  assert.equal(routeCount > 0, active.size > 0);
}
assert.equal(routeCount, 0);
console.log(
  JSON.stringify({
    completeBoundaryOracle: "PASS",
    cellsChecked: points.length - 1,
    originalPrefixes: countries.size,
  }),
);
if (process.argv.includes("--proof-only")) process.exit(0);
const table = regionalClassifier(specialized.plan);
const native = new NativeRouting();
console.log(
  JSON.stringify({
    prefixes: linux.routes.length,
    proof: proof.counts,
    planMs: performance.now() - start,
  }),
);
await native.replace(table.name, table, [null], true);
await native.replace(table.name, table, [null], false);
await native.verify(table.name, table);
await native.replace(table.name, null, [table], false);
await native.verify(table.name, null);
console.log("PASS full native classifier readback and cleanup");

const base = {
  ...specialized.plan,
  programs: [],
  groups: [],
  peers: specialized.plan.peers.map((p) => ({
    ...p,
    prefixes: p.prefixes.filter((ip) => ip.startsWith("10.72.")),
  })),
};
delete base.regionalVersions;
const t = performance.now();
const guard = buildRoutingPolicyTransition(base, specialized.plan, {
  protectedPaths: [
    {
      direction: "input",
      inputInterface: "mgmt0",
      source: "10.1.0.0/16",
      destination: "10.1.0.1/32",
    },
  ],
});
console.log(
  JSON.stringify({
    guardShapes: guard.scopes.length,
    guardPlanMs: performance.now() - t,
  }),
);
const controller = new RoutingGuard();
const executor = new RoutingExecutor();
for (const name of ["member0", "exit0"]) {
  await execFile("ip", ["link", "add", name, "type", "amneziawg"]);
  await execFile("ip", ["link", "set", name, "up"]);
}
await controller.prepare(guard, null);
const guarded = performance.now();
await controller.install(guard);
await controller.verify(guard);
await executor.apply(linux, {
  guardedTransition: { guard, knownPlans: [renderRoutingPolicyLinux(base)] },
});
await controller.remove(guard);
await executor.verify(linux, null);
console.log(
  JSON.stringify({
    guardedInstallAndVerifyMs: performance.now() - guarded,
    verified: "routes, classifier, guard, NAT",
  }),
);
