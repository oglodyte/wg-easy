import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import { execFile } from "#server/utils/cmd";
import {
  NativeRouting,
  NativeTableBuilder,
  matches,
} from "#server/utils/nativeRouting";
import { RoutingGuard, buildRoutingGuard } from "#server/utils/routingGuard";
import { InactiveSetTrial } from "./inactive-sets";

// The launcher supplies a new read-only container with --network none and no
// shared data volume. All objects in this fixture vanish with its namespace.
assert.equal(process.env.WG_EASY_RUN_PRIVILEGED_TESTS, "1");
assert.deepEqual(
  JSON.parse(await execFile("ip", ["-j", "link", "show"])).map(
    (d: { ifname: string }) => d.ifname,
  ),
  ["lo"],
);
const root = await fs.mkdtemp("/tmp/wge-policy-application-");
const classifier = "wg_easy_regions",
  backend = new NativeRouting();
function table(prefix: string) {
  const t = new NativeTableBuilder(classifier);
  t.chain("classify", "prerouting", -149);
  const dest = t.addSet([prefix]);
  t.rule("classify", [
    matches("iifname", "lo"),
    matches("daddr", dest),
    { counter: null },
    { return: null },
  ]);
  return t;
}
const before = table("192.0.2.8/32"),
  next = table("192.0.2.9/32");
const guard = buildRoutingGuard(
  [
    {
      direction: "input",
      inputInterface: "lo",
      source: "192.0.2.1/32",
      destination: "192.0.2.9/32",
    },
  ],
  { protectedPaths: [] },
);
const controller = new RoutingGuard(),
  backup = "policy-" + randomUUID() + ".json";
const probe = new InactiveSetTrial(root);
probe.arm(before, next, guard, backup);
await backend.replace(classifier, before, [null], false);
await probe.stage();
const generation = () =>
  execFile("/usr/local/bin/wg-easy-regional-observe", ["nft-generation"], {
    log: false,
  });
async function refusesWithoutWriting(
  work: () => Promise<unknown>,
  error: RegExp,
) {
  const token = await generation();
  await assert.rejects(work, error);
  assert.equal(await generation(), token);
}
await refusesWithoutWriting(() => probe.stage(), /manifest mismatch/);
await controller.install(guard);
const missing = new InactiveSetTrial(root);
missing.arm(before, next, guard, "policy-" + randomUUID() + ".json");
missing.verifyGuard = () => controller.verify(guard);
await refusesWithoutWriting(
  () => missing.replace(classifier, before, [next], false),
  /ENOENT/,
);
const oldReceipt = new InactiveSetTrial(root);
oldReceipt.arm(before, next, guard, backup);
oldReceipt.verifyGuard = () => controller.verify(guard);
const set = next.entries.find((e) => e.set)!.set!;
await execFile("nft", ["-j", "-f", "-"], {
  log: false,
  input: JSON.stringify({
    nftables: [
      { delete: { set: { family: "ip", table: classifier, name: set.name } } },
      { create: { set } },
    ],
  }),
});
await refusesWithoutWriting(
  () => oldReceipt.replace(classifier, before, [next], false),
  /identity changed/,
);
await controller.verify(guard);
console.log(
  JSON.stringify({
    inactiveOwnership: "PASS",
    occupiedNamePreserved: true,
    missingReceiptRefused: true,
    replacedHandlePreserved: true,
    guardVerified: true,
  }),
);
