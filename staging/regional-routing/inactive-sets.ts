import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { isRoutingPolicyBackupReference } from "#server/utils/routingPolicyBackups";
import { isDeepStrictEqual as equal } from "node:util";
import { execFile } from "#server/utils/cmd";
import {
  NativeRouting,
  type NativeRoutingTable,
  type NativeTableName,
} from "#server/utils/nativeRouting";
import type { RoutingGuardPlan } from "#server/utils/routingGuard";

const classifier = "wg_easy_regions";
const family = "ip";
type Entry = NativeRoutingTable["entries"][number];

function sets(table: NativeRoutingTable) {
  return new Map(
    table.entries
      .filter((e) => e.set)
      .map((e) => {
        const key = String(e.set!.name);
        assert(/^s_[a-f0-9]{24}$/.test(key));
        assert.equal(e.set!.table, classifier);
        return [key, e] as const;
      }),
  );
}

// Only instantiated by the dedicated single-writer disposable staging fixture.
// The retained previous and pending journal determine both admissible images.
export class InactiveSetTrial extends NativeRouting {
  private prepared?: ReturnType<typeof manifests>;
  public verifyGuard?: () => Promise<void>;
  private receiptFile?: string;
  private prechecked?: string;
  constructor(private readonly fixtureRoot: string) {
    super();
    assert(/^\/tmp\/wge-policy-application-[a-zA-Z0-9]+$/.test(fixtureRoot));
  }

  arm(
    previous: NativeRoutingTable,
    target: NativeRoutingTable,
    guard: RoutingGuardPlan,
    backup: string,
  ) {
    assert(isRoutingPolicyBackupReference(backup));
    this.receiptFile = path.join(this.fixtureRoot, backup + ".inactive");
    this.prechecked = undefined;
    this.prepared = manifests(previous, target, guard);
    return this.prepared.additions.length;
  }

  private async handles() {
    const raw = await execFile(
      "nft",
      ["-t", "-s", "-j", "list", "table", family, classifier],
      { log: false, maxOutputBytes: 1024 * 1024 },
    );
    const items: Entry[] = JSON.parse(raw).nftables;
    const identities = items
      .filter((e) => e.table || e.chain || e.set)
      .map((e) => {
        const kind = Object.keys(e)[0]!,
          entry = e[kind]!;
        assert(Number.isSafeInteger(entry.handle));
        return [kind, entry.name, entry.handle];
      });
    identities.sort((a, b) =>
      JSON.stringify(a).localeCompare(JSON.stringify(b)),
    );
    return JSON.stringify(identities);
  }
  async stage() {
    const p = this.prepared!;
    await super.verify(classifier, p.previous);
    // A newly created, uniquely named set cannot be referenced by the already
    // verified active rules. Creating any chain, rule or peer here is forbidden.
    await this.transaction(
      p.additions.map((entry) => ({ create: entry })),
      false,
    );
    await super.verify(classifier, p.intermediate);
    const handles = await this.handles();
    await fs.writeFile(this.receiptFile!, handles, {
      flag: "wx",
      mode: 0o600,
      flush: true,
    });
    const input = this.commands(p, true);
    await this.transaction(input, true);
    this.prechecked = JSON.stringify(input);
  }

  override async replace(
    name: NativeTableName,
    target: NativeRoutingTable | null,
    known: readonly (NativeRoutingTable | null)[],
    checkOnly: boolean,
  ) {
    const p = this.prepared;
    if (name !== classifier || !p || !target)
      return super.replace(name, target, known, checkOnly);
    const forward = equal(target.entries, p.target.entries);
    assert(forward || equal(target.entries, p.previous.entries));
    assert(
      known.some(
        (k) =>
          k &&
          equal(k.entries, forward ? p.previous.entries : p.target.entries),
      ),
    );
    assert(this.verifyGuard);
    await this.verifyGuard();
    // Recovery can enter before creation, after staging, or after cutover.
    // Only a complete journal-derived manifest authorizes a write.
    try {
      await super.verify(name, p.intermediate);
    } catch {
      return super.replace(name, target, known, checkOnly);
    }
    // A process restart may reconstruct desired contents. Only the thread's
    // private receipt binds those contents to the exact kernel objects it created.
    const receipt = await fs.readFile(this.receiptFile!, "utf8");
    assert.equal(
      await this.handles(),
      receipt,
      "Inactive kernel object identity changed",
    );
    const commands = this.commands(p, forward);
    if (checkOnly && forward && this.prechecked === JSON.stringify(commands))
      return;
    await this.transaction(commands, checkOnly);
    if (!checkOnly) {
      await super.verify(name, target);
      this.prepared = undefined;
    }
  }

  private commands(p: ReturnType<typeof manifests>, forward: boolean) {
    const commands: unknown[] = [];
    if (forward) {
      for (const e of p.target.entries.filter((e) => e.chain))
        commands.push({
          flush: { chain: { family, table: classifier, name: e.chain!.name } },
        });
      for (const e of p.target.entries.filter((e) => e.rule))
        commands.push({ add: e });
    }
    const retained = sets(forward ? p.target : p.previous);
    for (const key of sets(p.intermediate).keys())
      if (!retained.has(key))
        commands.push({
          delete: { set: { family, table: classifier, name: key } },
        });
    return commands;
  }
  private transaction(commands: unknown[], checkOnly: boolean) {
    assert(commands.length > 0 && commands.length <= 4096);
    return execFile("nft", [...(checkOnly ? ["-c"] : []), "-j", "-f", "-"], {
      input: JSON.stringify({ nftables: commands }),
      log: false,
    });
  }
}

function manifests(
  previous: NativeRoutingTable,
  target: NativeRoutingTable,
  guard: RoutingGuardPlan,
) {
  assert.equal(previous.name, classifier);
  assert.equal(target.name, classifier);
  const structure = (t: NativeRoutingTable) =>
    t.entries.filter((e) => e.chain || e.table);
  assert.deepEqual(structure(previous), structure(target));
  const before = sets(previous),
    after = sets(target),
    additions: Entry[] = [];
  for (const [name, entry] of after) {
    if (before.has(name)) assert.deepEqual(before.get(name), entry);
    else additions.push(entry);
  }
  assert(additions.length > 0);
  const intermediate = {
    name: previous.name,
    entries: [...previous.entries, ...additions],
  };
  const allSets = [...sets(intermediate).values()];
  // Conservative bound on every directional source/destination set and
  // interval retained alongside the classifier, before any kernel write.
  assert(allSets.length + 2 * guard.scopes.length <= 128);
  const elements = allSets.reduce((sum, e) => {
    assert(Array.isArray(e.set!.elem));
    return sum + e.set!.elem.length;
  }, 0);
  assert(
    elements +
      guard.scopes.reduce(
        (n, s) => n + 2 + (s.region?.additional.length ?? 0),
        0,
      ) <=
      64000,
  );
  return { previous, target, intermediate, additions };
}
