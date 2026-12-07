import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { parseCidr } from 'cidr-tools';

import { zoneForTranslation } from '#server/utils/regionalConntrack';
import { execFile } from '#server/utils/cmd';
import type { AppliedRoutingPolicyPlan } from '#shared/types/routingPolicy';
import { routingMarkForSlot } from '#server/utils/routing';

export type NativeTableName = 'wg_easy_regions' | 'wg_easy_region_guard';
type NftObject = Record<string, unknown>;
type NftEntry = Record<string, NftObject>;
export type NativeRoutingTable = { name: NativeTableName; entries: NftEntry[] };
const family = 'ip';
const SELECTOR = 'wg_easy_regions';
const fail = (reason: string): never => {
  throw new Error('Regional routing: ' + reason);
};
function ip(address: number) {
  return [24, 16, 8, 0]
    .map((bits) => Math.floor(address / 2 ** bits) % 256)
    .join('.');
}
export function intervalElements(prefixes: readonly string[]) {
  const ranges = prefixes
    .map((p) => {
      const v = parseCidr(p);
      if (v.version !== 4 || !v.prefixPresent)
        return fail('invalid IPv4 element');
      return [Number(v.start), Number(v.end)] as const;
    })
    .sort((a, b) => a[0] - b[0]);
  const result: [number, number][] = [];
  for (const [a, b] of ranges) {
    const prev = result.at(-1);
    if (prev && prev[1] + 1 >= a) prev[1] = Math.max(b, prev[1]);
    else result.push([a, b]);
  }
  return result.map(([a, b]) => (a === b ? ip(a) : { range: [ip(a), ip(b)] }));
}
const meta = (key: string) => ({ meta: { key } });
const field = (name: string) => ({ payload: { protocol: 'ip', field: name } });
export const matches = (
  key: 'iifname' | 'oifname' | 'saddr' | 'daddr',
  right: string
) => ({
  match: {
    op: '==',
    left: key.endsWith('name') ? meta(key) : field(key),
    right,
  },
});

export class NativeTableBuilder {
  readonly entries: NftEntry[];
  private readonly sets = new Map<string, string>();
  private readonly inputSets = new Map<string, string>();
  private elements = 0;
  private rules = 0;
  constructor(readonly name: NativeTableName) {
    this.entries = [{ table: { family, name } }];
  }
  chain(name: string, hook: string, prio: number) {
    this.entries.push({
      chain: {
        family,
        table: this.name,
        name,
        type: 'filter',
        hook,
        prio,
        policy: 'accept',
      },
    });
  }
  addSet(prefixes: readonly string[]) {
    const key = prefixes.join(',');
    const cached = this.inputSets.get(key);
    if (cached) return cached;
    const elem = intervalElements(prefixes);
    const bytes = JSON.stringify(elem);
    const name =
      's_' + createHash('sha256').update(bytes).digest('hex').slice(0, 24);
    const known = this.sets.get(name);
    if (known !== undefined && known !== bytes)
      return fail('set name collision');
    if (known === undefined) {
      this.elements += elem.length;
      if (this.sets.size >= 128 || this.elements > 64000)
        return fail('native set budget exceeded');
      this.sets.set(name, bytes);
      this.entries.push({
        set: {
          family,
          table: this.name,
          name,
          type: 'ipv4_addr',
          flags: ['interval'],
          elem,
        },
      });
    }
    this.inputSets.set(key, '@' + name);
    return '@' + name;
  }
  rule(chain: string, expr: readonly unknown[]) {
    if (++this.rules > 4096) return fail('native rule budget exceeded');
    this.entries.push({
      rule: {
        family,
        table: this.name,
        chain,
        expr,
        comment: 'wg-easy regional routing',
      },
    });
  }
}
export function regionalClassifier(
  plan: AppliedRoutingPolicyPlan
): NativeRoutingTable {
  const table = new NativeTableBuilder(SELECTOR);
  table.chain('classify', 'prerouting', -149);
  table.chain('zone', 'prerouting', -305);
  const groups = new Map(plan.groups.map((g) => [g.id, g]));
  const up = new Set(
    plan.interfaces.filter((i) => i.observedUp).map((i) => i.interfaceId)
  );
  for (const program of plan.programs) {
    if (!program.branches.some((b) => groups.get(b.groupId)?.regional))
      continue;
    const sources = new Map<string, string[]>();
    for (const source of program.sources) {
      if (!up.has(source.interfaceId)) continue;
      const list = sources.get(source.interfaceId) ?? [];
      list.push(source.ipv4Address + '/32');
      sources.set(source.interfaceId, list);
    }
    const sourceMatches = new Map(
      [...sources].map(([iface, members]) => [
        iface,
        members.length === 1
          ? members[0]!.split('/')[0]!
          : table.addSet(members),
      ])
    );
    const dest = new Map<number, string[]>();
    for (const branch of program.branches) {
      if (branch.action === 'host') continue;
      const list = dest.get(branch.groupId) ?? [];
      list.push(branch.prefix);
      dest.set(branch.groupId, list);
    }
    for (const [id, prefixes] of dest) {
      const destination = table.addSet(prefixes);
      const mark = routingMarkForSlot(groups.get(id)!.routingSlot);
      for (const [iface, sourceMatch] of sourceMatches) {
        const group = groups.get(id)!;
        if (group.regional && group.selectedExitClientId !== null) {
          const zone = zoneForTranslation(
            plan.regionalZones,
            group.natEnabled ? group.serverIpv4Address! : 'preserve'
          );
          table.rule('zone', [
            matches('iifname', iface),
            matches('saddr', sourceMatch),
            matches('daddr', destination),
            {
              mangle: {
                key: { ct: { key: 'zone', dir: 'original' } },
                value: zone,
              },
            },
          ]);
        }
        table.rule('classify', [
          matches('iifname', iface),
          matches('saddr', sourceMatch),
          matches('daddr', destination),
          { counter: null },
          {
            mangle: {
              key: meta('mark'),
              value: {
                '|': [{ '&': [meta('mark'), (mark | 0xffff) >>> 0] }, mark],
              },
            },
          },
          { return: null },
        ]);
      }
    }
    // The legacy ingress classifier leaves each affected member on a fail-closed
    // table until this generation explicitly selects its normal action.
    for (const [iface, sourceMatch] of sourceMatches)
      table.rule('classify', [
        matches('iifname', iface),
        matches('saddr', sourceMatch),
        {
          mangle: { key: meta('mark'), value: { '&': [meta('mark'), 0xffff] } },
        },
      ]);
  }
  return table;
}

function object(value: unknown): NftObject {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    return fail('invalid native observation');
  return value as NftObject;
}
function normalizeElement(raw: unknown): unknown {
  if (typeof raw === 'string') return raw;
  const elem = object(raw);
  if (Object.keys(elem).length !== 1)
    return fail('unexpected set element attributes');
  if (elem.prefix) {
    const p = object(elem.prefix);
    if (
      Object.keys(p).length !== 2 ||
      typeof p.addr !== 'string' ||
      !Number.isInteger(p.len)
    )
      return fail('invalid set prefix');
    return intervalElements([p.addr + '/' + String(p.len)])[0];
  }
  if (
    !Array.isArray(elem.range) ||
    elem.range.length !== 2 ||
    elem.range.some((v) => typeof v !== 'string')
  )
    return fail('invalid interval');
  return elem;
}
// Compare the complete table, preserving order within each rule chain. The kernel
// enumerates sets and chains independently from creation order.
function canonical(entries: readonly NftEntry[]) {
  const defs: NftEntry[] = [],
    rules = new Map<string, NftObject[]>();
  for (const entry of entries) {
    const keys = Object.keys(entry);
    if (keys.length !== 1) return fail('invalid native object');
    const kind = keys[0]!;
    if (kind === 'metainfo') continue;
    if (!['table', 'chain', 'set', 'rule'].includes(kind))
      return fail('unknown native object');
    const body = { ...object(entry[kind]) };
    delete body.handle;
    if (kind === 'set') {
      if (!Array.isArray(body.elem)) return fail('missing set elements');
      body.elem = body.elem.map(normalizeElement);
    }
    if (kind === 'rule') {
      const chain = String(body.chain);
      const list = rules.get(chain) ?? [];
      list.push(body);
      rules.set(chain, list);
    } else defs.push({ [kind]: body });
  }
  const name = (e: NftEntry) => {
    const k = Object.keys(e)[0]!;
    return k + ':' + String(e[k]!.name);
  };
  return { defs: defs.sort((a, b) => name(a).localeCompare(name(b))), rules };
}
export class RegionalControlUnavailableError extends Error {
  constructor() {
    super('regional_backend_unavailable');
  }
}

type NativeObservation = {
  token: string;
  when: number;
  entries: NftEntry[] | null;
  normalized: ReturnType<typeof canonical> | null;
};
// Only exact observed manifests with static elements enter this two-table
// cache. The kernel namespace cookie and ruleset generation are sampled again
// for every use. A changed generation requires a complete fresh dump.
const observations = new WeakMap<
  typeof execFile,
  Map<NativeTableName, NativeObservation>
>();

const checkedTransactions = new WeakMap<
  typeof execFile,
  Map<NativeTableName, string>
>();

export class NativeRouting {
  constructor(private readonly run: typeof execFile = execFile) {}
  async inventory() {
    let raw: string;
    try {
      raw = await this.run('nft', ['-j', 'list', 'tables', 'ip'], {
        log: false,
        maxOutputBytes: 1024 * 1024,
      });
    } catch {
      throw new RegionalControlUnavailableError();
    }
    const listed = JSON.parse(raw) as { nftables: NftEntry[] };
    if (!Array.isArray(listed.nftables)) return fail('invalid table inventory');
    return listed.nftables;
  }
  private async generation() {
    const value = await this.run(
      '/usr/local/bin/wg-easy-regional-observe',
      ['nft-generation'],
      { log: false }
    );
    if (!/^[1-9][0-9]{0,19}:[0-9]{1,10}$/.test(value))
      return fail('invalid native generation');
    return value;
  }
  private remember(name: NativeTableName, observation: NativeObservation) {
    const byName = observations.get(this.run) ?? new Map();
    byName.set(name, observation);
    observations.set(this.run, byName);
  }
  private async read(name: NativeTableName): Promise<NativeObservation> {
    const token = await this.generation(),
      cached = observations.get(this.run)?.get(name);
    if (cached?.token === token && performance.now() - cached.when < 10000)
      return cached;
    const entries = await this.dump(name);
    if ((await this.generation()) !== token)
      return fail('native ruleset changed during observation');
    return {
      token,
      when: performance.now(),
      entries,
      normalized: entries && canonical(entries),
    };
  }
  private async dump(name: NativeTableName) {
    const listed = await this.inventory();
    if (
      !listed.some((e) => e.table?.name === name && e.table.family === family)
    )
      return null;
    const doc = JSON.parse(
      await this.run('nft', ['-s', '-j', 'list', 'table', family, name], {
        log: false,
        maxOutputBytes: 16 * 1024 * 1024,
      })
    );
    if (!Array.isArray(doc.nftables)) return fail('invalid table observation');
    return doc.nftables as NftEntry[];
  }
  async verify(name: NativeTableName, expected: NativeRoutingTable | null) {
    const current = await this.read(name);
    if (
      current.normalized
        ? !expected ||
          !isDeepStrictEqual(current.normalized, canonical(expected.entries))
        : !!expected
    )
      return fail('native manifest mismatch');
    this.remember(name, current);
  }
  async replace(
    name: NativeTableName,
    target: NativeRoutingTable | null,
    known: readonly (NativeRoutingTable | null)[],
    checkOnly: boolean
  ) {
    const current = await this.read(name);
    const observed = current.normalized;
    // On first activation only a retained manifest may authorize replacement of
    // an existing object. A target-looking table in an empty namespace is foreign.
    if (
      !known.some((k) =>
        k
          ? !!observed && isDeepStrictEqual(canonical(k.entries), observed)
          : !observed
      )
    )
      return fail('native ownership conflict');
    this.remember(name, current);
    if (
      target
        ? observed && isDeepStrictEqual(observed, canonical(target.entries))
        : !current.entries
    )
      return;
    const commands: unknown[] = [];
    if (current.entries) {
      const handle = current.entries.find((e) => e.table)?.table?.handle;
      if (!Number.isSafeInteger(handle))
        return fail('table identity unavailable');
      commands.push({ delete: { table: { family, handle } } });
    }
    for (const entry of target?.entries ?? [])
      commands.push({ [entry.table ? 'create' : 'add']: entry });
    const input = JSON.stringify({ nftables: commands });
    const tested =
      checkedTransactions.get(this.run) ?? new Map<NativeTableName, string>();
    const identity =
      current.token.split(':')[0] +
      ':' +
      createHash('sha256').update(input).digest('hex');
    // Reuse only the syntax check of the exact transaction and prior table
    // handle within the same namespace. Replacement still checks all live
    // ownership, runs the kernel transaction and verifies the resulting table.
    if (checkOnly && tested.get(name) === identity) return;
    await this.run('nft', [...(checkOnly ? ['-c'] : []), '-j', '-f', '-'], {
      input,
      log: false,
    });
    if (checkOnly) {
      tested.set(name, identity);
      checkedTransactions.set(this.run, tested);
    } else {
      tested.delete(name);
      const next = await this.generation();
      const [ns, priorGeneration] = current.token.split(':');
      // Exactly one committed transaction advanced this namespace. The kernel
      // applies this document to one table, so it cannot invalidate an exact
      // observation of the other table. Concurrent changes force a fresh dump.
      if (next === ns + ':' + ((Number(priorGeneration) + 1) >>> 0)) {
        for (const [other, prior] of observations.get(this.run) ?? []) {
          if (
            other !== name &&
            prior.token === current.token &&
            performance.now() - prior.when < 10000
          )
            this.remember(other, { ...prior, token: next });
        }
      }
      await this.verify(name, target);
    }
  }
}
