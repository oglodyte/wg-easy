import { createHash } from 'node:crypto';
import { isIPv4 } from 'node:net';

import { parseCidr } from 'cidr-tools';
import { stringifyIp } from 'ip-bigint';

import type { execFile } from '#server/utils/cmd';
import { PolicyValidationError } from '#server/routing/policyValidationError';
import type { PolicySnapshot } from '#shared/types/routingPolicy';

export type RegionalZone = { id: number; translation: string };

export function idForTranslation(translation: string) {
  if (translation !== 'preserve' && !isIPv4(translation))
    throw new PolicyValidationError('invalid_regional_zone');
  return (
    32768 +
    (createHash('sha256').update(translation).digest().readUInt16BE() & 0x7fff)
  );
}

// Equal source-NAT semantics may reuse an original-direction zone. The reply
// direction stays in zone zero, allowing ordinary reverse NAT on every exit.
export function reserveRegionalZones(
  snapshot: PolicySnapshot,
  retained: readonly RegionalZone[] = []
) {
  const allocated = new Map<number, string>();
  const reserve = (translation: string) => {
    const id = idForTranslation(translation);
    if (allocated.has(id) && allocated.get(id) !== translation)
      throw new PolicyValidationError('regional_zone_collision');
    allocated.set(id, translation);
  };
  for (const z of retained) {
    if (z.id !== idForTranslation(z.translation) || allocated.has(z.id))
      throw new PolicyValidationError('invalid_regional_zone');
    reserve(z.translation);
  }
  const peers = new Map(snapshot.clients.map((c) => [c.id, c]));
  const interfaces = new Map(
    snapshot.interfaces.map((i) => [i.interfaceId, i])
  );
  for (const g of snapshot.groups.filter(
    (g) => g.enabled && g.destinationCountries?.length
  )) {
    for (const candidate of g.exits.filter((c) => c.enabled)) {
      const peer = peers.get(candidate.clientId);
      const iface = peer && interfaces.get(peer.interfaceId);
      if (!iface) throw new PolicyValidationError('interface_not_found');
      reserve(
        g.natEnabled
          ? stringifyIp({
              number: parseCidr(iface.ipv4Cidr).start + 1n,
              version: 4,
            })
          : 'preserve'
      );
    }
  }
  if (allocated.size > 128)
    throw new PolicyValidationError('budget_exceeded', {
      budget: 'regional_conntrack_zones',
      actual: allocated.size,
      limit: 128,
    });
  return [...allocated]
    .sort(([a], [b]) => a - b)
    .map(([id, translation]) => ({ id, translation }));
}

export function zoneForTranslation(
  zones: readonly RegionalZone[] | undefined,
  translation: string
) {
  const id = idForTranslation(translation);
  if (!zones?.some((z) => z.id === id && z.translation === translation))
    throw new PolicyValidationError('regional_zone_unreserved');
  return id;
}

// Prove that a foreign mark expression preserves every bit reserved for
// wg-easy. A constant or a copy of a connection mark cannot establish that.
const reservedMarkMask = 0xffff0000;
function unsignedInteger(value: unknown) {
  if (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffffffff
  )
    return value;
  if (typeof value === 'string' && /^0x[0-9a-f]{1,8}$/i.test(value))
    return Number(value);
  return undefined;
}
function isMark(value: unknown) {
  return (
    !!value &&
    typeof value === 'object' &&
    (value as { meta?: { key?: string } }).meta?.key === 'mark'
  );
}
function preservesMark(value: unknown): boolean {
  if (isMark(value)) return true;
  if (!value || typeof value !== 'object') return false;
  for (const [op, operands] of Object.entries(value)) {
    if (!Array.isArray(operands) || operands.length !== 2) continue;
    for (const [operand, constant] of [
      [operands[0], operands[1]],
      [operands[1], operands[0]],
    ]) {
      const bits = unsignedInteger(constant);
      if (
        bits !== undefined &&
        (op === '&'
          ? (bits & reservedMarkMask) >>> 0 === reservedMarkMask
          : (op === '|' || op === '^') && !(bits & reservedMarkMask)) &&
        preservesMark(operand)
      )
        return true;
    }
  }
  return false;
}
function checkAssignments(value: unknown, reserved: Set<number>) {
  if (!value || typeof value !== 'object') return;
  const item = value as {
    mangle?: {
      key?: { ct?: { key?: string }; meta?: { key?: string } };
      value?: unknown;
    };
    '&'?: unknown[];
  };
  if (item.mangle?.key?.ct?.key === 'zone') {
    const zone = unsignedInteger(item.mangle.value);
    if (zone === undefined || reserved.has(zone))
      throw new Error('Regional conntrack zone ownership conflict');
  }
  if (item.mangle && isMark(item.mangle.key)) {
    if (!preservesMark(item.mangle.value))
      throw new Error(
        'Foreign packet mark assignment overlaps regional routing'
      );
    return;
  }
  if (
    item['&']?.length === 2 &&
    item['&'].some(isMark) &&
    item['&'].some((v) => {
      const n = unsignedInteger(v);
      return n !== undefined && !(n & reservedMarkMask);
    })
  )
    return;
  if (isMark(value))
    throw new Error('Foreign packet mark reference overlaps regional routing');
  for (const child of Object.values(value)) checkAssignments(child, reserved);
}

export async function checkRegionalZones(
  run: typeof execFile,
  desired: readonly RegionalZone[],
  previous: readonly RegionalZone[]
) {
  const reserved = new Set(desired.map((z) => z.id));
  const [raw, rules] = await Promise.all([
    run('iptables-save', ['-t', 'raw'], {
      log: false,
      maxOutputBytes: 2 * 1024 * 1024,
    }),
    run('nft', ['-t', '-s', '-j', 'list', 'ruleset'], {
      log: false,
      maxOutputBytes: 2 * 1024 * 1024,
    }),
  ]);
  for (const m of raw.matchAll(/ --zone(?:-orig|-reply)? (\S+)/g))
    if (!/^\d+$/.test(m[1]!) || reserved.has(Number(m[1])))
      throw new Error('Regional conntrack zone assignment conflict');
  const doc = JSON.parse(rules) as {
    nftables: {
      chain?: { family: string; table: string; hook?: string; prio?: number };
      rule?: { family: string; table: string; expr: unknown[] };
    }[];
  };
  for (const entry of doc.nftables) {
    const chain = entry.chain;
    if (chain && (chain.family === 'ip' || chain.family === 'inet')) {
      const classifierHook =
        chain.hook === 'prerouting' &&
        (chain.prio === -305 || chain.prio === -149);
      const guardHook =
        chain.prio === -1 &&
        ['input', 'forward', 'output'].includes(chain.hook ?? '');
      if (
        (classifierHook &&
          !(chain.family === 'ip' && chain.table === 'wg_easy_regions')) ||
        (guardHook &&
          !(chain.family === 'ip' && chain.table === 'wg_easy_region_guard'))
      )
        throw new Error(
          'Regional routing hook priority conflicts with another table'
        );
    }
    if (
      entry.rule &&
      !(entry.rule.family === 'ip' && entry.rule.table === 'wg_easy_regions')
    )
      checkAssignments(entry.rule.expr, reserved);
  }
  for (const zone of desired) {
    const retained = previous.find((z) => z.id === zone.id);
    if (retained && retained.translation !== zone.translation)
      throw new Error('Regional conntrack zone identity conflict');
    if (retained) continue;
    // An unknown existing connection is never adopted or removed. IPv4
    // original-zone lookup uses a kernel filter and does not disclose tuples.
    if (
      (
        await run(
          'conntrack',
          ['-L', '-f', 'ipv4', '--orig-zone', String(zone.id)],
          { log: false, maxOutputBytes: 4096 }
        )
      ).trim()
    )
      throw new Error('Regional conntrack zone already occupied');
  }
}
