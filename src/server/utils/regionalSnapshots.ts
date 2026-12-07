import { createHash } from 'node:crypto';

import { parseCidr } from 'cidr-tools';

import type { RegionalSnapshot } from '#shared/types/routingPolicy';
import { isRegionalCountry } from '#shared/utils/regionalCountries';
import { RoutingGroupPrefixSchema } from '#shared/utils/schemas';
import { PolicyValidationError } from '#server/routing/policyValidationError';

export const REGIONAL_LIMITS = {
  entries: 10000,
  bytes: 512 * 1024,
  addresses: 64000000,
  intervals: 20256,
  groupDispatch: 10000,
  dispatch: 20000,
  peerPrefixes: 10000,
  interfacePrefixes: 16384,
  globalPrefixes: 20000,
} as const;

// Reject intersections with special-use space even when a supernet starts outside it.
const nonpublic = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
].map((cidr) => parseCidr(cidr));

function invalid(): never {
  throw new PolicyValidationError('invalid_regional_snapshot');
}
function budget(key: string, actual: number, maximum: number) {
  if (actual > maximum)
    throw new PolicyValidationError('budget_exceeded', {
      budget: key,
      actual,
      limit: maximum,
    });
}
export function normalizeRegionalSnapshot(
  country: string,
  prefixes: readonly string[]
) {
  if (!isRegionalCountry(country) || !prefixes.length) invalid();
  budget('regional_entries', prefixes.length, REGIONAL_LIMITS.entries);
  const originals = new Map<
    string,
    { cidr: string; start: number; end: number; rank: number }
  >();
  for (const cidr of prefixes) {
    if (
      typeof cidr !== 'string' ||
      cidr.length > 18 ||
      !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/.test(cidr)
    )
      invalid();
    const parsed = RoutingGroupPrefixSchema.safeParse(cidr);
    if (!parsed.success || parsed.data !== cidr) invalid();
    if (originals.has(cidr)) continue;
    const range = parseCidr(cidr);
    if (nonpublic.some((p) => range.start <= p.end && p.start <= range.end))
      invalid();
    originals.set(cidr, {
      cidr,
      start: Number(range.start),
      end: Number(range.end) + 1,
      rank: Number(range.prefix),
    });
  }
  const entries = [...originals.values()].sort(
    (a, b) => a.start - b.start || a.rank - b.rank
  );
  let end = 0,
    addresses = 0;
  for (const r of entries) {
    addresses += Math.max(0, r.end - Math.max(end, r.start));
    end = Math.max(end, r.end);
  }
  budget('regional_addresses', addresses, REGIONAL_LIMITS.addresses);
  const normalized = entries.map((e) => e.cidr);
  const digest = createHash('sha256')
    .update(normalized.join('\n') + '\n')
    .digest('hex');
  return { country, digest, prefixes: normalized, entries, addresses };
}
export function indexRegionalSnapshots(snapshots: readonly RegionalSnapshot[]) {
  // Bound raw input work even when several countries contain identical prefixes.
  budget(
    'regional_group_entries',
    snapshots.reduce((sum, s) => sum + s.prefixes.length, 0),
    REGIONAL_LIMITS.dispatch
  );
  const result = new Map<
    string,
    ReturnType<typeof normalizeRegionalSnapshot>['entries']
  >();
  const distinct = new Set<string>();
  for (const snapshot of snapshots) {
    const checked = normalizeRegionalSnapshot(
      snapshot.country,
      snapshot.prefixes
    );
    if (checked.digest !== snapshot.digest || result.has(snapshot.country))
      invalid();
    for (const e of checked.entries) distinct.add(e.cidr);
    budget('regional_distinct_entries', distinct.size, REGIONAL_LIMITS.entries);
    result.set(snapshot.country, checked.entries);
  }
  return result;
}
