import { parseCidr } from 'cidr-tools';
import { isIPv4 } from 'is-ip';
import { stringifyIp } from 'ip-bigint';

import { PolicyValidationError } from '#server/utils/routingPolicy';
import type {
  CompiledPolicy,
  RegionalSnapshot,
} from '#shared/types/routingPolicy';

/** Read the compiler's proven cells; never re-rank or reinterpret CIDR fragments. */
export function explainCompiledRoutingPolicy(
  compiled: CompiledPolicy,
  memberClientId: number,
  destinationIpv4: string
) {
  if (!isIPv4(destinationIpv4))
    throw new PolicyValidationError('invalid_destination');
  const address = Number(parseCidr(`${destinationIpv4}/32`).start);
  const bypass = compiled.bypassPrefixes.some((prefix) => {
    const range = parseCidr(prefix);
    return address >= Number(range.start) && address <= Number(range.end);
  });
  if (bypass)
    return {
      memberClientId,
      destinationIpv4,
      outcome: 'managed_network_bypass' as const,
      winner: null,
    };
  const program = compiled.programs.find((p) =>
      p.sources.some((s) => s.clientId === memberClientId)
    ),
    cell = program?.cells.find((c) => c.start <= address && address < c.end);
  return {
    memberClientId,
    destinationIpv4,
    outcome: cell ? ('policy' as const) : ('host' as const),
    winner: cell
      ? {
          groupId: cell.groupId,
          originalPrefix: cell.originalPrefix,
          specificity: cell.specificity,
          ...(cell.origins ? { origins: cell.origins } : {}),
        }
      : null,
  };
}

/** Bound response work/output independently from the larger compiler work cap. */
export function compiledRoutingWinnerExamples(compiled: CompiledPolicy) {
  const examples: ReturnType<typeof explainCompiledRoutingPolicy>[] = [];
  for (const program of compiled.programs)
    for (const cell of program.cells) {
      if (examples.length === 32) return examples;
      examples.push({
        memberClientId: program.sources[0]!.clientId,
        destinationIpv4: stringifyIp({
          number: BigInt(cell.start),
          version: 4,
        }),
        outcome: 'policy',
        winner: {
          groupId: cell.groupId,
          originalPrefix: cell.originalPrefix,
          specificity: cell.specificity,
          ...(cell.origins ? { origins: cell.origins } : {}),
        },
      });
    }
  return examples;
}

/** A feed review changes only one snapshot in the same desired generation. */
export function compareRegionalWinners(
  previous: CompiledPolicy,
  candidate: CompiledPolicy
) {
  const byMembership = new Map(
    previous.programs.map((p) => [p.groupIds.join(','), p])
  );
  let changedMemberAddresses = 0;
  let changedPrecedenceMemberAddresses = 0;
  const examples: {
    memberClientId: number;
    destinationIpv4: string;
    previousGroupId: number | null;
    candidateGroupId: number | null;
    previousPrefix: string | null;
    candidatePrefix: string | null;
  }[] = [];
  for (const next of candidate.programs) {
    const before = byMembership.get(next.groupIds.join(','));
    if (!before) throw new PolicyValidationError('regional_review_unavailable');
    const boundaries = [
      ...new Set(
        [...before.cells, ...next.cells].flatMap((c) => [c.start, c.end])
      ),
    ].sort((a, b) => a - b);
    let i = 0,
      j = 0;
    for (let k = 0; k + 1 < boundaries.length; k++) {
      const start = boundaries[k]!,
        end = boundaries[k + 1]!;
      while (i < before.cells.length && before.cells[i]!.end <= start) i++;
      while (j < next.cells.length && next.cells[j]!.end <= start) j++;
      const older = before.cells[i],
        newer = next.cells[j];
      const old = older && older.start <= start ? older : undefined;
      const current = newer && newer.start <= start ? newer : undefined;
      const count = (end - start) * next.sources.length;
      if (old?.groupId !== current?.groupId) changedMemberAddresses += count;
      else if (
        old?.originalPrefix !== current?.originalPrefix ||
        JSON.stringify(old?.origins) !== JSON.stringify(current?.origins)
      )
        changedPrecedenceMemberAddresses += count;
      else continue;
      if (examples.length < 16)
        examples.push({
          memberClientId: next.sources[0]!.clientId,
          destinationIpv4: stringifyIp({ number: BigInt(start), version: 4 }),
          previousGroupId: old?.groupId ?? null,
          candidateGroupId: current?.groupId ?? null,
          previousPrefix: old?.originalPrefix ?? null,
          candidatePrefix: current?.originalPrefix ?? null,
        });
    }
  }
  return { changedMemberAddresses, changedPrecedenceMemberAddresses, examples };
}

/** Both inputs are canonical IPv4. Count each original provider prefix once. */
export function manualRegionalCoverage(
  manual: readonly string[],
  countries: readonly string[],
  snapshots: readonly RegionalSnapshot[]
) {
  const ranges = manual
    .map((cidr) => parseCidr(cidr))
    .sort((a, b) => Number(a.start - b.start));
  const merged: { start: bigint; end: bigint }[] = [];
  for (const range of ranges) {
    const last = merged.at(-1);
    if (!last || range.start > last.end + 1n)
      merged.push({ start: range.start, end: range.end });
    else if (range.end > last.end) last.end = range.end;
  }
  return snapshots
    .filter((snapshot) => countries.includes(snapshot.country))
    .map((snapshot) => {
      let covered = 0;
      let i = 0;
      // Stored provider originals are ordered by address during normalization.
      if (merged.length)
        for (const cidr of snapshot.prefixes) {
          const range = parseCidr(cidr);
          while (i < merged.length && merged[i]!.end < range.start) i++;
          const cover = merged[i];
          if (!cover) break;
          if (cover.start <= range.start && cover.end >= range.end) covered++;
        }
      return {
        country: snapshot.country,
        covered,
        total: snapshot.prefixes.length,
      };
    });
}
