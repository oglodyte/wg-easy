import { and, eq } from 'drizzle-orm';

import { regionalSnapshot } from '#db/repositories/regional/schema';
import type { RegionalCountry } from '#shared/utils/regionalCountries';
import type { DBType } from '#db/sqlite';
import { wgInterface } from '#db/repositories/interface/schema';
import type { PolicySnapshot } from '#shared/types/routingPolicy';

/** Call inside the caller's transaction so validation sees the final generation. */
export async function readProposedRoutingState(
  db: Pick<DBType, 'query'>,
  previewCountries: readonly RegionalCountry[] = []
) {
  const [general, interfaces, clients, groups, members, exits, countries] =
    await Promise.all([
      db.query.general
        .findFirst({ columns: { routingPolicyVersion: true } })
        .execute(),
      db.query.wgInterface
        .findMany({
          columns: { name: true, ipv4Cidr: true, publicKey: true },
          where: eq(wgInterface.pendingDelete, false),
        })
        .execute(),
      db.query.client
        .findMany({
          columns: {
            id: true,
            name: true,
            interfaceId: true,
            publicKey: true,
            ipv4Address: true,
            ipv6Address: true,
            enabled: true,
            serverAllowedIps: true,
          },
        })
        .execute(),
      db.query.routingGroup.findMany().execute(),
      db.query.routingGroupMember.findMany().execute(),
      db.query.routingGroupExit.findMany().execute(),
      db.query.routingGroupCountry.findMany().execute(),
    ]);
  if (!general) throw new Error('General Config not found');
  const memberships = new Map<number, number[]>(),
    candidates = new Map<
      number,
      PolicySnapshot['groups'][number]['exits'][number][]
    >();
  for (const member of members) {
    const list = memberships.get(member.groupId) ?? [];
    list.push(member.clientId);
    memberships.set(member.groupId, list);
  }
  for (const exit of exits) {
    const list = candidates.get(exit.groupId) ?? [];
    list.push({
      clientId: exit.clientId,
      enabled: exit.enabled,
      priority: exit.priority,
    });
    candidates.set(exit.groupId, list);
  }
  const byGroup = new Map<number, RegionalCountry[]>();
  for (const row of countries) {
    const codes = byGroup.get(row.groupId) ?? [];
    codes.push(row.country);
    byGroup.set(row.groupId, codes);
  }
  const referenced = [
    ...new Set([...countries.map((c) => c.country), ...previewCountries]),
  ].sort();
  const regionalSnapshots = [];
  for (const country of referenced) {
    const feed = await db.query.regionalFeed.findFirst({
      where: (f, { eq }) => eq(f.country, country),
      columns: { desiredDigest: true },
    });
    // Preview can include a country that has never been saved by any group.
    if (!feed?.desiredDigest) continue;
    const row = await db.query.regionalSnapshot.findFirst({
      columns: { prefixes: true },
      where: and(
        eq(regionalSnapshot.country, country),
        eq(regionalSnapshot.digest, feed.desiredDigest)
      ),
    });
    if (!row || !row.prefixes.endsWith('\n'))
      throw new Error('Referenced regional snapshot unavailable');
    regionalSnapshots.push({
      country,
      digest: feed.desiredDigest,
      prefixes: row.prefixes.slice(0, -1).split('\n'),
    });
  }
  const snapshot: PolicySnapshot = {
    ...(regionalSnapshots.length ? { regionalSnapshots } : {}),
    interfaces: interfaces.map((i) => ({
      interfaceId: i.name,
      ipv4Cidr: i.ipv4Cidr,
      publicKey: i.publicKey,
    })),
    clients,
    groups: groups.map((g) => ({
      id: g.id,
      name: g.name,
      enabled: g.enabled,
      routingSlot: g.routingSlot,
      natEnabled: g.natEnabled,
      allExitsDownPolicy: g.allExitsDownPolicy,
      routedIpv4Prefixes: g.routedIpv4Prefixes,
      excludedIpv4Prefixes: g.excludedIpv4Prefixes,
      ...(byGroup.has(g.id)
        ? { destinationCountries: byGroup.get(g.id)!.sort() }
        : {}),
      memberClientIds: (memberships.get(g.id) ?? []).sort((a, b) => a - b),
      exits: (candidates.get(g.id) ?? []).sort(
        (a, b) => a.priority - b.priority || a.clientId - b.clientId
      ),
    })),
  };
  return { version: general.routingPolicyVersion, snapshot };
}
