import { createHash } from 'node:crypto';
import path from 'node:path';

import { eq } from 'drizzle-orm';
import { afterEach, expect, test, vi } from 'vitest';

import { policyDatabase } from '../helpers/policyDatabase';

import type { RegionalCountry } from '#shared/utils/regionalCountries';
import { createNodeSqliteDatabase } from '#db/nodeSqlite';
import { RegionalStore } from '#db/repositories/regional/service';
import * as schema from '#db/schema';
import {
  fetchRegionalFeed,
  regionalDifference,
} from '#server/routing/regionalFeed';
import { RegionalRefreshQueue } from '#server/routing/regionalRefreshQueue';
import { manualRegionalCoverage } from '#server/utils/routingPolicyPreview';
import { normalizeRegionalSnapshot } from '#server/utils/regionalSnapshots';

vi.mock('#server/utils/config', () => ({
  WG_ENV: { WG_EXECUTABLE: 'awg', PORT: 51821 },
}));
const fixtures: Awaited<ReturnType<typeof policyDatabase>>[] = [];
afterEach(async () => {
  for (const f of fixtures.splice(0)) await f.close();
});
const previous = ['8.8.8.0/24'],
  changed = ['8.8.8.0/25', '8.8.8.128/25'];
function download(prefixes: string[]) {
  return {
    unchanged: false as const,
    snapshot: normalizeRegionalSnapshot('RU', prefixes),
    etag: '"test"',
    lastModified: null,
  };
}
async function setup() {
  const f = await policyDatabase();
  fixtures.push(f);
  const member = await f.createClient('member'),
    exit = await f.createClient('exit');
  const input = {
    name: 'region',
    enabled: false,
    destinationCountries: ['RU' as const],
    routedIpv4Prefixes: [],
    natEnabled: true,
    allExitsDownPolicy: 'block' as const,
    memberClientIds: [member.id],
    exits: [{ clientId: exit.id, enabled: true, priority: 0 }],
  };
  const { group } = await f.groups.createAggregate(input);
  const store = new RegionalStore(f.db);
  let time = 1800000000000;
  const read = vi.fn(async () => download(previous));
  const reconcile = vi.fn(async () => {});
  const queue = new RegionalRefreshQueue(store, reconcile, read, () => time);
  return {
    ...f,
    input,
    id: group.id,
    storeService: store,
    queue,
    read,
    reconcile,
    clock: () => time,
    advance: () => (time += 2000),
  };
}

test('fixed HTTPS feed, conditional read, exact boundaries and decompressed size cap', async () => {
  const request = vi.fn(
    async () => new Response('8.8.8.0/24\r\n', { headers: { ETag: '"test"' } })
  );
  const first = await fetchRegionalFeed(
    'RU',
    { etag: null, lastModified: null },
    request
  );
  expect(request.mock.calls[0]).toMatchObject([
    'https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone',
    { redirect: 'error' },
  ]);
  expect(first.unchanged).toBe(false);
  await expect(
    fetchRegionalFeed(
      'AX',
      { etag: '"test"', lastModified: null },
      async () => new Response(null, { status: 304 })
    )
  ).resolves.toEqual({ unchanged: true });
  for (const text of [
    '',
    '10.0.0.0/24\n',
    '8.8.8.1/24\n',
    '0.0.0.0/0\n',
    '8.8.8.0/24\n\n',
    'x'.repeat(524289),
  ])
    await expect(
      fetchRegionalFeed(
        'RU',
        { etag: null, lastModified: null },
        async () => new Response(text)
      )
    ).rejects.toThrow();
  expect(
    regionalDifference(download(previous).snapshot, download(changed).snapshot)
  ).toEqual({
    addedEntries: 2,
    removedEntries: 1,
    addedAddresses: 0,
    removedAddresses: 0,
  });
});

test('bootstrap, coalescing, boundary-only review, stale draft, rollback and offline reopen', async () => {
  const f = await setup();
  expect(await f.queue.refresh('AX')).toEqual({ state: 'unreferenced' });
  expect(f.read).not.toHaveBeenCalled();
  await expect(
    f.groups.updateAggregate(f.id, { ...f.input, enabled: true })
  ).rejects.toThrow('regional_snapshot_unavailable');
  const [a, b] = await Promise.all([
    f.queue.refresh('RU'),
    f.queue.refresh('RU'),
  ]);
  expect(a).toEqual(b);
  expect(a.state).toBe('selected');
  expect(f.read).toHaveBeenCalledTimes(1);
  const active = await f.groups.updateAggregate(f.id, {
    ...f.input,
    enabled: true,
  });
  const preview = await f.groups.previewAggregate({
    groupId: f.id,
    group: { ...f.input, enabled: true },
  });
  expect(preview.snapshotVersions).toEqual([
    { country: 'RU', digest: download(previous).snapshot.digest },
  ]);
  f.advance();
  expect((await f.queue.refresh('RU')).state).toBe('unchanged');
  expect((await f.groups.getStatus()).desiredRevision).toBe(active.revision);
  f.advance();
  f.read.mockResolvedValue(download(changed));
  expect((await f.queue.refresh('RU')).state).toBe('review');
  const replacement = download(changed).snapshot.digest;
  const review = await f.storeService.review('RU', replacement);
  expect(review.change.addedAddresses).toBe(0);
  expect(review.impact?.changedPrecedenceMemberAddresses).toBe(256);
  expect((await f.groups.getStatus()).desiredRevision).toBe(active.revision);
  const revision = await f.storeService.reapply('RU', 'approve', replacement);
  expect(revision).toBeGreaterThan(active.revision);
  await expect(
    f.groups.updateAggregate(
      f.id,
      { ...f.input, enabled: true },
      { expectedDesiredFingerprint: preview.desiredFingerprint! }
    )
  ).rejects.toThrow('preview');
  const old = download(previous).snapshot.digest;
  await f.storeService.reapply('RU', 'rollback', old);
  const reopened = createNodeSqliteDatabase(
    path.join(f.root, 'test.db'),
    schema
  );
  try {
    const [feed] = (
      await new RegionalStore(reopened.db).status(f.clock() + 3 * 86400000)
    ).filter((v) => v.country === 'RU');
    expect(feed).toMatchObject({
      desiredDigest: old,
      previousDigest: replacement,
      stale: true,
      candidateDigest: null,
      lastVerifiedDigest: null,
    });
    expect(
      (await reopened.raw.execute('PRAGMA foreign_key_check')).rows
    ).toEqual([]);
  } finally {
    await reopened.close();
  }
  expect(f.reconcile).toHaveBeenCalledTimes(1);
});

test('rejects a conflicting candidate without changing revisions or unrelated groups; persists backoff and pause', async () => {
  const f = await setup();
  await f.queue.refresh('RU');
  await f.groups.updateAggregate(f.id, { ...f.input, enabled: true });
  const second = await f.createClient('other-exit');
  const { group } = await f.groups.createAggregate({
    ...f.input,
    name: 'manual',
    enabled: true,
    destinationCountries: [],
    routedIpv4Prefixes: ['9.9.9.0/24'],
    exits: [{ clientId: second.id, enabled: true, priority: 0 }],
  });
  const before = await f.groups.getStatus();
  f.advance();
  f.read.mockResolvedValue(download(['9.9.9.0/24']));
  expect((await f.queue.refresh('RU')).state).toBe('rejected');
  expect((await f.groups.getStatus()).desiredRevision).toBe(
    before.desiredRevision
  );
  expect((await f.groups.get(group.id)).routedIpv4Prefixes).toEqual([
    '9.9.9.0/24',
  ]);
  expect(
    (await f.storeService.status()).find((r) => r.country === 'RU')
  ).toMatchObject({
    desiredDigest: download(previous).snapshot.digest,
    candidateDigest: null,
    failures: 1,
  });
  expect((await f.queue.refresh('RU')).state).toBe('backoff');
  await f.storeService.pause('RU', true);
  expect(
    (await new RegionalStore(f.db).claim('RU', true, f.clock() + 3 * 86400000))
      .state
  ).toBe('not_due');
  await expect(
    f.db.update(schema.regionalSnapshot).set({ prefixes: 'changed' })
  ).rejects.toThrow();
  await expect(f.db.delete(schema.regionalSnapshot)).rejects.toThrow();
  const notice = await f.db.query.regionalProvider.findFirst();
  expect(createHash('sha256').update(notice!.notice).digest('hex')).toBe(
    'd15546e0bb48ed5f410db0122e3f205120d09f0cbe4d43c84b3a0437709a5ef2'
  );
});

test('superseded requests cannot publish after unreferencing a feed or after lease recovery', async () => {
  const f = await setup();
  const first = await f.storeService.claim('RU', false, f.clock());
  if (first.state !== 'claimed') throw new Error('fixture claim failed');
  expect(
    (await f.storeService.claim('RU', false, f.clock() + 1000)).state
  ).toBe('busy');
  const second = await f.storeService.claim('RU', false, f.clock() + 60001);
  if (second.state !== 'claimed') throw new Error('lease recovery failed');
  expect(
    (
      await f.storeService.receive(
        first.lease,
        download(previous),
        f.clock() + 60002
      )
    ).state
  ).toBe('superseded');
  await f.groups.delete(f.id);
  expect(
    (
      await f.storeService.receive(
        second.lease,
        download(previous),
        f.clock() + 60003
      )
    ).state
  ).toBe('superseded');
  expect(await f.db.query.regionalSnapshot.findMany()).toHaveLength(0);
  expect(
    (
      await f.db.query.regionalProvider.findFirst({
        where: eq(schema.regionalProvider.id, 'ipdeny'),
      })
    )?.leaseId
  ).toBeNull();
});

test('enforces a persisted provider-wide quota, minimum spacing and conditional revalidation', async () => {
  const f = await setup();
  await f.queue.refresh('RU');
  const before = await f.groups.getStatus();
  expect((await f.storeService.claim('RU', false, f.clock())).state).toBe(
    'spacing'
  );
  f.advance();
  const claim = await f.storeService.claim('RU', false, f.clock());
  if (claim.state !== 'claimed') throw new Error('fixture claim failed');
  expect(claim.etag).toBe('"test"');
  expect(
    (await f.storeService.receive(claim.lease, { unchanged: true }, f.clock()))
      .state
  ).toBe('unchanged');
  expect((await f.groups.getStatus()).desiredRevision).toBe(
    before.desiredRevision
  );
  await f.db
    .update(schema.regionalProvider)
    .set({ requestCount: 5000, quotaDay: Math.floor(f.clock() / 86400000) });
  f.advance();
  expect(
    (await new RegionalStore(f.db).claim('RU', false, f.clock())).state
  ).toBe('quota');
});

test('manual overlap reports the union of entered includes against selected original country prefixes', () => {
  const first = normalizeRegionalSnapshot('RU', ['8.8.8.0/24', '9.9.9.0/24']);
  const second = normalizeRegionalSnapshot('AX', ['11.0.0.0/24']);
  expect(
    manualRegionalCoverage(
      ['8.8.8.0/25', '8.8.8.128/25', '9.9.9.0/25'],
      ['RU'],
      [first, second]
    )
  ).toEqual([{ country: 'RU', covered: 1, total: 2 }]);
  expect(
    manualRegionalCoverage(['0.0.0.0/0'], ['AX', 'RU'], [first, second])
  ).toEqual([
    { country: 'RU', covered: 2, total: 2 },
    { country: 'AX', covered: 1, total: 1 },
  ]);
});

test('previews, saves, bootstraps and activates three countries, and only schedules referenced feeds', async () => {
  const f = await setup();
  const entries = { AX: '9.9.9.0/24', FR: '1.1.1.0/24', RU: previous[0]! };
  const countries = ['RU', 'FR', 'AX'] satisfies RegionalCountry[];
  const group = { ...f.input, destinationCountries: countries };
  await f.groups.previewAggregate({ groupId: f.id, group });
  expect(await f.storeService.referencedCountries()).toEqual(['RU']);
  await f.groups.updateAggregate(f.id, group);
  expect(await f.storeService.referencedCountries()).toEqual([
    'AX',
    'FR',
    'RU',
  ]);
  for (const country of countries) {
    f.advance();
    f.read.mockResolvedValue({
      ...download(previous),
      snapshot: normalizeRegionalSnapshot(country, [entries[country]]),
    });
    expect((await f.queue.refresh(country)).state).toBe('selected');
  }
  await f.groups.updateAggregate(f.id, { ...group, enabled: true });
  const saved = await f.groups.previewAggregate({
    groupId: f.id,
    group: { ...group, enabled: true },
  });
  expect(saved.snapshotVersions.map((s) => s.country)).toEqual([
    'AX',
    'FR',
    'RU',
  ]);
  await f.groups.updateAggregate(f.id, {
    ...group,
    enabled: true,
    destinationCountries: ['RU'],
  });
  expect(await f.storeService.referencedCountries()).toEqual(['RU']);
  expect(await f.queue.refresh('FR')).toEqual({ state: 'unreferenced' });
});
