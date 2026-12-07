import { randomUUID } from 'node:crypto';

import { and, eq, sql } from 'drizzle-orm';

import { readProposedRoutingState } from '../runtime/policySnapshot';
import { bumpDesiredRevision } from '../runtime/service';
import { readRoutingPolicyStateInTransaction } from '../runtime/policyService';

import {
  regionalFeed,
  regionalProvider,
  regionalSnapshot,
  routingGroupCountry,
} from './schema';

import type { DBType } from '#db/sqlite';
import { PolicyValidationError } from '#server/routing/policyValidationError';
import {
  feedDayMs,
  regionalDifference,
  type NormalizedRegion,
  type fetchRegionalFeed,
} from '#server/routing/regionalFeed';
import { compareRegionalWinners } from '#server/utils/routingPolicyPreview';
import { normalizeRegionalSnapshot } from '#server/utils/regionalSnapshots';
import { validateProposedRoutingState } from '#server/utils/routingPolicyValidation';
import type { RegionalCountry } from '#shared/utils/regionalCountries';

type Tx = Parameters<Parameters<DBType['transaction']>[0]>[0];
type Catalog = typeof regionalFeed.$inferSelect;
type Download = Awaited<ReturnType<typeof fetchRegionalFeed>>;
type Lease = {
  id: string;
  country: RegionalCountry;
  scheduled: boolean;
  desiredDigest: string | null;
  candidateDigest: string | null;
  etag: string | null;
  lastModified: string | null;
};
const snapshotBytes = sql<number>`COALESCE(sum(length(CAST(${regionalSnapshot.prefixes} AS BLOB))), 0)`;
const maxRetentionBytes = 32 * 1024 * 1024;

function snapshotKey(country: RegionalCountry, digest: string) {
  return and(
    eq(regionalSnapshot.country, country),
    eq(regionalSnapshot.digest, digest)
  );
}
async function readSnapshot(tx: Tx, country: RegionalCountry, digest: string) {
  const row = await tx.query.regionalSnapshot.findFirst({
    where: snapshotKey(country, digest),
  });
  if (!row || !row.prefixes.endsWith('\n'))
    throw new PolicyValidationError('regional_snapshot_unavailable');
  const checked = normalizeRegionalSnapshot(
    country,
    row.prefixes.slice(0, -1).split('\n')
  );
  if (
    checked.digest !== digest ||
    checked.addresses !== row.addressCount ||
    checked.prefixes.length !== row.entryCount
  )
    throw new PolicyValidationError('invalid_regional_snapshot');
  return checked;
}
async function storeSnapshot(
  tx: Tx,
  country: RegionalCountry,
  version: NormalizedRegion,
  now: number
) {
  const existing = await tx.query.regionalSnapshot.findFirst({
    where: snapshotKey(country, version.digest),
    columns: { digest: true },
  });
  if (existing) return;
  const prefixes = version.prefixes.join('\n') + '\n';
  async function fits() {
    const [row] = await tx
      .select({ bytes: snapshotBytes })
      .from(regionalSnapshot);
    return (
      Number(row?.bytes ?? 0) + Buffer.byteLength(prefixes) <= maxRetentionBytes
    );
  }
  if (!(await fits())) {
    // Foreign keys and the journal deletion trigger enforce the same references
    // even if another writer tries to remove a protected snapshot directly.
    await tx.delete(regionalSnapshot).where(sql`
      NOT EXISTS (SELECT 1 FROM regional_feed f WHERE f.country = regional_snapshot.country
        AND regional_snapshot.digest IN (f.desired_digest, f.previous_digest, f.candidate_digest))
      AND NOT EXISTS (SELECT 1 FROM routing_policy_runtime_table p, json_each(p.applied, '$.plan.regionalVersions') v
        WHERE v.value ->> '$.country' = regional_snapshot.country AND v.value ->> '$.digest' = regional_snapshot.digest)
      AND NOT EXISTS (SELECT 1 FROM routing_policy_runtime_table p, json_each(p.pending, '$.plan.regionalVersions') v
        WHERE v.value ->> '$.country' = regional_snapshot.country AND v.value ->> '$.digest' = regional_snapshot.digest)`);
    if (!(await fits()))
      throw new PolicyValidationError('regional_retention_exhausted');
  }
  await tx.insert(regionalSnapshot).values({
    country,
    digest: version.digest,
    prefixes,
    addressCount: version.addresses,
    entryCount: version.prefixes.length,
    createdAt: now,
  });
}
async function referenced(tx: Tx, country: RegionalCountry) {
  return !!(await tx.query.routingGroupCountry.findFirst({
    where: eq(routingGroupCountry.country, country),
    columns: { groupId: true },
  }));
}
async function prove(
  tx: Tx,
  country: RegionalCountry,
  version: NormalizedRegion,
  review = false
) {
  const { version: policyVersion, snapshot } =
    await readProposedRoutingState(tx);
  const next = {
    ...snapshot,
    regionalSnapshots: [
      ...(snapshot.regionalSnapshots ?? []).filter(
        (s) => s.country !== country
      ),
      version,
    ],
  };
  const candidate = validateProposedRoutingState(policyVersion, next);
  if (review && candidate) {
    const previous = validateProposedRoutingState(policyVersion, snapshot);
    if (previous) return compareRegionalWinners(previous, candidate);
  }
  return null;
}
async function selectVersion(tx: Tx, feed: Catalog, digest: string) {
  await tx
    .update(regionalFeed)
    .set({
      desiredDigest: digest,
      previousDigest: feed.desiredDigest,
      candidateDigest: null,
      lastError: null,
    })
    .where(eq(regionalFeed.country, feed.country));
  // This validates the entire final generation inside the same DB transaction.
  return bumpDesiredRevision(tx, []);
}
function nextDaily(now: number) {
  return now + feedDayMs + Math.floor(Math.random() * 3_600_000);
}

export class RegionalStore {
  constructor(private readonly db: DBType) {}
  async referencedCountries() {
    const rows = await this.db
      .selectDistinct({ country: routingGroupCountry.country })
      .from(routingGroupCountry)
      .orderBy(routingGroupCountry.country);
    return rows.map((row) => row.country);
  }
  async claim(country: RegionalCountry, scheduled: boolean, now: number) {
    return this.db.transaction(async (tx) => {
      const feed = await tx.query.regionalFeed.findFirst({
        where: eq(regionalFeed.country, country),
      });
      if (!feed || !(await referenced(tx, country)))
        return { state: 'unreferenced' as const };
      if (scheduled && (feed.paused || feed.nextCheckAt > now))
        return { state: 'not_due' as const };
      if (feed.retryAfter > now) return { state: 'backoff' as const };
      const provider = await tx.query.regionalProvider.findFirst({
        where: eq(regionalProvider.id, 'ipdeny'),
      });
      if (!provider)
        throw new PolicyValidationError('regional_provider_unavailable');
      if (provider.leaseUntil > now) return { state: 'busy' as const };
      const day = Math.floor(now / feedDayMs);
      const count = provider.quotaDay === day ? provider.requestCount : 0;
      if (count >= 5000) return { state: 'quota' as const };
      if (provider.nextRequestAt > now)
        return {
          state: 'spacing' as const,
          waitMs: provider.nextRequestAt - now,
        };
      const id = randomUUID();
      await tx
        .update(regionalProvider)
        .set({
          leaseId: id,
          leaseUntil: now + 60_000,
          nextRequestAt: now + 1000,
          quotaDay: day,
          requestCount: count + 1,
        })
        .where(eq(regionalProvider.id, 'ipdeny'));
      await tx
        .update(regionalFeed)
        .set({ lastAttemptAt: now })
        .where(eq(regionalFeed.country, country));
      return {
        state: 'claimed' as const,
        lease: {
          id,
          country,
          scheduled,
          desiredDigest: feed.desiredDigest,
          candidateDigest: feed.candidateDigest,
          etag: feed.etag,
          lastModified: feed.lastModified,
        },
        etag: feed.etag,
        lastModified: feed.lastModified,
      };
    });
  }
  async receive(lease: Lease, download: Download, now: number) {
    return this.db.transaction(async (tx) => {
      const provider = await tx.query.regionalProvider.findFirst({
        where: eq(regionalProvider.id, 'ipdeny'),
      });
      if (provider?.leaseId !== lease.id)
        return { state: 'superseded' as const };
      await tx
        .update(regionalProvider)
        .set({ leaseId: null, leaseUntil: 0 })
        .where(eq(regionalProvider.id, 'ipdeny'));
      const country = lease.country;
      const feed = await tx.query.regionalFeed.findFirst({
        where: eq(regionalFeed.country, country),
      });
      if (
        !feed ||
        feed.desiredDigest !== lease.desiredDigest ||
        feed.candidateDigest !== lease.candidateDigest ||
        feed.etag !== lease.etag ||
        feed.lastModified !== lease.lastModified ||
        (lease.scheduled && feed.paused) ||
        !(await referenced(tx, country))
      )
        return { state: 'superseded' as const };
      const metadata = {
        lastCheckedAt: now,
        nextCheckAt: nextDaily(now),
        failures: 0,
        retryAfter: 0,
        lastError: null,
      };
      if (download.unchanged) {
        if (!feed.desiredDigest && !feed.candidateDigest)
          throw new PolicyValidationError('invalid_regional_snapshot');
        await tx
          .update(regionalFeed)
          .set(metadata)
          .where(eq(regionalFeed.country, country));
        return { state: 'unchanged' as const };
      }
      const snapshot = download.snapshot;
      if (snapshot.country !== country)
        throw new PolicyValidationError('invalid_regional_snapshot');
      await tx
        .update(regionalFeed)
        .set({
          ...metadata,
          etag: download.etag,
          lastModified: download.lastModified,
        })
        .where(eq(regionalFeed.country, country));
      if (snapshot.digest === feed.desiredDigest) {
        await tx
          .update(regionalFeed)
          .set({ candidateDigest: null })
          .where(eq(regionalFeed.country, country));
        return { state: 'unchanged' as const };
      }
      await storeSnapshot(tx, country, snapshot, now);
      if (feed.desiredDigest) {
        await prove(tx, country, snapshot);
        // Calibration has one historical release fixture per country. Hold
        // every changed original list for review, including boundary-only changes.
        await tx
          .update(regionalFeed)
          .set({ candidateDigest: snapshot.digest })
          .where(eq(regionalFeed.country, country));
        return { state: 'review' as const };
      }
      return {
        state: 'selected' as const,
        revision: await selectVersion(tx, feed, snapshot.digest),
      };
    });
  }
  async fail(
    lease: Lease,
    error: unknown,
    now: number,
    digest: string | null = null
  ) {
    const code =
      error instanceof PolicyValidationError
        ? error.code
        : 'regional_provider_unavailable';
    return this.db.transaction(async (tx) => {
      const provider = await tx.query.regionalProvider.findFirst({
        where: eq(regionalProvider.id, 'ipdeny'),
      });
      if (provider?.leaseId !== lease.id)
        return { state: 'superseded' as const };
      await tx
        .update(regionalProvider)
        .set({ leaseId: null, leaseUntil: 0 })
        .where(eq(regionalProvider.id, 'ipdeny'));
      const feed = await tx.query.regionalFeed.findFirst({
        where: eq(regionalFeed.country, lease.country),
      });
      if (!feed || feed.desiredDigest !== lease.desiredDigest)
        return { state: 'superseded' as const };
      const failures = Math.min(feed.failures + 1, 16);
      await tx
        .update(regionalFeed)
        .set({
          failures,
          lastError: code,
          rejection: { at: now, code, digest },
          retryAfter: now + Math.min(feedDayMs, 60_000 * 2 ** (failures - 1)),
        })
        .where(eq(regionalFeed.country, lease.country));
      return { state: 'rejected' as const, code };
    });
  }
  async pause(country: RegionalCountry, paused: boolean) {
    await this.db
      .update(regionalFeed)
      .set({ paused })
      .where(eq(regionalFeed.country, country));
  }
  async reapply(
    country: RegionalCountry,
    action: 'approve' | 'rollback',
    digest: string
  ) {
    return this.db.transaction(async (tx) => {
      const feed = await tx.query.regionalFeed.findFirst({
        where: eq(regionalFeed.country, country),
      });
      if (
        !feed ||
        !(await referenced(tx, country)) ||
        digest !==
          (action === 'approve' ? feed.candidateDigest : feed.previousDigest)
      )
        throw new PolicyValidationError('regional_version_changed');
      await readSnapshot(tx, country, digest);
      const revision = await selectVersion(tx, feed, digest);
      await tx
        .update(regionalFeed)
        .set({ etag: null, lastModified: null, retryAfter: 0, failures: 0 })
        .where(eq(regionalFeed.country, country));
      return revision;
    });
  }
  async review(country: RegionalCountry, digest: string) {
    return this.db.transaction(async (tx) => {
      const feed = await tx.query.regionalFeed.findFirst({
        where: eq(regionalFeed.country, country),
      });
      if (!feed?.desiredDigest || feed.candidateDigest !== digest)
        throw new PolicyValidationError('regional_version_changed');
      const previous = await readSnapshot(tx, country, feed.desiredDigest);
      const candidate = await readSnapshot(tx, country, digest);
      const impact = await prove(tx, country, candidate, true);
      return {
        country,
        currentDigest: feed.desiredDigest,
        candidateDigest: digest,
        change: regionalDifference(previous, candidate),
        impact,
      };
    });
  }
  async status(now = Date.now()) {
    return this.db.transaction(async (tx) => {
      const [feeds, links, policy] = await Promise.all([
        tx.query.regionalFeed.findMany({
          orderBy: (f, { asc }) => asc(f.country),
        }),
        tx.query.routingGroupCountry.findMany(),
        readRoutingPolicyStateInTransaction(tx),
      ]);
      return Promise.all(
        feeds.map(async (feed) => {
          const country = feed.country;
          const applied =
            policy.applied?.plan.regionalVersions?.find(
              (v) => v.country === country
            )?.digest ?? null;
          const active = applied
            ? await tx.query.regionalSnapshot.findFirst({
                where: snapshotKey(country, applied),
                columns: { createdAt: true },
              })
            : null;
          const diff =
            feed.desiredDigest && feed.candidateDigest
              ? regionalDifference(
                  await readSnapshot(tx, country, feed.desiredDigest),
                  await readSnapshot(tx, country, feed.candidateDigest)
                )
              : null;
          return {
            provider: 'ipdeny' as const,
            country,
            desiredDigest: feed.desiredDigest,
            lastVerifiedDigest: applied,
            activeSnapshotCreatedAt: active?.createdAt ?? null,
            pendingAppliedDigest:
              policy.pending?.plan.regionalVersions?.find(
                (v) => v.country === country
              )?.digest ?? null,
            candidateDigest: feed.candidateDigest,
            previousDigest: feed.previousDigest,
            change: diff,
            paused: feed.paused,
            lastCheckedAt: feed.lastCheckedAt,
            lastAttemptAt: feed.lastAttemptAt,
            nextCheckAt: feed.nextCheckAt,
            retryAfter: feed.retryAfter,
            lastError: feed.lastError,
            failures: feed.failures,
            rejection: feed.rejection,
            stale: feed.lastCheckedAt === null || now > feed.nextCheckAt,
            groupIds: links
              .filter((l) => l.country === country)
              .map((l) => l.groupId),
            runtimeStatus: policy.runtime.status,
            runtimeError: policy.runtime.lastError,
          };
        })
      );
    });
  }
}
