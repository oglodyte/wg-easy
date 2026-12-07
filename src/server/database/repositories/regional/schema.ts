import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
} from 'drizzle-orm/sqlite-core';

import { routingGroup } from '../routingGroup/schema';
import { regionalCountries } from '../../../../shared/utils/regionalCountries';

export const regionalProvider = sqliteTable(
  'regional_provider',
  {
    id: text({ enum: ['ipdeny'] }).primaryKey(),
    notice: text().notNull(),
    nextRequestAt: integer('next_request_at').notNull().default(0),
    leaseId: text('lease_id'),
    leaseUntil: integer('lease_until').notNull().default(0),
    quotaDay: integer('quota_day').notNull().default(0),
    requestCount: integer('request_count').notNull().default(0),
  },
  (t) => [check('regional_provider_identity', sql`${t.id} = 'ipdeny'`)]
);

export const regionalSnapshot = sqliteTable(
  'regional_snapshot',
  {
    provider: text({ enum: ['ipdeny'] })
      .notNull()
      .default('ipdeny')
      .references(() => regionalProvider.id),
    country: text({ enum: regionalCountries }).notNull(),
    digest: text().notNull(),
    prefixes: text().notNull(),
    entryCount: integer('entry_count').notNull(),
    addressCount: integer('address_count').notNull(),
    createdAt: integer('created_at').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.country, t.digest] }),
    check(
      'regional_snapshot_identity',
      sql`${t.country} GLOB '[A-Z][A-Z]' AND length(${t.digest}) = 64 AND ${t.digest} NOT GLOB '*[^0-9a-f]*'`
    ),
    check(
      'regional_snapshot_budget',
      sql`length(CAST(${t.prefixes} AS BLOB)) BETWEEN 1 AND 524288 AND ${t.entryCount} BETWEEN 1 AND 10000 AND ${t.addressCount} BETWEEN 1 AND 64000000`
    ),
  ]
);

export const regionalFeed = sqliteTable(
  'regional_feed',
  {
    country: text({ enum: regionalCountries }).primaryKey(),
    desiredDigest: text('desired_digest'),
    candidateDigest: text('candidate_digest'),
    previousDigest: text('previous_digest'),
    etag: text(),
    lastModified: text('last_modified'),
    lastCheckedAt: integer('last_checked_at'),
    lastAttemptAt: integer('last_attempt_at'),
    nextCheckAt: integer('next_check_at').notNull().default(0),
    retryAfter: integer('retry_after').notNull().default(0),
    failures: integer().notNull().default(0),
    lastError: text('last_error'),
    rejection: text({ mode: 'json' }).$type<{
      at: number;
      code: string;
      digest: string | null;
    }>(),
    paused: integer({ mode: 'boolean' }).notNull().default(false),
  },
  (t) => [
    check('regional_feed_country', sql`${t.country} GLOB '[A-Z][A-Z]'`),
    ...[t.desiredDigest, t.candidateDigest, t.previousDigest].map((digest) =>
      foreignKey({
        columns: [t.country, digest],
        foreignColumns: [regionalSnapshot.country, regionalSnapshot.digest],
      }).onDelete('restrict')
    ),
  ]
);

export const routingGroupCountry = sqliteTable(
  'routing_group_country',
  {
    groupId: integer('group_id')
      .notNull()
      .references(() => routingGroup.id, { onDelete: 'cascade' }),
    country: text({ enum: regionalCountries })
      .notNull()
      .references(() => regionalFeed.country, { onDelete: 'restrict' }),
  },
  (t) => [
    primaryKey({ columns: [t.groupId, t.country] }),
    index('routing_group_country_idx').on(t.country),
  ]
);
