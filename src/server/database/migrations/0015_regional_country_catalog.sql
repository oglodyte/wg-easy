PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_regional_feed` (
	`country` text PRIMARY KEY NOT NULL,
	`desired_digest` text,
	`candidate_digest` text,
	`previous_digest` text,
	`etag` text,
	`last_modified` text,
	`last_checked_at` integer,
	`last_attempt_at` integer,
	`next_check_at` integer DEFAULT 0 NOT NULL,
	`retry_after` integer DEFAULT 0 NOT NULL,
	`failures` integer DEFAULT 0 NOT NULL,
	`last_error` text,
	`rejection` text,
	`paused` integer DEFAULT false NOT NULL,
	FOREIGN KEY (`country`,`desired_digest`) REFERENCES `regional_snapshot`(`country`,`digest`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`country`,`candidate_digest`) REFERENCES `regional_snapshot`(`country`,`digest`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`country`,`previous_digest`) REFERENCES `regional_snapshot`(`country`,`digest`) ON UPDATE no action ON DELETE restrict,
	CONSTRAINT "regional_feed_country" CHECK("__new_regional_feed"."country" GLOB '[A-Z][A-Z]')
);
--> statement-breakpoint
INSERT INTO `__new_regional_feed`("country", "desired_digest", "candidate_digest", "previous_digest", "etag", "last_modified", "last_checked_at", "last_attempt_at", "next_check_at", "retry_after", "failures", "last_error", "rejection", "paused") SELECT "country", "desired_digest", "candidate_digest", "previous_digest", "etag", "last_modified", "last_checked_at", "last_attempt_at", "next_check_at", "retry_after", "failures", "last_error", "rejection", "paused" FROM `regional_feed`;--> statement-breakpoint
DROP TABLE `regional_feed`;--> statement-breakpoint
ALTER TABLE `__new_regional_feed` RENAME TO `regional_feed`;--> statement-breakpoint
CREATE TABLE `__new_regional_snapshot` (
	`provider` text DEFAULT 'ipdeny' NOT NULL,
	`country` text NOT NULL,
	`digest` text NOT NULL,
	`prefixes` text NOT NULL,
	`entry_count` integer NOT NULL,
	`address_count` integer NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`country`, `digest`),
	FOREIGN KEY (`provider`) REFERENCES `regional_provider`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "regional_snapshot_identity" CHECK("__new_regional_snapshot"."country" GLOB '[A-Z][A-Z]' AND length("__new_regional_snapshot"."digest") = 64 AND "__new_regional_snapshot"."digest" NOT GLOB '*[^0-9a-f]*'),
	CONSTRAINT "regional_snapshot_budget" CHECK(length(CAST("__new_regional_snapshot"."prefixes" AS BLOB)) BETWEEN 1 AND 524288 AND "__new_regional_snapshot"."entry_count" BETWEEN 1 AND 10000 AND "__new_regional_snapshot"."address_count" BETWEEN 1 AND 64000000)
);
--> statement-breakpoint
INSERT INTO `__new_regional_snapshot`("provider", "country", "digest", "prefixes", "entry_count", "address_count", "created_at") SELECT "provider", "country", "digest", "prefixes", "entry_count", "address_count", "created_at" FROM `regional_snapshot`;--> statement-breakpoint
DROP TABLE `regional_snapshot`;--> statement-breakpoint
ALTER TABLE `__new_regional_snapshot` RENAME TO `regional_snapshot`;
--> statement-breakpoint
CREATE TRIGGER regional_snapshot_immutable BEFORE UPDATE ON regional_snapshot
BEGIN SELECT RAISE(ABORT, 'regional_snapshot_immutable'); END;
--> statement-breakpoint
CREATE TRIGGER regional_snapshot_retained BEFORE DELETE ON regional_snapshot
WHEN EXISTS (
  SELECT 1 FROM routing_policy_runtime_table r, json_each(r.applied, '$.plan.regionalVersions') v
  WHERE json_extract(v.value, '$.country') = OLD.country AND json_extract(v.value, '$.digest') = OLD.digest
  UNION ALL
  SELECT 1 FROM routing_policy_runtime_table r, json_each(r.pending, '$.plan.regionalVersions') v
  WHERE json_extract(v.value, '$.country') = OLD.country AND json_extract(v.value, '$.digest') = OLD.digest
)
BEGIN SELECT RAISE(ABORT, 'regional_snapshot_retained'); END;

--> statement-breakpoint
PRAGMA foreign_keys=ON;
