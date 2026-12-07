CREATE TABLE `regional_feed` (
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
	CONSTRAINT "regional_feed_country" CHECK("regional_feed"."country" IN ('RU','AX'))
);
--> statement-breakpoint
CREATE TABLE `regional_provider` (
	`id` text PRIMARY KEY NOT NULL,
	`notice` text NOT NULL,
	`next_request_at` integer DEFAULT 0 NOT NULL,
	`lease_id` text,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`quota_day` integer DEFAULT 0 NOT NULL,
	`request_count` integer DEFAULT 0 NOT NULL,
	CONSTRAINT "regional_provider_identity" CHECK("regional_provider"."id" = 'ipdeny')
);
--> statement-breakpoint
CREATE TABLE `regional_snapshot` (
	`provider` text DEFAULT 'ipdeny' NOT NULL,
	`country` text NOT NULL,
	`digest` text NOT NULL,
	`prefixes` text NOT NULL,
	`entry_count` integer NOT NULL,
	`address_count` integer NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`country`, `digest`),
	FOREIGN KEY (`provider`) REFERENCES `regional_provider`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "regional_snapshot_identity" CHECK("regional_snapshot"."country" IN ('RU','AX') AND length("regional_snapshot"."digest") = 64 AND "regional_snapshot"."digest" NOT GLOB '*[^0-9a-f]*'),
	CONSTRAINT "regional_snapshot_budget" CHECK(length(CAST("regional_snapshot"."prefixes" AS BLOB)) BETWEEN 1 AND 524288 AND "regional_snapshot"."entry_count" BETWEEN 1 AND 10000 AND "regional_snapshot"."address_count" BETWEEN 1 AND 64000000)
);
--> statement-breakpoint
CREATE TABLE `routing_group_country` (
	`group_id` integer NOT NULL,
	`country` text NOT NULL,
	PRIMARY KEY(`group_id`, `country`),
	FOREIGN KEY (`group_id`) REFERENCES `routing_groups_table`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`country`) REFERENCES `regional_feed`(`country`) ON UPDATE no action ON DELETE restrict
);
--> statement-breakpoint
CREATE INDEX `routing_group_country_idx` ON `routing_group_country` (`country`);
--> statement-breakpoint
INSERT INTO regional_provider (id, notice) VALUES ('ipdeny',
'IPDENY.COM COPYRIGHT NOTICE' || char(10) ||
'' || char(10) ||
'Copyright (C) 2005-2014 by IPDeny.com project. All Rights Reserved.' || char(10) ||
'' || char(10) ||
'By using our site, you agree to our Terms of Service (TOS) and ' || char(10) ||
'Fair Usage Limits Policy.' || char(10) ||
'' || char(10) ||
'If using IPDeny.com IP zone files, please feel free to use the ' || char(10) ||
'following statements to link back to IPDENY.COM: ' || char(10) ||
'"Powered by IPDENY.COM IP database." or "Some parts of this web ' || char(10) ||
'site are powered by IPDENY.COM" hyperlinking IPDENY.COM to our ' || char(10) ||
'web site http://www.ipdeny.com ' || char(10) ||
'' || char(10) ||
'More details available at our link back page.' || char(10) ||
'' || char(10) ||
'PROPRIETARY RIGHTS TO CONTENT' || char(10) ||
'' || char(10) ||
'IPDENY.COM web site content, including but not limited to text, ' || char(10) ||
'photographs, video, graphics, software, music, sound, or other' || char(10) ||
'material contained on IPDENY.COM web site is protected under' || char(10) ||
'the laws of copyright, trademark, patent, unfair competition' || char(10) ||
'or other applicable laws. IPDENY.COM web site users may NOT' || char(10) ||
'reproduce, distribute, or create derivative works from this' || char(10) ||
'Content without the express written authorization to do so' || char(10) ||
'by IPDENY.COM' || char(10) ||
'' || char(10) ||
'YOU MAY NOW RE-DISTRIBUTE OUR IP ZONE FILES. BUT YOU SHOULD KEEP' || char(10) ||
'THIS COPYRIGHT.TXT FILE INTACT AND DISTRIBUTE IT WITH OUR' || char(10) ||
'ZONE FILES OR FILE ARCHIVES. WE ALSO WELCOME ANY LINKS BACK TO OUR' || char(10) ||
'SITE WWW.IPDENY.COM' || char(10) ||
'' || char(10) ||
'YOU CANNOT USE IPDENY.COM COUNTRY IP DATA FOR SPAMMING, ' || char(10) ||
'OTHER BULK ADVERTISING AND ILLEGAL ACTIVITIES.' || char(10) ||
'' || char(10) ||
'IF YOU OFFER WEB BASED IP TO COUNTRY SERVICE USING OUR IP COUNTRY' || char(10) ||
'BLOCK FILES A LINK BACK TO IPDENY.COM IS REQUIRED.' || char(10) ||
'' || char(10) ||
'Some parts of this software/IP database distribution are derived from' || char(10) ||
'the APNIC, LACNIC, ARIN, AFRINIC and RIPE IP databases. We have listed ' || char(10) ||
'registry copyright details below.' || char(10) ||
'' || char(10) ||
'APNIC conditions of use' || char(10) ||
'' || char(10) ||
'The files are freely available for download and use on the condition ' || char(10) ||
'that APNIC will not be held responsible for any loss or damage arising' || char(10) ||
'from the application of the information contained in these reports.' || char(10) ||
'' || char(10) ||
'APNIC endeavours to the best of its ability to ensure the accuracy of ' || char(10) ||
'these reports; however, APNIC makes no guarantee in this regard.' || char(10) ||
'' || char(10) ||
'In particular, it should be noted that these reports seek to indicate ' || char(10) ||
'the country where resources were first allocated or assigned. It is not ' || char(10) ||
'intended that these reports be considered as an authoritative statement ' || char(10) ||
'of the location in which any specific resource may currently be in use.' || char(10) ||
'' || char(10) ||
'' || char(10) ||
'Copyright (c) American Registry for Internet Numbers. All rights reserved.' || char(10) ||
'' || char(10) ||
'The ARIN WHOIS data is for Internet operational or technical research' || char(10) ||
'purposes pertaining to Internet operations only. It may not be used for' || char(10) ||
'advertising, direct marketing, marketing research, or similar purposes.' || char(10) ||
'Use of the ARIN WHOIS data for these activities is explicitly forbidden.' || char(10) ||
'ARIN requests to be notified of any such activities or suspicions thereof.' || char(10) ||
'' || char(10) ||
'RIPE database copyright ' || char(10) ||
'' || char(10) ||
'The information in the RIPE Database is available to the public for agreed ' || char(10) ||
'Internet operation purposes, but is under copyright. The copyright ' || char(10) ||
'statement is:' || char(10) ||
'' || char(10) ||
'"Except for agreed Internet operational purposes, no part of this ' || char(10) ||
'publication may be reproduced, stored in a retrieval system, or' || char(10) ||
'transmitted, in any form or by any means, electronic, mechanical, ' || char(10) ||
'recording, or otherwise, without prior permission of the RIPE NCC on ' || char(10) ||
'behalf of the copyright holders. Any use of this material to target ' || char(10) ||
'advertising or similar activities is explicitly forbidden and may ' || char(10) ||
'be prosecuted. The RIPE NCC requests to be notified of any such ' || char(10) ||
'activities or suspicions thereof."' || char(10) ||
'' || char(10) ||
'LACNIC database copyright' || char(10) ||
'' || char(10) ||
'Copyright (c) Latin American and Caribbean IP address Regional ' || char(10) ||
'Registry. All rights reserved.' || char(10) ||
'' || char(10) ||
'AFRINIC database copyright' || char(10) ||
'' || char(10) ||
'Copyright (c) AFRINIC. All rights reserved.' || char(10) ||
'');
--> statement-breakpoint
INSERT INTO regional_feed (country) VALUES ('AX'), ('RU');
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
