# v15.5.0+mir.3

- Select destination countries and territories in IPv4 routing groups. The searchable picker supports multiple selections, including Russia on its own.
- Combine country lists with manual prefixes and exclusions. Preview the winning policy for a member and destination before saving.
- Refresh provider lists automatically or on demand. The last verified policy stays active when a refresh fails validation.
- Back up the persistent volume before upgrading. This release adds migrations `0014_regional_snapshots` and `0015_regional_country_catalog`. To roll back, restore the pre-upgrade volume with its matching image.

# v15.5.0+mir.2

- Open the client QR code dialog when the QR button is clicked.
- Allow existing clients to clear their IPv6 address and export an IPv4-only profile.
- Accept surrounding whitespace in Server Allowed IPs and report invalid, default, or overlapping prefixes.

# v15.5.0+mir.1

- Integrate upstream v15.5.0 while preserving managed interfaces, common routing, subnet policies, legacy import, native SQLite, and guarded runtime recovery.
- Add AWG 3.1 ranges, boolean options and private header-protection key controls. Missing options preserve existing state; exports omit AWG options in WireGuard compatibility mode.
- Append migration 0013 after the fork history; native upstream 15.5 databases require a separate import.
- Add trusted-proxy authentication helpers, security-event logging and IPv6 endpoint formatting.
- Expose observed endpoints only in the separate authenticated `wireguard_peer_endpoint_info` metric. Endpoint labels reveal client addresses and change on roaming; restrict metrics access and account for series churn.
- Pin Node 24.22.1 and the AWG tools/runtime revisions recorded in the Dockerfile.

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [15.4.0+mir.6] - 2026-11-07

### Fixed

- Recognize six explicit AmneziaWG 3 runtime defaults during interface
  verification and recovery, allowing existing routing groups to activate
  subnet policies successfully.
- Reject nonzero, malformed, duplicate and misplaced runtime defaults while
  preserving strict verification of interface and peer configuration.

## [15.4.0+mir.5] - 2026-11-04

### Added

- Allow client profiles to belong to multiple IPv4 routing groups, with
  original-prefix precedence, subnet exclusions and ordered exit failover.
- Add complete routing-policy editing and packet previews with clear saved,
  pending and applied status, plus a private-network exclusion preset.
- Edit all supported client configuration fields, create profiles with an
  already generated private key, replace credentials and clear preshared keys.
- Validate every enabled exit candidate and legacy prefix owner before saving
  policy changes, including deletes, disables and member removal.

### Changed

- Apply peer, firewall, NAT and route changes through guarded transitions with
  durable recovery across interface restarts and interrupted updates.
- Preserve disabled alternative profiles, existing keys, IDs, URLs, hooks and
  legacy IPv6 routes. Common subnet policy remains IPv4 only.
- Require provably recoverable server hooks during guarded lifecycle changes;
  unsupported scripts are refused while their saved text is preserved.

### Fixed

- Activate subnet policies on fresh installations with no routing groups or
  legacy routes, while preserving strict checks on existing routing state.
- Preserve explicit zero values in AWG configuration and reject invalid IPv4
  prefix lengths before normalization.
- Keep independent management and unrelated healthy routing paths available
  during policy changes and interface failures.

Back up the application volume before upgrading. This release includes database
migrations and one-way routing-policy activation. Rollback requires the previous
image and its matching pre-upgrade volume snapshot.

## [15.4.0+mir.3] - 2026-09-15

### Added

- Import wg-easy v14 and w0rng legacy JSON backups through interface creation,
  preserving client keys and IPv4 addresses in a new disabled interface, with
  conflict preview and atomic creation.
- Preserve absent legacy preshared keys and omit them from generated profiles.

### Fixed

- Allow IPv4-only interfaces and imports when no IPv6 CIDR is supplied.
- Prefill editable standard import hooks, adding IPv6 rules only when selected.
- Parse legacy comma-separated client addresses, preserving the tunnel address
  and warning about routed prefixes that must be recreated separately.
- Retain disabled alternate client versions with overlapping addresses or VPN
  credentials, while preventing conflicting enabled versions.
- Require explicit confirmation when correcting stale legacy server addresses
  to the first usable address of the imported subnet.
- Attribute peer status to the enabled client version and verify routing
  correctly when switching between versions of the same peer.

## [15.4.0+mir.2] - 2026-08-18

### Fixed

- Allow General settings—including the Prometheus toggle—to be saved without
  requiring Routing-page health settings in the same request.
- Publish the `latest` container tag for stable fork releases.

## [15.4.0+mir.1] - 2026-08-15

### Added

- Manage multiple AWG-backed tunnel interfaces, each with its own client
  profiles, keys, CIDRs, ports, defaults, hooks, firewall setting, and runtime
  status. Interfaces with AWG-only parameters disabled can export compatible
  standard WireGuard configurations.
- Add IPv4 common routing groups across interfaces with ordered exit failover,
  NAT control, exit readiness/health status, and explicit all-exits-down
  `block` (default) or `host` fallback policies.

### Changed

- Separate an interface's UDP listen port from the endpoint port written to
  generated client configurations. Publishing UDP ports remains an operator
  responsibility and saved configuration does not establish reachability.
- Run every managed interface through the AWG backend. `AWG_FORCE_USERSPACE`
  selects the bundled AWG userspace implementation when needed; it does not
  select a WireGuard backend.
- Preserve `wg0` and existing interface/client data during migration, with
  backup, clone-rehearsal, and matching-image rollback guidance.

## [15.4.0] - 2026-08-14

### Added

- Support disabling version check (https://github.com/wg-easy/wg-easy/pull/2648)
- OAuth integration (https://github.com/wg-easy/wg-easy/pull/2659)
- Support Table parameter (https://github.com/wg-easy/wg-easy/pull/2721)

### Fixed

- Button styling (https://github.com/wg-easy/wg-easy/pull/2666)
- Escape Prometheus label values (https://github.com/wg-easy/wg-easy/pull/2702)
- Skip ip6tables for firewall when IPv6 is disabled (https://github.com/wg-easy/wg-easy/pull/2701)
- Various bug fixes (https://github.com/wg-easy/wg-easy/pull/2733)

### Changed

- Only set sysctl if needed (https://github.com/wg-easy/wg-easy/pull/2630)
- Improve security (https://github.com/wg-easy/wg-easy/pull/2661, https://github.com/wg-easy/wg-easy/pull/2668, https://github.com/wg-easy/wg-easy/pull/2669)
- Replace mkdocs with zensical (https://github.com/wg-easy/wg-easy/pull/2667)
- Migrate to Nuxt 4 (https://github.com/wg-easy/wg-easy/pull/2660)

## [15.3.0] - 2026-05-18

### Added

- AWG: support for H1-H4 ranges (https://github.com/wg-easy/wg-easy/pull/2480)
- Client Firewall (https://github.com/wg-easy/wg-easy/pull/2418)
- CLI: Show QR code (https://github.com/wg-easy/wg-easy/pull/2518)
- Copy QR code to clipboard / save as png (https://github.com/wg-easy/wg-easy/pull/2521)

### Fixed

- Add trailing newline to Prometheus metrics output (https://github.com/wg-easy/wg-easy/pull/2573)
- Correctly use DEBUG env var (https://github.com/wg-easy/wg-easy/pull/2619)

### Changed

- Hooks are now Textareas (https://github.com/wg-easy/wg-easy/pull/2522)
- Update to Node Krypton (24) (https://github.com/wg-easy/wg-easy/pull/2536)
- Mobile UI (https://github.com/wg-easy/wg-easy/pull/2569)
- Prevent enabling client when expired (https://github.com/wg-easy/wg-easy/pull/2594)

## [15.2.2] - 2026-02-06

### Added

- Added Userspace WireGuard support (https://github.com/wg-easy/wg-easy/pull/2419)

### Fixed

- LangSelector overlapping with Buttons (https://github.com/wg-easy/wg-easy/pull/2434)
- AmnzeziaWG config parameters (https://github.com/wg-easy/wg-easy/pull/2440)
- OpenMetrics help string format (https://github.com/wg-easy/wg-easy/pull/2453)
- Reset 2fa when resetting admin password (https://github.com/wg-easy/wg-easy/pull/2461)

### Docs

- Replace Watchtower with maintained fork (https://github.com/wg-easy/wg-easy/pull/2456)

## [15.2.1] - 2026-01-14

### Fixed

- Icon in Searchbar (https://github.com/wg-easy/wg-easy/commit/458f66818a400f181e2c6326ede077c8793d71f2)
- Interface save not working (https://github.com/wg-easy/wg-easy/commit/48f3fbd715a889e2425702a8a46332f2752aef91)
- Error Messages in Setup (https://github.com/wg-easy/wg-easy/commit/32a055093a76342c40858d8dcf563b0700a8bd48)

## [15.2.0] - 2026-01-12

### Added

- AmneziaWG integration (https://github.com/wg-easy/wg-easy/pull/2102, https://github.com/wg-easy/wg-easy/pull/2226)
- Search / filter box (https://github.com/wg-easy/wg-easy/pull/2170)
- `INIT_ALLOWED_IPS` env var (https://github.com/wg-easy/wg-easy/pull/2164)
- Show client endpoint (https://github.com/wg-easy/wg-easy/pull/2058)
- Add option to view and copy config (https://github.com/wg-easy/wg-easy/pull/2289)

### Fixed

- Fix download as conf.txt (https://github.com/wg-easy/wg-easy/pull/2269)
- Clean filename for OTL download (https://github.com/wg-easy/wg-easy/pull/2253)
- Text color in admin menu in light mode (https://github.com/wg-easy/wg-easy/pull/2307)

### Changed

- Allow lower MTU (https://github.com/wg-easy/wg-easy/pull/2228)
- Use /32 and /128 for client Cidr (https://github.com/wg-easy/wg-easy/pull/2217)
- Return client id on create (https://github.com/wg-easy/wg-easy/pull/2190)
- Publish on Codeberg (https://github.com/wg-easy/wg-easy/pull/2160)
- Allow empty DNS (https://github.com/wg-easy/wg-easy/pull/2052, https://github.com/wg-easy/wg-easy/pull/2057)
- Don't include keys in API responses (https://github.com/wg-easy/wg-easy/pull/2015)
- Try all QR ecc levels (https://github.com/wg-easy/wg-easy/pull/2288)
- Update OneTimeLink expiry on reuse (https://github.com/wg-easy/wg-easy/pull/2370)
- Removed ARMv7 support (https://github.com/wg-easy/wg-easy/pull/2369)

### Docs

- Add AdGuard Home (https://github.com/wg-easy/wg-easy/pull/2175)
- Add Routed (No NAT) docs (https://github.com/wg-easy/wg-easy/pull/2181, https://github.com/wg-easy/wg-easy/pull/2380)
- Add AmneziaWG docs (https://github.com/wg-easy/wg-easy/pull/2108, https://github.com/wg-easy/wg-easy/pull/2292)

## [15.1.0] - 2025-07-01

### Added

- Added Ukrainian language (#1906)
- Add French language (#1924)
- docs for caddy example (#1939)
- add docs on how to add/update translation (be26db6)
- Add german translations (#1889)
- feat: Add Traditional Chinese (zh-HK) i18n Support (#1988)
- Add Chinese Simplified (#1990)
- Add option to disable ipv6 (#1951)

### Fixed

- Updated container launch commands (#1989)
- update screenshot (962bfa2)

### Changed

- Updated dependencies

## [15.0.0] - 2025-05-28

We're super excited to announce v15!
This update is an entire rewrite to make it even easier to set up your own VPN.

### Breaking Changes

As the whole setup has changed, we recommend to start from scratch. And import your existing configs.

### Major Changes

- Almost all Environment variables removed
- New and Improved UI
- API Basic Authentication
- Added Docs
- Incrementing Version -> Semantic Versioning
- CIDR Support
- IPv6 Support
- Changed API Structure
- SQLite Database
- Deprecated Dockerless Installations
- Added Docker Volume Mount (`/lib/modules`)
- Removed ARMv6 support
- Connections over HTTP require setting the `INSECURE` env var
- Changed license from CC BY-NC-SA 4.0 to AGPL-3.0-only
- Added 2FA using TOTP
- Improved mobile support
- CLI
- Replaced `nightly` with `edge`

## [14.0.0] - 2024-09-04

### Major changes

- `PASSWORD` has been replaced by `PASSWORD_HASH`
