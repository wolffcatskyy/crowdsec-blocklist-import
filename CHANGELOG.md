# Changelog

All notable changes to crowdsec-blocklist-import are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

---
## [Unreleased]

### Added

- **CrowdSec's own allowlists are honored** (#150) - Entries added with `cscli allowlists` are now read from LAPI at the start of each run and never imported. Previously the importer could re-create a ban right after allowlisting removed it. On by default; if the allowlists cannot be read, the run imports nothing. Set `ALLOWLIST_CROWDSEC=false` to turn it off.

- **IPv6 Tor exits** - `ENABLE_TOR` now also imports InternetData's list of them, which the Tor Project's list leaves out. CC BY-SA 4.0, credit InternetData on redistribution.

### Fixed

- **Allowlisted IPs are subtracted from blocklisted ranges** (#149) - An allowlisted IP inside a blocklisted CIDR used to be blocked anyway when written as a bare IP, while its `/32` form dropped the whole CIDR. Both notations now give the same result: allowlisted addresses and subnets are removed from overlapping CIDRs, and the rest is imported as the fewest CIDRs (`192.0.2.0/24` minus `192.0.2.42` becomes 8 CIDRs covering 255 addresses), for IPv4 and IPv6 and for new and refreshed decisions. Each remaining CIDR counts as one decision toward `MAX_DECISIONS`.

## [3.10.0] — 2026-12-26

### Fixed

- **Covered ranges are deduplicated** (thanks @Kariton) - IPs and subnets already inside another imported CIDR are now skipped, for IPv4 and IPv6, keeping feed priority.

- **DShield feeds no longer flood parse errors** (#135) - `block.txt` rows are tab-delimited start/end/netmask tables, but the source was configured for space-separated field extraction, so every column was parsed as a candidate value: each run logged roughly a hundred parse errors from the two DShield feeds and imported a redundant single-IP decision for each range's end address alongside the range itself. DShield rows are now validated as start/end/netmask and imported as exactly the published CIDR (the top 20 attacking /24s), and DShield Top Attackers now splits its `IP<TAB>hostname` rows on the tab so hostnames are ignored. A range row whose columns disagree counts as one parse error and imports nothing. If you disabled `ENABLE_DSHIELD` because of the error noise, it is safe to re-enable.

- **Helm chart passes machine credentials** (#141) - New `secrets.crowdsecMachineId` and `secrets.crowdsecMachinePassword`, read from the chart Secret or `existingSecret` so decisions can be written. Entries with the same names in `extraEnv` still take precedence.

- **Helm Deployment restarts when settings change** (#142) - Checksum annotations on the pod template roll the pod when the ConfigMap or chart-managed Secret changes. With `existingSecret`, restart the Deployment after editing it.

- **Helm chart pods start with the default `runAsNonRoot: true`** (#140) - The image set its user by name (`USER blocklist`), which the kubelet cannot check against `runAsNonRoot`, so the container was refused with `CreateContainerConfigError`. The image now uses the numeric `1000:1000`, the same UID and GID as before, and the chart sets `runAsUser` and `runAsGroup` to match, so it also works with images already published.

- **Existing-decisions fetch no longer OOMs at large decision counts** (#134) - `get_existing_ips()` and the bouncer fallback now stream-parse the `/v1/decisions` response one object at a time, keeping only `(value, duration)` pairs, instead of materializing the response text, every parsed decision dict, and the tuple list at once. Peak startup memory at 500,000 decisions drops from roughly 412 MiB to roughly 90 MiB in local measurement. The fetch ceiling is configurable via `EXISTING_DECISIONS_LIMIT` (default `500000`, unchanged); returning exactly that many decisions now logs a truncation warning instead of silently truncating the deduplication list.

### Removed

- **URLhaus feed** - abuse.ch retired the URLhaus bulk downloads: every export (text, csv, json, and the /downloads/ index) now returns HTTP 410 Gone with no successor bulk URL, so the feed was silently importing zero entries (feed-health issue #126). The source, its confidence default, and the legacy import.sh fetch are removed. Feodo Tracker is unaffected and stays under `ENABLE_ABUSE_CH`. URLhaus data is now only available through the abuse.ch API with a per-user Auth-Key; restoring it as an opt-in keyed feed would be new work.

### Added

- **NetAPI honeypot attackers feed** (#132, thanks @Kariton) - Opt-in: set `ENABLE_NETAPI=true`. CC BY 4.0, credit NetAPI on redistribution.

- **OffSeq Mirage feed (opt-in)** - New source requested in issue #130: the OffSeq Mirage community feed, daily honeypot attacker IPv4s (CC BY 4.0). An address is listed only after 3+ sensors in 2+ networks saw it within 7 days and expires 7 days after its last activity; VPN/Tor exits and research scanners are excluded upstream. Explicit opt-in: `ENABLE_OFFSEQ_MIRAGE` stays off under every preset (including `max`), `BLOCKLISTS_OPT_IN` mode, and the legacy all-on default. Default confidence 65; override with `FEED_CONFIDENCE="offseq-mirage=NN"`.

- **Avastel proxy bot IPs feed (opt-in)** - New source: antoinevastel's daily 8-day proxy-bot blocklist (~300 CIDRs over residential, datacenter, ISP, and public proxy infrastructure; MIT license), following the suitability review promised in issue #114. Only the provider's blocking tier is imported: rows below confidence 1.0, which the provider flags as mixed traffic, are filtered out during parsing, and his high-volume 1-day list (explicitly not for blocking) is not used. Proxies are shared infrastructure, so expect legitimate-user overlap. It is an explicit opt-in feed: `ENABLE_AVASTEL` stays off under every preset (including `max`), `BLOCKLISTS_OPT_IN` mode, and the legacy all-on default - only `ENABLE_AVASTEL=true` enables it. Default confidence 50; override with `FEED_CONFIDENCE="avastel-proxy-bot-ips=NN"`.

- **Custom feeds file (`FEEDS_FILE`)** - Declare extra blocklist feeds in a TOML or JSON file (names, URLs, comment characters, field extraction, rate limiting, and license metadata) without editing code. Feeds from the file import like built-in sources (same dedup, allowlist, and MAX_DECISIONS handling), appear in `--list-sources` under their own heading, and accept `FEED_CONFIDENCE` overrides. TOML uses the Python 3.11+ standard library, or the optional `tomli` extra on older Pythons; JSON works everywhere. Invalid files fail at startup with a precise error, before any LAPI connection. The file is declarative only - it cannot run code.

---
## [3.9.0] — 2026-10-13

### Added

- Report-only Autopilot planning primitives with explicit unknown telemetry and deterministic capacity estimates. No collector, CLI, automatic feed changes, or enforcement workflow is connected yet.

- **Data-Shield IPv4 feed (opt-in)** - New source: duggytuxy's Data-Shield IPv4 Blocklist Community list (~96K curated malicious IPv4 entries, GPL-3.0), promised in discussion #76. It is an explicit opt-in feed: `ENABLE_DATA_SHIELD` stays off under every preset (including `max`), `BLOCKLISTS_OPT_IN` mode, and the legacy all-on default - only `ENABLE_DATA_SHIELD=true` enables it. Distinct from the SANS ISC DShield feeds despite the similar name. Default confidence 65; override with `FEED_CONFIDENCE="data-shield-ipv4=NN"`.
- **`--list-sources --format md`** — Print the source list as a Markdown table with a live feed count, so documentation can be regenerated instead of drifting.
- **Live LAPI CI test** - New `live-lapi` job runs the importer against a real CrowdSec container in CI: it asserts structured scenarios round-trip byte-for-byte, that an IP listed by two feeds carries the higher confidence, that `CONSOLIDATE_ALERTS=true` stays per-feed, and that the LAPI has no online API credentials or console enrollment, so imported alerts cannot leak upstream as community signals.
- **Structured scenario names with feed + confidence** - `SCENARIO_FORMAT=structured` writes `external/blocklist-import/<feed-slug>/c<0-100>` (e.g. `external/blocklist-import/spamhaus-drop/c95`) so downstream tools can rank imported IPs by feed quality. The crowdsec-unifi-bouncer sidecar uses it to drop low-confidence imports first when device capacity runs out. Per-feed defaults are built in; override with `FEED_CONFIDENCE="slug=NN,..."`, change the prefix with `SCENARIO_PREFIX`. Legacy `external/blocklist (Feed Name)` stays the default, so existing filters and dashboards are untouched. See [docs/scenario-format.md](docs/scenario-format.md).

- **Feed presets (`PRESET=`)** — `embedded` (Spamhaus DROP, abuse.ch Feodo + URLhaus, Emerging Threats, IPsum; stays around ~20K IPs, safe for UDM/UDR-class devices), `server` (the legacy set minus Firehol level3, VXVault, Tor, and dead feeds), and `max` (everything; the pre-v3.9 behavior). Presets set the default for every `ENABLE_*` switch; explicit values always win. `PRESET=embedded` also caps decisions at 15,000 (`MAX_DECISIONS`) unless you set your own value. Addresses #21, #26, #38, #98.
- **Defaults-flip deprecation warning** — runs with neither `PRESET` nor `BLOCKLISTS_OPT_IN` set log a loud warning on every run and include it in webhook notifications. v4.0.0 will switch the no-config fallback to `PRESET=server`.
- **Zero-feed guardrail** — a run with zero enabled feeds now exits non-zero with a clear message instead of silently importing nothing.
- **Feed health metrics** — new per-source Prometheus gauges: `blocklist_import_source_last_success_timestamp`, `blocklist_import_source_entries`, `blocklist_import_source_unique_contribution`, and `blocklist_import_source_http_status`.
- **`FAIL_ON_DEAD_FEED`** — set to `true` to exit non-zero when any enabled feed fails to fetch.
- **Per-feed license metadata** — `--list-sources` now reports each feed's license plus `attribution_required` and `commercial_ok` flags (checked against provider terms) so MSP and business users can filter feeds before enabling them.

### Fixed

- **Multi-feed IPs get the highest confidence** - In structured mode, feeds are now processed highest-confidence first, so an IP listed by several feeds (e.g. Spamhaus DROP *and* Tor exits) is scored with the highest confidence among them instead of whichever feed happened to be processed first. Preset sources now also skip IPs that already hold a non-expiring decision (matching URL feeds), instead of re-writing them under the preset feed's scenario.
- **Consolidation no longer cancels feed scoring** - `CONSOLIDATE_ALERTS=true` with `SCENARIO_FORMAT=structured` now sends one consolidated alert *per feed*, each carrying its own confidence, instead of a single mixed `all-sources` alert with none. Legacy-format consolidation is unchanged (single `all-sources` alert).
- **Confidence defaults re-tiered**: Tor exits 40 -> 25, FireHOL level 1 90 -> 85, VXVault/StopForumSpam/FireHOL level 3 -> 35, Blocklist.de feeds -> 55-65, IPsum (level 3) 75 -> 65, URLhaus 75 -> 90 (abuse.ch curated). Full table and override instructions in [docs/scenario-format.md](docs/scenario-format.md). The numbers remain judgment calls, not measurements.

- **Documentation consistency** — Feed count is now 32 everywhere (README, pyproject description, contributing guide), matching `--list-sources`. Previously the repo description said 36, the README said 28+, and older copy said 21+.
- **Python version claims** — CONTRIBUTING, FAQ, and migration docs now say Python 3.9+, matching `requires-python` in `pyproject.toml`. They previously claimed 3.11+.
- **README blocklist table** — Removed the defunct Abuse.ch SSL blacklist and the non-existent Talos mention; added the missing Sentinel feed.
- **`pyproject.toml` version** — Bumped to 3.8.0 to match `__version__` in `blocklist_import.py`.
- **Config reference** — Documented the `ENABLE_FIREHOL_LEVEL1/2/3` per-level overrides.
- **Feed health check coverage** — `scripts/check_feeds.py` now covers every defined feed whether or not it is enabled by default. A feed is skipped only via a named skip list with a reason, skips are listed by name in the report, key-required feeds (AbuseIPDB API) get a keyless probe that expects HTTP 401, and a new test fails when any feed is neither checked nor on the skip list.

### Removed

- **`STATE.md`** — Stale generated repository-state report (dated 2026-02-22, claimed v3.4.0 and 36 feeds) that contradicted current docs.
- **Monty Security C2 feed** — Removed from the registry, setup wizard, and docs; upstream deleted `data/all.txt` and no replacement URL is confirmed (#80). Configurations that still set `ENABLE_MONTY_SECURITY_C2` now log an error naming the feed as removed. The true feed count is 31; README, `pyproject.toml`, and CONTRIBUTING updated to match `--list-sources`.

### Notes

- **No default behavior changes in this release.** With no configuration, all feeds stay enabled exactly as before; the behavior change lands in v4.0.0. Set `PRESET=max` now to keep it, or `PRESET=server` / `PRESET=embedded` to move early.

---
## [3.8.0] — 2026-09-22

### Added

- **Opt-in Blocklist Mode** — Add `BLOCKLISTS_OPT_IN=true` so unset `ENABLE_*` switches default to disabled. Existing deployments remain unchanged when the flag is unset, and explicit per-feed choices always win. This provides a safer posture for installations behind shared infrastructure such as CDNs. Fixes #98.

---
## [3.7.4] — 2026-09-22

### Fixed

- **Docker Release Trigger** — Build and publish the versioned container directly from version tags. Releases created by `GITHUB_TOKEN` do not emit a second `release` workflow event, so the previous pipeline could create a GitHub release without ever starting the Docker publish job.

---
## [3.7.3] — 2026-09-22

### Fixed

- **Release Pipeline** — Keep the application version in sync with release tags and make GitHub release creation idempotent when a release already exists. This prevents duplicate-release failures and lets the Docker release workflow publish versioned images.
- **Maltrail Scanners Source URL** — Update the upstream source URL after the Maltrail repository moved the feed.
- **MAX_DECISIONS Enforcement** — Enforce the configured cap even when existing decisions already exceed it.

### Documentation

- Document the `CUSTOM_BLOCKLISTS` environment variable.

---
## [3.7.1] — 2026-03-25

### Fixed

- **Decisions API Pagination** — Add missing `limit` parameter to CrowdSec API fetch, allowing import of >250 decisions. Fixes pagination issue where only first page was processed.
- **Monty Security C2 Source** — Disable by default; upstream removed `data/all.txt` file. Users can re-enable via `ENABLE_MONTY_SECURITY_C2=true` if alternative URL is confirmed.
- **NO_METRICS Environment Variable** — Add support for `NO_METRICS=true` as an alias for disabling metrics, in addition to existing `METRICS_ENABLED=false`.

## Earlier changes awaiting release reconciliation

### Added

- **Granular Firehol Level Control** — `ENABLE_FIREHOL` remains the master switch for all three Firehol levels, but you can now enable/disable individual levels with `ENABLE_FIREHOL_LEVEL1`, `ENABLE_FIREHOL_LEVEL2`, and `ENABLE_FIREHOL_LEVEL3`. Each level flag falls back to the master `ENABLE_FIREHOL` when unset, so existing configs are unchanged. Closes [#83](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/83)

### Fixed

- **Maltrail Scanners Source URL** — Update the Maltrail `mass_scanner.txt` URL after upstream restructured their repository (`trails/static/mass_scanner.txt` -> `data/mass_scanner.txt`). The old URL returned 404 on every run; the new URL serves the same format (18,826 unique IPs verified). Fixes [#99](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/99)

---

## [3.7.0] — 2026-03-13

### Added

- **Interactive Setup Wizard** — New `--setup` flag launches an interactive first-time configuration wizard. Guides users through enabling/disabling blocklist sources and configuring API keys, writing a ready-to-use `.env` file. Ideal for new installs and Docker deployments. Closes [#61](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/61)
- **Homebrew Tap Support** — Added Homebrew installation instructions for macOS/Linux users (`brew install wolffcatskyy/crowdsec/crowdsec-blocklist-import`). See README for details.
- **AbuseIPDB Docs Clarification** — Improved `.env.example` to clearly distinguish the free public mirror (by @borestad, no API key required) from the optional direct API (`ABUSEIPDB_API_KEY`). Clarifies free tier limits (5 blacklist checks/day).

### Changed

- **BlocklistSource Standardization** — Refactored to use a unified `BlocklistSource` dataclass throughout, removing duplicated fetch/parse code paths. [#59](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/59) (by @gaelj)

### Fixed

- **Custom Blocklist Loop** — Fixed undefined `source` variable in custom blocklist iteration that could cause `NameError` in certain configurations. [#59](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/59) (by @gaelj)

### Contributors

- @gaelj — BlocklistSource standardization, custom blocklist fix

---

## [3.6.0] — 2026-03-07

### Added

- **CONSOLIDATE_ALERTS Option** — New `CONSOLIDATE_ALERTS=true` environment variable collects all IPs from all sources and sends a single CrowdSec alert per run instead of one per source batch. Helps free-tier users stay within the 500 alerts/month limit. Closes [#57](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/57)
- **Sentinel Turris Blocklist** — Added `sentinel.turris.cz/greylist-data` as a new blocklist source. [#55](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/55) (by @gaelj)
- **AbuseIPDB API Key File** — Added `ABUSEIPDB_API_KEY_FILE` config/env var for loading the API key from a file (Docker secrets compatible). [#50](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/50) (by @gaelj)
- **Grafana Dashboard Improvements** — Enhanced Grafana dashboard with better visualizations. [#54](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/54) (by @gaelj)
- **CI Workflow** — Added GitHub Actions CI with pytest, flake8, and syntax checks
- **Test Suite** — Added comprehensive pytest test suite (`test_blocklist_import.py`)
- **pip-installable Package** — Added `pyproject.toml` for `pip install crowdsec-blocklist-import` with proper entry point and optional extras
- **Documentation** — Added CHANGELOG.md, migration guide (`docs/migration-from-bash.md`), updated CONTRIBUTING.md

### Fixed

- **429 Rate-Limit Freeze** — Fixed a freeze that occurred when a blocklist source returned HTTP 429 (Too Many Requests). [#53](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pull/53) (by @gaelj)
- **FetchResult Attribute Errors** — Fixed crashes from incorrect attribute names (`error_message` vs `error_exc`) and wrong constructor kwargs in error paths. Fixes [#52](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/52)
- **AbuseIPDB Test Failures** — Fixed failing error-path tests that expected pre-fix buggy behavior
- **Flake8 Lint Violations** — Cleaned up unused imports, ambiguous variable names, whitespace, and indentation issues across the codebase

### Removed

- **Spamhaus EDROP Blocklist** — Removed deprecated EDROP source. Spamhaus has merged EDROP into the main DROP list, so the EDROP URL now returns no IPs. The DROP source already includes all former EDROP entries. Fixes [#56](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/56)

### Contributors

- @gaelj — Sentinel Turris blocklist, AbuseIPDB key file, Grafana dashboard, 429 fix

---

## [3.5.0] — 2026-02-23

### Added

- **Built-in Scheduler/Daemon Mode** — Added `INTERVAL` environment variable. Run as a long-lived daemon instead of managing cron/systemd timers. Set `INTERVAL=3600` to repeat every hour. Graceful SIGTERM/SIGINT handling with current-run completion. Closes [#5](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/5)
- **Webhook Notifications** — Added `WEBHOOK_URL` and `WEBHOOK_TYPE` environment variables. Get import results pushed to Discord, Slack, or any generic JSON webhook endpoint after each run. Closes [#7](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/7)
- **AbuseIPDB Direct API Integration** — Added `ABUSEIPDB_API_KEY` environment variable. Query AbuseIPDB's blacklist API directly with configurable confidence threshold (`ABUSEIPDB_MIN_CONFIDENCE`, `ABUSEIPDB_LIMIT`). Provides higher-quality results than the community mirror. Closes [#15](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/15)
- **Spamhaus EDROP Blocklist** — Added EDROP (Extended DROP) source alongside the existing DROP feed for more aggressive reputation-based blocking
- **Per-Source Prometheus Metrics** — Enhanced metrics with proper label cardinality controls, per-source status tracking, error message sanitization, and improved Grafana dashboard

### Fixed

- **IPv4-Mapped IPv6 Filtering** — Add `::ffff:0:0/96` to private networks list. Correctly filters IPv4-mapped IPv6 addresses (e.g., `::ffff:192.168.1.1`). Closes [#8](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/8)
- **Dangerous .0 Auto-Expansion** — Removed automatic expansion of `.0` addresses to `/24` CIDR blocks. This could inadvertently block 256 addresses when a single `.0` IP appeared in a blocklist
- **Type Hints** — Fixed `parse_ip_or_network()` return type hint (was `Optional[str]`, correctly returns `tuple`)
- **Type Hints** — Fixed `flush_batch()` return type hint (was `None`, correctly returns `tuple`)
- **Docker Release Tags** — Fixed Docker image version tags by triggering builds on release:published events instead of push:tags. Ensures Docker images match code versions. Closes [#41](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/41)

### Changed

- **Deprecated Legacy Bash Script** — `import.sh` is now deprecated. The Python version provides superior performance, memory efficiency, and feature parity. Existing bash users should migrate to the Python implementation
- **Prometheus Push Gateway** — Changed from listening mode to push mode (Prometheus Pushgateway integration)

### Contributors

- @gaelj

---

## [3.4.0] — 2026-02-22

### Added

- **CIDR-Aware Allowlist Matching** — Enhanced allowlist system now correctly handles CIDR ranges in addition to individual IPs. Allowlist entries can now be a mix: `192.168.1.0/24,10.0.0.1,172.16.0.0/12`
- **GitHub IP Ranges Provider** — New `ALLOWLIST_GITHUB=true` environment variable. Automatically fetches GitHub's official IP ranges (git, web, api, hooks, actions) and adds them to the allowlist. Perfect for protecting GitHub Actions and webhook endpoints
- **Complete Documentation Rewrite** — Major README rewrite with accurate environment variables, corrected source lists, and proper GHCR image references. Added `docs/` directory with four comprehensive guides:
  - `config-reference.md` — Complete environment variable reference
  - `troubleshooting.md` — Common issues and solutions
  - `faq.md` — Frequently asked questions
  - `examples.md` — Deployment examples (Docker, Kubernetes, Synology, bare metal)

### Fixed

- **Documentation Accuracy** — Fixed ~25 critical inaccuracies from initial draft (wrong env var names, fabricated features, incorrect Python version requirements)

### Changed

- **Security Policy** — Added security advisory warning about malicious clones. Users are urged to verify they're using the official source at [wolffcatskyy/crowdsec-blocklist-import](https://github.com/wolffcatskyy/crowdsec-blocklist-import)

---

## [3.3.2] — 2026-02-18

### Fixed

- **Allowlist Parsing** — Fixed filtering of empty strings when parsing `ALLOWLIST` and `CUSTOM_BLOCKLISTS` environment variables
- **Credential File Support** — Restored CrowdSec credential file support in `read_secret_file()` function

### Changed

- **Documentation** — Cleaned up allowlist documentation. Noted that `ALLOWLIST_URL` and `ALLOWLIST_FILE` are planned for future releases (not yet implemented in Python version)

---

## [3.3.1] — 2026-02-17

### Fixed

- **Prometheus Metrics** — Fixed Prometheus Pushgateway integration to use push mode correctly

### Added

- **Grafana Dashboard** — Added built-in Grafana dashboard for Prometheus metrics visualization

---

## [3.3.0] — 2026-02-16

### Added

- **ENABLE_* Variable Validation** — Added startup validation for all `ENABLE_*` environment variables. Invalid values cause the importer to fail with clear error messages. Prevents silent misconfiguration
- **CLI Flags** — Added `--version`, `--help`, and `--list-sources` flags to `import.sh` (bash version)
- **Docker Secrets Support** — Improved Docker secrets support with `_FILE` environment variable suffix. Set `CROWDSEC_MACHINE_PASSWORD_FILE=/run/secrets/password` to read from mounted secrets

### Fixed

- **Prometheus Metrics** — Changed from Counter to Gauge for `errors_total` metric (more accurate for monitoring)

### Changed

- **NixOS** — Added NixOS packaging information to README for users on NixOS/NixOS-unstable

---

## [3.2.0] — 2026-02-16

### Added

- **Prometheus Metrics Endpoint** — Added Prometheus metrics endpoint. Tracks total IPs imported, deduplication rate, failed imports per source, and import duration. Closes [#34](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/34)

### Fixed

- **Allowlist Parsing** — Fixed parsing of empty strings in `ALLOWLIST` variable
- **Block-list Cleanup** — Improved cleanup of blocklist entries
- **Credential File Support** — Improved Docker secrets support for `_FILE` environment variable variants

### Changed

- **Logging** — Improved log messages and source identification

---

## [3.0.0] — 2026-02-11

### Added

- **Complete Python Rewrite** — Rewrote the entire tool in Python 3.11+ with major performance and efficiency improvements:
  - Memory-efficient streaming (handles 500k+ IPs without loading entire file into RAM)
  - 28+ blocklist sources (feature parity with bash version)
  - LAPI mode only (no Docker socket dependency)
  - Full IPv4/IPv6 support via Python's `ipaddress` module
  - Full type hints for better IDE support and error detection
  - Structured logging with configurable levels
  - Retry logic with exponential backoff
  - Docker-ready with `python:3.11-slim` image
  - `--dry-run`, `--help`, `--version` CLI flags

### Changed

- **Performance** — Improved import speed and memory usage compared to bash version
- **Architecture** — Removed Docker socket dependency; uses direct LAPI HTTP API

### Technical Details

- Single file implementation (~650 lines of production code)
- Dependencies: `requests`, `python-dotenv`, `prometheus-client`
- Memory usage: ~50-100MB for streaming 300k+ IPs
- Speed: 500-1000 IPs/second depending on network

---

## [2.1.0] — 2026-02-04

### Added

- **Device Memory Query** — Added `BOUNCER_SSH` environment variable to query bouncer device(s) before importing. Checks available memory and ipset headroom. Deploys lightweight memory agent script on first run
- **MAX_DECISIONS Guardrail** — Added `MAX_DECISIONS` environment variable. If set, the importer stops adding IPs once the total decision count in CrowdSec reaches this limit. Prevents overloading embedded devices like UniFi. Works as source-side layer of two-layer protection (device-side memory agent is layer 2)
- **Device Memory Floor** — Added `DEVICE_MEM_FLOOR` environment variable (default 300MB). Minimum MemAvailable to preserve on bouncer device(s)

### Fixed

- **MAX_DECISIONS Default** — Fixed default `MAX_DECISIONS=40000` to prevent UniFi Network app crashes. 120K+ decisions crash the app on all tested UniFi devices when bouncer pushes them into ipset. The 40K default works safely on all devices. Closes [#21](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/21)

---

## [2.0.0] — 2026-02-03

### Added

- **Direct LAPI Mode** — Added direct CrowdSec LAPI integration without Docker socket dependency. Set `CROWDSEC_LAPI_URL`, `CROWDSEC_MACHINE_ID`, and `CROWDSEC_MACHINE_PASSWORD` for direct LAPI connection
- **8 New Threat Feeds** — Added AbuseIPDB (99% confidence), Cybercrime Tracker C2, Monty Security C2, DShield Top Attackers, VXVault Malware, IPsum Level 4+, Firehol Level 3, and Maltrail Mass Scanners
- **One-Line Installer** — Added auto-detection installer script (`install.sh`) that detects CrowdSec environment (Pangolin, Docker Compose, standalone, native) and configures LAPI credentials automatically
- **Companion Projects** — Added crowdsec-unifi-parser to Related Projects

### Fixed

- **sudo PATH Issue** — Fixed PATH issues when running `sudo ./import.sh`. Commands like `docker` and `cscli` are now found regardless of how the script is invoked (added explicit PATH export at startup)

### Changed

- **Docker Removal** — Eliminated Docker socket requirement entirely. LAPI mode is now primary (closes [#9](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/9), [#10](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/10), and resolves core issue behind [#12](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/12))
- **IP Coverage** — Increased from 60k to 95k unique IPs after deduplication with 8 new feeds

---

## [1.1.0] — 2026-01-31

### Added

- **Selective Blocklists** — Added `ENABLE_<SOURCE>` environment variables to disable individual blocklist sources. Closes [#1](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/1)
- **Custom Blocklists** — Added `CUSTOM_BLOCKLISTS` environment variable to import custom threat feed URLs. Closes [#2](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/2)
- **Dry-Run Mode** — Added `DRY_RUN=true` mode to preview imports without making changes. Closes [#3](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/3)
- **Per-Source Statistics** — Added per-source statistics summary table printed after each run. Closes [#4](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues/4)
- **API Version Override** — Added `DOCKER_API_VERSION` environment variable for Docker/Engine version mismatches
- **AI-Ready Contributing** — Added structured YAML issue forms and comprehensive AI-friendly CONTRIBUTING.md based on Fedora's 2025 AI contribution policy

### Fixed

- **Private IP Regex** — Fixed private IP regex filter (extra closing parenthesis)

---

## [1.0.4] — 2026-01-26

### Added

- **Native CrowdSec Support** — Added support for native (non-Docker) CrowdSec installations via `MODE=native` environment variable

---

## [1.0.3] — 2026-01-26

### Added

- **Auto-Detection** — Automatically detects CrowdSec container (case-insensitive matching with helpful warning)
- **Better Error Messages** — Improved error messages when Docker socket is not accessible
- **Timeout Configuration** — Added `FETCH_TIMEOUT` environment variable (default 60s) for slow connections

---

## [1.0.2] — 2026-01-26

### Changed

- **User Experience** — Improved messaging: source counts displayed prominently, clearer error messages, better troubleshooting guidance

---

## [1.0.1] — 2026-01-25

### Added

- **Telemetry Support** — Added optional telemetry (opt-out via `TELEMETRY_ENABLED=false`)

---

## [1.0.0] — 2026-01-25

### Added

- **Initial Release** — First public release of crowdsec-blocklist-import
- **28+ Threat Feeds** — Support for 28+ blocklist sources including:
  - IPsum, Spamhaus DROP, Blocklist.de, Firehol, Abuse.ch
  - Emerging Threats, Binary Defense, Bruteforce Blocker
  - DShield, CI Army, Abuse IPDB, Cybercrime Tracker
  - Monty Security C2, VX Vault, Botvrij, GreenSnow
  - StopForumSpam, Tor Exit Nodes, Scanner IPs (Shodan, Censys, etc.)
- **Deduplication Engine** — Automatically detects IPs already in CrowdSec, eliminating redundant processing
- **Normalization Layer** — Strips comments, validates CIDR blocks, removes duplicates, enforces consistent formatting
- **Real-Time Sync** — Complete refresh with live threat data on every import
- **Per-Feed Control** — Enable/disable individual blocklists via environment variables
- **Allowlist Support** — Static IP and CIDR range allowlists
- **Docker Support** — Docker Compose example and Dockerfile included
- **Dry-Run Mode** — Preview imports without making changes
- **Documentation** — Comprehensive README with quickstart, configuration, and troubleshooting

---

## Versioning

This project follows [Semantic Versioning](https://semver.org):

- **MAJOR** — Breaking changes (incompatible API changes)
- **MINOR** — New features (backwards compatible)
- **PATCH** — Bug fixes (backwards compatible)

All releases are tagged on GitHub and published to [GitHub Container Registry](https://github.com/wolffcatskyy/crowdsec-blocklist-import/pkgs/container/crowdsec-blocklist-import).

---

**For more information, see:**

- [README.md](README.md) — Installation and quickstart
- [docs/config-reference.md](docs/config-reference.md) — Complete environment variable reference
- [CONTRIBUTING.md](CONTRIBUTING.md) — How to contribute
- [GitHub Issues](https://github.com/wolffcatskyy/crowdsec-blocklist-import/issues) — Report bugs and request features
