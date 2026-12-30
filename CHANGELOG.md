# Changelog

All notable changes to Audit Chain are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.14.4] - 2026-12-29

### Fixed
- Successor verification no longer holds the append mutex or locks rows while it reads the log. Scheduled verification runs it from cron, so on a site with a recovery segment every request that wrote an audit row waited until the whole log had been read. Rows appended during a run are checked by the next one. Preparation, activation, recovery export and archive checkpoints still hold the mutex.

## [1.14.3] - 2026-12-29

### Changed
- Removed duplicate checks from GitHub Actions. Drupal.org runs the shared Drupal checks.
- The optional MCP submodule supports MCP Sentinel 2.22 or later and 3.x (`>=2.22.0, <4.0.0`), and CI tests both. It now requires Sentinel's exfiltration-guard service, so a missing guard stops the tool instead of skipping the profile's response-size cap. Comments name the published Tool API release (`^10.5 || ^11`) as the Drupal 12 blocker. CI installs `drupal/core` in place of `drupal/core-recommended`, which pins a `masterminds/html5` version that Composer blocks over security advisories.

### Fixed
- Complete database transactions explicitly and keep the supported core versions intact during compatibility tests.

## [1.14.2] - 2026-12-22

### Removed
- The procedural `hook_requirements()` bridge for Drupal 10.6. Drupal 11.4
  calls only `hook_runtime_requirements()`, so the bridge never ran.
- The integer fallback for status-report severities. They are always
  `RequirementSeverity` values now.
- Tests, CI configuration, and coding-standards and static-analysis
  configuration from release packages (`.gitattributes` `export-ignore`).

### Fixed
- Successor recovery verification, recovery snapshots and surviving-anchor
  checks read `audit_chain_log` in closed id ranges of 1,000 rows instead of
  one result set. Scheduled verification runs successor verification from cron.
  On PostgreSQL the driver buffers a whole result set in client memory outside
  PHP's `memory_limit`, so a successor of a few million rows could get the cron
  process killed for running out of memory. The cron lock then stayed held and
  no later hook ran. Each batch is still read `FOR UPDATE` under the append
  mutex, so locking is unchanged.

## [1.14.1] - 2026-12-22

### Changed
- Requires PHP 8.3 or later, matching the Drupal 11.4 requirement.

## [1.14.0] - 2026-12-21

### Changed
- The dashboard stylesheet drops the unused `.audit-chain-tile--crit` rule;
  status tiles only render `ok` and `warn`. The skip-guarded Charts kernel test
  that CI never ran is removed. The successor-segments design note now describes
  the shipped `drush audit-chain:recovery-export` contract.
- Requires Drupal 11.4 or later. Drupal 10.6 and 11.3 reached end of life upstream on 2026-12-11; earlier releases of this module remain available for sites still on them.

## [1.13.7] - 2026-12-18

### Changed
- Drop the unused chart-type argument from the dashboard chart renderer.
  Callers only ever passed donut; unknown types already collapsed to donut.

## [1.13.6] - 2026-12-17

### Changed
- Trim leftover ticket-id asides and two post-cleanup notes from
  shipped PHP comments. Behavioral sentences stay; CHANGELOG, docs,
  and CI job comments are untouched.

### Tests
- Run the Drupal 12 PHPUnit job an earlier unreleased note still
  describes as omitted. GitHub covers the base module (core installed
  from source so tests/bootstrap.php is present). The Drush CLI leg
  stays off, because Drush 13 does not resolve against Drupal 12.
  GitLab opts into next-major testing against Drupal 12. GitLab
  Templates follow the Drupal Association recommended ref instead of
  main. Key and Encrypt now declare Drupal 12; comments that said they
  had not are gone. PHPUnit 12 fails the run when a mock has no
  expectations, so doubles that only stub return values are stubs.
  Drupal 12 also requires every kernel test class to run in its own
  process. The 11.3 and FIPS legs turn off Composer advisory blocking
  so the last 11.3 release can still install.
- Rewrite stale CI comments: Key and Encrypt declare ^12,
  security-supported Drupal minors on 2026-12-17 are 12.0,
  11.5 and 11.4, and GitLab PREVIOUS_MINOR is 11.4. A Drupal
  12 PHPUnit job is still not added: Drush 13 does not resolve
  against Drupal 12's Symfony 8. The 11.3 and FIPS legs turn
  off Composer advisory blocking so the last 11.3 release can
  still install. That minor is out of security support.
- Drop an unused project-dictionary entry added with the RFC 3161
  backend. No identifier, comment, or test in the tree used that word.
- Raise PHPUnit collection floors to the current suite. Unit 16 to
  45, kernel 210 to 227, MCP 12 to 13, and the OpenSSL 3 FIPS job
  45 to 79. A runner that drops those tests must fail.
- Point ChainRewindTest at the shared ScriptedWitnessTransport and
  MapWitnessDns doubles. The file-local RewindScriptTransport and
  RewindMapDns copies are deleted. Queued items stay first-in,
  first-out with status and body only.
- Share one scripted witness HTTP double between unit and kernel tests.
  The unit FIFO stub omitted host matching and max-bytes checks, so the
  two doubles could drift. Kernel tests import the Unit helper; there is
  no Drupal kernel in the double itself.

## [1.13.5] - 2026-12-07

### Changed
- Drop unused RFC 3161 surface: unread CMS data and timestamp-info OID
  constants, an encapsulated-content type parse that no caller reads, and the
  uncalled rejected-response fixture helper.
- Drop the unused witness receipt status `submitted`. Production backends
  only persist `pending` or `confirmed`; the archival contract now matches.
  The receipt table's `submitted` column remains the submission timestamp.

## [1.13.4] - 2026-11-30

### Fixed
- On PostgreSQL, reading the last log row no longer scans and sorts the whole
  `audit_chain_log` table. The pgsql driver renders `orderBy('id', 'DESC')` as
  `DESC NULLS LAST`, which the primary key cannot serve, and the append path ran
  that lookup on every event while holding the chain mutex. Last-row and
  first-row-after lookups now use `MAX(id)` and `MIN(id)` through the primary key
  on every driver (#3641094).
- On PostgreSQL, verification, prefix sealing and exports no longer sort the
  whole `audit_chain_log` table. Drupal's pgsql driver renders `orderBy('id',
  'ASC')` as `ASC NULLS FIRST`, which the primary key cannot serve. Those reads
  now walk closed id ranges through the primary key on every driver. Sites that
  added an `(id DESC NULLS LAST)` workaround index can drop it after this
  release; use `DROP INDEX CONCURRENTLY`. This release does not create, rename,
  adopt or drop that index.

## [1.13.3] - 2026-11-04

### Changed
- Share the insecure-HTTP loopback allowlist between the settings form and evidence export, and treat a recovery row as existence-only on the export path (no `FOR UPDATE` outside the append mutex).
- Drop the unused dashboard `#window` theme variable and the unused window-toggle `key`. The active window is already visible from `#windows`.

### Security
- The RFC 3161 witness now checks that an OCSP answer is actually about the TSA signer and comes from a responder allowed to speak for it. The response must carry a CertID matching the signer's serial, issuer Name hash, and issuer key hash; it must be signed by the issuing CA or by a delegated responder that the same CA issued with `id-kp-OCSPSigning`; and it must be current (`thisUpdate` and `producedAt` not in the future, `thisUpdate` not more than five minutes after `producedAt`, and `nextUpdate` not passed, with five minutes of clock skew, or no older than an hour when there is no `nextUpdate`). Submit applies that freshness check against the token genTime as well as the local clock, so it does not store a confirmed receipt that verify would reject. A byName responderID is checked against every authorized certificate in the reply, so a key rollover still verifies when a later certificate signed the response. Critical OCSP extensions other than the nonce are rejected; unknown non-critical extensions are ignored. Previously any certificate chaining to a configured trust anchor could sign a "good" answer, and the first SingleResponse was used whatever certificate it named. The stored answer is judged against the token genTime; anything else, including an unknown status, fails closed. The new `witness_rfc3161.ocsp_nonce` setting (off by default, added by update 10009) sends an RFC 8954 nonce and rejects answers that do not echo it. The issuer is no longer guessed when no trust anchor signed the TSA certificate.

## [1.13.2] - 2026-10-29

### Changed
- Use independent changelog fragments for pull requests and the shared validator for lossless release preparation.

  Keep the FIPS test runner and compiled-library cache on a compatible Ubuntu image.

### Fixed
- Delete leftover `audit_chain.witness_demo` state on uninstall so a reinstall cannot revive a stale demo digest. Persist only the current digest; receipt ids stay in the receipt table.

### Tests
- Run Composer under the system libraries in the OpenSSL 3 FIPS job. Only the provider guard and PHPUnit load the isolated 3.0.16 prefix on `LD_LIBRARY_PATH`.

## [1.13.1] - 2026-10-23

### Fixed
- 1.13.0 stopped writing successful `audit_chain_event` rows to
  `logger.channel.audit_chain`. DEV-776 moved every `stream_enabled`
  append onto `audit_chain.stream`, so collectors still listening on
  the channel (including mcp_sentinel's `McpSiemStreamingTest`)
  dropped successful and deny appends. `stream_enabled` writes to
  `logger.channel.audit_chain` again (1.12.2). The dblog-excluded sink
  is opt-in via `stream_exclude_dblog` (default `false`). Update
  `audit_chain_update_10008` writes that key as `false` when missing;
  rolling the hook back is a no-op. Errors, warnings, and refused
  keyed writes are unchanged (no fail-open). A throwing channel
  backend no longer escapes `append()`: the sink is chosen once and
  the write is wrapped so the chain row survives and the failure is
  reported.
- `Drupal12CompatibilityTest` read the expanded drupal.org checkout
  `composer.json` (no `require.drupal/core`) and could walk the built
  `web/` tree. 1.13.0's d.o pipeline failed with a null core
  constraint. The test now skips a built Drupal `web/` and reads the
  module `composer.json` from the gitlab_templates custom mount.
- Scheduled rewind detection treats `rfc3161` as not configured, matching
  empty/`null` and the documented rule that the check runs only for
  OpenTimestamps or XRPL. RFC 3161 has no listable external head, so a
  passing hash-chain run on a TSA site no longer surfaces as **Rewind
  check unavailable**. An unknown backend id still fails closed as
  unreachable.
- Drupal.org pipeline 1012779 on 1.13.0 left cspell and previous-major
  phpstan red (both allowed to fail). GitHub had no cspell job, and
  phpstan ran only on ^11. The project dictionary now includes the
  RFC 3161 / OpenSSL / witness words from those landings, and
  previous-major phpstan ignores the `RequirementSeverity` return type
  that 10.6 does not have. GitHub Actions now runs cspell from core's
  yarn.lock and a phpstan pass against Drupal ~10.6.0 next to the
  existing ^11 job.

### Upgrade notes
- Sites that moved to 1.13.0 and relied on the dblog-excluded sink
  (`audit_chain.stream`) get `audit_chain_event` in Database Logging
  again after 1.13.1 until they set `stream_exclude_dblog: true`.
  The 1.12.2 channel is the default; no other config change is
  required for sites that still listen on
  `logger.channel.audit_chain`.

## [1.13.0] - 2026-10-23

### Added
- OpenTimestamps upgrade-path unit tests, plus a kernel case that
  replaces a pending calendar receipt with a Bitcoin-attested proof
  when the calendar returns one. A still-pending calendar, a transport
  error, and a mismatched or malformed attestation stay fail-closed.
- Optional `$settings['audit_chain_witness_demo']` switch and
  `drush audit-chain:witness-demo` for a controlled site. Shipped
  `witness_backend` stays empty. XRPL remains optional, disabled by
  default, and testnet-only: the demo points at an external relay and
  does not sign. Demo steps walk OpenTimestamps then XRPL even when
  receipt UUIDs sort the other way. The runbook's live-demo lead-time
  section says to submit OpenTimestamps 12-24 hours ahead and to fund
  XRPL testnet the same day. See docs/WITNESS_DEMO.md.
- RFC 3161 witness backend (`rfc3161`) for persisted checkpoint
  digests. Submit stores a confirmed TimeStampToken plus the OCSP
  evidence captured at submit. Upgrade is a no-op. Verify checks
  imprint, policy, CMS signature, trust chain, critical timeStamping
  EKU, algorithm floor, and revocation, and re-checks OCSP while the
  signer is unexpired. Install defaults are empty (fail closed). A TSA
  credential, if the vendor needs one, is a Key entity id. Crypto uses
  the PHP openssl extension; phpseclib is used for ASN.1 structure
  only. GitHub Actions job `PHPUnit (OpenSSL 3 FIPS provider)`
  builds OpenSSL 3.0 with `enable-fips`, activates the fips
  provider as the default (`default_properties = fips=yes`), and runs
  the RFC 3161 kernel tests plus the witness suite. A guard step fails
  the job if MD5 through PHP openssl still succeeds or the fips
  provider is not listed as active. The SHA-1 rejection fixture is a
  pre-built certificate so the FIPS provider is never asked to mint a
  non-approved signature.

### Fixed
- Successful appends with `stream_enabled` no longer write
  `audit_chain_event` rows to Database Logging. The SIEM stream uses a
  dedicated sink that forwards to every tagged logger except dblog
  (syslog, Monolog, or PHP syslog when those are absent). Errors and
  warnings still use `logger.channel.audit_chain` and remain visible in
  dblog. Existing `stream_enabled: true` config stays valid; no update
  hook is required.
- The status report reads the stored scheduled-verification run on every
  call. A verification saved earlier in the same request is no longer
  hidden by the dashboard metric cache, so a tampered signed row still
  fails the status report after that run.
- Scheduled-verifier presentation formats last-run time with DateFormatter
  type `custom` and `DATE_ATOM`, so missing `core.date_format.medium` or
  fallback cannot abort `runNow()` after the verdict is persisted.
- After the scheduled-verification verdict is saved, the failure event
  dispatches in a try and successor-defect plus presentation logging run
  in finally. A throwing logger does not skip the event; a throwing
  subscriber does not skip the watchdog log. If both throw, the logger
  exception surfaces with the subscriber exception chained as
  getPrevious(). Core cron's Error::logException() does not log previous
  exceptions, so the subscriber failure will not appear in cron logs in
  that case. Hash, mutex, and seal behavior is unchanged.

### Changed
- Core requirement is now `^10.6 || ^11.3 || ^12` on the base module and in
  `composer.json`. Status-report findings move to
  `hook_runtime_requirements()` (`AuditChainRequirements`) so Drupal 12 can
  drop the `REQUIREMENT_*` integers; Drupal 10.6 still runs the same copy
  through a `#[LegacyRequirementsHook]` bridge. The optional MCP submodule
  stays on `^10.6 || ^11.3` because Tool API declares `^10.5 || ^11`.
  Hash, mutex, and seal behavior is unchanged.
- Scheduled verification classifies `keyed_verification_unavailable` as
  its own card. Status report, dashboard, and cron log the operator-facing
  copy instead of interpolating the machine key through the generic
  `failed` card. The dead `runNow()` belt that re-checked `unkeyed_rows`
  after `verify()` is removed: `verify()` already returns `ok` only when
  that count is zero. Hash, mutex, and seal behavior is unchanged.
  `classify()` is still the only classifier.
- Status report, dashboard integrity card, and scheduled-verifier logging
  share one scheduled-verification snapshot (classified state, live row
  count, stored run, and formatted last-run time) and call `forReason()`
  once. `classify()` is still the only classifier. Hash, mutex, and seal
  behavior is unchanged.
- Scheduled-verifier watchdog `@when` is ISO-8601 (`DATE_ATOM`) rather
  than the localized medium date format.

## [1.12.2] - 2026-10-19

### Fixed
- Scheduled-verifier watchdog copy interpolates the formatted last-run
  time instead of "unknown". `classify()` is still the only classifier.
- The scheduled-verification status report interpolates the live
  `audit_chain_log` row count (`@n rows`) from
  `AuditChainMetrics::integrity()`, matching the Reports > Audit Chain
  dashboard. `classify()` is still the only classifier.

### Changed
- Status report, dashboard integrity card, and scheduled-verifier logging
  share one run-context assembly for successor, verdict, historical, and
  rewind placeholders. A failed dashboard card shows the stored run
  reason. A disabled schedule with `verify_require_keyed` uses the same
  assurance copy as the status report. `classify()` is still the only
  classifier.
- Status report, dashboard integrity card, and scheduled-verifier logging
  share one presentation mapping for `ScheduledVerificationIntegrity`
  reasons. `classify()` is still the only classifier. Unknown reasons no
  longer throw from `hook_requirements` or reuse the Pending dashboard
  card.
- `AuditChainLogger` calls `recoverySupport()->withChainLock()` directly.
  Recovery instance identity lives on `AuditChainRecoverySupport`. Hash,
  mutex, and seal behavior is unchanged.

## [1.12.1] - 2026-10-15

### Changed
- Recovery and lock helpers (`withChainLock`, `recoveryRowInspector`,
  `signRecoveryManifest`, `authenticateRecoveryManifest`) now live on the
  injected `audit_chain.recovery_support` collaborator instead of
  `AuditChainLogger`. `AuditChainLoggerInterface` is unchanged. Hash, mutex,
  and seal behavior is unchanged.

## [1.12.0] - 2026-10-07

### Added
- Scheduled verification compares the live chain with the latest confirmed
  OpenTimestamps or XRPL witness. A witnessed head that is no longer the
  live row fails as `chain_rewound` (#3627532). A witness that cannot be
  read, and two confirmed witnesses that disagree, are reported separately
  and do not by themselves fail the hash-chain result. The OpenTimestamps
  mark is the fresh-valid checkpoint with the greatest witnessed head, not
  the most recently updated receipt. OpenTimestamps cannot rediscover a
  proof lost with the database.
- A known gap can be recorded with `drush audit-chain:record-gap` after
  `audit-chain:gap-prepare`, including when a recovery segment already
  exists. The dashboard lists it as a documented exception.
  `audit-chain:gap-check` checks an archived branch file. After recovery
  the anchor is the next row on the surviving chain. An archive that
  starts with that live row is not proof of the lost branch. The
  surviving chain is not rewritten (#3627534).

## [1.11.0] - 2026-10-05

### Added
- Optional OpenTimestamps and XRPL witness clients for a persisted
  checkpoint digest (#3628689). Both are inactive until `witness_backend`
  names one of them. OpenTimestamps confirmation requires a checked
  Bitcoin header. The XRPL client holds no seed, refuses mainnet, and
  confirms only from a separate validated read. Receipts stay off the
  audit chain.

## [1.10.9] - 2026-10-03

### Changed
- Scheduled verification and the hash-key status report now use
  `AuditChainLogger::signingStatus()` for key resolution instead of
  opening `key.repository` themselves.

## [1.10.8] - 2026-10-01

### Fixed
- The reports dashboard Settings quick-action is omitted unless the
  viewer can administer site configuration. Reports-only users no
  longer receive an href they cannot open.

## [1.10.7] - 2026-10-01

### Fixed
- The dashboard's single "Keyed vs unkeyed" chart no longer fills the
  page. The chart grid uses fixed-width tracks, the Charts API element
  sets a 200px height, and canvas and SVG charts are capped at 200px tall.

## [1.10.6] - 2026-09-30

### Changed
- A disclosed historical fork with a verifying successor segment is a
  documented status-report warning. Whole-history verification stays
  unsuccessful and rows are not rewritten. A missing successor or a
  successor that no longer verifies remains an error. Unsigned-prefix
  and foreign-seal warnings are unchanged.

## [1.10.5] - 2026-09-30

### Fixed
- `hook_help()` accepts the two-argument core contract and builds settings
  and dashboard hrefs from routes instead of hardcoded paths.

## [1.10.4] - 2026-09-29

### Fixed
- Settings form no longer claims encryption-profile rotation makes existing
  rows stop verifying. The chain is over plaintext; hashes stay valid while
  the old profile remains loadable. Cron export now refuses an empty
  destination or off-host `http://` at save time, matching EvidenceExporter.

## [1.10.3] - 2026-09-28

### Changed
- A leading unsigned prefix followed by signed rows is a documented
  status-report warning. Those rows stay in the log and are not re-signed
  or deleted. Whole-history verification stays unsuccessful. An edited
  signed row, a missing signing key, and an unsigned row after the signed
  successor remain errors. A foreign seal is unchanged.

## [1.10.2] - 2026-09-28

### Fixed
- MCP successor allowlist includes `awaiting_verification` so status and
  verify-now report the post-activate pending key instead of `other`. The
  dashboard successor card no longer labels that pending state as
  Verification failed.

## [1.10.1] - 2026-09-24

### Fixed
- Uninstall deletes module-owned state (`audit_chain.seal`,
  `audit_chain.scheduled_verification`, `audit_chain.retention_refused`,
  and `audit_chain.export_checkpoint.*`). Schema tables already drop; a
  leftover seal made a later empty-chain `verify()` report `seal_broken`.

## [1.10.0] - 2026-09-22

### Added
- Versioned global archive checkpoints and independently verifiable archive
  bundles (#3624875). Contract v1 commits to a deterministic Merkle root over
  row ids and stored hash-chain columns, the window chain head, and bounded
  commitments to any existing prefix seal or successor record. Bundles include
  inclusion proofs, a JSON Schema, and an offline verification recipe without
  metadata, IP addresses, user agents, entity labels, channel names, actors,
  entity identifiers, or key identifiers.
- A digest-only `WitnessBackendInterface`, immutable receipt and verdict values,
  persisted opaque receipt placeholders, and a NoOp backend (#3624875). Missing
  configuration remains pending and fails verification; witness operations make
  no network request and add no audit-chain row.
- `docs/ARCHIVAL_BOUNDARY.md` documents v1 canonicalization, the limits of the
  existing NDJSON stream, offline bundle verification, and what a future
  witness can and cannot prove.

### Changed
- Clarified that `prune()` remains a no-op in 1.10 even when eligible rows
  exist. A checkpoint or receipt does not authorize deletion (#3624875).
- Drupal support remains `^10.6 || ^11.3`. Drupal 12 is not claimed because the
  current stable Key and Encrypt dependencies, and the optional MCP Sentinel
  integration, do not yet provide a CI-testable Drupal 12 dependency set.

## [1.9.1] - 2026-09-19

### Changed
- `RecoverySegments` reuses `snapshot()`'s historical verdict in `prepare()`
  and `activate()` so the shared lock does not walk the chain a second time.
  `snapshot()` still calls `verify()`; that verdict remains part of
  `snapshot_digest`.

## [1.9.0] - 2026-09-19

### Added
- Optional `audit_chain_mcp` submodule: four Tool API plugins governed by MCP
  Sentinel (#3624446). `audit_chain_status`, `audit_chain_window_counts` and
  `audit_chain_export_status` are read-only. `audit_chain_verify_now` runs
  scheduled verification and needs its own permission. No tool returns a row,
  metadata, a hash, the seal MAC, the prefix digest, a key identifier or the
  export destination's path or credentials. The base module's dependencies are
  unchanged. The submodule requires Tool API and MCP Sentinel and declares
  Drupal `^10.6 || ^11.3`.
- `EvidenceExporter::checkpointStatus()` reads a destination's checkpoint and
  backlog without exporting. It does not return the stored destination label.

## [1.8.3] - 2026-09-18

### Fixed
- Scheduled-verification integrity classification is shared by the
  dashboard and status report. Date formatting is skipped unless the
  integrity state shows a run time.

## [1.8.2] - 2026-09-17

### Fixed
- Apply the global Drush confirmation fix to the older prefix-sealing command
  as well (#3623864). Installed CLI coverage checks command discovery, explicit
  refusal without a seal, and refusal to reseal frozen successor history.

## [1.8.1] - 2026-09-17

### Fixed
- Recovery activation uses Drush’s global confirmation options instead of
  declaring a second `--yes` option (#3623864). The duplicate prevented the
  command from running. `--no` refuses activation; `--yes` confirms the
  historical exception through Drush’s normal confirmation handler.

## [1.8.0] - 2026-09-17

### Added
- Explicit signed successor segments for reviewed historical failures
  (#3623864), with snapshot approval, an append-only recovery record and
  transaction-serialized activation. Dedicated Drush commands prepare,
  activate, verify and export the recovery record. Original rows, hashes,
  seals and whole-history failure remain unchanged. Scheduled monitoring and
  the dashboard distinguish successor health from the historical exception.
  Run database updates and configure a unique runtime instance identity before
  activation. See docs/SUCCESSOR_SEGMENTS.md for the recovery procedure.
  Once activated, bulk re-encryption and resealing refuse to change the frozen
  evidence. Both maintenance paths now share append serialization.

### Fixed
- Refuse destructive per-channel pruning while no verifiable archival boundary
  exists (#3623864). Eligible records are retained, with a log warning and a
  persistent status-report warning. Channels share one chain; deleting expired
  rows could invalidate another channel's history or a prefix seal. Review
  retention obligations and disk capacity when upgrading. Existing failures
  are not repaired or hidden.

## [1.7.2] - 2026-09-16

### Fixed
- **Appends no longer proceed without serialization (d.o. #3623694).** Both
  `log()` and `logKeyed()` take a transaction-scoped mutex on
  `{audit_chain_mutex}` before reading the chain head, so concurrent writers
  cannot share a `prev_hash`. The mutex is held until the wrapping database
  transaction commits or rolls back, which an expiring lock-backend lease
  cannot do. A missing mutex throws `AuditChainAppendException` and writes
  nothing; deadlock and lock-timeout failures still abort the write. Existing
  hashes and seals are not rewritten. The logger constructor no longer takes
  the lock backend. Run update 10003 and replace every old worker before
  resuming traffic: a 1.7.x process does not take the mutex and can still
  fork against a patched one. CI runs the kernel suite on PostgreSQL 16 and
  MySQL 8.0 as well as SQLite so the cross-process serialization tests execute.

## [1.7.1] - 2026-09-15

### Changed
- **verify() and sealPrefix() share one stored-row canonical helper.** Hashing of
  existing rows for verification and prefix sealing now goes through a single
  `canonicalFromRecord()` path so the two cannot drift. Hash format, locking,
  and schema are unchanged.

## [1.7.0] - 2026-09-11

### Added

- **Integrity reports page with optional Charts API upgrade (#32 / d.o. #3622590).** A
  read-only page at `/admin/reports/audit-chain` shows chain integrity
  (from the last scheduled verification — it does not re-walk the chain on
  GET) and the keyed-vs-unkeyed split over a `24h` / `7d` / `30d` window.
  It is not an operational volume dashboard: channel mix, operation mix,
  and time-series charts are omitted on purpose. Counts use indexed
  `timestamp` / `key_id` only; metadata, IP addresses, user agents and
  entity labels never appear. The keyed split upgrades to `drupal/charts`
  when a library plugin is present and keeps an inline-SVG fallback when
  Charts is absent or enabled without a library. Gated by the
  restrict-access permission `view audit chain reports`.

## [1.6.0] - 2026-09-02

### Added

- **Strict keyed append and signing-status API (#25 / d.o. #3620484).**
  `AuditChainLoggerInterface::logKeyed()` appends only when the row will be
  HMAC-signed with the currently configured key; otherwise it throws
  `AuditChainSigningUnavailableException` and writes nothing. Ordinary
  `log()` is unchanged (unsigned row beats a lost one).
  `signingStatus()` returns `{keyed, key_id}` from the chain's own key
  resolution so evidence-required consumers (e.g. mcp_sentinel's
  evidence-required veto) do not duplicate Key-entity lookup.

## [1.5.1] - 2026-08-25

### Fixed

- **Cross-environment prefix seals no longer create false tampering alarms
  (d.o. #3616792).** Verification now distinguishes a changed sealed-prefix
  digest (`seal_broken`) from a digest that still matches but whose MAC cannot
  be authenticated under the target environment's current or retired keys
  (`seal_foreign`). Foreign seals remain fail-closed: the command exits
  non-zero, scheduled state records `ok: false`, and evidence export stays
  blocked. They surface as an operational warning without dispatching the
  integrity-failure event; real prefix-hash changes remain errors and events.
  Seal verification also no longer accepts an unkeyed MAC, because the sealing
  API requires a resolvable signing key and accepting an unsigned substitute
  would let database access rewrite the prefix and its anchor together.

## [1.5.0] - 2026-08-14

### Added

- **Off-system evidence export (#18 / d.o. #3616535, part 2).** Chain rows can
  now leave the writer's trust boundary as versioned, data-minimized NDJSON —
  identifiers and hash-chain columns only; `metadata`, IP addresses, user
  agents and entity labels never leave the system. Destinations are an
  `https://` ingest URL (one `application/x-ndjson` POST per batch) or a file
  path (appended under an exclusive lock). Delivery is at-least-once with a
  per-destination checkpoint that advances only after a successful delivery:
  an outage leaves it for retry, `--limit` runs are resumable, and `--from-id`
  replays history without ever moving the checkpoint backwards — consumers
  deduplicate on the row `id`. Export refuses while the last scheduled
  verification is failing, so unverified rows are never presented as
  evidence. Run it with `drush audit-chain:export`, or enable the cron leg
  (`export_enabled` + `export_destination`, optional `export_channel`
  partition filter); cron verifies before it exports, so a failure discovered
  on the same run already blocks the push. Plain `http://` destinations are
  refused except to loopback, HTTP delivery is bounded by connect/read
  timeouts, and ingest URLs are logged and checkpointed with credentials
  stripped. This completes d.o. #3616535 — part 1 (scheduled keyed
  verification) shipped in 1.4.0.

## [1.4.0] - 2026-08-14

### Added

- **Scheduled keyed verification with durable health and an alert contract
  (#18 / d.o. #3616535, part 1).** Cron now runs a full chain verification on
  a configurable interval (`verify_interval`, disabled by default). Each run
  records its verdict in state and on the status report: a failure is a
  REQUIREMENT_ERROR, a schedule gone quiet (no run within twice the interval)
  or never-yet-run is a WARNING, and a pass reports its last-run time. A
  failure also logs an error to the `audit_chain` channel (SIEM-forwardable)
  and dispatches `AuditChainVerificationFailedEvent` so consumers bind their
  own alerting — the chain itself is never modified by the check. The
  enterprise assurance profile (`verify_require_keyed`) refuses unkeyed
  operation outright: no signing key means a stable
  `keyed_verification_unavailable` failure instead of an unkeyed fallback,
  and unkeyed history fails it too. Rotated keys keep verifying through
  `previous_hash_keys`. The off-system stream/export contract is part 2 of
  the same issue.


### Changed

- **CI: the attribution check is now the shared workflow.**
  `.github/workflows/attribution.yml` becomes a thin caller pinned to
  `Wilkes-Liberty/shared-ci@v1`, and the vendored `.github/scripts/` copies are
  removed. One implementation for every repository makes copy drift structurally
  impossible instead of merely detectable.

## [1.3.0] - 2026-07-31

### Added
- **Prefix seal for unverifiable history (#5 / d.o #3614137).**
  `drush audit-chain:seal --through=ID --reason="…"` records a keyed digest over
  the *stored* `row_hash` values of a historical prefix that does not verify
  under the configured signing keys (typically unkeyed production rows).
  `verify()` then content-checks only post-seal rows, reports
  `sealed_through` / `seal_intact` / `verified_from`, and exits 0 when the seal
  is intact and the live segment verifies — without re-chaining. Editing a
  sealed hash fails as `seal_broken`. Status report WARNING when a seal is
  active. Sealing a still-verifiable row is refused.

## [1.2.0] - 2026-07-31

### Added
- **`drush audit-chain:reencrypt --from=… --to=…` (#2 / d.o #3613978).** Re-encrypts
  stored metadata from one EncryptionProfile to another without touching
  `row_hash` or any column covered by the hash. Batched via `--limit` for
  resumable runs; refuses to start unless both profiles load. Completes the
  rotation story started in 1.1.0 (status-report WARNING when rows lag behind
  the configured profile).

### Fixed
- **`decodeMetadata()` / `verify()` use each row's recorded encryption profile.**
  After a rotation, ciphertext written under the previous profile is decrypted
  with that profile first, not only the currently configured one — so keeping
  the old EncryptionProfile entity available is enough to keep historical
  rows readable and verifiable until re-encrypt finishes.

## [1.1.0] - 2026-07-30

### Added
- **A request-scoped collector, so the obvious integration is the correct one.** The driver
  for extracting this module was a consumer recording reads of access-controlled fields —
  the single worst case for naive logging, because `hook_entity_field_access()` fires per
  field, per entity, per render. A per-call `log()` turns one human action into dozens of
  entries, and a flooded hash chain cannot be un-flooded: you cannot remove rows without
  breaking it.

  Documentation saying "do not do the obvious thing" is weaker than an API where the obvious
  thing is safe, so `audit_chain.collector` buffers per request, deduplicates, and writes
  once at `kernel.terminate`.

  Deduplication is by channel, operation and the promoted entity keys, overridable per call.
  The first occurrence wins rather than the last, and metadata is **not** merged: a read that
  happened forty times is still one read, and a synthesised union would describe an action
  nobody took.

  Writing after the response also keeps the chain's append lock off the request's critical
  path — it serialises across the whole site, so holding it mid-request makes concurrent
  requests wait on work none of them needs.

  The README's "Two constraints every consumer must respect" now leads with this rather than
  with a warning.
- **The status report now warns when entries were encrypted under a profile the site no
  longer uses.** Rotating an encryption profile is ordinary key hygiene — a compliance
  regime may require it on a schedule — and it silently orphans everything written under the
  previous one. Nothing looks broken: the rows are still there and the chain still verifies,
  because the chain covers the plaintext and not the ciphertext. The loss surfaced only when
  someone opened an old entry, which is exactly the moment an audit trail is supposed to
  work.

  Each row now records the profile that actually encrypted it (`encryption_profile`, empty
  when stored as plaintext), so the check names the profile to restore rather than guessing.
  It records what produced the stored bytes, not what was configured: a row whose encryption
  threw and fell back to plaintext is recorded as plaintext, so a future re-encrypt pass is
  not sent looking for ciphertext that was never written.

  Reported at WARNING, not ERROR — the entries are intact and chain integrity is unaffected;
  what is lost is readability. Existing rows are left unrecorded rather than backfilled from
  the current setting, because which profile encrypted a historical row is not knowable from
  configuration, and that gap is the entire point of the column.

  There is still no re-encrypt command, so this converts a silent trap into a visible one
  rather than implying a fix exists.
- **`key_id` on each row**, recording which Key entity's material produced the hash
  (empty when hashed unkeyed). Advisory only: it is not covered by the row hash — it
  could not be, without invalidating every row written before it existed — so
  verification treats it as a hint about which key to try first and never as proof.
  Trusting it would let anyone able to write to the log blank it, recompute the row
  unkeyed, and have the edit accepted.
- **`verify()` returns three more keys** — `reason`, `unkeyed_rows` and `unkeyed_through` —
  alongside the existing `ok` and `broken_at`. Purely additive, so code reading the keys it
  needs is unaffected. Code comparing the **whole array** (`assertSame(['ok' => TRUE,
  'broken_at' => NULL], …)`) will need updating; `mcp_sentinel` had exactly one such
  assertion and it is the reason this note exists.
- **Retired signing keys (`previous_hash_keys`).** Verification accepts a row signed by
  the current key or any retired one, so rotating the signing key no longer makes every
  earlier row indistinguishable from tampering. Retired keys are trusted because they
  come from configuration, which an attacker editing the log table does not control.

### Fixed
- **A signing key that is configured but will not resolve no longer downgrades the
  chain in silence.** `resolveHashKey()` returned an empty string both when no key was
  configured and when a configured key could not be resolved. The two produce the same
  hash and mean opposite things, so a site could believe it had a signed, tamper-evident
  chain while every row went in unsigned, with nothing anywhere to notice.

  Found on a real deployment: 1,997 of 2,002 rows verified under plain SHA-256 and none
  under HMAC. The key resolved fine by the time anyone looked, which made the diagnosis
  worse rather than better — see below.

  Now every write with an unresolvable key logs an error naming the key, and
  `hook_requirements()` reports the condition on the status report at ERROR. The entry
  is still written: dropping an audit record is a worse failure than an unsigned one.
- **`drush audit-chain:verify` no longer reports unsigned rows as tampering.** Once the
  key resolved, verification recomputed those historical rows under HMAC and announced
  *"BROKEN at row 1 — an entry has been inserted, deleted or edited"*. Nothing had been
  edited. `verify()` now distinguishes a row whose content or ordering no longer matches
  its hash (`tampered`) from one that is intact but was hashed without the key
  (`written_unkeyed`), and reports how many rows and through which id.

  Both still exit non-zero — a chain the site believes is signed and is not is a real
  finding — so the documented exit-code contract is unchanged. Only the diagnosis is,
  and with it whether an operator goes looking for an intruder who does not exist.
- **Metadata that is not valid UTF-8 no longer produces a permanently unverifiable
  row.** `json_encode()` returns `FALSE` on a single malformed byte and the `(string)`
  cast turned that into `''`, so both the stored metadata and the canonical payload
  became empty and the row was hashed over nothing. It could never verify again, and
  nothing reported it. Five rows on the same real deployment were lost this way — all
  `entity_save` on nodes whose field values carried a truncated multibyte character.

  The canonical payload and the stored metadata now use `JSON_INVALID_UTF8_SUBSTITUTE`.
  Existing rows are unaffected: a payload that was already valid UTF-8 encodes to
  exactly the same bytes with or without the flag, so no historical hash changes. Rows
  already written this way cannot be recovered — their content is gone, not merely
  unreadable.

## [1.0.2] - 2026-07-30

### Changed
- **`composer.json` now declares `"php": ">=8.1"`.** It previously specified no PHP
  constraint at all, so the effective floor came only from whatever core happened to
  require — the supported surface was implied rather than stated, and a reader had to
  trace Drupal's own requirements to find it.

  8.1 is the real floor, checked rather than assumed: PHPCompatibility reports the
  codebase clean from 8.1 upward, Drupal 10.6 requires `>=8.1.0`, and neither
  `drupal/key` nor `drupal/encrypt` declares a PHP constraint of its own. It is also
  already verified — the drupal.org previous-major lane runs this suite on PHP 8.1.34
  and passes, so this is a claim CI exercises rather than one it merely tolerates.

  This does not change which sites can install today: `^10.6 || ^11.3` already implies
  the same floor. What it changes is that the claim is stated where Composer and a
  human both read it, and it stops moving silently if core's floor moves or this
  module adopts newer syntax.

## [1.0.1] - 2026-07-29

### Fixed
- **The streamed SIEM record carries `bundle` again.** 1.0.0 dropped it in the
  move out of MCP Sentinel, where it had always been emitted. Nothing failed
  and nothing warned — a SIEM rule keyed on `bundle` would simply have stopped
  matching, which is the worst way for an audit stream to regress. The field is
  restored and now asserted field by field in the test suite rather than by
  shape, so a future omission fails loudly.

## [1.0.0] - 2026-07-29

First stable release.

### Added
- **Tamper-evident audit logging as a standalone capability.** Extracted from
  MCP Sentinel 1.13, where a hash-chained, optionally encrypted, independently
  verifiable audit trail had grown up as infrastructure for AI-agent traffic.
  It was never specific to that: personnel-record reads, permission grants,
  configuration changes and break-glass logins all want the same guarantee, and
  none of them should have to install an AI-governance module to get it —
  nor should an enterprise buyer evaluating audit posture have to work out why
  the answer is a module named after MCP.

  The chain behaviour is deliberately unchanged from that implementation: same
  canonical payload, same HMAC-SHA256-over-`prev_hash|canonical`, same
  plaintext-covered encryption model, same append lock. One addition — a
  `channel` column identifying the consumer, bound into the hash so an entry
  cannot be re-attributed to a different channel after the fact. Entries
  written without a channel keep the pre-extraction canonical form exactly, so
  rows migrated from a consumer's own table verify against their original
  hashes instead of being re-chained by the migration.

  The public contract is `AuditChainLoggerInterface`: `log()`, `verify()`,
  `decodeMetadata()` and `prune()`. `verify()` deliberately takes no channel
  argument — the chain is global, entries from every consumer are interleaved
  in one sequence, and a per-channel walk could not tell a deletion from a gap.
  A break anywhere is a break.

[Unreleased]: https://git.drupalcode.org/project/audit_chain/-/compare/1.13.1...1.x
[1.13.1]: https://git.drupalcode.org/project/audit_chain/-/compare/1.13.0...1.13.1

