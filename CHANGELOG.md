# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

## [0.3.7] - 2026-12-16

### Added

- `liveness` package: the monitor's down / recovered decision as a calculation with no state
  and no I/O, so another receiver can apply the same rule without importing the monitor's
  HTTP handlers, store and UI. `liveness.Decide` takes the last report time, the threshold,
  the start of the current outage, the transition already notified and the current time; it
  returns whether the agent is down, since when, and which notice is due (none / down /
  recovered). `liveness.After` returns the notified value to keep once a notice was delivered.

### Changed

- `core/receiver`: `Checker.Check` calls `liveness.Decide`, and `NotifyState` is now an alias
  of `liveness.Notified`. When the monitor notifies and what it stores (`"down"` / `"up"`) are
  unchanged.

## [0.3.6] - 2026-12-02

### Added

- `agent_build` collector (`collector/agentbuild`): the agent reports its own build — VCS
  commit, whether the tree was modified, Go version, main module and the heartpost version —
  so a monitor can find an agent that was left on an old build. It reads only
  `runtime/debug.ReadBuildInfo`; a binary built without VCS stamping reports an empty
  `revision`. It is the first entry of the standard VPS and rental collector sets and can be
  turned off with `[collectors.jobs] agent_build = false`.

## [0.3.5] - 2026-12-02

### Added

- `updates`: the result carries `update_list_status` (`ok` / `error`) and, on error,
  `update_list_error` (`not_found` / `timeout` / `failed`). Before this, a failed
  `apt list --upgradable` was reported as `update_count: 0`, the same as a host with no
  pending updates. Receivers that do not read the new fields keep working as before.

### Changed

- `honeypotserver`: the recorded sender IP is now the TCP peer by default; `X-Real-IP`
  and `X-Forwarded-For` are no longer read unless asked for. With the new
  `Config.TrustForwardedFor` and a loopback peer (a reverse proxy on the same host), the
  last entry of the last `X-Forwarded-For` header line is used, as in `heartpost-monitor`.
  `X-Real-IP` is never read. An embedder behind a reverse proxy records `127.0.0.1` for
  every request until it sets `TrustForwardedFor: true` and its proxy appends the client
  address to `X-Forwarded-For`.
- `nginx`, `ssh`: with `auth_log` / `nginx_log` set and `[vps] data_dir` empty, the
  collector now fails with `paths.data_dir is required`, as `http_outcome` already did,
  instead of creating `logs/` under the working directory (which under the bundled
  systemd unit is `/` and failed on every run). A host that ran from cron without
  `data_dir` needs to add it; on the first run after that, the tail of the log is sent
  once more.

### Fixed

- `updates`: the `Listing...` heading of `apt list --upgradable` is skipped by its text,
  not by position, so an output without the heading no longer loses its first update.
- `apache_log`, `nginx`, `ssh`: strings taken from log lines (path, User-Agent, referer,
  user name and similar) are cut to 1 KiB in the report and marked `truncated`, and each
  collector keeps its newest events within 256 KiB of JSON; the number left out is
  reported as `events_dropped`. The local `nginx.jsonl` / `ssh.jsonl` keep the full lines.
- `agent`: a report larger than the monitor's default 1 MiB limit is re-encoded without
  log events (and, if still too large, with the largest collectors replaced by an
  `_error` object) so that the liveness report is still delivered.
- `honeypot` collector: `post_body` is cut to 512 bytes and path, query and header values
  to 1 KiB in the report (marked `truncated`); `recent_hits` and `events` stay within a
  shared 256 KiB JSON budget (`events_dropped` counts what was left out). A JSONL line
  longer than 512 KiB is skipped and counted as `skipped_oversize` instead of stopping
  the collector on every run.
- `honeypotserver`: method, path, query and kept header values are cut to 4 KiB before
  the event is written (marked `truncated`). The dedupe key and trigger still use the
  full values.
- `agent`: `Options.Timeout` (`runtime.timeout_sec`) now bounds only the collection of
  each cycle. A collection that runs past it still sends its report (late collectors are
  reported as `_error`), and in `Intervals` mode the runner no longer stops silently once
  `Timeout` has passed. Sending is bounded by each target's timeout and retry count.
- `notify`: a webhook that cannot be reached is reported with only its scheme and host;
  the path and query of `webhook_url` (which may carry a token) no longer appear in the
  monitor log. An unparsable URL gives a fixed message.
- `agent`: the log file is created with mode 0600, and an existing log file with wider
  permissions is narrowed to 0600 when opened. `install-agent.sh` also sets `var` to 700.
- `nginx`, `ssh`, `http_outcome`, `fail2ban`: inside `agent.Runner.Run`, new log events are
  recorded in the local JSONL only after the report reached at least one target. A failed
  delivery or a dry run no longer marks them as sent, so they are reported on the next run.
  Calling a collector directly (outside `Run`) records at once, as before. New API:
  `collector.Committer`, `JSONLLogCollector.NewBatch` / `Batch`, `SetDeferJSONLCommit`.
- `collector.JSONLLogCollector`: the duplicate check also reads the rotated `<jsonl>.1`,
  so lines already sent are not sent again right after rotation. With the new
  `CountDuplicates` option (used by `nginx` and `ssh`), lines that share a key — separate
  attempts from one address in the same second — are counted instead of collapsed into one.
- `heartpost-monitor`: an agent removed from `[agent_keys]` is no longer checked, notified
  as down or counted in the list after a restart. Its saved state stays in `state.json`, so
  putting the key back restores it. New API: `receiver.Store.SetConfiguredAgents`.
- `heartpost-monitor`: `[agents.<id>] label` now takes precedence over the label the agent
  reports, in the list and in notifications.
- `heartpost-monitor`: retention keeps a daily report file until its whole UTC day is older
  than `retention_days`, instead of removing it up to almost a day early.
- `agent`: when the primary target answers 401 and the license token refresh or the retry
  fails, the cycle no longer returns at once. The failure is logged and judged together
  with the other targets, so a report delivered elsewhere counts as delivered and
  `ReturnFailure` stops only when every target failed.
- `deploy/systemd`, `agent.example.toml`: document that under the bundled unit only
  `/var/lib/heartpost` is writable, so `runtime.log_file` (which also places the lock
  file) must point there; otherwise every run exits on the log or lock file.
- `heartpost-monitor`: a report for an unregistered `agent_id` is checked against a random
  per-process key, so it takes as long to reject as one with a wrong signature.
- `heartpost-monitor`: with `trust_forwarded_for`, the sender is taken from the last
  `X-Forwarded-For` header line (the one the proxy added), not from the first.
- `audit_log_tail`: after a gap of two or more days, the daily files in between are read
  in name order instead of being skipped; the per-run limit still applies across them.
  Only files named `audit_log.jsonl.YYYY-MM-DD` are read (`.gz`, `.tmp` and similar are
  ignored).
- `fail2ban`: Ban, Unban, Restore Ban and Found lines with an IPv6 address are recorded;
  the address is checked as an IP instead of being matched as IPv4 only.
- `backup`: a `tcp(host:port)` DSN now passes its host and port to the `mysql` client
  (`-h`, `-P`, `--protocol=TCP`; port 3306 when omitted), instead of falling back to the
  local default socket.

## [0.3.4] - 2026-11-24

### Added

- `collector/vps/inventory`: opt-in, read-only Linux VPS configuration snapshot
  (`inventory = true`, disabled by default, never on rental agents): OS identifiers,
  running kernel, dpkg packages, runtime and container evidence, each with its source,
  observation time and status. Running process executables are never executed for
  version discovery. The snapshot does not classify CVEs.
- `httpoutcome`: operations for uploads, deletes and lookups (`upload_file`,
  `upload_session`, `upload_chunk`, `upload_assemble`, `delete_file`,
  `delete_upload_session`, `file_id`, `list_children`), each bound to the methods it
  uses. Create-only conflicts (412) and "already exists/already gone" answers are
  `expected`; missing, conflicting or locked targets are `integration_error`.

### Changed

- `httpoutcome`: a request the caller cancelled before a response arrived now writes a
  receipt with status 499 and outcome `expected` (nginx logs 499 for the same request).
  Other transport errors still record nothing.
- `httpoutcome`: `fetch_file` with 423 (locked) is `integration_error`.

## [0.3.3] - 2026-11-16

### Added

- `collector/optional/nc_deletion`: record-only Nextcloud deletion log. Reads the
  admin_audit `audit.log` incrementally (rotation-aware) and writes one JSONL line per
  deletion burst (same user, address and client within 5 minutes) with folder counts,
  plus maintenance `occ` commands. Group folder trash purges and expiries are not
  written to `audit.log`, so the collector also diffs `__groupfolders/<id>/trash`
  listings between runs. The report value carries counts only; user names, addresses
  and file names stay in the local record file (mode 0600).

## [0.3.2] - 2026-10-30

### Added

- `[vps] http_outcome_trusted_owners` (and `httpoutcome.VerifyTrustedPathWithOwners`):
  an explicit allow-list of additional receipt-file owners for producers that run
  as a different account than the agent. Root is not trusted implicitly; symlink,
  writable-file and writable-directory checks still apply.

## [0.3.1] - 2026-10-30

### Added

- `httpoutcome` package: trusted receipts for deliberate outbound HTTP calls
  (operation tag, `X-HTTP-Operation-ID`, JSONL file sink).
- `http_outcome` VPS collector, and an optional trailing `"op=<hex32>"` field in the
  nginx access-log parser exposed as `request_id`.

## [0.3.0] - 2026-10-25

### Added

- Public `agent` runtime for one-shot and interval collection, multiple report
  targets, delivery failure policies, optional licensing and signed token caches.
  Shutdown joins collectors, delivery requests and license heartbeats.
- Optional audit log, backup, fail2ban, honeypot, Nextcloud, extracted event,
  object storage and threat collectors with explicit deployment configuration.
- Opt-in HTTP decoy handler, shared audit event type and object storage operations
  helper for embedding applications.
- Blocking `agentlicense.RunHeartbeat` helper without changing the existing
  verifier interface or asynchronous heartbeat entry point.

### Changed

- The standard agent command uses the shared runtime while preserving its
  one-shot behavior, configuration, report encoding and failure handling.

## [0.2.0] - 2026-10-25

### Added

- Public `agentlicense` Go package for license signatures, signed tokens, offline
  licenses, and monitor authentication, with explicit per-verifier configuration.
- Explicit signed offline header types for embedding applications, while the
  original issuance function preserves its existing wire bytes.
- Public `filelock` Go package for nonblocking Unix and Windows locks, with a
  shared contention sentinel across the public and internal import paths.

### Changed

- Internal file locking delegates to the public package. Agent commands and
  heartbeat report formats retain their existing behavior.

## [0.1.0] - 2026-09-04

First release. Liveness monitoring for shared hosting (FreeBSD, no root) and small VPS fleets.

### Added

- `heartpost-agent`: one-shot collector that cron runs; POSTs an HMAC-signed heartbeat and exits
- Rental collectors (9): host, loadavg, memory, disk, cron, process, cpu, network, apache_log
- VPS collectors (8): system, process, cron, services, ssl, ssh, nginx, updates
- `heartpost-monitor`: receives reports, stores JSONL, marks a host down when reports stop, notifies once via webhook, and serves a listing page
- Agent refuses to start unless the key file mode is 600
- `scripts/install-agent.sh` copies the agent over SSH and installs one crontab line
- systemd unit and timer templates for Linux (not yet verified on a live host)
- Release binaries: linux/amd64, linux/arm64, freebsd/amd64
- Build with Go 1.25.13 so the standard library includes current security fixes
