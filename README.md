# heartpost

Liveness monitoring for shared hosting and small VPS fleets.

An agent runs from cron on each server, collects a few basic metrics, and POSTs a
signed heartbeat to a monitor you host yourself. The monitor stores the reports and
**tells you when a server stops reporting**. That last part is the point.

Japanese overview page: <https://ishizakahiroshi.com/articles/heartpost/usage.html>

Work page: <https://ishizakahiroshi.com/work?id=heartpost>

## What it is

- A one-shot agent that runs under cron, needs no root, and works on shared hosting
  (FreeBSD, no daemon, no package installation)
- A single-binary monitor that receives HMAC-signed reports, keeps them, shows one
  page listing every server, and alerts once when a server goes quiet — and once more
  when it comes back
- Optional collectors for a Linux VPS, so the box running the monitor is watched too

## What it is not

- Not an APM or a tracing system
- Not a log aggregation platform
- Not a metrics time-series database with dashboards and query languages
- Not a hosted service. You run the monitor yourself

If you want graphs, alert routing trees, and a query language, use Prometheus,
Zabbix, or a commercial uptime service. heartpost answers one question: *is it still
reporting?*

## Scope and boundaries

- **Purpose:** tell you when a shared host or a small VPS stops reporting.
- **Owns:** the report and signing packages (`report`, `agentsig`), the reports the
  monitor has received, and the down / recovered decision (`liveness`: a calculation
  with no state, which the monitor uses and other receivers can import).
- **Does not own:** per-server detail screens, user accounts and roles, tenants and
  licenses. Those belong to the sibling project
  [heartdesk](https://github.com/ishizakahiroshi/heartdesk), which imports `report`,
  `agentsig` and `liveness`, receives reports from the agent, and sends its own alert
  when a server it watches stops reporting.
- **Depends on:** cron on each monitored server, and a webhook endpoint for alerts.
- **Kind:** a tool you install and run yourself. There is no hosted service.

AI coding agents: stay inside this scope, and follow your own global AI settings.

## How it fits together

```
cron (every 5 min)                     your own VPS
  heartpost-agent  --HMAC-signed JSON-->  heartpost-monitor  --> webhook
  (shared host, no root)                  (JSONL on disk, one page)
```

Copy `config/agent.example.toml` onto each server, `config/monitor.example.toml`
onto the box that receives. `scripts/install-agent.sh` does the agent side over SSH.

### Keep the cron interval and the silence threshold in step

The agent posts once per cron tick. The monitor calls a server *down* when nothing
has arrived for longer than its threshold. Those two numbers live in different files
on different machines, so they drift apart unless you change them together:

- agent: the cron line, `*/5 * * * *` by default
- monitor: `liveness.agent_interval`, `5m` by default. The threshold is three times
  that unless you set `down_threshold` yourself

Three times the interval is deliberate. One missed run is normal — a slow host, a
cron tick that overlapped a backup. Alerting on the first miss trains you to ignore
the alerts.

### Watch the monitor itself

heartpost tells you when a server stops reporting. It cannot tell you when *it* stops
listening: a monitor that is down looks exactly like a world where every server is
healthy and quiet. Point something outside this system at the monitor's `/healthz` —
an uptime service, a cron job on another host, anything that is not this monitor.

This is not a gap to be fixed later. Any single-point liveness checker has it. Plan
for it instead of assuming the dashboard is honest when it is silent.

## Go library packages

Linux VPS agents can opt into a read-only configuration snapshot by setting
`inventory = true` under `[collectors.jobs]`. It reports OS identifiers, the
running kernel and installed dpkg packages, preserving distribution versions
including epochs and revisions. Each section includes its source, observation
time and status; failure is distinct from a successful empty package list.
The package fields `name`, `version` and `architecture` describe the installed
binary. To also record its Debian source package, set
`inventory_package_sources = true` under `[vps]` on an inventory-enabled agent.
The same dpkg query then adds `source_package` and `source_version` from
`source:Package` and `source:Version`. Missing source fields are omitted and
the packages observation is marked `partial`; binary versions remain available.
Source package identity does not identify an APT repository, mirror or vendor.
Other operating systems and package managers are reported as unsupported or
unavailable. Known PHP, FPM, database, web and Redis binaries are probed separately
from running `/proc` executable evidence.
Running process executables are never executed for version discovery. A running
binary receives a version only when its inode and runtime kind match an already
successful explicit PATH probe; deleted or unverified binaries retain process
evidence with an unknown version and partial coverage. Docker collection uses formatted output
for container IDs, image IDs, state and repository digests. Restricted process or
image visibility is explicit. FPM pool configuration, Apache PHP modules and
versions inside containers remain unverified; a CLI version does not establish
the web runtime's version. The snapshot does not classify CVEs.
The collector is disabled by default and runs only on VPS agents. With inventory
enabled, the usual invocation collects a fresh snapshot. To send it less often,
use the same configuration and agent ID for both scheduled invocations:

- On ordinary heartbeat ticks, run `heartpost-agent --config agent.toml --skip-inventory`.
- On the chosen inventory tick (for example, once per day), use
  `heartpost-agent --config agent.toml` in place of the ordinary invocation.
  Running that command again requests a fresh full collection.

The receiver appends each report to its daily JSONL file and advances liveness
on every heartbeat. Consumers can restore their inventory from the latest
retained report containing the `inventory` key. A heartbeat that omits that key
leaves the previous observation and its `observed_at` unchanged. If retention
has removed the last inventory, collect a fresh snapshot. Each inventory is
self-contained, so resynchronization requires no hash or delta history.

When a list is omitted to fit the report, `omitted_items` gives the number of
collected entries and `report_size_limit` identifies the cause. Inspect each
observation's status and coverage before using its value. Other collectors
also consume space in the receiver's report limit.

Other monitoring applications can reuse the collectors, report types, and report
signatures without running the heartpost commands. The following additional
packages are available for applications that embed these helpers:

| Import path | Purpose |
|---|---|
| `github.com/ishizakahiroshi/heartpost/agent` | Shared collection and delivery runner, one-shot or interval scheduling, ordered tasks, multiple targets, optional license verification and token caching. |
| `github.com/ishizakahiroshi/heartpost/agentlicense` | License signatures, signed tokens, offline licenses, and monitor authentication. The Go package name is `license`. |
| `github.com/ishizakahiroshi/heartpost/filelock` | Nonblocking file locks on Unix and Windows. `ErrLocked` identifies contention separately from I/O errors. |
| `github.com/ishizakahiroshi/heartpost/collector/optional` | Explicit configuration and adapters for opt-in audit, backup, fail2ban, honeypot, Nextcloud (including a record-only deletion log, `nc_deletion`), extraction, object storage and threat collectors. |
| `github.com/ishizakahiroshi/heartpost/honeypotserver` | Optional HTTP decoy handler and JSONL event output. The caller owns its listener and shutdown. The sender IP is the TCP peer; behind a local reverse proxy, set `Config.TrustForwardedFor` to read the last `X-Forwarded-For` hop. |
| `github.com/ishizakahiroshi/heartpost/audit` | Audit event wire type shared by log producers and collectors. |
| `github.com/ishizakahiroshi/heartpost/r2` | Object storage operations statistics helper. |
| `github.com/ishizakahiroshi/heartpost/httpoutcome` | Trusted receipts for deliberate outbound HTTP calls (`WithOperation`, `NewTransport`, `NewFileSink`), so a consumer can tell an expected 404/405 from a real failure. |

Construct `agent.New(agent.Options{...})` without starting work, then call
`Run(ctx)`. `Close(ctx)` cancels an active run and waits for its collectors and
requests. One runner may be active per process because collectors share their
timezone and cancellation settings. `ReturnFailure` returns when every target
fails; in interval mode it also cancels and joins the other groups. `WarnFailure`
logs delivery failures and continues the schedule.

Optional collectors are library components. The standard command keeps its
existing one-shot defaults and collector set. Embedding applications explicitly
supply the input and state paths, permissions, timezone and background services.
Log collectors may maintain derived JSONL files and checkpoints in those paths.
No optional collector or decoy listener is enabled by importing a package.

### Correlating receipts with nginx

The `httpoutcome` transport adds a random `X-HTTP-Operation-ID` request header and
writes one JSONL receipt per call. To let a consumer join receipts with the proxy's
view of the same request, append the header as a last quoted field of the access
log format. The nginx collector reads an optional trailing `"op=<hex32 or ->"` after
the user agent and reports it as the event's `request_id` (only when it is 32
lowercase hex characters; lines without the field parse as before):

```nginx
log_format hp_combined '$remote_addr - $remote_user [$time_local] "$request" '
                       '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                       '"op=$http_x_http_operation_id"';
access_log /var/log/nginx/access.log hp_combined;
```

nginx logs an absent header as `-`. The proxy should drop any client-supplied
`X-HTTP-Operation-ID` on requests that did not come from a trusted producer, since
only the producer's own receipt vouches for the id. Receipt files are listed in the
agent's `[vps] http_outcome_logs` and are read only if owned by the agent user, not
symlinks and not group/world-writable.

When the producer runs as a different account than the agent, add it to
`[vps] http_outcome_trusted_owners` (user names or numeric uids). Only the listed
accounts are trusted in addition to the agent user; root is not implied. The file
must still not be group/world-writable, and no directory in its path may be a
symlink or writable by group or world. An unknown name causes the files to be
skipped with the reason logged. In Go this is `httpoutcome.VerifyTrustedPathWithOwners`.

Operations are a fixed set (`httpoutcome.Op*`); a name outside it is ignored and the
request goes out untagged. Each operation has the methods it really uses, and the
outcome of a non-2xx status is decided by `httpoutcome.Classify` from the operation,
method and status, never by the producer alone. When the caller cancels a request
before the response arrives (its context is done), the receipt records status 499,
the code nginx logs for a client that went away, and the outcome is `expected`.
Other transport errors record nothing.

Construct a license verifier with `license.NewWithConfig(license.Config{...})`.
The calling application supplies its signing material and trusted public keys;
each verifier keeps its own configuration and current token. No shared package
setting changes another verifier's keys. Token verification and HTTP responses
retain the existing wire formats; application-specific authorization remains the
calling application's responsibility.

`license.IssueOfflineLicenseWithType` accepts an application's explicit signed
offline header type. The original `IssueOfflineLicense` preserves its existing
wire identifier and bytes; verification authenticates the signed header too.

The license helpers are optional. The one-shot `heartpost-agent` command keeps
its existing heartbeat behavior. File locks use real OS locking on Windows as
well as Unix, and releasing a lock keeps the lock file in place.

## Status

Published binaries are on [GitHub Releases](https://github.com/ishizakahiroshi/heartpost/releases)
(linux/amd64, linux/arm64, freebsd/amd64).

## License

Apache License 2.0. See [LICENSE](LICENSE).
