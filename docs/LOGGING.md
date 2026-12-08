---
title: ctrl-exec - Logging Reference
subtitle: Complete reference for structured syslog output from ctrl-exec and ctrl-exec-agent
brand: odcc
---

# ctrl-exec - Logging Reference

This document is the authoritative reference for every structured log line
emitted by `ctrl-exec-dispatcher`, `ctrl-exec-api`, and `ctrl-exec-agent`. It is intended for operators
building log pipelines, alerting rules, SIEM integrations, or audit tooling.

For configuration reference, see REFERENCE.md. For alerting recommendations
and security-relevant actions, see SECURITY-OPERATIONS.md.


## Format Overview

Both binaries emit structured log lines as `key=value` pairs to syslog via
`Sys::Syslog`, using the `daemon` facility. `ACTION=` always appears first.
Remaining fields are in definition order for the emitting code path; their
presence varies by action.

Example lines as they appear in syslog:

```
Mar 13 12:00:01 host ctrl-exec[12345]: ACTION=dispatch SCRIPT=backup HOSTS=db-01,db-02 REQID=a1b2c3d4e5f60001
Mar 13 12:00:02 host ctrl-exec-agent[6789]: ACTION=run SCRIPT=backup EXIT=0 PEER=10.0.0.1 REQID=a1b2c3d4e5f60001
```

Syslog tag
: `ctrl-exec` for lines from the `ctrl-exec` binary and `ctrl-exec-api`.
  `ctrl-exec-agent` for lines from `ctrl-exec-agent`.

Facility
: `daemon` (numeric 3). Priority is `daemon.info`, `daemon.warning`, or
  `daemon.err` depending on severity.

`ACTION=`
: Always first. Identifies the event type. Every other field is
  action-specific.

`REQID=`
: A 16-character lowercase hex string generated per dispatch operation by
  `Engine::gen_reqid()`. The same REQID appears in both the dispatcher log
  and the corresponding agent log, making cross-host correlation possible
  with a single grep. Not present on all actions — see per-action field
  lists below.


## REQID Correlation

To trace a single operation across both sides:

```bash
grep 'REQID=a1b2c3d4e5f60001' /var/log/syslog
```

On the dispatcher side, `ACTION=dispatch` is logged at the start of a
multi-host operation with a shared REQID. Each per-host `ACTION=run` or
`ACTION=ping` uses the same REQID. On the agent side, `ACTION=run` and
`ACTION=ping` are logged with the same REQID when the operation completes.

There is no `ACTION=run` entry on the agent side at the start of script
execution — only at completion. If the dispatcher's `read_timeout` fires
before the script exits, the dispatcher logs an error, but no agent log
entry appears until the script eventually exits. An operator cannot
determine from syslog alone that a script is currently running.


## Remote Forwarding

ctrl-exec writes to the local syslog socket via `Sys::Syslog`; getting those
lines to a central collector is a syslog-daemon concern, not an application
one. Because everything is emitted on the `daemon` facility (see *Format
Overview*), a single selector — `daemon.*` — captures all ctrl-exec,
ctrl-exec-api, and ctrl-exec-agent logging. The `REQID` correlation field is
part of the message text, so it survives forwarding intact: a `grep REQID=…`
at the collector traces an operation across every host that forwarded to it.

On a bare-metal or VM install there is nothing ctrl-exec-specific to do — the
host's existing rsyslog or syslog-ng forwards `daemon.*` like any other
facility. Point it at the collector and ctrl-exec logs follow.

### TLS forwarding with rsyslog

`Sys::Syslog` has no native TLS, so when the transport to the collector must
be encrypted, forward through rsyslog rather than connecting from the
application. rsyslog reads the local socket and forwards `daemon.*` over TLS,
and also buffers on disk if the collector is briefly unreachable. The
forwarding action:

```
global(
    defaultNetstreamDriver="gtls"
    defaultNetstreamDriverCAFile="/etc/ssl/certs/ca-certificates.crt"
)

daemon.* action(
    type="omfwd"
    target="<collector-host>"
    port="6514"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="<collector-host>"
    template="RSYSLOG_SyslogProtocol23Format"
)
```

Port 6514 is the syslog-over-TLS port. `x509/name` validates the collector's
certificate against the system CA bundle and checks its name, so a
publicly-trusted (e.g. Let's Encrypt) collector certificate needs no custom
CA or client certificate when the collector is configured for server-only
(`anon`) authentication.

In containers there is no host syslog daemon, so rsyslog is run inside the
image and configured from `SYSLOG_HOST` / `SYSLOG_PORT` on start. See
`DOCKER.md` (*Remote syslog forwarding*) for the dispatcher and agent
container setup, including why an in-container rsyslog is used in preference
to a direct connection.


## Dispatcher-Side Actions

These actions are emitted by `bin/ctrl-exec-dispatcher` and `bin/ctrl-exec-api` via
`Exec::Engine`, `Exec::Auth`, `Exec::Lock`, and
`Exec::Log`.

### dispatch

Emitted at the start of a multi-host `run` operation, before any per-host
connection is attempted.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `dispatch` |
| SCRIPT | string | Script name from the allowlist |
| HOSTS | string | Comma-separated list of target host strings |
| REQID | hex | Request ID shared across all per-host operations |

```
ACTION=dispatch SCRIPT=backup HOSTS=db-01,db-02 REQID=a1b2c3d4e5f60001
```

### ping (success)

Emitted on successful response to a `/ping` request to one agent.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `ping` |
| TARGET | string | `host:port` of the agent |
| RESULT | string | `ok` |
| RTT | string | Round-trip time, e.g. `42ms` |
| REQID | hex | Request ID |

```
ACTION=ping TARGET=web-01:7443 RESULT=ok RTT=42ms REQID=a1b2c3d4e5f60001
```

### ping (error)

Emitted when a `/ping` request fails or the agent returns an error response.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `ping` |
| TARGET | string | `host:port` |
| ERROR | string | Error description |
| RTT | string | Round-trip time at point of failure |
| REQID | hex | Request ID |

```
ACTION=ping TARGET=web-01:7443 ERROR="read timeout after 60s" RTT=60001ms REQID=a1b2c3d4e5f60001
```

### run (success)

Emitted when a script completes on one agent and a response is received by
the dispatcher. Logged once per host, regardless of the script's exit code.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `run` |
| SCRIPT | string | Script name |
| TARGET | string | `host:port` |
| EXIT | integer | Script exit code |
| RTT | string | Round-trip time including script execution |
| REQID | hex | Request ID |

```
ACTION=run SCRIPT=backup TARGET=db-01:7443 EXIT=0 RTT=1203ms REQID=a1b2c3d4e5f60001
```

### run (error)

Emitted when the dispatcher cannot reach the agent, the connection fails, or
the response cannot be parsed. The script may or may not have run.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `run` |
| SCRIPT | string | Script name |
| TARGET | string | `host:port` |
| ERROR | string | Error description |
| RTT | string | Round-trip time at point of failure |
| REQID | hex | Request ID |

```
ACTION=run SCRIPT=backup TARGET=db-01:7443 ERROR="read timeout after 60s" RTT=60001ms REQID=a1b2c3d4e5f60001
```

### lock-acquire

Emitted in the dispatcher child process when a concurrency lock is
successfully acquired for a `host:script` pair before dispatch.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `lock-acquire` |
| HOST | string | Agent hostname |
| SCRIPT | string | Script name |

```
ACTION=lock-acquire HOST=db-01 SCRIPT=backup
```

For a multi-host dispatch, one `lock-acquire` entry is emitted per host
locked. A dispatch to `db-01` and `db-02` produces two `lock-acquire`
lines. The corresponding `lock-release` names all released hosts in a
single entry.

### lock-release

Emitted when all locks held for a dispatch operation are released after
results have been collected.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `lock-release` |
| HOSTS | string | Comma-separated list of hosts whose locks are released |
| SCRIPT | string | Script name |

```
ACTION=lock-release HOSTS=db-01,db-02 SCRIPT=backup
```

### lock-conflict

Emitted when a dispatch is rejected because the script is already locked
on one or more of the requested hosts.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `lock-conflict` |
| CONFLICTS | string | Comma-separated `host:script` pairs that are locked |

```
ACTION=lock-conflict CONFLICTS=db-01:backup,db-02:backup
```

### renew

Emitted at the start of an automatic agent cert renewal operation. Renewal
is triggered from `ping_all` when a cert is past half-life.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `renew` |
| TARGET | string | `host:port` |
| STATUS | string | `starting` |
| REQID | hex | Request ID for this renewal |

```
ACTION=renew TARGET=web-01:7443 STATUS=starting REQID=b2c3d4e5f6a70002
```

If renewal fails, an ERR entry is emitted instead with an `ERROR` field
and no `STATUS`.

### renew-complete

Emitted when agent cert renewal completes successfully and the new expiry
has been recorded in the registry.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `renew-complete` |
| TARGET | string | `host:port` |
| EXPIRY | string | New cert expiry as returned by openssl (e.g. `Mar 13 12:00:00 2027 GMT`) |
| REQID | hex | Request ID |

```
ACTION=renew-complete TARGET=web-01:7443 EXPIRY="Mar 13 12:00:00 2027 GMT" REQID=b2c3d4e5f6a70002
```

### capabilities (error)

Emitted when a capabilities query to an agent fails.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `capabilities` |
| TARGET | string | `host:port` |
| ERROR | string | Error description |
| RTT | string | Round-trip time |

```
ACTION=capabilities TARGET=web-01:7443 ERROR="connection refused" RTT=5ms
```

On success, `capabilities` is logged at INFO with `SCRIPTS` (count) and
`RTT` in place of `ERROR`.

### auth (dispatcher-side)

The dispatcher-side auth hook is called before every `run` and `ping`
operation. Results are logged by `Exec::Auth`. All variants use the
`auth` action.

Priority
: INFO (pass), WARNING (deny), ERR (error)

Fields present on all auth log lines

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `auth` |
| RESULT | string | `pass`, `deny`, or `error` |
| AUTHACTION | string | The dispatcher operation: `run` or `ping` |
| USER | string | Username from the request, or `(none)` if absent |
| IP | string | Source IP (`127.0.0.1` for CLI callers) |

Additional fields by variant

`RESULT=pass, REASON=no-hook-cli`
: No hook configured; caller is the CLI. CLI access is gated by system
  permissions. Unconditional pass.

`RESULT=pass, REASON=no-hook-allow`
: No hook configured; `api_auth_default = allow` in `ctrl-exec.conf`.
  API caller authorised without a hook.

`RESULT=deny, REASON=no-hook-deny`
: No hook configured; `api_auth_default = deny` (the default). All API
  requests are rejected until a hook is configured.

`RESULT=pass` (hook ran, exit 0)
: Hook executed and returned 0. No REASON field.

`RESULT=deny, REASON=<text>` (hook ran, non-zero exit)
: Hook returned a non-zero exit code. REASON values: `denied` (exit 1),
  `bad credentials` (exit 2), `insufficient privilege` (exit 3), or
  `hook exited N` for other exit codes.

`RESULT=error, REASON=hook-not-executable`
: The configured hook file is missing or not executable. Additional field:
  `HOOK=<path>`. Priority is ERR.

```
ACTION=auth RESULT=pass AUTHACTION=run USER=alice IP=127.0.0.1
ACTION=auth RESULT=deny REASON=denied AUTHACTION=run USER=alice IP=127.0.0.1
ACTION=auth RESULT=error REASON=hook-not-executable HOOK=/etc/ctrl-exec-dispatcher/auth-hook IP=127.0.0.1
```

### auth-caller-name (dispatcher-side)

The hook allowed the call and its stdout named a caller that was not used.
Priority WARNING; the call stays allowed, without a name. The value is never
logged.

`RESULT=dropped, REASON="invalid name"`
: The `caller=` line's name is not 1-64 characters of `A-Z a-z 0-9 . _ @ -`.

`RESULT=dropped, REASON="more than one caller= line"`
: The hook printed several `caller=` lines.

```
ACTION=auth-caller-name REASON="invalid name" RESULT=dropped
```

### pair-denied (dispatcher-side)

Emitted by the dispatcher binary when a pairing request approval is
explicitly denied.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-denied` |
| REQID | hex | Pairing request ID |

### pair-timeout (dispatcher-side)

Emitted in background pairing mode when the timeout expires before approval
arrives.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-timeout` |
| REQID | hex | Pairing request ID |

### pairing-mode-start

Emitted when `ced pairing-mode` starts and the listener is ready
on port 7444.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pairing-mode-start` |
| PORT | integer | Port the pairing listener is bound to |

```
ACTION=pairing-mode-start PORT=7444
```

### pairing-mode-stop

Emitted when `ced pairing-mode` is stopped (Ctrl-C, SIGTERM, or
the operator types `quit`).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pairing-mode-stop` |

```
ACTION=pairing-mode-stop
```

### pair-request

Emitted when an agent submits a pairing CSR and the request is accepted
into the queue.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-request` |
| AGENT | string | Hostname supplied by the agent |
| IP | string | Source IP of the agent connection |
| REQID | hex | Pairing request ID |
| STATUS | string | `pending` |
| CERT_MODE | string | `keep` when the agent keeps its certificate (already paired with another dispatcher, 0.14); absent otherwise |
| AGENT_CA | hex | With `CERT_MODE=keep`: SHA-256 fingerprint of the CA that issued the agent's certificate |

```
ACTION=pair-request AGENT=web-01 IP=10.0.0.5 REQID=a1b2c3d4e5f60001 STATUS=pending
```

### pair-reject

Emitted when an incoming pairing connection is refused because the queue
is at the `pairing_max_queue` limit. The connection is closed immediately.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-reject` |
| IP | string | Source IP of the rejected connection |
| REASON | string | `queue-full`, or `kept-cert-invalid` (an agent's certificate offered for keeping was refused; ERROR says why) |
| ERROR | string | With `kept-cert-invalid`: the check that failed |

```
ACTION=pair-reject IP=10.0.0.5 REASON=queue-full
```

### pair-approve

Emitted when the operator approves a pending pairing request. The signed
cert is written for the waiting agent connection to pick up.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-approve` |
| AGENT | string | Hostname of the approved agent |
| REQID | hex | Pairing request ID |
| CERT_MODE | string | `keep`: nothing was signed, the agent keeps its certificate (absent for an ordinary approval) |
| AGENT_CA | hex | With `CERT_MODE=keep`: fingerprint of the agent's issuing CA |
| PINNED | integer | With `CERT_MODE=keep`: 1 when that CA was pinned in the registry entry, 0 when it is this dispatcher's own CA |

```
ACTION=pair-approve AGENT=web-01 REQID=a1b2c3d4e5f60001
```

### pair-deny

Emitted when the operator explicitly denies a pending pairing request, and
(0.14.30) when the pairing listener stops while a request is still waiting for
approval: the request is denied and the waiting agent is told
`pairing listener stopped`.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-deny` |
| AGENT | string | Hostname of the denied agent |
| REQID | hex | Pairing request ID |
| REASON | string | Only when the listener stopped: `listener-stopped` |

```
ACTION=pair-deny AGENT=web-01 REQID=a1b2c3d4e5f60001
ACTION=pair-deny AGENT=web-02 REQID=a1b2c3d4e5f60002 REASON=listener-stopped
```

### unpair

Emitted when an agent is removed from the registry via `ced unpair`.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `unpair` |
| AGENT | string | Hostname of the removed agent |
| EXPIRY | string | Cert expiry date — the window during which the cert remains valid |

```
ACTION=unpair AGENT=db-01 EXPIRY="Mar 13 12:00:00 2026 GMT"
```

### config-dir

Emitted by `ced` and `ctrl-exec-api` at start when `/etc/ctrl-exec` (the
pre-0.13 config directory) is present and is not the symlink to
`/etc/ctrl-exec-dispatcher`. Not emitted on a fresh or migrated host.

`RESULT=in-place`: the real config (`ctrl-exec.conf` and `ca.key`) is still at
`/etc/ctrl-exec` and `/etc/ctrl-exec-dispatcher` is absent or only the seeded
example (or `ctrl-exec.conf` without `ca.key` is there and
`/etc/ctrl-exec-dispatcher` is absent). It is used where it is. INFO when `/etc/ctrl-exec` is a mount point
(a container volume: remount it at the new path at leisure), WARNING otherwise
(the package upgrade or `install.sh` would have moved it).

`RESULT=refused`: the two directories are ambiguous (both hold a CA, the old
one holds none while the new one exists, or it is a symlink elsewhere). The process prints both paths on
stderr and exits 78.

Priority
: INFO or WARNING (`in-place`), ERR (`refused`)

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `config-dir` |
| RESULT | string | `in-place` or `refused` |
| OLD | string | The old directory |
| NEW | string | The new directory |
| MOUNT | integer | `in-place` only: 1 when the old directory is a mount point |
| REASON | string | `in-place` only: what to do about it |

```
ACTION=config-dir MOUNT=1 NEW=/etc/ctrl-exec-dispatcher OLD=/etc/ctrl-exec REASON="config is a mount at /etc/ctrl-exec; it works there, and can be mounted at /etc/ctrl-exec-dispatcher at leisure" RESULT=in-place
```

### config-migrated

Emitted once, by the package postinst or `install.sh`, when it moved a real
`/etc/ctrl-exec` to `/etc/ctrl-exec-dispatcher` (leaving a symlink at the old
name and pointing the paths in `ctrl-exec.conf` at the new directory).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `config-migrated` |
| OLD | string | The old directory |
| NEW | string | The new directory |
| SEEDED | string | Present when a seeded new directory was kept aside: where |

```
ACTION=config-migrated NEW=/etc/ctrl-exec-dispatcher OLD=/etc/ctrl-exec SEEDED=/etc/ctrl-exec-dispatcher.seeded
```


## API-Side Actions

These actions are emitted by `bin/ctrl-exec-api` via `Exec::API`
under the syslog tag `ctrl-exec-api`.

### api-start

Emitted once when `ctrl-exec-api` starts and the HTTP server is ready.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `api-start` |
| PORT | integer | Port the API is listening on |
| BIND | string | Address the API is bound to (e.g. `127.0.0.1` or `0.0.0.0`) |
| TLS | string | `yes` if TLS is active, `no` for plain HTTP |

```
ACTION=api-start PORT=7445 BIND=127.0.0.1 TLS=no
```

### api-stop

Emitted when `ctrl-exec-api` receives SIGTERM or SIGINT and exits cleanly.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `api-stop` |

```
ACTION=api-stop
```

### api-request

Emitted for every incoming HTTP request, before auth is evaluated.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `api-request` |
| METHOD | string | HTTP method (`GET`, `POST`) |
| PATH | string | Request path (e.g. `/run`, `/ping`) |
| PEER | string | Source IP of the caller |
| LEN | integer | `Content-Length` of the request body (0 for GET) |

```
ACTION=api-request METHOD=POST PATH=/run PEER=127.0.0.1 LEN=87
```

### status-read

Emitted by `ctrl-exec-api` once for every `GET /status/{reqid}` read, after the
`status` auth check, so each read of a run's output is attributable. The caller
sees `200` for `served` and the same generic `404` for `denied` and `not-found`;
the log distinguishes them for the operator. The auth token and the run's output
are never logged.

Priority
: INFO (`served`, `not-found`), WARNING (`denied`), ERR (`error`)

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `status-read` |
| RESULT | string | `served`, `denied` (auth hook refused), `not-found` (no such reqid) or `error` (run store unreadable) |
| USER | string | Username given to the auth hook; a GET carries none, so normally `(none)` |
| IP | string | Source IP of the caller |
| REQID | hex | The run being read |
| SUBMITTER | string | Username recorded when the run was submitted, or `(none)` (unknown reqid, or a run recorded without one) |

```
ACTION=status-read IP=192.0.2.9 REQID=a1b2c3d4e5f60001 RESULT=denied SUBMITTER=alice USER=(none)
```

### stop-run

Emitted by `ctrl-exec-api` for every `POST /stop/{reqid}`, after the `stop`
auth check, as `status-read` is for a read. The caller sees `200` for `served`
and the same generic `404` for `denied` and `not-found`; a sync run is `409`.

Priority
: INFO (`served`, `not-found`, `sync`), WARNING (`denied`), ERR (`error`)

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `stop-run` |
| RESULT | string | `served`, `denied` (auth hook refused), `not-found`, `sync` (not an async run) or `error` |
| USER | string | Always `(none)` |
| IP | string | Source IP of the caller |
| REQID | hex | The run being stopped |
| SUBMITTER | string | Username recorded when the run was submitted, or `(none)` |

```
ACTION=stop-run IP=192.0.2.9 REQID=a1b2c3d4e5f60001 RESULT=served SUBMITTER=alice USER=(none)
```

### stop

Emitted for each host of a stop. On the agent (`POST /stop/<reqid>`), INFO or,
for a reqid that is not the calling dispatcher's, WARNING, with `PEER`,
`DISPATCHER`, `REQID` and `RESULT` (`stopped`, `stopping`, `finished` or
`unknown`; `unknown` also covers another dispatcher's run). On the dispatcher
(`ced stop`, the API), one line per host with `TARGET`, `STATUS` (the same
values, or `unsupported` for an agent without stop), `RTT` and `REQID`; a
transport failure is ERR with `ERROR`. A run the agent stops also logs
`ACTION=run-stopped REASON=requested` (WARNING) on the agent.

```
ACTION=stop DISPATCHER=ctrl-exec REQID=a1b2c3d4e5f60001 RESULT=stopped PEER=192.0.2.1
```

### run-store-fail

Emitted when the result of a `/run` operation cannot be written to the
result store at `/var/lib/ctrl-exec/runs/`. The run itself succeeded;
only the stored result for `GET /status/{reqid}` is unavailable.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `run-store-fail` |
| REQID | hex | Request ID of the affected run |
| ERROR | string | Error description |

```
ACTION=run-store-fail REQID=a1b2c3d4e5f60001 ERROR="No space left on device"
```


## Agent-Side Actions

These actions are emitted by `bin/ctrl-exec-agent` and the modules it
calls: `Exec::Auth`, `Exec::Agent::Config`,
`Exec::RateLimit`, and `Exec::Agent::Runner`.

### start

Emitted once when the agent starts and begins listening.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `start` |
| PORT | integer | Port the agent is listening on |

```
ACTION=start PORT=7443
```

### allowlist-reload

Emitted when the agent reloads `agent.conf` and `scripts.conf`: on SIGHUP
(`REASON=signal`), or before handling a connection when either file changed
on disk since it was last read (`REASON=changed`, once per change). What the
reload finds is logged as usual (`allowlist-skip`, `reload-fail`,
`reload-note`).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `allowlist-reload` |
| REASON | string | `changed` or `signal` |

```
ACTION=allowlist-reload REASON=changed
```

### config-nonascii-space

Emitted once per load of `agent.conf` or `scripts.conf` that held non-ASCII
spaces (U+00A0, U+2000 to U+200A, U+202F; typically pasted from a terminal or
chat UI). They are read as ordinary spaces, by the agent and the executor
alike; nothing else changes. Clean the file to stop the notice.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `config-nonascii-space` |
| FILE | string | The file |
| LINES | integer | How many lines held them |
| REASON | string | What was done |

```
ACTION=config-nonascii-space FILE=/etc/ctrl-exec-agent/scripts.conf LINES=1 REASON="non-ASCII spaces (such as U+00A0) read as ordinary spaces"
```

### ping (agent-side)

Emitted on each successful `/ping` request received and processed by the
agent.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `ping` |
| PEER | string | IP address of the connecting dispatcher |
| DISPATCHER | string | Id of the matched trusted dispatcher |
| REQID | hex | Request ID from the dispatcher |

```
ACTION=ping PEER=10.0.0.1 DISPATCHER=ctrl-exec-primary REQID=a1b2c3d4e5f60001
```

### run (agent-side)

Emitted when a script exits. Logged at script completion, not at the start
of execution.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `run` |
| SCRIPT | string | Script name from the allowlist |
| EXIT | integer | Script exit code |
| PEER | string | IP address of the connecting dispatcher |
| DISPATCHER | string | Id of the matched trusted dispatcher |
| REQID | hex | Request ID from the dispatcher |
| CALLER | string | The caller the dispatcher's auth hook named (`caller=<name>`), present only when the script got it as `ENVEXEC_CALLER_NAME`; also on `ACTION=run-async` |

```
ACTION=run SCRIPT=backup EXIT=0 PEER=10.0.0.1 DISPATCHER=ctrl-exec-primary REQID=a1b2c3d4e5f60001
ACTION=run CALLER=alice DISPATCHER=ctrl-exec-primary EXIT=0 PEER=10.0.0.1 REQID=a1b2c3d4e5f60002 SCRIPT=backup
```

### caller-name (agent-side)

A caller name the agent did not hand to the script. Priority WARNING; the run
itself proceeds without the name. The value is never logged.

`RESULT=dropped, REASON="invalid name"`
: The run body's `caller_name` is not 1-64 characters of `A-Z a-z 0-9 . _ @ -`.
  Fields: `SCRIPT`, `PEER`, `DISPATCHER`, `REQID`.

`RESULT=dropped, REASON="executor does not support caller names; restart ctrl-exec-executor.service"`
: The running executor predates caller names (it was not restarted after the
  upgrade). It refused the run before starting anything; the agent sent it
  again without the name. Fields: `SCRIPT`, `PEER`, `REQID`.

```
ACTION=caller-name REASON="invalid name" RESULT=dropped DISPATCHER=ctrl-exec-primary PEER=10.0.0.1 REQID=a1b2c3d4e5f60001 SCRIPT=backup
```

A non-zero `EXIT` value is still logged at INFO priority — the agent
reports what the script returned, not whether the operator considers it a
failure. Alert on the `EXIT` value itself, not on the priority level. The
agent-side log is the authoritative source for exit codes; the
dispatcher-side `run` entry may show a transport-level error in the
`ERROR` field instead of the script's exit code if the connection was
interrupted.

### auth (agent-side)

The agent-side auth hook is called after allowlist validation on every
`/run` request. The same action name and field structure as the
dispatcher-side auth log. See the auth description under ctrl-exec-Side
Actions for the full field and variant reference.

On the agent side:

- `AUTHACTION` is always `run` (the agent hook is not called for `/ping`)
- `IP` is the dispatcher's source IP, not `127.0.0.1`
- `REASON=no-hook-cli` does not occur — the agent has no CLI caller path

### deny

Emitted when a `/run` request is rejected. Two distinct causes produce this
action: the script name is not in the allowlist, or the agent-side auth
hook denied the request.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `deny` |
| SCRIPT | string | Script name from the request |
| PEER | string | IP address of the connecting dispatcher |
| REQID | hex | Request ID |
| REASON | string | The auth hook's denial reason, or one of the agent's own: `invalid input`, `input does not fit mode`, `async run of an output=confidential script` (T-053). Absent for an allowlist denial |

Allowlist denial (no REASON field; the reason is in the `allowlist-skip` line
logged when the allowlist loaded, and in the error returned to the caller):

```
ACTION=deny SCRIPT=unknown-script PEER=10.0.0.1 REQID=a1b2c3d4e5f60001
```

Auth hook denial (REASON field present):

```
ACTION=deny REASON=denied SCRIPT=backup PEER=10.0.0.1 REQID=a1b2c3d4e5f60001
```

To distinguish between the two in log processing: allowlist denials have
no REASON field; hook denials always have one, and so do the agent's own
refusals listed in the table.

### serial-reject

Emitted when the dispatcher's cert serial does not match the stored value
on the agent. Applied to both `/run` and `/ping` requests.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-reject` |
| PEER | string | IP address of the connecting host |
| PEER_SERIAL | string | Lowercase hex cert serial of the connecting peer |
| REQID | hex | Request ID, or `(none)` if not yet read from the request body |

```
ACTION=serial-reject PEER=10.0.0.1 PEER_SERIAL=deadbeef REQID=(none)
```

This should not occur during normal operation after a complete rotation
broadcast. Treat as a security signal requiring investigation.

### result-deny

Emitted when a trusted dispatcher requests a `/result` for an async run it
does not own. The async result store is partitioned by owner
(`/var/lib/ctrl-exec-agent/runs/<dispatcher-id>/<reqid>.json`), so a
dispatcher may only retrieve its own runs. The agent returns a 404 unknown
response rather than disclosing the existence of another dispatcher's run.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `result-deny` |
| PEER | string | IP address of the connecting dispatcher |
| DISPATCHER | string | Id of the matched trusted dispatcher making the request |
| REQID | hex | Request ID of the run that was requested |
| REASON | string | `not-owner` |

```
ACTION=result-deny PEER=10.0.0.1 DISPATCHER=ctrl-exec-secondary REQID=a1b2c3d4e5f60001 REASON=not-owner
```

### rotate (agent-side)

Emitted by the agent's built-in `/rotate-serial` handler when it adds or
removes a serial in its trusted-dispatcher map. The dispatcher identity is
derived from the caller's authenticated cert serial, so the agent only ever
rewrites the map under the calling dispatcher's own identity.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `rotate` |
| SERIAL_ACTION | string | `add` or `remove` |
| DISPATCHER | string | Id of the calling dispatcher (derived from its cert serial) |
| SERIAL | string | The serial being added or removed |

```
ACTION=rotate SERIAL_ACTION=add DISPATCHER=ctrl-exec-primary SERIAL=0a1b2c3d
```

### revoked-cert

Emitted when a connecting peer presents a certificate whose serial appears
in the agent's revocation list (`revoked_serials`).

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `revoked-cert` |
| PEER | string | IP address of the connecting host |
| SERIAL | string | Lowercase hex serial of the revoked cert |

```
ACTION=revoked-cert PEER=10.0.0.1 SERIAL=deadbeef01234567
```

### tls-failure

Emitted when a TLS handshake fails. The peer may be an unauthenticated
host, a host with an expired cert, a host whose cert was not signed by
the deployment CA, or a client that connected and never completed the
handshake (the agent allows 5 seconds for it; the reason is then
`Connection timed out`). The agent accepts the TCP connection before the
handshake, so `PEER` is always the connecting host's address.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `tls-failure` |
| PEER | string | IP address of the connecting host |
| REASON | string | SSL error string from `IO::Socket::SSL` |

```
ACTION=tls-failure PEER=203.0.113.5 REASON="SSL accept attempt failed error:..."
```

When the peer's certificate failed verification because it has no Authority
Key Identifier and two CAs in the agent's bundle have its issuer's name, while
one of them did sign it (a dispatcher certificate issued before 0.14 on an
OpenSSL 1.1 host, next to another pre-0.14 CA), `REASON` goes on to say so and
how to fix it: `... certificate verify failed - the dispatcher certificate
(serial 7d2) predates 0.14: it has no Authority Key Identifier and its CA has
the same name (CN=ctrl-exec CA) as another CA this agent trusts, so it is not
compatible. Upgrade that dispatcher to 0.14 or later and run
'ctrl-exec-dispatcher rotate-cert' there (an upgrade alone keeps the old
certificate), then pair this agent with it again: sudo ctrl-exec-agent
request-pairing --dispatcher <that-dispatcher>`. The handshake is refused
either way; see TROUBLESHOOTING.md.

TLS failures also update the probe rate counter for the peer IP. If the
probe threshold is crossed, a `rate-block` is emitted and later connections
from that IP are answered `429` (a paired dispatcher is exempt). A plain TCP
connect-and-close, such as a load balancer's TCP health check, is a failed
handshake and counts the same way.

### accept-error

Emitted when the TCP `accept()` itself fails for a reason that is neither
retried (`EINTR`, `EAGAIN`, `ECONNABORTED`) nor fatal - for example file
descriptor exhaustion. There is no peer and no handshake, so nothing is counted
for the probe limit.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `accept-error` |
| REASON | string | System error string from `$!` |

### accept-fatal

Emitted when the server socket's `accept()` call returns a fatal error
(not a TLS handshake failure). A fatal accept error causes the agent's
main loop to exit.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `accept-fatal` |
| PEER | string | Peer address at point of failure, or `unknown` |
| REASON | string | System error string from `$!` |

```
ACTION=accept-fatal PEER=unknown REASON="Bad file descriptor"
```

### ip-block

Emitted when a connecting IP is not in the `allowed_ips` list configured
in `agent.conf`. The connection is dropped before the TLS handshake.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `ip-block` |
| PEER | string | IP address of the blocked connection |

```
ACTION=ip-block PEER=203.0.113.5
```

### rate-block

Emitted when a source IP is blocked by the volume or probe rate limiter.
One entry is logged when the threshold is first crossed; subsequent
connections from the same IP during the block window are silently dropped
without additional log entries.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `rate-block` |
| PEER | string | IP address of the blocked source |
| REASON | string | `volume` or `probe` |

```
ACTION=rate-block PEER=10.0.0.1 REASON=volume
ACTION=rate-block PEER=10.0.0.1 REASON=probe
```

Volume threshold: more than `rate_limit_volume` connections within the
volume window. Default: 10 connections in 60 seconds, 5-minute block.

Probe threshold: more than `rate_limit_probe` TLS handshake failures within
the probe window. Default: 3 failures in 600 seconds, 1-hour block.

### rate-evict

Emitted when an entry is removed from the in-memory rate limit table to
make room for a new source IP (LRU eviction). The rate limit table has a
maximum of 1000 entries. The evicted entry is the one with the earliest
`blocked_until` timestamp (or no block at all).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `rate-evict` |
| COUNT | integer | The table capacity ceiling that triggered eviction (always 1000) |

```
ACTION=rate-evict COUNT=1000
```

### capabilities (agent-side, deny)

Emitted when a `/capabilities` request is rejected. Two variants exist.

`capabilities-deny` — serial mismatch:

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `capabilities-deny` |
| PEER | string | IP address of the connecting host |
| PEER_SERIAL | string | Serial of the connecting cert |
| REASON | string | `serial-mismatch` |

`capabilities-deny` — auth hook denied:

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `capabilities-deny` |
| PEER | string | IP address |
| REASON | string | Hook denial reason |

```
ACTION=capabilities-deny PEER=10.0.0.1 PEER_SERIAL=deadbeef REASON=serial-mismatch
ACTION=capabilities-deny PEER=10.0.0.1 REASON=denied
```

### capabilities-no-serial

Emitted when the agent has no trusted dispatchers stored and the serial
check on `/capabilities` is therefore skipped. The request proceeds but the
restriction is not enforced.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `capabilities-no-serial` |
| PEER | string | IP address |
| REASON | string | `no trusted dispatchers stored - re-pair to enable restriction` |

```
ACTION=capabilities-no-serial PEER=10.0.0.1 REASON="no trusted dispatchers stored - re-pair to enable restriction"
```

Re-pair the agent to populate the trusted-dispatcher map and enable the restriction.

### capabilities (agent-side, success)

Emitted when a `/capabilities` request is processed and a response is sent.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `capabilities` |
| PEER | string | IP address |
| DISPATCHER | string | Id of the matched trusted dispatcher |
| SCRIPTS | integer | Number of scripts in the allowlist response |

```
ACTION=capabilities PEER=10.0.0.1 DISPATCHER=ctrl-exec-primary SCRIPTS=5
```

### audit (agent-side)

Emitted when a `/audit` request (the capability audit, `ced audit`) is
answered (`audit`, INFO) or refused (`audit-deny`, WARNING). The fields are
those of `capabilities` and `capabilities-deny` above: `audit` carries PEER,
DISPATCHER and SCRIPTS (the scripts reported); `audit-deny` carries PEER and
PEER_SERIAL with REASON `serial-mismatch` or `no trusted dispatchers stored`,
or PEER, DISPATCHER and the hook's REASON when the auth hook denied action
`audit`.

```
ACTION=audit PEER=10.0.0.1 DISPATCHER=ctrl-exec-primary SCRIPTS=5
ACTION=audit-deny PEER=10.0.0.1 DISPATCHER=ctrl-exec-primary REASON=denied
```

### audit (dispatcher-side)

Emitted by `ced audit` and the API's `/audit` per agent: INFO with TARGET and
SCRIPTS when the agent answered; WARNING with RESULT `unsupported` (an agent
older than 0.14.13) or `denied` and ERROR; ERR with RESULT `error` when the
agent could not be reached.

```
ACTION=audit SCRIPTS=4 TARGET=agent-01:7443
ACTION=audit ERROR="the agent has no /audit endpoint (older than 0.14.13)" RESULT=unsupported TARGET=agent-02:7443
```

### pair-complete

Emitted by the agent when a pairing request is approved and the certificate
is stored successfully.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-complete` |
| STATUS | string | `approved` |
| DISPATCHER | string | Id of the dispatcher, as delivered at pairing |
| DISPATCHER_HOST | string | Hostname or IP of the dispatcher that was contacted |
| CERT_MODE | string | `new` (a certificate was delivered and stored) or `keep` (the agent kept its key and certificate; pairing with another dispatcher, 0.14) |

```
ACTION=pair-complete STATUS=approved CERT_MODE=keep DISPATCHER=d2 DISPATCHER_HOST=d2.example.com
```

### pair-keep-unsupported

Emitted by the agent when it asked a dispatcher to keep its existing
certificate (it is already paired with another dispatcher) and the dispatcher
did not confirm it would - a dispatcher older than 0.14, which would sign a new
certificate. The agent withdraws and stores nothing.

Priority
: WARNING

Fields: `ACTION`, `DISPATCHER_HOST`, `REQID` (the request left pending on the
dispatcher, to deny).

### ca-bundle-reload

Emitted by the agent when its CA bundle (`ca` in `agent.conf`) changed on disk
- a pairing appended a dispatcher's CA - and the TLS listener was given the new
set of CAs without a restart. At WARNING, with PATH and REASON, when the file
held no readable certificate and the listener kept the CAs it had.

Priority
: INFO (WARNING when the bundle was unreadable)

Fields: `ACTION`, `CAS` (number of CAs now trusted; INFO), `PATH`, `REASON`
(WARNING).

```
ACTION=ca-bundle-reload CAS=2
```

### pair-denied (agent-side)

Emitted in background pairing mode when the dispatcher explicitly denies
the request.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-denied` |
| REQID | hex | Pairing request ID |
| REASON | string | Denial reason from the dispatcher response |

```
ACTION=pair-denied REQID=00c9845e0001 REASON=denied
```

### pair-code (agent-side)

Emitted by `request-pairing` once the dispatcher has queued the request, so
the pairing code can be read from the log while the request waits. The code is
a verification code both sides display, not a secret.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-code` |
| REQID | hex | Pairing request ID |
| CODE | string | The 6-digit pairing code |
| CODE_VERSION | integer | `2`, or `1` for a dispatcher older than 0.13 |
| DISPATCHER_HOST | string | The dispatcher the request went to |
| STATUS | string | `pending` |

```
ACTION=pair-code CODE=482917 CODE_VERSION=2 DISPATCHER_HOST=d1.example.com REQID=00c9845e0001 STATUS=pending
```

### pair-wait (agent-side)

Emitted by `request-pairing --wait` once for each reason it waits for, when the
reason first holds or changes, not on every retry.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-wait` |
| REASON | string | Why it waits: `pairing mode is closed on the dispatcher`, `the dispatcher cannot be reached`, or `the dispatcher cannot be reached (is pairing mode open?)` |
| DISPATCHER_HOST | string | The dispatcher |

```
ACTION=pair-wait DISPATCHER_HOST=d1.example.com REASON="the dispatcher cannot be reached (is pairing mode open?)"
```

### pair-approve-refused

Emitted when `approve` was given `--expect-name`, `--expect-ip` or
`--expect-code` and the request did not match: nothing was approved and the
request stays pending (exit status 4).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-approve-refused` |
| REQID | hex | Pairing request ID |
| FIELDS | string | The expectations that differed: `name`, `ip`, `code`, comma-separated |

```
ACTION=pair-approve-refused FIELDS=code,ip REQID=a1b2c3d4e5f60001
```

### pair-timeout (agent-side)

Emitted in background pairing mode when the timeout expires before approval
arrives.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `pair-timeout` |
| REQID | hex | Pairing request ID |

```
ACTION=pair-timeout REQID=00c9845e0001
```

### allowlist-skip

Emitted at agent startup and on each reload (SIGHUP, or a changed file), once per `scripts.conf`
entry that was skipped, with the reason a run of that name is refused with
(`script not permitted: <reason>`). Entries with no usable name (malformed
lines) are reported by `config-warn` only.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `allowlist-skip` |
| SCRIPT | string | Script name from `scripts.conf` |
| REASON | string | Why it was skipped, e.g. path not under `script_dirs`, not absolute, two paths, path or profile name too long, no path, `profile '<name>' is not defined in agent.conf` |

```
ACTION=allowlist-skip REASON="'/srv/scripts/agent-cert-deploy.sh' is not under script_dirs (/opt/ctrl-exec-scripts)" SCRIPT=agent-cert-deploy
```

### allowlist-unknown-option

Emitted at agent startup and on each reload, once per unknown `key=value`
option on an allowlisted `scripts.conf` entry (any key other than `profile`,
`input`, `output`, `dispatchers` and its alias `dispatcher`). The option is
ignored and the entry runs as before; the line points at a likely misspelling.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `allowlist-unknown-option` |
| NAME | string | Script name from `scripts.conf` |
| OPTION | string | The unknown key |

```
ACTION=allowlist-unknown-option NAME=report OPTION=timeout
```

### allowlist-unknown-dispatcher

Emitted at agent startup and on each reload, once per id in a `scripts.conf`
`dispatchers=` list that no entry in the trusted-dispatcher map has. The entry
is kept; it runs for that id once a dispatcher is paired under it.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `allowlist-unknown-dispatcher` |
| SCRIPT | string | Script name from `scripts.conf` |
| DISPATCHER | string | The id not in the trusted map |
| REASON | string | Explanation |

```
ACTION=allowlist-unknown-dispatcher DISPATCHER=d2 REASON="dispatchers= names 'd2', which is not in the trusted-dispatcher map; it runs for that id once a dispatcher is paired with it" SCRIPT=report
```

### config-warn

Emitted at startup (or SIGHUP reload) when `agent.conf` or `scripts.conf`
contains an entry that is invalid but non-fatal. The problematic entry is
skipped and loading continues.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `config-warn` |
| ENTRY or KEY | string | The offending entry or config key |
| MSG | string | Description of the problem |

Three variants:

`allowed_ips` entry with an unsupported CIDR prefix length:

```
ACTION=config-warn ENTRY=10.0.0.0/20 MSG="unsupported prefix length"
```

`rate_limit_volume` or `rate_limit_probe` with invalid format:

```
ACTION=config-warn KEY=rate_limit_volume MSG="invalid format, expected limit/window/block - using defaults"
```

An invalid `script_path` (T-074); scripts get the default `PATH`, and the
executor writes the same reason to its stderr:

```
ACTION=config-warn KEY=script_path MSG="invalid script_path (entry 2 is empty) - using the default PATH"
```

### stdin-timeout

Emitted when the agent times out writing the JSON context to a script's
stdin pipe. The script did not consume the pipe buffer within
`stdin_timeout` seconds (default 10). The write end is closed, delivering
EOF to the script. The script continues running.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `stdin-timeout` |
| BYTES | integer | Number of bytes that were not written at timeout |

```
ACTION=stdin-timeout BYTES=1024
```

Occasional occurrences from scripts that discard stdin are harmless.
Repeated occurrences from the same script indicate the script is hanging
before reading stdin or the context payload is unusually large.

### revoked-serials-absent

Emitted at agent startup when the file specified by `revoked_serials` in
`agent.conf` does not exist. The agent proceeds normally, treating the
absent file as an empty revocation list.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `revoked-serials-absent` |
| PATH | string | The configured path that was not found |
| REASON | string | `file not found - no serials revoked` |

```
ACTION=revoked-serials-absent PATH=/etc/ctrl-exec-agent/revoked-serials REASON="file not found - no serials revoked"
```

This is informational. An absent file is the expected state on a freshly
paired agent. `config-warn` is produced only for malformed entries within
the file if it does exist.

### trusted-map-upgrade

Emitted by the agent when it loads a trusted-dispatcher map written before
0.14 (`<hex-serial> <dispatcher-id>` lines) and gives each such line the
fingerprint of the CA in its CA bundle (`ca` in `agent.conf`), rewriting the
map in the `<ca-fingerprint> <hex-serial> <dispatcher-id>` form. Happens once,
on the first start (or reload, or pairing) after the upgrade. When the map
cannot be rewritten the upgrade holds in memory and the event is logged at
WARNING with ERROR; it is tried again on the next load.

Priority
: INFO (WARNING when the rewrite failed)

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `trusted-map-upgrade` |
| PATH | string | The trusted-dispatcher map |
| ENTRIES | integer | Number of two-field lines upgraded (INFO only) |
| CA | string | Fingerprint(s) of the CA(s) recorded, comma-separated (INFO only) |
| ERROR | string | Why the rewrite failed (WARNING only) |

```
ACTION=trusted-map-upgrade CA=3f9a...c1d2 ENTRIES=1 PATH=/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers
```


## Rotation Actions

These actions are emitted by `Exec::Rotation` under the syslog tag
`ctrl-exec-dispatcher`. They cover the dispatcher cert lifecycle: expiry checking,
rotation, and serial broadcast to agents.

### cert-check

Emitted each time the internal check loop evaluates the dispatcher cert
expiry. Frequency is controlled by `cert_check_interval` (default 4 hours).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-check` |
| DAYS_LEFT | integer | Days remaining on the dispatcher cert |
| THRESHOLD | integer | `cert_renewal_days` threshold from config |

```
ACTION=cert-check DAYS_LEFT=120 THRESHOLD=90
```

### cert-renewal-start

Emitted when the cert expiry check finds the cert within the renewal
threshold and initiates rotation.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-renewal-start` |
| DAYS_LEFT | integer | Days remaining at the point rotation was triggered |

```
ACTION=cert-renewal-start DAYS_LEFT=85
```

### cert-rotated

Emitted when a rotation has staged its new cert (`<cert>.next`) and marked
all agents pending for the serial broadcast. The served cert changes only
after the broadcast (`cert-switch`).

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-rotated` |
| OLD_SERIAL | string | Lowercase hex serial of the previous cert |
| NEW_SERIAL | string | Lowercase hex serial of the new cert |
| OVERLAP_EXPIRES | string | ISO 8601 UTC timestamp when the overlap window closes |
| AGENTS | integer | Number of agents marked pending for serial broadcast |
| KEPT_PREVIOUS | string | Present when the last rotation's overlap window was still open with agents pending: the serial of the previous cert that was kept for the broadcast instead of OLD_SERIAL's (OLD_SERIAL is then retired with it) |

```
ACTION=cert-rotated OLD_SERIAL=09abcdef NEW_SERIAL=0a1b2c3d OVERLAP_EXPIRES=2026-04-13T14:30:00Z AGENTS=12
```

### cert-switch

Emitted when a rotation installs its staged cert and key as the `cert` and
`key` named in `ctrl-exec.conf`, after the serial broadcast. Every later
connection to an agent presents the new cert.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-switch` |
| NEW_SERIAL | string | Lowercase hex serial now served |
| CERT | string | The served cert path |

```
ACTION=cert-switch NEW_SERIAL=0a1b2c3d CERT=/etc/ctrl-exec-dispatcher/ctrl-exec.crt
```

### cert-switch-fail

Emitted when a staged cert cannot be installed, or when the staged cert has
gone before it was installed. The dispatcher goes on serving its previous
cert; the next `maintain` or `rotate-cert` retries (a lost staged cert starts
a new rotation).

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-switch-fail` |
| SERIAL | string | The staged serial |
| ERROR | string | Why |

```
ACTION=cert-switch-fail SERIAL=0a1b2c3d ERROR="cannot install ..."
```

### cert-rotation-resume

Emitted when `rotate-cert` or the automatic rotation finds a rotation that
was interrupted after it was staged, and finishes it instead of starting
another.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-rotation-resume` |
| NEW_SERIAL | string | The staged serial being finished |

```
ACTION=cert-rotation-resume NEW_SERIAL=0a1b2c3d
```

### cert-rotation-fail

Emitted when cert generation fails during a rotation attempt.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `cert-rotation-fail` |
| ERROR | string | Error description from the failing operation |

```
ACTION=cert-rotation-fail ERROR="openssl x509 failed: ..."
```

### serial-broadcast

Emitted when `broadcast_serial` begins calling the built-in `/rotate-serial`
operation on pending agents: once per certificate presented (0.14.30). Each
agent is sent the serial with the cert whose serial it pins, which it still
trusts: a kept pair (`<cert>.<serial>`) or the served one.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-broadcast` |
| HOSTS | string | Comma-separated list of agents receiving the broadcast |
| SERIAL | string | The serial being broadcast |
| DISPATCHER | string | Id of the dispatcher whose serial is being added |
| CERT | string | The cert the broadcast presents |

```
ACTION=serial-broadcast HOSTS=web-01,db-01,db-02 SERIAL=0a1b2c3d DISPATCHER=ctrl-exec-primary CERT=/etc/ctrl-exec-dispatcher/dispatcher.crt.09abcdef
```

### serial-retire

Emitted by `retire_previous_serial` when the dispatcher removes the old
serial from confirmed agents after the overlap window closes, completing the
add-then-remove rotation against each agent's trusted-dispatcher map.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-retire` |
| HOSTS | string | Comma-separated list of agents the previous serial is removed from |
| SERIAL | string | The previous serial being removed |

```
ACTION=serial-retire HOSTS=web-01,db-01,db-02 SERIAL=09abcdef
```

### kept-pair-delete

Emitted (0.14.30) when a dispatcher certificate/key pair kept from a rotation
(`<cert>.<serial>`, `<key>.<serial>`) is deleted because no registered agent
pins its serial any more: each agent that did has taken the current serial,
gone stale, or been removed.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `kept-pair-delete` |
| SERIAL | string | The serial of the deleted pair |
| CERT | string | The deleted certificate's path |
| ALGORITHM | string | `ml-dsa` for the ML-DSA rotation; absent for RSA |

```
ACTION=kept-pair-delete SERIAL=09abcdef CERT=/etc/ctrl-exec-dispatcher/dispatcher.crt.09abcdef
```

### kept-pair-prune-skipped

Emitted (0.14.30) when the kept dispatcher pairs are not checked for deletion
because the agent registry cannot be read. Nothing is deleted: an unreadable
registry would otherwise look like one with no agents pinning anything. Fix the
registry's owner or mode; the next rotation step checks again.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `kept-pair-prune-skipped` |
| REASON | string | `registry-unreadable` |
| ERROR | string | Why the registry could not be read |
| ALGORITHM | string | `ml-dsa` for the ML-DSA rotation; absent for RSA |

```
ACTION=kept-pair-prune-skipped REASON=registry-unreadable ERROR=cannot read the agent registry /var/lib/ctrl-exec-dispatcher/agents: not readable by this user
```

### kept-pair-migrate

Emitted (0.14.30) when the `<cert>.prev` / `<key>.prev` pair a 0.14.29
rotation kept is renamed to its serial's name (`<cert>.<serial>`), or removed
when a pair of that name already exists. At WARNING with `ERROR` when the
rename fails (the pair is left as `.prev` and still found by its serial).

Priority
: INFO, WARNING on failure

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `kept-pair-migrate` |
| SERIAL | string | The serial of the pair |
| CERT | string | The certificate's new path |
| ERROR | string | Only on failure: the system error |
| ALGORITHM | string | `ml-dsa` for the ML-DSA rotation; absent for RSA |

```
ACTION=kept-pair-migrate SERIAL=09abcdef CERT=/etc/ctrl-exec-dispatcher/dispatcher.crt.09abcdef
```

### serial-confirmed

Emitted for each agent that successfully receives and acknowledges the
new serial via the built-in `/rotate-serial` operation.

Priority
: INFO

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-confirmed` |
| AGENT | string | Hostname of the confirming agent |

```
ACTION=serial-confirmed AGENT=web-01
```

### serial-broadcast-fail

Emitted for each agent where the serial broadcast attempt fails (the agent's
`/rotate-serial` operation returns an error or the connection fails).

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-broadcast-fail` |
| AGENT | string | Hostname of the agent that could not be reached |
| ERROR | string | Error description or exit code |

```
ACTION=serial-broadcast-fail AGENT=db-02 ERROR="exit 1"
```

Failed agents are retried on the next check loop iteration, until the
overlap window expires.

### serial-stale

Emitted when an agent's overlap window expires without serial confirmation.
The agent's registry status is updated to `stale`. Re-pairing is required
to restore normal operation for that agent.

Priority
: WARNING

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `serial-stale` |
| AGENT | string | Hostname of the agent marked stale |
| REASON | string | `overlap window expired without confirmation` |

```
ACTION=serial-stale AGENT=db-02 REASON="overlap window expired without confirmation"
```

### rotation-state-corrupt

Emitted when `rotation.json` exists but cannot be parsed as valid JSON.
The rotation state is unreadable; manual intervention is required.

Priority
: ERR

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `rotation-state-corrupt` |
| PATH | string | Path to the corrupt file |
| ERROR | string | JSON parse error |
| REASON | string | `JSON parse failed - rotation state unreadable` |

```
ACTION=rotation-state-corrupt PATH=/var/lib/ctrl-exec/rotation.json ERROR="..." REASON="JSON parse failed - rotation state unreadable"
```


## Field Glossary

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | Event type identifier. Always first. |
| AGENT | string | Agent hostname (used in `unpair`, `pair-approve`, `pair-deny`, `serial-confirmed`, `serial-stale`) |
| AGENTS | integer | Count of agents marked pending for serial broadcast (used in `cert-rotated`) |
| AUTHACTION | string | dispatcher operation being authorised: `run`, `ping`, or `api` |
| BIND | string | Network address the API is bound to (used in `api-start`) |
| BYTES | integer | Byte count (used in `stdin-timeout`) |
| CONFLICTS | string | Comma-separated `host:script` pairs in lock conflict |
| COUNT | integer | Table capacity ceiling that triggered eviction (used in `rate-evict`) |
| DAYS_LEFT | integer | Days remaining on the dispatcher cert (used in `cert-check`, `cert-renewal-start`) |
| DISPATCHER | string | Dispatcher id: the matched trusted-dispatcher identity on agent-side `run`/`ping`/`capabilities`/`result` lines, the id delivered at pairing on `pair-complete`, or the dispatcher whose serial is being added on `serial-broadcast` |
| DISPATCHER_HOST | string | Dispatcher hostname or IP as contacted by the agent during pairing (used in `pair-complete`) |
| ENTRY | string | Offending config entry (used in `config-warn`) |
| ERROR | string | Error description for failure actions |
| EXIT | integer | Script exit code |
| EXPIRY | string | Cert expiry date string as returned by openssl |
| HOOK | string | Path to the auth hook (used in `auth` error variant) |
| HOST | string | Single agent hostname (used in `lock-acquire`) |
| HOSTS | string | Comma-separated agent hostname list |
| IP | string | Source IP address (used in `pair-request`, `pair-reject`, and `auth` log lines) |
| KEY | string | Config key name (used in `config-warn`) |
| LEN | integer | Content-Length of an API request body (used in `api-request`) |
| METHOD | string | HTTP method (used in `api-request`) |
| MSG | string | Human-readable description of a warning |
| NEW_SERIAL | string | Lowercase hex serial of the new dispatcher cert (used in `cert-rotated`) |
| OLD_SERIAL | string | Lowercase hex serial of the previous dispatcher cert (used in `cert-rotated`) |
| OVERLAP_EXPIRES | string | ISO 8601 UTC timestamp when the rotation overlap window closes |
| PATH | string | HTTP request path or filesystem path depending on action |
| PEER | string | IP address of the remote party (dispatcher connecting to agent, or agent connecting to dispatcher) |
| PEER_SERIAL | string | Lowercase hex cert serial of the connecting peer |
| PORT | integer | Listening port number |
| REASON | string | Textual description of a denial, error, or warning |
| REQID | hex | 16-character lowercase hex request ID |
| RESULT | string | Outcome of an operation: `ok`, `pass`, `deny`, `error` |
| RTT | string | Round-trip time in milliseconds, e.g. `42ms` |
| SCRIPT | string | Script name from the allowlist |
| SCRIPTS | integer | Count of scripts in a capabilities response |
| SERIAL | string | Lowercase hex cert serial (used in `revoked-cert`, `serial-broadcast`, `serial-retire`) |
| STATUS | string | State indicator: `ok`, `starting`, `approved`, `pending`, etc. |
| SUBMITTER | string | Username recorded as the submitter of a run (used in `status-read`) |
| TARGET | string | `host:port` of the agent as addressed by the dispatcher |
| THRESHOLD | integer | `cert_renewal_days` value from config (used in `cert-check`) |
| TLS | string | `yes` or `no` indicating TLS state of the API listener |
| USER | string | Username from the request, or `(none)` |


## Doctor (both programs)

### doctor-finding

Emitted by `ctrl-exec-agent doctor` and `ctrl-exec-dispatcher doctor`, once per
finding, whether the report goes to the terminal or out as `--json` (and when
the package upgrade or `install.sh` runs it). A problem that remains is logged
at WARNING; a note, or a problem `--fix` fixed, at INFO.

Priority
: WARNING (a problem), INFO (a note, or fixed)

Fields

| Field | Type | Description |
| --- | --- | --- |
| ACTION | string | `doctor-finding` |
| PROGRAM | string | `ctrl-exec-agent` or `ctrl-exec-dispatcher` |
| SEVERITY | string | `problem` or `note` |
| CHECK | string | The check id, e.g. `script-skipped`, `trust-ca-missing`, `config-dir-in-place` (REFERENCE.md, *doctor*) |
| WHAT | string | What was found |
| FIX | string | The command that fixes it, or `-` |
| FIXED | int | `1` when `--fix` made the change (absent otherwise) |

```
ACTION=doctor-finding CHECK=script-not-executable FIX="sudo chmod +x /srv/scripts/backup.sh" PROGRAM=ctrl-exec-agent SEVERITY=problem WHAT="Script 'backup': /srv/scripts/backup.sh is not executable, so a run of it fails."
```

## Priority Levels

| Priority | Syslog level | Used for |
| --- | --- | --- |
| INFO | `daemon.info` | Normal operations: `start`, `run`, `ping`, `dispatch`, `lock-acquire`, `lock-release`, `renew`, `renew-complete`, `auth` pass, `pair-complete`, `pair-approve`, `pair-approve-refused`, `pair-code`, `pair-wait`, `pair-deny`, `pair-request`, `pair-reject`, `pairing-mode-start`, `pairing-mode-stop`, `capabilities` success, `rate-evict`, `unpair`, `api-start`, `api-stop`, `api-request`, `status-read` (served, not-found), `cert-check`, `cert-renewal-start`, `cert-rotated`, `serial-broadcast`, `serial-retire`, `serial-confirmed`, `kept-pair-delete`, `kept-pair-migrate`, `revoked-serials-absent`, `trusted-map-upgrade`, `ca-bundle-reload`, `doctor-finding` (a note, or fixed) |
| WARNING | `daemon.warning` | Security and access events requiring attention: `deny`, `serial-reject`, `result-deny`, `status-read` (denied), `revoked-cert`, `tls-failure`, `ip-block`, `rate-block`, `capabilities-deny`, `capabilities-no-serial`, `pair-denied`, `pair-timeout`, `lock-conflict`, `config-warn`, `allowlist-skip`, `allowlist-unknown-dispatcher`, `allowlist-unknown-option`, `stdin-timeout`, `auth` deny, `serial-broadcast-fail`, `serial-stale`, `pair-keep-unsupported`, `doctor-finding` (a problem) |
| ERR | `daemon.err` | Failures requiring investigation: `accept-fatal`, `renew` failure, `capabilities` error, `ping` error, `run` error, `auth` error (hook not executable), `cert-rotation-fail`, `rotation-state-corrupt`, `run-store-fail`, `status-read` (error) |


## Alert Pattern Reference

The following patterns are recommended starting points for alerting rules.
Match against the `ACTION=` field after the syslog tag. For normal monitoring,
filter to WARNING and ERR priority and reserve INFO for REQID-based audit
traces — high-volume fleets will see significant INFO traffic from `run`,
`ping`, and `dispatch` on every operation.

Security events

| Pattern | Meaning | Response |
| --- | --- | --- |
| `ACTION=rate-block REASON=volume` | Source IP exceeded connection volume threshold | Investigate source IP; sustained occurrences indicate scanning or connection flooding |
| `ACTION=rate-block REASON=probe` | Source IP exceeded TLS handshake failure threshold | Investigate source IP; consistent probe failures indicate certificate probing or brute-force attempts |
| `ACTION=serial-reject` | dispatcher cert serial mismatch on agent | Check rotation broadcast status; run `ced serial-status`; should not occur during normal post-rotation operation |
| `ACTION=revoked-cert` | Revoked cert presented to agent | Treat as a security event; investigate source IP immediately |
| `ACTION=ip-block` | Connection from IP outside `allowed_ips` | Review `allowed_ips` config; unexpected occurrences indicate traffic from an unrecognised source |
| `ACTION=deny` (repeated, same PEER) | Script not in allowlist or hook denying repeatedly | Check agent allowlist; may indicate misconfiguration or probing for available scripts |
| `ACTION=capabilities-deny REASON=serial-mismatch` | Capabilities restricted by serial check failing | Check rotation state via `ced serial-status`; re-pair if serial is permanently stale |

Execution failures

| Pattern | Meaning | Response |
| --- | --- | --- |
| `ACTION=run EXIT=<non-zero>` (agent-side) | Script exited with a failure code | The non-zero exit is logged at INFO priority on both sides; correlate with REQID to find output; check script behaviour |
| `ACTION=run ERROR=` (dispatcher-side) | dispatcher could not reach agent or parse response | Check agent reachability and cert validity |
| `ACTION=ping ERROR=` | Ping failed | Agent unreachable or cert issue; cert renewal will not trigger until ping succeeds |
| `ACTION=renew ERROR=` | Cert renewal failed | Check agent connectivity; cert will expire if renewals continue to fail |
| `ACTION=cert-promote ERROR=` (agent) | Agent could not install a staged renewed cert at startup | The agent keeps its current (still-valid) cert and starts normally - but the renewal is not adopted; check the staged cert and the cert-dir permissions. A silently ineffective `ExecStartPre`/promote shows up only here, so alert on it. |
| `ACTION=cert-expired AGENT= EXPIRY=` (dispatcher, ERR) | An agent's served certificate has expired: its ping failed with a TLS error and the expiry last seen is in the past | The dispatcher cannot renew it. Restart the agent if `STAGED=` shows a staged renewal, otherwise re-pair it (`MESSAGE=` has the commands) |
| `ACTION=cert-expiring AGENT= EXPIRY=` (dispatcher, WARNING) | An agent's served certificate ends before the next maintenance run, with no renewal staged | Check `ACTION=renew` errors for it; re-pair before it ends if renewal cannot succeed |
| `ACTION=maintain PHASE=<phase> ERROR=` (dispatcher) | A maintenance phase (ping/rotate/broadcast/expire/purge) failed during the periodic run | Renewal/rotation for that run did not complete; retried on the next maintenance interval. Repeated failures mean certs are not being renewed - investigate before they expire. `ced maintain` also exits 1 (and `--json` reports `ok:0` with a `failed` list), so the systemd unit shows failed. The closing `ACTION=maintain` INFO line carries `RENEWED`, `RENEW_FAILED`, `ROTATED`, `EXPIRED`, `RETIRED` and `PURGED` counts. |
| `ACTION=cert-rotation-fail` | dispatcher cert rotation failed | Investigate immediately; rotation retried on next check interval |

Rotation events

| Pattern | Meaning | Response |
| --- | --- | --- |
| `ACTION=serial-broadcast-fail` (for same AGENT, repeated) | Agent not receiving serial update | Check agent connectivity; agent will be marked stale after overlap window expires |
| `ACTION=serial-stale` | Agent overlap window expired without confirmation | Re-pair the agent; it will reject `/capabilities` from the current dispatcher cert until re-paired |
| `ACTION=rotation-state-corrupt` | `rotation.json` unreadable | Manual intervention required; rotation state must be restored before the next rotation attempt |
| All agents `ACTION=serial-reject` simultaneously after rotation | Rotation broadcast failed or cert not synced across HA nodes | Run `ced serial-status` and `ced rotate-cert` immediately |

Configuration problems

| Pattern | Meaning | Response |
| --- | --- | --- |
| `ACTION=config-warn` | Invalid config entry at load time | Review `agent.conf`; fix or remove the offending entry; should not occur in a healthy deployment after initial setup |
| `ACTION=accept-fatal` | Agent main loop exiting | Agent will stop serving; investigate and restart immediately |
| `ACTION=auth RESULT=error REASON=hook-not-executable` | Auth hook missing or not executable | Fix hook path and permissions; all requests are failing until resolved |
| `ACTION=capabilities-no-serial` | Agent has no trusted dispatchers stored | Re-pair agent to populate the trusted-dispatcher map and enable the restriction on `/capabilities` |
| `ACTION=run-store-fail` | API result cannot be stored | Check disk space on dispatcher host; `GET /status/{reqid}` will return 404 for affected requests |

Pairing events

| Pattern | Meaning | Response |
| --- | --- | --- |
| `ACTION=pair-approve` | Operator approved a pairing request | Informational; confirm expected agent if unattended |
| `ACTION=pair-complete` | Agent stored the signed cert | Informational; confirm expected if unattended pairing |
| `ACTION=pair-denied` (agent-side) | Pairing request denied | Confirm intentional; re-run `request-pairing` if denial was in error |
| `ACTION=pair-timeout` | Pairing approval window expired | Re-run `request-pairing`; increase `--timeout` if approval latency is high |
| `ACTION=pair-reject REASON=queue-full` | Pairing queue at capacity | Review pending requests via `ced list-requests`; deny stale entries to free queue |
| `ACTION=stdin-timeout` (repeated, same SCRIPT) | Script not consuming stdin context | Review script startup behaviour; add `exec 0</dev/null` if stdin is not needed, or increase `stdin_timeout` in `agent.conf` |
