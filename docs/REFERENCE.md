---
title: ctrl-exec - Installation and Operations
subtitle: Platform requirements, setup, configuration, and operational reference
brand: odcc
---


This document is the authoritative reference for all `ctrl-exec-dispatcher` and
`ctrl-exec-agent` commands. It covers every mode, option, and environment
variable for both binaries.

Companion plugins (a ready API client, file transfer, auth hooks, agent
scripts) are described in PLUGINS.md: prefer one, or a request for one, to
scripting around `ced`.

For installation and initial setup, see INSTALL.md. For a hands-on
introduction to what the system can do, run the ctrl-exec-demonstrator
script on a paired agent - see INSTALL.md for instructions on enabling it.

## ctrl-exec-dispatcher

The `ctrl-exec-dispatcher` binary runs on the dispatcher host. It manages the CA,
handles agent pairing, and dispatches commands to paired agents.

### Synopsis

```bash
ctrl-exec-dispatcher <mode> [options] [args]
```

### Global options

These options apply to all modes.

`--config <path>`
: Path to `ctrl-exec.conf`. Default: `/etc/ctrl-exec-dispatcher/ctrl-exec.conf`.

`--port <n>`
: Override the default agent port (7443) for all hosts in this invocation.
  Individual hosts can also override their port with `<host>:<port>` syntax.
  For `pairing-mode` it is the port the pairing listener binds (default 7444).

`--json`
: Output results as JSON. Applies to `run`, `ping`, and `list-agents`.

`--username <n>`
: Username to include in the request context. Defaults to `$USER`. This is an
  advisory field - it is forwarded to auth hooks and to the agent unchanged,
  but is not authenticated or verified by the dispatcher. Its intended use is to
  carry an identity assertion that the auth hook can forward to an external
  authentication service alongside the token, allowing that service to verify
  whether the claimed identity is consistent with the token's authority. Do
  not use `username` alone as an access control basis. See
  SECURITY-OPERATIONS.md for the recommended pattern.

`--token <token>`
: Auth token to include in the request context. Defaults to the
  `$ENVEXEC_TOKEN` environment variable if set. Consumed by auth hooks
  on the agent side.

### Environment variables

`ENVEXEC_TOKEN`
: Default auth token. Equivalent to `--token`. Useful for scripted or
  automated invocations where passing a token on the command line is
  undesirable.

`USER`
: Default username. Overridden by `--username`.

---

### run

Run an allowlisted script on one or more agents in parallel.

```bash
ced run <host>[:<port>] [<host>...] <script> [-- <arg>...]
```

The script name must match an entry in the agent's `scripts.conf` allowlist.
Everything after `--` is passed to the script as positional arguments.
Arguments are evaluated on the dispatcher host before being sent - use
`--` to pass static strings, not shell expressions intended to run on
the agent. Arguments are UTF-8 text: the script gets the same bytes you gave,
and an argument that is not valid UTF-8 is refused.

The dispatcher sends a JSON context object to the script via stdin on the
agent. This includes the script name, username, token, arguments, timestamp,
peer IP, and request ID. See INSTALL.md for the full context structure.

A user who cannot read `dispatcher.key` (a `ctrl-exec` group member) runs
`run` and `ping` unchanged when `api_socket` is set and they may connect to it:
`ced` sends the request to the API over the socket and prints the result as
above, with the same exit codes. The API runs the auth hook and the run lock
(`ced` does not), so the hook decides by `peer_uid`, `--username` and
`--token`; a denial exits 1 as usual. `--async` and `--port` are refused on this
route (use `sudo`). Without a usable `api_socket`, `ced` stops with the message
"cannot read `<key>`" and a line saying how to enable the socket. See API.md.

```bash
# Single host
ced run web-01 deploy-app

# Multiple hosts in parallel
ced run web-01 web-02 web-03 deploy-app

# Pass arguments to the script
ced run db-01 backup-mysql -- --database myapp

# Custom port for one host
ced run web-01:7450 deploy-app

# Identify the operator explicitly
ced run web-01 deploy-app --username alice

# Pass an auth token
ced run web-01 deploy-app --token mytoken
ENVEXEC_TOKEN=mytoken ced run web-01 deploy-app

# JSON output
ced run web-01 deploy-app --json
```

Output shows per-host status, exit code, round-trip time, stdout, and stderr.
Exit code is 0 if all hosts succeeded, 1 if any host failed or returned
a non-zero exit.

#### Script input (`--input-file`, `--input-field`, `--input-json`)

A script declared `input=raw`, `input=raw:<name>` or `input=fields` in the
agent's `scripts.conf` takes confidential input (see Confidential run input
below). `ced run` sends it without the API:

```bash
# input=raw: the whole file (or stdin for -) is the one field, named "input"
ced run db-01 store-secret --input-file ./doc.txt
ced run db-01 store-secret --input-file - < ./doc.txt

# input=raw:<name>: name the field the script expects
ced run db-01 store-secret --input-file ./doc.txt --input-field key

# input=fields: a JSON object of named string fields
ced run db-01 store-secret --input-json ./fields.json
```

`--input-file` and `--input-json` are exclusive; `--input-field` needs
`--input-file`; none of them is available with `--async`. A file is read as
UTF-8 text (base64-encode binary content first). `ced` applies the same
checks as the API (at most 32 fields, names `A-Z a-z 0-9 _ . -` of 1-64
characters, string values, `max_input_bytes` in total) before the auth hook,
the lock or any dispatch, and refuses with a message that names the option or
field, never the content. The input is sent to every host and goes nowhere
else: not onto a command line, into a log line, the run store or the hook's
environment, which sees only the field names and the total size
(`ENVEXEC_INPUT_NAMES_JSON`, `ENVEXEC_INPUT_BYTES`). Through the API socket
the request body carries it, as `POST /run` does.

Without `--json` the exit status is 0 or 1 (1 when any host failed), not the
script's exit code; use `--json` for each host's `exit`, `stdout` and
`stderr`.

`--timeout <n>` sends each agent a run deadline of `n` seconds: the agent
stops the run there (SIGTERM to the script's process group, SIGKILL after
`run_deadline_grace`) and replies with `exit` -1, `timed_out: true` and the
output written until then. It can shorten the deadline `run_deadline = on`
sends, never lengthen it (see `run_deadline` under the dispatcher
configuration). With `--async`, the detached run is stopped `n` seconds after
it starts.

```bash
ced run web-01 deploy-app --timeout 30
```

Every script runs in its own process group (from 0.14.13), whether or not a
deadline is set: a stop reaches every process it started (unless one starts
a new session with `setsid`), and a script's `kill 0` reaches only its own
group.

#### Asynchronous runs (`--async`)

For jobs that run longer than the dispatcher `read_timeout` (default 60s),
submit with `--async`:

```bash
ced run db-01 db-02 long-reindex --async
```

The agent starts the script detached and the command returns immediately
with a request id instead of waiting for output:

```
Submitted async run  req:a1b2c3d4e5f60718
==> db-01  [accepted  12ms]
==> db-02  [accepted  10ms]
Check progress with: ced status a1b2c3d4e5f60718
```

Each host reports `accepted`, `BUSY` (the agent is already running that
script), or `ERROR`. Exit code is 0 if any host accepted, 1 if none did.
Retrieve results later with `status` or `wait` (below). Because the job is
detached (`setsid` + the agent unit's `KillMode=process`), it survives the
connection close and an agent restart; its result is held on the agent and
fetched on demand. Agent-side concurrency still applies: a second async run
of the same script on a host is refused while the first is in flight.

With `executor_socket` set, an async run goes through the executor and runs
under the script's profile exactly as a sync run does. The agent's detached
job, which runs as the agent's own user, hands the run to the executor, holds
its connection for the run's lifetime and writes the result to the agent's
run store itself; the executor writes nothing there. `status`, `wait`, `stop`
and the run deadline work as without an executor. If the job is killed, the
executor stops the script (SIGTERM, the run's grace, SIGKILL) and the run is
reported lost. A restart of `ctrl-exec-executor.service` ends the runs it
holds, which are then recorded with exit -1 and the reason. A refusal (a script
the executor does not permit, an executor that is down) is reported for that
host as `ERROR` with the reason, as for a sync run. An executor older than the
agent (not restarted since the upgrade) refuses async runs with a reason that
says to restart it; sync runs are not affected.

#### Dispatch host resolution

When a host argument matches a registered agent name, both the connect
address and the port are resolved from the registry (set at pairing).

Address, from the agent's `lookup_by` field (see `approve --lookup-by`):

- `hostname` (default): connect to the agent's registered hostname.
- `ip`: connect to the IP recorded at pairing. Use this when the
  agent-reported hostname does not resolve from the dispatcher.

Port, from the agent's `port` field (see `approve --agent-port`): the stored
operational port is used automatically, so an agent on a non-default port is
reachable without passing `--port` each time.

A host argument that is not a registered agent, or one given with an explicit
`host:port`, is used verbatim (DNS resolution and the explicit port as
before) — so ad-hoc and one-off-port targets still work. An explicit
`host:port` overrides the stored port; the global `--port` applies only to
hosts whose port is not otherwise determined. mTLS is unaffected: the agent
certificate is validated against the CA, not matched to the connect address.

The registry name is canonical: `run`, `ping`, and `discovery` display and key
results by the name the agent was addressed by (its registry name), regardless
of the address actually connected to. When the agent reports a different
hostname for itself, that reported name is shown in brackets — for example
`web-01 (vm-7a3f)` — or carried as `reported_hostname` in JSON / discovery
output.

---

### status

Show the current state of an asynchronous run submitted with `run --async`.

```bash
ced status <reqid>
```

On each call the dispatcher fetches results from every host still running,
merges them into the stored record, and prints the per-host state:

```
Request a1b2c3d4e5f60718  (script: long-reindex)  [PENDING]
==> db-01  [done  exit:0]
reindex complete
==> db-02  [running]
```

Per-host states: `done` (with exit code, stdout, stderr), `running` /
`accepted` (still in progress), `EXPIRED` (the agent purged its result
before it was fetched — results live 24h), `BUSY` or `ERROR` (the job never
ran there). The header shows `COMPLETE` once no host is still running.
`--json` emits the full record. Exit code is 0 when the record is found,
1 if the reqid is unknown.

---

### wait

Poll an asynchronous run until it completes, then print the final result.

```bash
ced wait <reqid> [--timeout <seconds>]
```

`wait` repeatedly aggregates `status` (every 2s) until every host has
finished or the timeout elapses (default 300s). Output is the same as
`status`. Exit code:

- `0` — complete, all hosts succeeded (exit 0)
- `1` — complete, but some host failed (non-zero exit, busy, error, or expired)
- `2` — timed out while still pending

This makes `wait` suitable for scripting a submit-then-block flow:

```bash
reqid=$(ced run db-01 db-02 long-reindex --async --json | jq -r .reqid)
ced wait "$reqid" --timeout 600
```

---

### stop

Stop an asynchronous run by its reqid.

```bash
ced stop <reqid>
```

`stop` asks every host the run store recorded for the run, and where it is
still running, to end it: the agent stops the script's process group with
SIGTERM, then SIGKILL after the run's grace (the `run_deadline_grace` the run was
submitted with when it had a deadline, else 5 seconds). The host's record becomes `done` with
`exit` -1, `stopped: true`, `error` "stopped by request" and the output
written until then; `status` and `wait` show it like any finished host. The
command prints each host's outcome, then the record:

`stopped`
: the run was stopped.

`stopping`
: the stop was asked for, but the agent has not written the final result yet
  (a long grace). `ced status <reqid>` shows it when it has.

`finished`
: the run had already ended; nothing was stopped and its own result is kept.
  A run whose job had vanished (agent crash, host reboot, the job killed from
  outside) is reported here too: the agent closes such a run as `done`, `exit`
  -1, `lost: true`, `error` "the run ended without a result", keeping any output
  written (and stopping its script's process group if that is still running,
  the error then ending "; its script was stopped"), the first time its result or a stop is asked for. `status` and
  `wait` show it like any finished host.

`unknown`
: the agent holds no such run: it was purged (results live 24h), or the run
  was submitted by another dispatcher. An agent answers another dispatcher's
  reqid exactly as an unknown one.

`unsupported`
: an agent older than 0.14.14, which has no stop. The run goes on there; the
  other hosts are still stopped.

`not-running`
: the host never ran it (`busy`, `error`) or its result expired.

Only the dispatcher that submitted the run can stop it (the agent checks, as
for `/result`). `--json` emits the record with the per-host outcomes under
`stop`. Exit code is 0 when every host was stopped or had already finished,
1 when any host was not (including `stopping`), or the reqid is unknown.

A user who cannot read the dispatcher key (a ctrl-exec group member) has the
stop sent to the API's `POST /stop/{reqid}` over `api_socket` when it is set
and usable, as `run` and `ping` do, with the same output and exit codes; the
API runs the auth hook (action `stop`).

Async runs only. A sync run has no reqid to stop by: its deadline
(`run --timeout`, `run_deadline`) ends it, and `ced stop` on one says so and
exits 1. Under the executor the stop reaches the script through the
executor, the same way.

---

### ping

Test mTLS connectivity to one or more agents and report cert expiry and
agent version.

```bash
ced ping <host>[:<port>] [<host>...]
```

```bash
# Single host
ced ping web-01

# Multiple hosts in parallel
ced ping web-01 web-02 web-03

# JSON output
ced ping web-01 --json
```

Output columns: host, status (ok/error), round-trip time, cert expiry,
agent version, and `KEX`, the key-exchange group the connection negotiated:
`X25519MLKEM768 (pq)` (post-quantum hybrid), `X25519 (classical)`, or
`unknown` where no connection was made. In `--json` each result gains `kex`
(the group name, or `unknown`) and `kex_pq` (true for a post-quantum hybrid).
A `run` result carries the same two fields, and the dispatcher's `ping` and
`run` log lines carry `KEX=`. See [Post-quantum key exchange](SECURITY.md#post-quantum-key-exchange).

An agent reached with ML-DSA certificates shows `cert ML-DSA` after the `KEX`
column. In `--json` each result gains `cert_algorithm` (`rsa` or `ml-dsa`, the
certificates the connection used) and `mldsa` (true when the agent can take
an ML-DSA certificate), both additive; the agent's `/ping` and
`/capabilities` replies carry `mldsa` and `cert_algorithm` (that of the
certificate it serves). The capability and the agent's version are recorded
in the registry (`mldsa`, `agent_version`).

For a user who cannot read `dispatcher.key`, `ping` goes through the API socket
when `api_socket` is set (see `run`); it does not renew certificates.

---

### audit

Say what this dispatcher can run on each agent, and as which user: for every
script the agent lets this dispatcher run (`dispatchers=` applied, as in
discovery), the executor's own decision - the same one it makes before every
run - and the facts that decide the rest.

```bash
ced audit [<host>...] [--json]
```

```bash
# Every registered agent
ced audit

# Two agents, JSON for a report or a check
ced audit agent-01 agent-02 --json
```

With no host, every registered agent is audited. The text output is one line
per host and script:

```
HOST        SCRIPT       USER    CAPS       WRITABLE  NNP  INPUT    OUTPUT  FILE
agent-01    backup-db    nobody  -          any       yes  context  stored  /etc/ctrl-exec-agent/scripts.conf
agent-01    deploy-cert  root    CAP_CHOWN  /etc/ssl  no   context  stored  /etc/ctrl-exec-agent/scripts.d/certs.conf
agent-01    stray        DENY not-in-script-dirs
agent-02    (unsupported: the agent has no /audit endpoint (older than 0.14.13))
```

then one line per agent (version, the agent's own user, whether the executor
is in use, `script_ownership`), the counts, and the entries that run as root
and the entries that keep capabilities as another user.

`USER`
: The user the script runs as: the profile's `run_as`; `root` for a profile
  with no `run_as` (the executor's own user); the agent's own user when the
  agent has no executor (`executor_socket` unset), where profiles are not
  applied.

`CAPS`
: The capabilities the profile keeps (`-`: none).

`WRITABLE`
: The profile's `writable` paths; `any` when the profile has none, which means
  the filesystem is not confined beyond file permissions (the agent's control
  and state directories stay read-only either way).

`NNP`
: `no_new_privileges`; `-` without the executor.

`FILE`
: The file the entry came from: `scripts.conf`, or a file in `scripts.d`
  (`defined_in` in `--json`; `-` from an agent older than 0.14.19, which does
  not report it).

`DENY <reason>`
: The executor will refuse the script, with its reason: `not-in-script-dirs`,
  `undefined-profile`, or `ownership: ...` with `script_ownership = strict`.
  `UNKNOWN` means no decision could be read (the executor is configured but
  its binary was not found, or it cannot read its configuration).

An agent is asked with `GET /audit`, which it answers by running its
executor's read-only `resolve` and `check-path` subcommands (see SECURITY.md,
"Capability audit"). An agent older than 0.14.13 has no `/audit` and is
listed as `unsupported`; one that refuses (an untrusted serial, or its auth
hook denies action `audit`) as `denied`. Neither stops the audit of the
others.

The dispatcher's auth hook is asked with action `audit`. For a user who cannot
read `dispatcher.key`, `audit` goes through the API socket (`POST /audit`) when
`api_socket` is set, as `ping` does.

`--json` prints `{ ok, results, summary }`: `results` is one object per host
(`status` `ok`, `unsupported`, `denied` or `error`; for `ok` the agent facts
and `scripts`), `summary` counts the hosts and scripts and lists `root` and
`caps` entries and the hosts without an executor.

Exit status: 1 when a host could not be audited (unreachable, or denied);
otherwise 0, whatever the audit found.

---

### pairing-mode

Start the pairing listener on port 7444 (on every address; see *Address and
port* below). Agents call `request-pairing`
to submit a CSR; this mode receives the request, displays it for operator
approval, and signs and returns the certificate on approval.

```bash
ced pairing-mode
```

The prompt shows the requesting agent's hostname, IP, request ID, and a
6-digit confirmation code with its version, e.g. `482917 (v2)`. The agent
displays its code once connected. Verify both match before approving. A v2
code is bound to the certificate the agent saw on the pairing connection, so a
relay in between shows a different code on each side. An agent older than 0.13
gets the older v1 code, labelled `(v1, pre-0.13 agent)`, which a relay can
reproduce; see SECURITY.md, *Pairing Security*.
Enter `a` to approve, `d` to deny, or `s` to skip and leave the request
pending. Press Ctrl-C to stop pairing mode.

Pairing mode processes one request at a time interactively. For
unattended approval workflows, use `list-requests` and `approve`.

**Verified pairing.** On start, pairing mode prints this dispatcher's CA
fingerprint and the agent command for verified pairing, ready to paste:

```
Pairing mode active on port 7444 (auto-stops in 600s). Ctrl-C or 'quit' to stop.
Dispatcher CA fingerprint: SHA256:3f2a...c91e
On the agent (verified pairing; use it on any untrusted network):
    ctrl-exec-agent request-pairing --dispatcher d1.example.com --dispatcher-fingerprint SHA256:3f2a...c91e
Waiting for pairing requests...
```

The host in the command is this host's name; replace it with the name or
address the agent reaches the dispatcher by if they differ. `--port` is added
when the pairing port is not 7444. The listener sends its CA certificate after
its own, which is what lets the agent check it. If the CA cannot be used (no
`ca.crt` in the config directory, or it did not issue the certificate named by
`cert`), the banner says `Verified pairing unavailable: <reason>.`, logs
`ACTION=pairing-ca-unavailable`, and pairing works as before without it. See
`ca-fingerprint` and `request-pairing --dispatcher-fingerprint`.

**Address and port.** By default the listener binds every address on port 7444.
To pair on one address only, or on another port - for example when a container
dispatcher publishes 7444 on the same host - give `--bind <address>` and
`--port <n>`, or set `pairing_bind` and `pairing_port` in `ctrl-exec.conf`. A
flag overrides the config key.

```bash
ced pairing-mode --bind 10.0.0.2 --port 7544
```

The banner then reads `Pairing mode active on 10.0.0.2 port 7544`, and the agent
command it prints names that address and port. The agent reaches the listener
by the address given to `--dispatcher` and the port given to `--port` (or
the default, 7444): `ctrl-exec-agent request-pairing --dispatcher 10.0.0.2
--port 7544`. If the listener cannot bind, the error names the system error,
the address and port tried and how to find what holds the port:

```
Cannot start pairing server on *:7444: Address already in use
  Another pairing listener, or a container publishing the port, may hold it:
      ss -ltnp 'sport = :7444'
  Pair on another address or port with --bind <address> and --port <n> (or pairing_bind / pairing_port in the config).
```

With `pairing-mode start` the same message is printed and the command exits
non-zero: it reports "started" only once the listener is bound. The failure is
also logged (`ACTION=pairing-mode-failed`).

**Automatic timeout.** Pairing mode always auto-stops after an absolute
timeout so the pairing port cannot be left open indefinitely. The default is
600 seconds; lower it with `--timeout <seconds>` (1–600) or the
`pairing_timeout` config key. The window can be shortened but never extended
beyond 600 seconds.

```bash
ced pairing-mode --timeout 120   # auto-stops after 2 minutes
```

**Background start/stop.** Run the listener detached instead of in the
foreground:

```bash
ced pairing-mode start           # detach; auto-stops at the timeout
ced pairing-mode stop            # stop a backgrounded session, close the port
```

`start` reports the PID and the stop deadline, followed by the same verified
pairing lines, then returns. Only one
background session runs at a time (tracked by a pidfile under
`/var/lib/ctrl-exec`). `stop` is a no-op, with a clear message, if nothing is
running.

However the listener stops (`stop`, the timeout, Ctrl-C or `quit`, a TERM to
it), a request still waiting for approval is denied and the waiting agent is
told why: `request-pairing` ends with `Pairing failed: pairing listener
stopped` (log: `ACTION=pair-deny REASON=listener-stopped`). The request is no
longer pending; pair again when the listener runs.

---

### list-requests

List pending pairing requests that have not yet been approved or denied.

```bash
ced list-requests
```

Output columns: request ID, hostname, source IP, reverse DNS, confirmation
code with its version (`v2`, or `v1, pre-0.13 agent`). Verify the
confirmation code matches the 6-digit code displayed on the agent before
approving. `approve` repeats the code and its version.

A request from an agent already paired with another dispatcher (see
*Pairing with another dispatcher* under `request-pairing`) is followed by two
lines: `Keeps cert:` with the SHA-256 fingerprint of the agent's certificate,
and `Issued by:` with the fingerprint and subject of the CA that issued it.
Compare them with the agent's own display before approving.

The source IP is the address the request came from. Behind NAT or a router
(a dispatcher in a container, an agent on a private network) that is the
router's or bridge's address, not the agent's own; see `approve` for how to
register another.

```bash
ced list-requests --json
```

`--json`
: One JSON document on one line, for scripts: `{"requests": [...]}`, in the
  order received, with `"requests": []` when none are pending. Each request
  has every field the listing shows, always present (`null` when there is no
  value):

  | field | meaning |
  |-------|---------|
  | `id` | the request ID, as `approve` takes it |
  | `name` | the name the agent asked to register under |
  | `seen_address` | the address the request came from (what `--expect-ip` compares) |
  | `reported_address` | the address the agent reported for itself; it is what is registered unless `approve --ip` or registration by IP says otherwise |
  | `reverse_dns` | the name this dispatcher resolves for `seen_address`, or `null` |
  | `reverse_confirmed` | `true` when `reverse_dns` resolves back to `seen_address` |
  | `code` | the 6-digit pairing code, as a string (what `--expect-code` compares) |
  | `code_version` | `2` (bound to this dispatcher's certificate), or `1` (agent older than 0.13) |
  | `received` | when the request arrived, UTC `YYYY-MM-DDTHH:MM:SSZ` |
  | `expires` | when it is dropped if not approved: 600 seconds after `received` |
  | `registered_by` | `ip` when `approve` will register this agent by address because its name does not resolve here, else `hostname` |
  | `replaces` | names of other registered agents at `seen_address` (what `approve --replace` removes) |
  | `keeps_certificate` | `true` for an agent that keeps a certificate another dispatcher's CA issued |
  | `agent_cert_fpr`, `agent_ca_fpr` | their SHA-256 fingerprints when it does, else `null` |

  ```json
  {"requests":[{"agent_ca_fpr":null,"agent_cert_fpr":null,"code":"482917","code_version":2,"expires":"2026-12-03T10:10:00Z","id":"00c9845e0001","keeps_certificate":false,"name":"lab-1.example.com","received":"2026-12-03T10:00:00Z","registered_by":"hostname","replaces":[],"reported_address":"192.0.2.10","reverse_confirmed":false,"reverse_dns":null,"seen_address":"192.0.2.10"}]}
  ```

---

### approve

Approve a pending pairing request by ID. Signs the agent's CSR and
delivers the certificate on the agent's next poll.

For an agent that keeps its certificate (already paired with another
dispatcher), nothing is signed: the CA that issued the agent's certificate is
pinned in the agent's registry entry (`agent_ca`, `agent_ca_fpr`), this
dispatcher verifies that agent's TLS certificate against that CA alone, and it
never renews the certificate (the issuing dispatcher does; this dispatcher
records the expiry the agent reports on `ping`). `approve` says so. When the
issuing CA is this dispatcher's own (an agent re-pairing with the dispatcher
that issued its certificate) nothing is pinned and the agent is an ordinary
agent of this dispatcher.

```bash
ced approve <reqid>
ced approve <reqid> --lookup-by ip
ced approve <reqid> --ip 192.168.1.10
ced approve <reqid> --agent-port 7450
ced approve <reqid> --replace
ced approve <reqid> --expect-name lab-1.example.com --expect-ip 192.0.2.10 --expect-code 482917
ced approve --expect-name lab-1.example.com --expect-code 482917
```

The request ID is shown by `list-requests` and `pairing-mode`.

`--expect-name <name>`, `--expect-ip <addr>`, `--expect-code <code>`
: Approve only if every expectation given matches the pending request (each is
  optional, in any combination). `--expect-name` is the name the agent asked to
  register under, compared without regard to case; `--expect-ip` is the
  address the request came from (the `seen_address` of `list-requests --json`,
  not the address the agent reports); `--expect-code` is the 6-digit pairing
  code (spaces ignored). On any mismatch nothing is approved, signed or
  registered, and the request stays pending: `approve` prints each field that
  differed, expected and seen, on stderr, for example `code:  expected 999999,
  seen 482917`, logs `ACTION=pair-approve-refused` and exits with status **4**.
  Status 4 is used for nothing else, so a script can tell "this was not the
  machine expected" from a failure (1 or more) and from success (0). An
  unknown request ID is an error, not status 4.

  Without `<reqid>`, `--expect-name` alone selects the request: the one
  pending request with that name. None pending, or several (which are
  listed), is refused with status 4 and nothing approved, never a guess.
  Give `--expect-ip` and `--expect-code` as well: the name is only what the
  agent asked for, and anything that can reach the pairing port can ask for any
  name. With a request ID, `--expect-name` is a check only.
O
edit("docs/REFERENCE.md", <<'O', <<'N');
  connection source IP. Set this when a NAT in front of the dispatcher hides
  the agent's real address. Accepts IPv4 or IPv6.
O
  connection source IP. Set this when a NAT in front of the dispatcher hides
  the agent's real address. Accepts IPv4 or IPv6.

After approving, `approve` prints the address the request came from and says
that behind NAT or a router it is the router's address, not the agent's, and
the exact form to register the agent's own address without re-pairing:

```bash
ced edit-agent <name> --lookup-by ip --ip <agent-address>
```

The address the request came from is only ever shown, never offered as the
address to register.

The IP stored for the agent is the address the agent reports for itself at
pairing time (the source address of its connection to the dispatcher). The
dispatcher falls back to the connection's own source IP only if the agent does
not report one — note that source IP is unreliable when a NAT sits in front of
the dispatcher (for example the dispatcher running in a Docker container, where
every agent's connection appears to come from the bridge gateway). Use
`--ip` to set the address explicitly in that case.

`--replace`
: Also unregister any other agent whose registered `ip` is the address this
  request came from (a RAM-booted node that re-pairs under a new name leaves
  its old registration behind). `list-requests` and `approve` note such an
  agent: "`<other>` is registered at this address (approve --replace to remove
  it)"; several matches are all listed and all removed. With the flag, once the
  new agent is registered, each old record is removed as `unpair` would
  (see *unpair*), logged `ACTION=unpair` with `REPLACED_BY=<new name>`, and
  the output names what was removed and warns that the old certificate stays
  valid until expiry. If `approve` fails nothing is removed; without the flag
  nothing is removed. The same name is an ordinary re-pair and needs no flag.
  The interactive `pairing-mode` queue shows the note but has no `--replace`;
  use `approve <reqid> --replace` or `unpair`.

`--lookup-by <ip|hostname>`
: How dispatch resolves this agent's connect address (stored in the registry
  as `lookup_by`). `hostname` (default) connects to the agent's registered
  hostname; `ip` connects to the IP recorded at pairing. Use `ip` when the
  agent-reported hostname does not resolve from the dispatcher. This overrides
  any value the agent suggested with `request-pairing --lookup-by`. See
  *Dispatch host resolution* under `run`. When neither you nor the agent chose
  a value, and the agent's requested name did not resolve from the dispatcher
  when the request arrived (checked once at queue time, with a short timeout,
  so approve never waits on DNS), the agent is registered `lookup_by = ip` with
  the address the request came from (not the address the agent reports for
  itself, which may be on another network; `approve --ip` overrides) instead,
  because a hostname lookup is known to fail.
  `list-requests` marks such a request, and `approve` says "Registered by IP"
  and prints `edit-agent <name> --lookup-by hostname` to switch back. A name
  that resolves to any address keeps `hostname` (the source IP is the wrong
  one behind NAT), as does an explicit `--lookup-by hostname`, on either side.
  Existing registrations are not changed.

`--ip <addr>`
: The address to record for this agent (registry `ip`), used by dispatch when
  `lookup_by` is `ip`. Overrides the agent's self-reported source IP and the
  connection source IP. Set this when a NAT in front of the dispatcher hides
  the agent's real address. Accepts IPv4 or IPv6.

`--agent-port <n>`
: The agent's operational port, stored in the registry as `port` and used by
  dispatch so the agent is reachable without a per-command `--port`. Overrides
  the port the agent reported at pairing (its configured serve port). Useful
  when the dispatcher reaches the agent on a different port than the agent
  binds — for example a port-mapped container. Default 7443.

`--read-timeout <n>`
: Seconds the dispatcher waits for this agent's response, stored in the
  registry as `read_timeout`. A positive whole number; anything else is
  refused. Unset (the default) uses the dispatcher's `read_timeout`. See
  *Per-agent read timeout* under `edit-agent`.

---

### deny

Deny a pending pairing request by ID. Removes the request without
signing.

```bash
ced deny <reqid>
```

---

### ca-fingerprint

Print the SHA-256 fingerprint of this dispatcher's CA certificate
(`ca.crt` in the config directory), for verified pairing.

```bash
ced ca-fingerprint
# SHA256:3f2a...c91e
```

One line on stdout, `SHA256:` then 64 lowercase hex digits, as
`request-pairing --dispatcher-fingerprint` takes it. It is the fingerprint of
the CA, not of the dispatcher certificate, so it does not change on
`rotate-cert`. Fails, with the reason on stderr, if there is no CA certificate
or it did not issue the dispatcher's certificate (`cert` in `ctrl-exec.conf`).

---

### list-agents

List all registered (paired) agents. To remove one, see `unpair`.

```bash
ced list-agents
ced list-agents --json
ced list-agents --tags env=production
ced list-agents --tags env=production,role=database
```

Output columns: hostname, IP address, operational port, lookup mode, paired
timestamp, cert expiry.

`--tags <key=value[,key=value...]>`
: Filter to agents whose cached tags match every given `key=value` pair (AND).
  Tags are read from the registry cache, not by querying agents live, so the
  filter is fast and works offline. The cache is populated and refreshed by
  `discovery` (which reads each agent's live tags from `/capabilities`); a
  newly paired agent shows no tags until the first discovery against it. Tag
  values are matched exactly; this filter syntax cannot express commas within
  a value. Tags appear in the `--json` output under the `tags` field.

With `--json`, returns an array of objects with fields:

`hostname`
: Agent hostname as registered at pairing time.

`ip`
: IP address of the agent at last contact.

`port`
: The agent's operational port (default 7443). Used by dispatch.

`lookup_by`
: How dispatch resolves this agent: `hostname` (default) or `ip`. An agent
  whose name did not resolve at pairing and who asked for nothing is registered
  `ip` (see `approve --lookup-by`). See *Dispatch host resolution* under `run`.

`tags`
: Object of the agent's key/value tags, cached from `/capabilities` on the
  last `discovery`. Empty `{}` until the first discovery against the agent.
  Used by `--tags`.

`paired_at`
: ISO 8601 timestamp of when the agent was paired.

`cert_expiry`
: ISO 8601 timestamp of the agent certificate's notAfter date.

`serial`
: Truncated hex serial of the agent's current certificate.

`agent_cn`
: The subject CN the agent's certificate must carry: the dispatcher refuses
  an agent presenting another, in the TLS handshake and before sending
  anything (0.14.11; *Agent identity* in `SECURITY.md`). Recorded at pairing,
  kept by `edit-agent --rename`, set by `edit-agent --agent-cn`. Absent on an
  entry registered before 0.14.11 until the next connection to its agent
  records it.

`agent_cn_source`
: How `agent_cn` was recorded: `pairing`, `operator` (`--agent-cn`),
  `registry-name` (an entry from before 0.14.11 whose agent presented the
  entry's name) or `first-use` (one whose agent presented another name,
  trusted on first use - deprecated, removed in 0.15.0; `doctor` lists these).

`cert_algorithm`
: `rsa` or `ml-dsa`: the certificates the dispatcher reaches the agent with
  and the CA it accepts the agent's certificate from (0.14.28). Absent means
  `rsa`. Set at pairing, and changed only when the agent first presents a
  certificate of the other algorithm after a key change.

`cert_algorithm_staged`
: The algorithm of a key change delivered to the agent and not yet adopted;
  removed when the agent is marked, or when it reports nothing staged.

`key_change_serial`
: The serial of this dispatcher's certificate a staged key change delivered,
  the one the agent pins when it adopts it (0.14.29). Removed with
  `cert_algorithm_staged`. A rotation of that algorithm waits while it is set;
  when it is not the serial presented now (or a 0.14.28 key change left none),
  the next renewal pass delivers the change again.

`serial_mismatch_at`
: When the agent began refusing this dispatcher's serial (`forbidden: serial
  mismatch`); removed by a ping that works. `doctor` reports it
  (`agent-serial-mismatch`) (0.14.29).

`key_change_error`, `key_change_error_at`
: Why the last key change to the other algorithm failed, as the agent
  refused it (for example `key change refused: this agent is also paired with
  dispatcher(s) ...`) or as the renewal failed, and when (UTC). Removed by a
  renewal that works and when the agent is marked with the new algorithm.
  `mldsa_blockers` reports it as the agent's reason (0.14.28).

`mldsa`
: 1 when the agent's last ping said it can take an ML-DSA certificate
  (OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later), 0 when it said
  it cannot; absent until a ping from a 0.14.28 dispatcher reaches it.

`agent_version`
: The agent's version, as its last ping reported it.

In the text listing, a suffix `agent_cn=<cn>` shows a certificate name other
than the entry's name (with `(first use)` when recorded that way), and
`agent_cn=unrecorded` an entry not yet recorded. `cert=ml-dsa` marks an agent on
ML-DSA, and `staged=<expiry> ml-dsa (not yet adopted)` a key change it has not
adopted.

---

### edit-agent

Edit a registered agent's dispatch fields, or rename it, without re-pairing.
Only the dispatch-relevant fields are editable; the certificate and serial
tracking are left intact. At least one change flag is required.

```bash
ced edit-agent <name> --ip 10.0.0.42
ced edit-agent <name> --agent-port 7450 --lookup-by ip
ced edit-agent old-name --rename new-name
ced edit-agent <name> --read-timeout 900
ced edit-agent <name> --agent-cn agent-01.example.com
```

`--rename <new-name>`
: Move the registry entry to a new canonical name. Fails if the new name is
  already in use or is not a valid name (letters, digits, `.`, `-`, `_`;
  must start with a letter or digit). The recorded `agent_cn` is kept: the
  agent's certificate still carries its old name.

`--agent-cn <cn>`
: The certificate name (subject CN) this agent must present (0.14.11). Use it
  when a connection is refused with `certificate name <cn> does not match
  agent <name>` and `<cn>` is the right agent, or to confirm an identity
  `doctor` reports as recorded by first use. Recorded with
  `agent_cn_source operator`. 1-255 printable characters.

`--ip <addr>`
: Update the stored address used when `lookup_by = ip`.

`--agent-port <n>`
: Update the stored operational port (1–65535).

`--lookup-by <ip|hostname>`
: Update how dispatch resolves this agent. See *Dispatch host resolution*
  under `run`.

`--read-timeout <n|default>`
: Per-agent read timeout (seconds, a positive whole number; anything else is
  refused). *Per-agent read timeout:* every call to this agent (`run`,
  `--async` submit, `status`, `ping`, capabilities, certificate renewal, and
  the same calls through the API) waits `n` seconds for the response instead
  of the dispatcher's `read_timeout`, so one agent with long jobs can have a
  long wait without changing every other call. `default` removes the setting
  and the global value applies again. The same flag is accepted by `approve`.
  A value that is not a positive whole number in a registry record (for
  example a hand-edited file) is logged as `ACTION=read-timeout-invalid` and
  the global `read_timeout` is used; the call is not refused. An older
  dispatcher ignores the field. For jobs longer than any read timeout, use
  `run --async`.

`--json` prints the updated record. The agent's certificate is unaffected;
renaming or re-addressing does not require the agent to re-pair, since mTLS
validates the certificate against the CA and its name against the recorded
`agent_cn`, not against the connect address or the entry's name.

---

### unpair

Remove an agent's record from the registry.

```bash
ced unpair <hostname>
```

Logs `ACTION=unpair` and prints the date the agent's certificate expires. The
certificate is not revoked: it stays valid until then, so decommission the
agent promptly or add its serial to the revocation list. Fails if the name is
not registered. A re-paired node can be replaced in one step with
`approve --replace`; `list-agents` shows what is registered.

---

### setup-ca

One-time initialisation of the dispatcher CA. Generates the CA key and
self-signed certificate used to sign all agent certificates. Run once
on the dispatcher host before any pairing.

```bash
ced setup-ca
```

Writes to `/etc/ctrl-exec-dispatcher/`. Does not overwrite an existing CA.
The CA's subject is `CN=ctrl-exec CA <dispatcher-id> <8 random hex digits>`
(0.14; earlier releases named every CA `ctrl-exec CA`), so the CAs of
several dispatchers never share a name in an agent's CA bundle. Every
certificate the CA issues carries Subject and Authority Key Identifiers, so a
verifier holding several CAs finds the issuer by key. An existing CA is not
regenerated.

From 0.14 every certificate the CA issues is also marked with its role:
`dispatcher` for the dispatcher's own (`setup-ctrl-exec`, `rotate-cert`,
automatic rotation), `agent` for every certificate signed from a CSR (pairing
approval, renewal), whatever the CSR asks for. Verified pairing refuses an
agent-marked certificate on the pairing port. Certificates issued earlier stay
unmarked, and valid, until the agent's next renewal or the dispatcher's next
rotation; nothing is reissued on upgrade. See SECURITY.md, *Certificate
Roles*.

---

### setup-ctrl-exec

Generate the dispatcher's own key and certificate, signed by the CA.
Run after `setup-ca`. If an existing cert is found and registered agents
exist, the command displays the agent count and requires confirmation before
proceeding - replacing the cert changes its serial, and `setup-ctrl-exec`
does not tell the agents: each refuses the new certificate until it is paired
again. To replace the certificate of a dispatcher with paired agents, use
`rotate-cert`, which does tell them.

```bash
ced setup-ctrl-exec
```

Writes to `/etc/ctrl-exec-dispatcher/`.

---

### rotate-cert

Rotate the dispatcher certificate immediately, in three steps, and report
per-agent results:

1. Stage: generate the new key and certificate as `<key>.next` and
   `<cert>.next` beside the `cert` and `key` named in `ctrl-exec.conf`, copy
   the current pair to `<cert>.<serial>` and `<key>.<serial>` (a kept pair,
   0.14.30; `.prev` before), record both serials in
   `/var/lib/ctrl-exec/rotation.json`, and mark every registered agent
   `pending`. Nothing served has changed yet.
2. Broadcast: tell every pending agent, in parallel and at its registered
   address and port, to add the new serial to its trusted-dispatcher map. Each
   agent is sent it with the certificate whose serial it pins (the current
   one, or one kept for it) - an agent accepts a serial only from a dispatcher
   certificate it already trusts.
3. Switch: install the `.next` pair as the `cert` and `key`. Every later
   connection to an agent uses the new certificate; long-running processes
   (`ctrl-exec-api`) need no restart, as each connection loads the files when
   it is made.

```bash
ced rotate-cert
ced rotate-cert --algorithm ml-dsa
```

With `--algorithm ml-dsa` it rotates the ML-DSA dispatcher certificate
(`dispatcher-mldsa.crt`, 0.14.28) by the same steps: the new one is signed by
the ML-DSA CA, its serial is sent to the agents recorded `ml-dsa` only (with
the previous ML-DSA certificate), and its state is kept in
`rotation-mldsa.json`. `maintain` and the pairing listener's check loop rotate
it on the same `cert_renewal_days` schedule as the RSA certificate, whenever
`cert_algorithm = ml-dsa` or an agent is recorded `ml-dsa`; each agent's
`serial_status` follows the rotation of its own algorithm. Without an ML-DSA
certificate in use, `--algorithm ml-dsa` says there is nothing to rotate.

While an agent has a key change to the algorithm staged and not yet adopted
(0.14.29), `rotate-cert` refuses, naming the agents: they pin the serial of the
current certificate until they adopt the change. `--force` rotates anyway and
delivers each of them the key change again with the new serial (`Key change
delivered again to <agent> with the new serial.`, or `NOT delivered again ...`
with the reason; the next `maintain` retries it). `maintain` and the check loop
defer a due rotation in that case (`ACTION=rotate-deferred`), and do not rotate
the ML-DSA certificate in the run that made it.

Before 0.14 the new certificate replaced the old one before the broadcast, so
the broadcast presented a serial no agent trusted: every agent refused it
(`serial-broadcast-fail ... serial mismatch`) and then refused the dispatcher.
Such an agent needs pairing again; `doctor` names it (`agent-missed-rotation`).

A rotation that was interrupted (the process killed between steps) is
finished, not replaced, by the next `rotate-cert` or `maintain` run (or the
pairing listener's check loop): the broadcast is sent again (adding a serial an
agent already has changes nothing) and whichever `.next` file is left is
installed. `doctor` reports it until then (`rotation-unfinished`).

The new certificate is marked with the dispatcher role (0.14; see `setup-ca`),
so rotating a certificate issued before 0.14 is what marks it. It also carries
an Authority Key Identifier, which a certificate issued before 0.14 on an
OpenSSL 1.1 host lacks; upgrading keeps the old certificate until the next
rotation. An agent that trusts two CAs with one name needs it (see *Two CAs
with one name* under `request-pairing`).

Agents that were unreachable during the broadcast stay `pending` and refuse
the new certificate until they are reached. Each `maintain` run (and the
pairing listener's check loop) retries them, each authenticated with the
certificate whose serial it pins (registry `dispatcher_serial`), which it still
trusts. Agents that remain unreachable after `cert_overlap_days` are marked
`stale` and require re-pairing. Once the overlap window has passed, `maintain`
removes the old serial from the agents that took the new one.

Kept pairs (0.14.30): every pair a rotation replaces is kept beside the served
one as `<cert>.<serial>` and `<key>.<serial>` (for ML-DSA
`dispatcher-mldsa.crt.<serial>` and `.key.<serial>`), with the served pair's
mode and owner, while a registered agent pins its serial; it is deleted
(`ACTION=kept-pair-delete`) once every agent that pinned it has taken the
current serial, gone `stale` or been removed. So running `rotate-cert` (or a
due rotation) again while agents are `pending` still reaches each of them,
including an agent paired between two rotations and offline across the second
(before 0.14.30 only the pair before the last rotation was kept, `.prev`, and
such an agent refused the dispatcher). A `.prev` pair left by 0.14.29 is
renamed to its serial's name by the first rotation step that runs
(`ACTION=kept-pair-migrate`). An agent whose pinned serial is not recorded is
reached with the previous pair, as before. `doctor` lists the kept pairs
(`kept-pairs`) and reports one past its own notAfter (`kept-pair-expired`).

The broadcast uses the agent's built-in `/rotate-serial` operation, so it
needs no `scripts.conf` allowlist entry — cert rotation is a first-class
control-plane operation, not an allowlisted script.

---

### maintain

Run one maintenance pass: ping every registered agent (which triggers
certificate renewal for agents past half-life), rotate the dispatcher's own
cert if it nears expiry, broadcast the serial to agents that have not taken it
(finishing an interrupted rotation), expire agents long out of contact, retire
the previous serial once the overlap window has passed, and purge expired async
run records. This is what
`ctrl-exec-maintenance.timer` runs; it needs root for CA-key access.

```bash
ced maintain [--json]
```

Each phase (`ping`, `rotate`, `broadcast`, `expire`, `retire`, `purge`) runs
independently: a failure is logged at ERR (`ACTION=maintain PHASE=<phase>`)
and the remaining phases still run.

Output on success:

```
Maintenance run: 3/3 agents pinged, dispatcher cert checked.
Renewed: 0, renewal errors: 0, rotated: 0, expired: 0, retired: 0, purged: 0
```

The second line carries the outcome of each step. A renewal that failed adds a
`Renewal error: <agent>: <error>` line and a rotation check that returned an
error adds `Rotation check: <error>`.

If any phase failed, a further line names them and the exit code is 1:

```
Maintenance FAILED in phase(s): rotate, purge
```

`--json` emits one object:

```json
{"ok":1,"agents":3,"pinged":3,"failed":[],
 "renewed":["node-a","node-b"],
 "renew_failed":[{"agent":"node-c","error":"..."}],
 "rotate":{"rotated":1,"serial":"..."},
 "expired":0,"retired":0,"purged":0}
```

```datatable
caption: Fields of maintain --json
columns: l l
header: Field | Meaning
---
`ok` | 0 when any phase died or `rotate.error` is set, otherwise 1. A renewal failure alone leaves it 1 (the next pass retries); read `renew_failed`
`agents` | Number of registered agents
`pinged` | Number of ping results
`failed` | Names of phases that died: `ping`, `rotate`, `broadcast`, `expire`, `retire`, `purge`. Always present. A non-fatal `rotate.error` is not listed here
`renewed` | Names of agents whose certificate was renewed in this pass
`renew_failed` | One `{agent, error}` per agent whose renewal failed in this pass
`rotate` | `{rotated: 0|1}`; `serial` (the new serial) when `rotated` is 1; `error` when the rotation check could not run (no `cert` configured, certificate file missing, expiry unreadable). With the ML-DSA dispatcher certificate in use (`cert_algorithm = ml-dsa`, or an agent recorded `ml-dsa`), `mldsa` holds its own `{rotated, serial, error}`; an `error` there fails the run too. `deferred` (in `rotate` or `rotate.mldsa`) is `{reason, agents}` when a due rotation waits (0.14.29): `key-change-staged` with the agents that have a key change to that algorithm staged, or `created-this-run` for an ML-DSA certificate this run made; the text prints `RSA certificate rotation deferred: ...` / `ML-DSA certificate rotation deferred: ...`
`expired` | Agents marked stale because the overlap window closed without their confirmation
`cert_expired` | One `{agent, expiry}` per agent whose served certificate has expired (`staged_expiry` too when a renewal is staged on it): a ping failed with a TLS error and the expiry last seen is in the past. The dispatcher cannot connect to such an agent, so it cannot renew it
`cert_expiring` | One `{agent, expiry}` per agent whose served certificate ends before the next maintenance run and has no renewal staged
`retired` | Agents the previous serial was removed from (0 when no retirement was due, or no agent had taken the new serial)
`purged` | Async run records removed
`cert_algorithm` | The `cert_algorithm` in force: `rsa` or `ml-dsa`
`mldsa_blockers` | One `{agent, cert_algorithm, mldsa, version, reason, fix}` per agent not on ML-DSA, whatever the setting, so a fleet can be checked before it is switched: `mldsa` is true, false or null (not known yet). An agent pinned to another dispatcher's CA is listed too (that dispatcher renews it). An agent whose key change failed has that failure as its `reason` (`its key change to ML-DSA failed (<when>): <refusal>`) and the fix the refusal names as its `fix`
```

With `cert_algorithm = ml-dsa` the text output ends with
`Certificate algorithm: ml-dsa; N agent(s) not on ML-DSA yet` and one line per
agent, for example
`ML-DSA blocker: agent2: certificate rsa, ML-DSA capable no, version 0.14.20 - cannot take an ML-DSA certificate: needs OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later`,
each followed by its `  Fix: ...` line,
or `Certificate algorithm: ml-dsa; every agent is on ML-DSA`. A rotation of the
ML-DSA dispatcher certificate prints `ML-DSA certificate rotated: new serial ...`,
and a failed one `Rotation check (ML-DSA certificate): ...`. A renewal refused
because the agent cannot take ML-DSA is a renewal error like any other
(`renew_failed`, `RENEW_FAILED`, `Renewal error:`). The `ACTION=maintain` log line
carries `CERT_ALGORITHM` and `MLDSA_BLOCKERS`.

The four original fields (`ok`, `agents`, `pinged`, `failed`) keep their names
and meaning, except that `ok` is now also 0 for a non-fatal rotation error. The
exit code is unchanged: 1 only when a phase died. The `ACTION=maintain` summary
line in the log carries the same counts (`RENEWED`, `RENEW_FAILED`, `ROTATED`,
`EXPIRED`, `RETIRED`, `PURGED`) and `CERT_EXPIRED` / `CERT_EXPIRING`, the agents above;
`EXPIRED` itself counts agents marked stale, not expired certificates. Each agent
in `cert_expired` also gets an `ACTION=cert-expired` ERR line (`ACTION=cert-expiring`
WARNING for `cert_expiring`) naming the agent, the expiry and the recovery: restart the
agent when a renewal is staged on it (`ctrl-exec-agent-renew.timer` does so within the
hour), otherwise re-pair it (`ctrl-exec-agent request-pairing --dispatcher <host>` on
the agent, then `ctrl-exec-dispatcher approve <reqid>`). `ced list-agents` shows
`CERT EXPIRY` as the certificate the agent serves, as its last successful ping reported
it, and `staged=<expiry> (not yet adopted)` beside it while a renewal is staged but not
adopted; an unreachable agent keeps its last seen expiry. `ced ping --json` results gain `renewed` (1)
or `renew_error` on an agent whose certificate was due and renewed or failed
during that ping; the API never renews and is unchanged.

Exit code is 0 when every phase succeeded, 1 if any phase failed.

---

### serial-status

Show the current dispatcher serial, previous serial, rotation timestamps,
overlap expiry, and per-agent serial state.

```bash
ced serial-status
ced serial-status --json
```

Output columns: hostname, status (current/pending/stale/unknown), last
confirmed timestamp, serial (truncated: the dispatcher serial the agent pins).
Each agent is listed under the rotation of its own recorded algorithm
(0.14.30): first the RSA rotation (`Current serial:` ..., or `No rotation has
been performed.`) and the agents on RSA, then, with an ML-DSA rotation on
record or an agent on ML-DSA, the ML-DSA rotation (`ML-DSA current serial:`
..., or `No ML-DSA rotation has been performed.`) and the agents on ML-DSA.
An agent that moved algorithm is listed under its new one, with the serial its
key change delivered (`current` when that is the serial presented).
`--json` gives `algorithms`, keyed `rsa` and `ml-dsa`, each `{ state, agents }`;
`state`, `mldsa_state` and `agents` (every agent) are kept as before.

Status values:

- `current` - agent has confirmed the current serial
- `pending` - broadcast attempted but not yet confirmed (agent may be offline)
- `stale` - overlap window expired without confirmation; re-pair required
- `unknown` - agent has never received a serial update

---

### doctor

List every problem this dispatcher's files show, each with the command that
fixes it. Use it after an upgrade, or when something does not work and the
symptom does not say why.

```bash
ced doctor [--fix] [--json] [--brief]
```

One line per finding, problems first, then a summary line:

```
PROBLEM  The auth hook /etc/ctrl-exec-dispatcher/auth-hook allows every request (it is the shipped example, or does nothing but exit 0): every API and CLI request is authorised. Fix: add real rules (examples: /usr/share/ctrl-exec/examples/auth-hook.example): sudoedit /etc/ctrl-exec-dispatcher/auth-hook; or comment out auth_hook in /etc/ctrl-exec-dispatcher/ctrl-exec.conf (then api_auth_default applies)
note     The dispatcher config is still at /etc/ctrl-exec and is used there; it works as it is, but has not been moved to /etc/ctrl-exec-dispatcher. Fix: sudo dpkg-reconfigure ctrl-exec-dispatcher (moves it and leaves a symlink at /etc/ctrl-exec)
ctrl-exec-dispatcher doctor: 1 problem, 1 note.
```

`PROBLEM` is something that does not work as configured, or is unsafe; `note`
is something that works but is worth knowing, or that could not be checked.
Checks (the `check` id in `--json` in brackets):

| Check | Finding |
|---|---|
| Config directory | `ced` and `ctrl-exec-api` refuse to start: `/etc/ctrl-exec` beside `/etc/ctrl-exec-dispatcher` (problem, `config-dir`); a config still at `/etc/ctrl-exec`, or a mount there, used in place (note, `config-dir-in-place`, with the command that moves it). `doctor` runs in both cases; the other modes refuse the first |
| `ctrl-exec.conf` | cannot be loaded (problem, `config`) |
| CA and certificate | a fresh install with neither (note, `not-set-up`); `ca.crt` or the dispatcher certificate missing (problem, `ca-cert`, `dispatcher-cert`); the certificate expired or due and not rotated, within 30 days or `cert_renewal_days` (problem, `dispatcher-cert-expiry`); the certificate has no Authority Key Identifier (issued before 0.14 on an OpenSSL 1.1 host), so an agent that also trusts another CA with this CA's name refuses it - fix `rotate-cert` (note, `dispatcher-cert-no-aki`; see *Two CAs with one name* under `request-pairing`) |
| Auth hook | `auth_hook` names a missing or non-executable file, so every request is denied (problem, `auth-hook-missing`, `auth-hook-not-executable`); the hook allows everything - after comments, nothing but `exit 0`, as the shipped example (problem, `auth-hook-allow-all`) |
| API listener | settings `ctrl-exec-api` refuses (problem, `api-config`, with its reason); `api_socket` absent (note, `api-socket-absent`: the API is not running); the socket wider than 0660, or not in `api_socket_group` (problem, `api-socket-mode`, `api-socket-group`) |
| Registry | an agent paired keeping a certificate another dispatcher's CA issued (`approve` pinned the CA), expiring within 30 days: this dispatcher never renews it (problem, `agent-cert-pinned-expiry`); any other agent whose certificate has expired (problem, `agent-cert-expired`); an entry whose certificate name (`agent_cn`) is not yet recorded - registered before 0.14.11, recorded at the next connection (note, `agent-identity-unrecorded`); an entry whose `agent_cn` was trusted on first use, deprecated and removed in 0.15.0 - check it is the agent, then confirm it with `edit-agent <name> --agent-cn <cn>` or re-pair (note, `agent-identity-first-use`) |
| Certificate rotation | a rotation interrupted before its new certificate was installed (problem, `rotation-unfinished`; `maintain` or `rotate-cert` finishes it); an agent that missed a rotation and refuses this dispatcher: `stale` (the overlap window closed), or `pending` with no previous certificate kept to reach it with, as a rotation before 0.14 left it (problem, `agent-missed-rotation`; pair it again). An agent `pending` within the overlap window is retried automatically and not reported. A due rotation waiting for a staged key change (note, `rotation-deferred`, 0.14.29); an agent that refuses this dispatcher's serial outside a rotation, as one that adopted a key change after the certificate it pins was rotated away (problem, `agent-serial-mismatch`, naming the serial it pins; pair it again with `--rekey` and restart it) |

`--fix` also makes the changes that cannot lose data or widen access, and
lists each as `fixed`: the API socket's mode back to 0660 and its group back to
`api_socket_group`, which is what `ctrl-exec-api` sets at every start. Nothing
else is changed (moving the config directory is the installers' job). A second
`--fix` changes nothing.

`--json` prints one object on stdout and nothing else:

```json
{"findings":[{"check":"auth-hook-allow-all","fix":"...","fixed":false,"severity":"problem","what":"..."}],"fixed":0,"notes":0,"ok":false,"problems":1,"program":"ctrl-exec-dispatcher"}
```

`--brief` lists problems and fixes only, and counts the notes; with nothing to
fix it prints one line. The package upgrade and `install.sh` run
`doctor --brief` after an upgrade and print the result; they never use
`--fix`, and its result never fails the install.

Each finding is also logged: `ACTION=doctor-finding PROGRAM=ctrl-exec-dispatcher
SEVERITY=<problem|note> CHECK=<id> WHAT=<text> FIX=<command>` (`FIXED=1` when
`--fix` made it), at WARNING for a problem, INFO otherwise.

Without root it checks what it can read (members of the `ctrl-exec` group read
the config and the registry) and reports the rest as a note: `Could not read
<path> (permission denied)`.

Exit code: 0 when no problem was found (notes may remain), 1 when one was, 2 on
bad usage.

---

## ctrl-exec.conf

Configuration file for the dispatcher and ctrl-exec-api processes.
Default path: `/etc/ctrl-exec-dispatcher/ctrl-exec.conf`.

The file is flat: `key = value` lines starting in the first column, and whole-line
comments (`#`); it has no sections, and the position of a key does not matter. From
0.14.27 a line in any other shape (indented, a `[section]` header, no `=`) is refused
with the file and line, where earlier versions dropped it without a word. A key with an
empty value is read as unset.

Key settings:

`cert`, `key`, `ca`
: Paths to the dispatcher's TLS certificate, private key, and CA
  certificate. Required for all mTLS operations.

`dispatcher_id`
: Stable identity for this dispatcher. Defaults to the dispatcher
  hostname. Delivered to each agent at pairing and recorded against the
  dispatcher's cert serial in the agent's trusted-dispatcher map. Agent
  permission and attribution key on this id, so it must remain stable
  across cert rotations - set it explicitly if the hostname may change.

  ```
  dispatcher_id = ctrl-exec-primary
  ```

`read_timeout`
: How long (in seconds) the dispatcher waits for a response from an agent
  before reporting a timeout error. Default: 60. With `run_deadline` off
  (the default) and no caller timeout, the script continues running on the
  agent after a timeout - only the dispatcher's ability to receive the
  output is affected. With `run_deadline = on` the agent stops it shortly
  before (see `run_deadline`). Raise this value for scripts that are
  expected to take longer than 60 seconds. One agent can override it with
  `edit-agent <name> --read-timeout <n>`.

  ```
  read_timeout = 120
  ```

`run_deadline`
: `off` (the default) or `on`. With `on`, every synchronous run carries a
  deadline to the agent: the agent's wait (`read_timeout`, or the agent's
  own `--read-timeout`) less `run_deadline_grace` and 2 seconds, so the
  reply arrives before the dispatcher gives up. At the deadline the agent
  sends SIGTERM to the script's process group, then SIGKILL after
  `run_deadline_grace`, and replies with `exit` -1, `timed_out: true`, an
  `error` ("stopped at the deadline (Ns)") and the output written until
  then. A caller that disconnects while the run is in progress (a client of
  the API, or `ced` interrupted) stops it the same way. A caller's own
  timeout (`ced run --timeout`, the API's `timeout`) also sends a deadline,
  even with `run_deadline` off; it can shorten the deadline, never
  lengthen it. Async runs get a deadline only from a caller's timeout.
  Agents older than 0.14.13 ignore the deadline: there the run continues
  as before. Any other value is logged (`ACTION=run-deadline-invalid`) and
  read as `off`.

  ```
  run_deadline = on
  ```

  A client that shuts down its sending side after the request (an HTTP
  half-close) is read as gone while a deadline is in force; curl, LWP and
  HTTP::Tiny do not do that.

`run_deadline_grace`
: Seconds between SIGTERM and SIGKILL when a run is stopped at its
  deadline. A whole number 0-300; default 5. Sent to the agent with the
  deadline. Any other value is logged (`ACTION=run-deadline-grace-invalid`)
  and the default used.

`timeout`
: Deprecated alias for `read_timeout`. Accepted for backward compatibility.

`max_parallel`
: Maximum concurrent agent connections per fan-out operation (run/ping/discovery
  over a fleet). Default: 64. Bounds how many TLS clients are forked at once so a
  large fleet does not exhaust file descriptors; hosts beyond the cap queue. Read
  by `Exec::Engine`.

  ```
  max_parallel = 64
  ```

`max_input_bytes`
: Largest total size, in bytes, of the values in a run's confidential `input`
  (see `POST /run` in API.md). Default: 1048576 (1 MiB). A larger input is
  refused with a 400 at the API. The API's request body limit is 1 MiB plus
  this value. The agent has its own `max_input_bytes` and refuses what exceeds
  it; set them alike. At most 32 fields are allowed, regardless of this setting.

  ```
  max_input_bytes = 1048576
  ```

`api_socket`
: Absolute path of a unix socket for same-host API callers. Optional; not set
  by default. The socket is created mode 0660, so file permissions decide who
  may call: the socket's owner (the API's user) and members of
  `api_socket_group`. Requests on the socket are handled exactly as on TCP and
  pass the same auth hook, which sees `source_ip` as `unix:<path>` and the
  caller's uid (from the kernel, `SO_PEERCRED`) as `peer_uid` /
  `ENVEXEC_PEER_UID`. A run started over the socket stores that uid with its
  submitter; on `GET /status/{reqid}` and `POST /stop/{reqid}` (hook action
  `stop`) the hook also gets it as `owner_peer_uid` /
  `ENVEXEC_OWNER_PEER_UID` (null / empty for a run started over TCP or recorded
  before this), beside the current caller's `peer_uid`, so a hook can allow
  "same uid as the starter". It is for hooks only and is not in the status
  response. Every dispatcher-side hook call also gets `ENVEXEC_CALLER` (`cli` for
  `ced`, `api` for a request the API serves) and `ENVEXEC_LISTENER` (`unix`,
  `tcp` or `tls` for an API caller, empty for `ced`), set by ctrl-exec and not
  from the request; `ced` through this socket is `api` on `unix`. The agent's
  hook is not given them. The packaged systemd unit creates `/run/ctrl-exec-api`
  for it. At start-up an existing socket nothing answers on (left by a crash)
  is replaced; a socket another process answers on, or a path that is not a
  socket (a file, directory or symlink), stops start-up and is left alone. The
  file is removed when the API stops. Confidential run input (`input` on
  `POST /run`) should travel only over this socket or TLS.

  ```
  api_socket = /run/ctrl-exec-api/api.sock
  ```

`api_socket_group`
: Group of the `api_socket` file, by name or number. Default: the API's own
  group (`ctrl-exec` under the packaged unit). The API's user must be a member
  of the group. Setting it without `api_socket` is refused.

`api_port`
: Port for the `ctrl-exec-api` TCP listener. Default: 7445. `off` turns the
  TCP listener off, leaving only `api_socket` (which must then be set). The
  socket and TCP listeners can run together.

`api_tls_cert`, `api_tls_key`
: TLS certificate and key, provided by the operator, for the TCP listener.
  Optional: with neither set the TCP listener is plain HTTP. With both set it
  is HTTPS only. Setting one without the other, naming a file the API's user
  cannot read, a certificate and key that do not match, or setting them with
  `api_port = off` stops start-up with an error (exit 78) rather than falling
  back to plain HTTP. Use a certificate whose subject alternative name matches
  the host name clients connect to, from a CA the clients trust; clients
  verify it (`ctrl-exec-cli --ca FILE`, `curl --cacert FILE`).
  The names `api_cert` and `api_key` are refused at start-up (exit 78) with a
  message naming the new key.

`api_bind`
: Network address the API server binds to. Default: `127.0.0.1` (localhost
  only). Set to `0.0.0.0` to accept connections on all interfaces, or to a
  specific interface address. Only change this if external clients need direct
  access; prefer a reverse proxy for internet-facing deployments.

  ```
  api_bind = 0.0.0.0
  ```

`api_auth_default`
: Controls API behaviour when no `auth_hook` is configured. Accepts `deny`
  (default) or `allow`. With `deny`, all requests are rejected until a hook
  is configured. With `allow`, all requests are authorised without a hook -
  suitable only for isolated networks. When a hook is configured this setting
  has no effect.

  ```
  api_auth_default = allow
  ```

`api_forward_token`
: Whether the API passes the caller's `token` on to the agents on a `run`
  (default `yes`). With `no` (also `0`, `off`, `false`) the agents receive an
  empty token, so it is absent from the script's stdin context under
  `input=context` and from the agent's own auth hook; the API's own
  `auth_hook` always receives the real token. Applies to the API only: `ced`
  sends the token its operator typed, if any. An unrecognised value keeps
  the default.

  ```
  api_forward_token = no
  ```

`auth_deny_generic`
: When enabled (`1`/`yes`; default off), the API returns a generic `403`
  with `{"error":"forbidden"}` for denied `run`, `ping`, and `discovery`
  requests, withholding the specific denial reason and code from the caller
  to reduce information disclosure. The full reason is still logged
  server-side. Off returns the detailed reason and code.

  ```
  auth_deny_generic = 1
  ```

`tls_require_pq`
: When enabled (`1`/`yes`/`true`/`on`; default off), the dispatcher offers only
  post-quantum hybrid key-exchange groups (X25519MLKEM768 and the other ML-KEM
  hybrids) and TLS 1.3 on every connection it makes to an agent and on its
  pairing listener and API listener, so an agent whose OpenSSL is older than 3.5
  (or that offers TLS 1.2 only) cannot connect. If this host's OpenSSL lacks
  ML-KEM the dispatcher services refuse to start, naming the setting and the
  OpenSSL version, and `doctor` reports it as a problem. Any value other than
  yes or no is an error. Read at start.

  ```
  tls_require_pq = yes
  ```

`cert_algorithm`
: The algorithm of every certificate the dispatcher issues and of the one it
  authenticates to agents with: `rsa` (default) or `ml-dsa` (ML-DSA-65, FIPS
  204). Any other value is an error naming the file. With `ml-dsa`:
  the first `ctrl-exec-dispatcher` command run as root (`maintain`) creates
  `ca-mldsa.key` and `ca-mldsa.crt` beside the CA and `<cert>-mldsa.crt` and
  `<key>-mldsa.key` beside `cert` and `key` (for example
  `dispatcher-mldsa.crt`), with the modes and owners of their RSA
  counterparts, and never replaces them; `ctrl-exec-api` and the pairing
  listener refuse to start until they exist. Pairing issues ML-DSA
  certificates and refuses an RSA CSR; `maintain` moves each agent that can take
  ML-DSA at its next renewal (a key change, staged and adopted at the agent's
  restart) and refuses the renewal of one that cannot. Each agent is reached
  with the certificate of its recorded algorithm and accepted only from the CA
  of that algorithm. Setting `rsa` again moves agents back the same way. On a
  host whose OpenSSL has no ML-DSA (older than 3.5) `ml-dsa` makes every
  command that connects to an agent, the API and pairing refuse to start, and
  `doctor` reports a problem. Read at start. See
  [Post-quantum certificates](SECURITY.md#post-quantum-certificates-opt-in).

  ```
  cert_algorithm = ml-dsa
  ```

### Cert rotation settings

`cert_days`
: Lifetime in days of every certificate the dispatcher issues: an agent
  certificate signed at pairing, an agent certificate signed at renewal, and the
  dispatcher's own certificate (`setup-ctrl-exec`, automatic rotation). One
  default, 365. A value that is not a positive whole number is logged
  (`ACTION=cert-days-invalid`) and 365 is used. The CA certificate has its own
  lifetime. Existing certificates keep the lifetime they were issued with. An
  agent certificate is renewed by `maintain` once less than half of `cert_days`
  remains. Every certificate the dispatcher issues starts one hour in the past
  (its end is `cert_days` from issuance), so an agent's clock may lag the
  dispatcher's by up to an hour and still accept a fresh certificate.

`cert_renewal_days`
: Begin renewal this many days before the dispatcher cert expires. Default: 90.
  It governs the dispatcher's own certificate only; agent certificates follow
  half of `cert_days`.
  With `cert_days = 365`, renewal begins at day 275 of the cert's life.

`cert_overlap_days`
: After rotation, continue retrying agents that missed the serial broadcast for
  this many days before marking them `stale` (requiring re-pair); the old
  serial stays trusted, and the previous certificate kept, for as long. Default: 30.
  Configurable to accommodate fleets with agents that are offline for extended
  periods.

  ```
  cert_overlap_days = 60
  ```

`cert_check_interval`
: Seconds between internal cert expiry checks. Default: 14400 (4 hours). Reduce
  for testing. The check is lightweight: read the cert, compare notAfter to now.

`auth_hook`
: Path to an executable called before every `run` and `ping` operation.
  Receives request context as JSON on stdin. On an allow it may name the
  authenticated caller with a `caller=<name>` line on stdout, which the run's
  script gets as `ENVEXEC_CALLER_NAME` (see "The caller's name"). See
  INSTALL.md for the full interface contract.

---

## agent.conf

Configuration file for the `ctrl-exec-agent` process.
Default path: `/etc/ctrl-exec-agent/agent.conf`.

Top-level settings go above the first `[section]`. Every key after a `[profile NAME]`
header belongs to that profile, so a top-level setting written at the end of a file
that ends in a profile (`tls_require_pq`, `bind`, `allowed_ips`, ...) is not
read as one. From 0.14.27 the agent refuses to start on it, naming the line
(`'/etc/ctrl-exec-agent/agent.conf' line 278: 'tls_require_pq' is a top-level setting, not a
[profile main] key: move it above the first [section]`), and on any other key a profile
does not have (`run_as`, `caps`, `writable` and `no_new_privileges` are the profile keys).
The only sections are `[tags]` and `[profile NAME]`; any other section header is
refused the same way. A tag in `[tags]` named like a top-level setting (any case:
`[tags]` followed by `Port = 1`) is refused too, with the same wording
(`... 'port' is a top-level setting, not a [tags] name: move it above the first
[section]`), since it is a setting written after `[tags]` and would do nothing.
Earlier versions dropped such lines without a word.
`tools/check-agent-conf-placement.sh [PATH]` lists them with line numbers (exit 1) on a host
that still runs an older version; `ctrl-exec-agent self-check` and `doctor` name the
line on 0.14.27.

Key settings:

`port`
: Port the agent listens on for mTLS connections from the dispatcher. Default: 7443.

`bind`
: The one address the agent listens on: an IPv4 or IPv6 literal (`127.0.0.1`,
  `::1`), passed to the listener as its local address. Not a host name, and no
  brackets, zone id or port. Unset (the default), the agent listens on every
  address, as before. Connections to any other address of the host are refused
  by the kernel, unlike `allowed_ips`, which drops them after the TCP accept.
  An invalid value, or an address this host does not have, stops the agent
  starting (exit 78 for an invalid value): the reason is printed and logged
  (`ACTION=config-error`, or `Cannot start server on <address>`), `doctor`
  reports it, and `self-check` shows the address in force (`Listens on`). Like
  `port`, it is read once at start: a change needs a restart. IPv6 is
  supported; `0.0.0.0` and `::` are accepted and mean every address of that
  family.

  ```
  bind = 127.0.0.1
  ```

`cert`, `key`, `ca`
: Paths to the agent's TLS certificate, private key, and CA certificate. Like
  `port`, these are read once at start: a change needs a restart (SIGHUP keeps
  the running values and logs that a restart is needed).

  The `ca` file is the agent's CA bundle: one PEM certificate for each
  dispatcher CA the agent trusts, in the order they were paired. Pairing
  appends the dispatcher's CA certificate to `/etc/ctrl-exec-agent/ca.crt`
  unless a certificate with the same SHA-256 fingerprint is already there; it
  never replaces the CAs of dispatchers paired before. An agent paired before
  0.14 holds one certificate, a bundle of one, and needs no change. The TLS
  listener accepts a peer certificate issued by any CA in the bundle; which
  dispatcher the peer is, if any, is decided by the trusted-dispatcher map
  below, by issuing CA and serial. A renewed agent certificate must come from
  the CA that issued the current one. The running agent watches the file:
  when it changes (a pairing appends to it) the listener is given the new set
  of CAs at the next connection, with no restart (`ACTION=ca-bundle-reload`).
  A bundle with no readable certificate leaves the listener with the CAs it
  had.

`revoked_serials`
: Path to a file listing revoked TLS certificate serial numbers, one per line.
  Connections presenting a revoked cert are rejected immediately after the mTLS
  handshake, before any request is processed. Reloaded on SIGHUP without restart.

  A line is either `<serial>`, which revokes that serial whatever CA issued
  the certificate (the only form before 0.14, still honoured), or
  `<ca-fingerprint> <serial>`, which revokes it only in certificates issued by
  that CA, so the same serial from another dispatcher's CA still runs.
  `<ca-fingerprint>` is the CA certificate's SHA-256 fingerprint as 64 hex
  characters (colons removed):

  ```
  openssl x509 -in ca.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :
  ```

  Accepted serial formats (all normalised to lowercase hex on load):

  - Plain hex: `deadbeef`
  - Colon-separated: `DE:AD:BE:EF` (as returned by some tools and `IO::Socket::SSL`)
  - `0x`-prefixed: `0xdeadbeef`
  - `serial=`-prefixed: `serial=DEADBEEF` (as output by `openssl x509 -serial`)
  - Decimal integer: `3735928559`

  Serials the CA issues (since 0.13.0) are random 32-digit lowercase hex values
  with no leading zero; certificates issued earlier keep their (short,
  sequential) serials, and both forms match through the same normalisation.

  Lines beginning with `#` are treated as comments.

  Default: `/etc/ctrl-exec-agent/revoked-serials`. A missing or empty file
  means no certs are revoked.

  ```
  revoked_serials = /etc/ctrl-exec-agent/revoked-serials
  ```

`trusted_dispatchers_path`
: Path to the trusted-dispatcher map. Each line maps a dispatcher
  certificate, named by its issuing CA and its serial, to a dispatcher id:
  `<ca-fingerprint> <hex-serial> <dispatcher-id>`, where `<ca-fingerprint>`
  is the SHA-256 fingerprint (64 hex characters) of the CA in the `ca` bundle
  that issued the dispatcher's certificate. Written automatically by
  `request-pairing` and updated in place during cert rotation - do not edit
  manually. Pairing appends an entry, so an agent can serve multiple
  dispatchers natively; re-pair to add another. Re-pairing a dispatcher id
  under a different CA ends that id's entries under its old CA. The `/run`,
  `/ping`, `/result`, `/rotate-serial` and `/capabilities` endpoints reject a
  peer unless both its issuing CA and its serial match an entry, so a
  certificate from another trusted CA that carries a trusted serial is
  refused; the matched dispatcher identity drives permission and attribution.
  A dispatcher cert rotation updates the map automatically over the run
  channel (the rotated serial is added under the caller's CA, then the old
  serial removed after the overlap window), so no re-pairing is needed for a
  reachable agent.

  Upgrade: before 0.14 a line was `<hex-serial> <dispatcher-id>`. The agent
  reads that form and, on first load (start or reload), rewrites each such
  line with the fingerprint of the CA in its `ca` file and logs
  `ACTION=trusted-map-upgrade`. No operator step. If the map cannot be
  rewritten the upgrade holds in memory, a warning is logged and it is
  retried on the next load.

  Default: `/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers`. The map lives in
  the agent-writable state directory, not the root-owned config dir, so the
  non-root agent service user can rewrite it in place during cert rotation.
  Reloaded on SIGHUP.

`dispatcher_cn`
: Removed. Previously used to restrict `/capabilities` by cert CN. Replaced
  by the trusted-dispatcher map via `trusted_dispatchers_path`.

`script_dirs`
: Colon-separated list of absolute directory paths. If set, any script in
  `scripts.conf` whose path does not fall under one of these directories is
  rejected at load time and re-validated at execution time. A run of a script
  rejected this way answers `script not permitted: '<path>' is not under
  script_dirs (<dirs>)`, and `ctrl-exec-agent self-check` lists it as SKIPPED
  (see "script not permitted" in TROUBLESHOOTING.md).

  ```
  script_dirs = /opt/ctrl-exec-scripts:/usr/local/lib/ctrl-exec-scripts
  ```

`script_ownership`
: `warn` (the default) or `strict`; any other value is a configuration error
  (the agent and the executor both refuse to start). What happens to a script
  that breaks the ownership rule - the script and every directory from `/`
  down to it owned by root and not group- or other-writable (SECURITY.md,
  "Script ownership").

  - `warn`: the script stays allowlisted and runs. The reason is logged once
    each time `scripts.conf` is loaded (start and reload) as
    `ACTION=script-ownership REASON=... SCRIPT=...` at WARNING, and
    `ctrl-exec-agent self-check` shows it next to the script
    (`[warning: '/srv/scripts' is group-writable]`). Nothing is added to a
    run's output.
  - `strict`: the script is refused. The agent skips it at load
    (`script not permitted: <reason>`, listed by self-check as SKIPPED) and
    checks again before each run; the executor refuses it with exit 126.

  `warn` accepts that a user who can write the script or a directory on its
  path can change what a profile runs. Set `strict` once self-check shows no
  warnings.

  ```
  script_ownership = strict
  ```

`script_path`
: The `PATH` every script gets, run directly or through the executor:
  colon-separated absolute directories. Unset, it is the fixed default
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, as before
  0.14.1. Each entry must be non-empty, made only of `A-Z a-z 0-9 / . _ + -`,
  start with `/` and have no `.` or `..` component; the whole value is at most
  4090 bytes (the executor holds `PATH=<value>` in a 4096-byte buffer).

  An invalid value does not stop the agent or the executor. Scripts get the
  default `PATH`; the agent logs
  `ACTION=config-warn KEY=script_path MSG="invalid script_path (<why>) - using the default PATH"`
  at WARNING and the executor writes the same reason to its stderr (journal),
  each time it loads `agent.conf`. `ctrl-exec-agent self-check` shows the
  `PATH` in force (`Script PATH:`), and `ctrl-exec-agent doctor` reports the
  invalid value as a problem. The agent and the executor read the same value
  from the same file, and follow a change on reload like the other keys.

  The directories are not put through the script ownership walk (on NixOS
  `/run/current-system/sw/bin` resolves into the group-writable `/nix/store`,
  and the default directories are not checked either). `doctor` notes an
  entry that does not exist, or whose directory, symlinks resolved, is not
  root-owned or is group- or world-writable.

  ```
  script_path = /run/wrappers/bin:/run/current-system/sw/bin
  ```

`auth_hook`
: Path to an executable called before every `run` request on the agent,
  after allowlist validation. Enables independent downstream token validation
  separate from the dispatcher's own hook.

  The hook receives request context as a JSON object on stdin and as individual
  environment variables. Exit codes:

  - `0` - authorised, request proceeds
  - `1` - denied (generic refusal)
  - `2` - bad credentials (token not recognised or expired)
  - `3` - insufficient privilege (credentials valid but not permitted for this script)

  If no hook is configured, the request is authorised unconditionally - the agent
  relies on mTLS for identity; the hook is for additional policy enforcement only.

  See the [Auth hook (agent-side)] section under `ctrl-exec-agent` for context
  fields, environment variables, and differences from the dispatcher-side hook.

`pairing_port`
: Port the agent listens on during pairing. Default: 7444. Must match the
  `--port` value passed to `ctrl-exec-agent request-pairing` and the port
  used by `ced pairing-mode`.

  ```
  pairing_port = 7444
  ```

`pairing_max_queue`
: Maximum number of pairing requests held in the queue at one time. When
  the limit is reached, incoming requests are rejected immediately with
  `ACTION=pair-reject REASON=queue-full`. Default: 10. Raise this value
  only on deployments where many agents are paired concurrently; the queue
  is normally short-lived as each request is approved or denied within
  seconds.

  ```
  pairing_max_queue = 10
  ```

`allowed_ips`
: Comma-separated list of IPv4 addresses (`10.0.0.1`) and CIDR prefixes
  (`192.168.1.0/24`) permitted to connect to the agent's mTLS port. Any prefix
  length from 1 to 32 is accepted (`/23`, `/31` and `/32` included); an address
  with host bits set (`10.0.0.5/24`) matches its network. Connections from
  addresses not on the list are dropped immediately after the TCP accept,
  before the TLS handshake. If unset, all source addresses are accepted.

  ```
  allowed_ips = 192.168.1.0/24, 10.0.0.1, 172.16.4.0/23
  ```

  From 0.14.27 an entry the agent cannot parse is a configuration error, never
  skipped: the agent refuses to start (exit 78), names the file and the entry,
  and `self-check` and `doctor` print the same message. A list with no valid
  entry no longer allows every address. The refusals:

  ```
  '/etc/ctrl-exec-agent/agent.conf': allowed_ips entry '10.0.0.0/33': the prefix length must be a number from 1 to 32
  '/etc/ctrl-exec-agent/agent.conf': allowed_ips entry '0.0.0.0/0': a /0 prefix allows every address; remove allowed_ips instead
  '/etc/ctrl-exec-agent/agent.conf': allowed_ips entry 'fd00::1': allowed_ips is IPv4 only; use bind and a host firewall to restrict an IPv6 source
  '/etc/ctrl-exec-agent/agent.conf': allowed_ips entry '10.0.0': not an IPv4 address (a.b.c.d) or CIDR prefix (a.b.c.d/N)
  '/etc/ctrl-exec-agent/agent.conf': allowed_ips is set but holds no entry; remove the line to allow every address
  ```

  `allowed_ips` is IPv4 only. An IPv6 entry is refused; to restrict IPv6
  sources set `bind` to the interface address and use a host firewall rule for
  the agent's port. A connection from an IPv6 address is never on the list.
  `tools/check-agent-conf-placement.sh` lists the entries a 0.14.27 agent
  would refuse.

`tls_require_pq`
: When enabled (`1`/`yes`/`true`/`on`; default off), the agent accepts only
  post-quantum hybrid key-exchange groups (X25519MLKEM768 and the other ML-KEM
  hybrids) and TLS 1.3, so a dispatcher whose OpenSSL is older than 3.5 (or that
  offers only classical groups or TLS 1.2) cannot connect; its pairing
  connection follows the setting too. If this host's OpenSSL lacks ML-KEM the
  agent refuses to start, naming the setting and the OpenSSL version, and
  `doctor` reports it as a problem. Any value other than yes or no is an error.
  Restart-only: a reload keeps the running value and says so. The agent's log
  lines for `ping` and `run` carry `KEX=<group>`. See
  [Post-quantum key exchange](SECURITY.md#post-quantum-key-exchange).

  ```
  tls_require_pq = yes
  ```

### Rate limiting settings

The agent applies two independent rate limits per source IP. Both are
tracked in memory and reset on agent restart or SIGHUP.

**Trusted dispatchers are exempt from the volume threshold** (since 0.12.4).
The accept loop reads the peer certificate serial before the rate check; a
serial present in the trusted-dispatcher map (`trusted_dispatchers_path`, written
at pairing) identifies a dispatcher whose every request will be served anyway,
and its connections are not counted. Every run, ping, result poll and
discovery is a separate connection, so without the exemption ~10 operations
in a minute from the one paired dispatcher tripped a 5-minute block. The
volume threshold therefore governs CA-signed-but-unpaired peers; the probe
threshold, `max_children` and `allowed_ips` apply to everyone.

The agent accepts the TCP connection, applies `allowed_ips`, and only then runs
the TLS handshake on the accepted socket, so a failed handshake is counted
under the connecting peer's own address. The handshake has a 5-second limit;
a client that connects and stays silent is dropped at that point and counted as
a failure. The accept loop is single-threaded, so one silent client can delay
other new connections by up to those 5 seconds.

A blocked peer receives `HTTP/1.0 429 Too Many Requests` with a JSON body
`{"status":"error","error":"rate limited","retry_after":<seconds>}` before the
connection is closed (earlier releases closed it silently, which the
dispatcher reported as `no response from child`).
The agent half-closes after the reply and discards what the client already sent
(at most 64 KiB and 1 second in all) before closing, so the reply is not lost to a
TCP reset.

The volume threshold blocks IPs that open an unusually high number of
connections in a short window — consistent with port scanning or connection
flooding. The probe threshold blocks IPs that repeatedly fail TLS
handshakes — consistent with certificate probing or brute-force attempts.

`rate_limit_volume`
: Volume threshold in the format `limit/window/block`. Blocks a source IP
  for `block` seconds when it opens more than `limit` connections within
  `window` seconds. Default: `10/60/300` (10 connections in 60 seconds
  triggers a 5-minute block).

  ```
  rate_limit_volume = 10/60/300
  ```

`rate_limit_probe`
: Probe threshold in the format `limit/window/block`. Blocks a source IP
  for `block` seconds when it produces more than `limit` TLS handshake
  failures within `window` seconds. Default: `3/600/3600` (3 failures in
  10 minutes triggers a 1-hour block).

  ```
  rate_limit_probe = 3/600/3600
  ```

`rate_limit_disable`
: Set to `1` to disable all rate limiting. Intended for use during the
  integration test suite, which opens many connections rapidly from
  localhost. Do not set in production. (This is the key name `Config.pm`
  reads; `disable_rate_limit` is not recognised.) Since 0.12.4 the paired
  dispatcher is exempt from the volume threshold, so the suite's own
  dispatcher no longer needs this unless it also exercises unpaired peers.

  ```
  rate_limit_disable = 1
  ```

### Agent tags

Arbitrary key/value metadata attached to the agent and returned in the
`/capabilities` response. Used by the API and any tooling that queries
agent capabilities to filter or label agents by environment, role, or
location without requiring separate inventory.

Defined in a `[tags]` section in `agent.conf`:

```ini
[tags]
env = production
role = database
location = ams1
```

Tags are returned as a JSON object in the `tags` field of the
`/capabilities` response:

```json
{
  "status": "ok",
  "host": "db1.example.com",
  "version": "1.0.0",
  "scripts": [...],
  "tags": { "env": "production", "role": "database", "location": "ams1" }
}
```

Tag keys and values are arbitrary strings. No reserved keys. An agent
with no `[tags]` section returns `"tags": {}`.

### Script schema sidecars

Each allowlisted script may have an optional schema sidecar describing its
arguments, so tools that consume the API can type each script. The agent
looks for a file beside the script with `.schema.json` appended:

```
/opt/ctrl-exec-scripts/check-disk.sh
/opt/ctrl-exec-scripts/check-disk.sh.schema.json   ← optional sidecar
```

The sidecar is a JSON object holding a JSON Schema for the script's arguments
plus protocol-neutral metadata (`description`, and the behavioural flags
`read_only` / `destructive` / `idempotent`):

```json
{
  "version": "2",
  "description": "Check disk usage against a threshold",
  "read_only": true,
  "arguments": {
    "type": "object",
    "properties": { "threshold": { "type": "integer", "minimum": 1, "maximum": 100 } }
  },
  "argv": [ { "arg": "threshold" } ]
}
```

When present, the agent advertises it in the `/capabilities` response as
`schema` plus a derived `schema_version` (the explicit `version`, or a
content hash), and `/discovery` and `/openapi-live.json` carry it through.
The MCP bridge consumes this to expose each script as a typed tool; it is also
usable by a UI or for argument validation.

The sidecar is read **only for allowlisted scripts**, capped at 64 KiB, and
reloaded on SIGHUP with the allowlist. A missing, oversize, or invalid sidecar
is skipped (logged as `ACTION=schema-skip`) — the script stays callable, just
untyped. The agent never executes or interprets the sidecar; it only advertises
it. See `docs/SCHEMA-SIDECAR.md` for the full format, the version-identity
rule, and the cross-host version-collision behaviour.

### Configuration directories (`profiles.d`, `scripts.d`)

A machine that several applications share can give each application a file of
its own, added, replaced and removed without touching another's, instead of
everyone editing `agent.conf` and `scripts.conf`.

`/etc/ctrl-exec-agent/scripts.d/*.conf`
: Script entries, in the `scripts.conf` syntax (`name = /path [profile=...]
  [input=...] [output=...] [dispatchers=...]`), with the same rules for each
  entry.

`/etc/ctrl-exec-agent/profiles.d/*.conf`
: `[profile NAME]` sections only, with the keys of a profile in `agent.conf`
  (`run_as`, `caps`, `writable`, `no_new_privileges`). Any other section, any
  other `agent.conf` key, or a key outside a `[profile]` section is a
  configuration error naming the file and line.

#### Profile keys: `run_as`, `caps` and what they leave

`run_as = root` with no `caps` line runs the script as root **with no
capabilities**: the user id is 0, but the executor drops every capability
(the bounding set and the process's own sets are emptied), so the script cannot
do what only a capability allows. It cannot, for example, enter another
user's `0700` home directory or read their files (that needs
`CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`), change a file's owner
(`CAP_CHOWN`) or signal another user's process (`CAP_KILL`). List the
capabilities the script needs in `caps` (`caps = CAP_DAC_READ_SEARCH`); a
profile keeps those and nothing else. A profile with no `run_as` runs as the
executor's own user, root, and the same holds for its `caps`.

A profile may list at most 32 capabilities. More is a configuration error:
the agent refuses to start (and a reload is refused) with
`Profile '<name>': too many caps in '<file>' (max 32)`, and the executor
refuses the same file.

Both directories are optional: absent or empty, the agent reads exactly what it
reads without them. They sit beside the main files (in the directory of
`agent.conf` and of `scripts.conf`, so `--config` and `--allowlist` in another
directory find theirs there). The packages create both, empty, with the mode and
owner of the config directory (750 `root:ctrl-exec-agent`; on OpenWrt they are
under `/etc/ctrl-exec-agent/`, which `sysupgrade` keeps).

Read order
: The main file first, then the files of the directory in byte order of file
  name (`10-app.conf` before `2-app.conf`, `B.conf` before `a.conf`). A script
  in any file may name a profile from any `profiles.d` file or from
  `agent.conf`.

Names that count
: Only a regular file named `NAME.conf`, matching
  `^[A-Za-z0-9][A-Za-z0-9._-]*\.conf$`. Everything else is ignored: editor
  backups (`app.conf~`, `app.conf.bak`), package leftovers (`.dpkg-old`,
  `.dpkg-dist`, `.apk-new`), dotfiles, symbolic links and subdirectories.
  `doctor` and `self-check` list each ignored entry with the reason.

A name defined twice
: A script name or a profile name defined in two files (the main file and a
  directory file, or any two directory files) is a configuration error naming
  both files and the lines. Nothing is overridden silently. At start the agent
  does not start (exit 78, as for any configuration error). On a reload (SIGHUP,
  or the automatic reload below) the reload is refused, the running
  configuration stays in force, and the reason is logged (`ACTION=reload-fail`).
  The executor refuses a script defined twice and reports a profile defined
  twice as a configuration error, so it never picks one. A name repeated inside
  one file keeps the rule of the main files (the last valid entry wins); a
  `[profile NAME]` section repeated in one file is merged key by key, the later
  value winning, never an error, and `self-check` (a `WARNING` line), `doctor`
  (note `profile-repeated`) and the agent log (`ACTION=profile-repeated`, at
  start and at each reload) name both lines and the value in force. A
  `scripts.conf` that cannot be read, and an entry naming an undefined profile,
  keep their behaviour: the first keeps the previous allowlist on a reload, the
  second skips only that entry.

Ownership and modes
: The directories and each file in them follow the rule scripts follow, under
  the same `script_ownership` setting: owned by root, not group- or
  world-writable. With `warn` (the default) a file or directory that breaks it
  is read and the reason is logged (`ACTION=config-dir-ownership`) and shown by
  `doctor`; with `strict` it is a configuration error and nothing from that
  directory is read. The executor applies the same rule under `strict`. The
  main files are not checked by the agent (the packages install them 640
  `root:ctrl-exec-agent`); files for these directories should be 640
  `root:ctrl-exec-agent`.

Reload
: The agent notices a file added to, changed in or removed from either
  directory at the next connection, as it does an edit of the main files (see
  `serve`), and reloads; the executor reads both directories afresh. An
  application's file can therefore be replaced or removed with no reload
  command, and a reload (or SIGHUP) applies it at once. Replacing one file
  leaves every other file's scripts and profiles as they were.

`ced audit` shows the file each script entry came from (`FILE`; `defined_in`
in `--json`), `self-check` and `doctor` list each file and the scripts and
profiles it contributes.

---

## ctrl-exec-agent

The `ctrl-exec-agent` binary runs on each managed host. It serves the
mTLS listener, handles pairing, and executes allowlisted scripts on
request from the dispatcher.

### Synopsis

```bash
ctrl-exec-agent <mode> [options]
```

### Global options

`--config <path>`
: Path to `agent.conf`. Default: `/etc/ctrl-exec-agent/agent.conf`.

`--allowlist <path>`
: Path to `scripts.conf`. Default: `/etc/ctrl-exec-agent/scripts.conf`.

`--port <n>`
: Override the pairing port (default 7444). Applies to `request-pairing`
  only; the serve port is set in `agent.conf`.

---

### serve

Start the agent server. Listens on the port configured in `agent.conf`
(default 7443) for incoming mTLS connections from the dispatcher.

```bash
ctrl-exec-agent serve
```

Under normal operation this is started and managed by the init system
(systemd or procd). Run directly for debugging or on systems without
a supported init system.

Without the executor (`executor_socket` unset) scripts run directly as the
agent's own user, with no profile applied. Under the shipped systemd unit that
means no devices (`PrivateDevices=yes`), no capabilities and no new privileges
(the procd init script sets only the user). A script that touches `/dev`, needs
root or needs a capability (for example `zfs`, `zpool` or `mount`) needs the
executor and a profile with `run_as` in `scripts.conf`. `self-check` states
this when `executor_socket` is unset.

The agent picks up an edit to `agent.conf` or `scripts.conf` by itself: before
it handles each connection it checks whether either file changed on disk
(inode, size, modification or change time) since it last read them, and if so
reloads both, logs `ACTION=allowlist-reload REASON=changed`, and handles the
connection with the new files. The executor reads both files afresh for every
run, so the agent and the executor always act on the same files and no reload
command is needed after an edit. The check is two `stat` calls per connection;
the reload happens in the serve loop's parent, so every later connection sees
it. A file added to, changed in or removed from `profiles.d` or `scripts.d`
(see *Configuration directories*) is noticed the same way. SIGHUP still
reloads on demand (`REASON=signal`), together with the
revocation list and the trusted-dispatcher map (which are reloaded with every
reload, but a change to them alone is picked up only on SIGHUP):

```bash
# On systemd hosts (preferred)
systemctl reload ctrl-exec-agent

# On systems without systemd
kill -HUP $(pidof ctrl-exec-agent)
```

A reload sent while the agent is still starting (for example `systemctl enable
--now` followed at once by `systemctl reload`) is held until the agent can
reload, then applied once (`REASON=signal`); it does not stop the agent. The
unit also has `RestartForceExitStatus=SIGHUP`, so a HUP that lands before perl
has started the agent's code is restarted rather than taken for a clean stop.

`agent.conf` is parsed into a new configuration first and swapped in only if it
parses. If it does not, the previous `agent.conf` and allowlist stay in force
and the reason is logged once (`ACTION=reload-fail`) - a reload never leaves
the agent serving a half-applied or fail-open configuration. A script or
profile name defined twice across the main files and the files of `scripts.d`
and `profiles.d` refuses the reload in the same way, with both files named. A `scripts.conf`
entry naming a profile `agent.conf` does not define skips only that script
(`script not permitted: profile '<name>' is not defined in agent.conf`); the
rest loads. On a successful reload `allowed_ips`,
the rate-limit settings, `max_children`, `auth_hook`, `script_dirs`, `script_path`, `[tags]`,
`[profile ...]` blocks, `executor_socket` and the other keys apply to
subsequent connections. `port`, `bind`, `cert`, `key` and `ca` cannot change without a
restart (the listener is bound and holds that identity): the running values are
kept and `ACTION=reload-note` logs that a restart is needed. The executor
re-reads `agent.conf` by itself when its modification time changes.

---

### request-pairing

Submit a pairing request to a dispatcher host. Generates a key and CSR
for this agent, connects to the dispatcher's pairing port (7444), and
waits for the operator to approve the request. The agent's configured
operational port (`port` in `agent.conf`, default 7443) is reported in the
request and stored in the registry so dispatch can reach it without a
per-command `--port`; the operator can override it with `approve --agent-port`.

```bash
ctrl-exec-agent request-pairing --dispatcher <host> [--dispatcher-fingerprint SHA256:<hex>] [--rekey] [--name <name>]
ctrl-exec-agent request-pairing --dispatcher <host> --background [--timeout <n>]
    [--dispatcher-fingerprint SHA256:<hex>] [--rekey] [--name <name>]
ctrl-exec-agent request-pairing --dispatcher <host> --wait <seconds> [...]
```

An agent that is not yet paired generates a new key. An agent already paired
keeps its key and certificate; see *Pairing with another dispatcher* below.

`--dispatcher <host>`
: Hostname or IP of the dispatcher host. Required.

`--dispatcher-fingerprint SHA256:<hex>`
: Verified pairing. The SHA-256 fingerprint of the dispatcher's CA
  certificate, from `ced ca-fingerprint` or the `pairing-mode` banner. Colons
  between the bytes and either case are accepted, and the `SHA256:` prefix may
  be left off; anything else is refused before connecting. After the TLS
  handshake, and before sending anything, the agent checks that the
  dispatcher's certificate chains to the CA with this fingerprint. If it does
  not, the agent stops with `Pairing refused:` and the expected and seen
  fingerprints, logs `ACTION=pair-verify-failed`, and exits non-zero without
  sending its CSR (with `--background`, before printing a request ID). It
  also stops, the same way, when the certificate was issued by that CA but is
  marked as an agent certificate (0.14): whatever answered holds an agent's
  key, not the dispatcher's. A dispatcher certificate issued before 0.14
  (unmarked) is accepted. On
  success it prints `Dispatcher verified: ...` above the pairing code. Use it on
  any network you do not control; see SECURITY.md, *Verified pairing*. Needs a
  0.14 or later dispatcher, which sends its CA certificate. The CA certificate
  the dispatcher delivers at approval must be that same CA, and only it;
  otherwise nothing is stored and the agent stops with `Pairing refused:`
  (`ACTION=pair-verify-failed`). Without the flag, pairing runs as before.

`--rekey`
: Generate a new key and have this dispatcher sign it, even when the agent is
  already paired. The new certificate replaces the one the other dispatchers
  verify, so each of them refuses the agent until it is re-paired with it;
  the command names them. Use it when the certificate's issuing dispatcher is
  gone (below).

`--name <name>`
: The name to register under, instead of the host's FQDN (from
  `Net::Domain::hostfqdn()`, which on a host whose search domain comes from a
  DHCP lease carries that lease's domain). A hostname: dot-separated labels of
  letters, digits and hyphens, each 1-63 characters and not starting or ending
  with `-`, 253 in all; with or without a domain. Anything else is refused
  before a key is made or anything connects. It is the request's hostname
  (shown by `ced list-requests`, so an approver can bind to exactly the name
  it expects), the name `approve` registers, and the CN of the certificate
  request. The FQDN warning is skipped. An agent that keeps its certificate
  (already paired) keeps that certificate's CN; only the registration takes
  the new name. Without `--name` the name is the host's FQDN with any trailing dots removed; if that leaves no domain or an empty label (a node with no DNS domain), it is the short hostname. The dispatcher refuses a new pairing request whose hostname has an empty label, such as `host..` (`pair-reject`, reason `invalid-hostname`); registrations already on disk are not checked. A certificate renewal keeps the CN of the agent's current certificate.

`--port <n>`
: Override the pairing port on the dispatcher (default 7444).

`--wait <seconds>`
: Keep trying for up to this many seconds while the dispatcher is not ready
  for the request: pairing mode is closed there, or the dispatcher cannot be
  reached (connection refused, timed out, no route). It tries again every 5
  seconds, so a machine that comes up before its dispatcher opens pairing mode
  pairs once it does. When the time is up it fails as without the flag, with
  the last reason, and adds `Gave up after waiting <n> seconds.` Each reason is
  printed (`Waiting for the dispatcher: ...`) and logged
  (`ACTION=pair-wait`) once, when it first holds or changes, not on every try.
  Any other refusal fails at once: a name that does not resolve, a failed
  `--dispatcher-fingerprint` check, a denied or refused request, a full queue.
  Default `0`: no waiting, exactly as before. A whole number of seconds;
  anything else is refused before anything connects. With `--background` the
  wait comes before the request ID is printed, and nothing is printed.

`--lookup-by <ip|hostname>`
: Suggest how the dispatcher should resolve this agent for dispatch
  (default: `hostname`). Sent with the pairing request; the operator's
  `approve --lookup-by` overrides it. See *Dispatch host resolution* under
  `ced run`.

`--background`
: Non-interactive mode for orchestrated installations. Prints the request
  ID to stdout and exits immediately, leaving a background process (in its
  own session, with no stdin, stdout or stderr) to wait for approval and
  store the certificate on receipt; `$(...)` returns as soon as the ID is
  printed. See
  [Orchestrated pairing](#orchestrated-pairing) below.

`--timeout <n>`
: How long (in seconds) the background process waits for approval before
  giving up. Default: 30. Maximum: 600. If the timeout expires the
  background process exits with code 2 and logs `ACTION=pair-timeout`.
  Only valid with `--background`.

The command blocks until the dispatcher approves or denies the request,
or until the connection times out. On approval, the signed certificate
and CA certificate are written to the config directory and the agent is
ready to serve.

#### Reading the pairing code while the request waits

The pairing code is a verification code that both sides display; it is not a
secret and the agent never logs key material. In every mode, including a run
whose stdout is a file or a pipe, it can be read while the request is waiting:

- the `Pairing code:` line is written to stdout at once (output is not
  buffered until the command ends);
- the request's details are written to `/var/lib/ctrl-exec-agent/pairing-request`
  (root, mode 0640, group `ctrl-exec-agent`, in the agent's state directory),
  one `key=value` line each: `code`, `code_version`, `request_id`, `dispatcher`,
  `name`, `time` (UTC `YYYY-MM-DDTHH:MM:SSZ`). A script on an unattended
  machine reads the code from it, for example
  `sed -n 's/^code=//p' /var/lib/ctrl-exec-agent/pairing-request`;
- one log line, `ACTION=pair-code` with `REQID`, `CODE`, `CODE_VERSION` and
  `DISPATCHER_HOST`.

The file is removed when the wait ends, however it ends: approved, denied,
timed out (the `--background` process's `--timeout`), or the command stopped
with INT or TERM. A file left by a command that was killed outright is
replaced by the next request. A file that cannot be written (no state
directory) is reported as a warning and does not stop the pairing.

If the connection fails with a configuration error, check that the
dispatcher host is reachable, that `pairing-mode` is active on the
dispatcher, and that the correct address was specified.

#### Pairing with another dispatcher

An agent already paired with dispatcher A pairs with dispatcher B, which has
its own CA, with the same two steps as any pairing: `request-pairing
--dispatcher B` on the agent, `approve` on B. No key or CA file is copied
between hosts.

1. The agent finds it is paired: `agent.crt`, `agent.key` and `ca.crt` are
   present, the certificate verifies against the CA in the bundle that issued
   it, and its key is `agent.key`. It prints `Already paired: keeping this
   agent's key and certificate (issued by CA SHA256:...)`.
2. It sends a CSR made from its existing key, with its certificate and that
   CA certificate. The pairing code covers all three. B checks that the CSR
   and the certificate carry the same key, the CSR's self-signature, and that
   the certificate verifies against the CA sent; anything else is refused
   before it is queued. B's acknowledgement confirms it keeps the
   certificate.
3. The operator compares the code and the two fingerprints (`list-requests`)
   and approves on B. B signs nothing; it pins the agent's issuing CA in that
   agent's registry entry and returns its own CA certificate and identity.
4. The agent adds B's CA to its bundle and B to its trusted-dispatcher map.
   `agent.crt` and `agent.key` are unchanged, so A keeps verifying the agent.
   The running agent sees `ca.crt` and the map change and reloads them, the
   TLS listener's CAs included (`ACTION=ca-bundle-reload`), at its next
   connection: no restart.

Renewal stays with the dispatcher that issued the certificate. B pins the CA,
not the certificate, so A's renewals do not affect B; B never renews it.

A dispatcher older than 0.14 does not confirm that it keeps the certificate.
The agent then withdraws before anything is stored (`Pairing not done: ...`,
`ACTION=pair-keep-unsupported`); deny the request on that dispatcher. Upgrade
it, or use `--rekey`.

Re-pairing with the dispatcher that issued the certificate also keeps it: that
dispatcher registers the agent as its own, pins nothing, and goes on renewing
it.

Two CAs with one name
: Before 0.14 every dispatcher CA was named `ctrl-exec CA`, and a dispatcher
  certificate issued before 0.14 on an OpenSSL 1.1 host has no Authority Key
  Identifier. An agent trusting two such CAs finds the issuer of that
  certificate by name alone, checks it against the first CA of the name in
  `ca.crt`, and refuses it at the TLS handshake when the other CA issued it.
  The refusal is correct (nothing is accepted that does not verify) and stays.
  The agent logs it as `ACTION=tls-failure` with a `REASON` ending in "the
  dispatcher certificate (serial ...) predates 0.14: ... so it is not
  compatible", and with the fix; the dispatcher's error for that agent says
  its certificate predates 0.14; `doctor` notes it on both sides
  (`ca-same-name`, `dispatcher-cert-no-aki`). Upgrading the dispatcher keeps
  its old certificate. The order that avoids the refusal: on that dispatcher,
  upgrade to 0.14 or later and run `ctrl-exec-dispatcher rotate-cert` first,
  then pair the agent with it; the new certificate carries the identifier and
  the agent accepts it. If the agent is already paired and refusing it, do the
  same and then pair the agent with that dispatcher again (`request-pairing
  --dispatcher B`, approve on B): the rotation broadcast cannot reach an agent
  that refuses the certificate it is sent with, so only pairing records the
  new serial. See TROUBLESHOOTING.md.

When the issuing dispatcher is gone
: An agent whose certificate A issued, with A removed (`remove-dispatcher`)
  or decommissioned, can no longer have its certificate renewed: only A's CA
  may renew it (the agent refuses a renewal from another CA, so no dispatcher
  can move it onto its own CA and cut the others off). Before the certificate
  expires, re-key with one of the remaining dispatchers, B:
  `request-pairing --dispatcher B --rekey`, approve on B. B now issues and
  renews the certificate. Every other remaining dispatcher pinned A's CA for
  this agent and refuses the new certificate, so re-pair each of them
  (`request-pairing --dispatcher C`, no `--rekey`): the agent keeps the B-issued
  certificate and C pins B's CA. Until then C cannot reach the agent. With B
  the only remaining dispatcher there is nothing more to do.

---

### Orchestrated pairing

For automated provisioning workflows where interactive approval is not
possible, `--background` separates the pairing request submission from the
approval wait. The foreground process exits as soon as the dispatcher
acknowledges the request, printing the request ID to stdout. A background
process holds the connection open and writes the certificate when approval
arrives.

The orchestrator's responsibility is to capture the request ID and call
`ced approve` on the dispatcher host before the timeout expires.

#### Flow

On the agent host (as part of a provisioning script):

```bash
# Start pairing-mode on the dispatcher first, then:
REQID=$(ctrl-exec-agent request-pairing --dispatcher ctrl-exec.example.com \
    --dispatcher-fingerprint "$DISPATCHER_FINGERPRINT" \
    --background --timeout 60)
echo "Request ID: $REQID"
```

`DISPATCHER_FINGERPRINT` is the output of `ced ca-fingerprint`, held in the
orchestrator's configuration alongside the dispatcher's address. With it, a
dispatcher that fails verification gets no CSR and the command exits non-zero
with nothing on stdout.

The command exits 0 immediately, printing the request ID and nothing else.
The background process is now waiting for approval. It holds none of the
caller's file descriptors (it runs in its own session with stdin, stdout and
stderr on `/dev/null`), so `$(...)` returns as soon as the ID is printed, not
when approval arrives. The process writes nothing to the terminal: follow the
outcome with `pairing-status` or the log (`pair-complete`, `pair-denied`,
`pair-timeout`).

On the dispatcher host (or via the orchestrator calling it remotely):

```bash
ced approve "$REQID"
```

The background process receives the certificate, writes it to
`/etc/ctrl-exec-agent/`, logs `ACTION=pair-complete`, and exits 0.

Confirm pairing succeeded on the agent host:

```bash
ctrl-exec-agent pairing-status
# Exits 0 if paired, 1 if not yet paired
```

#### Exit codes (background process)

`0`
: Approval received and certificates stored successfully.

`2`
: Timeout expired before approval arrived. Key and CSR have been
  cleaned up. Re-run `request-pairing` to try again.

`3`
: Request was explicitly denied by the operator.

#### Timing

The background process holds the connection open for up to `--timeout`
seconds (default 30, maximum 600). The dispatcher's own polling window is
600 seconds — approval must arrive within whichever is shorter. For
orchestrated workflows where the approval step may take time, increase
`--timeout` accordingly:

```bash
REQID=$(ctrl-exec-agent request-pairing --dispatcher ctrl-exec.example.com \
    --background --timeout 120)
```

#### Notes

The background process inherits the connection socket from the foreground
process — no reconnection occurs. The maximum `--timeout` of 600 seconds
is enforced because the dispatcher closes the connection after its own
600-second polling window, making longer waits unreliable.

The request ID printed to stdout is the same ID shown by
`ced list-requests` on the dispatcher host. Both the confirmation
code and the request ID are available via `list-requests` for verification
before approving.

---

### paired

Silent check of the pairing state, for init scripts and health checks.

```bash
ctrl-exec-agent paired
```

Exit status:

| Status | Meaning |
|---|---|
| 0 | paired: the certificate, key and CA files exist and the trusted-dispatcher map holds at least one dispatcher |
| 1 | not paired: a certificate, key or CA file is missing, or the configuration cannot be read |
| 2 | the certificates exist but no dispatcher is trusted (the map is absent or empty, for example after the state directory was lost): the agent would refuse every request; one line on stderr says so, and the agent must be paired again with `request-pairing` |

On OpenWrt the init script starts the agent only on status 0. On status 1 it
logs `Not paired`; on status 2 it logs the state by name and how to pair again.
If `/etc/ctrl-exec-agent/state` is missing and the package's setup routine is
installed, the init script runs the routine first (it makes the state
directory and the `/var/lib/ctrl-exec-agent` link, and never touches an
existing configuration) and logs that it did.

---

### pairing-status

Report whether the agent is paired and show the certificate expiry date.

```bash
ctrl-exec-agent pairing-status
```

Exits 0 if paired, 1 if not paired. Suitable for use in scripts and
health checks.

The certificate directory is root-only. Run unprivileged, the command says so
(`pairing-status needs root - cannot read <file> (Permission denied)`, exit 1)
rather than reporting the agent as not paired. The same applies to
`self-check` and `self-ping`: a permission error on `agent.conf`,
`scripts.conf` or a certificate file is reported as "needs root - run it with
sudo", not as a configuration error. A real configuration error is reported
as before.

---

### remove-dispatcher

Stop trusting one dispatcher, without touching the others. Root only.

```bash
sudo ctrl-exec-agent remove-dispatcher <id>
```

`<id>` is the dispatcher identity shown by `list-dispatchers`. The command:

1. removes every trusted-map entry for that id (the map is written first, so
   a failure part-way never leaves trust extended);
2. removes each CA those entries were under from the CA bundle (`ca.crt`),
   unless an entry that stays is under it. A CA shared by two dispatchers
   stays until the last of them goes. Both files are written atomically;
3. sends SIGHUP to the running agent (found through `--pidfile <path>` if
   given, else the init script's `/var/run/ctrl-exec-agent.pid`, else
   systemd's `MainPID`; the process must be a `ctrl-exec-agent`), so the map
   change takes effect at once: the dispatcher's next connection is refused as
   not trusted. When no running agent is found it prints the reload command;
4. logs `ACTION=remove-dispatcher ID=<id> ENTRIES=<n> CA=<fingerprints removed,
   or ->`.

An unknown id changes nothing, exits 1 and names the known ids:
`unknown dispatcher 'x' (known: d1, d2)`. No id: usage, exit 2.

Reload. The agent follows `ca.crt` and the map without a restart (T-062): at
the reload the map no longer trusts the dispatcher, and a CA removed from
`ca.crt` leaves the TLS listener, so a certificate from it no longer completes
the handshake. No restart is needed.

The dispatcher that issued the agent's own certificate. `self-ping` checks the
agent's certificate against `ca.crt`, and renewal is pinned to its issuing CA,
so that CA is never removed from the bundle. Removing the dispatcher still
removes its map entries and the command prints and logs (`REASON=agent-cert-issuer`)
`WARNING: This agent's certificate was issued by '<id>', which can no longer
renew it; it expires on <date>`. Before that date, have one remaining
dispatcher issue a new certificate (`ctrl-exec-agent request-pairing
--dispatcher <host> --rekey`), then re-pair each other remaining dispatcher
without `--rekey` so it pins the new issuing CA; see "When the issuing
dispatcher is gone".

The last dispatcher. Removing the only remaining dispatcher is allowed. The
map is then empty and the agent refuses every caller, but it still starts and
answers: `ca.crt` is never left empty (an empty CA file would stop the TLS
listener starting), so the last CA stays in the bundle and the command says
so. `self-check` then prints `Dispatchers: NONE trusted`. Pair a dispatcher
again with `request-pairing` to serve one.

### list-dispatchers

List the trusted dispatchers. Root only.

```bash
sudo ctrl-exec-agent list-dispatchers
```

One line per dispatcher and CA, sorted by id then CA, fields separated by one
space:

```
<id> <ca-fingerprint> <serial>[,<serial>...] [issuer-of-agent-cert]
```

The optional last field, `issuer-of-agent-cert`, is present only on a line
whose CA issued this agent's own certificate (`cert` in `agent.conf`).

`<ca-fingerprint>` is the 64-hex SHA-256 of the issuing CA (the value
`ctrl-exec-dispatcher ca-fingerprint` prints without the `SHA256:` prefix, in
lowercase), or `-` for an old map line that could not be tied to a CA.
`<serial>` is the certificate serial in lowercase hex; a dispatcher with a
rotation overlap lists both. Nothing is printed when no dispatcher is trusted.
`self-check` prints the ids on one `Dispatchers:` line, and an `Agent certificate
issued by:` line naming the issuing dispatcher.

---

### Confidential run input (scripts.conf `input=`)

A run request may carry `input`: an object of named string fields (names
`A-Za-z0-9_.-`, 1-64 characters, at most 32 fields, at most `max_input_bytes`
of values in total, default 1048576). Input is never in the script's argument
list, never in a hook's environment or stdin (hooks get `input_names` and
`input_bytes` only), never in a log line and never in the run store. The
script's own `scripts.conf` entry decides how it receives the input, so a
script changes form on the agent alone:

`input=context` (default)
: The context JSON on stdin gains an `input` object, only when the request had
  input. Existing scripts are unaffected.

`input=raw` or `input=raw:<name>`
: Stdin carries the bytes of one field. `raw` needs exactly one field;
  `raw:<name>` needs the field `<name>` (other fields are ignored). A request
  that does not fit is refused before the script starts, naming the field
  (`invalid input: script takes input=raw:key but input field 'key' is
  missing`). The context JSON, without `input` and without the caller's
  `token`, is in `CTRL_EXEC_CONTEXT`. The environment is inherited by every
  program the script starts, so the token is kept out of it; a script that
  needs the token uses `input=context`.

`input=fields`
: Stdin is empty. Each field is a file `$CTRL_EXEC_INPUT/<name>` (mode 0600) in
  a private per-run directory (mode 0700) which is removed when the script
  exits or is killed. `CTRL_EXEC_CONTEXT` is set as for `raw`. With the
  executor (`executor_socket` set), the executor creates the directory as root
  at `/run/ctrl-exec-agent/input/<reqid>.<random>` (the `input` directory
  beside the executor's socket) before it applies the script's profile, and
  hands the directory and its files to the profile's `run_as` user (the
  executor's own user, root, when the profile has no `run_as`). It is visible,
  read-only, inside a profile with `writable`. Without the executor the agent
  creates the directory as its own user under `input_dir` in `agent.conf`
  (default the system temporary directory, which under the shipped systemd
  unit is the service's private `/tmp`); the run user is therefore the agent
  user.

A `scripts.conf` entry with any other `input=` value (`input=bogus`, an empty
value, a `raw:` name that is not a valid field name) is skipped, and a run of it
reports `script not permitted: its input mode '<value>' is not one of context,
raw, raw:<name>, fields`. `/capabilities` lists each script's `input` mode.

All three modes work with and without the executor. With the executor, the
mode is taken from the executor's own reading of `scripts.conf` (and, when it
sets no `input=`, of the script's schema sidecar, below), as the path and
profile are; the agent's reading only decides what it checks and sends
first. The executor applies its own limits to what the agent hands it: at most
32 fields, names as above, and at most 4194304 bytes (4 MiB) of values in
total, so a `max_input_bytes` above 4 MiB on the agent is refused at the
executor (`executor: input exceeds the executor's limit of 4194304 bytes`).
A script the executor reads as `raw` or `fields` is refused when the request
carried no input: `executor: scripts.conf declares '<name>' input=fields, but
the request carried no input; if scripts.conf changed, run 'systemctl reload
ctrl-exec-agent'`. The agent sends a request without input only for a script
its loaded `scripts.conf` has as `input=context`; since 0.13.2 it reloads an
edited `scripts.conf` before the next request, so this is seen with an agent
older than 0.13.2 that has not reloaded an edit, or one that predates
`input=`. An agent newer than its
executor refuses a run that needs input with `ctrl-exec-executor does not
support run input: it is older than this agent. Restart
ctrl-exec-executor.service ...`; runs without input, of `input=context`
scripts, still go through it unchanged.

#### Declaring the mode in the script's schema sidecar

A script that needs `input=fields` or `output=confidential` says so in its own
schema sidecar (`<script>.schema.json`, see `SCHEMA-SIDECAR.md`), so that no
host's `scripts.conf` has to repeat it. Since 0.14.22, when the script's
`scripts.conf` entry does not set `input=` (or `output=`), the agent takes it
from the sidecar:

```json
{
  "input":  { "mode": "fields" },
  "output": { "mode": "confidential" }
}
```

`input.mode` takes the values `input=` takes (`context`, `raw`, `raw:<name>`,
`fields`), `output.mode` the values `output=` takes (`stored`,
`confidential`). The two keys sit beside the sidecar's other keys (`input`
also carries the `required` and `fields` descriptions a consumer reads); only
the string `mode` inside each is read for this, and nothing else in the sidecar
changes how a script runs.

The mode of a script is, in this order:

1. `input=` / `output=` on its `scripts.conf` (or `scripts.d`) line, when it
   sets one: an explicit value always wins, key by key (`input=context` is
   explicit);
2. the sidecar's `input.mode` / `output.mode`;
3. the default, `context` and `stored`.

The sidecar is used only when it can be trusted as the script is. It is
ignored whole, with the default (or the line's value) applying, when:

- it is a symbolic link;
- it, or a directory above it, is not owned by root or is writable by group or
  others, or it is not a regular file (the rule the script itself must pass,
  `script_ownership`; a sidecar breaking it is ignored under `warn` as well as
  `strict`, because a sidecar anyone could edit would let them turn
  confidential delivery off);
- it is larger than 64 KiB (65536 bytes);
- it is not valid JSON (RFC 8259, UTF-8, nesting at most 512) or not a JSON
  object.

A mode that is not one of the values above, or `input` / `output` that is not
an object holding a `mode` string, is ignored on its own. Each case is one
warning, naming the file and the reason, in the agent log
(`ACTION=sidecar-ignored`) at start and at each reload, in `self-check`
(`[warning: ...]`) and as a note in `doctor` (`script-sidecar`). Nothing is
reported for a script with no sidecar, for a sidecar with no `mode`, or for a
mode `scripts.conf` already sets. An edit to a sidecar is picked up before the
next request, like one to `scripts.conf`.

The executor never takes the mode from the agent. It reads `scripts.conf` and
the sidecar itself, as root, with the same rules (the ownership check on the
sidecar is the executor's own), so a front end that disagrees, or a sidecar
swapped by a user, cannot change how input is delivered. An executor older
than the agent does not read the sidecar and would deliver input as context, so
upgrade the agent and the executor together. Where
the mode is shown: `self-check` lists `input: <mode> (sidecar)` for each script
that takes one from its sidecar, `ced audit` marks it with `*`, and the audit
(`GET /audit`) entries carry `input_source` and `output_source`
(`scripts.conf`, `sidecar` or `default`), with `sidecar_warnings` when a
sidecar was ignored. `/capabilities` lists the effective `input` and `output`.

---

### Confidential output (scripts.conf `output=`)

A script whose output is secret (an issuing script that prints a new private
key, for example) is declared in the agent's `scripts.conf` with
`output=confidential`, beside the path and any `profile=` or `input=`, in any
order:

```
issue-cert = /opt/ctrl-exec-scripts/issue-cert.sh output=confidential
```

`output=stored` (default)
: The result is stored as before: the dispatcher's run store
  (`/var/lib/ctrl-exec/runs/<reqid>.json`, 24 hours) keeps `stdout` and
  `stderr` with the exit status.

`output=confidential`
: The caller gets `stdout` and `stderr` in the synchronous response as usual,
  and the agent marks the result `output_confidential: true`. The dispatcher
  stores such a result without `stdout` and `stderr` (exit status, the marker
  and the other metadata only), so `GET /status/<reqid>` and
  `ced status <reqid>` show no output for it. No log line on the agent, the
  executor or the dispatcher carries a run's output, for any script. `ced run`
  prints the output to the operator and stores nothing for a synchronous run.

  An async run of the script is refused before anything starts
  (`script '<name>' is output=confidential: its output is never stored, so it
  cannot run async; run it synchronously`): an async result has to be stored,
  on the agent until it is fetched and then in the dispatcher's run store, to
  be collected later.

A `scripts.conf` entry with any other `output=` value (`output=secret`, an
empty value, `output=Confidential`) is skipped, and a run of it reports
`script not permitted: its output mode '<value>' is not one of stored,
confidential`. The executor reads the same value from its own `scripts.conf`
and skips such an entry too. `/capabilities` lists each script's `output`
mode. A script's sidecar can declare it instead ("Declaring the mode in the
script's schema sidecar", above).

The protection depends on the agent's declaration: the dispatcher cannot tell
that output is secret unless the agent marks the result. A result without the
marker is stored whole, which includes every result from an agent older than
0.13.0. Declare the script on an upgraded agent before relying on it. The
caller (a `ctrl-exec-cli` script, a job's own log) is responsible for what it
does with the output it receives.

### Scripts limited per dispatcher (scripts.conf `dispatchers=`)

On an agent paired with several dispatchers, a script can be limited to some
of them with `dispatchers=`, beside the path and any `profile=`, `input=` or
`output=`, in any order:

```
rotate-keys = /opt/ctrl-exec-scripts/rotate-keys.sh dispatchers=d1
report      = /opt/ctrl-exec-scripts/report.sh      dispatchers=d1,d2
```

The value is one or more dispatcher ids from the agent's trusted-dispatcher
map (`/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers`, the id given at
pairing), separated by commas with no spaces. Ids are compared exactly, case
included. Certificate serials are not used, because they change on rotation.
`dispatcher=` (singular) is read as `dispatchers=`, so that typo limits the
script rather than leaving it open. If both spellings are on one line, the
last one on the line wins, as with any repeated option. The agent and the
executor apply the same rule.

Any other `key=value` option the agent does not know (`timeout=5`, `schema=x`,
`dispatch=d1`) is ignored, as before. The agent logs
`allowlist-unknown-option` for it once per load, and `cea self-check` shows
`[warning: unknown option '<key>']` next to the script. The entry is kept and
runs as before.

No `dispatchers=` (default)
: Every trusted dispatcher can run and see the script, as before.

With `dispatchers=`
: A listed dispatcher runs the script as usual. Any other trusted dispatcher
  does not see it in `/capabilities` (discovery), and a run of it is refused:
  `script not permitted: dispatcher '<id>' is not in its dispatchers= list`,
  logged as `deny` with the dispatcher. The dispatcher is the one the agent
  identified from the connection's certificate (issuing CA and serial,
  matched against its own trusted map), never anything the request says.
  With `executor_socket` set, the executor reads the same entry from its own
  `scripts.conf` and refuses a run for a dispatcher not listed
  (`executor: script not permitted for dispatcher '<id>'`), so an agent that
  has not yet picked up an edit cannot run the script for the wrong
  dispatcher.

An id that is not in the trusted map does not skip the entry: the agent logs
`allowlist-unknown-dispatcher` once per load (start-up and each reload), and
the script runs for that id once a dispatcher is paired under it. A value that
is not a list of valid ids (empty, a trailing or doubled comma, a space after
a comma, an id that does not start with a letter or digit or is longer than 64
characters) skips the entry: a run of it reports `script not permitted: its
dispatchers= value '<value>' is not a comma-separated list of dispatcher ids
...`. The executor skips the same entries.

`cea self-check` is local and lists every script, showing the limit
(`(profile: default, dispatchers: d1,d2)`) and pointing out an id that no
paired dispatcher has.

---

### The caller's name (`ENVEXEC_CALLER_NAME`)

When the dispatcher's auth hook names the authenticated caller (one line
`caller=<name>` on its stdout on an allow; INSTALL.md, "Naming the caller"),
the script gets the name in its environment:

```
ENVEXEC_CALLER_NAME=alice
```

It is set in every `input=` mode, sync and `--async`, direct and through the
executor, and it is on the agent's `ACTION=run` (and `run-async`) line as
`CALLER=<name>`. Without a hook, when the hook names nobody, or when the name
is not 1-64 characters of `A-Z a-z 0-9 . _ @ -`, the variable is absent (never
set empty), and so is `CALLER`. Nothing a client sends can set it: the
dispatcher takes it from the hook's output only, carries it to the agent as
the run's own `caller_name` field (apart from `input`, `args`, `username` and
`token`), and the agent and the executor each check it again. The agent's own
hook is not given it, and it is not in the stdin context. A script should
treat it as attribution for its own records, keeping its own fallback when it
is absent; the hook has already decided whether the call is allowed.

An agent older than 0.14.9 ignores the field. An executor older than 0.14.9
(one not restarted since the upgrade) refuses the run frame that carries the
name before it starts anything; the agent then sends the run again without
the name, logs `ACTION=caller-name` at WARNING asking for
`systemctl restart ctrl-exec-executor.service`, and the run proceeds.

### Auth hook (agent-side)

When `auth_hook` is configured in `agent.conf`, the hook is executed after
every `run` request passes allowlist validation, before the script is
spawned. It provides an independent authorisation layer separate from the
dispatcher's own hook.

#### Context fields

The hook receives a JSON object on stdin:

```json
{
  "action":     "run",
  "script":     "backup-db",
  "args":       ["--full"],
  "username":   "alice",
  "token":      "eyJ...",
  "source_ip":  "10.0.0.5",
  "input_names": ["key"],
  "input_bytes": 1704,
  "timestamp":  "2025-01-15T12:00:00Z"
}
```

`input_names` and `input_bytes` describe the run's confidential input: the
field names and the total size of the values. The values themselves never
reach a hook.

`action` is `"run"` for a run. The hook is also asked, with no script,
username or token, before the agent answers discovery (`"discovery"`, for
`/capabilities`) and the capability audit (`"audit"`, for `/audit`, which
discloses each script's user and capabilities): a hook that allows only the
actions it knows keeps the audit refused until it allows `audit`. The agent
does not call the hook for `ping` requests - those are handled before the hook
path is reached.

#### Environment variables

The same context is available as environment variables:

`ENVEXEC_ACTION`
: `run`, `discovery`, `audit`, or `rotate` (a dispatcher certificate rotation).

`ENVEXEC_SCRIPT`
: The script name from the allowlist.

`ENVEXEC_ARGS`
: Space-joined argument string. Deprecated - lossy if arguments contain
  spaces. Prefer `ENVEXEC_ARGS_JSON`.

`ENVEXEC_ARGS_JSON`
: JSON array of arguments. Reliable for all argument values.

`ENVEXEC_INPUT_NAMES_JSON`
: JSON array of the run's input field names (`[]` when none).

`ENVEXEC_INPUT_BYTES`
: Total size in bytes of the input values (`0` when none).

`ENVEXEC_USERNAME`
: Username passed by the dispatcher in the request body.

`ENVEXEC_TOKEN`
: Token passed by the dispatcher in the request body.

`ENVEXEC_SOURCE_IP`
: IP address of the dispatcher connection.
  Behind a reverse proxy this is the proxy's address, not the client's, so hooks must not use it for client identity there.

`ENVEXEC_DISPATCHER`
: Stable identity of the calling dispatcher, resolved from its cert serial via
  the agent's trusted-dispatcher map. Author per-dispatcher policy against this
  value, never the serial - serials rotate, the identity does not. Empty when no
  dispatcher could be resolved.

`ENVEXEC_DISPATCHER_SERIAL`
: The calling dispatcher's certificate serial (hex).

`ENVEXEC_TIMESTAMP`
: ISO 8601 UTC timestamp when the hook was invoked.

#### Exit codes

`0`
: Authorised. Script execution proceeds.

`1`
: Denied - generic refusal. Logged as `reason=denied`.

`2`
: Bad credentials - token not recognised or expired. Logged as
  `reason=bad credentials`.

`3`
: Insufficient privilege - credentials valid but not permitted for this
  script or action. Logged as `reason=insufficient privilege`.

Any other non-zero exit code is treated as denied with reason `hook exited N`.

#### Differences from the dispatcher-side hook

The dispatcher-side hook (configured in `ctrl-exec.conf`) runs on the
dispatcher host before dispatch and covers both `run` and `ping` actions
across all target hosts. The agent-side hook runs on each managed host
independently, covering only `run` requests for that agent.

A request passes both hooks before any script is executed. The hooks are
independent - there is no shared state between them.

The agent hook does not receive a `hosts` field; the agent is unaware of
which other hosts are targeted in the same dispatcher invocation.

The agent hook is not given the caller's name, and its stdout is never read
for one: only the dispatcher-side hook names the caller.

If no hook is configured on the agent, the request is authorised
unconditionally at the agent level. The agent relies on mTLS and the
allowlist as its primary access controls; the hook is for supplementary
policy enforcement such as token validation or time-of-day restrictions.

---

### self-check

Validate the local configuration, allowlist, and certificates without
making any network connections. Reports each check individually.

```bash
ctrl-exec-agent self-check
```

Checks performed:

- `agent.conf` parses without error and required keys are present
- `profiles.d` and `scripts.d`, when present: each file, the profiles and
  scripts it adds, and each ignored entry; a name defined twice is an error;
  a `[profile NAME]` repeated within one file is a warning (the later value wins)
- `scripts.conf` allowlist loads and all listed scripts are executable;
  entries that were skipped (path outside `script_dirs`, relative, two paths,
  over-long, and with `script_ownership = strict` the ownership rule) are
  listed as `SKIPPED` with the reason
- The `script_ownership` mode; with `warn`, a script that breaks the
  ownership rule is listed with `[warning: <reason>]`
- The `PATH` scripts get (`Script PATH:`): `script_path`, or the default
  when it is unset or invalid (with the reason)
- Pairing certificates are present and not expired
- `TLS:` this host's OpenSSL version, whether it has post-quantum key exchange
  (ML-KEM, OpenSSL 3.5 or later) and whether `tls_require_pq` is on; with the
  flag on and no ML-KEM it says the agent will not start
- The trusted dispatchers (`Dispatchers:` line); `NONE trusted` when the agent
  would refuse every caller
- If `script_dirs` is configured, all scripts in `scripts.conf` fall under
  one of the permitted directories
- If `revoked_serials` is configured, the file is readable and all entries
  are valid serial formats

Exit code is 0 if all checks pass. Use this after installation or
configuration changes to confirm the agent will start cleanly.

---

### self-ping

Perform a live mTLS loopback test against the running agent. Connects to
`127.0.0.1:7443` using the agent's own certificate, verifies the port is
listening, completes the mTLS handshake, and sends a `/ping` request.

```bash
ctrl-exec-agent self-ping
```

The agent will reject the connection with a 403 serial mismatch — the
agent's cert is not a dispatcher cert and the connecting cert serial is
not in the agent's trusted-dispatcher map. This is the expected and
correct result. `self-ping`
treats a 403 response as a pass: it confirms that the port is listening,
the TLS stack is functioning, and the agent is correctly enforcing serial
policy.

Typical output:

```
Checking config...
  Config OK (port 7443)
  Paired: yes (cert expires Jun 18 11:09:58 2028 GMT)
Connecting to 127.0.0.1:7443...
  Port 7443: listening
  mTLS handshake: OK
  Ping response: 403 serial mismatch (expected - agent is running and enforcing policy)
Self-ping complete.
```

Contrast with `self-check`: that mode validates configuration, allowlist,
and cert files locally with no network connection. `self-ping` requires
the agent to be running and paired and exercises the live network path.

If nothing is listening on the configured port, `self-ping` stops before any
pairing or TLS check and says so plainly, exiting 1:

```
ctrl-exec-agent is not running (nothing is listening on port 7443).
Start it with:
    sudo systemctl start ctrl-exec-agent
```

The start command shown matches the host's init system (systemd, `/etc/init.d`,
or `ctrl-exec-agent serve`). The check reads `/proc/net/tcp` and `tcp6` for a
listening socket on the port (on the `bind` address or a wildcard), so it needs
no root and makes no connection: a connect-and-close would count against the
agent's probe limit for 127.0.0.1. Only where `/proc` cannot be read is it a
plain TCP connect to loopback. `self-check` makes no network connection for its checks, but adds
an informational `Agent: running` or `Agent: ctrl-exec-agent is not running`
line.

Use `self-ping` after installation to confirm the agent is reachable and
policy enforcement is active before the dispatcher attempts its first
connection.

---

### doctor

List every problem the agent's files show, each with the command that fixes it.
`self-check` says what the agent loads; `doctor` says what is wrong with it and
how to fix it, including what the agent only logs.

```bash
sudo ctrl-exec-agent doctor [--fix] [--json] [--brief]
```

One line per finding, problems first, then a summary line:

```
PROBLEM  Script 'backup': /srv/scripts/backup.sh is not executable, so a run of it fails. Fix: sudo chmod +x /srv/scripts/backup.sh
note     '/srv/scripts' is group-writable: 3 scripts run (cert-deploy, cert-check, svc-restart) with a warning (script_ownership = warn); script_ownership = strict would refuse them. Fix: sudo chmod g-w /srv/scripts, once nobody needs to write there (or leave it: the scripts run as they are)
ctrl-exec-agent doctor: 1 problem, 1 note.
```

`PROBLEM` is something that does not work as configured, or is unsafe; `note`
is something that works but is worth knowing, or that could not be checked.
Checks (the `check` id in `--json` in brackets):

| Check | Finding |
|---|---|
| `agent.conf` | cannot be loaded, so the agent does not start (problem, `agent-conf`) |
| `scripts.conf` | cannot be read (problem, `scripts-conf`); an entry skipped, with the reason and its fix (problem, `script-skipped`); a script missing or not executable (problem, `script-missing`, `script-not-executable`); the ownership rule broken under `script_ownership = warn` - the script runs, `strict` would refuse it - one note per reason naming the scripts (note, `script-ownership`); an unknown option (note, `script-unknown-option`); a `dispatchers=` id no paired dispatcher has (note, `script-unknown-dispatcher`) |
| `profiles.d`, `scripts.d` | each file and the profiles or scripts it adds (note, `profiles.d-file`, `scripts.d-file`); each ignored entry with the reason (note, `profiles.d-ignored`, `scripts.d-ignored`); a name defined twice, or an unreadable file, so the agent does not start (problem, `scripts-d`; for a profile, `agent-conf`); a directory or file that breaks the ownership rule (note, `profiles.d-ownership`, `scripts.d-ownership`); a `[profile NAME]` repeated within one file, with both lines and the value in force (note, `profile-repeated`) |
| `script_path` | an invalid value, so scripts run with the default `PATH` (problem, `script-path`); an entry that does not exist, or whose directory (symlinks resolved) is not root-owned or is group- or world-writable (note, `script-path-entry`) |
| Profiles and executor | a script declares a profile while `executor_socket` is unset, so it is not applied (problem, `profiles-not-applied`); `executor_socket` set but the executor not answering, so every run fails (problem, `executor`) |
| Pairing | not paired (note, `not-paired`); the certificates present but no dispatcher trusted - the map absent or empty, for example after the state directory was lost (problem, `trust-none`); the agent certificate expired (problem, `agent-cert-expired`); the agent not running (note, `agent-not-running`) |
| Trust | a trusted-map entry whose CA is not in `ca.crt` - the listener refuses that dispatcher (problem, `trust-ca-missing`); a CA in `ca.crt` no entry uses and that did not issue the agent's certificate (note, `trust-ca-unused`); pre-0.14 map lines not yet upgraded (note, `trust-map-old-format`); no dispatcher trusted (problem, `trust-none`: the certificates are there, so the agent must be paired again); the agent's certificate issued by a dispatcher no longer trusted (`remove-dispatcher`), which nobody can renew - a problem when it expires within 30 days, a note otherwise (`agent-cert-issuer-untrusted`); the certificate issued by no CA in `ca.crt` (problem, `agent-cert-issuer`); `ca.crt` with no readable CA (problem, `ca-bundle`); CAs in `ca.crt` with the same name, under which a dispatcher certificate issued before 0.14 is refused (note, `ca-same-name`; see *Two CAs with one name* under `request-pairing`) |
| Revocations | with several CAs in `ca.crt`, lines of `revoked-serials` that name a serial alone (the pre-0.14 form) and so revoke it under every CA (note, `revoked-any-ca`) |

`--fix` also makes the changes that cannot lose data or widen access, and lists
each as `fixed`:

- pre-0.14 trusted-map lines are upgraded in place, exactly as the agent does
  when it starts: each keeps the CA(s) it was accepted under, so no dispatcher
  gains or loses access;
- a CA in `ca.crt` that no trusted-map entry is under and that did not issue
  the agent's certificate is removed. No dispatcher can be served under it, so
  trust only narrows (a stranger's certificate from it no longer completes the
  handshake); pairing that dispatcher again brings it back. The last CA is
  never removed.

Nothing else is changed. In particular the ownership and permissions of script
directories are reported, never changed: tightening `/srv/scripts` can stop the
people who write there. A second `--fix` changes nothing.

`--json` prints one object on stdout and nothing else:

```json
{"findings":[{"check":"script-not-executable","fix":"sudo chmod +x /srv/scripts/backup.sh","fixed":false,"severity":"problem","what":"..."}],"fixed":0,"notes":0,"ok":false,"problems":1,"program":"ctrl-exec-agent"}
```

`ok` is true when no problem remains; `fixed` counts the changes `--fix` made.
`--brief` lists problems and fixes only, and counts the notes; with nothing to
fix it prints one line. The package upgrade and `install.sh` run
`doctor --brief` after an upgrade and print the result; they never use
`--fix`, and its result never fails the install.

Each finding is also logged: `ACTION=doctor-finding PROGRAM=ctrl-exec-agent
SEVERITY=<problem|note> CHECK=<id> WHAT=<text> FIX=<command>` (`FIXED=1` when
`--fix` made it), at WARNING for a problem, INFO otherwise.

Without root it reports what it could not read as a note (`Could not read
/etc/ctrl-exec-agent/agent.conf (permission denied), so nothing else was
checked`) and exits 0; members of the `ctrl-exec-agent` group can read
everything it checks.

Exit code: 0 when no problem was found (notes may remain), 1 when one was, 2 on
bad usage.

### ctrl-exec-self-upgrade

Upgrades the host's ctrl-exec packages through a ctrl-exec run: Debian with
systemd (dpkg and apt-get), and OpenWrt with procd (opkg and `.ipk` on 24.10,
apk and `.apk` on 25.12); on Debian also a dispatcher host (see *On a dispatcher
host* below). A script shipped
in the agent package (the `.deb`, the `.ipk` and the `.apk`) at
`/usr/lib/ctrl-exec/ctrl-exec-self-upgrade`, run through `ced run` like any
script. The package never enables it: the operator adds its `scripts.conf`
entry and root profile (INSTALL.md, *Upgrading an agent through ctrl-exec*,
and for OpenWrt *Upgrading the agent through ctrl-exec (OpenWrt)*).

```bash
ced run agent-01 ctrl-exec-self-upgrade -- upgrade --file <name> \
    --sha256 <hex>[,<hex>...] [--allow-downgrade] [--no-rollback] [--preview]
ced run agent-01 ctrl-exec-self-upgrade -- status <id>
ced run agent-01 ctrl-exec-self-upgrade -- show
# OpenWrt: the archive in base64 as the run's input (an input=raw entry)
ced run router-01 ctrl-exec-self-upgrade-receive --input-file <name>.b64 -- receive --file <name>
```

Every argument is a plain token (letters, digits, `_ . , : = @ + -`); none is a
path or a URL. `--file` names a gzip tar archive in the upgrade directory's
`incoming/` by its base name: `/var/lib/ctrl-exec-upgrade/incoming/` on
Debian (the file transfer plugin's receiver puts it there),
`/etc/ctrl-exec-upgrade/incoming/` on OpenWrt (on flash: `/var` is RAM there;
`receive` puts it there). The archive holds the package files flat, or under
one top directory, and nothing else: on Debian `ctrl-exec-common` and every
other ctrl-exec package installed on the host, at one version; on OpenWrt the
one `ctrl-exec-agent_<v>_<arch>.ipk` (opkg) or `.apk` (apk). It may also hold
the installed version's packages, which then become the rollback set.

**receive** `--file <name>` (OpenWrt, where the file transfer's receiver,
which needs bash and openssl, does not run) reads the run's input - the one
field of a `scripts.conf` entry with `input=raw`, the archive in base64 - and
writes it to `incoming/<name>` (0600; written beside the final name and
renamed). Anything but base64 (an entry without `input=raw` gets the context
JSON on stdin) is refused (exit 3) and nothing is written. It prints
`received=`, `bytes=` and `sha256=` (of the archive) and exits 0; 1 when the
file cannot be written (a full flash). The input is bounded by
`max_input_bytes` on the dispatcher and the agent (default 1048576: an
archive of up to about 750 KB) and by the executor's 4 MiB.

`--sha256`
: The sha256 of each package file, as the release publishes them
  (`ctrl-exec-<pkg>_<v>_<arch>.deb.sha256`, or the list
  `ctrl-exec_<v>_debs.sha256`), comma-separated. Every package must match one
  value and every value one package.

`--allow-downgrade`
: Allow a target lower than the installed version.

`--no-rollback`
: Proceed when no rollback set is kept for the installed version.

`--preview`
: Run every check, print the plan under `PREVIEW - nothing changed` (each
  package from and to, the services the install restarts, the rollback set,
  free and needed space, how the unit starts), and exit 10.

**upgrade** checks the archive and its packages, then hands the install to a
unit the service manager runs and returns at once with `id=<id>`,
`state=pending`, `from=` and `to=`. On Debian that is a transient systemd
unit, `ctrl-exec-self-upgrade-<id>`; on OpenWrt an instance `<id>` of the
procd service `ctrl-exec-self-upgrade`, added over ubus (`ubus call service
add`): a service with no init script, so no package's prerm stops it, and no
respawn. The next `upgrade` or `status` removes a finished instance from
procd. The unit runs as root outside the executor and the profile, so the
restart of the executor and the agent does not end it. It waits 5 seconds
(for the reply to reach the caller), records the host's state, installs
offline (Debian: `apt-get` given an empty source list; opkg: `opkg install`,
with `--force-downgrade` for a downgrade or a rollback; apk: `apk add
--allow-untrusted --no-network`), and checks the host for up to 60 seconds:

- on OpenWrt, every dependency of the installed packages still installed
  (`reason=dependency: <names> no longer installed`; the recovery installs
  them first). Before each opkg install, a ctrl-exec package that a failed
  postinst left `unpacked` is flagged `installed` (`opkg flag installed`):
  opkg otherwise takes an auto-installed dependency that has one other
  dependent (`perl-net-ssleay`) for an orphan and removes it;
- every package installed at the target version and configured;
- each of `ctrl-exec-executor`, `ctrl-exec-agent` and (Debian)
  `ctrl-exec-api` that was active is active, on a new pid (one not restarted
  by the install is restarted once, then checked again); on OpenWrt active
  and the pid are procd's (`ubus call service list`), the restart is
  `/etc/init.d/<name> restart`;
- the executor socket exists and `doctor --json` reports no `executor`
  problem; something listens on the agent's `port` (from `/proc/net/tcp` or
  `tcp6`); `self-check` and `self-ping` pass;
- the agent certificate, key, `ca.crt` and the trusted-dispatcher map are
  unchanged;
- all of these pass twice in a row, 5 seconds apart, with the same main pids:
  a service that systemd keeps restarting is a failure
  (`reason=services: still restarting ...`).

A check that failed before the install is recorded as a `note=` and is not a
reason to roll back; nor is a new `doctor` problem outside these checks. When
every check passes the installed packages become the kept rollback set
(`state=done`). When the install or a check fails, the kept set is installed
back and checked the same way (`state=rolled-back`, `reason=` the first failed
check); if that fails too, `state=rollback-failed` with `recovery=` lines: the
commands that finish the recovery at the console. With `--no-rollback` a
failure is `state=failed`, the host as the package manager left it. On
OpenWrt the archive is removed from `incoming/` once the unit has started
(flash is small; the packages are in the run and in `kept/`).

Refused (exit 3), nothing started: not `run_as = root` under the executor; not
a Debian dpkg install with systemd, nor an OpenWrt opkg or apk install with
procd reachable over ubus (a tarball, NixOS or container install; on OpenWrt
a profile with `writable`, whose private `/tmp` hides `/var/run` and the
ubus socket); another upgrade in progress; an archive
member that is not a regular file named for this host's package format
(`ctrl-exec-(common|agent|dispatcher)_<v>_<arch>.deb`; on OpenWrt
`ctrl-exec-agent_<v>_<arch>.ipk` or `.apk`); a sha256 not in the list, or a
value matching no package; control data (the `.ipk`'s control file, the
`.apk`'s `apk adbdump`) that does not match the file name; an architecture the
host does not install (`opkg print-architecture`, `/etc/apk/arch`); more than
one target version; an installed component missing, or a component not
installed (self-upgrade never adds one); a downgrade without
`--allow-downgrade`; a dependency the offline `apt-get --simulate` would
fetch, or a package it would remove (OpenWrt: a `Depends` entry that is not
installed); no rollback set for the installed version (neither kept nor in
the archive) without `--no-rollback`; less free space than twice the
installed size plus the archive (on OpenWrt on the flash overlay, which holds
`/usr` and `/etc/ctrl-exec-upgrade`); another run in flight on the executor
(its restart would end it).

#### On a dispatcher host

A Debian host with `ctrl-exec-dispatcher` installed (`ctrl-exec-common`,
`ctrl-exec-dispatcher` and, to be managed, `ctrl-exec-agent`) is upgraded
through its own agent with the same script and calls. Differences:

- The archive holds **all three packages at one version** (the bundle rule:
  every installed ctrl-exec package must be in it). A bundle without the
  dispatcher package, or with the three at two versions, is refused (exit 3,
  `no ctrl-exec-dispatcher at <v>`, `more than one target version`). The kept
  rollback set is the three packages too: a kept set missing one is no rollback
  set (exit 3 without `--no-rollback`), and a bundle that carries the installed
  version carries all three of it. Rollback installs all three.
- The install restarts `ctrl-exec-api` (the dispatcher package's postinst does
  it when the API is active). API calls in progress are cut: a synchronous run
  through the API loses its reply; an asynchronous run's result stays on its
  agent and in `/var/lib/ctrl-exec/runs`. `--preview` says so. A service that
  was not active before is not started.
- **Maintenance wait.** The dispatcher's periodic maintenance run
  (`ctrl-exec-maintenance.service`, started by its timer: certificate renewal
  and rotation) is waited for. After the 5 second wait stage 2 looks at the
  unit; while it is running the run is in `state=waiting` (checked every
  5 seconds) and nothing is installed. When it ends, the install starts. If it
  is still running after 120 seconds, nothing is installed, and the run ends
  `state=failed` with `refused=maintenance-active` and a `reason=`; the caller
  repeats the upgrade later. `--preview` reports whether the unit is running
  now. A run of the unit that the timer starts after the install has begun is
  not prevented.
- **Health check**, added to the agent's checks (a check that failed before is
  a `note=`, as for the agent):
  `ctrl-exec-dispatcher --version` reports the target version;
  `ctrl-exec-api` is active, on a new pid, when it was active before;
  `ctrl-exec-dispatcher doctor --json` reports no **new** `config-dir`,
  `api-config` or `not-set-up` problem (the problems that make `ced` and the
  API unable to run) and gives a report when it gave one before; the
  dispatcher certificate and the CA certificate (`cert` and `ca` of
  `ctrl-exec.conf`, by default `/etc/ctrl-exec-dispatcher/dispatcher.crt` and
  `ca.crt`) are unchanged by sha256, and the number of registry entries
  (`/var/lib/ctrl-exec/agents/*.json`) is the same. Any other new dispatcher
  `doctor` problem is a `note=dispatcher doctor: new problem '<id>'`, not a
  rollback reason. A failed check rolls all three packages back; as for the
  agent, files the old packages do not restore (a certificate the install
  changed) leave `rollback-failed`.
  The dispatcher's configuration directory is found as the dispatcher finds it:
  `/etc/ctrl-exec-dispatcher` when it holds `ctrl-exec.conf`, else the legacy
  `/etc/ctrl-exec` of an older estate that runs in place; a certificate or CA
  file absent before the install is a `note=` (the check of it proves
  nothing), not a refusal.
- **Who drives it.** Another dispatcher paired with the host's agent, or the
  host's own `ced` or API: the stage-1 run returns before the install begins,
  so either works. Another dispatcher keeps a control path if the dispatcher
  package is what fails.

**status** prints the run's `key=value` lines (`id`, `state`, `from`, `to`,
`packages`, `rollback`, `started`, `finished`, `reason`, `refused`, `note`,
`recovery`).
While the agent restarts the call cannot connect: retry. A run whose unit is
gone in a non-final state (a reboot during the install) is reported, and
recorded, as `failed` with `reason=the upgrade unit ended without a result`.

**show** lists the installed versions, the kept set, the lock and the last
five runs.

Each step is logged with the tag `ctrl-exec-self-upgrade` and in
`runs/<id>/log` of the upgrade directory; nothing but the result goes to the
run's output.

| Code | upgrade | status |
|---|---|---|
| 0 | started (id printed), or `NO CHANGE` (the installed version) | `pending`, `waiting`, `installing`, `checking`, `rolling-back`, `done` |
| 1 | could not start (the unit, a write) | `failed` (including `refused=maintenance-active`), `rolled-back`, `rollback-failed` |
| 2 | usage | usage |
| 3 | refused | - |
| 4 | the archive is not in `incoming/` | unknown id |
| 10 | preview | - |

---

## ctrl-exec-api

The `ctrl-exec-api` binary exposes the dispatcher's run, ping, and
discovery operations as an HTTP REST API. It is installed as a systemd
service (`ctrl-exec-api.service`) and listens on `api_port` (default 7445).

Start manually for testing:

```bash
ctrl-exec-api --config /etc/ctrl-exec-dispatcher/ctrl-exec.conf
```

It can also listen on a unix socket (`api_socket`) for same-host callers,
alone (`api_port = off`) or beside the TCP port. TLS is enabled on the TCP
port when `api_tls_cert` and `api_tls_key` are set in `ctrl-exec.conf`; plain HTTP is
used when neither is. A listener configuration that is incomplete or
contradictory (no listener, half a TLS pair, an unreadable TLS file, an
unknown socket group) is refused at start-up with exit 78. See
`api_socket`, `api_port` and `api_tls_cert` above.

Over the socket:

```bash
curl -s --unix-socket /run/ctrl-exec-api/api.sock http://localhost/health
```

Full endpoint documentation is in API.md. Summary:

`GET /`
: Returns a JSON index of all endpoints and spec URLs. Auth applies as for all endpoints.

`GET /health`
: Returns `{ ok: true, version: "..." }`. Use for liveness checks.

`POST /ping`
: Body: `{ hosts, username?, token? }`. Pings all specified hosts in parallel.

`POST /run`
: Body: `{ hosts, script, args?, username?, token? }`. Runs an allowlisted
  script on all specified hosts. Returns results including a top-level
  `reqid` for status polling and syslog correlation. Each per-host result
  carries `addr`, the address the dispatcher connected to (host part only,
  IPv6 without brackets): the registry's IP for an agent paired by IP, the
  name under hostname lookup. `ced run --json` carries it too.

`GET /discovery` or `POST /discovery`
: Returns registered agents and their allowlisted scripts. Optional body:
  `{ hosts?, username?, token? }`.

`GET /audit` or `POST /audit`
: The capability audit (`ced audit`): per host, what this dispatcher can run
  there and as whom. Optional body: `{ hosts?, username?, token? }`; no hosts
  means every registered agent. The auth hook sees action `audit`.

`GET /status/{reqid}`
: Returns the stored result for a completed run. Results are retained for
  24 hours. Returns 404 if the reqid is unknown or has expired.

`GET /openapi.json`
: Serves the static OpenAPI 3.1 spec as installed.

`GET /openapi-live.json`
: Generates and serves a dynamic spec augmented with live host and script
  enumerations from the registry and a capabilities scan.

HTTP status codes: 200 success, 400 bad request, 403 auth denied, 404 not
found / unknown agent (a target host is not a registered agent), 409 lock
conflict, 500 server error.

---

## luci-app-ctrl-exec

The OpenWrt LuCI page for the agent (*The LuCI page on OpenWrt* in INSTALL.md)
reads the agent through one backend, an `rpcd` plugin
`/usr/libexec/rpcd/luci.ctrl-exec` (POSIX `sh` with `jshn`), which `rpcd`
publishes on ubus as the object `luci.ctrl-exec`. The page is
`/www/luci-static/resources/view/ctrl-exec/status.js`, the menu entry is
`admin/status/ctrl-exec` (`/usr/share/luci/menu.d/luci-app-ctrl-exec.json`),
and the access rule `luci-app-ctrl-exec`
(`/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json`) grants `read` to the three
methods below and nothing else: no `write`, no `uci` and no `file` grant.

The backend is read-only. No method writes a file, starts, stops or reloads a
service, pairs, or changes the configuration. `rpcd` runs it as root; it calls
`ctrl-exec-agent paired`, `list-dispatchers` and `doctor --json`, `uci` to
read the firewall, and `/etc/init.d/ctrl-exec-agent` and
`/etc/init.d/ctrl-exec-executor` with `running` and `enabled` only.

```bash
ubus call luci.ctrl-exec status
ubus call luci.ctrl-exec files
ubus call luci.ctrl-exec file '{"name":"scripts.d/10-apps.conf"}'
```

`status`
: One object: `version` (the package's `VERSION`); `agent` and `executor`
  (`installed`, `running`, `enabled`); `pairing` (`state`: `paired`,
  `not-paired`, `no-trusted-dispatcher` or `unknown`; `exit_status`, the
  status of `ctrl-exec-agent paired`: 0, 1 or 2; `message`); `dispatchers`, an
  array with `id`, `ca_fingerprint` (`-` for a map line not yet tied to a CA),
  `serials` and `issued_agent_certificate`, from `list-dispatchers` and
  nothing else about a certificate; `listen` (`port` and `bind` as written in
  `agent.conf`, `port_is_default`, `bind_text`); `firewall` (`rule_name`,
  `present`, `enabled`, and for a rule that exists `section`, `src`, `src_ip`,
  `proto`, `dest_port`, `target`); and `doctor`, the object that
  `ctrl-exec-agent doctor --json` prints (`ok`, `problems`, `notes`, `fixed`,
  `findings`), or `null` when it gave nothing that parses.

`files`
: `directory` and `files`, an array in the order `agent.conf`, `scripts.conf`,
  `scripts.d/*.conf`, `profiles.d/*.conf` of the files that exist, each with
  `name`, `group` (`agent`, `scripts` or `profiles`), `size`, `mtime` (seconds
  since the epoch), `scripts` (the names a scripts file defines: the left side
  of each `name = path` line) and `profiles` (the names of its
  `[profile NAME]` sections). The names are read from the files, not from the
  agent's loaded configuration, so an entry the agent skips is still listed. A
  file in `scripts.d` or `profiles.d` is listed only if the agent would read it
  (`NAME.conf`, a regular file, not a symbolic link).

`file`
: Argument `name`: one of the `name` values `files` returned. Returns `name`,
  `size`, `mtime`, `redacted` (the number of lines changed), `truncated` and
  `content`. A name that is not exactly one of the listed names (a path,
  `../`, a key file, anything else) gets `{"error": ...}` and no content; the
  name is only compared with the list and is never used as a path. A file
  larger than 32 KiB is cut at 32 KiB and `truncated` is true.

Redaction
: In every file shown, a line of the form `key = value` (blanks around the key
  and the `=` allowed) whose key contains `secret`, `token`, `password`,
  `passphrase` or `psk`, in any case, is shown as `key = [redacted]`, keeping
  its indentation and the key as written. Comment lines and section headers
  are never changed. The rule is on the key text alone, so it also hides the
  path of a script whose name contains one of these words (the name stays
  visible in the file list).

---

## Syslog

Both binaries log structured key=value records to syslog under the
`daemon` facility. The dispatcher logs under the tag `ctrl-exec-dispatcher`, the
API server under `ctrl-exec-api`, and the agent under `ctrl-exec-agent`. Scripts themselves
may log under any tag they choose.

Where there is no syslog daemon (a container), set `CTRL_EXEC_LOG` in the
process's environment: `stderr` writes the lines to standard error (what
`docker logs` shows), `file:/absolute/path` appends them to a file, one line
each as `<time> <tag>[<pid>]: <LEVEL> ACTION=... `. Unset, or `syslog`, is the
syslog behaviour above. See DOCKER.md for the dispatcher container's `LOG_DEST`.

All log entries use the `ACTION=<name>` field to identify the event type.
The full action catalogue — fields, priorities, example lines, and
alerting guidance — is in LOGGING.md.

Key quick-reference patterns for common operations:

```
ACTION=run EXIT=<n> SCRIPT=<name> TARGET=<host:port> RTT=<ms> REQID=<id>   (ctrl-exec-dispatcher)
ACTION=run EXIT=<n> SCRIPT=<name> PEER=<ip> REQID=<id>                      (agent)
ACTION=ping STATUS=ok|error PEER=<ip> REQID=<id> RTT=<ms>
ACTION=revoked-cert PEER=<ip> SERIAL=<hex>
ACTION=serial-reject PEER=<ip> REQID=<id>
ACTION=rate-block PEER=<ip> REASON=volume|probe
ACTION=ip-block PEER=<ip>
```

To correlate a dispatcher log entry with agent log entries, filter both
sides by `REQID`:

```bash
grep 'REQID=a1b2c3d4' /var/log/syslog
```

See LOGGING.md for the complete action reference, field glossary, and
alert pattern tables.

---

## Managing long-running processes

When a script is expected to run longer than `read_timeout`, the dispatcher
will report a timeout and return a non-zero exit, but the script continues
running on the agent. There is no mechanism to cancel it remotely.

To run a long-lived process and retrieve its output later:

- Have the script start the process in the background (e.g. with `nohup` or
  `systemd-run`) and return immediately with a job identifier or PID written
  to a known path.
- Use a second allowlisted script to poll status or retrieve output by
  reading that path.
- Raise `read_timeout` in `ctrl-exec.conf` if the script must complete
  within a single dispatcher invocation and the runtime is known and bounded.

The agent logs `ACTION=run` only when the script process exits. If the
dispatcher times out before the script completes, no `ACTION=run` entry
appears in the agent's syslog until the script eventually exits. An operator
cannot determine from syslog alone that a script is currently running —
only that it was started (from the dispatcher-side `ACTION=run` entry) and
has not yet completed.

---

## Getting started with examples

The ctrl-exec-demonstrator script exercises all core ctrl-exec
capabilities from a single agent-side script: stdout and stderr capture,
exit code propagation, argument passing, JSON context logging, and
agent-side information. It is installed on every agent host by the
installer and is disabled in `scripts.conf` by default.

To enable it, uncomment the entry in `/etc/ctrl-exec-agent/scripts.conf`
on the agent host. The agent picks the edit up at the next request; no reload
is needed.

Then run the script directly on the agent host to see all available
subcommands and the exact ced invocations that exercise them:

```bash
/opt/ctrl-exec-scripts/ctrl-exec-demonstrator.sh
```
