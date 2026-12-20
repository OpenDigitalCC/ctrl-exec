---
title: ctrl-exec API
subtitle: HTTP REST API reference, OpenAPI spec, and live spec generator
brand: odcc
---

This document covers the HTTP REST API exposed by `ctrl-exec-api`, the
OpenAPI specification, and the live spec generator that augments the spec
with discovered host and script data.

For installation and configuration of the API server, see INSTALL.md. For
the agent-side wire format (the mTLS protocol between dispatcher and agents),
see DEVELOPER.md.


## Overview

`ctrl-exec-api` exposes the same run, ping, and discovery operations as the
dispatcher CLI, as HTTP endpoints with JSON request and response bodies. The
auth hook and lock checking apply identically to CLI and API requests.

**Addressing agents.** Every host named in `/ping`, `/run`, and `/discovery`
must be a **registered agent** — the exact name shown by `ced list-agents`. The
dispatcher resolves each name to its connect address through the registry
(`lookup_by`, the stored `ip`, and `port`), the same way for every endpoint; an
optional `name:<port>` overrides the port for that call. A name that is not a
registered agent returns `404` ("unknown agent") — there is no DNS fallback to
an arbitrary host. This is identical to the CLI, which errors the same way.

**Ready client.** `ctrl-exec-cli`, from the ctrl-exec-plugins repository, is a
client for this API: it reaches the unix socket or a TLS URL, prints JSON
(`--json`), runs and waits for asynchronous runs (`run --async`, `wait`) and
has request timeouts. Use it before writing `curl` calls; see PLUGINS.md.

Endpoints: `GET /`, `GET /health`, `POST /ping`, `POST /run`,
`GET /discovery`, `POST /discovery`, `GET /status/{reqid}`,
`POST /stop/{reqid}`, `GET /openapi.json`, `GET /openapi-live.json`.

The server listens on `api_bind`:`api_port` (default 127.0.0.1:7445), on a
unix socket (`api_socket`, mode 0660, group `api_socket_group`), or on both;
`api_port = off` leaves only the socket. TLS is enabled on the TCP port if
`api_tls_cert` and `api_tls_key` are set in `ctrl-exec.conf`; plain HTTP is used when
neither is. Requests on either listener are handled alike and pass the same
auth hook; a socket caller's `source_ip` is `unix:<path>` and the hook also
gets its uid (`peer_uid`, `ENVEXEC_PEER_UID`). See REFERENCE.md for the keys
and the start-up refusals.

Send confidential run input (`input` on `POST /run`) only over the socket or
TLS. Over the socket, a client speaks the same HTTP:

```bash
curl -s --unix-socket /run/ctrl-exec-api/api.sock http://localhost/health
```

**`ced` through the socket.** A user who cannot read `dispatcher.key` (the
key is root and service user only, so a `ctrl-exec` group member cannot
connect to agents) needs no client of their own: when `api_socket` is set in
`ctrl-exec.conf` and the user may connect to it, `ced run` and `ced ping` send
the request to `POST /run` or `POST /ping` on the socket and print the result
as they do on the direct path - the same text, the same `--json`, the same exit
codes. A user who can read the key (root, the service user) is unchanged and
connects to agents directly. `--username` (default `$USER`) and `--token`
(default `$ENVEXEC_TOKEN`) go in the request body, and the **API** runs the
auth hook and the run lock - `ced` does neither on this route, so the hook
decides by `peer_uid`, `username`, `token`, script and hosts. A hook denial
prints `Denied: <reason>` on stderr (with `--json`, `{"ok":0,"error":...,"code":...}`
on stdout) and exits 1, as on the direct path; a lock conflict prints
`Locked: ...` and exits 1. Not available on this route, and refused with a
message that says to use sudo: `--async` (`status` and `wait` read the run
records and connect to agents with the key) and `--port`. `ced ping` through
the API does not renew certificates (the API has no CA key; `ced maintain`
does). When `api_socket` is unset, or the socket cannot be used, `ced` stops
with the key message and one line about the socket.

The server uses a fork-per-request model: the parent accepts connections and
forks a child per request. The child handles the request and exits. The parent
reaps children with a SIGCHLD handler calling `waitpid(-1, WNOHANG)`.


## Endpoints

### `GET /`

Returns a JSON index of all endpoints. Use this to discover available
endpoints and spec URLs programmatically.

```json
{
  "name": "ctrl-exec-api",
  "version": "0.12.1",
  "spec": "/openapi.json",
  "live_spec": "/openapi-live.json",
  "endpoints": [
    { "method": "GET",  "path": "/health"           },
    { "method": "POST", "path": "/ping"              },
    { "method": "POST", "path": "/run"               },
    { "method": "GET",  "path": "/discovery"         },
    { "method": "POST", "path": "/discovery"         },
    { "method": "GET",  "path": "/status/{reqid}"    },
    { "method": "POST", "path": "/stop/{reqid}"      },
    { "method": "GET",  "path": "/openapi.json"      },
    { "method": "GET",  "path": "/openapi-live.json" }
  ]
}
```

---

### `GET /health`

Returns the API server version. Use for liveness checks.

```json
{ "ok": true, "version": "0.12.1" }
```

---

### `POST /ping`

Runs the auth hook, then pings all specified hosts in parallel via
`Engine::ping_all`. Returns per-host connectivity, cert expiry, and version.
Individual host failures are reported inline; they do not produce an HTTP
error response.

Request body:

```json
{ "hosts": ["web-01", "web-02"], "username": "alice", "token": "mytoken" }
```

`hosts`
: Required. Array of agent hostnames. Each entry may be `hostname` or
  `hostname:port`; port defaults to 7443.

`username`, `token`
: Optional. Passed to the auth hook. See Auth hook below.

Response:

```json
{
  "ok": true,
  "results": [
    { "host": "web-01", "status": "ok",    "rtt": "12ms", "expiry": "Jan 15 12:00:00 2026 GMT", "version": "0.12.1" },
    { "host": "web-02", "status": "error", "rtt": "60001ms", "error": "read timeout after 60s" }
  ]
}
```

---

### `POST /run`

Runs the auth hook, checks locks via `Lock::check_available`, then dispatches
a script to all specified hosts in parallel via `Engine::dispatch_all`.
Individual host failures are reported inline via the `exit` and `error` fields.

Request body:

```json
{
  "hosts":    ["db-01", "db-02"],
  "script":   "pg-backup",
  "args":     ["--database", "myapp"],
  "username": "alice",
  "token":    "mytoken"
}
```

`hosts`
: Required. Non-empty array of agent hostnames.

`script`
: Required. Allowlisted script name. Alphanumeric and hyphens only. Must
  match an entry in the agent's `scripts.conf`.

`args`
: Optional. Array of positional arguments passed to the script. Arguments are
  visible in the process table on both hosts; do not put secrets in them.

`input`
: Optional. Confidential input for the script: an object of named string
  fields, for example `{"cert": "...", "key": "..."}`. Use it instead of `args`
  for anything secret. The same `input` is sent to every host. Field names match
  `[A-Za-z0-9_.-]` (1-64 characters), there are at most 32 fields, and the
  total size of the values is at most `max_input_bytes` (default 1 MiB). A
  request that breaks any of these is a **400** naming the problem (never a
  value), before the auth hook is called or anything is dispatched. How the
  script receives the fields is chosen by the receiving agent (`input=` in its
  `scripts.conf`), so the request is the same for every script.

  The values never reach the process table, an auth hook, a log line or the
  run store. The auth hook is given only the field names (`input_names`) and the
  total size (`input_bytes`). `input` is `writeOnly` in the OpenAPI schema.
  Send it only over a channel that is not readable on the network (a local
  unix socket or TLS); plain HTTP carries the body in clear. The API accepts a
  body of up to 1 MiB plus `max_input_bytes`; larger is a 413.

`username`, `token`
: Optional. Passed to auth hook and forwarded to the agent as request context. With `api_forward_token = no` in the dispatcher config the agents receive an empty token; the hook still gets the real one.

`async`
: Optional boolean (default `false`). When `true`, each agent starts the
  script detached and the API returns **202** with a `reqid` immediately
  instead of blocking for results. Use for jobs that run longer than
  `read_timeout`. Fetch results later from `GET /status/{reqid}`. See
  *Asynchronous runs* below.

`timeout`
: Optional. A positive whole number of seconds (anything else is a **400**).
  Each agent stops the run after this many seconds: SIGTERM to the script's
  process group, SIGKILL after the dispatcher's `run_deadline_grace`, and
  the result has `exit` -1, `timed_out: true` and the output written until
  then. It can shorten the deadline the dispatcher's `run_deadline = on`
  sends, never lengthen it. With `async`, the detached run is stopped this
  many seconds after it starts. While a deadline is in force (`timeout`, or
  `run_deadline = on`), a client that disconnects before the response stops
  the run on every agent. Agents older than 0.14.13 ignore it.

Response (success):

```json
{
  "ok": true,
  "reqid": "a1b2c3d4",
  "results": [
    { "host": "db-01", "addr": "10.0.0.21", "exit": 0, "stdout": "Backup complete\n", "stderr": "", "rtt": "4210ms", "reqid": "a1b2c3d4" },
    { "host": "db-02", "addr": "10.0.0.22", "exit": -1, "error": "read timeout after 60s", "rtt": "60001ms", "reqid": "a1b2c3d5" }
  ]
}
```

`addr` is the address the dispatcher connected to for that host: the host part
of the connect target, without the port, an IPv6 literal without brackets. It
is the registry's IP for an agent paired with `--lookup-by ip` and the name
itself under `--lookup-by hostname`. It is on every per-host result, errors
included, and in the stored record read by `GET /status/{reqid}`. A caller that
opens its own connection to an agent should use it rather than resolving the
registry name.

`reqid`
: Request ID at the top level of the response. Matches `REQID` in syslog on
  both dispatcher and agent. Use to poll `GET /status/{reqid}` or to
  correlate log entries across both sides.

`exit`
: Script exit code. 0 = success. Positive = script failure. -1 = the run did
  not complete: a dispatcher-side failure (connection error, timeout) or an
  agent-side one (executor unreachable or closed before responding, fork or
  pipe failure), or the agent stopped the run at its deadline (then
  `timed_out` is `true`). A result with exit -1 always carries the reason in
  `error`. 126 = killed by signal or exec failed.

`timed_out`
: Present, and `true`, when the agent stopped the run at its deadline
  (`timeout`, or the dispatcher's `run_deadline`). `stdout` and `stderr` hold
  what the script wrote until it ended; `error` is "stopped at the deadline
  (Ns)".

`output_confidential`
: Present, and `true`, when the agent's `scripts.conf` declares the script
  `output=confidential` (an agent older than 0.13 never sends it). `stdout`
  and `stderr` are in this response as usual, but the run store keeps the
  result without them: a later `GET /status/{reqid}` shows the exit status,
  this marker and the other metadata only. Read the output from this
  response; it is not kept anywhere else. See REFERENCE.md, "Confidential
  output".

Response (lock conflict):

```json
{ "ok": false, "error": "locked", "code": 4, "conflicts": ["db-01"] }
```

Response (async submission, `"async": true`): **202 Accepted**

```json
{
  "ok": true,
  "async": true,
  "reqid": "a1b2c3d4e5f60718",
  "results": [
    { "host": "db-01", "addr": "10.0.0.21", "status": "accepted", "reqid": "a1b2c3d4e5f60718", "rtt": "12ms" },
    { "host": "db-02", "addr": "10.0.0.22", "status": "busy", "error": "script already running", "rtt": "9ms" }
  ]
}
```

Each host reports `accepted` (job started detached), `busy` (the agent
refused because the same script is already running there), or `error` (the
submission failed). Poll `GET /status/{reqid}` for results.

---

### `GET /status/{reqid}`

Returns the stored record for a run. Records are persisted to
`/var/lib/ctrl-exec/runs/<reqid>.json` and purged 24 hours after the run
completes. The response shape depends on how the run was submitted.

**Synchronous run** (the default). The record carries the completed
per-host `results` array:

```json
{
  "ok": true,
  "reqid": "a1b2c3d4",
  "script": "pg-backup",
  "mode": "sync",
  "complete": true,
  "hosts": ["db-01", "db-02"],
  "completed": 1737123456,
  "results": [
    { "host": "db-01", "exit": 0, "stdout": "Backup complete\n", "stderr": "", "rtt": "4210ms", "reqid": "a1b2c3d4" }
  ]
}
```

**Asynchronous run** (`"async": true` on `/run`). On each `GET /status`
the API fetches results from every still-pending host, merges them, and
returns a per-host `hosts` map plus a `complete` flag and `pending` list:

```json
{
  "ok": true,
  "reqid": "a1b2c3d4e5f60718",
  "script": "pg-backup",
  "mode": "async",
  "complete": false,
  "pending": ["db-02"],
  "hosts": {
    "db-01": { "status": "done", "exit": 0, "stdout": "Backup complete\n", "stderr": "" },
    "db-02": { "status": "running" }
  }
}
```

A result marked `output_confidential` is stored without `stdout` and
`stderr`, so its record shows `exit` and the marker only.

Per-host `status` values: `accepted`/`running` (still in progress), `done`
(finished, with `exit`/`stdout`/`stderr`), `expired` (the agent purged its
result before it was fetched), `busy`/`error` (the job never ran on that
host). A transient fetch failure leaves the host pending and adds a
`fetch_error` field; the next poll retries it.

`complete`
: `true` once no host is still pending. `pending` lists the hosts still
  running. Poll until `complete` is `true`.

Response (not found): 404 with `{ ok: false, error: "not found", detail: "no result for reqid <id>" }`.

A 404 means either the reqid never existed or the whole record was purged
after 24 hours. (A single host whose agent-side result was purged shows as
`expired` within an otherwise-present record, not a 404.)

#### Asynchronous runs

Submit with `"async": true`, record the top-level `reqid`, then poll
`GET /status/{reqid}` until `complete` is `true`. The agent runs each job
detached, so it survives the connection close and an agent restart
(`KillMode=process`); results are held agent-side and fetched on demand.
An agent refuses an async run of an `output=confidential` script (its output
would have to be stored to be fetched later); that host is reported with
`status` `error` and the reason in `error`. Run such scripts synchronously.
On an agent with `executor_socket` set the run goes through the executor,
under the script's profile; a refusal there (a script the executor does not
permit, an executor that is down or older than the agent) is reported the
same way, with the reason.
The calling programme controls the polling cadence; there is no push or
callback. The CLI `ced wait <reqid>` implements this poll loop.

---

### `POST /stop/{reqid}`

Stops an asynchronous run (`"async": true` on `/run`) on every host it is
still running on. Each agent stops the script's process group with SIGTERM,
then SIGKILL after the run's grace (the `run_deadline_grace` it was submitted
with when it had a deadline, else 5 seconds). A stopped host is recorded `done` with `exit` -1,
`stopped: true`, `error` "stopped by request" and the output written until
then. No body is needed.

The reply is the run record as `GET /status/{reqid}` returns it, after the
stop, plus `stop`: the outcome per host, one of `stopped`, `stopping` (asked;
the agent's final result is not written yet - poll `/status`), `finished`
(already ended; nothing stopped - this includes a run whose job had vanished,
recorded `done` with `exit` -1, `lost: true` and `error` "the run ended without
a result"), `unknown` (the agent has no such run:
purged, or another dispatcher's), `unsupported` (an agent older than 0.14.14,
which has no stop), `not-running` (the host never ran it) or `error`.

Authorisation is `/status`'s: the auth hook is called with action `stop`, the
`reqid` and the recorded submitter (`ENVEXEC_ACTION=stop`, `ENVEXEC_REQID`,
`ENVEXEC_SUBMITTER`), so it can allow only the submitter; a denial is a 404,
as for `/status`, so the reqid's existence is not disclosed. On the agent only
the dispatcher that submitted the run can stop it.

Response (not found or not allowed): 404. A sync run: 409
`{ ok: false, error: "not an async run" }` - a sync run is not stopped by
reqid; its deadline (`timeout`, `run_deadline`) ends it.

---

### `GET /discovery` or `POST /discovery`

Returns all registered agents and their allowlisted scripts. Auth uses the
ping privilege level.

The GET form queries all registered agents. The POST form accepts an optional
body to filter to a specific set of hosts.

Optional request body (POST only):

```json
{ "hosts": ["web-01", "db-01"], "username": "alice", "token": "mytoken" }
```

If `hosts` is omitted or the body is absent, all agents in the registry are
queried.

Response:

```json
{
  "ok": true,
  "hosts": {
    "web-01": {
      "host": "web-01", "status": "ok", "version": "0.12.1",
      "tags": { "env": "production", "role": "web" },
      "scripts": [
        { "name": "deploy", "path": "/opt/ctrl-exec-scripts/deploy.sh", "executable": true }
      ]
    }
  }
}
```

`tags` is an object of key/value strings defined in the `[tags]` section of
the agent's `agent.conf`. An agent with no tags configured returns `"tags": {}`.

Results are keyed by the agent's **registry name** (canonical) for direct
lookup, and each agent is queried at its registry-resolved address and port
(see `lookup_by` / `port`). When the agent reports a different hostname for
itself, that value appears as a `reported_hostname` field on the entry; it is
omitted when it matches the registry name.

Discovery also refreshes each registered agent's cached `tags` in the registry
from this live response, so `ced list-agents --tags` can filter offline.

---

### `GET /audit` or `POST /audit`

The capability audit, as `ced audit`: for each agent, every script this
dispatcher may run there (`dispatchers=` applied) and the executor's own
decision for it - the user, capabilities, writable paths and
no_new_privileges it runs with, its input and output modes - or DENY and the
reason. The auth hook is asked with action `audit` (not `ping`): the audit
discloses the privilege map, so a hook can keep it from callers it lets
discover. Same optional body as `/discovery`; no hosts means every
registered agent.

Response:

```json
{
  "ok": true,
  "results": [
    {
      "host": "agent-01", "status": "ok", "version": "0.14.13",
      "agent_user": "ctrl-exec-agent", "executor": true, "executor_available": true,
      "executor_bin": "/usr/sbin/ctrl-exec-executor",
      "script_ownership": "warn", "script_path": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "script_dirs": ["/opt/ctrl-exec-scripts"],
      "scripts": [
        { "name": "deploy-cert", "decision": "allow", "source": "executor",
          "path": "/opt/ctrl-exec-scripts/deploy-cert.sh", "executable": true,
          "profile": "cert-deploy", "profile_applied": true,
          "user": "root", "run_as": "root", "caps": ["CAP_CHOWN"], "writable": ["/etc/ssl"],
          "nnp": false, "input": "context", "output": "stored", "limited": false,
          "input_source": "default", "output_source": "default",
          "ownership_check": "OK" },
        { "name": "stray", "decision": "deny", "reason": "not-in-script-dirs",
          "source": "executor", "path": "/tmp/stray.sh", "profile": "default",
          "input": "context", "output": "stored", "limited": false }
      ]
    },
    { "host": "agent-02", "status": "unsupported",
      "error": "the agent has no /audit endpoint (older than 0.14.13)" }
  ],
  "summary": {
    "hosts": 2, "ok": 1, "unsupported": ["agent-02"], "denied": [], "error": [],
    "scripts": 2, "allowed": 1,
    "root": [ { "host": "agent-01", "script": "deploy-cert", "caps": ["CAP_CHOWN"] } ],
    "caps": [], "no_executor": []
  }
}
```

Per host, `status` is `ok`, `unsupported` (an agent older than 0.14.13: no
`/audit`), `denied` (the agent refused: untrusted serial, or its auth hook
denied action `audit`) or `error` (unreachable). None of these fails the
request.

Per script: `decision` is `allow`, `deny` (with `reason`) or `unknown` (the
executor is configured but no decision could be read; `reason` says why).
`source` is `executor` when the executor's own `resolve` answered, `agent`
when the agent has no executor; then `user` is the agent's own user,
`profile_applied` is false and `nnp` is null. `user` is the effective user: the
profile's `run_as`, or `root` when the profile has none. An empty `writable`
means the filesystem is not confined beyond file permissions.
`ownership_check` is the executor's ownership verdict for the path (`OK`,
`DENY <why>`, `UNKNOWN <why>`); with `script_ownership = strict` a `DENY` makes
the decision `deny`.

---

## HTTP status codes

```
200   Success
202   Async run accepted (POST /run with "async": true)
400   Bad request (missing body, invalid JSON, missing required field)
403   Auth denied
404   Unknown route; unknown agent (a /ping, /run, or /discovery host is not a
      registered agent); or unknown/expired reqid (status endpoint)
409   Lock conflict
500   Server error
```

Auth error codes in the `code` field:

```
1   denied
2   bad credentials
3   insufficient privilege
4   lock conflict (409 only)
```

---

## Auth hook

If `auth_hook` is set in `ctrl-exec.conf`, it is called before every
request including `/run`, `/ping`, `/discovery`, and all informational
endpoints. The hook receives the full request context as JSON on stdin,
including `action`, `script`, `hosts`, `username`, `token`, and
`source_ip`. Exit codes follow the same convention as the CLI: 0 = authorised,
1 = denied, 2 = bad credentials, 3 = insufficient privilege.

A fresh install does not enable a hook: `auth_hook` is commented out in the
shipped `ctrl-exec.conf`, so behaviour is governed by `api_auth_default`, whose
default is `deny` - all requests return 403 until a hook is configured. The
install seeds an example `auth-hook` that allows every request (`exit 0`); it
is inactive until you copy it, add real rules and name it in `auth_hook`. Set
`api_auth_default = allow` only on isolated networks where no credential
checking is required.

**Who is calling.** The hook also gets `ENVEXEC_CALLER` (`cli` or `api`) and
`ENVEXEC_LISTENER` (`unix`, `tcp` or `tls` for an API caller; empty for the
CLI), and the same two as `caller` and `listener` in its JSON on stdin. `ced`
sets `cli` when it connects to agents directly; every request the API serves
sets `api` and the listener the connection arrived on - including `ced run` and
`ced ping` sent through the API socket, which are `api` on `unix`. ctrl-exec
sets both itself, never from the request, so a request body cannot claim
them. Use them to tell the CLI from an API caller that also appears as
`127.0.0.1`: `[ "$ENVEXEC_CALLER" = cli ] && exit 0`, or
`[ "$ENVEXEC_LISTENER" = tls ]` to require a token only on the TLS listener.
Hooks that ignore them are unaffected. The agent's own auth hook is not given
them (they are not set there).

**Naming the caller.** On an allow, the hook may print one line
`caller=<name>` (1-64 characters of `A-Z a-z 0-9 . _ @ -`); the script then
gets the name as `ENVEXEC_CALLER_NAME`. No field of the `/run` body, header,
argument or input sets it - a `caller_name` in the request body is ignored.
See INSTALL.md, "Naming the caller".

**Example: one user, named scripts, named hosts.** Every request on the API
reaches the hook first with `action=api` (no script, no hosts), then again with
the real `run` or `ping`; the hook must authorise both. This one allows the
user with uid 1001 (`peer_uid`, from the kernel, so it cannot be claimed) to
run `health-check` and `backup` on `app-01` and `app-02` and to ping them, and
refuses everyone else on the socket:

```bash
#!/bin/bash
# /etc/ctrl-exec-dispatcher/auth-hook
ALLOWED_UID=1001
ALLOWED_HOSTS=" app-01 app-02 "
ALLOWED_SCRIPTS=" health-check backup "

[ "$ENVEXEC_PEER_UID" = "$ALLOWED_UID" ] || exit 3    # not this user (or TCP)

case "$ENVEXEC_ACTION" in
  api) exit 0 ;;                                       # the API's first check
  run|ping)
    case "$ENVEXEC_ACTION" in
      run) [[ "$ALLOWED_SCRIPTS" == *" $ENVEXEC_SCRIPT "* ]] || exit 3 ;;
    esac
    IFS=, read -ra hosts <<< "$ENVEXEC_HOSTS"
    for h in "${hosts[@]}"; do
      [[ "$ALLOWED_HOSTS" == *" $h "* ]] || exit 3
    done
    exit 0 ;;
esac
exit 1
```

Always use `ENVEXEC_ARGS_JSON` in hook scripts to inspect script arguments.
`ENVEXEC_ARGS` (space-joined) is deprecated and unreliable for arguments
containing spaces or newlines. Both hold UTF-8.

---

## OpenAPI spec

The static OpenAPI 3.1 spec is installed at
`/usr/local/lib/ctrl-exec/Exec/openapi.json` and served verbatim from
`GET /openapi.json`. The version field is stamped with the release version at
install time.

The spec describes all request and response schemas in full. It is suitable
for import into any OpenAPI-compatible tooling.


## Live spec generator

`GET /openapi-live.json` generates and serves a dynamic OpenAPI spec augmented
with live discovery data. It is intended for use with UI tools such as RapiDoc,
which load a spec URL and render an interactive interface.

### What it does

On each request:

1. Loads and parses the base spec from `openapi.json` on disk.
2. Pulls all registered hostnames from the local registry (no network call).
3. Runs `capabilities_all` against those hosts in parallel. Hosts that do not
   respond are silently omitted from enumeration.
4. Injects an `enum` array into the `hosts` field across the `PingRequest`,
   `RunRequest`, and `DiscoveryRequest` schemas.
5. Injects an `enum` array into the `script` field in `RunRequest` - all
   script names seen across reachable agents, deduplicated and sorted.
6. Stamps `info.version` with an epoch suffix in the form `0.12.1+1737123456`.
   Any existing epoch suffix is stripped first so repeated requests do not
   accumulate suffixes.
7. Encodes and serves the result in memory. No file is written to disk.

### Regeneration

The live spec is regenerated on each request. There is no caching, no file
watcher, and no scheduled job. A browser refresh picks up changes in host or
script availability.

### Using with RapiDoc

Point RapiDoc's `spec-url` at `/openapi-live.json`. Because the version stamp
changes on each generation, RapiDoc treats each response as a fresh spec.
The RapiDoc page itself is static; all dynamism is in the spec endpoint.

```html
<rapi-doc spec-url="/openapi-live.json"></rapi-doc>
```

### Scope

The live spec generator is a testing and validation aid for the current phase.
It will be superseded when a middleware layer wraps scripts, adds auth and
workflow, and exposes its own API. The generator should not grow beyond its
current scope.


## `Exec::API` module

Implemented in `lib/Exec/API.pm`. Public interface:

`run(%opts)`
: Required: `config`. Starts the server and blocks until SIGTERM or SIGINT.
  All other behaviour is internal.

`SSL_no_shutdown => 1` is used on connection close in both parent and child,
for the same reason as in the pairing server - see the note in
`Exec::Pairing` in DEVELOPER.md.
