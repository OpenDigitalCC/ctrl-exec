---
title: ctrl-exec
subtitle: Perl machine-to-machine remote script execution over mTLS
brand: odcc
---

# ctrl-exec

A Perl machine-to-machine remote script execution system. The dispatcher host
runs scripts on remote agent hosts via HTTPS with mutual certificate
authentication. No SSH involved; agents expose only an explicit allowlist of
permitted scripts.

Designed for infrastructure automation pipelines where a dispatcher host needs
to trigger operations on a fleet of managed hosts with strong identity
guarantees and a minimal attack surface.


## How It Works

ctrl-exec has exactly two roles: a single **dispatcher host** that initiates
work, and one or more **agent hosts** that carry it out.

`ctrl-exec-dispatcher` (`ced`) - the dispatcher host
: The control host. A CLI tool plus an optional HTTP API (`ctrl-exec-api`).
  Connects to agents, sends signed requests, collects results. Manages the
  private CA, the agent registry, and the cert lifecycle. The API server
  exposes run, ping, discovery, and status endpoints with an OpenAPI spec
  (static and live-generated). An agent can be paired with more than one
  dispatcher, each attributed independently; a single-dispatcher deployment is
  the common case.

`ctrl-exec-agent` (`cea`) - an agent host
: A managed host. An mTLS HTTPS server on port 7443, one per host. Executes
  only scripts named in a per-host allowlist. No shell - arguments are passed
  directly to the OS. Reloads config on SIGHUP without dropping connections.

pairing
: One-time certificate exchange. The agent generates a key and CSR, connects
  to the dispatcher on port 7444, and waits for operator approval. The
  dispatcher signs the CSR with its private CA and returns the cert. After
  pairing, all traffic uses mTLS on port 7443.

auth hook
: An optional executable called before every `run` and `ping`. Receives full
  request context including token, username, script, args, and source IP.
  Tokens are forwarded through the pipeline so downstream components can
  independently verify authority. The hook is the policy engine - ctrl-exec
  has no built-in ACLs.

automatic cert renewal
: Certs are renewed automatically over the live mTLS connection when remaining
  validity drops below half the configured lifetime. No operator involvement
  during normal operation.


## Ecosystem

[ctrl-exec-plugins](https://github.com/OpenDigitalCC/ctrl-exec-plugins)
: A companion repository providing ready-built plugins across three
  categories: management interfaces for the HTTP API and CLI, agent scripts
  covering common infrastructure tasks, and auth hooks integrating ctrl-exec
  with external identity systems. Each plugin is self-contained. Look here
  before scripting around `ced` or asking for a change to it: `ctrl-exec-cli`
  is a ready client for the HTTP API, and `ce-push-blob` / `ce-collect-blob`
  move files. See `PLUGINS.md`.


## Documents

`INSTALL.md`
: Platform requirements, installer flags, initial setup, all configuration
  options, operational reference, troubleshooting.

`API.md`
: HTTP API reference. All endpoints, request and response schemas, error
  codes, OpenAPI spec endpoints, and the run result status store.

`DOCKER.md`
: Deploying dispatcher and agents in Docker containers built from the release
  Debian packages, keeping the packages' privilege split: entrypoint patterns,
  volume layout, host hardening, and the pairing workflow in Docker.

`PLUGINS.md`
: The companion plugins: what each category gives (API clients, file
  transfer, auth hooks, agent scripts) and where to get them.

`SECURITY.md`
: Security model, trust boundaries, file permissions, and operational
  security guidance.

`TROUBLESHOOTING.md`
: Use cases and troubleshooting once an agent is running - security profiles,
  privilege separation, capability-bounded root, upgrades, and configuration
  pitfalls.

`DEVELOPER.md`
: Module reference, wire format, protocol details, and how to extend the
  system.


## Quick Start

Full detail is in `INSTALL.md`. This gets ctrl-exec running between two hosts -
one dispatcher, one agent - in about ten minutes. First **install** on both
hosts (packages or tarball), then run the common **setup** steps.

### Install

Install on **both** hosts. Debian/Ubuntu packages are the simplest route and
the one most deployments use; the tarball installer is for source installs and
for Alpine/OpenWrt. Pick one method - the setup steps afterwards are identical.

**Option A - Debian/Ubuntu packages (recommended).** Download the release
`.deb` files from the
[releases page](https://github.com/OpenDigitalCC/ctrl-exec/releases), then
install the shared library plus the role for that host.

On the dispatcher host:

```bash
sudo apt install ./ctrl-exec-common_*.deb ./ctrl-exec-dispatcher_*.deb
```

On each agent host:

```bash
sudo apt install ./ctrl-exec-common_*.deb ./ctrl-exec-agent_*.deb
```

Use `apt install ./<file>.deb` rather than `dpkg -i` so the Perl/OpenSSL
dependencies are pulled in automatically. The dispatcher package also bundles
the API server (`ctrl-exec-api`).

An OpenWrt 24.10 (x86/64) router takes the agent as an OpenWrt package with the
executor prebuilt: copy it with `scp -O` (dropbear has no sftp), run
`opkg update` (or LuCI *Update lists*) first, then
`opkg install ./ctrl-exec-agent_<version>_x86_64.ipk`; it needs about 25 MB
free, so grow a stock VM's 98 MB root first. Then pair it (see *OpenWrt
package* in `INSTALL.md`). On OpenWrt 25.12 and later (apk) the same package
is `ctrl-exec-agent_<version>_x86_64.apk`: `apk update`, then
`apk add --allow-untrusted ./ctrl-exec-agent_<version>_x86_64.apk`.

**Option B - tarball (any platform, including Alpine/OpenWrt).** Clone the repo
on each host and run the installer for that host's role:

```bash
git clone https://github.com/OpenDigitalCC/ctrl-exec.git && cd ctrl-exec
sudo ./install.sh --dispatcher    # on the dispatcher host
sudo ./install.sh --agent         # on each agent host
```

`install.sh` checks its dependencies first and prints the exact package command
if any are missing; see `INSTALL.md` for Alpine/OpenWrt notes.

Either method gives you `ced` (dispatcher) and `cea` (agent) on `PATH`, the
`ctrl-exec` system group, and the systemd units - installed but not started.

Bash tab completion for `ced`, `cea` and `ctrl-exec-api` (modes, options, and
registered agent names) is installed too, if the system has `bash-completion`.

### Set up

These steps are the same whichever way you installed. Run each block on the
host named in its heading.

**1. Dispatcher host - create the PKI and grant monitoring access**

```bash
sudo ced setup-ca          # one-time: create the deployment CA
sudo ced setup-ctrl-exec   # create the dispatcher's own TLS certificate
sudo usermod -aG ctrl-exec $USER   # run the read-only commands (list-agents, status) without sudo
newgrp ctrl-exec           # apply the new group to this shell (or re-login)
```

> The `ctrl-exec` group grants read access to the registry and run records, so
> monitoring commands (`list-agents`, `status`, `list-locks`) work without sudo.
> Commands that contact agents (`run`, `ping`) or manage the CA/certs
> (`setup-*`, `pairing-mode`, `rotate-cert`, `approve`/`deny`) use root-owned
> keys and require `sudo` - except `run` and `ping`, which `ced` sends to the API
> by itself when `api_socket` is enabled and your user may use it (the auth hook
> decides what you may run).

> **Auth hook.** `ced` needs no hook; it runs as root (the dispatcher key is
> root and service user only, so `ctrl-exec` group members' `run` and `ping` go
> through the API socket when `api_socket` is set). The
> install seeds `/etc/ctrl-exec-dispatcher/auth-hook` as an example (it allows
> everything) but does not enable it, so the API denies every request until you
> write a hook and set `auth_hook` in `ctrl-exec.conf` (or deliberately set
> `api_auth_default = allow` on an isolated network); see *Auth Hook* in
> `INSTALL.md`.

**2. Agent host - configure (do not start the service yet)**

Add the scripts the agent may run to `/etc/ctrl-exec-agent/scripts.conf`
(`logger` exists on every platform and needs no setup), then check the config:

```ini
logger = /usr/bin/logger
```

```bash
sudo ctrl-exec-agent self-check
```

> Don't start the agent service yet - it has no certificate until it is paired
> (step 3) and would exit immediately. You start it in step 4.

**3. Pair the agent**

On the **dispatcher host**, open pairing mode (it auto-stops after 10 minutes):

```bash
sudo ced pairing-mode
```

On the **agent host**, request pairing - replace `<dispatcher-host>` with the
dispatcher's hostname or IP **as reachable from the agent**:

```bash
sudo ctrl-exec-agent request-pairing --dispatcher <dispatcher-host>
```

Both hosts display the same 6-digit code, bound to the dispatcher's
certificate so that a relay in between would show two different codes.
Confirm they match, then type `a`
and Enter in the pairing-mode terminal to approve. The agent stores its signed
certificate and is ready.

**4. Agent host - start the service** (now that it is paired)

```bash
sudo systemctl enable --now ctrl-exec-agent
```

**5. Dispatcher host - verify**

```bash
sudo ced ping <agent-hostname>
sudo ced run <agent-hostname> logger -- -t test "hello from ctrl-exec"
```

`run` and `ping` contact agents over mTLS using the dispatcher's private key
(root-owned `0600`), so they run with `sudo`. The read-only commands work without
sudo for `ctrl-exec` group members - e.g. `ced list-agents` shows every paired
agent and the address dispatch will use.

### Optional: API server

The HTTP API exposes the same operations on `localhost:7445`.

- **Package install:** the API ships with the dispatcher package - just start
  it: `sudo systemctl enable --now ctrl-exec-api`.
- **Tarball install:** add the role first with `sudo ./install.sh --api`, then
  start it as above.

```bash
curl -s http://localhost:7445/health
```

Every endpoint, `/health` included, is denied (403) on a fresh install: no
`auth_hook` is enabled, so `api_auth_default` (default: `deny`) applies. Write a hook (copy the seeded
`/etc/ctrl-exec-dispatcher/auth-hook` and add real rules) and uncomment
`auth_hook` in `ctrl-exec.conf`, or set `api_auth_default = allow` on an
isolated network. Either is read at startup, so restart the service after
changing it.

The API server runs as the unprivileged `ctrl-exec` user, not root.


## Platform Support

Debian / Ubuntu
: `apt` packages, systemd service management.

Alpine Linux
: `apk` packages, no systemd. Run binaries directly or use Docker - see
  `DOCKER.md`.

All dependencies are system packages on both platforms. No CPAN required.


## Licence

Released under the GNU Affero General Public License v3.0 (AGPL-3.0-only).
See `LICENCE` for the full text.

The AGPL extends the GPL copyleft requirement to cover network use: if you
run a modified version of ctrl-exec as a service, you must make the modified
source available to users of that service.
