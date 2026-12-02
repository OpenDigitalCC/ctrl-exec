---
title: ctrl-exec - upgrading ctrl-exec through ctrl-exec (T-131)
subtitle: A shipped agent script hands the package install to a unit the service manager runs, then checks and rolls back
brand: odcc
---

# Upgrading ctrl-exec through ctrl-exec - design

Design only. Nothing is built. The task is `todo/T-131-upgrade-ctrl-exec-through-ctrl-exec.md`; the gap was
found on the testbench on 02/12/2026 (`hps-testbench/runs/2026-12-02-t017-executor-async-proof.md`): the
KVM host and the second-level dispatcher could be upgraded only over SSH.

## Why a run cannot upgrade its own agent today

- A script runs as a child of `ctrl-exec-executor`. On Debian the executor unit has the default
  `KillMode=control-group`: the package's postinst restarts the executor (then the agent) and systemd kills
  everything in the executor's cgroup, including a script that started `setsid`. The install dies half way.
- On OpenWrt the package's prerm stops both init scripts (`default_prerm`) and the postinst starts them.
- A process detached from inside a profile keeps the profile: its mount namespace (the control and state
  directories read-only, even for root), its capability set and `no_new_privileges`. The postinst writes
  `/etc/ctrl-exec-agent` and the state directory, so it fails inside any profile.

So the install must run as a unit started by the service manager itself, outside the executor and outside
the profile: `systemd-run` on Debian, a procd service added over ubus on OpenWrt. A `setsid`/`nohup`/
`start-stop-daemon -b` detach is rejected on both platforms for the reasons above.

## The shape

One script, `ctrl-exec-self-upgrade`, shipped in the `ctrl-exec-agent` package (Debian and OpenWrt) at
`/usr/lib/ctrl-exec/ctrl-exec-self-upgrade`. POSIX sh, so the same file runs under busybox ash on OpenWrt
(no bash there); `shellcheck -s sh`. It makes no network access.

It is not in the shipped `scripts.conf`. The operator enables it on a host with one allowlist entry and one
profile:

```ini
# scripts.conf
# (one line)
ctrl-exec-self-upgrade = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade dispatchers=<id>

# agent.conf (OpenWrt: writable = /etc/ctrl-exec-upgrade)
[profile self-upgrade]
run_as   = root
writable = /var/lib/ctrl-exec-upgrade
```

The profile keeps no capabilities: the script only reads the received archive, writes its own directory
and asks the service manager to start a unit. Everything that needs full root runs in that unit.

Requirements on the host
: Executor mode (`executor_socket` set). Without the executor the script runs as `ctrl-exec-agent` and
  refuses (exit 3, `needs run_as = root under the executor`). Debian with systemd, or OpenWrt with procd
  and opkg or apk. Tarball, NixOS and Docker installs are refused (exit 3, `package manager not supported`).

Enabling on an existing estate
: `scripts.conf` and `agent.conf` are read-only to every action, so the entry is added by hand, once per
  host. The release that first ships the script is installed the old way anyway (the version before it has
  no self-upgrade), so the entry is added during that install. Estates that never add it see no change.

### Directory

`/var/lib/ctrl-exec-upgrade` on Debian; `/etc/ctrl-exec-upgrade` on OpenWrt, because `/var` is RAM there and
a rollback set must survive a reboot. `root:root 0700`, created by the package postinst (empty), never
written by the agent user.

`incoming/`
: Where `agent-file-receive` writes the archive (its own entry and profile, `writable` on this directory).

`kept/`
: The packages of the installed version: the rollback set. Exactly one set.

`runs/<id>/`
: One upgrade: the extracted packages, `plan` (what stage 1 verified), `stage2` (a copy of the stage-2
  code of the installed version), `before` (the snapshot), `status` (key=value), `log`.

`lock`
: Held while an upgrade is between stage 1 and a final state.

### Delivery

The packages arrive before the call, by the existing transfer: `ce-push-blob --file <bundle>
--output /var/lib/ctrl-exec-upgrade/incoming/<name>`. The receiver writes a gzip tar. The bundle holds the
package files flat, or under one top directory, and nothing else.

Debian bundle
: `ctrl-exec-common` plus every ctrl-exec package installed on the host (`ctrl-exec-agent`, and
  `ctrl-exec-dispatcher` on a dispatcher host), all at one version: the agent and dispatcher depend on
  `ctrl-exec-common (= version)`.

OpenWrt bundle
: One `ctrl-exec-agent_<v>_<arch>.ipk` (24.10) or `.apk` (25.12).

The bundle may also carry the packages of the installed version; when `kept/` has no set for the installed
version, they become the rollback set.

### Calls

All arguments are plain tokens (letters, digits, `_ . , : = @ + -`); no argument is a path or a URL. The file
is named by its base name and resolved under `incoming/`.

```bash
ctrl-exec-self-upgrade upgrade --file <name> \
    --sha256 <hex>[,<hex>...] \
    [--allow-downgrade] [--no-rollback] [--preview]
ctrl-exec-self-upgrade status <id>
ctrl-exec-self-upgrade show
```

`--sha256`
: The sha256 of each package file, as the release publishes them (not of the archive, which the sender
  makes on the fly). Every package in the bundle must match one value and every value one package.

`--allow-downgrade`
: Without it a lower version is refused (exit 3).

`--no-rollback`
: Proceed when no rollback set is kept for the installed version. Without it that is refused (exit 3).

`show`
: Installed versions, the kept set, the last five runs with their state.

### Stage 1: the run (returns at once)

1. Parse; any token outside the grammar is exit 2.
2. Refuse (exit 3) when: not root; no supported service manager or package manager; the lock is held
   (another upgrade between stage 1 and a final state); another `ctrl-exec-self-upgrade-*` unit or procd
   instance is running.
3. `incoming/<name>` missing: exit 4.
4. List the archive (`tar -tzf`): member names flat or under one top directory, each package name matching
   `ctrl-exec-(common|agent|dispatcher)_<version>_<arch>.(deb|ipk|apk)`, no other member. Extract into a new
   `runs/<id>/pkg/` with `--no-same-owner`; refuse a member that is not a regular file after extraction.
5. Check each package: sha256 in the list; the package's own metadata (`dpkg-deb -f`; the ipk's control
   file through `tar`; `apk adbdump` for an apk) names the package its file name names, the same version,
   an architecture this host installs (`dpkg --print-architecture` or `all`; `opkg print-architecture`;
   `/etc/apk/arch`); the format is the host's package manager.
6. Check the set: one target version; every installed ctrl-exec package present; no package for a
   component not installed (self-upgrade never adds a component); the target newer than installed
   (`dpkg --compare-versions`, `opkg compare-versions`, `apk version -t`), equal is `NO CHANGE` exit 0, lower
   needs `--allow-downgrade`.
7. Dependencies, offline: Debian `apt-get install --simulate --no-download` of the files; OpenWrt each
   `Depends` entry installed (`opkg status`, `apk info -e`). A dependency that would need a download is
   refused: self-upgrade never downloads.
8. Rollback set: `kept/` holds the installed version, or the bundle carries it, or `--no-rollback`.
9. Space: free space on the package manager's filesystems and on the directory at least twice the summed
   installed size plus the bundle.
10. Runs in flight: children of the executor other than this run. Refused (exit 3) unless none; the
    executor restart would end them (T-017: a restart ends the runs it holds).
11. `--preview`: print the plan, exit 10. Otherwise write `plan`, copy `stage2`, write `status`
    `state=pending`, take the lock, start the unit, print the id, exit 0.

Starting the unit:

Debian
: `systemd-run --unit=ctrl-exec-self-upgrade-<id> --collect --property=RuntimeMaxSec=900
  /bin/sh <dir>/runs/<id>/stage2 <id>`. The unit runs as root in PID 1's context, outside the executor's
  cgroup and the profile.

OpenWrt
: `ubus call service add` with name `ctrl-exec-self-upgrade` and one instance `<id>` whose command is
  `/bin/sh <dir>/runs/<id>/stage2 <id>`, no respawn. procd's transient service: no init script, so no
  package's prerm stops it. The next `status` or `upgrade` call deletes a finished instance.

The copied `stage2` is the installed version's code, so the logic that installs, checks and rolls back is
the one already proven on the host, never the code being installed.

### Stage 2: the unit

1. Wait 5 s so the stage-1 run's reply reaches the caller before the executor restarts. On a dispatcher
   host, also wait (at most 120 s) while `ctrl-exec-maintenance.service` is active.
2. Snapshot into `before`: installed versions; which services are active (`ctrl-exec-agent`,
   `ctrl-exec-executor`, `ctrl-exec-api`) and their main pids; the result of each health check below.
3. `state=installing`. Install:
   - Debian: `apt-get install -y --no-download -o DPkg::Lock::Timeout=120
     -o Dpkg::Options::=--force-confold ./<pkgs>` (`--allow-downgrades` for a downgrade), with
     `DEBIAN_FRONTEND=noninteractive`. The postinst restarts the active executor, agent and API.
   - OpenWrt 24.10: `opkg install <ipk>` (`--force-downgrade` for a downgrade).
   - OpenWrt 25.12: `apk add --allow-untrusted --no-network <apk>`.
4. `state=checking`. Health, retried for up to 60 s.
5. Pass: replace `kept/` with this bundle's target packages, remove the run's package copies,
   `state=done`, release the lock.
6. Fail: roll back (below).

Every step is logged with `logger -t ctrl-exec-self-upgrade` (warnings and errors to syslog, never to a
run's parsed output) and to `runs/<id>/log`.

## Health check

A check that passed in the snapshot must pass after the install; a check that already failed before is
recorded in `status` as `note=` and is not a reason to roll back. That keeps a host with an existing
problem upgradable and makes the check discriminate what the install changed.

Package
: Every bundled package installed at the target version and configured (`dpkg-query` status `ii`; `opkg
  status`; `apk info`).

Services
: Each service active before is active after, with a new main pid. A service active before whose pid did
  not change was not restarted (the agent would answer on the old code): stage 2 restarts it once
  (`systemctl try-restart`, `/etc/init.d/<name> restart`) and checks again.

Executor
: The socket exists and `ctrl-exec-agent doctor --json` reports no `executor` problem.

Self-check
: `ctrl-exec-agent self-check` exits 0 and `ctrl-exec-agent self-ping` passes (listening, TLS, 403 serial
  mismatch).

Pairing intact
: sha256 and serial of the agent certificate, sha256 of `ca.crt`, of the key and of the trusted-dispatcher
  map are unchanged. A dispatcher host also compares its dispatcher certificate, `ca.crt` and the number of
  registry entries.

Dispatcher
: `ced --version` reports the target; `ctrl-exec-api` active when it was; `ctrl-exec-dispatcher doctor
  --json` adds no problem.

`doctor` problems that are new but outside the checks above are listed as `note=` in `status`, not a
rollback reason: a new release may add checks.

The caller's own proof is the next call: `status <id>` is itself a run through the new agent and executor,
and `ced ping` shows the version.

## Rollback

On a failed install or health check, stage 2 installs the kept set with the same command and the downgrade
flag (`apt-get ... --allow-downgrades`, `opkg install --force-downgrade`, `apk add` of the named file), then
runs the health check against the snapshot again.

- Health passes: `state=rolled-back`, `reason=<the first failed check>`, the target packages left in
  `runs/<id>/pkg/` for inspection.
- The rollback install or its health check fails: `state=rollback-failed`, `reason=`, the packages and the
  console commands that finish the recovery in `status` and in the log. Nothing further is attempted.
- `--no-rollback` and a failure: `state=failed`, the host left as the package manager left it.

## Status

`status <id>` prints key=value lines and exits 0 for `pending`, `installing`, `checking` and `done`, 1 for
`failed`, `rolled-back` and `rollback-failed`, 4 for an unknown id.

```text
id=3f9c0a6e2b71d845
state=done
from=0.14.16
to=0.14.17
packages=ctrl-exec-common,ctrl-exec-agent
started=1764670000
finished=1764670031
```

While the agent restarts the status call fails to connect; the caller retries. A host that reboots
mid-upgrade keeps `status` on disk; stage 2 does not resume, and the next `status` call reports a run whose
unit is gone in a non-final state as `failed` with `reason=the upgrade unit ended without a result`, as
T-128 does for lost runs.

## Preview

`--preview` runs every check of stage 1 and prints, under `PREVIEW - nothing changed`, then exits 10:

- each package: from version, to version, sha256 matched
- the services the install restarts (the active ones of executor, agent, API)
- what that interrupts: runs in flight (none, or refused), API calls on a dispatcher host
- the rollback set (kept version, from the bundle, or none with `--no-rollback`)
- free space and the space needed
- how the unit starts (`systemd-run` or procd over ubus)

A preview of a refused upgrade is refused (exit 3).

## Exit codes

```datatable
columns: Code | upgrade | status
widths: 1.5cm | X | X
---
0 | started (id printed), or NO CHANGE | read: pending, installing, checking, done
1 | could not start (unit start failed, write failed) | read: failed, rolled-back, rollback-failed
2 | usage | usage
3 | refused (every reason) | -
4 | archive not in incoming | unknown id
10 | preview | -
```

## Dispatcher hosts

A dispatcher host runs `ctrl-exec-common`, `ctrl-exec-dispatcher` and, to be managed, `ctrl-exec-agent`. It
is upgraded through its agent, with one bundle of all three at one version.

What it interrupts
: `ctrl-exec-api` restarts: API calls in progress are cut (a sync run through this API loses its reply; an
  async run's result stays on its agent and in `/var/lib/ctrl-exec/runs`). A `ced` process running during the
  install keeps its loaded code; one that loads a module late may load the new one. The maintenance run is
  waited for. Runs held by the host's own executor are refused as for any agent.

Who drives it
: Another dispatcher paired with the host's agent, or the host's own `ced`/API: the stage-1 run returns
  before the 5 s wait, so either works. Driving from another dispatcher keeps a control path when the
  dispatcher package is what fails.

## Security

Who may run it
: The script is never enabled by a package: the operator adds the entry and the profile. Restrict it with
  `dispatchers=` in `scripts.conf` and in the dispatcher's auth hook to an upgrade token.

What it grants
: A caller allowed to run it with a package it supplies can run code as root on the host: a crafted package
  named `ctrl-exec-agent` passes every check of the file. The sha256 list ties the install to the packages
  the release published, against a corrupted or swapped transfer; it does not authenticate the caller's
  choice. The auth hook and `dispatchers=` are the control. A detached signature checked against a release
  key on the host is a later addition.

Escaping the profile
: The unit runs outside the profile by design. The profile of the stage-1 script keeps no capabilities and
  writes only the upgrade directory.

Paths and names
: No argument is a path. Archive members are flat or under one directory and match the package name
  pattern; nothing else is extracted; extraction is into a new run directory; links are refused.

Directory ownership
: `root:root 0700`; files `0600`. The receiver writes `incoming/` under its own root profile.

Downgrades
: Refused unless `--allow-downgrade`. Rollback is a downgrade by design and needs no flag.

Release side
: `make-release.sh` writes a `.sha256` beside each `.deb`, as it does for the `.ipk` and `.apk`.

## Failure modes

```datatable
columns: Failure | Where seen | Result
widths: 3.5cm | 2.5cm | X
text: 3
---
Transfer incomplete | receiver | The receiver renames a partial file `.failed.<epoch>`; `incoming/<name>` is absent: exit 4. Nothing starts.
Wrong sha256 | stage 1 | Exit 3, the package and both hashes named. Nothing starts.
Not a ctrl-exec package, mixed versions, wrong arch | stage 1 | Exit 3. Nothing starts.
Missing dependency | stage 1 | Exit 3, the dependency named; self-upgrade never downloads.
Disk full | stage 1, stage 2 | Stage 1 refuses below the space needed. A write failing in stage 2 is a failed install: rollback.
Service manager missing or unit refused | stage 1 | Exit 3 (no systemd/procd) or 1 (`systemd-run` or `ubus` failed); the lock is released.
Runs in flight | stage 1 | Exit 3, the count named.
Package install fails | stage 2 | Rollback.
Health check fails | stage 2 | Rollback; `reason` names the first check.
Agent back on the old version | stage 2 | Pid unchanged: one restart, then checked; still old: rollback.
Rollback fails | stage 2 | `rollback-failed`, recovery commands in `status` and the log; nothing more is tried.
Host reboots mid-upgrade | next status | `failed`, unit gone; the kept set is on disk for a console recovery.
Network drop | caller | Before the call: nothing started. After: stage 2 is local and finishes; the caller reads `status` later.
```

## Test plan

Unit (t/, Perl harness running the sh script with stubs on PATH)
: Stubs for `dpkg`, `dpkg-deb`, `dpkg-query`, `apt-get`, `systemctl`, `systemd-run`, `opkg`, `apk`, `ubus`,
  `logger` and `ctrl-exec-agent`, recording their calls. Cases: the grammar (every bad token exit 2); every
  refusal of stage 1 (sha256, name, version mix, arch, format, missing component, extra component, link,
  traversal name, downgrade with and without the flag, equal version, dependency, space, lock, runs in
  flight, no rollback set with and without `--no-rollback`); preview output and exit 10; the unit command
  line on each platform; stage 2 with each health check failing in turn, a check failing before and after
  (no rollback), pid unchanged, rollback passing, rollback failing; status for each state and a lost unit.

Container
: Debian 13 with the built debs: stage 1 and stage 2 against the real `dpkg`/`apt-get` (stage 2 run
  directly, `systemctl` stubbed), install, health, rollback to the previous release. OpenWrt 24.10 and 25.12
  rootfs (`openwrt/test-ipk.sh`, `test-apk.sh`): reading the `.ipk` and `.apk` metadata with the router's
  own tools, `opkg`/`apk` install, downgrade and rollback. procd does not run in these containers, so the
  ubus start is stubbed there.

Systemd proof
: A throwaway Debian 13 VM on the HPS lab (not ai-dev): `systemd-run` from inside the profile's mount
  namespace with no capabilities, the unit surviving the executor and agent restarts.

Bench, no SSH
: From dispatcher-01: kvmhost-01 upgraded 0.14.N to N+1 (`ce-push-blob`, then `upgrade`, then `status`);
  a test build whose agent fails to start (from a scratch branch, never released) rolls back to N+1;
  `ced ping` shows the version. From the upper dispatcher: dispatcher-01 upgraded, `ced` and the API on the
  new version. The 24.10 router upgraded through its own agent (procd's ubus service proven there), and the
  25.12 router once T-130 provides it.

## Phasing and size

```datatable
columns: Phase | Scope | Size
widths: 1.5cm | X | 1.5cm
---
1 | Debian agent: the script, stage 1 and 2 for deb, systemd-run, health, rollback, status, preview; postinst creates the directory; `.deb.sha256` in the release; unit and container tests; VM and kvmhost proof | M
2 | OpenWrt: ipk and apk paths, procd over ubus, flash directory; container tests; router proof | M
3 | Dispatcher hosts: three-package bundle, API restart, maintenance wait, dispatcher health checks; dispatcher-01 proof | S
```

Docs: REFERENCE (the script, its calls and exits), INSTALL (enabling it; the Debian and OpenWrt
directories), SECURITY (what it grants), and a generic release note per phase.
