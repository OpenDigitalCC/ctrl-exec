---
title: ctrl-exec - Installation and Operations
subtitle: Platform requirements, setup, configuration, and operational reference
brand: odcc
---

# ctrl-exec - Installation and Operations


## Platform Requirements

Supported platforms:

Debian / Ubuntu
: `apt` package manager, systemd for service management. All Perl dependencies
  available as system packages - no CPAN required. `install.sh` installs
  units only when systemd is running (`/run/systemd/system` exists); in a
  container that has `systemctl` but another PID 1 it warns, skips the units
  and exits 0 - start the services by hand.

Alpine Linux
: `apk` package manager. No systemd - services run directly or in Docker.
  See `DOCKER.md` for container deployment.

NixOS
: The agent and dispatcher are Nix packages and the agent has a NixOS module
  instead of `install.sh`. See `NIXOS.md`.

OpenWrt
: The agent only (a router is a managed host). OpenWrt 24.10 on x86/64 has an
  OpenWrt package of the agent with the executor prebuilt - see *OpenWrt
  package* below; tested on OpenWrt 24.10.4 r28959-29397011cc, x86/64. Other
  releases and targets install from the tarball, which builds the executor
  only where the router has `gcc` and the libcap headers. procd manages the
  services.

The installer detects the platform automatically and uses the correct package
names and commands. For RPM-based systems (RHEL, Rocky, Alma), install
dependencies manually and copy files according to the file layout in
`DEVELOPER.md`.


## Dependencies

Agent (`--agent`)

- Debian: `libio-socket-ssl-perl`, `libjson-perl`
- Alpine: `perl-io-socket-ssl`, `perl-json`
- OpenWrt: `perl`, the `perlbase-*` modules, `perl-io-socket-ssl`,
  `perl-net-ssleay`, `openssl-util` (the OpenWrt package declares them all;
  JSON comes from `perlbase-json-pp` through a small shim)

dispatcher (`--dispatcher`)

- Debian: `libwww-perl`, `libio-socket-ssl-perl`, `libjson-perl`
- Alpine: `perl-libwww`, `perl-io-socket-ssl`, `perl-json`

API (`--api`)
: No additional packages beyond the dispatcher role.

Agent from the source tarball: build requirements for the executor
: `install.sh --agent` compiles the privileged executor (`ctrl-exec-executor`)
  from source, so the host needs `gcc` and the libcap headers - Debian/Ubuntu:
  `apt-get install gcc libcap-dev`; Alpine: `apk add gcc musl-dev libcap-dev`.
  The tarball carries the executor source in `src/ctrl-exec-executor.c`; the
  Debian packages ship the executor already built and need neither. Without
  them the installer still completes, but it writes the new `agent.conf` with
  `executor_socket` commented out, so scripts run directly as the unprivileged
  agent user and **per-script profiles are not applied**. The installer says so
  at the end, with the command to install the requirements. Install them and
  re-run `./install.sh --agent`, then enable the executor with
  `systemctl enable --now ctrl-exec-executor.service` and uncomment
  `executor_socket` in `agent.conf`. An existing `agent.conf` is never edited: if
  it sets `executor_socket` and the executor is missing, every run fails with an
  error naming the executor, and `ctrl-exec-agent self-check` reports it.

All roles require `openssl` (present on any standard installation) and `perl`.

The installer checks all dependencies before making any changes and prints the
correct install command if anything is missing.


## Installation

Install one of two ways: from the Debian/Ubuntu **packages** (recommended on
those platforms; on an OpenWrt 24.10 x86/64 router, the **OpenWrt package** of
the agent) or from the **source tarball** (any platform, including Alpine
and OpenWrt). Both produce the same binaries, the same `/etc`, `/var/lib`, and
group layout, and the same systemd units; they differ only in where the binaries
and examples live (`/usr` for packages, `/usr/local` for the tarball). The
*Initial Setup* steps that follow are identical for either.

### Debian/Ubuntu packages

Three packages are published per release:

- `ctrl-exec-common` — the shared Perl library. Required on **every** host.
- `ctrl-exec-dispatcher` — the `ced` CLI and the `ctrl-exec-api` server. Install
  on the **dispatcher** (control) host.
- `ctrl-exec-agent` — the `cea` agent service. Install on **each managed** host.

Download the release `.deb` files from the
[releases page](https://github.com/OpenDigitalCC/ctrl-exec/releases) (or build
them from a source checkout with `./make-release.sh`), then install `common`
plus the role for that host:

```bash
# dispatcher host
sudo apt install ./ctrl-exec-common_*.deb ./ctrl-exec-dispatcher_*.deb

# agent host
sudo apt install ./ctrl-exec-common_*.deb ./ctrl-exec-agent_*.deb
```

Use `apt install ./<file>.deb` rather than `dpkg -i`: apt resolves the runtime
dependencies (libwww-perl, libio-socket-ssl-perl, libjson-perl, openssl) from
your configured sources, whereas `dpkg -i` fails if they are not already
present. The packages seed example config into `/etc/ctrl-exec-dispatcher` and
`/etc/ctrl-exec-agent`, create the `ctrl-exec` group, and install the systemd
units **without enabling or starting them** — you start the agent only after
pairing (see *Initial Setup*).

### OpenWrt package

Each release carries the agent as an OpenWrt package for x86/64, with the
privileged executor already built, in both package formats, each with a
`.sha256` that names the bare file:

| OpenWrt | Package manager | File |
|---|---|---|
| 24.10 and earlier | opkg | `ctrl-exec-agent_<version>_x86_64.ipk` |
| 25.12 and later | apk (apk-tools 3) | `ctrl-exec-agent_<version>_x86_64.apk` |

Both hold the same files and do the same on install. Tested on OpenWrt
24.10.4 r28959-29397011cc (`.ipk`) and 25.12.6 r33311-981c978eff (`.apk`),
x86/64. The steps below are written for opkg; the apk commands follow them.

Check the free space first. The agent needs about 25 MB on the root
filesystem, almost all of it Perl and its modules, and a stock x86/64 image
has an ext4 root of only 98 MB, part of it used by the system. On the router:

```bash
df -h /
```

If less than about 25 MB is free, grow the root partition first (*Growing the
root partition of an OpenWrt VM* below).

Copy both files to the router (for example to `/tmp`) with `scp -O`. OpenWrt's
SSH server, dropbear, has no sftp subsystem, and current `scp` uses sftp
unless told to use the legacy protocol with `-O`:

```bash
scp -O ctrl-exec-agent_<version>_x86_64.ipk* root@router-01:/tmp/
```

Then, as root on the router, update the package lists (or use *Update lists*
in LuCI, under System, Software) before installing:

```bash
cd /tmp
sha256sum -c ctrl-exec-agent_<version>_x86_64.ipk.sha256
opkg update
opkg install ./ctrl-exec-agent_<version>_x86_64.ipk
```

Do not skip `opkg update`. Without the lists opkg cannot find the
dependencies, and its error names them as missing and then adds a line saying
the package is "incompatible with the architectures configured" - misleading:
the architecture is right, the lists are empty. `opkg update` lets opkg fetch
the dependencies (`perl`, the `perlbase-*` modules it uses,
`perl-io-socket-ssl`, `perl-net-ssleay`, `openssl-util`) from the release's own
feeds.

On OpenWrt 25.12 and later, which use apk instead of opkg, copy the `.apk`
and its `.sha256` the same way and install it with:

```bash
cd /tmp
sha256sum -c ctrl-exec-agent_<version>_x86_64.apk.sha256
apk update
apk add --allow-untrusted ./ctrl-exec-agent_<version>_x86_64.apk
```

The package is not signed with a key the router trusts (only packages from
the OpenWrt feeds are), so apk refuses it with `UNTRUSTED signature` unless
`--allow-untrusted` is given; the `.sha256` check above is what vouches for
the file. The dependencies are the same packages, from the 25.12 feeds.

The package:

- installs the agent as `/usr/bin/ctrl-exec-agent` (and `cea`), its library in
  `/usr/lib/ctrl-exec`, and the executor as `/usr/sbin/ctrl-exec-executor` - a
  static binary, so it needs no libcap or compiler on the router;
- creates the `ctrl-exec-agent` user and group, `/etc/ctrl-exec-agent` (with
  `agent.conf` and `scripts.conf` from the examples in
  `/usr/share/ctrl-exec/examples`, only where they do not exist yet) and
  `/opt/ctrl-exec-scripts`;
- keeps the agent's state (the trusted-dispatcher map, a staged renewed
  certificate) in `/etc/ctrl-exec-agent/state` on flash, with
  `/var/lib/ctrl-exec-agent` a link to it: OpenWrt keeps `/var` in RAM, and a
  map lost at a reboot would leave the agent refusing every dispatcher. The
  agent's init script makes the link again at every boot, and makes the
  state directory too if it is missing (an image built without it);
- installs the procd init scripts `/etc/init.d/ctrl-exec-executor` (started
  now; `agent.conf` from the example points `executor_socket` at it, so
  per-script profiles apply) and `/etc/init.d/ctrl-exec-agent` (enabled; it does
  not start until the agent is paired);
- adds the firewall rule `Allow-ctrl-exec-agent` (TCP 7443 from the `wan`
  zone) **disabled** and with no source address, on a fresh install where no
  rule of that name exists and the router has a `wan` zone - see
  *The 7443 firewall rule on OpenWrt* below;
- is joined, if you want it, by the separate LuCI page *The LuCI page on
  OpenWrt* below (`luci-app-ctrl-exec`: status and configuration files,
  read-only);
- ships `ctrl-exec-self-upgrade` (not enabled) and creates its directory
  `/etc/ctrl-exec-upgrade` (root:root 0700, empty) - *Upgrading the agent
  through ctrl-exec (OpenWrt)* below;
- lists `/etc/ctrl-exec-agent/` and `/opt/ctrl-exec-scripts/` in
  `/lib/upgrade/keep.d`, so a sysupgrade that keeps settings keeps the config,
  certificates, state and scripts (reinstall the package after the sysupgrade).

Then pair, as on any agent host (*Initial Setup*, steps 3 to 6), and start:

```bash
ctrl-exec-agent request-pairing --dispatcher <dispatcher-host>
# approve on the dispatcher, then on the router:
/etc/init.d/ctrl-exec-agent start
ctrl-exec-agent self-check
```

An upgrade is `opkg install` of the newer file: opkg stops both services,
replaces the files and starts them again; `agent.conf`, `scripts.conf`, the
certificates, the state and the firewall rule (as you left it) are kept, and
`ctrl-exec-agent doctor --brief` reports anything to fix. `opkg remove
ctrl-exec-agent` stops and disables the services and removes the package's
files; the config, certificates, state, scripts and firewall rule stay, so a
later install carries on where it left off.

With apk the same is `apk add --allow-untrusted ./<newer>.apk` (it stops the
services, replaces the files, starts them again and runs doctor) and `apk del
ctrl-exec-agent` (the same files stay).

The demonstrator script (`/opt/ctrl-exec-scripts/ctrl-exec-demonstrator.sh`,
off by default in `scripts.conf`) is a bash script: `opkg install bash` (or
`apk add bash`) before enabling it. Moving a router from a tarball install to
the package: run `./install.sh --uninstall` from the tarball first (it keeps
the config and certificates), then install the package.

#### Baking the agent into a firmware image

The package can be installed into a firmware image with the ImageBuilder
(`ctrl-exec-agent` in the package list; the `.ipk` or `.apk` and its
dependencies in the builder's local feed), with no feed access on the router.
Nothing is set up while the image is built: the first boot runs
`/etc/uci-defaults/98-ctrl-exec-agent-setup`, which does what the install
does on a router that is running - `agent.conf` and `scripts.conf` from the
examples, `/etc/ctrl-exec-agent/state` on flash with the `/var/lib` link,
`/opt/ctrl-exec-scripts` and `/etc/ctrl-exec-upgrade` - with the same modes and
owners, and the init script then starts as it does after an install: it waits
for pairing. To ship a configuration in the image instead, put `agent.conf`
(and `scripts.conf`) in the image's `/etc/ctrl-exec-agent/` with the owner
`root:ctrl-exec-agent` and mode 0640; files already there are never replaced.
Run the setup by hand any time with `sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup`;
it changes nothing that is already in place.

#### Upgrading the agent through ctrl-exec (OpenWrt)

From the release after 0.14.18 on, a router whose agent runs the executor can
be upgraded with no SSH, as a Debian agent can (*Upgrading an agent through
ctrl-exec (Debian)* below; REFERENCE.md has the calls, checks and exit
codes). `ctrl-exec-self-upgrade` checks the package and hands the install to
procd as a transient service (added over ubus, with no init script, so the
package's prerm does not stop it), which installs with opkg (24.10) or apk
(25.12), checks the router and rolls back to the kept package when a check
fails. The package arrives as the run's confidential input, in base64: the
file transfer plugin's receiver needs bash and openssl, which a router does
not have.

It is not enabled by the package. Add once, by hand (0.14.18 is installed the
usual way, so this is done then):

```ini
# /etc/ctrl-exec-agent/scripts.conf (two lines, one script; dispatchers= names
# the dispatcher(s) allowed to upgrade this router)
ctrl-exec-self-upgrade = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade dispatchers=d1
ctrl-exec-self-upgrade-receive = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade input=raw dispatchers=d1

# /etc/ctrl-exec-agent/agent.conf
[profile self-upgrade]
run_as = root
```

Then `/etc/init.d/ctrl-exec-executor restart` and `/etc/init.d/ctrl-exec-agent
reload`. (`input=` and `output=` on a `scripts.conf` line are optional for a
script that declares them in its schema sidecar, `input.mode` and `output.mode`;
a value on the line wins. Since 0.14.22; see REFERENCE.md, "Declaring the mode
in the script's schema sidecar".) The profile has no `writable`, unlike Debian's: a profile with
`writable` gets a private `/tmp`, and on OpenWrt `/var/run` (procd's ubus
socket) is under `/tmp`, so the script could not reach procd (it refuses and
says so). It keeps no capabilities, and `/etc/ctrl-exec-agent` stays read-only
to it. Limit both entries in the dispatcher's auth hook too (an upgrade
token).

`/etc/ctrl-exec-upgrade` holds `incoming/` (the archive), `kept/` (the
installed version's package: the rollback set) and `runs/<id>/`. It is on
flash because `/var` is RAM and the rollback set must survive a reboot; it is
not in the sysupgrade keep list (after a sysupgrade the package is reinstalled
anyway, and the next upgrade seeds the rollback set again).

Space, on the flash overlay: the upgrade needs free at least twice the
package's installed size plus the archive - about 2.4 MB for a 0.14 agent
(installed size 0.9 MB, archive 0.3 MB, 0.6 MB with the rollback seed) - and
afterwards `kept/` keeps one package (about 0.3 MB). `df -h /overlay` (or `/`
on an ext4 image) shows it; `--preview` prints the free and needed space.

An upgrade from the dispatcher host, with the release's packages and their
`.sha256` files in the current directory (here 0.14.18 to 0.14.19; the
installed version's package goes in too the first time, as the rollback set):

```bash
tar -czf upgrade.tar.gz ctrl-exec-agent_0.14.19_x86_64.ipk ctrl-exec-agent_0.14.18_x86_64.ipk
base64 upgrade.tar.gz > upgrade.b64
sha=$(cut -d' ' -f1 ctrl-exec-agent_0.14.19_x86_64.ipk.sha256 \
      ctrl-exec-agent_0.14.18_x86_64.ipk.sha256 | paste -sd,)
ced run router-01 ctrl-exec-self-upgrade-receive --input-file upgrade.b64 -- receive --file upgrade.tar.gz
ced run router-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha" --preview
ced run router-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha"
# id=3f9c0a6e2b71d845 ...; the agent restarts within a minute
ced run router-01 ctrl-exec-self-upgrade -- status 3f9c0a6e2b71d845
ced ping router-01
```

On 25.12 the same with the `.apk` files. The input is limited by
`max_input_bytes` on the dispatcher and in the router's `agent.conf` (default
1048576 bytes, enough for the two packages in base64, about 0.8 MB); a larger
archive needs both raised (at most 4194304, the executor's limit). The
archive is removed from flash once the upgrade has started.

#### Upgrading a router from OpenWrt 24.10 to 25.12

A sysupgrade from 24.10 to 25.12 that keeps the settings keeps `/etc/config`
(the firewall rule as you left it) and what the package lists in
`/lib/upgrade/keep.d`: `/etc/ctrl-exec-agent/` (config, certificates and the
agent's state, so its pairing) and `/opt/ctrl-exec-scripts/`. It does not keep
packages installed with opkg: the new image has no agent, and opkg packages
cannot be installed on 25.12. After the sysupgrade, install the `.apk` as
above. It finds the kept config and leaves it alone (it seeds only what is
missing, adds no second firewall rule, and makes the state link again),
creates the `ctrl-exec-agent` user with the same ids as before (9443), so the
kept files keep their owner, and enables and starts both services: the agent
carries on with its pairing, with no new request-pairing. Install the openwrt
plugin's `.apk` too, if the router had the plugin; its scripts in
`/opt/ctrl-exec-scripts` and their `scripts.conf` entries are kept.

So far this is tested by installing the `.apk` over kept files in a 25.12
container; take a backup first (`sysupgrade -b /tmp/backup.tar.gz`, copied off
the router) so the settings can be restored if the pairing is lost.

#### Growing the root partition of an OpenWrt VM

The stock x86/64 ext4 image has a root of 98 MB, too small for the agent.
The procedure below was checked on an OpenWrt 24.10.4 x86/64 ext4 VM. It is
done from the VM host, with the VM **shut down** - not paused: a paused guest
still has the filesystem mounted, and qemu holds a write lock on the image.
Keep a copy of the disk image first. Run the commands as root on the host.

1. Check the image: `qemu-img info <disk>.qcow2`. The virtual size may
   already be larger than the root partition; if so, skip this step.
   Otherwise grow the disk (or use the VM manager's resize):

   ```bash
   qemu-img resize <disk>.qcow2 +1G
   ```

2. Attach the image to the host, look at the partitions (1 is `/boot`, 2 is
   the root), grow partition 2 to the end of the disk, then check and grow
   its filesystem, and detach:

   ```bash
   modprobe nbd max_part=8
   qemu-nbd --connect=/dev/nbd0 <disk>.qcow2
   parted /dev/nbd0 print
   parted /dev/nbd0 resizepart 2 100%
   e2fsck -f /dev/nbd0p2
   resize2fs /dev/nbd0p2
   qemu-nbd --disconnect /dev/nbd0
   ```

   For a raw image, attach it with `losetup -fP --show <disk>.img` (it prints
   the loop device, whose partitions are `<loop>p1`, `<loop>p2`) and detach
   with `losetup -d <loop>`. If `parted` offers to fix the GPT so that it uses
   the whole disk, answer `Fix`.

3. Boot the router. `df -h /` shows the larger root. Then run `opkg update`
   and install the agent as above.

A failed agent install may already have installed many of the Perl packages
(they took the space). After the resize, `opkg install` again keeps them and
adds the rest.

#### The 7443 firewall rule on OpenWrt

The OpenWrt package and `install.sh --agent` on OpenWrt add the same rule:
the named section `firewall.ctrl_exec_agent`, called `Allow-ctrl-exec-agent`,
accepting TCP 7443 from the `wan` zone - **disabled** (`enabled='0'`) and with no
source address. In normal use it is limited to the management network(s) the
dispatcher connects from.

- A dispatcher on the router's LAN side needs nothing: OpenWrt accepts input
  from the `lan` zone by default.
- For a dispatcher on the WAN side, limit the rule to the management network(s)
  and enable it - one `add_list` per network:

```bash
uci add_list firewall.ctrl_exec_agent.src_ip='192.0.2.0/24'
uci add_list firewall.ctrl_exec_agent.src_ip='198.51.100.0/24'   # a second network, if any
uci set firewall.ctrl_exec_agent.enabled='1'
uci commit firewall
/etc/init.d/firewall reload
```

The rule is added only where the router has a firewall zone named `wan` (without one
fw4 prints a warning about the rule at every start, so a router with no `wan`
zone gets no rule), where no rule named `Allow-ctrl-exec-agent` exists, and
never on an upgrade: a rule from an earlier install (which added it enabled,
open to the whole `wan` zone) is kept exactly as it is, and so is the rule
after you change, enable or delete it. Removing the package leaves it. An
earlier install's rule is an anonymous section; find it by name and use the
`firewall.@rule[N]` that `uci show` prints in place of
`firewall.ctrl_exec_agent` above:

```bash
uci show firewall | grep "name='Allow-ctrl-exec-agent'"
# firewall.@rule[N].name='Allow-ctrl-exec-agent'
```

#### The LuCI page on OpenWrt

`luci-app-ctrl-exec` is a separate OpenWrt package, in the same two formats as
the agent and for the same releases (OpenWrt 24.10 with opkg, 25.12 and later
with apk), that adds one read-only page to LuCI, **Status, ctrl-exec**. It is
architecture independent, so there is one file per format whatever the router:

| OpenWrt | File |
|---|---|
| 24.10 and earlier | `luci-app-ctrl-exec_<version>_all.ipk` |
| 25.12 and later | `luci-app-ctrl-exec_<version>_all.apk` |

Install the agent package first (the page declares it as a dependency, with
`luci-base` and `jshn`; an agent installed from the tarball has no package for
it to depend on), copy the page's file and its `.sha256` to the router as
above, and install it the same way:

```bash
cd /tmp
sha256sum -c luci-app-ctrl-exec_<version>_all.ipk.sha256
opkg install ./luci-app-ctrl-exec_<version>_all.ipk
# 25.12 and later:
#   apk add --allow-untrusted ./luci-app-ctrl-exec_<version>_all.apk
```

The install reloads `rpcd` (so it reads the page's access rule and backend)
and clears LuCI's menu and module caches; log out of LuCI and in again if the
menu entry does not appear. Removing the package does the same and leaves the
agent and its configuration as they are.

The page shows, and nothing on it changes anything (there is no button that
does more than read):

- **Status**: the agent version; whether the agent and the executor services
  are installed, running and enabled at boot; the pairing state in words
  (paired, not paired, or certificates present but no trusted dispatcher - the
  three results of `ctrl-exec-agent paired`); the trusted dispatchers with
  their CA fingerprints and certificate serials; the port and address the
  agent listens on, from `agent.conf`; whether the firewall rule
  `Allow-ctrl-exec-agent` exists and is enabled, and what it allows; and what
  `ctrl-exec-agent doctor` finds, the problems with their fixes and a count of
  the notes.
- **Configuration files**: `agent.conf`, `scripts.conf` and every file in
  `scripts.d` and `profiles.d`, each with its size, its modification time and
  the scripts or profiles it defines. **Show** displays one file's content,
  read-only. The value of a `key = value` line whose key contains `secret`,
  `token`, `password`, `passphrase` or `psk` (in any case) is replaced by
  `[redacted]`. Key and certificate files and the state directory are never
  listed or shown.

Each view of the page runs the agent's own commands as root through `rpcd`,
including `ctrl-exec-agent doctor --json`, which logs one `doctor-finding`
line per finding to syslog like any other run of `doctor`. A router with a
slow flash and a small CPU can take several seconds to start Perl for each
command; the page waits for them.

The page's access rule (`luci-app-ctrl-exec`) grants read access to exactly
three methods of one backend; give it to a LuCI user only as you would give
that user the right to read the agent's configuration. The methods are in
*luci-app-ctrl-exec* in REFERENCE.md. Changing anything from the page (pairing,
the firewall rule, starting and stopping the services, editing configuration
files) is not part of this release.

### Source tarball (install.sh)

Works on Debian/Ubuntu, Alpine, and OpenWrt. Run as root; a role must be
specified:

```bash
sudo ./install.sh --agent        # on each remote host
sudo ./install.sh --dispatcher   # on the dispatcher host
sudo ./install.sh --api          # on the dispatcher host, after --dispatcher
sudo ./install.sh --uninstall    # remove files (preserves config and certs)
sudo ./install.sh --run-tests    # run test suite from source directory
```

Each release tarball comes with a `.sha256` file that names the bare tarball
file, so download both into one folder and check it there:

```bash
sha256sum -c ctrl-exec-<version>.tar.gz.sha256
```

On OpenWrt, `--agent` adds the 7443 firewall rule disabled; see *The 7443
firewall rule on OpenWrt* above to limit it to the management network(s) and
enable it.

`--run-tests` may be combined with a role flag to run tests after installation,
or used alone to test without installing. The installer checks all dependencies
before making any changes and prints the exact package command if any are
missing. (Unlike the packages, the dispatcher's API server is a separate
`--api` role here.)

### Installed paths

The tarball installs the binaries and library under `/usr/local`; the packages
install them under `/usr` (`/usr/bin`, `/usr/share/perl5/Exec`, examples in
`/usr/share/ctrl-exec/examples`; the OpenWrt package's library is
`/usr/lib/ctrl-exec`). The config, state, and group paths are identical (on
OpenWrt, `/var/lib/ctrl-exec-agent` is the package's link to
`/etc/ctrl-exec-agent/state`).

```
/usr/local/bin/{ctrl-exec-dispatcher, ced, ctrl-exec-agent, ctrl-exec-api}
                                   the CLIs (packages: /usr/bin)
/usr/share/bash-completion/completions/{ctrl-exec-dispatcher, ced, ctrl-exec-agent, cea, ctrl-exec-api}
                                   bash completion (or /etc/bash_completion.d if that is
                                   the system's directory; skipped if neither exists)
/usr/local/sbin/ctrl-exec-executor the privileged executor, agent hosts (packages: /usr/sbin)
/usr/local/lib/ctrl-exec/          Perl library (packages: /usr/share/perl5/Exec)
/etc/ctrl-exec-dispatcher/         dispatcher config, CA material, auth hook
/etc/ctrl-exec-agent/              agent config and certs
/etc/ctrl-exec-agent/{scripts.d,profiles.d}/
                                   one file per application, optional (packages create them empty)
/opt/ctrl-exec-scripts/            managed scripts on agent hosts
/usr/lib/ctrl-exec/ctrl-exec-self-upgrade
                                   self-upgrade, agent .deb (not enabled by default;
                                   upgrades a dispatcher host too)
/var/lib/ctrl-exec-upgrade/        its directory (root 0700), agent .deb only
/var/lib/ctrl-exec/pairing/        pending pairing requests
/var/lib/ctrl-exec/agents/         agent registry
/var/lib/ctrl-exec/locks/          concurrency lock files (transient)
ctrl-exec-agent.service            systemd units (tarball: /etc/systemd/system;
ctrl-exec-executor.service         packages: /usr/lib/systemd/system)
ctrl-exec-api.service
```

Tab completion for the modes and options of `ced`, `cea` and `ctrl-exec-api` is
installed with them (it needs the `bash-completion` package; open a new shell to
pick it up). `ced ping`, `unpair`, `edit-agent` and `run` also complete the
registered agent names, and `run` the script names in a local
`/etc/ctrl-exec-agent/scripts.conf`, when those files are readable by you;
otherwise only the modes and options are offered.

The tarball installer stamps the release version from the `VERSION` file into
the binaries at install time (the source files carry the sentinel `UNINSTALLED`
until then); `ced --version` then reports the installed release. Packages carry
their version in the `.deb` itself.

### Upgrading: the dispatcher config directory

Before 0.13 the dispatcher's config directory was `/etc/ctrl-exec`. From 0.13
it is `/etc/ctrl-exec-dispatcher`. Upgrading needs no manual step.

Which directory holds the real config is decided by its content: `ctrl-exec.conf`
and the CA key `ca.key`. The packages and the container image seed
`/etc/ctrl-exec-dispatcher` with an example config and no CA.

- **The packages and `install.sh` move a real `/etc/ctrl-exec`** when
  `/etc/ctrl-exec-dispatcher` is absent or only the seeded example: one rename
  (a seeded directory is kept as `/etc/ctrl-exec-dispatcher.seeded`), the paths
  inside `ctrl-exec.conf` pointed at the new directory (the old file kept as
  `ctrl-exec.conf.pre-0.13`), `/etc/ctrl-exec` left as a symlink to the new
  directory, and `ACTION=config-migrated` logged. An old directory with
  `ctrl-exec.conf` but no `ca.key` (a CA kept elsewhere through `ca =`, or a
  dispatcher not yet initialised) is moved the same way when
  `/etc/ctrl-exec-dispatcher` does not exist. If the move fails, nothing is
  changed.
- **Where it is not moved** - `/etc/ctrl-exec` is a mount point (a container
  volume, a network mount), or the host has not been through the package
  upgrade - `ced` and `ctrl-exec-api` use it in place, paths unchanged, and log
  `ACTION=config-dir RESULT=in-place` (`MOUNT=1` for a mount point). It can be
  moved or remounted at `/etc/ctrl-exec-dispatcher` at leisure.
- **A fresh or already migrated host** (no `/etc/ctrl-exec`, or the symlink)
  sees no change.

Anything else with a real `/etc/ctrl-exec` is refused, never guessed: both
directories holding a CA, an old directory with no CA beside an existing
`/etc/ctrl-exec-dispatcher`, or `/etc/ctrl-exec` a
symlink to somewhere other than the new directory. `ced` and `ctrl-exec-api`
then exit 78, print both paths on stderr and log
`ACTION=config-dir RESULT=refused`. To fix it: stop `ctrl-exec-api`, keep the
directory whose CA your agents trust, merge what you need from the other into
`/etc/ctrl-exec-dispatcher`, remove `/etc/ctrl-exec` (or replace it with a
symlink to the new directory), and make the paths inside
`/etc/ctrl-exec-dispatcher/ctrl-exec.conf` (`cert`, `key`, `ca`, `auth_hook`,
...) begin `/etc/ctrl-exec-dispatcher/`. See `DOCKER.md` for containers.

### Upgrading an agent through ctrl-exec (Debian)

An agent installed from the `.deb` packages, in executor mode, can be
upgraded with no SSH: `ctrl-exec-self-upgrade` (shipped in `ctrl-exec-agent`
at `/usr/lib/ctrl-exec/ctrl-exec-self-upgrade`) checks the packages and hands
the install to a systemd unit that survives the executor and agent restarts,
checks the host afterwards and rolls back when a check fails. REFERENCE.md
describes its calls, checks and exit codes; SECURITY.md what enabling it
grants. OpenWrt routers: *Upgrading the agent through ctrl-exec (OpenWrt)*
above. Dispatcher hosts: *A dispatcher host* below.

It is not enabled by the package. On each host that should allow it, add
once, by hand (both files are read-only to every action) - the release that
first ships the script is installed the usual way, so this is done then:

```ini
# /etc/ctrl-exec-agent/scripts.conf (one line; dispatchers= names the
# dispatcher(s) allowed to upgrade this host)
ctrl-exec-self-upgrade = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade dispatchers=d1

# /etc/ctrl-exec-agent/agent.conf
[profile self-upgrade]
run_as   = root
writable = /var/lib/ctrl-exec-upgrade
```

The profile keeps no capabilities: the script reads the archive, writes its
own directory and asks systemd to start the unit. The packages are delivered
by the file transfer plugin's receiver (`agent-file-receive`), which must be
able to write `/var/lib/ctrl-exec-upgrade/incoming` (root-owned, 0700): give
its profile `run_as = root` and that directory in its `writable` list. Also
limit both scripts in the dispatcher's auth hook (an upgrade token).

The upgrade directory, created empty by the package (root:root 0700):

`/var/lib/ctrl-exec-upgrade/incoming/`
: Where the archive arrives.

`/var/lib/ctrl-exec-upgrade/kept/`
: The packages of the installed version: the rollback set.

`/var/lib/ctrl-exec-upgrade/runs/<id>/`
: One upgrade: `status`, `log`, `plan`, the snapshot `before`, the
  `stage2` code the unit runs, and the target packages of a failed run.

An upgrade from the dispatcher host, with the release's packages and their
`.sha256` files in the current directory (here 0.14.16 to 0.14.17; the
installed version's packages go in too the first time, as the rollback set -
later upgrades roll back to the kept set):

```bash
tar -czf upgrade.tar.gz ctrl-exec-common_0.14.17_all.deb ctrl-exec-agent_0.14.17_amd64.deb \
    ctrl-exec-common_0.14.16_all.deb ctrl-exec-agent_0.14.16_amd64.deb
sha=$(cat ctrl-exec-common_0.14.17_all.deb.sha256 ctrl-exec-agent_0.14.17_amd64.deb.sha256 \
      ctrl-exec-common_0.14.16_all.deb.sha256 ctrl-exec-agent_0.14.16_amd64.deb.sha256 \
      | cut -d' ' -f1 | paste -sd,)
ce-push-blob --host agent-01 --file upgrade.tar.gz --port 7450 \
    --output /var/lib/ctrl-exec-upgrade/incoming/upgrade.tar.gz
ced run agent-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha" --preview
ced run agent-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha"
# id=3f9c0a6e2b71d845 ...; the agent restarts within a minute
ced run agent-01 ctrl-exec-self-upgrade -- status 3f9c0a6e2b71d845
ced ping agent-01
```

`status` fails to connect while the agent restarts; call it again until it
reads `state=done` (or `rolled-back`, with the reason). A host with
`state=rollback-failed` needs the console: the status lists the commands.

#### A dispatcher host

A host with `ctrl-exec-dispatcher` installed as well (`ctrl-exec-common`,
`ctrl-exec-dispatcher`, `ctrl-exec-agent`) is upgraded through its own agent
the same way; the three packages are one bundle at one version, and the
script refuses a bundle without the dispatcher package. Enable it on that
host's agent as above (the `scripts.conf` line and the `[profile
self-upgrade]` in `/etc/ctrl-exec-agent/`; the dispatcher's own configuration
in `/etc/ctrl-exec-dispatcher/` is not touched), and pair the host's agent
with a second dispatcher or use the host's own `ced`. Which to drive it from:

- **Another dispatcher paired with the host's agent** (preferred): the control
  path survives if the dispatcher package is what fails.
- **The host's own `ced` or API** (the host's agent paired with its own
  dispatcher): works, since the call returns before the install begins; during
  the install the API restarts and the call's connection, if it came through
  the API, is cut - read the result with `status` afterwards.

The bundle, with the release's three packages and their `.sha256` files
(the installed version's three go in too the first time, as the rollback set):

```bash
tar -czf upgrade.tar.gz \
    ctrl-exec-common_0.14.20_all.deb ctrl-exec-agent_0.14.20_amd64.deb ctrl-exec-dispatcher_0.14.20_all.deb \
    ctrl-exec-common_0.14.19_all.deb ctrl-exec-agent_0.14.19_amd64.deb ctrl-exec-dispatcher_0.14.19_all.deb
sha=$(cat ctrl-exec-*_0.14.20_*.deb.sha256 ctrl-exec-*_0.14.19_*.deb.sha256 | cut -d' ' -f1 | paste -sd,)
ce-push-blob --host dispatcher-01 --file upgrade.tar.gz --port 7450 \
    --output /var/lib/ctrl-exec-upgrade/incoming/upgrade.tar.gz
ced run dispatcher-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha" --preview
ced run dispatcher-01 ctrl-exec-self-upgrade -- upgrade --file upgrade.tar.gz --sha256 "$sha"
ced run dispatcher-01 ctrl-exec-self-upgrade -- status 3f9c0a6e2b71d845
```

What it does to the dispatcher: `ctrl-exec-api` restarts (API calls in
progress are cut; an asynchronous run's result stays on its agent and in
`/var/lib/ctrl-exec/runs`); a maintenance run in progress
(`ctrl-exec-maintenance.service`) is waited for, up to 120 seconds, before the
install starts (`state=waiting`; past that the run ends `failed` with
`refused=maintenance-active` and nothing installed - repeat it later); runs
held by the host's own executor are refused as for any agent. Afterwards the
dispatcher certificate, `ca.crt` and the number of registered agents must be
unchanged, `ctrl-exec-dispatcher --version` must report the new version and
`ctrl-exec-api` must be active again, or the three packages are rolled back
(REFERENCE.md, *On a dispatcher host*). The caller's own proof is the next
call: `ced ping dispatcher-01` shows the version.

### ctrl-exec group

Both methods create a `ctrl-exec` system group. Add yourself to it to run the
**read-only** dispatcher commands without sudo:

```bash
sudo usermod -aG ctrl-exec $USER
# Log out and back in (or run `newgrp ctrl-exec`) for the group to take effect
```

The group grants read access to the registry and run records, so monitoring
commands - `list-agents`, `status`, `list-locks`, `list-requests`,
`serial-status` - work without sudo. Commands that **contact agents** (`run`,
`ping`, `maintain`) use the dispatcher's private key (`0600 root`), and commands
that **manage the CA or certificates** (`setup-ca`, `setup-ctrl-exec`,
`pairing-mode`, `approve`/`deny`, `rotate-cert`) use the CA key (`0600 root`);
both classes require `sudo`. This keeps the dispatcher's and CA's private keys
readable only by root, not by every operator in the group.

A group member can still `run` and `ping` without sudo through the API: with
`ctrl-exec-api` running and `api_socket` set (see *API unix socket* below), `ced`
sends those two commands to the API over the socket by itself when it cannot
read the key, and the auth hook decides what the user may do (`docs/API.md` has
an example hook that allows one uid a set of scripts on named hosts).


## Running the Tests

Run from the project root before or after installing:

```bash
prove -Ilib t/
```

Or via the installer:

```bash
sudo ./install.sh --agent --run-tests
```

`t/lock.t` requires `t/lock-holder.pl` to be present alongside it.
`t/auth.t` and `t/pairing-ctrl-exec.t` require `libjson-perl` / `perl-json`
and are skipped automatically if not available.

The OpenWrt packages are checked in the OpenWrt images (docker, network for
the feeds): `openwrt/test-ipk.sh dist/ctrl-exec-agent_<version>_x86_64.ipk`
(24.10) and `openwrt/test-apk.sh dist/ctrl-exec-agent_<version>_x86_64.apk`
(25.12; it also builds the next version to test the upgrade). Each takes the
LuCI page's package as an optional second argument
(`openwrt/test-ipk.sh <agent .ipk> luci-app-ctrl-exec_<version>_all.ipk`), which
is then installed beside the agent and checked, with its backend called
directly and through `rpcd` and ubus, and removed again.


## Initial Setup

### 1. dispatcher host - CA and certificates

Initialise the CA (once only - do not repeat on an existing installation):

```bash
sudo ced setup-ca
```

Generate the dispatcher's own certificate:

```bash
sudo ced setup-ctrl-exec
```

Both commands write to `/etc/ctrl-exec-dispatcher/`. The CA private key (`ca.key`) is
set 0600 and must not leave this host. Back it up to encrypted offline storage.

### 2. Configure the dispatcher

Edit `/etc/ctrl-exec-dispatcher/ctrl-exec.conf`:

```ini
port      = 7443
cert      = /etc/ctrl-exec-dispatcher/dispatcher.crt
key       = /etc/ctrl-exec-dispatcher/dispatcher.key
ca        = /etc/ctrl-exec-dispatcher/ca.crt

# Cert lifetime for new and renewed agent certs (days)
cert_days = 365
```

`auth_hook` is not set in the shipped `ctrl-exec.conf` (it is commented out),
so a fresh install fails closed: the API refuses every request
(`api_auth_default = deny`) until you configure authorisation. CLI use (`ced`)
needs no hook: it runs as root (`sudo ced ...`), because `dispatcher.key` is
readable only by root and the `ctrl-exec` service user, by design. Members of
the `ctrl-exec` group can read state but not the key; operators use the API. The install
seeds `/etc/ctrl-exec-dispatcher/auth-hook` as a starting point, but that file
authorises everything (`exit 0`) and is inactive until named. To use the API,
write a hook with real rules (see *Auth Hook* below), then add

```ini
auth_hook = /etc/ctrl-exec-dispatcher/auth-hook
```

to `ctrl-exec.conf` and restart `ctrl-exec-api`. On an isolated network you
may instead set `api_auth_default = allow`. An existing `ctrl-exec.conf` is
never overwritten on upgrade, so a host that already names the hook keeps it;
check it (see *Auth Hook*).

### 3. Agent host - configure before pairing

Edit `/etc/ctrl-exec-agent/agent.conf`:

```ini
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

# Restrict scripts to approved directories (recommended)
script_dirs = /opt/ctrl-exec-scripts

# Optional: agent-side auth hook for independent token validation
# auth_hook = /etc/ctrl-exec-agent/auth-hook

# Optional tags - reported in discovery responses
[tags]
env  = prod
role = db
site = london
```

Edit the allowlist `/etc/ctrl-exec-agent/scripts.conf`:

```ini
# name = /absolute/path/to/script
backup-mysql  = /opt/ctrl-exec-scripts/backup-mysql.sh
check-disk    = /opt/ctrl-exec-scripts/check-disk.sh
```

Place scripts in the managed directory, owned by root:

```bash
sudo install -o root -g root -m 755 your-script.sh /opt/ctrl-exec-scripts/
```

The executor runs the script as its profile's `run_as` user, so that user must
be able to reach, read and execute it. A script with no `profile=` uses
`[profile default]`, which the packaged `agent.conf` sets to `run_as = nobody`.
`nobody` cannot read a mode 750 `root:ctrl-exec-agent` file, so install scripts
755 `root:root` as above; the installer creates `/opt/ctrl-exec-scripts` as 755
`root:root` for the same reason (an upgrade opens a directory left at the old
750 `root:ctrl-exec-agent`). To restrict a script to one service, give it a
profile whose `run_as` user is in a group that owns it (a script `root:prosody`
mode 750 works with `run_as = prosody`; see the run_as note in `agent.conf`).
A run_as user that cannot execute the script gets `'<path>' is not executable by the profile's
run_as user`.

A profile with `run_as = root` and no `caps` line runs as root with **no
capabilities**, so it cannot, for example, enter another user's `0700` home
directory; give it the `caps` it needs (`caps = CAP_DAC_READ_SEARCH`). A profile
may list at most 32 caps; more is a configuration error and the agent does not
start. See REFERENCE.md, "Configuration directories", for both.

Scripts should be owned by root and not writable by group or other, and so
should every directory above them (`/opt` and `/opt/ctrl-exec-scripts` are, as
installed). The agent checks this. By default (`script_ownership = warn` in
`agent.conf`) a script that breaks it still runs, and the reason is logged and
shown by `sudo ctrl-exec-agent self-check` next to the script (`[warning:
'<path>' is group-writable]`). With `script_ownership = strict` such an entry
is skipped with the reason (`script not permitted: '<path>' is group-writable`,
`... is owned by uid 1000, not root`) and the executor refuses it at run time;
set `strict` once self-check shows no warnings. It applies whatever the
script's profile. `install`
sets owner, group and mode in one step and does not depend on your umask; see
SECURITY.md, "Script ownership", and TROUBLESHOOTING.md, "script not permitted".

An application that shares the host can add its own scripts and profiles
without editing `scripts.conf` or `agent.conf`: put them in a file of its own,
for example `/etc/ctrl-exec-agent/scripts.d/myapp.conf` (script entries, the
`scripts.conf` syntax) and `/etc/ctrl-exec-agent/profiles.d/myapp.conf`
(`[profile NAME]` sections), and remove the file to take them away. A name
defined in two files is refused; see REFERENCE.md, "Configuration directories".

### 4. Pairing

On the dispatcher host, start pairing mode:

```bash
sudo ced pairing-mode
```

This blocks until interrupted. When run in a terminal it is interactive -
incoming requests are displayed immediately and you are prompted to approve
or deny.

It listens on every address, port 7444. If that port is taken (a container
dispatcher publishing it on this host, say), the error names the cause; pair on
another address or port with `sudo ced pairing-mode --bind <address> --port <n>`,
and give the agent the same with `--dispatcher <address> --port <n>`.

On the agent host:

```bash
sudo ctrl-exec-agent request-pairing --dispatcher <dispatcher-host>
```

The agent connects and waits. A prompt appears in the pairing mode terminal:

```
Pairing request from agent-host-01 (192.0.2.10) - ID: 00c9845e0001
  Code:     482917 (v2)   (verify this matches the agent display)
  Received: 2026-03-05T18:38:09Z
Accept, Deny, or Skip? [a/d/s]:
```

Check the code matches the one the agent printed. Type `a` to approve. The agent stores its cert and exits. Press Ctrl-C to
stop pairing mode.

If multiple requests arrive simultaneously they are numbered:

```
1. agent-host-01 (192.0.2.10) - ID: 00c9845e0001 - 2026-03-05T18:38:09Z
2. prod-db-01  (192.0.2.12) - ID: 1a4f2e330001 - 2026-03-05T18:38:22Z
Command (a1/d1/a2/d2/list/quit):
```

Use `a1`, `d2` etc. to act individually, `list` to redisplay, `quit` to exit.

For non-interactive use (scripted or from a service), use separate commands
from another terminal while pairing mode runs:

```bash
ced list-requests
ced list-requests --json
ced approve <reqid>
ced deny <reqid>
```

`list-requests --json` prints every pending request as one JSON document (the
fields are in REFERENCE.md, *list-requests*). The address shown for a request
is the one it came from; behind NAT or a router (a dispatcher in a container,
an agent on a private network) that is the router's address, not the agent's.
`approve` says so after approving and shows how to register the agent's own
address: `ced edit-agent <name> --lookup-by ip --ip <agent-address>`.

To approve a machine you know in advance, with no person present, give
`approve` what you expect and it approves only if the request matches:

```bash
ced approve <reqid> --expect-name lab-1.example.com --expect-ip 192.0.2.10 --expect-code 482917
ced approve --expect-name lab-1.example.com --expect-ip 192.0.2.10 --expect-code 482917
```

Each `--expect-*` is optional. On any mismatch nothing is approved, each field
that differed is printed (expected and seen), and the exit status is 4 (0 when
approved; other failures use other statuses). Without a request ID,
`--expect-name` picks the one pending request with that name; none or several
is refused. See REFERENCE.md, *approve*.

An unattended machine can read its own pairing code while it waits, in
`/var/lib/ctrl-exec-agent/pairing-request`, and can be told to wait for the
dispatcher to open pairing mode instead of failing:

```bash
sudo ctrl-exec-agent request-pairing --dispatcher <dispatcher-host> --wait 300
```

`--wait <seconds>` tries again every 5 seconds while pairing mode is closed or
the dispatcher cannot be reached, and fails as usual, naming the last reason,
when the time is up. See REFERENCE.md, *request-pairing*.

A script that approves a project's machines from a list of the name, address
and code each is expected to show is in `etc/tenant-approve.example` (installed
under `/usr/share/ctrl-exec/examples/` by the Debian dispatcher package).
There is no pairing hook: it runs `list-requests --json` and
`approve --expect-*` and uses no network beyond the dispatcher's own.

Confirm the agent is registered:

```bash
ced list-agents
```

### 5. Start the agent

On systemd platforms:

```bash
sudo systemctl enable ctrl-exec-agent
sudo systemctl start ctrl-exec-agent
sudo systemctl status ctrl-exec-agent
```

The shipped `agent.conf` sets `executor_socket`, so every run goes through the
privileged executor and fails with `ctrl-exec-executor is not available` while
the executor is not running. The Debian agent package enables and starts
`ctrl-exec-executor.service` when it is installed (it needs no pairing), and the
agent unit starts after it. Check that it is up:

```bash
sudo systemctl is-enabled ctrl-exec-executor
sudo systemctl is-active ctrl-exec-executor
```

On any other systemd install (the tarball's `install.sh --agent`), or if you
disabled the executor, enable it first, before or together with the agent:

```bash
sudo systemctl enable --now ctrl-exec-executor
```

An upgrade leaves the executor as you left it: a unit you disabled stays
disabled. To run without it, comment out `executor_socket` in `agent.conf` (see
the comment there for what that costs).

On Alpine or without systemd:

```bash
ctrl-exec-agent serve
```

### 6. Verify from the dispatcher

On the agent host, confirm the agent is listening and enforcing policy
correctly with a loopback test:

```bash
sudo ctrl-exec-agent self-ping
```

`self-ping` connects to `127.0.0.1:7443`, completes the mTLS handshake,
and sends a ping. The agent responds with 403 serial mismatch — the
correct behaviour, since the agent's own cert is not a dispatcher cert.
A successful `self-ping` confirms the port is listening, TLS is working,
and the agent is enforcing serial policy.

Then verify from the dispatcher host (`ping` contacts the agent over mTLS using
the dispatcher's root-owned key, so it runs with `sudo`):

```bash
sudo ced ping <agent-hostname>
```

Expected output:

```
HOST             STATUS    RTT    CERT EXPIRY                   VERSION
-----------------------------------------------------------------------
agent-hostname   ok        45ms   Jun  7 16:28:00 2027 GMT      0.1
```

### 7. Start the API server (optional)

On systemd platforms:

```bash
sudo systemctl enable ctrl-exec-api
sudo systemctl start ctrl-exec-api
```

On Alpine or without systemd:

```bash
ctrl-exec-api
```

Verify:

```bash
curl -s http://localhost:7445/health | python3 -m json.tool
```

### Next steps: the plugins

Companion plugins save scripting around `ced`: `ctrl-exec-cli`, a ready client
for the API (socket or TLS, JSON output, `wait`, timeouts); `ce-push-blob` and
`ce-collect-blob` for file transfer; auth hooks for common identity systems;
and agent scripts such as `nagios-check`, `log-review`, `config-deploy` and
`openwrt`. They come from the ctrl-exec-plugins repository, its releases, and
the Debian and OpenWrt plugin packages. Prefer a plugin, or a request for
one, to working around `ced`. See PLUGINS.md.


## Network Topology and NAT

ctrl-exec opens connections in two directions, on two ports:

- **Pairing (once per agent):** the *agent* connects out to the dispatcher's
  pairing port (default 7444).
- **Dispatch and renewal (ongoing):** the *dispatcher* connects out to each
  agent's operational port (default 7443), for every `run`, `ping`, and
  automatic certificate renewal.

So the reachability requirement is asymmetric:

- the agent only needs to reach the dispatcher's pairing port **once**, at
  pairing time;
- the dispatcher must reach every agent's operational port **continuously**.

Because dispatch is dispatcher-initiated, **each agent must be inbound-reachable
on its operational port from the dispatcher**. A host the dispatcher cannot dial
cannot serve as an agent without a network relay (see *Both sides behind NAT*).

### How the agent's address is recorded

At pairing the agent reports its own source address, and the dispatcher records,
in priority order:

1. `approve --ip <addr>` — an explicit operator override (authoritative);
2. the address the **agent reported** for itself;
3. the source IP of the pairing connection (a last resort — unreliable behind a
   NAT, which rewrites it to the gateway).

`--lookup-by hostname` (the default) ignores the stored IP and resolves the
agent by name at dispatch time instead; `--lookup-by ip` dials the stored IP.
Correct a record after the fact with `ced edit-agent <name> --ip <addr>`.

### Dispatcher behind NAT, agents directly reachable

The common case — for example the dispatcher in a Docker container, agents on
the LAN.

- **Pairing:** publish the dispatcher's pairing port so agents can reach it
  (e.g. Docker `-p 7444:7444` on the host). Agents connect to the host's
  address.
- **Address:** the agent self-reports its real (pre-NAT) address, so it is
  registered correctly. (Recording the *connection* source IP here would store
  the NAT gateway address for every agent — which is what the self-report
  avoids.)
- **Dispatch:** works as long as the dispatcher's network can route to the
  agents. Docker masquerades container egress through the host, so LAN agents
  are reachable with no extra configuration.
- **Action:** usually none. Forward 7444 inbound to the dispatcher. If an
  agent's self-reported address is not the one to use, set it with
  `approve --ip` / `edit-agent --ip`, or use `--lookup-by hostname`.

### Agent behind NAT, dispatcher directly reachable

- **Pairing:** works unchanged — the agent dials out, which the NAT permits.
- **Address:** the agent self-reports its *private* address, which the
  dispatcher cannot reach, so it **must be overridden** with the agent's public
  address, and the agent's NAT must **forward the operational port** to it.
- **Action:**
  - On the agent's router, forward the operational port to the agent
    (`WAN:7443 -> agent:7443`, or a different external port).
  - Approve with the public address:
    `ced approve <reqid> --ip <public-ip>` — add
    `--agent-port <external-port>` if the forwarded external port is not 7443.
  - Or point a public DNS name at the agent's NAT and approve with
    `--lookup-by hostname`.

### Both sides behind NAT

Combine the two: the dispatcher's pairing port must be forwarded (for pairing)
and each agent's operational port must be forwarded (for dispatch). Register
each agent's public address with `approve --ip` (plus `--agent-port` if the
external port is remapped), or a public hostname with `--lookup-by hostname`.

If an agent sits behind a NAT you cannot configure for inbound forwarding (for
example carrier-grade NAT), the dispatcher cannot reach it. The clean solution
is to put the hosts on a routable overlay network — a WireGuard or VPN mesh, or
an SSH reverse tunnel that exposes the agent's port into the dispatcher's
network — and then pair and dispatch over the overlay addresses, where NAT no
longer applies.

### Reachability summary

| Who is NAT'd        | Forward inbound                         | Register agent IP as            |
|---------------------|-----------------------------------------|---------------------------------|
| Neither             | nothing                                 | agent self-report (automatic)   |
| Dispatcher only     | dispatcher pairing port (7444)          | agent self-report (automatic)   |
| Agent only          | agent operational port (7443)           | agent public IP (`--ip`)        |
| Both                | both of the above                       | agent public IP (`--ip`)        |

In every NAT case `--lookup-by hostname` with a public DNS name is an
alternative to a fixed `--ip`.


## CLI Reference

The examples below omit `sudo` for brevity, but commands that contact agents
(`run`, `ping`, `maintain`) or manage certificates (`setup-*`, `pairing-mode`,
`rotate-cert`, `approve`/`deny`) use root-owned keys and must be run with `sudo`.
The read-only commands (`list-agents`, `status`, `list-locks`) work without sudo
for `ctrl-exec` group members - see *ctrl-exec group* above - and `run` and
`ping` too when `api_socket` is enabled (`ced` then uses the API by itself).

### Run

```bash
# Run a script on one host
ced run host-a backup-mysql

# With arguments (everything after -- is passed to the script)
ced run host-a logger -- -t my-tag "hello from ctrl-exec"

# Multiple hosts in parallel
ced run host-a host-b host-c check-disk

# Custom port on one host
ced run host-a:7450 host-b backup-mysql

# JSON output
ced run host-a backup-mysql --json

# With auth token (preferred: via environment, does not appear in ps)
ENVEXEC_TOKEN=mytoken ced run host-a backup-mysql
ced run host-a backup-mysql --token mytoken --username deploy
```

### Ping

```bash
ced ping host-a
ced ping host-a host-b host-c
ced ping host-a --json
```

### Agent management

```bash
ced list-agents                  # all paired agents with cert expiry
ced list-requests                # pending pairing requests
ced approve <reqid>              # approve a pairing request
ced deny <reqid>                 # deny a pairing request
ced unpair <hostname>            # remove agent from registry
```

`unpair` removes the registry entry. The agent cert remains valid until its
natural expiry - decommission the host promptly.


## API Reference

The API server listens on port 7445. All bodies are JSON with
`Content-Type: application/json`.

### Endpoints

`GET /health`
: Liveness check. No auth. Returns `{ "ok": true, "version": "0.12.1" }`.

`POST /ping`
: Body: `{ "hosts": [...], "username": "...", "token": "..." }`.
  Returns `{ "ok": true, "results": [...] }`.

`POST /run`
: Body: `{ "hosts": [...], "script": "...", "args": [...], "username": "...", "token": "..." }`.
  Returns `{ "ok": true, "results": [...] }`.

`GET /discovery` or `POST /discovery`
: Optional body: `{ "hosts": [...] }`. If hosts omitted, queries all registered
  agents. Returns `{ "ok": true, "hosts": { hostname: { scripts, tags, ... } } }`.

### HTTP status codes

```
200   Success
400   Bad request
403   Auth denied
404   Unknown endpoint, or unknown agent (host is not a registered agent)
409   Lock conflict (script already running on host)
500   Server error
```

### Examples

```bash
# Ping
curl -s -X POST http://localhost:7445/ping \
  -H 'Content-Type: application/json' \
  -d '{"hosts":["agent-host-01"]}' | python3 -m json.tool

# Run
curl -s -X POST http://localhost:7445/run \
  -H 'Content-Type: application/json' \
  -d '{"hosts":["agent-host-01"],"script":"backup-mysql","args":["--db","myapp"]}' \
  | python3 -m json.tool

# Discovery
curl -s http://localhost:7445/discovery | python3 -m json.tool
```

### API unix socket

For callers on the dispatcher host, add to
`/etc/ctrl-exec-dispatcher/ctrl-exec.conf`:

```ini
api_socket = /run/ctrl-exec-api/api.sock
# Default: the API's own group.
# api_socket_group = ctrl-exec
# Socket only; leave unset to keep TCP as well.
# api_port = off
```

Restart the API service. The socket is mode 0660: the API's user and members of
`api_socket_group` may call it. Callers use `ctrl-exec-cli --socket
/run/ctrl-exec-api/api.sock` or `curl --unix-socket /run/ctrl-exec-api/api.sock
http://localhost/health`. The auth hook applies as for TCP callers.

### API TLS

For callers on other hosts, give the TCP listener a certificate and key. Use a
certificate whose subject alternative name is the host name clients connect to,
from a CA the clients trust (a public CA or your organisation's). The
dispatcher's own `dispatcher.crt` is not suitable: it names no host, so
clients that verify (as they should) reject it; and do not sign API
certificates with the ctrl-exec CA, which agents trust for dispatcher
identities. Add to `/etc/ctrl-exec-dispatcher/ctrl-exec.conf`:

```ini
api_tls_cert = /etc/ctrl-exec-dispatcher/api.crt
api_tls_key  = /etc/ctrl-exec-dispatcher/api.key
```

The key must be readable by the `ctrl-exec` user (`chown ctrl-exec api.key;
chmod 600 api.key`). Restart the API service; it refuses to start (exit 78)
if only one of the two is set or either cannot be read. Clients verify with
`ctrl-exec-cli --ca FILE` or `curl --cacert FILE`. Send confidential run input
only over the socket or TLS.


## Auth Hook

The auth hook is called before every `run` and `ping` from both CLI and API.
It is the sole policy engine - ctrl-exec has no built-in ACLs.

The hook receives request context as environment variables and as a JSON object
on stdin. Tokens and usernames are forwarded through to agent hooks and to
scripts via JSON stdin, enabling token validation at every stage of an
execution pipeline.

### Environment variables

```
ENVEXEC_ACTION      run | ping
ENVEXEC_SCRIPT      script name (empty for ping)
ENVEXEC_HOSTS       comma-separated host list
ENVEXEC_ARGS        space-joined args (ambiguous if args contain spaces)
ENVEXEC_ARGS_JSON   args as a JSON array string (use this for arg inspection)
ENVEXEC_USERNAME    username from request (may be empty)
ENVEXEC_TOKEN       token from request (may be empty)
ENVEXEC_SOURCE_IP   127.0.0.1 for CLI, caller IP for API (the proxy's address behind a reverse proxy - not client identity), unix:<path> for the API's unix socket
ENVEXEC_PEER_UID    uid of an API caller on the unix socket (empty otherwise)
ENVEXEC_CALLER      cli (ced connecting directly) | api (a request the API serves)
ENVEXEC_LISTENER    unix | tcp | tls for an api caller (empty for cli)
ENVEXEC_TIMESTAMP   ISO 8601 UTC timestamp
```

### Exit codes

```
0   authorised
1   denied - generic
2   denied - bad credentials
3   denied - insufficient privilege
```

Use syslog for audit logging. The hook's stdout is read for one thing only,
the caller's name; anything else on it, and all of stderr, is discarded.

### Naming the caller

On an allow (exit 0), the hook may name the authenticated caller with one line
on its stdout:

```
caller=alice
```

The name is 1-64 characters of `A-Z a-z 0-9 . _ @ -`. The dispatcher sends it
to each agent with the run, and the script gets it as `ENVEXEC_CALLER_NAME`
(see REFERENCE.md, "The caller's name"). It is set only from this line: no
request field, header, argument or input sets it. An invalid name, or more
than one `caller=` line, is dropped with a WARNING (`ACTION=auth-caller-name`)
and the call is still allowed, without a name. Without the line there is no
name, as before. Only the first 4 KiB of stdout are read, and on a deny none
of it is.

```bash
#!/bin/bash
case "$ENVEXEC_TOKEN" in
    "$ALICE_TOKEN") echo caller=alice; exit 0 ;;
    *) exit 2 ;;
esac
```

The shipped `ctrl-exec.conf` does not enable a hook, and the seeded
`auth-hook` example allows everything, so edit it before naming it in
`auth_hook`. Upgrading from an earlier release leaves an existing
`ctrl-exec.conf` alone: if yours names the seeded hook and you never changed
it, it still authorises every API request - replace it with real rules.

### Examples

Static token check:

```bash
#!/bin/bash
[[ "$ENVEXEC_TOKEN" == "mysecrettoken" ]] || exit 2
exit 0
```

Per-token script restriction:

```bash
#!/bin/bash
case "$ENVEXEC_TOKEN" in
    backup-token)
        [[ "$ENVEXEC_SCRIPT" == backup-* ]] || exit 3
        exit 0 ;;
    ops-token)
        exit 0 ;;
    *)
        exit 2 ;;
esac
```

Argument count check using `ENVEXEC_ARGS_JSON`:

```bash
#!/bin/bash
ARG_COUNT=$(echo "$ENVEXEC_ARGS_JSON" \
    | python3 -c "import sys,json; print(len(json.load(sys.stdin)))")
[[ "$ARG_COUNT" -le 2 ]] || exit 3
exit 0
```

### Agent-side auth hook

Agents can also run an auth hook, configured via `auth_hook` in `agent.conf`.
This runs after allowlist validation and receives the same context including
token and username forwarded from the dispatcher. Useful for independent token
validation in zero-trust or multi-dispatcher deployments.


## Configuration Reference

### `/etc/ctrl-exec-dispatcher/ctrl-exec.conf`

```ini
# Comments go on their own line: the loader keeps anything after '='
# (including '# ...') as part of the value.

# mTLS port agents connect to
port      = 7443
cert      = /etc/ctrl-exec-dispatcher/dispatcher.crt
key       = /etc/ctrl-exec-dispatcher/dispatcher.key
ca        = /etc/ctrl-exec-dispatcher/ca.crt
# Optional
auth_hook = /etc/ctrl-exec-dispatcher/auth-hook
# API TCP port (off = socket only)
api_port  = 7445
# Optional unix socket, mode 0660
api_socket = /run/ctrl-exec-api/api.sock
# Optional pair, enables TLS on the API
api_tls_cert = /etc/ctrl-exec-dispatcher/api.crt
api_tls_key  = /etc/ctrl-exec-dispatcher/api.key
# Lifetime for new/renewed agent certs
cert_days = 365
```

### `/etc/ctrl-exec-agent/agent.conf`

```ini
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

# Colon-separated list of approved script directories (optional)
script_dirs = /opt/ctrl-exec-scripts

# Agent-side auth hook executable (optional)
# auth_hook = /etc/ctrl-exec-agent/auth-hook

# Pairing port (default: 7444)
# pairing_port = 7444

# Restrict connections to known dispatcher IPs (optional)
# allowed_ips = 192.168.1.10, 10.0.0.0/8

# Rate limiting (defaults shown - omit to use defaults)
# rate_limit_volume = 10/60/300
# rate_limit_probe  = 3/600/3600
# rate_limit_disable = 1   # disable for testing only

[tags]
env  = prod
role = db
site = london
```

### `/etc/ctrl-exec-agent/scripts.conf`

```ini
# name = /absolute/path/to/script
backup-mysql  = /opt/ctrl-exec-scripts/backup-mysql.sh
check-disk    = /opt/ctrl-exec-scripts/check-disk.sh
```


## Adding Scripts to an Agent

```bash
# root-owned, not group- or other-writable (checked), readable and
# executable by the profile's run_as user (default profile: nobody)
sudo install -o root -g root -m 755 check-disk.sh /opt/ctrl-exec-scripts/

echo "check-disk = /opt/ctrl-exec-scripts/check-disk.sh" \
    | sudo tee -a /etc/ctrl-exec-agent/scripts.conf

# Reload without restart
sudo systemctl kill --signal=HUP ctrl-exec-agent
```

Scripts receive positional arguments as passed. They should exit 0 on success,
non-zero on failure. stdout and stderr are both captured and returned.

Full request context (script name, args, reqid, peer IP, username, token,
timestamp) is also piped to the script as a JSON object on stdin. Scripts that
do not need it can redirect stdin: add `exec 0</dev/null` at the top of the
script.

### Script permissions and privilege

The agent process runs as root by default. Scripts that should not run as root
can drop privileges explicitly:

```bash
#!/bin/bash
exec sudo -u appuser /usr/local/bin/my-script.sh "$@"
```

Add a targeted sudoers rule:

```
ctrl-exec-agent ALL=(appuser) NOPASSWD: /usr/local/bin/my-script.sh
```

This hands privilege management to `sudo`, which has exactly that job.


## Automatic Cert Renewal

Renewal is hands-free and runs on a trickle: the dispatcher's
`ctrl-exec-maintenance.timer` (every ~4h) pings every agent and, when an agent's
remaining validity drops below half the configured `cert_days`, renews its cert.
With the **default `cert_days = 365`, renewal begins at roughly 182 days
remaining** - so there is months of margin and no fleet-wide expiry cliff.

How a renewed cert is adopted, by stage:

1. The agent generates a CSR from its existing key (key continuity) and the
   dispatcher signs it (CN-pinned to the agent's registered identity).
2. The agent validates the signed cert and writes it to a *staging* file in its
   own writable state dir (`/var/lib/ctrl-exec-agent/agent.crt.staged`). The live
   cert is untouched and still valid - renewal runs well before expiry.
3. The agent's `ctrl-exec-agent-renew.timer` (hourly) notices the staged cert and
   restarts the service, so a staged cert is adopted within an hour; an `ExecStartPre` step (root) promotes it into the live cert path
   before the server starts, and the agent comes up on the renewed cert.

No operator action is needed during normal operation. To see cert age across the
fleet (note the **DAYS LEFT** column):

```bash
ced list-agents
```

Renewal failure is logged at ERR level on the dispatcher (`ACTION=maintain`) and
agent (`ACTION=cert-promote`), and retried on the next maintenance run. A failed
maintenance phase also makes `ced maintain` exit 1, so
`ctrl-exec-maintenance.service` shows as failed in `systemctl --failed` (the
timer still fires on its next interval; there is no restart loop). A cert
that fails repeatedly will eventually expire and require re-pairing (the
dispatcher cannot connect to an agent whose certificate has expired, so it
cannot renew it); `ced maintain` logs `ACTION=cert-expired` for such an agent
and `ACTION=cert-expiring` for one about to. Alert on
those ERR lines so a stalled renewal is visible well before expiry.

To change cert lifetime, update `cert_days` in `ctrl-exec.conf`. Existing certs
are unaffected until their next renewal. `cert_days` is a whole number of days,
so the shortest lifetime is 1 day: renewal starts with 12 hours left, at the
latest 4 hours later (the maintenance interval), and the agent adopts within an
hour after that, leaving at least 7 hours on the old certificate. Every allowed
`cert_days` therefore fits the shipped timers; the dispatcher gives no warning
because none can fail. If you slow either timer (an override of
`ctrl-exec-maintenance.timer` or `ctrl-exec-agent-renew.timer`), keep the two
intervals added together under half of the lifetime.

> **OpenWrt.** procd has no timers and no `ExecStartPre` promote step, so the
> package does it with cron. Its init script promotes any staged cert at start,
> and the package installs one line in `/etc/crontabs/root` (marked
> `# ctrl-exec-agent-adopt`, which is how it is found again) that restarts the
> agent only when a cert is staged (`cert-staged` exits 0 when one is, honouring
> `cert_staging_path`):
>
> ```cron
> 17 * * * * /usr/bin/ctrl-exec-agent cert-staged && /etc/init.d/ctrl-exec-agent restart # ctrl-exec-agent-adopt
> ```
>
> The package installs an hourly entry exactly once (an upgrade does not repeat
> it, and no other crontab line is touched), enables cron at boot and restarts
> it only when the file changed. Removing the package removes that line only.
> `/etc/crontabs` is not part of what sysupgrade keeps: an image that includes
> the package recreates the line at first boot. Staging happens at half-life and
> the dispatcher's maintenance run is every 4 hours, so a staged cert is adopted
> at least 7 hours before even a 1-day cert ends. If you edit the line to run
> less often, keep its interval, plus 4 hours, well inside half of `cert_days`.


## Dispatcher Redundancy

Two ctrl-exec installations can share a CA and manage the same agent fleet
independently. Each dispatcher signs certs and maintains its own registry.
Agents accept connections from any dispatcher that shares the CA.

On the primary dispatcher after `setup-ca` and `setup-ctrl-exec`:

```bash
# Transfer CA material to secondary over a secure channel
sudo scp /etc/ctrl-exec-dispatcher/ca.key root@secondary:/etc/ctrl-exec-dispatcher/ca.key
sudo scp /etc/ctrl-exec-dispatcher/ca.crt root@secondary:/etc/ctrl-exec-dispatcher/ca.crt
```

On the secondary:

```bash
sudo ced setup-ctrl-exec
```

Each dispatcher then pairs with agents independently. Agents must pair with
each dispatcher separately. This is active-active with independent registries -
registry synchronisation is an operational responsibility.


## Reloading and Restarting

An edit to `agent.conf` or `scripts.conf` takes effect at the next request
with no command: the agent notices the changed file and reloads both
(`ACTION=allowlist-reload REASON=changed` in its log). A reload can also be
asked for:

```bash
sudo systemctl kill --signal=HUP ctrl-exec-agent
# or on Alpine/non-systemd: kill -HUP <pid>
```

Either way `agent.conf` and `scripts.conf` are reloaded, including
`allowed_ips`, the rate-limit settings, `max_children`, `script_dirs`,
`auth_hook`, `[profile ...]` blocks and `[tags]`. A broken `agent.conf` leaves
the previous configuration in force (see the agent log). `port`, `cert`, `key`
and `ca` need a restart.

Restart agent (drops in-flight connections):

```bash
sudo systemctl restart ctrl-exec-agent
```

Restart API server:

```bash
sudo systemctl restart ctrl-exec-api
```


## Troubleshooting

This section covers pairing, connectivity and rate limiting. For profiles,
privilege separation, package upgrades and configuration-file pitfalls once an
agent is running, see `TROUBLESHOOTING.md`.

Agent unreachable after pairing
: Check the service is running: `systemctl status ctrl-exec-agent`.
  Check port 7443 is open: `ss -tlnp | grep 7443`.
  Verify cert: `sudo ctrl-exec-agent pairing-status`.
  Confirm the registered address is the one the dispatcher should dial
  (`ced list-agents`); if a NAT is involved, see *Network Topology and NAT*
  and correct it with `ced edit-agent <name> --ip <addr>`.

Connection refused
: The agent service is not running. `sudo systemctl start ctrl-exec-agent`.

SSL handshake failure
: Cert or CA mismatch. Re-pair the agent.

Script not found
: Check `scripts.conf` - path must be absolute and the file must be executable
  by the `ctrl-exec-agent` user. Check syslog for `ACTION=deny` lines.
  If `script_dirs` is set, confirm the path is under an approved directory.
  A refused run reports the reason (`script not permitted: ...`); see
  TROUBLESHOOTING.md.

Auth denied unexpectedly
: A fresh install has no `auth_hook` and `api_auth_default = deny`, so every API
  request is refused (`REASON=no-hook-deny` in the log). Configure a hook, or
  set `api_auth_default = allow` on an isolated network. Restart the API service
  after config changes.

Pairing request missing from `list-requests`
: Agent may have failed mid-pairing (run `sudo ctrl-exec-agent request-pairing`
  to retry). Stale requests older than 10 minutes are cleaned automatically.
  Check dispatcher syslog for `ACTION=pair-request`.

Cert renewal not occurring
: Renewal is triggered by ping. Check `CERT EXPIRY` in ping output.
  Check dispatcher syslog for `ACTION=renew` and `ERR` lines.

Connection blocked unexpectedly (`ACTION=rate-block` in syslog)
: The agent has rate-limited the source IP. The volume threshold (default: 10
  connections in 60 seconds) can be triggered by the integration test suite or
  rapid repeated pings. The block expires automatically (default: 5 minutes for
  volume, 1 hour for probe). To clear immediately, reload the agent:
  `sudo systemctl reload ctrl-exec-agent` (rate limit state is held in memory
  and reset on SIGHUP). To disable rate limiting during testing, set
  `rate_limit_disable = 1` in `agent.conf` and reload. Remove it before
  returning to production use.


## Uninstalling

```bash
sudo ./install.sh --uninstall
```

Config, certs, and the agent registry are preserved. To remove everything:

```bash
sudo rm -rf /etc/ctrl-exec-agent /etc/ctrl-exec-dispatcher /etc/ctrl-exec
sudo rm -rf /var/lib/ctrl-exec /opt/ctrl-exec-scripts
# Debian
sudo userdel ctrl-exec-agent && sudo groupdel ctrl-exec
# Alpine
sudo deluser ctrl-exec-agent && sudo delgroup ctrl-exec
```
