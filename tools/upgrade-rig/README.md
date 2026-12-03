# upgrade-rig: real estates upgraded from the last release (T-057)

Every other rig and test starts from a fresh, correct install, so none of the
0.13.0 upgrade failures showed before release. This rig installs the last
release's debs on the layouts real deployments use, upgrades them to the debs
under test with **no step in between** (the owner's ruling: real estates must
upgrade and run with no manual step; scripts run where they are), and checks
that the scripts still list and run.

Each scenario is a fresh set of containers. Hosts are Debian trixie with
systemd as PID 1, so the packages' maintainer scripts (unit migration,
`deb-systemd-invoke restart` on upgrade, daemon-reload) run exactly as on a
real host; the rig never restarts a service itself after an upgrade.

## Commands

    tools/upgrade-rig/run.sh                      # FROM 0.12.4, TO HEAD, all scenarios
    tools/upgrade-rig/run.sh --to 0.13.0          # the released 0.13.0 debs
    tools/upgrade-rig/run.sh --to claude/t-054-ownership-warn s1 s1b
    tools/upgrade-rig/run.sh --cli-to claude/t-058-cli-warnings-log s4
    tools/upgrade-rig/run.sh --cleanup            # remove everything, image included

Options:

`--from X`, `--to X`
: the deb sets. A release version (`0.12.4`) takes the debs committed in
  `dist/` at tag `v0.12.4`, byte for byte what was released. Anything else is
  a core commit-ish (branch, tag, sha), resolved in this checkout's repository;
  its debs are built once from that commit (`git archive` then
  `dpkg-buildpackage`, as `tools/agent-container/test.sh` does) and cached
  under `.build/debs/<sha>/`. Uncommitted edits are never in a build.
  Defaults: `--from 0.12.4`, `--to HEAD`.

`--cli-from R`, `--cli-to R`
: plugins commit-ishes for `ctrl-exec-cli`
  (`ce-api-plugins/ctrl-exec-cli/ctrl-exec-cli` in the plugins repository,
  `../plugins` beside core, or `PLUGINS_REPO`). `--cli-from` is the CLI baked
  into scenario 3's 0.12-era run-jobs image (default `v0.3.10`, the last
  plugins release before run input); `--cli-to` is used everywhere else
  (default `main`).

`--label L`
: name of the evidence directory, `out/L/` (default: the refs and a UTC time).

`--keep`
: leave the last scenario's containers up to inspect. The next run (or
  `--cleanup`) removes them.

Scenarios: `s1 s1b s2 s3 s4 s5 s6 s7 s8 s9`, default all. Exit 0 only when every scenario
passed.

Needs docker (with compose), git and `dpkg-buildpackage` on the host; no root.
The first run builds the host image `ce-upgrade-rig:systemd` (network needed
for apt); it is kept and rebuilt only when `image/Dockerfile` changes.
Scenario 3 builds its dispatcher and run-jobs images from `debian:trixie-slim`
with apt each run (network needed) and removes them afterwards.

## Scenarios

| | Estate | Upgrade | Passes when |
|---|---|---|---|
| s1 | Agent, cloudient layout: scripts in `/srv/scripts` (2775 root:sysadmin), owned by `sysadmin`, one 775; profiles `cert-deploy` (run_as root, `CAP_CHOWN`, writable), `svc-restart` (run_as `ce-docker`), default (nobody); executor on. A dispatcher host beside it. | dispatcher, then agent: `dpkg -i` of the TO debs | units active; `self-check` lists all 3 scripts `[ok]`, none skipped; API discovery lists all 3 (no `(no scripts)`); each runs under its profile; no ownership warning text in run output; the upgrade printed `doctor`'s summary, and `doctor` reports the group-writable directory as a note naming the 3 scripts and what `strict` would refuse (no problem, exit 0); its fixes, applied as it says, leave no ownership note or warning and the scripts still run |
| s1b | As s1, and `/srv` itself 2775 root:sysadmin | as s1 | as s1 |
| s2 | Dispatcher on the deb, config in `/etc/ctrl-exec` (0.12), token auth hook named in `ctrl-exec.conf`, API on all interfaces; stock agent stays on FROM | dispatcher only | `ctrl-exec-api` active and serving; `ced list-agents` and `ced run` work; the hook still allows the token and denies a wrong one; the maintenance unit runs; the upgrade printed `doctor`'s summary and `ced doctor` reports no problems and nothing about the moved directory (`--json` `ok` true) |
| s3 | Cloudient-style dispatcher container: the 0.12-era compose layout (`estates/cloudient-dispatcher/`), data volume at `/etc/ctrl-exec`, the estate's entrypoint, run-jobs calling `http://dispatcher:7445` with a job that parses `ctrl-exec-cli ... 2>&1` as JSON; stock agent host on FROM | A: rebuild the dispatcher image with the TO debs, nothing else. B: the operator's documented compose change (`compose-0.13.yml`, `entrypoint-0.13.sh`) | `PASS` if A works (`ced doctor` then notes the config mounted at `/etc/ctrl-exec` with the remount as its fix, and B is run as that fix: it must work, and `doctor` then says nothing about the directory); `OPERATOR-STEP` if only B works (A's failures are listed: what an operator meets without the change); `FAIL` otherwise |
| s4 | Dispatcher and agent hosts, FROM then TO; after the upgrade the agent adopts an `input=fields` script. A job pipes `--input-fields -` to `ctrl-exec-cli`, plain HTTP to `http://dispatcher:7445` (not loopback), captures `2>&1` and parses it with jq (the shape of `deploy-cert.sh`) | both hosts | the CLI exits 0, the captured output parses, result exit 0, the field reached the script, the value is not in the output. A control run of the same job on loopback must pass, so a failure is the plain-HTTP handling only |
| s5 | Agent and dispatcher installed on TO only (no upgrade), the s1 layout with `/srv/scripts` root-owned and `agent-cert-deploy` declared `input=fields` (T-059) | none | with no reload of the agent: A the field sequence (deploy `--test` without input, deploy with three fields, then the context scripts, twice) all run; B the deploy line pasted with NBSPs, tabs or CRLF runs as the plain line does, with one `config-nonascii-space` notice; C `input=fields` edited onto the context lines, a script added and one removed are in effect at the next run, with no mismatch refusal; D a line naming an undefined profile skips only that script; E SIGHUP still reloads |
| s6 | Dispatcher A and an agent on FROM, paired; a second dispatcher B installed on TO with its own CA (T-062) | A, then the agent: `dpkg -i` of the TO debs; then the agent is paired with B the usual way (`request-pairing --dispatcher dispatcher2`, `approve` on B) | A runs after the upgrade; after pairing with B the agent's key and certificate are unchanged, its bundle holds both CAs and its map both dispatchers, B's registry pins the agent's CA, both A and B run the script, the agent was not restarted (same MainPID, `ca-bundle-reload` logged), and no file of B holds a line of A's CA key; `doctor` on the agent and on B reports no problems; after `remove-dispatcher` of A, `doctor` notes that no trusted dispatcher can renew the agent's certificate, its fix (re-key with B) works, A's CA left unused is removed by `doctor --fix`, a second `--fix` changes nothing, and B still runs the script |
| s7 | A dispatcher and an agent on TO, the agent's common and agent debs relabelled as three versions of one build (V1 installed, V2, V3 whose agent exits at start); `ctrl-exec-self-upgrade` enabled with its documented entry and root profile; bundles put in its `incoming/` (T-131) | through `ced run` only: V1 to V2, then V2 to V3 | preview exits 10 and changes nothing; no rollback set, a wrong sha256 and a run in flight are refused (3); V2 starts (an id), the unit outlives the executor and agent restarts, `status` reads done, both packages at V2, the services restarted, V2 kept, scripts run; V3 starts, `status` reads rolled-back naming the agent service, V2 installed again and scripts run |
| s8 | A dispatcher and an agent, a fresh install of TO (T-135): the agent runs `request-pairing --wait 60` with stdout to a file before the dispatcher opens pairing mode | none | the wait reason shows and the request has not failed; once pairing mode opens the `Pairing code:` line is in the file and the state directory's `pairing-request` file (mode 640, same code) while the command runs; `list-requests --json` is valid JSON with that one request; `approve --expect-code` with a wrong code exits 4 and approves nothing; `approve --expect-name --expect-ip --expect-code` with no id approves, the wait ends 0 and the file is gone; the approve output calls the seen address where the request came from; the agent runs a script; without `--wait` a closed pairing mode fails in under 3 s |
| s9 | A dispatcher host (common, dispatcher and agent relabelled as V1, V2 and the broken V3, its own CA, its API running, one agent paired to it) driven by a second dispatcher; `ctrl-exec-self-upgrade` enabled on the host's agent (T-131 phase 3) | through `ced run` only: V1 to V2 with the maintenance run in progress, then V2 to V3 | a bundle without the dispatcher package is refused (3); the preview exits 10 and names the API restart and the maintenance run; V2 waits for the maintenance run (`state=waiting`), then `status` reads done with all three at V2, `ctrl-exec-api` restarted and answering, the registry still listing its agent, the dispatcher certificate, CA and registry count unchanged, V2 kept as three packages, scripts running through the host's agent and its own dispatcher; V3 `status` reads rolled-back with all three at V2, the API active and the same certificate, CA and registry |

s5, s7, s8 and s9 check the release under test rather than an upgrade: run them as
`run.sh --from <last release> --to <ref> s5 s7 s8 s9` (FROM is not installed).

Every other scenario first checks that its estate works on FROM; if not it reports
`ERROR` (the estate, not the upgrade, is wrong). The estates are generic
stand-ins (no host names or real values) for the deployments recorded for
cloudient: the scripts only print who they run as and exercise their
profile.

## Evidence (`out/<label>/`)

`refs.txt` (what FROM, TO and the CLIs resolved to), `summary.txt` (the
table), and per scenario `<s>.log` (the ok / not ok lines) and
`<s>.evidence.txt` (maintainer-script output of each upgrade, self-check,
discovery and run output, journals or container logs). `out/` and `.build/`
are gitignored.

## Resources and what is left behind

Containers are limited: hosts `--cpus 0.5 --memory 384m --pids-limit 256`;
scenario 3's compose services keep the estate's own limits (dispatcher 1 CPU /
128 MB, run-jobs 0.25 CPU / 128 MB). One scenario runs at a time, at most three
containers. Hosts run in a private cgroup namespace with `SYS_ADMIN` and
AppArmor unconfined (what the executor needs anyway); the image's entrypoint
remounts the container's own cgroup subtree writable for systemd. No
`--privileged`, no host cgroup or `/dev/log` mount, no published ports.

Everything the rig creates is labelled `ce-upgrade-rig=1` and named
`ce-uprig-*`; it is all removed when `run.sh` exits (also on failure or
Ctrl-C), except the host image `ce-upgrade-rig:systemd` and the deb cache in
`.build/`. `run.sh --cleanup` removes the image too.

## Before a release cut

Run `tools/upgrade-rig/run.sh --from <last release>` on the release candidate
commit; every scenario must pass (docs/DEVELOPER.md, Release process).

## Files

`run.sh` (options, deb sets, image, scenario loop, summary), `lib.sh` (container,
install, pairing and assertion helpers), `image/Dockerfile` (the systemd host),
`scenarios/s*.sh`, `estates/` (the layouts: `cloudient-agent/`,
`cloudient-dispatcher/`, `jobs/`).
