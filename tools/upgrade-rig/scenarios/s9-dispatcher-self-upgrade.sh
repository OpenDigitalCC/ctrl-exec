#!/bin/bash
# Scenario 9 (T-131 phase 3): a dispatcher host upgraded through ctrl-exec
# itself, with ctrl-exec-self-upgrade run on the host's own agent from a second
# dispatcher; no shell on the host between the calls. The host (DX) has
# ctrl-exec-common, -agent and -dispatcher, its API running, its own CA and one
# agent paired to it (AG, so its registry holds an entry). Uses the TO debs
# only (FROM is not installed), relabelled in DX as three versions of the same
# build: V1 (installed), V2 (the upgrade) and V3 (a test build whose agent
# exits at start: never released). The driving dispatcher is DB, a second
# container: the dispatcher package is what is being upgraded, so it must not
# be the control path.
#
# Passes when, all through `ced run` on DB: a bundle without the dispatcher
# package is refused (3); a preview exits 10, names the API restart and the
# maintenance run and changes nothing; with the maintenance run in progress the
# V2 bundle (carrying V1 as its rollback set) starts, stage 2 waits for it (the
# status reads waiting) and then installs; `status` reads done with all three
# packages at V2, ctrl-exec-api active again on a new pid and answering, `ced
# list-agents` on DX still listing its agent, the dispatcher certificate, the
# CA certificate and the registry count unchanged, V2 kept as three packages,
# and scripts run through DX's agent and through DX's own dispatcher; then the
# V3 bundle starts, its health check fails, and `status` reads rolled-back with
# all three packages at V2 again, the API active, the same certificate, CA and
# registry, and DX's agent serving.
#
# The bundles are put into the upgrade directory's incoming/ by the rig; the
# transfer itself (agent-file-receive) is the plugins' and is proven there.
# shellcheck disable=SC2016  # shell text for `docker exec bash -c` expands in the container
set -euo pipefail
HERE=$(readlink -f "$(dirname "$0")/..")
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
source "$HERE/lib.sh"

NET="$RIG_PREFIX-s9-net"
DB="$RIG_PREFIX-s9-driver"
DX="$RIG_PREFIX-s9-host"
AG="$RIG_PREFIX-s9-agent"
EV=${RIG_EVIDENCE:-/dev/null}
UP=/var/lib/ctrl-exec-upgrade
DDIR=/etc/ctrl-exec-dispatcher

net_create "$NET"
host_start "$DB" dispatcher "$NET"
host_start "$DX" dx "$NET"
host_start "$AG" agent2 "$NET"

dispatcher_install "$DB" to > /dev/null
base=$(docker exec "$DX" dpkg-deb -f "$(docker exec "$DX" sh -c 'ls /debs/to/ctrl-exec-agent_*.deb')" Version)
V1="$base+su1"; V2="$base+su2"; V3="$base+su3"
note "versions: V1 $V1, V2 $V2, V3 $V3 (relabelled TO, $base)"
R1=${V1//./\\.}; R1=${R1//+/\\+}
R2=${V2//./\\.}; R2=${R2//+/\\+}

# relabel the TO common, agent and dispatcher debs as V1, V2 and V3 (V3's agent
# exits at start), into /root/v1, /root/v2, /root/v3
x "$DX" 'set -e
    relabel() {   # relabel <version> <dir> [broken]
        mkdir -p "$2"
        for src in /debs/to/ctrl-exec-common_*.deb /debs/to/ctrl-exec-agent_*.deb /debs/to/ctrl-exec-dispatcher_*.deb; do
            d=$(mktemp -d)
            dpkg-deb -R "$src" "$d"
            sed -i "s/^Version: .*/Version: $1/; s/ctrl-exec-common (= [^)]*)/ctrl-exec-common (= $1)/" "$d/DEBIAN/control"
            # the version the binaries and the library report (baked in at build)
            sed -i -E "s/^(our [$]VERSION = )[^;]*;/\1\"$1\";/" "$d"/usr/bin/ctrl-exec-* 2>/dev/null || true
            if [ -f "$d/usr/share/perl5/Exec/VERSION" ]; then echo "$1" > "$d/usr/share/perl5/Exec/VERSION"; fi
            if [ -n "${3:-}" ] && [ -f "$d/usr/bin/ctrl-exec-agent" ]; then
                sed -i "1a BEGIN { if ((\$ARGV[0] // q{}) eq q{serve}) { print STDERR qq{broken test build\\n}; exit 1 } }" "$d/usr/bin/ctrl-exec-agent"
            fi
            p=$(dpkg-deb -f "$src" Package); a=$(dpkg-deb -f "$src" Architecture)
            dpkg-deb --root-owner-group -b "$d" "$2/${p}_$1_$a.deb" > /dev/null
            rm -rf "$d"
        done
    }
    relabel '"$V1"' /root/v1
    relabel '"$V2"' /root/v2
    relabel '"$V3"' /root/v3 broken' >> "$EV" 2>&1 || die_setup "relabelling the debs failed"

# DX: the three packages at V1, configured as a dispatcher (CA, API running)
{ echo "== DX dpkg -i V1"; x "$DX" 'DEBIAN_FRONTEND=noninteractive dpkg -i /root/v1/*.deb' 2>&1; } >> "$EV" \
    || die_setup "dpkg -i of V1 failed"
dispatcher_configure "$DX" > /dev/null
wait_api "$DX" || die_setup "API not answering on DX"
plain_layout "$DX"
pair "$DB" "$DX" dx
# DX's own agent: paired to DX's dispatcher, so DX's registry has an entry
agent_install "$AG" to
plain_layout "$AG"
pair "$DX" "$AG" agent2
out=$(x "$DX" 'ctrl-exec-dispatcher list-agents 2>&1' || true)
check "setup: DX's dispatcher lists its agent" "$out" 'agent2'

# Enable self-upgrade on DX's agent the documented way (INSTALL.md): one
# scripts.conf line and one profile.
x "$DX" 'set -e
    test -d '"$UP"'/incoming
    test "$(stat -c "%a %U" '"$UP"')" = "700 root"
    echo "ctrl-exec-self-upgrade = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade" >> /etc/ctrl-exec-agent/scripts.conf
    printf "\n[profile self-upgrade]\nrun_as   = root\nwritable = '"$UP"'\n" >> /etc/ctrl-exec-agent/agent.conf
    grep -q "^executor_socket" /etc/ctrl-exec-agent/agent.conf' \
    || die_setup "enabling self-upgrade failed"

# bundles: b2 = V2 (all three) + V1 (all three, its rollback set), flat; b2x =
# V2 common and agent without the dispatcher + V1; b3 = V3 alone, under one
# top directory
x "$DX" 'set -e
    d=$(mktemp -d)
    cp /root/v2/*.deb /root/v1/*.deb "$d"/
    tar -czf '"$UP"'/incoming/b2.tar.gz -C "$d" .
    d2=$(mktemp -d)
    cp /root/v1/*.deb "$d2"/
    cp /root/v2/ctrl-exec-common_*.deb /root/v2/ctrl-exec-agent_*.deb "$d2"/
    tar -czf '"$UP"'/incoming/b2x.tar.gz -C "$d2" .
    tar -czf '"$UP"'/incoming/b3.tar.gz -C /root v3' \
    || die_setup "making the bundles failed"
sha2=$(x "$DX" 'sha256sum /root/v2/*.deb /root/v1/*.deb | cut -d" " -f1 | paste -sd,')
sha2x=$(x "$DX" 'sha256sum /root/v1/*.deb /root/v2/ctrl-exec-common_*.deb /root/v2/ctrl-exec-agent_*.deb | cut -d" " -f1 | paste -sd,')
sha3=$(x "$DX" 'sha256sum /root/v3/*.deb | cut -d" " -f1 | paste -sd,')

# su <label> <args...>: ctrl-exec-self-upgrade on DX's agent, through ced on
# DB; sets RC (the script's exit) and OUT (its stdout and stderr)
su() {
    local label=$1 json
    shift
    json=$(x "$DB" "ctrl-exec-dispatcher run dx ctrl-exec-self-upgrade --json --token $RIG_TOKEN -- $*" 2>&1 || true)
    { echo "== $label: ced run ... -- $*"; echo "$json"; } >> "$EV"
    RC=$(jq -r '.results[0].exit // "none"' <<< "$json" 2>/dev/null || echo none)
    OUT=$(jq -r '(.results[0].stdout // "") + (.results[0].stderr // "") + (.results[0].error // "")' <<< "$json" 2>/dev/null || echo "$json")
}

# wait_final <id>: status through ced until a final state (max 300 s). DX's
# agent restarts during the install: a call that cannot connect is retried.
# SEEN collects the states read on the way.
SEEN=""
wait_final() {
    local i
    for i in $(seq 1 100); do
        su "status $1 ($i)" status "$1"
        SEEN="$SEEN $(sed -n 's/^state=//p' <<< "$OUT" | head -n 1)"
        case "$OUT" in *state=done*|*state=failed*|*state=rolled-back*|*state=rollback-failed*) return 0 ;; esac
        sleep 3
    done
    return 1
}

ver() { pkg_version "$DX" "$1"; }
# the dispatcher host's pairing material and registry, one line
fingerprint() {
    x "$DX" 'echo "dcert=$(sha256sum '"$DDIR"'/dispatcher.crt | cut -c1-64) ca=$(sha256sum '"$DDIR"'/ca.crt | cut -c1-64) registry=$(ls /var/lib/ctrl-exec/agents/*.json 2>/dev/null | wc -l)"'
}
api_pid() { x "$DX" 'systemctl show -p MainPID --value ctrl-exec-api'; }

fp0=$(fingerprint)
note "DX before: $fp0"
check "setup: the registry holds an entry" "$fp0" 'registry=[1-9]'
api0=$(api_pid)
check "setup: ctrl-exec-api active on DX" "$(unit_states "$DX" ctrl-exec-api)" 'ctrl-exec-api=active'

# --- refusal: a bundle without the dispatcher package -----------------------------
su "bundle without the dispatcher" upgrade --file b2x.tar.gz --sha256 "$sha2x"
check "no dispatcher package in the bundle: refused (3)" "$RC" '^3$'
check "no dispatcher package in the bundle: says why" "$OUT" 'no ctrl-exec-dispatcher at'
check_not "no dispatcher package in the bundle: nothing installed" "$(ver agent)" "$R2"

# --- preview: 10, nothing changed ------------------------------------------------------
su preview upgrade --file b2.tar.gz --sha256 "$sha2" --preview
check "preview: exit 10" "$RC" '^10$'
check "preview: the plan" "$OUT" "PREVIEW - nothing changed"
check "preview: names the dispatcher package" "$OUT" "package ctrl-exec-dispatcher: .*su1 -> .*su2, sha256 matched"
check "preview: the API restarts" "$OUT" 'restarts: .*ctrl-exec-api'
check "preview: what the API restart interrupts" "$OUT" 'ctrl-exec-api restarts, so API calls in progress are cut'
check "preview: the maintenance run (idle)" "$OUT" 'maintenance: ctrl-exec-maintenance.service is idle'
check "preview: rollback set of the bundle" "$OUT" 'rollback: from the bundle'
check "preview: the dispatcher is unchanged" "$(ver dispatcher)" "^$R1$"

# --- V1 -> V2, with the maintenance run in progress ------------------------------------
# a maintenance run that takes a while: a drop-in holds it in ExecStartPre
x "$DX" 'set -e
    mkdir -p /run/systemd/system/ctrl-exec-maintenance.service.d
    printf "[Service]\nExecStartPre=/bin/sleep 25\n" > /run/systemd/system/ctrl-exec-maintenance.service.d/slow.conf
    systemctl daemon-reload
    systemctl start --no-block ctrl-exec-maintenance.service
    sleep 1
    test "$(systemctl is-active ctrl-exec-maintenance.service || true)" = activating' \
    || die_setup "could not hold the maintenance run"
su "preview while maintenance runs" upgrade --file b2.tar.gz --sha256 "$sha2" --preview
check "preview: the maintenance run (running now)" "$OUT" 'maintenance: ctrl-exec-maintenance.service is running now'

pids_before=$(x "$DX" 'systemctl show -p MainPID --value ctrl-exec-executor ctrl-exec-agent | paste -sd" "')
su "upgrade V2" upgrade --file b2.tar.gz --sha256 "$sha2"
check "upgrade: started (0)" "$RC" '^0$'
id=$(sed -n 's/^id=\([0-9a-f]\{16\}\)$/\1/p' <<< "$OUT" | head -n 1)
check "upgrade: an id" "$id" '^[0-9a-f]{16}$'
SEEN=""
if [ -n "$id" ] && wait_final "$id"; then
    check "upgrade: status done" "$OUT" '^state=done'
    check "upgrade: status names the three packages" "$OUT" 'packages=ctrl-exec-common,ctrl-exec-agent,ctrl-exec-dispatcher'
else
    nok "upgrade: no final state"
fi
note "states read: $SEEN"
check "upgrade: the run waited for the maintenance run (state waiting)" "$SEEN" 'waiting'
check "upgrade: the log records the wait" "$(x "$DX" "cat $UP/runs/$id/log" 2>&1 || true)" 'ctrl-exec-maintenance.service is running; waiting up to 120s'
x "$DX" 'rm -rf /run/systemd/system/ctrl-exec-maintenance.service.d; systemctl daemon-reload' >> "$EV" 2>&1 || true
check "upgrade: agent at V2" "$(ver agent)" "^$R2$"
check "upgrade: common at V2" "$(ver common)" "^$R2$"
check "upgrade: dispatcher at V2" "$(ver dispatcher)" "^$R2$"
check "upgrade: ced --version reports V2" "$(x "$DX" 'ced --version 2>&1')" "$R2"
pids_after=$(x "$DX" 'systemctl show -p MainPID --value ctrl-exec-executor ctrl-exec-agent | paste -sd" "')
note "pids executor agent: before $pids_before, after $pids_after"
if [ "$pids_before" != "$pids_after" ]; then ok "upgrade: executor and agent restarted"; else nok "upgrade: executor and agent restarted"; fi
check "upgrade: ctrl-exec-api active again" "$(unit_states "$DX" ctrl-exec-api)" 'ctrl-exec-api=active'
api1=$(api_pid)
note "api pid: before $api0, after $api1"
if [ -n "$api1" ] && [ "$api1" != 0 ] && [ "$api0" != "$api1" ]; then ok "upgrade: ctrl-exec-api restarted"; else nok "upgrade: ctrl-exec-api restarted"; fi
if wait_api "$DX"; then ok "upgrade: the API answers"; else nok "upgrade: the API answers"; fi
check "upgrade: ced list-agents still lists the agent" "$(x "$DX" 'ced list-agents 2>&1' || true)" 'agent2'
fp1=$(fingerprint)
if [ "$fp1" = "$fp0" ]; then ok "upgrade: dispatcher cert, CA and registry count unchanged"; else nok "upgrade: dispatcher cert, CA and registry count unchanged ($fp1)"; fi
check "upgrade: V2 is the kept set, three packages" "$(x "$DX" "ls $UP/kept | paste -sd' '")" "ctrl-exec-agent_${R2}_.*ctrl-exec-common_${R2}_.*ctrl-exec-dispatcher_${R2}_"
{ echo "== run $id"; x "$DX" "cat $UP/runs/$id/log $UP/runs/$id/status" 2>&1 || true; } >> "$EV"
out=$(x "$DB" "ctrl-exec-dispatcher run dx rig-hello --token $RIG_TOKEN -- after-v2 2>&1" || true)
check "upgrade: DX's agent runs scripts after the upgrade" "$out" 'rig-hello user=nobody args=after-v2'
out=$(x "$DX" "ctrl-exec-dispatcher run agent2 rig-hello --token $RIG_TOKEN -- own-dispatcher 2>&1" || true)
check "upgrade: DX's own dispatcher runs a script on its agent" "$out" 'rig-hello user=nobody args=own-dispatcher'

# --- V2 -> V3 (broken) -> rolled back ---------------------------------------------------
su "upgrade V3" upgrade --file b3.tar.gz --sha256 "$sha3"
check "broken upgrade: started (0)" "$RC" '^0$'
id3=$(sed -n 's/^id=\([0-9a-f]\{16\}\)$/\1/p' <<< "$OUT" | head -n 1)
if [ -n "$id3" ] && wait_final "$id3"; then
    check "broken upgrade: rolled back" "$OUT" '^state=rolled-back'
    check "broken upgrade: the reason names the failed check" "$OUT" 'reason=services: ctrl-exec-agent'
else
    nok "broken upgrade: no final state"
fi
{ echo "== run $id3"; x "$DX" "cat $UP/runs/$id3/log $UP/runs/$id3/status" 2>&1 || true; } >> "$EV"
check "broken upgrade: agent back at V2" "$(ver agent)" "^$R2$"
check "broken upgrade: common back at V2" "$(ver common)" "^$R2$"
check "broken upgrade: dispatcher back at V2" "$(ver dispatcher)" "^$R2$"
check "broken upgrade: ctrl-exec-api active" "$(unit_states "$DX" ctrl-exec-api)" 'ctrl-exec-api=active'
if wait_api "$DX"; then ok "broken upgrade: the API answers"; else nok "broken upgrade: the API answers"; fi
fp2=$(fingerprint)
if [ "$fp2" = "$fp0" ]; then ok "broken upgrade: dispatcher cert, CA and registry count unchanged"; else nok "broken upgrade: dispatcher cert, CA and registry count unchanged ($fp2)"; fi
out=$(x "$DB" "ctrl-exec-dispatcher run dx rig-hello --token $RIG_TOKEN -- after-rollback 2>&1" || true)
check "broken upgrade: DX's agent runs scripts after the rollback" "$out" 'rig-hello user=nobody args=after-rollback'
check "broken upgrade: ced list-agents still lists the agent" "$(x "$DX" 'ced list-agents 2>&1' || true)" 'agent2'

su show show
check "show: lists both runs" "$OUT" "$id3 rolled-back"
check "show: the kept set is V2, three packages" "$OUT" "ctrl-exec-dispatcher_${R2}_"

{ echo "== journal DX"; journal "$DX" 300; } >> "$EV"
if [ "$FAILED" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
