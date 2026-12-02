#!/bin/bash
# Scenario 7 (T-131): a Debian agent upgraded through ctrl-exec itself, with
# ctrl-exec-self-upgrade, from a dispatcher; no shell on the agent between the
# calls. Uses the TO debs only (FROM is not installed), relabelled in the agent
# container as three versions of the same build: V1 (installed), V2 (the
# upgrade) and V3 (a test build whose agent exits at start: never released).
#
# Passes when, all through `ced run`: a preview exits 10 and changes nothing;
# an upgrade with no rollback set is refused (3); one while another run is in
# flight on the executor is refused (3); the V2 bundle (carrying V1 as its
# rollback set) starts (0, an id), its unit runs outside the executor (the
# stage-1 run ends normally, the unit survives the executor and agent
# restarts) and `status` reads done with the agent and common at V2, the
# executor and agent restarted, and V2 now kept; the V3 bundle starts, its
# health check fails, and `status` reads rolled-back with V2 installed and the
# agent serving again.
#
# The bundles are put into the upgrade directory's incoming/ by the rig; the
# transfer itself (agent-file-receive) is the plugins' and is proven there.
# shellcheck disable=SC2016  # shell text for `docker exec bash -c` expands in the container
set -euo pipefail
HERE=$(readlink -f "$(dirname "$0")/..")
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
source "$HERE/lib.sh"

NET="$RIG_PREFIX-s7-net"
DA="$RIG_PREFIX-s7-dispatcher"
AGENT="$RIG_PREFIX-s7-agent"
EV=${RIG_EVIDENCE:-/dev/null}
UP=/var/lib/ctrl-exec-upgrade

net_create "$NET"
host_start "$DA" dispatcher "$NET"
host_start "$AGENT" agent "$NET"

dispatcher_install "$DA" to > /dev/null
base=$(docker exec "$AGENT" dpkg-deb -f "$(docker exec "$AGENT" sh -c 'ls /debs/to/ctrl-exec-agent_*.deb')" Version)
V1="$base+su1"; V2="$base+su2"; V3="$base+su3"
note "versions: V1 $V1, V2 $V2, V3 $V3 (relabelled TO, $base)"
# the versions as regexes ('.' and '+' literal)
R1=${V1//./\\.}; R1=${R1//+/\\+}
R2=${V2//./\\.}; R2=${R2//+/\\+}

# relabel the TO common and agent debs as V1, V2 and V3 (V3's agent exits at
# start), into /root/v1, /root/v2, /root/v3
x "$AGENT" 'set -e
    relabel() {   # relabel <version> <dir> [broken]
        mkdir -p "$2"
        for src in /debs/to/ctrl-exec-common_*.deb /debs/to/ctrl-exec-agent_*.deb; do
            d=$(mktemp -d)
            dpkg-deb -R "$src" "$d"
            sed -i "s/^Version: .*/Version: $1/; s/ctrl-exec-common (= [^)]*)/ctrl-exec-common (= $1)/" "$d/DEBIAN/control"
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

{ echo "== agent dpkg -i V1"; x "$AGENT" 'DEBIAN_FRONTEND=noninteractive dpkg -i /root/v1/*.deb' 2>&1; } >> "$EV" \
    || die_setup "dpkg -i of V1 failed"
plain_layout "$AGENT"
pair "$DA" "$AGENT" agent

# Enable self-upgrade the documented way (INSTALL.md): one scripts.conf line and
# one profile; plus a sleeper to hold a run in flight.
x "$AGENT" 'set -e
    test -d '"$UP"'/incoming
    test "$(stat -c "%a %U" '"$UP"')" = "700 root"
    printf "#!/bin/sh\nsleep \"\${1:-20}\"\necho slept\n" > /opt/ctrl-exec-scripts/rig-sleep.sh
    chmod 755 /opt/ctrl-exec-scripts/rig-sleep.sh
    echo "rig-sleep = /opt/ctrl-exec-scripts/rig-sleep.sh" >> /etc/ctrl-exec-agent/scripts.conf
    echo "ctrl-exec-self-upgrade = /usr/lib/ctrl-exec/ctrl-exec-self-upgrade profile=self-upgrade" >> /etc/ctrl-exec-agent/scripts.conf
    printf "\n[profile self-upgrade]\nrun_as   = root\nwritable = '"$UP"'\n" >> /etc/ctrl-exec-agent/agent.conf
    grep -q "^executor_socket" /etc/ctrl-exec-agent/agent.conf' \
    || die_setup "enabling self-upgrade failed"

# bundles: b2 = V2 + V1 (its rollback set), flat with ./ names; b3 = V3 alone,
# under one top directory
x "$AGENT" 'set -e
    d=$(mktemp -d)
    cp /root/v2/*.deb /root/v1/*.deb "$d"/
    tar -czf '"$UP"'/incoming/b2.tar.gz -C "$d" .
    tar -czf '"$UP"'/incoming/b3.tar.gz -C /root v3' \
    || die_setup "making the bundles failed"
sha2=$(x "$AGENT" 'sha256sum /root/v2/*.deb /root/v1/*.deb | cut -d" " -f1 | paste -sd,')
sha3=$(x "$AGENT" 'sha256sum /root/v3/*.deb | cut -d" " -f1 | paste -sd,')

# su <label> <args...>: ctrl-exec-self-upgrade on the agent through ced; sets
# RC (the script's exit) and OUT (its stdout and stderr)
su() {
    local label=$1 json
    shift
    json=$(x "$DA" "ctrl-exec-dispatcher run agent ctrl-exec-self-upgrade --json --token $RIG_TOKEN -- $*" 2>&1 || true)
    { echo "== $label: ced run ... -- $*"; echo "$json"; } >> "$EV"
    RC=$(jq -r '.results[0].exit // "none"' <<< "$json" 2>/dev/null || echo none)
    OUT=$(jq -r '(.results[0].stdout // "") + (.results[0].stderr // "") + (.results[0].error // "")' <<< "$json" 2>/dev/null || echo "$json")
}

# wait_final <id>: status through ced until a final state (max 240 s). The
# agent restarts during the install: a call that cannot connect is retried.
wait_final() {
    local i
    for i in $(seq 1 80); do
        su "status $1 ($i)" status "$1"
        case "$OUT" in *state=done*|*state=failed*|*state=rolled-back*|*state=rollback-failed*) return 0 ;; esac
        sleep 3
    done
    return 1
}

ver() { pkg_version "$AGENT" "$1"; }

# --- preview: 10, nothing changed ------------------------------------------------
su preview upgrade --file b2.tar.gz --sha256 "$sha2" --preview
check "preview: exit 10" "$RC" '^10$'
check "preview: the plan" "$OUT" "PREVIEW - nothing changed"
check "preview: names the packages" "$OUT" "package ctrl-exec-agent: .*su1 -> .*su2, sha256 matched"
check "preview: names the unit" "$OUT" 'unit: systemd-run --unit=ctrl-exec-self-upgrade-[0-9a-f]{16}'
check "preview: the version is unchanged" "$(ver agent)" "^$R1$"

# --- refusals ------------------------------------------------------------------------
su "no rollback set" upgrade --file b3.tar.gz --sha256 "$sha3"
check "no rollback set: refused (3)" "$RC" '^3$'
check "no rollback set: says why" "$OUT" 'no rollback set is kept'

su "bad sha256" upgrade --file b2.tar.gz --sha256 "$(printf 'a%.0s' $(seq 1 64))"
check "a wrong sha256: refused (3)" "$RC" '^3$'

x "$DA" "ctrl-exec-dispatcher run agent rig-sleep --async --token $RIG_TOKEN -- 25" >> "$EV" 2>&1 || true
sleep 3
su "run in flight" upgrade --file b2.tar.gz --sha256 "$sha2"
check "a run in flight: refused (3)" "$RC" '^3$'
check "a run in flight: says so" "$OUT" 'other run\(s\) in flight'
sleep 25

# --- V1 -> V2 ------------------------------------------------------------------------
pids_before=$(x "$AGENT" 'systemctl show -p MainPID --value ctrl-exec-executor ctrl-exec-agent | paste -sd" "')
su "upgrade V2" upgrade --file b2.tar.gz --sha256 "$sha2"
check "upgrade: started (0)" "$RC" '^0$'
id=$(sed -n 's/^id=\([0-9a-f]\{16\}\)$/\1/p' <<< "$OUT" | head -n 1)
check "upgrade: an id" "$id" '^[0-9a-f]{16}$'
if [ -n "$id" ] && wait_final "$id"; then
    check "upgrade: status done" "$OUT" '^state=done'
else
    nok "upgrade: no final state"
fi
check "upgrade: agent at V2" "$(ver agent)" "^$R2$"
check "upgrade: common at V2" "$(ver common)" "^$R2$"
pids_after=$(x "$AGENT" 'systemctl show -p MainPID --value ctrl-exec-executor ctrl-exec-agent | paste -sd" "')
note "pids executor agent: before $pids_before, after $pids_after"
if [ "$pids_before" != "$pids_after" ]; then ok "upgrade: executor and agent restarted"; else nok "upgrade: executor and agent restarted"; fi
check "upgrade: V2 is the kept set" "$(x "$AGENT" "ls $UP/kept")" "ctrl-exec-agent_${R2}_"
units=$(x "$AGENT" "journalctl --no-pager -u ctrl-exec-self-upgrade-$id.service 2>&1 | tail -5; systemctl show -p ControlGroup ctrl-exec-self-upgrade-$id.service" || true)
{ echo "== unit $id"; echo "$units"; x "$AGENT" "cat $UP/runs/$id/log $UP/runs/$id/status" 2>&1 || true; } >> "$EV"
out=$(x "$DA" "ctrl-exec-dispatcher run agent rig-hello --token $RIG_TOKEN -- after-v2 2>&1" || true)
check "upgrade: the agent runs scripts after the upgrade" "$out" 'rig-hello user=nobody args=after-v2'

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
{ echo "== run $id3"; x "$AGENT" "cat $UP/runs/$id3/log $UP/runs/$id3/status" 2>&1 || true; } >> "$EV"
check "broken upgrade: agent back at V2" "$(ver agent)" "^$R2$"
check "broken upgrade: common back at V2" "$(ver common)" "^$R2$"
out=$(x "$DA" "ctrl-exec-dispatcher run agent rig-hello --token $RIG_TOKEN -- after-rollback 2>&1" || true)
check "broken upgrade: the agent runs scripts after the rollback" "$out" 'rig-hello user=nobody args=after-rollback'

su show show
check "show: lists both runs" "$OUT" "$id3 rolled-back"
check "show: the kept set is V2" "$OUT" "ctrl-exec-agent_${R2}_"

{ echo "== journal"; journal "$AGENT" 300; } >> "$EV"
if [ "$FAILED" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
