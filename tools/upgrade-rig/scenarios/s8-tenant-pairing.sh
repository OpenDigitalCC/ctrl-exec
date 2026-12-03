#!/bin/bash
# Scenario 8 (T-135): tenant machine pairing at deploy, with the real installed
# binaries. An unattended agent starts `request-pairing --wait` with stdout
# going to a FILE (the case that used to hide the code behind buffering) before
# the dispatcher has opened pairing mode; the operator side then opens it, reads
# the request with list-requests --json and approves it with --expect-name,
# --expect-ip and --expect-code, as tools like etc/tenant-approve.example do.
#
# TO debs only (no FROM install, no upgrade): the behaviour is new in TO. A
# dispatcher and one agent, a fresh install each.
#
# Passes when: the wait reason is shown and the request has not failed while
# pairing mode is closed; the pairing code is in the output file and in the
# state directory's pairing-request file while the command still runs; the
# request is listed as valid JSON naming the agent, its seen address and the
# same code; approve with a wrong code exits 4, names the field, and approves
# nothing; approve by name, address and code (no request id) approves, the wait
# ends with success and the file is gone; the approve output describes the seen
# address as where the request came from and does not offer it for
# registration; the agent then runs a script through the dispatcher; and a
# request-pairing without --wait fails at once while pairing mode is closed.
# shellcheck disable=SC2016  # shell text for `docker exec bash -c` expands in the container
set -euo pipefail
HERE=$(readlink -f "$(dirname "$0")/..")
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
source "$HERE/lib.sh"

NET="$RIG_PREFIX-s8-net"
DA="$RIG_PREFIX-s8-dispatcher"
AGENT="$RIG_PREFIX-s8-agent"
EV=${RIG_EVIDENCE:-/dev/null}
PRF=/var/lib/ctrl-exec-agent/pairing-request

net_create "$NET"
host_start "$DA" dispatcher "$NET"
host_start "$AGENT" agent "$NET"

dispatcher_install "$DA" to > /dev/null
wait_api "$DA" || die_setup "API not answering on the dispatcher"
agent_install "$AGENT" to
plain_layout "$AGENT"
note "TO: dispatcher $(pkg_version "$DA" dispatcher), agent $(pkg_version "$AGENT" agent)"

# json_get <json> <perl expression over $d>: parse with JSON::PP in the container
json_get() {
    x "$DA" "perl -MJSON::PP -e 'local \$/; my \$d = decode_json(<STDIN>); print $2' " <<< "$1"
}
# list_json: the pending requests as list-requests --json prints them
list_json() { x "$DA" 'ctrl-exec-dispatcher list-requests --json 2>&1'; }

# --- 1. pairing mode closed; request-pairing --wait 60 in the background, stdout to a file
out=$(x "$DA" 'ctrl-exec-dispatcher pairing-mode status 2>&1' || true)
{ echo "== pairing-mode status (closed expected)"; echo "$out"; } >> "$EV"
x "$AGENT" 'rm -f /tmp/rp.out /tmp/rp.rc'
docker exec -d "$AGENT" bash -c 'ctrl-exec-agent request-pairing --dispatcher dispatcher --wait 60 > /tmp/rp.out 2>&1; echo $? > /tmp/rp.rc'
t_start=$(date +%s)
sleep 1
alive=$(x "$AGENT" 'test -f /tmp/rp.rc && echo no || echo yes')
if [ "$alive" = yes ]; then ok "1. request-pairing --wait 60 started in the background (stdout to /tmp/rp.out)"; else nok "1. request-pairing --wait 60 started in the background"; fi

# --- 2. within ~10 s: the wait reason is shown, the request has not failed
got=""
for _ in $(seq 1 10); do
    out=$(x "$AGENT" 'cat /tmp/rp.out 2>/dev/null' || true)
    if grep -q '^Waiting for the dispatcher:' <<< "$out"; then got=1; break; fi
    sleep 1
done
t2=$(( $(date +%s) - t_start ))
{ echo "== rp.out while closed (after ${t2}s)"; echo "$out"; } >> "$EV"
rc_now=$(x "$AGENT" 'cat /tmp/rp.rc 2>/dev/null || echo running')
if [ -n "$got" ]; then ok "2. the wait reason is in /tmp/rp.out after ${t2}s"; else nok "2. the wait reason is in /tmp/rp.out within 10 s"; fi
note "2. rp.out: $(head -1 <<< "$out")"
if [ "$rc_now" = running ]; then ok "2. the request has not failed (still running)"; else nok "2. the request has not failed (exited $rc_now)"; fi
check_not "2. no failure text yet" "$out" 'Gave up|^Error|failed'
check_not "2. the wait loop is quiet (no Perl warnings in rp.out; retries are 5 s apart)" "$(head -n 6 <<< "$out")" 'Use of uninitialized|at /usr/bin/ctrl-exec-agent line'

# --- 3. open pairing mode; the code shows while the command still runs
x "$DA" 'ctrl-exec-dispatcher pairing-mode start --timeout 300 > /dev/null 2>&1' \
    || die_setup "pairing-mode start failed on the dispatcher"
t_open=$(date +%s)
got=""
for _ in $(seq 1 15); do
    out=$(x "$AGENT" 'cat /tmp/rp.out 2>/dev/null' || true)
    if grep -q '^Pairing code:' <<< "$out"; then got=1; break; fi
    sleep 1
done
t3=$(( $(date +%s) - t_open ))
{ echo "== rp.out after pairing mode opened (${t3}s)"; echo "$out"; } >> "$EV"
rc_now=$(x "$AGENT" 'cat /tmp/rp.rc 2>/dev/null || echo running')
if [ -n "$got" ]; then ok "3. 'Pairing code:' in /tmp/rp.out ${t3}s after pairing mode opened"; else nok "3. 'Pairing code:' in /tmp/rp.out within 15 s of pairing mode opening"; fi
if [ "$rc_now" = running ]; then ok "3. request-pairing is still running while the code shows"; else nok "3. request-pairing is still running (exited $rc_now)"; fi
code=$(sed -n 's/^Pairing code: \([0-9]\{6\}\).*/\1/p' <<< "$out" | head -1)
[ -n "$code" ] || die_setup "no pairing code in the agent's output"
pr=$(x "$AGENT" "stat -c 'mode=%a owner=%U group=%G' $PRF; cat $PRF" 2>&1 || true)
{ echo "== pairing-request file"; echo "$pr"; } >> "$EV"
check "3. pairing-request exists, mode 640, root" "$pr" 'mode=640 owner=root group='
check "3. pairing-request code equals the code in rp.out" "$pr" "^code=$code\$"
check "3. pairing-request names the dispatcher" "$pr" '^dispatcher=dispatcher$'
out=$(journal "$AGENT" 300)
if grep -q 'ctrl-exec' <<< "$out"; then
    check "3. the agent log has the pair-code line" "$out" "ACTION=pair-code.*CODE=$code"
else
    note "3. SKIPPED: the agent log has the pair-code line (no ctrl-exec lines in the journal to read)"
fi

# --- 4. list-requests --json
json=$(list_json)
{ echo "== list-requests --json"; echo "$json"; } >> "$EV"
n=$(json_get "$json" 'scalar @{ $d->{requests} }' 2>&1 || true)
if [ "$n" = 1 ]; then ok "4. list-requests --json is valid JSON with exactly one request"; else nok "4. list-requests --json: one request (got '$n')"; fi
id=$(json_get "$json" '$d->{requests}[0]{id}')
name=$(json_get "$json" '$d->{requests}[0]{name}')
seen=$(json_get "$json" '$d->{requests}[0]{seen_address}')
jcode=$(json_get "$json" '$d->{requests}[0]{code}')
note "4. request id $id name $name seen $seen code $jcode (json)"
if [ "$name" = agent ] || [[ $name == agent.* ]]; then ok "4. the request names the agent ($name)"; else nok "4. the request names the agent (got '$name')"; fi
check "4. the seen address is an IP address" "$seen" '^[0-9.]+$|^[0-9a-f:]+$'
if [ "$jcode" = "$code" ]; then ok "4. the JSON code equals the code on the agent"; else nok "4. the JSON code equals the agent's ($jcode vs $code)"; fi
[ -n "$id" ] && [ -n "$seen" ] || die_setup "could not read the request from list-requests --json"

# --- 5. approve with a wrong code: exit 4, nothing approved
wrong=$(( (10#$code + 1) % 1000000 )); wrong=$(printf '%06d' "$wrong")
out=$(x "$DA" "ctrl-exec-dispatcher approve $id --expect-code $wrong 2>&1; echo approve-exit=\$?" || true)
{ echo "== approve --expect-code $wrong (wrong)"; echo "$out"; } >> "$EV"
check "5. approve with a wrong code exits 4" "$out" 'approve-exit=4$'
check "5. stderr names the code field, expected vs seen" "$out" "code: +expected $wrong, seen $code"
n=$(json_get "$(list_json)" 'scalar @{ $d->{requests} }' 2>&1 || true)
if [ "$n" = 1 ]; then ok "5. the request is still pending"; else nok "5. the request is still pending (count '$n')"; fi
out=$(x "$DA" 'ctrl-exec-dispatcher list-agents 2>&1' || true)
check_not "5. the agent is not registered" "$out" '^agent'
rc_now=$(x "$AGENT" 'cat /tmp/rp.rc 2>/dev/null || echo running')
if [ "$rc_now" = running ]; then ok "5. request-pairing is still waiting"; else nok "5. request-pairing is still waiting (exited $rc_now)"; fi

# --- 6. approve by name, address and code, with no request id
out=$(x "$DA" "ctrl-exec-dispatcher approve --expect-name '$name' --expect-ip '$seen' --expect-code '$code' 2>&1; echo approve-exit=\$?" || true)
{ echo "== approve --expect-name --expect-ip --expect-code (no id)"; echo "$out"; } >> "$EV"
check "6. approve with no id and the right name, address and code exits 0" "$out" 'approve-exit=0$'
check "6. approve says it approved the request" "$out" "^Approved '$name' \($id\)"
approve_out=$out
fin=""
for _ in $(seq 1 30); do
    if x "$AGENT" 'test -f /tmp/rp.rc' 2> /dev/null; then fin=1; break; fi
    sleep 1
done
rc_now=$(x "$AGENT" 'cat /tmp/rp.rc 2>/dev/null || echo running')
out=$(x "$AGENT" 'cat /tmp/rp.out' || true)
{ echo "== rp.out at the end (exit $rc_now)"; echo "$out"; } >> "$EV"
if [ -n "$fin" ] && [ "$rc_now" = 0 ]; then ok "6. request-pairing ended with success (exit 0)"; else nok "6. request-pairing ended with success (exit $rc_now)"; fi
check "6. the agent's output reports the pairing as complete" "$out" '[Pp]aired|[Cc]ertificate|[Aa]pproved'
counts=$(x "$AGENT" 'printf "warnings=%s waiting=%s\n" "$(grep -c "Use of uninitialized" /tmp/rp.out)" "$(grep -c "^Waiting for the dispatcher" /tmp/rp.out)"')
{ echo "== rp.out counts"; echo "$counts"; } >> "$EV"
check "6. rp.out holds no Perl warnings and the wait reason once (retries every 5 s, reason printed once)" "$counts" '^warnings=0 waiting=1$'
if x "$AGENT" "test ! -e $PRF"; then ok "6. the pairing-request file is gone"; else nok "6. the pairing-request file is gone"; fi
out=$(x "$DA" 'ctrl-exec-dispatcher list-agents 2>&1' || true)
{ echo "== list-agents"; echo "$out"; } >> "$EV"
check "6. list-agents shows the agent" "$out" "^$name( |\$)"
x "$DA" 'ctrl-exec-dispatcher pairing-mode stop' > /dev/null 2>&1 || true

# --- 7. the address hint wording (T-135 F-2)
check "7. the seen address is described as where the request came from" "$approve_out" "The address this request came from is $seen; behind NAT or a router"
check "7. ... and is the router's address, not the agent's" "$approve_out" "that is the router's address, not the agent's own"
check "7. the way to register another address is offered" "$approve_out" 'edit-agent .* --lookup-by ip --ip <agent-address>'
check_not "7. the seen address is not offered as the address to register" "$approve_out" "--ip $seen|addr=$seen.*(register|use)"

# --- 8. the agent runs a script through the dispatcher
if [ "$name" != agent ]; then
    x "$DA" "ctrl-exec-dispatcher edit-agent '$name' --rename agent" > /dev/null \
        || die_setup "rename of $name to agent failed"
fi
x "$AGENT" 'set -e
    if [ -f /lib/systemd/system/ctrl-exec-executor.service ] || [ -f /usr/lib/systemd/system/ctrl-exec-executor.service ]; then u=ctrl-exec-executor; else u=ctrl-exec-exec; fi
    systemctl enable --now "$u.service" 2> /dev/null
    systemctl enable --now ctrl-exec-agent.service 2> /dev/null' \
    || die_setup "starting the executor and agent failed"
wait_agent "$AGENT" || die_setup "agent not listening after start"
out=$(x "$DA" "ctrl-exec-dispatcher run agent rig-hello --token $RIG_TOKEN -- tenant 2>&1" || true)
{ echo "== ced run"; echo "$out"; } >> "$EV"
check "8. the paired agent runs a script through the dispatcher" "$out" 'rig-hello user=nobody args=tenant'

# --- 9. without --wait, a closed pairing mode fails at once
x "$AGENT" 'rm -f /tmp/rp2.out'
t0=$(date +%s.%N)
out=$(x "$AGENT" 'ctrl-exec-agent request-pairing --dispatcher dispatcher > /tmp/rp2.out 2>&1; echo request-exit=$?' || true)
t9=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
{ echo "== request-pairing with no --wait, pairing mode closed (${t9}s)"; echo "$out"; x "$AGENT" 'cat /tmp/rp2.out'; } >> "$EV"
note "9. $(x "$AGENT" 'head -2 /tmp/rp2.out' | paste -sd ' ' -)"
if awk -v t="$t9" 'BEGIN { exit !(t < 3) }'; then ok "9. it returned in ${t9}s (under 3 s)"; else nok "9. it returned in ${t9}s (3 s or more)"; fi
check_not "9. it did not succeed" "$out" 'request-exit=0$'
check_not "9. it did not wait (no wait notice)" "$(x "$AGENT" 'cat /tmp/rp2.out')" 'Waiting for the dispatcher|Gave up'

{ echo "== dispatcher journal"; journal "$DA" 120; echo "== agent journal"; journal "$AGENT" 120; } >> "$EV"

if [ "$FAILED" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
exit "$FAILED"
