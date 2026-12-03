#!/bin/sh
# openwrt/test-luci-backend-inside.sh - checks the rpcd backend of
# luci-app-ctrl-exec (T-140) against a fake root, INSIDE an OpenWrt rootfs
# container (it needs the router's own busybox ash, awk, jshn and jsonfilter):
# t/luci-app-backend.t starts it, once per image in openwrt/target.conf, with
# the source tree at /src. No network, nothing pulled, nothing installed.
#
#   $1  the backend: /src/openwrt/luci-app-ctrl-exec/root/usr/libexec/rpcd/luci.ctrl-exec
#
# The fake root (CTRL_EXEC_LUCI_ROOT) holds a stub agent, stub init scripts and
# a fixture /etc/ctrl-exec-agent; a stub uci is first in PATH. Prints one
# "ok   - ..." or "FAIL - ..." line per check. POSIX sh (busybox ash).
set -u

BE=$1
FR=/tmp/fr
STUB=/tmp/stub
PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "ok   - $*"; }
nok() { FAIL=$((FAIL + 1)); echo "FAIL - $*"; }
check() { # check <description> <command...>
    d=$1; shift
    if "$@" >/dev/null 2>&1; then ok "$d"; else nok "$d"; fi
}
is() { # is <description> <got> <want>
    if [ "$2" = "$3" ]; then ok "$1"; else nok "$1: got '$2', want '$3'"; fi
}
j() { jsonfilter -s "$OUT" -e "$1"; }

# --- the fake root -----------------------------------------------------------
rm -rf "$FR" "$STUB" /tmp/calls.log
mkdir -p "$FR/etc/ctrl-exec-agent/state/runs" "$FR/etc/init.d" "$FR/usr/bin" \
         "$FR/usr/lib/ctrl-exec" "$STUB"
C=$FR/etc/ctrl-exec-agent
cat > "$C/agent.conf" <<'EOF'
# agent.conf
port = 7444
bind = 10.0.0.1
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
auth_token = hunter2-token-value
Password=hunter2-password-value
   wg_PSK   =   hunter2-psk-value
# a_secret = hunter2-commented
passphrase = hunter2-passphrase-value
client_secret=hunter2-secret-value
script_ownership = warn

[profile default]
run_as = nobody
[profile netadmin]
run_as = root
caps = CAP_NET_ADMIN
EOF
cat > "$C/scripts.conf" <<'EOF'
# scripts
hello = /opt/ctrl-exec-scripts/hello.sh
wg-psk-set = /opt/ctrl-exec-scripts/wg.sh input=raw profile=netadmin
EOF
# The two configuration directories and their odd entries, made again later.
make_dirs() {
    rm -rf "$C/scripts.d" "$C/profiles.d"
    mkdir "$C/scripts.d" "$C/profiles.d"
    printf '%s\n' '# one' 'alpha = /opt/a.sh' 'beta = /opt/b.sh' > "$C/scripts.d/10-apps.conf"
    printf '%s\n' 'gamma = /opt/g.sh' > "$C/scripts.d/20-more.conf"
    printf '%s\n' '[profile web]' 'run_as = www' 'api_token = hunter2-web-token' > "$C/profiles.d/web.conf"
    echo "not a conf file" > "$C/scripts.d/ignored.txt"
    echo "delta = /opt/d.sh" > "$C/scripts.d/.hidden.conf"
    ln -s "$C/scripts.d/10-apps.conf" "$C/scripts.d/link.conf"
    mkdir "$C/scripts.d/subdir.conf"
}
make_dirs
echo "KEYMATERIAL-PRIVATE" > "$C/agent.key"
echo "CERTBODY" > "$C/agent.crt"
echo "CERTBODY" > "$C/ca.crt"
echo "3ea dispatcher-state" > "$C/state/ctrl-exec-dispatchers"
echo "0.14.21" > "$FR/usr/lib/ctrl-exec/VERSION"

cat > "$FR/usr/bin/ctrl-exec-agent" <<'EOF'
#!/bin/sh
echo "agent $*" >> /tmp/calls.log
case "$1" in
    paired)
        [ "${STUB_PAIRED_RC:-0}" = 2 ] && echo "ctrl-exec-agent: certificates present but no trusted dispatcher (/x is absent or empty): the agent must be paired again" >&2
        exit "${STUB_PAIRED_RC:-0}" ;;
    list-dispatchers)
        if [ "${STUB_NO_DISPATCHERS:-0}" = 1 ]; then exit 0; fi
        echo "disp-a 3f2a000000000000000000000000000000000000000000000000000000000c91 3ea,3eb issuer-of-agent-cert"
        echo "disp-b - 7f" ;;
    doctor)
        [ "$2" = "--json" ] || exit 2
        case "${STUB_DOCTOR:-ok}" in
            ok) echo '{"findings":[{"check":"script-ownership","fix":"sudo chown root /opt/a.sh","fixed":false,"severity":"problem","what":"a.sh is not owned by root"},{"check":"scripts.d-file","fix":"","fixed":false,"severity":"note","what":"x adds 2 script(s): a, b."}],"fixed":0,"notes":1,"ok":false,"problems":1,"program":"ctrl-exec-agent"}'
                exit 1 ;;
            garbage) echo "not json at all"; exit 1 ;;
            none) exit 1 ;;
        esac ;;
    --version) echo "ctrl-exec-agent 0.14.21" ;;
    *) echo "stub: unexpected $*" >&2; exit 9 ;;
esac
EOF
chmod 755 "$FR/usr/bin/ctrl-exec-agent"
for s in agent executor; do
    cat > "$FR/etc/init.d/ctrl-exec-$s" <<EOF
#!/bin/sh
echo "init $s \$1" >> /tmp/calls.log
case "\$1" in
    running) [ "\${STUB_RUNNING_$s:-1}" = 1 ] ;;
    enabled) [ "\${STUB_ENABLED_$s:-1}" = 1 ] ;;
    *) echo "stub init: refusing '\$1'" >&2; exit 9 ;;
esac
EOF
    chmod 755 "$FR/etc/init.d/ctrl-exec-$s"
done
# A stub uci over a fixture: show firewall, and get firewall.<section>.<option>.
cat > "$FR/uci.db" <<'EOF'
firewall.cfg01=zone
firewall.cfg01.name='wan'
firewall.ctrl_exec_agent=rule
firewall.ctrl_exec_agent.name='Allow-ctrl-exec-agent'
firewall.ctrl_exec_agent.src='wan'
firewall.ctrl_exec_agent.proto='tcp'
firewall.ctrl_exec_agent.dest_port='7443'
firewall.ctrl_exec_agent.target='ACCEPT'
firewall.ctrl_exec_agent.enabled='0'
firewall.ctrl_exec_agent.src_ip='192.0.2.0/24' '198.51.100.0/24'
EOF
cat > "$STUB/uci" <<'EOF'
#!/bin/sh
echo "uci $*" >> /tmp/calls.log
[ "$1" = "-q" ] && shift
db=${UCI_DB:-/tmp/fr/uci.db}
case "$1" in
    show) grep '^firewall\.' "$db" ;;
    get)
        v=$(grep "^$2=" "$db" | head -n 1)
        [ -n "$v" ] || exit 1
        v=${v#*=}
        printf '%s\n' "$v" | tr -d "'"
        ;;
    *) echo "stub uci: refusing '$1'" >&2; exit 9 ;;
esac
EOF
chmod 755 "$STUB/uci"
PATH="$STUB:$PATH"
export PATH
CTRL_EXEC_LUCI_ROOT=$FR
export CTRL_EXEC_LUCI_ROOT

# The fake root as one comparable text: names, contents, modes, owners, times.
snapshot() {
    find "$FR" | sort
    find "$FR" -type f -exec md5sum {} \; | sort
    find "$FR" -exec ls -ldn {} \; | sort
    for f in $(find "$FR" -type f | sort); do echo "$f $(date -r "$f" +%s)"; done
}

call() { sh "$BE" call "$@"; }

# --- list ---------------------------------------------------------------------
OUT=$(sh "$BE" list)
check "list: valid JSON" jshn -r "$OUT"
is "list: file takes a name" "$(j '@.file.name')" str
check "list: status and files are there" sh -c '[ -n "$(jsonfilter -s "$1" -e @.status)" ] && [ -n "$(jsonfilter -s "$1" -e @.files)" ]' sh "$OUT"
is "list: three methods and no more" "$(jsonfilter -s "$OUT" -e '@[*]' | wc -l | tr -d ' ')" 3
sh "$BE" call nonsense > /tmp/unknown.out 2>&1
is "an unknown method fails" "$?" 1
sh "$BE" bogus > /dev/null 2>&1
is "an unknown command fails" "$?" 1

# --- status -------------------------------------------------------------------
OUT=$(call status < /dev/null)
check "status: valid JSON" jshn -r "$OUT"
is "status: version" "$(j '@.version')" 0.14.21
is "status: agent installed" "$(j '@.agent.installed')" true
is "status: agent running" "$(j '@.agent.running')" true
is "status: agent enabled" "$(j '@.agent.enabled')" true
is "status: executor installed" "$(j '@.executor.installed')" true
is "status: paired" "$(j '@.pairing.state')" paired
is "status: paired exit status" "$(j '@.pairing.exit_status')" 0
check "status: the paired message is in words" sh -c 'echo "$1" | grep -q "^Paired"' sh "$(j '@.pairing.message')"
is "status: two dispatchers" "$(j '@.dispatchers[*].id' | tr '\n' ' ')" 'disp-a disp-b '
is "status: dispatcher CA fingerprint" "$(j '@.dispatchers[0].ca_fingerprint')" 3f2a000000000000000000000000000000000000000000000000000000000c91
is "status: dispatcher serials" "$(j '@.dispatchers[0].serials[*]' | tr '\n' ' ')" '3ea 3eb '
is "status: issuer of the agent certificate" "$(j '@.dispatchers[0].issued_agent_certificate')" true
is "status: an old map line has no CA" "$(j '@.dispatchers[1].ca_fingerprint')" -
is "status: second dispatcher is not the issuer" "$(j '@.dispatchers[1].issued_agent_certificate')" false
is "status: port from agent.conf" "$(j '@.listen.port')" 7444
is "status: bind from agent.conf" "$(j '@.listen.bind')" 10.0.0.1
is "status: the port is not the default" "$(j '@.listen.port_is_default')" false
is "status: firewall rule present" "$(j '@.firewall.present')" true
is "status: the rule is the named section" "$(j '@.firewall.section')" ctrl_exec_agent
is "status: the rule is disabled" "$(j '@.firewall.enabled')" false
is "status: rule port" "$(j '@.firewall.dest_port')" 7443
is "status: rule source addresses" "$(j '@.firewall.src_ip')" "192.0.2.0/24 198.51.100.0/24"
is "status: doctor ok" "$(j '@.doctor.ok')" false
is "status: doctor problems" "$(j '@.doctor.problems')" 1
is "status: doctor finding check" "$(j '@.doctor.findings[0].check')" script-ownership
is "status: doctor note severity" "$(j '@.doctor.findings[1].severity')" note
check "status: no key or certificate material" sh -c '! echo "$1" | grep -q "KEYMATERIAL\|CERTBODY"' sh "$OUT"
check "status: no secret value from agent.conf" sh -c '! echo "$1" | grep -q hunter2' sh "$OUT"

OUT=$(STUB_PAIRED_RC=1 call status < /dev/null)
is "status: not paired (exit 1)" "$(j '@.pairing.state')" not-paired
is "status: not paired exit status" "$(j '@.pairing.exit_status')" 1
check "status: not paired says so" sh -c 'echo "$1" | grep -q "^Not paired"' sh "$(j '@.pairing.message')"
OUT=$(STUB_PAIRED_RC=2 call status < /dev/null)
is "status: certificates but no trusted dispatcher (exit 2)" "$(j '@.pairing.state')" no-trusted-dispatcher
is "status: exit 2 status" "$(j '@.pairing.exit_status')" 2
check "status: exit 2 carries the agent's message" sh -c 'echo "$1" | grep -q "no trusted dispatcher"' sh "$(j '@.pairing.message')"
OUT=$(STUB_NO_DISPATCHERS=1 call status < /dev/null)
is "status: no dispatchers is an empty list" "$(j '@.dispatchers[*].id' | wc -l | tr -d ' ')" 0
check "status: ... and the key is there" sh -c 'echo "$1" | grep -q "\"dispatchers\": \[ \]"' sh "$OUT"
OUT=$(STUB_RUNNING_agent=0 STUB_ENABLED_executor=0 call status < /dev/null)
is "status: agent not running" "$(j '@.agent.running')" false
is "status: executor not enabled at boot" "$(j '@.executor.enabled')" false
is "status: executor running" "$(j '@.executor.running')" true
OUT=$(STUB_DOCTOR=garbage call status < /dev/null)
check "status: doctor output that is not JSON gives null" sh -c 'echo "$1" | grep -q "\"doctor\": null"' sh "$OUT"
check "status: ... and the whole answer is still JSON" jshn -r "$OUT"
OUT=$(STUB_DOCTOR=none call status < /dev/null)
check "status: no doctor output gives null" sh -c 'echo "$1" | grep -q "\"doctor\": null"' sh "$OUT"

# The firewall: no rule; a rule with no enabled option (enabled); an anonymous one.
grep -v 'ctrl_exec_agent' "$FR/uci.db" > /tmp/uci.none
OUT=$(UCI_DB=/tmp/uci.none call status < /dev/null)
is "status: no firewall rule" "$(j '@.firewall.present')" false
is "status: no rule is not enabled" "$(j '@.firewall.enabled')" false
grep -v 'enabled=' "$FR/uci.db" > /tmp/uci.noopt
OUT=$(UCI_DB=/tmp/uci.noopt call status < /dev/null)
is "status: a rule with no enabled option is enabled" "$(j '@.firewall.enabled')" true
sed -e 's/ctrl_exec_agent/cfg0a1b2c/g' "$FR/uci.db" > /tmp/uci.anon
OUT=$(UCI_DB=/tmp/uci.anon call status < /dev/null)
is "status: an anonymous rule is found by its name" "$(j '@.firewall.section')" cfg0a1b2c
is "status: ... with its own state" "$(j '@.firewall.enabled')" false

# No bind or port in agent.conf.
cp "$C/agent.conf" /tmp/agent.conf.save
grep -v '^port\|^bind' /tmp/agent.conf.save > "$C/agent.conf"
OUT=$(call status < /dev/null)
is "status: default port" "$(j '@.listen.port')" 7443
is "status: the default port is flagged" "$(j '@.listen.port_is_default')" true
is "status: no bind is every address" "$(j '@.listen.bind_text')" "every address"
# A port set only inside a [profile] section is not the agent's port.
printf '%s\n' '[profile x]' 'port = 9' >> "$C/agent.conf"
OUT=$(call status < /dev/null)
is "status: a port in a section is not the listening port" "$(j '@.listen.port')" 7443
cp /tmp/agent.conf.save "$C/agent.conf"

# --- files --------------------------------------------------------------------
OUT=$(call files < /dev/null)
check "files: valid JSON" jshn -r "$OUT"
is "files: the list, in order, and nothing else" "$(j '@.files[*].name' | tr '\n' ' ')" \
   'agent.conf scripts.conf scripts.d/10-apps.conf scripts.d/20-more.conf profiles.d/web.conf '
is "files: agent.conf group" "$(j '@.files[0].group')" agent
is "files: agent.conf size" "$(j '@.files[0].size')" "$(wc -c < "$C/agent.conf" | tr -d ' ')"
check "files: a modification time" sh -c '[ "$1" -gt 1000000000 ]' sh "$(j '@.files[0].mtime')"
is "files: agent.conf defines profiles" "$(j '@.files[0].profiles[*]' | tr '\n' ' ')" 'default netadmin '
is "files: agent.conf defines no scripts" "$(j '@.files[0].scripts[*]' | wc -l | tr -d ' ')" 0
is "files: scripts.conf defines scripts" "$(j '@.files[1].scripts[*]' | tr '\n' ' ')" 'hello wg-psk-set '
is "files: a scripts.d file defines its scripts" "$(j '@.files[2].scripts[*]' | tr '\n' ' ')" 'alpha beta '
is "files: the second scripts.d file" "$(j '@.files[3].scripts[*]' | tr '\n' ' ')" 'gamma '
is "files: a profiles.d file defines its profile" "$(j '@.files[4].profiles[*]' | tr '\n' ' ')" 'web '
is "files: its group" "$(j '@.files[4].group')" profiles
is "files: the directory" "$(j '@.directory')" /etc/ctrl-exec-agent
check "files: no key, certificate or state file named" sh -c '! echo "$1" | grep -q "agent.key\|agent.crt\|ca.crt\|state\|ignored\|hidden\|link.conf\|subdir"' sh "$OUT"
check "files: no content in the list" sh -c '! echo "$1" | grep -q "hunter2\|KEYMATERIAL"' sh "$OUT"
rm -rf "$C/scripts.d" "$C/profiles.d"
OUT=$(call files < /dev/null)
is "files: missing directories are not an error" "$(j '@.files[*].name' | tr '\n' ' ')" 'agent.conf scripts.conf '
make_dirs

# --- file ---------------------------------------------------------------------
getfile() { printf '{"name":"%s"}' "$1" | call file; }
OUT=$(getfile agent.conf)
check "file: valid JSON" jshn -r "$OUT"
is "file: name" "$(j '@.name')" agent.conf
is "file: size" "$(j '@.size')" "$(wc -c < "$C/agent.conf" | tr -d ' ')"
is "file: not truncated" "$(j '@.truncated')" false
CONTENT=$(j '@.content')
has() { printf '%s\n' "$CONTENT" | grep -qxF -- "$1"; }
check "file: a normal line is untouched (port)" has 'port = 7444'
check "file: a normal line is untouched (cert)" has 'cert = /etc/ctrl-exec-agent/agent.crt'
check "file: key = path is untouched (the key is the agent's key path, not a secret)" has 'key  = /etc/ctrl-exec-agent/agent.key'
check "file: a comment is untouched" has '# a_secret = hunter2-commented'
check "file: a section header is untouched" has '[profile netadmin]'
check "file: a token line is redacted" has 'auth_token = [redacted]'
check "file: a password line is redacted, any case, no spaces" has 'Password= [redacted]'
check "file: a psk line is redacted, keeping the indentation and key" has '   wg_PSK   = [redacted]'
check "file: a passphrase line is redacted" has 'passphrase = [redacted]'
check "file: a secret line is redacted" has 'client_secret= [redacted]'
check "file: no secret value in the answer" sh -c '! echo "$1" | grep -q "hunter2-\(token\|password\|psk\|passphrase\|secret\)"' sh "$OUT"
is "file: the count of redacted lines" "$(j '@.redacted')" 5
OUT=$(getfile profiles.d/web.conf)
CONTENT=$(j '@.content')
check "file: a profiles.d token is redacted" has 'api_token = [redacted]'
check "file: ... and its other lines are not" has 'run_as = www'
OUT=$(getfile scripts.d/10-apps.conf)
CONTENT=$(j '@.content')
check "file: a scripts.d file is shown whole" has 'alpha = /opt/a.sh'
is "file: nothing redacted there" "$(j '@.redacted')" 0
OUT=$(getfile scripts.conf)
CONTENT=$(j '@.content')
check "file: a script named with psk has its line redacted (the rule applies to every file)" has 'wg-psk-set = [redacted]'

for n in agent.key agent.crt ca.crt /etc/passwd "$C/agent.conf" ../agent.conf scripts.d/../agent.key "scripts.d/../../x" \
         state/ctrl-exec-dispatchers state scripts.d scripts.d/ignored.txt scripts.d/.hidden.conf scripts.d/link.conf \
         scripts.d/subdir.conf scripts.d/10-apps.conf/ scripts.d//10-apps.conf ./agent.conf AGENT.CONF "agent.conf " \
         'agent.conf;touch /tmp/pwned' '$(touch /tmp/pwned)' '`touch /tmp/pwned`' '*' 'scripts.d/*.conf' 'profiles.d/web.conf*' nosuch.conf ""; do
    OUT=$(getfile "$n")
    if [ -n "$(j '@.error')" ] && [ -z "$(j '@.content')" ]; then ok "file: refuses '$n'"; else nok "file: did not refuse '$n'"; fi
done
OUT=$(printf '' | call file)
check "file: no input is refused" sh -c '[ -n "$(jsonfilter -s "$1" -e @.error)" ]' sh "$OUT"
OUT=$(printf '%s' '{bad json' | call file)
check "file: bad JSON is refused" sh -c '[ -n "$(jsonfilter -s "$1" -e @.error)" ]' sh "$OUT"
OUT=$(printf '%s' '{"path":"/etc/passwd"}' | call file)
check "file: a path argument is not a name" sh -c '[ -n "$(jsonfilter -s "$1" -e @.error)" ] && [ -z "$(jsonfilter -s "$1" -e @.content)" ]' sh "$OUT"
OUT=$(printf '%s' '{"name":["agent.conf"]}' | call file)
check "file: a name that is not a string is refused" sh -c '[ -z "$(jsonfilter -s "$1" -e @.content)" ]' sh "$OUT"
check "file: a shell metacharacter in a name ran nothing" [ ! -e /tmp/pwned ]

# A file over the cap is cut and says so.
big=$C/scripts.d/30-big.conf
: > "$big"
i=0
while [ "$i" -lt 6000 ]; do echo "padding-$i = /opt/pad.sh # 0123456789012345678901234567890123456789" >> "$big"; i=$((i + 1)); done
OUT=$(getfile scripts.d/30-big.conf)
is "file: a large file is flagged truncated" "$(j '@.truncated')" true
check "file: ... and cut at the cap" sh -c '[ "$(jsonfilter -s "$1" -e @.content | wc -c)" -le 32800 ]' sh "$OUT"
rm -f "$big"

# --- nothing was written ---------------------------------------------------------
# Every method again, every stub variant and every refusal, between two
# snapshots of the fake root (names, contents, modes and times).
snapshot > /tmp/before.txt
call status < /dev/null > /dev/null
STUB_PAIRED_RC=1 call status < /dev/null > /dev/null
STUB_PAIRED_RC=2 call status < /dev/null > /dev/null
STUB_DOCTOR=garbage call status < /dev/null > /dev/null
UCI_DB=/tmp/uci.none call status < /dev/null > /dev/null
call files < /dev/null > /dev/null
for n in agent.conf scripts.conf scripts.d/10-apps.conf scripts.d/20-more.conf profiles.d/web.conf agent.key ../agent.conf; do
    getfile "$n" > /dev/null
done
snapshot > /tmp/after.txt
check "no method wrote anything: the fake root is as it was (names, contents, modes, times)" cmp /tmp/before.txt /tmp/after.txt
is "the snapshot saw the fixture" "$([ "$(wc -l < /tmp/before.txt)" -gt 40 ] && echo yes)" yes
is "the stubs were called, and only with read-only commands" \
   "$(grep -cv '^init [a-z]* \(running\|enabled\)$\|^agent \(paired\|list-dispatchers\|doctor --json\|--version\)$\|^uci \(-q \)\?\(show\|get\) ' /tmp/calls.log)" 0
is "the calls made" "$(sed -e 's/^uci .*/uci/' /tmp/calls.log | sort -u | tr '\n' ',')" \
   'agent doctor --json,agent list-dispatchers,agent paired,init agent enabled,init agent running,init executor enabled,init executor running,uci,'

echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
