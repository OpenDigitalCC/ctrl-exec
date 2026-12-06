#!/bin/sh
# openwrt/test-ipk-inside.sh - checks the ctrl-exec-agent package in the
# OpenWrt image (T-103, T-129). Runs INSIDE the container that
# openwrt/test-ipk.sh or openwrt/test-apk.sh starts: $1 is the package, $2 the
# same package with a higher version (the upgrade), $3 its format: ipk (opkg,
# 24.10; the default) or apk (apk-tools 3, 25.12+). The checks are the same
# for both; only the package manager's commands differ (the pm_ functions).
# Needs network for the feeds (downloads.openwrt.org).
#
# What a container cannot show: procd does not run here, so no service is
# started by procd; the init scripts' own start_service code is run directly
# where it matters. POSIX sh (busybox ash).
set -u

IPK=$1
IPK_UP=$2
FMT=${3:-ipk}
LUCI=${4:-}
case "$FMT" in
    ipk)
        pm_update()  { opkg update; }
        pm_install() { opkg install "$1"; }
        pm_remove()  { opkg remove ctrl-exec-agent; }
        pm_installed() { opkg status ctrl-exec-agent | grep -q installed; }
        pm_version() { opkg info ctrl-exec-agent | sed -n 's/^Version: //p' | head -n 1; }
        pm_deps()    { opkg info ctrl-exec-agent | sed -n 's/^Depends: //p' | tr -d ' ' | tr ',' ' '; }
        pm_dep_installed() { opkg info "$1" | grep -q '^Status: .* installed'; }
        pm_dep_version()   { opkg info "$1" | sed -n 's/^Version: //p' | head -n 1; }
        pm_luci_installed() { opkg status luci-app-ctrl-exec | grep -q installed; }
        pm_luci_deps()      { opkg info luci-app-ctrl-exec | sed -n 's/^Depends: //p' | tr -d ' ' | tr ',' ' '; }
        pm_remove_luci()    { opkg remove luci-app-ctrl-exec; }
        ;;
    apk)
        # A package file is not signed by a key the router trusts.
        pm_update()  { apk update; }
        pm_install() { apk add --allow-untrusted "$1"; }
        pm_remove()  { apk del ctrl-exec-agent; }
        pm_installed() { apk info -e ctrl-exec-agent; }
        pm_version() { apk query --fields version --installed ctrl-exec-agent | sed -n 's/^Version: //p' | head -n 1; }
        pm_deps()    { apk info -R ctrl-exec-agent | sed '1d; /^$/d' | tr '\n' ' '; }
        pm_dep_installed() { apk info -e "$1"; }
        pm_dep_version()   { apk query --fields version --installed "$1" | sed -n 's/^Version: //p' | head -n 1; }
        pm_luci_installed() { apk info -e luci-app-ctrl-exec; }
        pm_luci_deps()      { apk info -R luci-app-ctrl-exec | sed '1d; /^$/d' | tr '\n' ' '; }
        pm_remove_luci()    { apk del luci-app-ctrl-exec; }
        ;;
    *) echo "unknown package format: $FMT" >&2; exit 2 ;;
esac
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
# mode owner:group of a path (lstat), via perl (busybox has no stat -c here).
mog() {
    perl -e '@s = lstat($ARGV[0]) or exit 1;
             printf "%o %s:%s\n", $s[2] & 07777, scalar getpwuid($s[4]), scalar getgrgid($s[5])' "$1"
}
expect_mog() { # expect_mog <path> <mode owner:group>
    got=$(mog "$1" 2>/dev/null)
    if [ "$got" = "$2" ]; then ok "$1 is $2"; else nok "$1 is '$got', want '$2'"; fi
}
rules() { uci -q show firewall | grep -c "\.name='Allow-ctrl-exec-agent'"; }
# The whole of the rule named Allow-ctrl-exec-agent, as uci shows it.
rule_state() {
    s=$(uci -q show firewall | sed -n "s/^\(firewall\.[^.]*\)\.name='Allow-ctrl-exec-agent'$/\1/p")
    [ -n "$s" ] && uci -q show "$s"
}

echo "== image: $(sed -n "s/^DISTRIB_DESCRIPTION='\(.*\)'/\1/p" /etc/openwrt_release), arch $(sed -n "s/^DISTRIB_ARCH='\(.*\)'/\1/p" /etc/openwrt_release)"

# What /etc/init.d/boot makes on a running router (procd does not run here).
mkdir -p /var/lock /var/run /tmp/.uci
[ -e /run ] || ln -s /var/run /run

# A directory where the agent's state goes, as a tarball install or a pairing
# before the package leaves it: the package must move it onto flash.
mkdir -p /var/lib/ctrl-exec-agent
echo "0123abcd dispatcher-pre" > /var/lib/ctrl-exec-agent/ctrl-exec-dispatchers

echo "== $FMT: update the package lists"
pm_update > /tmp/pm-update.log 2>&1 || { cat /tmp/pm-update.log; nok "package list update"; exit 1; }

# NO_WAN_ZONE=1: a router with no wan zone. Delete the zone(s) named wan; the
# package must then add no firewall rule (T-117).
if [ -n "${NO_WAN_ZONE:-}" ]; then
    for z in $(uci -q show firewall | sed -n "s/^\(firewall\.[^.=]*\)=zone$/\1/p"); do
        [ "$(uci -q get "$z.name")" = wan ] && uci delete "$z"
    done
    uci commit firewall
    check "the image's wan zone is gone" sh -c '! uci -q show firewall | grep -q "\.name=.wan.$"'
fi

echo "== install $IPK ($FMT)"
if pm_install "$IPK" > /tmp/install.log 2>&1; then ok "$FMT install"; else nok "$FMT install"; fi
cat /tmp/install.log
VER_A=$(pm_version)

# fw4's own check of the firewall config: it must not call our rule invalid
# (src 'wan' with no wan zone). A disabled rule is reported as ignored, which is
# expected; the image's own rules may warn once the zone is deleted (NO_WAN_ZONE).
fw4_out=$(fw4 check 2>&1); fw4_rc=$?
echo "fw4 check (exit $fw4_rc): $fw4_out" | head -n 20
check "fw4 check: no invalid value in the ctrl-exec rule" sh -c '! echo "$1" | grep -q "ctrl_exec_agent.*invalid value"' sh "$fw4_out"
check "fw4 check ran (it read the firewall config)" sh -c 'echo "$1" | grep -q "Section\|netlink\|ubus"' sh "$fw4_out"

if [ -n "${NO_WAN_ZONE:-}" ]; then
    check "no wan zone: no firewall rule for 7443" [ "$(rules)" = 0 ]
    check "no wan zone: no ctrl_exec_agent section" sh -c '! uci -q get firewall.ctrl_exec_agent'
    echo "== $PASS passed, $FAIL failed"
    [ "$FAIL" -eq 0 ]
    exit
fi


echo "== Depends: each from the feeds, installed"
deps=$(pm_deps)
check "the package declares its dependencies" [ -n "$deps" ]
for d in $deps; do
    v=$(pm_dep_version "$d")
    if pm_dep_installed "$d" > /dev/null 2>&1; then
        ok "dependency $d $v installed"
    else
        nok "dependency $d not installed"
    fi
done
echo "ctrl-exec-agent $VER_A installed"
if [ "$FMT" = apk ]; then
    check "apk: the file list OpenWrt reads is installed" grep -qx /etc/init.d/ctrl-exec-agent /lib/apk/packages/ctrl-exec-agent.list
    check "apk: the service user file is installed" grep -qx 'ctrl-exec-agent=9443:ctrl-exec-agent=9443' /lib/apk/packages/ctrl-exec-agent.rusers
fi

echo "== files and modes"
expect_mog /usr/bin/ctrl-exec-agent          "755 root:root"
expect_mog /usr/sbin/ctrl-exec-executor      "755 root:root"
expect_mog /etc/init.d/ctrl-exec-agent       "755 root:root"
expect_mog /etc/init.d/ctrl-exec-executor    "755 root:root"
expect_mog /usr/lib/ctrl-exec/JSON.pm        "644 root:root"
expect_mog /usr/lib/ctrl-exec/Exec/Agent/Server.pm "644 root:root"
expect_mog /etc/ctrl-exec-agent              "750 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/agent.conf   "640 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/scripts.conf "640 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/profiles.d  "750 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/scripts.d   "750 root:ctrl-exec-agent"
check "profiles.d and scripts.d are empty (T-137)" sh -c '[ -z "$(ls -A /etc/ctrl-exec-agent/profiles.d)" ] && [ -z "$(ls -A /etc/ctrl-exec-agent/scripts.d)" ]'
expect_mog /etc/ctrl-exec-agent/state        "750 ctrl-exec-agent:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/state/runs   "750 ctrl-exec-agent:ctrl-exec-agent"
expect_mog /opt/ctrl-exec-scripts            "755 root:root"
expect_mog /opt/ctrl-exec-scripts/ctrl-exec-demonstrator.sh "755 root:root"
check "cea links to ctrl-exec-agent" [ "$(readlink /usr/bin/cea)" = ctrl-exec-agent ]
check "/var/lib/ctrl-exec-agent links to /etc/ctrl-exec-agent/state" \
    [ "$(readlink /var/lib/ctrl-exec-agent)" = /etc/ctrl-exec-agent/state ]
check "the earlier state was moved onto flash" \
    grep -q dispatcher-pre /etc/ctrl-exec-agent/state/ctrl-exec-dispatchers
check "agent.conf is the example" cmp /etc/ctrl-exec-agent/agent.conf /usr/share/ctrl-exec/examples/agent.conf.example
check "init scripts point at /usr/bin and /usr/sbin" \
    grep -q '^AGENT_BIN="/usr/bin/ctrl-exec-agent"' /etc/init.d/ctrl-exec-agent
check "executor init points at /usr/sbin" \
    grep -q '^EXECUTOR_BIN="/usr/sbin/ctrl-exec-executor"' /etc/init.d/ctrl-exec-executor
check "agent init enabled (S95)"    [ -L /etc/rc.d/S95ctrl-exec-agent ]
check "executor init enabled (S94)" [ -L /etc/rc.d/S94ctrl-exec-executor ]
check "service user uid 9443"  grep -q '^ctrl-exec-agent:x:9443:9443:' /etc/passwd
check "service group gid 9443" grep -q '^ctrl-exec-agent:x:9443:' /etc/group
check "sysupgrade keeps the config and scripts" grep -qx /etc/ctrl-exec-agent/ /lib/upgrade/keep.d/ctrl-exec-agent
check "uci-defaults script ran and was removed" [ ! -e /etc/uci-defaults/99-ctrl-exec-agent ]
check "the first-boot setup script ran at install and was removed (T-136)" [ ! -e /etc/uci-defaults/98-ctrl-exec-agent-setup ]
expect_mog /usr/lib/ctrl-exec/ctrl-exec-agent-setup "755 root:root"
expect_mog /usr/lib/ctrl-exec/ctrl-exec-agent-cron "755 root:root"
# The hourly adoption entry (T-151): in the root crontab exactly once, with the
# staged-only command, and cron enabled.
adopt_lines() { grep -c '# ctrl-exec-agent-adopt$' /etc/crontabs/root 2>/dev/null; }
check "the hourly adoption cron entry is installed once (T-151)" [ "$(adopt_lines)" = 1 ]
check "it runs hourly and only restarts when a cert is staged" \
    grep -qx '17 \* \* \* \* /usr/bin/ctrl-exec-agent cert-staged && /etc/init.d/ctrl-exec-agent restart # ctrl-exec-agent-adopt' /etc/crontabs/root
check "cron is enabled at boot" sh -c 'ls /etc/rc.d/S*cron >/dev/null 2>&1'
echo '0 3 * * * /bin/true # operator line' >> /etc/crontabs/root
expect_mog /etc/ctrl-exec-upgrade            "700 root:root"
check "the install prints the pairing note once" sh -c '[ "$(grep -c "ctrl-exec-agent: installed. Review" /tmp/install.log)" = 1 ]'
check "one firewall rule for 7443" [ "$(rules)" = 1 ]
rule_state
check "the rule is the named section ctrl_exec_agent" [ "$(uci -q get firewall.ctrl_exec_agent)" = rule ]
check "the rule is added disabled (enabled='0')" [ "$(uci -q get firewall.ctrl_exec_agent.enabled)" = 0 ]
check "the rule has no src_ip" sh -c '! uci -q get firewall.ctrl_exec_agent.src_ip'
rule_is_7443() {
    r=firewall.ctrl_exec_agent
    [ "$(uci -q get $r.src)/$(uci -q get $r.proto)/$(uci -q get $r.dest_port)/$(uci -q get $r.target)" = wan/tcp/7443/ACCEPT ]
}
check "the rule is tcp 7443 from wan, ACCEPT" rule_is_7443
check "the install says how to open it" grep -q "uci set firewall.ctrl_exec_agent.enabled='1'" /tmp/install.log

echo "== the executor"
/usr/sbin/ctrl-exec-executor > /tmp/exe-usage.txt 2>&1
check "executor runs (usage, exit 1)" grep -q '^usage: ctrl-exec-executor resolve' /tmp/exe-usage.txt
check "executor is static (no dynamic loader named)" sh -c '! grep -q ld-musl /usr/sbin/ctrl-exec-executor'
cat > /opt/ctrl-exec-scripts/t103-id.sh <<'EOF'
#!/bin/sh
echo "uid=$(id -u) args=$*"
EOF
chmod 755 /opt/ctrl-exec-scripts/t103-id.sh
echo "t103-id = /opt/ctrl-exec-scripts/t103-id.sh" >> /etc/ctrl-exec-agent/scripts.conf
/usr/sbin/ctrl-exec-executor resolve /etc/ctrl-exec-agent/agent.conf /etc/ctrl-exec-agent/scripts.conf t103-id > /tmp/resolve.txt 2>&1
cat /tmp/resolve.txt
check "executor resolve names the script" grep -q /opt/ctrl-exec-scripts/t103-id.sh /tmp/resolve.txt
/usr/sbin/ctrl-exec-executor check-path /opt/ctrl-exec-scripts/t103-id.sh > /tmp/cp.txt 2>&1
check "executor check-path accepts the root-owned script" [ $? -eq 0 ]

# The executor as /etc/init.d/ctrl-exec-executor runs it (procd's command).
mkdir -p /run/ctrl-exec-agent
chmod 755 /run/ctrl-exec-agent
/usr/sbin/ctrl-exec-executor serve /run/ctrl-exec-agent/exec.sock \
    /etc/ctrl-exec-agent/agent.conf /etc/ctrl-exec-agent/scripts.conf ctrl-exec-agent \
    > /tmp/executor.log 2>&1 &
EXE_PID=$!
sleep 1
expect_mog /run/ctrl-exec-agent/exec.sock "600 ctrl-exec-agent:ctrl-exec-agent"

echo "== the agent"
# Every agent module loads with only the package's Depends installed (some are
# required at run time, not at start).
for f in /usr/lib/ctrl-exec/Exec/Agent/*.pm; do
    m=$(echo "${f#/usr/lib/ctrl-exec/}" | sed 's,/,::,g; s,\.pm$,,')
    if perl -I/usr/lib/ctrl-exec -e "require $m" > /tmp/load.txt 2>&1; then
        ok "$m loads"
    else
        nok "$m loads: $(head -n 1 /tmp/load.txt)"
    fi
done
/usr/bin/ctrl-exec-agent --version > /tmp/ver.txt 2>&1
cat /tmp/ver.txt
check "agent --version is the package version" \
    grep -qx "ctrl-exec-agent $VER_A" /tmp/ver.txt
/usr/bin/ctrl-exec-agent self-check > /tmp/self-check.txt 2>&1
SC=$?
cat /tmp/self-check.txt
check "self-check exits 0" [ "$SC" -eq 0 ]
check "self-check: executor OK" grep -q 'Executor: OK (/run/ctrl-exec-agent/exec.sock)' /tmp/self-check.txt
/usr/bin/ctrl-exec-agent doctor > /tmp/doctor.txt 2>&1
cat /tmp/doctor.txt
check "doctor runs (no missing module)" sh -c "! grep -q \"Can't locate\" /tmp/doctor.txt"
check "doctor reports" grep -qi 'not paired\|pair' /tmp/doctor.txt

echo "== a run through the executor (the agent's own client)"
perl -I/usr/lib/ctrl-exec -MExec::Agent::ExecClient -e '
    my $r = Exec::Agent::ExecClient::run(socket => "/run/ctrl-exec-agent/exec.sock",
        script => "t103-id", args => ["a1"], reqid => "t103", dispatcher_id => "t103");
    printf "exit=%s\nstdout=%s\nstderr=%s\nerror=%s\n", map { $_ // "" } @$r{qw(exit stdout stderr error)};
' > /tmp/run.txt 2>&1
cat /tmp/run.txt
check "the run exits 0" grep -qx 'exit=0' /tmp/run.txt
check "the script ran as nobody (the default profile), with its argument" \
    grep -qx 'stdout=uid=65534 args=a1' /tmp/run.txt
kill "$EXE_PID" 2>/dev/null
wait "$EXE_PID" 2>/dev/null
echo "-- executor log"; cat /tmp/executor.log

echo "== reboot: /var is RAM, the init script makes the state link again"
rm -f /var/lib/ctrl-exec-agent
/etc/init.d/ctrl-exec-agent start > /tmp/start.txt 2>&1
check "state link made again by the init script" \
    [ "$(readlink /var/lib/ctrl-exec-agent)" = /etc/ctrl-exec-agent/state ]
check "the trust map is still there" grep -q dispatcher-pre /var/lib/ctrl-exec-agent/ctrl-exec-dispatchers

echo "== a router without the state directory: the init script makes it (T-139)"
mkdir -p /tmp/stub
printf '%s\n' '#!/bin/sh' 'echo "$*" >> /tmp/logger.out' > /tmp/stub/logger
chmod 755 /tmp/stub/logger
mv /etc/ctrl-exec-agent/state /tmp/state.t139
rm -f /var/lib/ctrl-exec-agent /tmp/logger.out
PATH=/tmp/stub:$PATH /etc/init.d/ctrl-exec-agent start > /tmp/start139.txt 2>&1
check "the state directory is made at start" [ -d /etc/ctrl-exec-agent/state ]
expect_mog /etc/ctrl-exec-agent/state "750 ctrl-exec-agent:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/state/runs "750 ctrl-exec-agent:ctrl-exec-agent"
check "the /var/lib link is made" [ "$(readlink /var/lib/ctrl-exec-agent)" = /etc/ctrl-exec-agent/state ]
check "the init script logs that the state directory was missing and made" \
    grep -q "State directory /etc/ctrl-exec-agent/state was missing and was made" /tmp/logger.out
/usr/bin/ctrl-exec-agent paired > /dev/null 2>&1
check "paired exits 1 with no certificates" [ $? -eq 1 ]
for f in agent.crt agent.key ca.crt; do : > /etc/ctrl-exec-agent/$f; done
/usr/bin/ctrl-exec-agent paired > /dev/null 2> /tmp/paired.err
check "paired exits 2 with certificates and no trusted-dispatcher map" [ $? -eq 2 ]
check "and says so on stderr" grep -q "no trusted dispatcher" /tmp/paired.err
rm -f /tmp/logger.out
PATH=/tmp/stub:$PATH /etc/init.d/ctrl-exec-agent start > /tmp/start139.txt 2>&1
check "the init script names the state and does not start" \
    grep -qF "paired certificates present but no trusted dispatcher (state lost?) - not starting; pair again with ctrl-exec-agent request-pairing --dispatcher <host>" /tmp/logger.out
check "and does not say Not paired" sh -c '! grep -q "Not paired" /tmp/logger.out'
echo "3ea t139" > /etc/ctrl-exec-agent/state/ctrl-exec-dispatchers
/usr/bin/ctrl-exec-agent paired > /dev/null 2>&1
check "paired exits 0 once a dispatcher is trusted" [ $? -eq 0 ]
rm -f /etc/ctrl-exec-agent/agent.crt /etc/ctrl-exec-agent/agent.key /etc/ctrl-exec-agent/ca.crt
rm -rf /etc/ctrl-exec-agent/state /var/lib/ctrl-exec-agent
mv /tmp/state.t139 /etc/ctrl-exec-agent/state
ln -s /etc/ctrl-exec-agent/state /var/lib/ctrl-exec-agent

echo "== pairing before the agent's first start: the state link is made, not a RAM directory (T-139)"
rm -f /var/lib/ctrl-exec-agent
perl -I/usr/lib/ctrl-exec -MExec::Agent::AgentPairing -e \
    'Exec::Agent::AgentPairing::write_pending_request(code => "123456", code_version => 2, reqid => "r139", dispatcher => "d", name => "n") or exit 1' \
    > /tmp/pend139.txt 2>&1
check "the pending request is written before the first start" [ $? -eq 0 ]
check "/var/lib/ctrl-exec-agent is made as the link to flash" [ "$(readlink /var/lib/ctrl-exec-agent)" = /etc/ctrl-exec-agent/state ]
check "the pending request file is on flash" [ -f /etc/ctrl-exec-agent/state/pairing-request ]
rm -f /etc/ctrl-exec-agent/state/pairing-request

# --- luci-app-ctrl-exec beside the agent (T-140) --------------------------------
# Only when the test was given the package (test-ipk.sh / test-apk.sh <agent>
# <luci>). Installed beside the agent, checked, then removed again before the
# agent's own remove / reinstall / upgrade checks go on. procd does not run
# here, so rpcd's reload by the post-install script has no effect; ubusd and
# rpcd are started by hand afterwards, which is what a router's boot does, and
# the backend is called through ubus the way LuCI calls it.
if [ -n "${LUCI:-}" ]; then
echo "== luci-app-ctrl-exec beside the agent (T-140)"
# A script whose name holds psk: its line is redacted (the rule applies to every file).
printf '%s\n' 't140-psk-set = /opt/ctrl-exec-scripts/t103-id.sh' > /etc/ctrl-exec-agent/scripts.d/t140.conf
chmod 640 /etc/ctrl-exec-agent/scripts.d/t140.conf
chown root:ctrl-exec-agent /etc/ctrl-exec-agent/scripts.d/t140.conf
mkdir -p /tmp/luci-modulecache
echo stale > /tmp/luci-indexcache.json
echo stale > /tmp/luci-modulecache/stale
if pm_install "$LUCI" > /tmp/luci-install.log 2>&1; then ok "$FMT install of luci-app-ctrl-exec"; else nok "$FMT install of luci-app-ctrl-exec"; fi
cat /tmp/luci-install.log
check "luci-app-ctrl-exec is installed" pm_luci_installed
check "luci-base is installed (its dependency, from the feeds)" pm_dep_installed luci-base
check "jshn is installed" pm_dep_installed jshn
pm_luci_deps > /tmp/luci-deps.txt 2>&1
check "the package depends on the agent, luci-base and jshn" sh -c 'grep -q ctrl-exec-agent /tmp/luci-deps.txt && grep -q luci-base /tmp/luci-deps.txt && grep -q jshn /tmp/luci-deps.txt'
BE=/usr/libexec/rpcd/luci.ctrl-exec
ACL=/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json
MENU=/usr/share/luci/menu.d/luci-app-ctrl-exec.json
VIEW=/www/luci-static/resources/view/ctrl-exec/status.js
expect_mog $BE   "755 root:root"
expect_mog $ACL  "644 root:root"
expect_mog $MENU "644 root:root"
expect_mog $VIEW "644 root:root"
expect_mog /www/luci-static/resources/view/ctrl-exec "755 root:root"
check "the stale LuCI index cache was cleared by the post-install" [ ! -e /tmp/luci-indexcache.json ]
check "the stale LuCI module cache was cleared by the post-install" [ ! -e /tmp/luci-modulecache/stale ]
if [ "$FMT" = apk ]; then
    check "apk: the file list names the backend" grep -qx "$BE" /lib/apk/packages/luci-app-ctrl-exec.list
fi
check "the ACL is valid JSON" sh -c 'jshn -r "$(cat "$1")"' sh $ACL
check "the menu is valid JSON" sh -c 'jshn -r "$(cat "$1")"' sh $MENU
is "the ACL grants the three methods of luci.ctrl-exec" \
   "$(jsonfilter -i $ACL -e '@["luci-app-ctrl-exec"].read.ubus["luci.ctrl-exec"][*]' | tr '\n' ' ')" 'status files file '
check "the ACL has no write section" sh -c '[ -z "$(jsonfilter -i "$1" -e "@[\"luci-app-ctrl-exec\"].write")" ]' sh $ACL
check "the ACL has no uci or file grant" sh -c '[ -z "$(jsonfilter -i "$1" -e "@[\"luci-app-ctrl-exec\"].read.uci")" ] && [ -z "$(jsonfilter -i "$1" -e "@[\"luci-app-ctrl-exec\"].read.file")" ]' sh $ACL
is "the menu entry is Status > ctrl-exec" "$(jsonfilter -i $MENU -e '@["admin/status/ctrl-exec"].title')" ctrl-exec
is "the menu opens the view" "$(jsonfilter -i $MENU -e '@["admin/status/ctrl-exec"].action.path')" ctrl-exec/status
is "the menu needs the ACL" "$(jsonfilter -i $MENU -e '@["admin/status/ctrl-exec"].depends.acl[0]')" luci-app-ctrl-exec
check "the view is a LuCI view (requires view and rpc, extends view)" sh -c "grep -q \"^'require view';\" $VIEW && grep -q \"^'require rpc';\" $VIEW && grep -q 'view.extend' $VIEW"
check "the view calls only luci.ctrl-exec" sh -c "! grep -o \"object: '[^']*'\" $VIEW | grep -v \"object: 'luci.ctrl-exec'\""
check "the view loads nothing from outside (no http:// or https:// URL)" sh -c "! grep -q 'https\\?://' $VIEW"

# The backend by hand, against the real agent.
sh $BE list > /tmp/luci-list.json 2>&1
check "the backend answers list" sh -c '[ "$(jsonfilter -i /tmp/luci-list.json -e @.file.name)" = str ]'
sh $BE call status < /dev/null > /tmp/luci-status.json 2>/tmp/luci-status.err
check "call status gives JSON" sh -c 'jshn -r "$(cat /tmp/luci-status.json)"'
cat /tmp/luci-status.json
is "status: the agent's version" "$(jsonfilter -i /tmp/luci-status.json -e @.version)" "$VER_A"
is "status: not paired (a fresh install)" "$(jsonfilter -i /tmp/luci-status.json -e @.pairing.state)" not-paired
is "status: the agent is installed" "$(jsonfilter -i /tmp/luci-status.json -e @.agent.installed)" true
is "status: the agent is enabled at boot" "$(jsonfilter -i /tmp/luci-status.json -e @.agent.enabled)" true
is "status: the listening port is the example's" "$(jsonfilter -i /tmp/luci-status.json -e @.listen.port)" 7443
is "status: the firewall rule is there" "$(jsonfilter -i /tmp/luci-status.json -e @.firewall.present)" true
is "status: ... and disabled, as the package adds it" "$(jsonfilter -i /tmp/luci-status.json -e @.firewall.enabled)" false
is "status: the doctor result is the agent's own" "$(jsonfilter -i /tmp/luci-status.json -e @.doctor.program)" ctrl-exec-agent
check "status: the doctor reports the unpaired agent" sh -c 'jsonfilter -i /tmp/luci-status.json -e "@.doctor.findings[*].what" | grep -qi "pair"'
sh $BE call files < /dev/null > /tmp/luci-files.json 2>&1
is "files: the list on the router" "$(jsonfilter -i /tmp/luci-files.json -e '@.files[*].name' | tr '\n' ' ')" \
   'agent.conf scripts.conf scripts.d/t140.conf '
is "files: what scripts.conf defines (the executor test's entry)" "$(jsonfilter -i /tmp/luci-files.json -e '@.files[1].scripts[*]' | tr '\n' ' ')" 't103-id '
is "files: what the scripts.d file defines" "$(jsonfilter -i /tmp/luci-files.json -e '@.files[2].scripts[*]' | tr '\n' ' ')" 't140-psk-set '
printf '{"name":"scripts.d/t140.conf"}' | sh $BE call file > /tmp/luci-file.json 2>&1
is "file: the value of a psk-named key is hidden" "$(jsonfilter -i /tmp/luci-file.json -e @.content | grep -c t103-id.sh)" 0
check "file: the key is kept with [redacted]" sh -c 'jsonfilter -i /tmp/luci-file.json -e @.content | grep -qx "t140-psk-set = \[redacted\]"'
is "file: one value was hidden" "$(jsonfilter -i /tmp/luci-file.json -e @.redacted)" 1
printf '{"name":"agent.conf"}' | sh $BE call file > /tmp/luci-file2.json 2>&1
check "file: agent.conf is the example (nothing there to hide)" sh -c '[ "$(jsonfilter -i /tmp/luci-file2.json -e @.redacted)" = 0 ] && jsonfilter -i /tmp/luci-file2.json -e @.content | grep -qx "port = 7443"'
printf '{"name":"../../etc/passwd"}' | sh $BE call file > /tmp/luci-file3.json 2>&1
check "file: a path is refused" sh -c '[ -n "$(jsonfilter -i /tmp/luci-file3.json -e @.error)" ] && [ -z "$(jsonfilter -i /tmp/luci-file3.json -e @.content)" ]'

# Through rpcd and ubus, if this image has them (it does in 24.10 and 25.12).
if command -v rpcd >/dev/null 2>&1 && command -v ubusd >/dev/null 2>&1; then
    mkdir -p /var/run/ubus
    ubusd -s /var/run/ubus/ubus.sock > /tmp/ubusd.log 2>&1 &
    UBUSD_PID=$!
    sleep 1
    rpcd -s /var/run/ubus/ubus.sock > /tmp/rpcd.log 2>&1 &
    RPCD_PID=$!
    sleep 2
    UB="ubus -s /var/run/ubus/ubus.sock"
    check "rpcd registers luci.ctrl-exec from the plugin directory" sh -c "$UB list | grep -qx luci.ctrl-exec"
    $UB -v list luci.ctrl-exec > /tmp/ubus-sig.txt 2>&1
    check "ubus shows the three methods" sh -c 'grep -q "\"status\":{}" /tmp/ubus-sig.txt && grep -q "\"files\":{}" /tmp/ubus-sig.txt && grep -q "\"file\":{\"name\":\"String\"}" /tmp/ubus-sig.txt'
    $UB call luci.ctrl-exec files > /tmp/ubus-files.json 2>&1
    is "ubus call files: the same list" "$(jsonfilter -i /tmp/ubus-files.json -e '@.files[*].name' | tr '\n' ' ')" 'agent.conf scripts.conf scripts.d/t140.conf '
    $UB call luci.ctrl-exec status > /tmp/ubus-status.json 2>&1
    is "ubus call status: the pairing state" "$(jsonfilter -i /tmp/ubus-status.json -e @.pairing.state)" not-paired
    $UB call luci.ctrl-exec file '{"name":"scripts.d/t140.conf"}' > /tmp/ubus-file.json 2>&1
    check "ubus call file: the content, redacted" sh -c 'jsonfilter -i /tmp/ubus-file.json -e @.content | grep -qx "t140-psk-set = \[redacted\]" && ! grep -q t103-id.sh /tmp/ubus-file.json'
    $UB call luci.ctrl-exec file '{"name":"/etc/shadow"}' > /tmp/ubus-file2.json 2>&1
    check "ubus call file: a path is refused" sh -c '[ -n "$(jsonfilter -i /tmp/ubus-file2.json -e @.error)" ]'
    $UB call luci.ctrl-exec file '{"path":"/etc/shadow"}' > /tmp/ubus-file3.json 2>&1
    check "ubus call file: an argument it does not declare is refused by rpcd" sh -c '! grep -q "root:" /tmp/ubus-file3.json'
    kill "$RPCD_PID" "$UBUSD_PID" 2>/dev/null
    wait "$RPCD_PID" "$UBUSD_PID" 2>/dev/null
else
    echo "(rpcd or ubusd is not in this image: the backend was called directly only)"
fi

rm -f /etc/ctrl-exec-agent/scripts.d/t140.conf
mkdir -p /tmp/luci-modulecache
echo stale > /tmp/luci-modulecache/stale
pm_remove_luci > /tmp/luci-remove.log 2>&1
cat /tmp/luci-remove.log
luci_gone() { ! pm_luci_installed; }
check "luci-app-ctrl-exec is removed" luci_gone
check "its files are gone (backend, ACL, menu, view)" sh -c "[ ! -e $BE ] && [ ! -e $ACL ] && [ ! -e $MENU ] && [ ! -e $VIEW ]"
check "the removal cleared the LuCI module cache" [ ! -e /tmp/luci-modulecache/stale ]
check "the agent is still installed after removing the page" pm_installed
check "the agent's configuration is untouched by the page's removal" sh -c '[ -f /etc/ctrl-exec-agent/agent.conf ] && [ -f /etc/ctrl-exec-agent/scripts.conf ]'
fi

rule_as_before() { [ "$(uci -q show firewall.ctrl_exec_agent)" = "$(cat /tmp/rule.before)" ]; }
echo "== the operator opens the rule for two management networks (the INSTALL.md commands)"
uci add_list firewall.ctrl_exec_agent.src_ip='192.0.2.0/24'
uci add_list firewall.ctrl_exec_agent.src_ip='198.51.100.0/24'
uci set firewall.ctrl_exec_agent.enabled='1'
uci commit firewall
rule_state > /tmp/rule.before
cat /tmp/rule.before
check "src_ip holds both networks" grep -qx "firewall.ctrl_exec_agent.src_ip='192.0.2.0/24' '198.51.100.0/24'" /tmp/rule.before
check "the rule is enabled" [ "$(uci -q get firewall.ctrl_exec_agent.enabled)" = 1 ]

echo "== remove, then install again: config intact"
echo "# t103 operator edit" >> /etc/ctrl-exec-agent/agent.conf
cp /etc/ctrl-exec-agent/agent.conf /tmp/agent.conf.before
cp /etc/ctrl-exec-agent/scripts.conf /tmp/scripts.conf.before
pm_remove > /tmp/remove.log 2>&1
cat /tmp/remove.log
pm_not_installed() { ! pm_installed > /dev/null 2>&1; }
check "package removed" pm_not_installed
check "remove took out the package's cron line and only that (T-151)" \
    sh -c '[ "$(grep -c ctrl-exec-agent-adopt /etc/crontabs/root)" = 0 ] && grep -q "# operator line" /etc/crontabs/root'
check "agent binary gone" [ ! -e /usr/bin/ctrl-exec-agent ]
check "init scripts gone" [ ! -e /etc/init.d/ctrl-exec-agent ]
check "agent.conf kept after remove" cmp /etc/ctrl-exec-agent/agent.conf /tmp/agent.conf.before
check "state kept after remove" grep -q dispatcher-pre /etc/ctrl-exec-agent/state/ctrl-exec-dispatchers
check "firewall rule kept after remove" [ "$(rules)" = 1 ]
check "firewall rule unchanged by remove" \
    rule_as_before
if pm_install "$IPK" > /tmp/reinstall.log 2>&1; then ok "reinstall"; else nok "reinstall"; fi
cat /tmp/reinstall.log
check "agent.conf unchanged by reinstall" cmp /etc/ctrl-exec-agent/agent.conf /tmp/agent.conf.before
check "the reinstall put the cron line back once, beside the operator's (T-151)" \
    sh -c '[ "$(grep -c ctrl-exec-agent-adopt /etc/crontabs/root)" = 1 ] && [ "$(grep -c "# operator line" /etc/crontabs/root)" = 1 ]'
check "scripts.conf unchanged by reinstall" cmp /etc/ctrl-exec-agent/scripts.conf /tmp/scripts.conf.before
check "still one firewall rule" [ "$(rules)" = 1 ]
check "the operator's rule unchanged by reinstall (enabled, both networks)" \
    rule_as_before
check "the reinstall does not print the disabled-rule hint" sh -c "! grep -q 'is DISABLED' /tmp/reinstall.log"
expect_mog /etc/ctrl-exec-agent/agent.conf "640 root:ctrl-exec-agent"

echo "== upgrade"
if pm_install "$IPK_UP" > /tmp/upgrade.log 2>&1; then ok "upgrade"; else nok "upgrade"; fi
cat /tmp/upgrade.log
VER_B=$(pm_version)
check "upgraded version installed ($VER_A -> $VER_B)" sh -c '[ -n "$1" ] && [ "$1" != "$2" ]' sh "$VER_B" "$VER_A"
check "agent.conf unchanged by upgrade" cmp /etc/ctrl-exec-agent/agent.conf /tmp/agent.conf.before
check "the upgrade left exactly one cron line (T-151)" [ "$(grep -c ctrl-exec-agent-adopt /etc/crontabs/root)" = 1 ]
check "still one firewall rule after upgrade" [ "$(rules)" = 1 ]
check "the operator's rule unchanged by upgrade" \
    rule_as_before
check "upgrade ran doctor" grep -qi 'doctor\|problem\|note\|pair' /tmp/upgrade.log
check "state link kept" [ "$(readlink /var/lib/ctrl-exec-agent)" = /etc/ctrl-exec-agent/state ]
# test-apk.sh's upgrade is a real build of the next version; test-ipk.sh's is
# the same files under a higher control Version, so only the apk one can show
# the new agent in place.
if [ "$FMT" = apk ]; then
    check "the agent reports the upgraded version" sh -c '/usr/bin/ctrl-exec-agent --version | grep -qx "ctrl-exec-agent $1"' sh "$VER_B"
fi
check "init scripts still enabled after upgrade" sh -c '[ -L /etc/rc.d/S95ctrl-exec-agent ] && [ -L /etc/rc.d/S94ctrl-exec-executor ]'
leftover=$(find /etc /lib/apk /usr -name '*.apk-new' -o -name '*-opkg' 2> /dev/null)
check "the upgrade left no .apk-new / -opkg copies${leftover:+: $leftover}" [ -z "$leftover" ]
check "the upgrade left no uci-defaults script to run at boot" [ ! -e /etc/uci-defaults/99-ctrl-exec-agent ]
check "and no first-boot setup script either" [ ! -e /etc/uci-defaults/98-ctrl-exec-agent-setup ]

echo "== an earlier install's enabled rule (anonymous, no src_ip) is left as it is"
pm_remove > /tmp/remove2.log 2>&1
uci delete firewall.ctrl_exec_agent
uci add firewall rule > /dev/null
uci set firewall.@rule[-1].name='Allow-ctrl-exec-agent'
uci set firewall.@rule[-1].src='wan'
uci set firewall.@rule[-1].dest_port='7443'
uci set firewall.@rule[-1].proto='tcp'
uci set firewall.@rule[-1].target='ACCEPT'
uci commit firewall
rule_state > /tmp/rule.old
if pm_install "$IPK" > /tmp/install3.log 2>&1; then ok "install over an earlier rule"; else nok "install over an earlier rule"; fi
check "still one firewall rule" [ "$(rules)" = 1 ]
check "no named rule added beside it" sh -c '! uci -q get firewall.ctrl_exec_agent'
old_rule_same() { [ "$(rule_state)" = "$(cat /tmp/rule.old)" ]; }
check "the earlier rule is unchanged (still enabled: no enabled='0')" old_rule_same
check "and has no enabled option" sh -c "! grep -q enabled /tmp/rule.old"

echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
