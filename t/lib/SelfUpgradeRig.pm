package SelfUpgradeRig;
# A host for the unit tests of libexec/ctrl-exec-self-upgrade (T-131): a temp
# root (CTRL_EXEC_UPGRADE_ROOT) holding the upgrade directory, agent.conf, the
# pairing files, a live executor socket and a fake /proc in which the test
# process is a handler of a ctrl-exec-executor; and stubs on PATH for id, dpkg
# (--print-architecture; --compare-versions is the real one), dpkg-query,
# apt-get, systemd-run, systemctl, ctrl-exec-agent, logger, sleep and df. The
# stubs keep the host's state in files under $rig->{s} and record every call in
# $rig->{s}/calls. dpkg-deb is the real one, on real (tiny) packages.
#
# State files (under $rig->{s}):
#   installed/<pkg>            version installed ("install ok installed")
#   installed/<pkg>.status     another dpkg status, e.g. "install ok half-configured"
#   svc/<name>.active, .pid    a service and its main pid
#   fail-install-<version>     apt-get install of that version fails
#   broken-<version>           with that agent version installed, the agent will not stay up
#   selfcheck-fail-<version>, selfping-fail-<version>, executor-fail-<version>
#                              that check fails with that agent version
#   doctor-<version>.json      doctor --json output with that agent version
#   nolisten-<version>         with that agent version, nothing listens on the agent port
#   flap-<version>             with that agent version, the agent's main pid changes on each look
#   change-cert-<version>      installing that version rewrites the agent cert
#   no-restart                 the postinst restarts nothing
#   systemd-run-fail           systemd-run fails
#   systemd-run-exec           systemd-run runs the unit's command at once
#   unit-<id>.active           the unit of that run is active
#   units                      list-units output
#   df-avail                   df reports that many free KiB
#   sim-extra                  extra lines apt-get --simulate prints
#   sim-rc                     apt-get --simulate exit status
# Dispatcher host (T-131 phase 3): new(dispatcher => 1) installs
# ctrl-exec-dispatcher too, adds ctrl-exec-api to the active services, makes the
# dispatcher certificate, CA and a registry of two agents under the root, and
# stubs ctrl-exec-dispatcher (--version, doctor --json). The install restarts
# ctrl-exec-api when it is active. More state files:
#   svc/ctrl-exec-maintenance.activating   the maintenance run is in progress
#                              (systemctl is-active prints "activating"); .active: active
#   maint-ends-after-<n>       the maintenance run ends once is-active was asked n times
#   dispver-wrong-<version>    with that version installed, --version reports 0.0.1
#   ddoctor-<version>.json     ctrl-exec-dispatcher doctor --json with that version
#   api-broken-<version>       with that dispatcher version, ctrl-exec-api will not start
#   change-dcert-<version>     installing that version rewrites the dispatcher cert
#   change-dca-<version>       ... the CA certificate
#   change-registry-<version>  ... removes a registry entry
# $rig->{r}/proc/net/tcp is rewritten by the stubs: a LISTEN line on 7443 while
# the agent service is active and its version has no nolisten- flag.
#
# OpenWrt (T-131 phase 2): new(os => 'openwrt', pm => 'opkg'|'apk') makes the
# root an OpenWrt one (etc/openwrt_release, the upgrade directory
# etc/ctrl-exec-upgrade, procd init scripts in etc/init.d) with stubs for
# ubus (procd's service list/add/delete, from the svc/ files and the units
# below), and opkg or apk. An .ipk is a real one (a gzip tar holding
# control.tar.gz); an .apk is a text file holding what `apk adbdump` prints
# for it, which the apk stub's adbdump prints back. More state files:
#   installed/perl, installed/openssl-util   the dependencies (installed by default)
#   ubus-down                  ubus cannot connect
#   ubus-add-fail              ubus call service add fails
#   unit-exec                  service add runs the instance's command at once
#   unit-<id>.done             the procd instance of that run exists, not running
#   opkg-no-downgrade-flag     (recorded) opkg refused a downgrade without the flag
#   opkg-orphans               (content: a package name) opkg's orphan removal: an
#                              install while ctrl-exec-agent is not 'installed' (a
#                              failed postinst leaves it 'unpacked', as opkg does)
#                              removes that auto-installed dependency
#   remove-on-install          (content: a package name) any install removes it
use strict;
use warnings;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Basename qw(basename);
use FindBin qw($Bin);
use IO::Socket::UNIX;
use POSIX qw(:sys_wait_h);

our $SCRIPT = $ENV{SELF_UPGRADE_SCRIPT} // "$Bin/../libexec/ctrl-exec-self-upgrade";

sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; my $c = <$fh>; return $c }
sub spew  { my ($f, $c) = @_; open(my $fh, '>', $f) or die "$f: $!"; print $fh $c; close $fh }

my %STUB;

$STUB{id} = <<'SH';
#!/bin/sh
echo "id $*" >> "$STUB_S/calls"
[ "$1" = -u ] && { cat "$STUB_S/uid" 2>/dev/null || echo 0; exit 0; }
exec /usr/bin/id "$@"
SH

$STUB{dpkg} = <<'SH';
#!/bin/sh
echo "dpkg $*" >> "$STUB_S/calls"
case "$1" in
    --print-architecture) echo amd64 ;;
    --compare-versions) exec /usr/bin/dpkg "$@" ;;
    *) exit 1 ;;
esac
SH

$STUB{'dpkg-query'} = <<'SH';
#!/bin/sh
# dpkg-query -W -f <fmt> <pkg>: prints "<status>|<version>"
for p; do :; done
f=$STUB_S/installed/$p
[ -f "$f" ] || { echo "dpkg-query: no packages found matching $p" >&2; exit 1; }
st="install ok installed"
[ -f "$f.status" ] && st=$(cat "$f.status")
printf '%s|%s' "$st" "$(cat "$f")"
SH

$STUB{'apt-get'} = <<'SH';
#!/bin/sh
echo "apt-get $*" >> "$STUB_S/calls"
net_refresh() {
    nv=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
    echo "  sl  local_address rem_address   st" > "$STUB_PROC/net/tcp"
    if [ -f "$STUB_S/svc/ctrl-exec-agent.active" ] && [ ! -f "$STUB_S/nolisten-$nv" ]; then
        echo "   0: 00000000:1D13 00000000:0000 0A" >> "$STUB_PROC/net/tcp"
    fi
}
sim=""; debs=""
for a; do
    case "$a" in
        --simulate) sim=1 ;;
        *.deb) debs="$debs $a" ;;
    esac
done
if [ -n "$sim" ]; then
    for d in $debs; do
        echo "Inst $(dpkg-deb -f "$d" Package) [old] ($(dpkg-deb -f "$d" Version) local-deb [$(dpkg-deb -f "$d" Architecture)])"
    done
    [ -f "$STUB_S/sim-extra" ] && cat "$STUB_S/sim-extra"
    exit "$(cat "$STUB_S/sim-rc" 2>/dev/null || echo 0)"
fi
for d in $debs; do
    v=$(dpkg-deb -f "$d" Version)
    if [ -f "$STUB_S/fail-install-$v" ]; then
        echo "E: Sub-process /usr/bin/dpkg returned an error code (1)"
        exit 100
    fi
done
for d in $debs; do
    p=$(dpkg-deb -f "$d" Package); v=$(dpkg-deb -f "$d" Version)
    echo "$v" > "$STUB_S/installed/$p"
    rm -f "$STUB_S/installed/$p.status"
    [ -f "$STUB_S/change-cert-$v" ] && echo "changed by $v" > "$STUB_CERT"
    dd=$STUB_ROOT/etc/ctrl-exec-dispatcher
    [ -f "$dd/ctrl-exec.conf" ] || dd=$STUB_ROOT/etc/ctrl-exec
    [ -f "$STUB_S/change-dcert-$v" ] && echo "changed by $v" > "$dd/dispatcher.crt"
    [ -f "$STUB_S/change-dca-$v" ] && echo "changed by $v" > "$dd/ca.crt"
    [ -f "$STUB_S/change-registry-$v" ] && rm -f "$STUB_ROOT/var/lib/ctrl-exec/agents/agent-b.json"
done
# the agent postinst: restart the active executor and agent; the dispatcher's
# postinst: the API when it is active
[ -f "$STUB_S/no-restart" ] && { net_refresh; exit 0; }
for s in ctrl-exec-executor ctrl-exec-agent; do
    [ -f "$STUB_S/svc/$s.active" ] && systemctl restart "$s.service"
done
[ -f "$STUB_S/installed/ctrl-exec-dispatcher" ] && [ -f "$STUB_S/svc/ctrl-exec-api.active" ] \
    && systemctl restart ctrl-exec-api.service
net_refresh
exit 0
SH

$STUB{systemctl} = <<'SH';
#!/bin/sh
echo "systemctl $*" >> "$STUB_S/calls"
net_refresh() {
    nv=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
    echo "  sl  local_address rem_address   st" > "$STUB_PROC/net/tcp"
    if [ -f "$STUB_S/svc/ctrl-exec-agent.active" ] && [ ! -f "$STUB_S/nolisten-$nv" ]; then
        echo "   0: 00000000:1D13 00000000:0000 0A" >> "$STUB_PROC/net/tcp"
    fi
}
quiet=""
[ "$1" = --quiet ] && { quiet=1; shift; }
cmd=$1; shift
[ "${1:-}" = --quiet ] && { quiet=1; shift; }
case "$cmd" in
    is-active)
        u=${1%.service}
        case "$u" in
            ctrl-exec-self-upgrade-*) [ -f "$STUB_S/unit-${u#ctrl-exec-self-upgrade-}.active" ]; exit $? ;;
            ctrl-exec-maintenance)
                # a oneshot service: "activating" while it runs; it may end after n asks
                if [ -f "$STUB_S/svc/$u.activating" ]; then
                    n=$(cat "$STUB_S/maint-asked" 2>/dev/null || echo 0); n=$((n + 1))
                    echo "$n" > "$STUB_S/maint-asked"
                    lim=$(cat "$STUB_S/maint-ends-after" 2>/dev/null)
                    if [ -n "$lim" ] && [ "$n" -gt "$lim" ]; then
                        rm -f "$STUB_S/svc/$u.activating"
                    else
                        [ -z "$quiet" ] && echo activating
                        exit 3
                    fi
                fi ;;
        esac
        if [ -f "$STUB_S/svc/$u.active" ]; then [ -z "$quiet" ] && echo active; exit 0; fi
        [ -z "$quiet" ] && echo inactive
        exit 3 ;;
    show)
        # show -p MainPID --value <unit>
        for u; do :; done
        u=${u%.service}
        v=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
        if [ "$u" = ctrl-exec-agent ] && [ -f "$STUB_S/flap-$v" ]; then
            p=$(cat "$STUB_S/svc/$u.pid" 2>/dev/null || echo 1000)
            echo $((p + 1)) > "$STUB_S/svc/$u.pid"
        fi
        cat "$STUB_S/svc/$u.pid" 2>/dev/null || echo 0 ;;
    restart|try-restart)
        u=${1%.service}
        v=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
        if [ "$u" = ctrl-exec-agent ] && [ -f "$STUB_S/broken-$v" ]; then
            rm -f "$STUB_S/svc/$u.active"
            net_refresh
            exit 1
        fi
        dv=$(cat "$STUB_S/installed/ctrl-exec-dispatcher" 2>/dev/null)
        if [ "$u" = ctrl-exec-api ] && [ -n "$dv" ] && [ -f "$STUB_S/api-broken-$dv" ]; then
            rm -f "$STUB_S/svc/$u.active"
            exit 1
        fi
        [ "$cmd" = try-restart ] && [ ! -f "$STUB_S/svc/$u.active" ] && exit 0
        touch "$STUB_S/svc/$u.active"
        p=$(cat "$STUB_S/svc/$u.pid" 2>/dev/null || echo 1000)
        echo $((p + 1)) > "$STUB_S/svc/$u.pid"
        net_refresh ;;
    list-units)
        cat "$STUB_S/units" 2>/dev/null ;;
    *) exit 1 ;;
esac
exit 0
SH

$STUB{'systemd-run'} = <<'SH';
#!/bin/sh
echo "systemd-run $*" >> "$STUB_S/calls"
[ -f "$STUB_S/systemd-run-fail" ] && { echo "Failed to start transient service unit" >&2; exit 1; }
[ -f "$STUB_S/systemd-run-exec" ] || exit 0
while [ $# -gt 0 ]; do
    case "$1" in --*) shift ;; *) break ;; esac
done
"$@" > /dev/null 2>&1
exit 0
SH

$STUB{'ctrl-exec-agent'} = <<'SH';
#!/bin/sh
echo "ctrl-exec-agent $*" >> "$STUB_S/calls"
v=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
case "$1" in
    self-check) [ ! -f "$STUB_S/selfcheck-fail-$v" ] ;;
    self-ping)  [ ! -f "$STUB_S/selfping-fail-$v" ] && [ -f "$STUB_S/svc/ctrl-exec-agent.active" ] ;;
    doctor)
        if [ -f "$STUB_S/doctor-$v.json" ]; then cat "$STUB_S/doctor-$v.json"
        elif [ -f "$STUB_S/executor-fail-$v" ]; then
            echo '{"findings":[{"check":"executor","fix":"","fixed":false,"severity":"problem","what":"x"}],"ok":false}'
        else echo '{"findings":[],"ok":true}'; fi ;;
    *) exit 2 ;;
esac
SH

$STUB{'ctrl-exec-dispatcher'} = <<'SH';
#!/bin/sh
echo "ctrl-exec-dispatcher $*" >> "$STUB_S/calls"
v=$(cat "$STUB_S/installed/ctrl-exec-dispatcher" 2>/dev/null)
case "$1" in
    --version)
        if [ -f "$STUB_S/dispver-wrong-$v" ]; then echo "ctrl-exec-dispatcher 0.0.1"
        else echo "ctrl-exec-dispatcher $v"; fi ;;
    doctor)
        if [ -f "$STUB_S/ddoctor-$v.json" ]; then cat "$STUB_S/ddoctor-$v.json"
        else echo '{"findings":[],"ok":true}'; fi ;;
    *) exit 2 ;;
esac
SH

$STUB{logger} = <<'SH';
#!/bin/sh
echo "$*" >> "$STUB_S/syslog"
SH

$STUB{sleep} = <<'SH';
#!/bin/sh
echo "sleep $*" >> "$STUB_S/calls"
SH

$STUB{df} = <<'SH';
#!/bin/sh
if [ -f "$STUB_S/df-avail" ]; then
    echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
    echo "/dev/x 100000 0 $(cat "$STUB_S/df-avail") 1% /"
    exit 0
fi
exec /bin/df "$@"
SH

$STUB{ubus} = <<'SH';
#!/bin/sh
echo "ubus $*" >> "$STUB_S/calls"
[ -f "$STUB_S/ubus-down" ] && { echo "Failed to connect to ubus" >&2; exit 4; }
case "$1 ${2:-}" in
    "list service") echo service; exit 0 ;;
    "call service") ;;
    *) exit 1 ;;
esac
name=$(printf '%s' "${4:-}" | sed -n 's/^{"name":"\([^"]*\)".*/\1/p')
T=$(printf '\t')
case "$3" in
    list)
        echo "{"
        if [ "$name" = ctrl-exec-self-upgrade ]; then
            any=""
            for f in "$STUB_S"/unit-*.active "$STUB_S"/unit-*.done; do
                [ -f "$f" ] && any=1
            done
            if [ -n "$any" ]; then
                echo "$T\"$name\": {"
                echo "$T$T\"instances\": {"
                sep=""
                for f in "$STUB_S"/unit-*.active "$STUB_S"/unit-*.done; do
                    [ -f "$f" ] || continue
                    i=${f##*/unit-}; i=${i%.*}
                    [ -n "$sep" ] && echo "$T$T$T},"
                    echo "$T$T$T\"$i\": {"
                    case "$f" in
                        *.active) echo "$T$T$T$T\"running\": true,"; echo "$T$T$T$T\"pid\": 4242," ;;
                        *)        echo "$T$T$T$T\"running\": false,"; echo "$T$T$T$T\"exit_code\": 0," ;;
                    esac
                    echo "$T$T$T$T\"command\": ["
                    echo "$T$T$T$T$T\"/bin/sh\","
                    echo "$T$T$T$T$T\"x/stage2\""
                    echo "$T$T$T$T],"
                    echo "$T$T$T$T\"term_timeout\": 5"
                    sep=1
                done
                [ -n "$sep" ] && echo "$T$T$T}"
                echo "$T$T}"
                echo "$T}"
            fi
        elif [ -n "$name" ]; then
            v=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
            if [ "$name" = ctrl-exec-agent ] && [ -f "$STUB_S/flap-$v" ]; then
                p=$(cat "$STUB_S/svc/$name.pid" 2>/dev/null || echo 1000)
                echo $((p + 1)) > "$STUB_S/svc/$name.pid"
            fi
            echo "$T\"$name\": {"
            echo "$T$T\"instances\": {"
            echo "$T$T$T\"instance1\": {"
            if [ -f "$STUB_S/svc/$name.active" ]; then
                echo "$T$T$T$T\"running\": true,"
                echo "$T$T$T$T\"pid\": $(cat "$STUB_S/svc/$name.pid"),"
            else
                echo "$T$T$T$T\"running\": false,"
            fi
            echo "$T$T$T$T\"command\": ["
            echo "$T$T$T$T$T\"/usr/bin/$name\""
            echo "$T$T$T$T],"
            echo "$T$T$T$T\"respawn\": {"
            echo "$T$T$T$T$T\"threshold\": 3600,"
            echo "$T$T$T$T$T\"retry\": 0"
            echo "$T$T$T$T}"
            echo "$T$T$T}"
            echo "$T$T},"
            echo "$T$T\"triggers\": ["
            echo "$T$T]"
            echo "$T}"
        fi
        echo "}" ;;
    add)
        [ -f "$STUB_S/ubus-add-fail" ] && { echo "Command failed: Invalid argument" >&2; exit 2; }
        id=$(printf '%s' "$4" | sed -n 's/.*"instances":{"\([0-9a-f]*\)".*/\1/p')
        cmd=$(printf '%s' "$4" | sed -n 's/.*"command":\["\/bin\/sh","\([^"]*\)","\([0-9a-f]*\)"\].*/\1 \2/p')
        touch "$STUB_S/unit-$id.active"
        if [ -f "$STUB_S/unit-exec" ]; then
            # shellcheck disable=SC2086
            /bin/sh $cmd > /dev/null 2>&1
            mv "$STUB_S/unit-$id.active" "$STUB_S/unit-$id.done"
        fi ;;
    delete)
        rm -f "$STUB_S"/unit-*.done ;;
    *) exit 1 ;;
esac
exit 0
SH

# The install's effect on the services, as the OpenWrt package's prerm and
# postinst have it: the active ones stopped and started (a new pid).
my $OWRT_RESTART = <<'SH';
[ -f "$STUB_S/no-restart" ] || for s in ctrl-exec-executor ctrl-exec-agent; do
    [ -f "$STUB_S/svc/$s.active" ] && sh "$STUB_ROOT/etc/init.d/$s" restart
done
nv=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
echo "  sl  local_address rem_address   st" > "$STUB_PROC/net/tcp"
if [ -f "$STUB_S/svc/ctrl-exec-agent.active" ] && [ ! -f "$STUB_S/nolisten-$nv" ]; then
    echo "   0: 00000000:1D13 00000000:0000 0A" >> "$STUB_PROC/net/tcp"
fi
SH

$STUB{opkg} = <<'SH' . $OWRT_RESTART . "exit 0\n";
#!/bin/sh
echo "opkg $*" >> "$STUB_S/calls"
cmp() { # dpkg's order for opkg's operators
    case "$2" in '<<') o=lt ;; '>>') o=gt ;; '=') o=eq ;; '<=') o=le ;; '>=') o=ge ;; *) exit 255 ;; esac
    /usr/bin/dpkg --compare-versions "$1" "$o" "$3"
}
case "$1" in
    print-architecture) printf 'arch all 1\narch noarch 1\narch x86_64 10\n'; exit 0 ;;
    compare-versions) cmp "$2" "$3" "$4"; exit $? ;;
    flag) [ "$2" = installed ] && [ -f "$STUB_S/installed/$3" ] && rm -f "$STUB_S/installed/$3.status"
          exit 0 ;;
    status)
        f=$STUB_S/installed/$2
        [ -f "$f" ] || exit 0
        st="install user installed"
        [ -f "$f.status" ] && st=$(cat "$f.status")
        printf 'Package: %s\nVersion: %s\nStatus: %s\nArchitecture: x86_64\n\n' "$2" "$(cat "$f")" "$st"
        exit 0 ;;
    install) ;;
    *) exit 1 ;;
esac
shift
force=""; pkgs=""
for a; do
    case "$a" in --force-downgrade) force=1 ;; *.ipk) pkgs="$pkgs $a" ;; esac
done
ctl() { tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control | sed -n "s/^$2: //p"; }
if [ -f "$STUB_S/opkg-orphans" ] && [ -f "$STUB_S/installed/ctrl-exec-agent.status" ]; then
    o=$(cat "$STUB_S/opkg-orphans")
    echo "$o was autoinstalled and is now orphaned, removing."
    rm -f "$STUB_S/installed/$o" "$STUB_S/installed/$o.status"
fi
[ -f "$STUB_S/remove-on-install" ] && rm -f "$STUB_S/installed/$(cat "$STUB_S/remove-on-install")"
for p in $pkgs; do
    v=$(ctl "$p" Version)
    if [ -f "$STUB_S/fail-install-$v" ]; then
        # as opkg: the package is unpacked, its postinst failed
        echo "$v" > "$STUB_S/installed/$(ctl "$p" Package)"
        echo "install user unpacked" > "$STUB_S/installed/$(ctl "$p" Package).status"
        echo " * pkg_run_script: package \"ctrl-exec-agent\" postinst script returned status 1."
        exit 255
    fi
done
for p in $pkgs; do
    n=$(ctl "$p" Package); v=$(ctl "$p" Version)
    cur=$(cat "$STUB_S/installed/$n" 2>/dev/null)
    if [ -n "$cur" ] && [ -z "$force" ] && cmp "$v" '<<' "$cur"; then
        # what opkg does: says so and exits 0
        echo "Not downgrading package $n on root from $cur to $v."
        touch "$STUB_S/opkg-no-downgrade-flag"
        exit 0
    fi
    echo "$v" > "$STUB_S/installed/$n"
    rm -f "$STUB_S/installed/$n.status"
    [ -f "$STUB_S/change-cert-$v" ] && echo "changed by $v" > "$STUB_CERT"
done
SH

$STUB{apk} = <<'SH' . $OWRT_RESTART . "exit 0\n";
#!/bin/sh
echo "apk $*" >> "$STUB_S/calls"
field() { sed -n "s/^  $2: //p" "$1" | head -n 1; }
case "$1" in
    adbdump) cat "$2"; exit 0 ;;
    info) [ "$2" = -e ] && [ -f "$STUB_S/installed/$3" ] && { echo "$3"; exit 0; }; exit 1 ;;
    query) for p; do :; done
           [ -f "$STUB_S/installed/$p" ] || exit 0
           printf 'Name: %s\nVersion: %s\n' "$p" "$(cat "$STUB_S/installed/$p")"; exit 0 ;;
    version) [ "$2" = -t ] || exit 1
             if /usr/bin/dpkg --compare-versions "$3" lt "$4"; then echo '<'
             elif /usr/bin/dpkg --compare-versions "$3" eq "$4"; then echo '='
             else echo '>'; fi
             exit 0 ;;
    add) ;;
    *) exit 1 ;;
esac
shift
pkgs=""
for a; do case "$a" in *.apk) pkgs="$pkgs $a" ;; esac; done
[ -f "$STUB_S/remove-on-install" ] && rm -f "$STUB_S/installed/$(cat "$STUB_S/remove-on-install")"
for p in $pkgs; do
    v=$(field "$p" version)
    if [ -f "$STUB_S/fail-install-$v" ]; then
        echo "ERROR: ctrl-exec-agent-$v: script exited with error 1"
        exit 1
    fi
done
for p in $pkgs; do
    n=$(field "$p" name); v=$(field "$p" version)
    echo "$v" > "$STUB_S/installed/$n"
    [ -f "$STUB_S/change-cert-$v" ] && echo "changed by $v" > "$STUB_CERT"
done
SH

# /etc/init.d/<service> for the OpenWrt root: restart (and start, stop) as
# the systemctl stub does it
my $INIT = <<'SH';
#!/bin/sh
u=${0##*/}
echo "init.d/$u $*" >> "$STUB_S/calls"
net_refresh() {
    nv=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
    echo "  sl  local_address rem_address   st" > "$STUB_PROC/net/tcp"
    if [ -f "$STUB_S/svc/ctrl-exec-agent.active" ] && [ ! -f "$STUB_S/nolisten-$nv" ]; then
        echo "   0: 00000000:1D13 00000000:0000 0A" >> "$STUB_PROC/net/tcp"
    fi
}
case "$1" in
    stop) rm -f "$STUB_S/svc/$u.active"; net_refresh; exit 0 ;;
    start|restart)
        v=$(cat "$STUB_S/installed/ctrl-exec-agent" 2>/dev/null)
        if [ "$u" = ctrl-exec-agent ] && [ -f "$STUB_S/broken-$v" ]; then
            rm -f "$STUB_S/svc/$u.active"
            net_refresh
            exit 1
        fi
        touch "$STUB_S/svc/$u.active"
        p=$(cat "$STUB_S/svc/$u.pid" 2>/dev/null || echo 1000)
        echo $((p + 1)) > "$STUB_S/svc/$u.pid"
        net_refresh ;;
    *) exit 1 ;;
esac
exit 0
SH

# new(%o): installed => { agent => '1.0.0', common => '1.0.0' } (default),
# services => [ 'ctrl-exec-executor', 'ctrl-exec-agent' ] (active, default)
sub new {
    my ($class, %o) = @_;
    my $t = tempdir(CLEANUP => 1);
    my $os = $o{os} // 'debian';
    my $pm = $os eq 'openwrt' ? ($o{pm} // 'opkg') : 'deb';
    my $self = bless { t => $t, r => "$t/root", s => "$t/state", bin => "$t/bin",
                       debs => "$t/debs", os => $os, pm => $pm }, $class;
    my ($r, $s) = @$self{qw(r s)};
    make_path("$s/installed", "$s/svc", $self->{bin}, $self->{debs},
              "$r/etc/ctrl-exec-agent", "$r/var/lib/ctrl-exec-agent", "$r/proc/net");
    # opkg and apk are stubbed only on an OpenWrt root with that package manager
    for my $name (keys %STUB) {
        next if $name eq 'opkg' && $pm ne 'opkg';
        next if $name eq 'apk' && $pm ne 'apk';
        spew("$self->{bin}/$name", $STUB{$name});
        chmod 0755, "$self->{bin}/$name";
    }
    if ($os eq 'openwrt') {
        make_path("$r/etc/init.d", "$r/etc/apk", "$r/usr");
        spew("$r/etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n");
        spew("$r/etc/apk/arch", "x86_64\n") if $pm eq 'apk';
        for my $svc (qw(ctrl-exec-agent ctrl-exec-executor)) {
            spew("$r/etc/init.d/$svc", $INIT);
            chmod 0755, "$r/etc/init.d/$svc";
        }
        $self->{dir} = "$r/etc/ctrl-exec-upgrade";
        $self->install_state($_, '1') for @{ $o{deps} // [qw(perl openssl-util)] };
    } else {
        make_path("$r/run/systemd/system");
        $self->{dir} = "$r/var/lib/ctrl-exec-upgrade";
    }
    make_path("$self->{dir}/incoming", "$self->{dir}/kept", "$self->{dir}/runs");
    chmod 0700, $self->{dir};

    # pairing files and agent.conf
    spew("$r/etc/ctrl-exec-agent/$_", "$_ content\n") for qw(agent.crt agent.key ca.crt);
    spew("$r/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers", "0a dispatcher\n");
    $self->{sock} = "$t/exec.sock";
    $self->{listener} = IO::Socket::UNIX->new(Local => $self->{sock}, Listen => 1)
        or die "socket: $!";
    spew("$r/etc/ctrl-exec-agent/agent.conf", join '',
         "port = 7443\n",
         "cert = $r/etc/ctrl-exec-agent/agent.crt\n",
         "key  = $r/etc/ctrl-exec-agent/agent.key\n",
         "ca   = $r/etc/ctrl-exec-agent/ca.crt\n",
         "executor_socket = $self->{sock}\n",
         "\n[profile self-upgrade]\nrun_as = root\nwritable = /var/lib/ctrl-exec-upgrade\n");

    # /proc: this test process is a handler of the executor (pid 100), so the
    # script it starts is a run of that executor
    $self->proc_entry($$, 'perl', 100);
    $self->proc_entry(100, 'ctrl-exec-execu', 1);

    my $inst = $o{installed} // ($os eq 'openwrt' ? { agent => '1.0.0' } : { agent => '1.0.0', common => '1.0.0' });
    my @svcs = @{ $o{services} // [qw(ctrl-exec-executor ctrl-exec-agent)] };
    if ($o{dispatcher}) {
        $inst = { %$inst, dispatcher => $inst->{agent} } unless $inst->{dispatcher};
        push @svcs, 'ctrl-exec-api' unless $o{services};
        # legacy_dir: an older estate, the config in /etc/ctrl-exec (run in place)
        my $dd = "$r/etc/" . ($o{legacy_dir} ? 'ctrl-exec' : 'ctrl-exec-dispatcher');
        make_path($dd, "$r/var/lib/ctrl-exec/agents");
        spew("$dd/$_", "$_ content\n") for qw(dispatcher.crt dispatcher.key ca.crt);
        spew("$dd/ctrl-exec.conf", "cert = $dd/dispatcher.crt\nkey = $dd/dispatcher.key\nca = $dd/ca.crt\n");
        spew("$r/var/lib/ctrl-exec/agents/$_.json", "{\"hostname\":\"$_\"}\n") for qw(agent-a agent-b);
        unlink "$dd/dispatcher.crt" if $o{no_dcert};
    }
    $self->install_state("ctrl-exec-$_", $inst->{$_}) for keys %$inst;
    my $pid = 500;
    for my $svc (@svcs) {
        spew("$s/svc/$svc.active", '');
        spew("$s/svc/$svc.pid", $pid++ . "\n");
    }
    $self->net_refresh;
    return $self;
}

sub proc_entry {
    my ($self, $pid, $comm, $ppid) = @_;
    make_path("$self->{r}/proc/$pid");
    spew("$self->{r}/proc/$pid/stat", "$pid ($comm) S $ppid $pid $pid 0 -1\n");
    spew("$self->{r}/proc/$pid/comm", "$comm\n");
}

sub install_state {
    my ($self, $pkg, $version) = @_;
    spew("$self->{s}/installed/$pkg", "$version\n");
}

# net_refresh: as the stubs do, after a test changes the service state by hand
sub net_refresh {
    my ($self) = @_;
    my $v = $self->state_of('installed/ctrl-exec-agent');
    my $up = -e "$self->{s}/svc/ctrl-exec-agent.active" && !-e "$self->{s}/nolisten-$v";
    spew("$self->{r}/proc/net/tcp", "  sl  local_address rem_address   st\n"
        . ($up ? "   0: 00000000:1D13 00000000:0000 0A\n" : ''));
}

sub flag { my ($self, $name, $content) = @_; spew("$self->{s}/$name", $content // '') }
sub unflag { my ($self, $name) = @_; unlink "$self->{s}/$name" }
sub state_of { my ($self, $name) = @_; my $c = slurp("$self->{s}/$name"); chomp $c; $c }

# deb(<component>, <version>, %o): a real package file (dpkg-deb -b), arch
# all for common and amd64 for the rest unless o{arch}; o{package},
# o{control_version}, o{control_arch} write other control data than the
# file name says. Returns the path.
sub deb {
    my ($self, $comp, $ver, %o) = @_;
    my $arch = $o{arch} // ($comp eq 'agent' ? 'amd64' : 'all');
    my $name = $o{file} // "ctrl-exec-${comp}_${ver}_${arch}.deb";
    # A plain package is built once (its sha256 stays the same); a variant
    # gets a directory of its own, so it never replaces the plain one.
    my $dir = %o ? "$self->{debs}/v" . ++$self->{variants} : $self->{debs};
    make_path($dir);
    my $out = "$dir/$name";
    return $out if -f $out;
    my $tree = "$dir/build-$name";
    make_path("$tree/DEBIAN", "$tree/usr/share/doc/x");
    spew("$tree/usr/share/doc/x/$comp", "$comp $ver " . ($o{salt} // '') . "\n");
    spew("$tree/DEBIAN/control", join '',
         "Package: " . ($o{package} // "ctrl-exec-$comp") . "\n",
         "Version: " . ($o{control_version} // $ver) . "\n",
         "Architecture: " . ($o{control_arch} // $arch) . "\n",
         "Maintainer: test <test\@example.com>\n",
         "Installed-Size: " . ($o{size} // 100) . "\n",
         "Description: test package\n");
    system("dpkg-deb --root-owner-group -Zgzip -b '$tree' '$out' > /dev/null") == 0
        or die "dpkg-deb -b failed";
    return $out;
}

# ipk(<version>, %o): a real ctrl-exec-agent .ipk (gzip tar of debian-binary,
# data.tar.gz, control.tar.gz). o{package}, o{control_version},
# o{control_arch}, o{depends}, o{size} (Installed-Size, bytes), o{arch}.
sub ipk {
    my ($self, $ver, %o) = @_;
    my $arch = $o{arch} // 'x86_64';
    my $name = $o{file} // "ctrl-exec-agent_${ver}_${arch}.ipk";
    my $dir = %o ? "$self->{debs}/v" . ++$self->{variants} : $self->{debs};
    make_path($dir);
    my $out = "$dir/$name";
    return $out if -f $out;
    my $tree = "$dir/build-$name";
    make_path("$tree/c", "$tree/d/usr/share/x", "$tree/o");
    spew("$tree/d/usr/share/x/agent", "agent $ver " . ($o{salt} // '') . "\n");
    spew("$tree/c/control", join '',
         "Package: " . ($o{package} // 'ctrl-exec-agent') . "\n",
         "Version: " . ($o{control_version} // $ver) . "\n",
         "Depends: " . ($o{depends} // 'perl, openssl-util') . "\n",
         "Architecture: " . ($o{control_arch} // $arch) . "\n",
         "Installed-Size: " . ($o{size} // 102400) . "\n",
         "Description: test package\n");
    spew("$tree/o/debian-binary", "2.0\n");
    system('tar', '-czf', "$tree/o/control.tar.gz", '-C', "$tree/c", './control') == 0 or die;
    system('tar', '-czf', "$tree/o/data.tar.gz", '-C', "$tree/d", './usr') == 0 or die;
    system('tar', '-czf', $out, '-C', "$tree/o", './debian-binary', './data.tar.gz', './control.tar.gz') == 0 or die;
    return $out;
}

# apkfile(<version>, %o): a stand-in .apk: the text `apk adbdump` prints for
# one (the apk stub's adbdump prints it back). Options as ipk().
sub apkfile {
    my ($self, $ver, %o) = @_;
    my $arch = $o{arch} // 'x86_64';
    my $name = $o{file} // "ctrl-exec-agent_${ver}_${arch}.apk";
    my $dir = %o ? "$self->{debs}/v" . ++$self->{variants} : $self->{debs};
    make_path($dir);
    my $out = "$dir/$name";
    return $out if -f $out;
    my @deps = split /,\s*/, ($o{depends} // 'perl, openssl-util');
    spew($out, join '',
         "#%SCHEMA: 676B6370\n# ADB block, size: 100, compat: 0, ver: 0\ninfo:\n",
         "  name: " . ($o{package} // 'ctrl-exec-agent') . "\n",
         "  version: " . ($o{control_version} // $ver) . "\n",
         "  hashes: 087db8dd5cd713638a4f0e6fbeb5414c3ae6b4fe\n",
         "  description: test package\n",
         "  arch: " . ($o{control_arch} // $arch) . "\n",
         "  installed-size: " . ($o{size} // 102400) . "\n",
         "  depends: # " . scalar(@deps) . " items\n",
         (map { "    - $_\n" } @deps),
         "paths: # 1 items\n  - acl:\n      mode: 0755\n",
         "# " . ($o{salt} // '') . "\n");
    return $out;
}

# pkg(<component>, <version>, %o): the host's package format
sub pkg {
    my ($self, $comp, $ver, %o) = @_;
    return $self->deb($comp, $ver, %o) if $self->{pm} eq 'deb';
    return $self->ipk($ver, %o) if $self->{pm} eq 'opkg';
    return $self->apkfile($ver, %o);
}

sub sha { my ($self, $f) = @_; my $o = `sha256sum '$f'`; return substr($o, 0, 64) }

# bundle(<name>, [<deb paths>], %o): a gzip tar in incoming/; o{top} puts the
# members under one directory, o{extra} => { name => content } adds files,
# o{symlink} => name adds a link member. Returns the archive path.
sub bundle {
    my ($self, $name, $debs, %o) = @_;
    my $stage = "$self->{t}/stage-$name";
    my $in = $o{top} ? "$stage/$o{top}" : $stage;
    make_path($in);
    for my $d (@$debs) { system('cp', $d, "$in/") == 0 or die }
    for my $x (keys %{ $o{extra} // {} }) { spew("$in/$x", $o{extra}{$x}) }
    symlink('/etc/passwd', "$in/$o{symlink}") if $o{symlink};
    my $out = "$self->{dir}/incoming/$name";
    my @members = $o{top} ? ($o{top}) : map { basename($_) } (@$debs, keys %{ $o{extra} // {} },
                                                              $o{symlink} ? ($o{symlink}) : ());
    system('tar', '-czf', $out, '-C', $stage, @members) == 0 or die "tar failed";
    return $out;
}

# run(@args): run the script as the executor would (this process is its
# parent). Returns { rc, out, err }.
sub run {
    my ($self, @args) = @_;
    return $self->run_as($SCRIPT, @args);
}

sub run_as {
    my ($self, $script, @args) = @_;
    my ($o, $e) = ("$self->{t}/out", "$self->{t}/err");
    my $pid = fork() // die "fork: $!";
    if ($pid == 0) {
        open(STDOUT, '>', $o) or die;
        open(STDERR, '>', $e) or die;
        $ENV{PATH} = "$self->{bin}:/usr/bin:/bin";
        $ENV{CTRL_EXEC_UPGRADE_ROOT} = $self->{r};
        $ENV{CTRL_EXEC_UPGRADE_WAIT} = 0;
        $ENV{CTRL_EXEC_UPGRADE_HEALTH_SECS} = 10;
        $ENV{STUB_S} = $self->{s};
        $ENV{STUB_ROOT} = $self->{r};
        $ENV{STUB_PROC} = "$self->{r}/proc";
        $ENV{STUB_CERT} = "$self->{r}/etc/ctrl-exec-agent/agent.crt";
        exec('/bin/sh', $script, @args) or POSIX::_exit(127);
    }
    waitpid($pid, 0);
    return { rc => $? >> 8, out => slurp($o), err => slurp($e) };
}

sub calls { my ($self) = @_; slurp("$self->{s}/calls") }
sub syslog { my ($self) = @_; slurp("$self->{s}/syslog") }
sub runs { my ($self) = @_; opendir(my $d, "$self->{dir}/runs") or return (); grep { !/^\./ } readdir $d }
sub status_file { my ($self, $id) = @_; slurp("$self->{dir}/runs/$id/status") }

# status_kv(<id>): the status file as a hash; repeated keys as array refs
sub status_kv {
    my ($self, $id) = @_;
    my %h;
    for my $l (split /\n/, $self->status_file($id)) {
        my ($k, $v) = split /=/, $l, 2;
        next unless defined $v;
        if ($k eq 'note' || $k eq 'recovery') { push @{ $h{$k} }, $v } else { $h{$k} = $v }
    }
    return \%h;
}

# A standard bundle: the target version's common and agent, optionally the
# installed version's as the rollback seed. Returns (name, sha256 list).
sub std_bundle {
    my ($self, $name, $to, %o) = @_;
    if ($self->{os} eq 'openwrt') {
        my @p = ($self->pkg('agent', $to));
        push @p, $self->pkg('agent', $o{seed}) if $o{seed};
        $self->bundle($name, \@p, %{ $o{bundle} // {} });
        return ($name, join(',', map { $self->sha($_) } @p));
    }
    my @comps = ('common', 'agent', ($o{dispatcher} ? 'dispatcher' : ()));
    my @debs = map { $self->deb($_, $to) } @comps;
    push @debs, map { $self->deb($_, $o{seed}) } @comps if $o{seed};
    $self->bundle($name, \@debs, %{ $o{bundle} // {} });
    return ($name, join(',', map { $self->sha($_) } @debs));
}

# keep(<version>): a complete rollback set for <version> in kept/
sub keep {
    my ($self, $ver) = @_;
    if ($self->{os} eq 'openwrt') {
        system('cp', $self->pkg('agent', $ver), "$self->{dir}/kept/") == 0 or die;
        return;
    }
    my %o = @_[2 .. $#_];
    for my $c (qw(common agent), ($o{dispatcher} ? 'dispatcher' : ())) {
        system('cp', $self->deb($c, $ver), "$self->{dir}/kept/") == 0 or die;
    }
}

1;
