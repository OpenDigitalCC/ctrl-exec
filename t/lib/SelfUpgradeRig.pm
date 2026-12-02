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
# $rig->{r}/proc/net/tcp is rewritten by the stubs: a LISTEN line on 7443 while
# the agent service is active and its version has no nolisten- flag.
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
done
# the agent postinst: restart the active executor and agent
[ -f "$STUB_S/no-restart" ] && { net_refresh; exit 0; }
for s in ctrl-exec-executor ctrl-exec-agent; do
    [ -f "$STUB_S/svc/$s.active" ] && systemctl restart "$s.service"
done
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
[ "$1" = --quiet ] && shift
cmd=$1; shift
[ "${1:-}" = --quiet ] && shift
case "$cmd" in
    is-active)
        u=${1%.service}
        case "$u" in
            ctrl-exec-self-upgrade-*) [ -f "$STUB_S/unit-${u#ctrl-exec-self-upgrade-}.active" ]; exit $? ;;
        esac
        [ -f "$STUB_S/svc/$u.active" ]; exit $? ;;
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

# new(%o): installed => { agent => '1.0.0', common => '1.0.0' } (default),
# services => [ 'ctrl-exec-executor', 'ctrl-exec-agent' ] (active, default)
sub new {
    my ($class, %o) = @_;
    my $t = tempdir(CLEANUP => 1);
    my $self = bless { t => $t, r => "$t/root", s => "$t/state", bin => "$t/bin",
                       debs => "$t/debs" }, $class;
    my ($r, $s) = @$self{qw(r s)};
    make_path("$s/installed", "$s/svc", $self->{bin}, $self->{debs},
              "$r/run/systemd/system", "$r/etc/ctrl-exec-agent",
              "$r/var/lib/ctrl-exec-agent", "$r/proc/net");
    for my $name (keys %STUB) {
        spew("$self->{bin}/$name", $STUB{$name});
        chmod 0755, "$self->{bin}/$name";
    }
    $self->{dir} = "$r/var/lib/ctrl-exec-upgrade";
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

    my $inst = $o{installed} // { agent => '1.0.0', common => '1.0.0' };
    $self->install_state("ctrl-exec-$_", $inst->{$_}) for keys %$inst;
    my $pid = 500;
    for my $svc (@{ $o{services} // [qw(ctrl-exec-executor ctrl-exec-agent)] }) {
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
    my $arch = $o{arch} // ($comp eq 'common' ? 'all' : 'amd64');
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
    my @debs = ($self->deb('common', $to), $self->deb('agent', $to));
    push @debs, $self->deb('common', $o{seed}), $self->deb('agent', $o{seed}) if $o{seed};
    $self->bundle($name, \@debs, %{ $o{bundle} // {} });
    return ($name, join(',', map { $self->sha($_) } @debs));
}

# keep(<version>): a complete rollback set for <version> in kept/
sub keep {
    my ($self, $ver) = @_;
    for my $c (qw(common agent)) {
        system('cp', $self->deb($c, $ver), "$self->{dir}/kept/") == 0 or die;
    }
}

1;
