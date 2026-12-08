#!/usr/bin/perl
# t/exec-run-deadline.t  (T-124)
#
# The executor path: a test build of src/ctrl-exec-executor.c, driven through
# Exec::Agent::ExecClient as the agent drives it.
# - The action leads its own process group, with or without a deadline.
# - At the deadline (stop_at) the agent sends a stop byte: the executor sends
#   SIGTERM to the action's group; when the grace is over, a second byte and
#   SIGKILL. The reply (exit -1, stopped, the output so far) still comes back.
# - When the caller goes away (watch readable) the run is stopped the same way.
# - A client that shuts down its writing half after the frame (the end of the
#   request, as clients do) stops nothing: the run completes as before.
#
# Unprivileged 'default' profile (CTRL_EXEC_EXEC_ALLOW_UNPRIV), as in
# t/exec-sigpipe.t.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use ChildGuard ();
use POSIX      qw();
use Socket     qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use IO::Socket::UNIX qw();
use Time::HiRes qw();

use Exec::Agent::ExecClient qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;
plan skip_all => '/proc not available' unless -r '/proc/self/stat';

my $TMP = ChildGuard::dir(tempdir(CLEANUP => 1));
umask 022;   # nothing group-writable: the executor refuses it (T-045)
my $BIN = "$TMP/ctrl-exec-executor";
system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

sub script {
    my ($name, $body) = @_;
    my $p = "$TMP/$name";
    open my $fh, '>', $p or die "$p: $!";
    print $fh "#!/bin/sh\n$body";
    close $fh;
    chmod 0755, $p;
    return $p;
}

sub running {
    my ($pid) = @_;
    open my $fh, '<', "/proc/$pid/stat" or return 0;
    my $st = <$fh> // return 0;
    my ($state) = $st =~ /\)\s+(\S)/;
    return ($state // 'Z') ne 'Z';
}

sub gone_within {
    my ($pid, $secs) = @_;
    for (1 .. $secs * 10) { return 1 unless running($pid); Time::HiRes::sleep(0.1) }
    return 0;
}

sub read_pid {
    my ($f) = @_;
    for (1 .. 100) {
        if (open my $fh, '<', $f) { my $p = <$fh>; return $1 if defined $p && $p =~ /(\d+)/ }
        Time::HiRes::sleep(0.05);
    }
    return;
}

my $pg = script('pg.sh', 'read -r a b c d pgid rest < /proc/$$/stat' . "\n" . 'echo "pid=$$ pgid=$pgid"' . "\n");
# Paths are fixed (no args): the executor passes the frame's args, but keep it simple.
my $slow = script('slow.sh', "sleep 20 &\necho \$! > $TMP/bg.pid\necho partial-out\nwait\n");
my $stubborn = script('stubborn.sh', "trap '' TERM\necho \$\$ > $TMP/stubborn.pid\necho stubborn-out\nsleep 20\n");
my $quick = script('quick.sh', "sleep 1\necho quick-ok\nexit 4\n");

my $agent_conf = "$TMP/agent.conf";
open my $af, '>', $agent_conf or die $!;
print $af "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $TMP\n[profile default]\n";
close $af;
my $scripts_conf = "$TMP/scripts.conf";
open my $cf, '>', $scripts_conf or die $!;
print $cf "pg = $pg\nslow = $slow\nstubborn = $stubborn\nquick = $quick\n";
close $cf;

my $sock = "$TMP/exec.sock";
my $epid = ChildGuard::guarded_fork() // die "fork: $!";
if (!$epid) {
    open STDERR, '>>', "$TMP/executor.log" or POSIX::_exit(127);
    $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
    $ENV{CE_TEST_TRUSTED_UID} = $>;
    $ENV{CE_TEST_TRUSTED_TOP} = $TMP;
    exec($BIN, 'serve', $sock, $agent_conf, $scripts_conf, scalar getpwuid($>))
        or POSIX::_exit(127);
}
for (1 .. 100) { last if -S $sock; Time::HiRes::sleep(0.05) }
ok -S $sock, 'executor started' or BAIL_OUT('executor did not start');

sub run_exec { Exec::Agent::ExecClient::run(socket => $sock, reqid => 'r1', args => [], stdin => '', @_) }

subtest 'the action leads its own process group' => sub {
    my $r = run_exec(script => 'pg');
    is $r->{exit}, 0, 'exit 0' or diag explain $r;
    my ($pid, $pgid) = ($r->{stdout} // '') =~ /pid=(\d+) pgid=(\d+)/;
    ok defined $pid, 'pid and pgid reported';
    is $pgid, $pid, 'pgid is the action\'s own pid';
    isnt $pgid, getpgid_of($epid), 'not the executor\'s process group';
};

sub getpgid_of {
    my ($p) = @_;
    open my $fh, '<', "/proc/$p/stat" or return -1;
    my ($rest) = (<$fh> // '') =~ /\)\s+(.*)\z/s;
    return (split ' ', $rest // '')[2] // -1;
}

subtest 'deadline: SIGTERM to the group, the reply comes back' => sub {
    unlink "$TMP/bg.pid";
    my $t0 = Time::HiRes::time();
    my $r = run_exec(script => 'slow', stop_at => $t0 + 1, grace => 3);
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 4, "ended soon after the deadline, within the grace (${took}s)";
    is $r->{exit}, -1, 'exit -1';
    is $r->{stopped}, 'deadline', "stopped => 'deadline'";
    like $r->{stdout} // '', qr/partial-out/, 'output written before the stop';
    my $bg = read_pid("$TMP/bg.pid");
    ok defined $bg && gone_within($bg, 5), 'the action\'s background child was stopped with it';
};

subtest 'deadline: an action that ignores SIGTERM is killed after the grace' => sub {
    unlink "$TMP/stubborn.pid";
    my $t0 = Time::HiRes::time();
    my $r = run_exec(script => 'stubborn', stop_at => $t0 + 1, grace => 1);
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '>=', 1.9, "not before the grace ran out (${took}s)";
    cmp_ok $took, '<', 6, 'but soon after it';
    is $r->{stopped}, 'deadline', "stopped => 'deadline'";
    like $r->{stdout} // '', qr/stubborn-out/, 'the reply after SIGKILL still carries the output';
    my $p = read_pid("$TMP/stubborn.pid");
    ok defined $p && gone_within($p, 5), 'the action is gone';
};

subtest 'caller gone: the run is stopped' => sub {
    socketpair(my $mine, my $theirs, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!";
    my $pid = fork() // die;
    if (!$pid) { close $mine; Time::HiRes::sleep(1); close $theirs; POSIX::_exit(0) }
    close $theirs;
    unlink "$TMP/bg.pid";
    my $t0 = Time::HiRes::time();
    my $r = run_exec(script => 'slow', watch => $mine, grace => 2);
    my $took = Time::HiRes::time() - $t0;
    waitpid $pid, 0;
    cmp_ok $took, '<', 5, "stopped soon after the caller left (${took}s)";
    is $r->{stopped}, 'caller-gone', "stopped => 'caller-gone'";
    my $bg = read_pid("$TMP/bg.pid");
    ok defined $bg && gone_within($bg, 5), 'the action\'s group was stopped';
};

subtest 'no stop: a run completes as before' => sub {
    my $r = run_exec(script => 'quick');
    is $r->{exit}, 4, 'exit status exactly';
    like $r->{stdout} // '', qr/quick-ok/, 'output';
    ok !$r->{stopped}, 'not stopped';
};

subtest 'a client that half-closes after the frame stops nothing' => sub {
    my $f = sub { pack('N', length $_[0]) . $_[0] };
    my $inner = $f->('r2') . $f->('') . $f->('quick') . $f->('') . pack('N', 0);
    my $c = IO::Socket::UNIX->new(Peer => $sock, Type => SOCK_STREAM) or die "connect: $!";
    $c->syswrite(pack('N', length $inner) . $inner);
    $c->shutdown(1);
    my $buf = '';
    while (1) { my $n = $c->sysread(my $chunk, 65536); last unless $n; $buf .= $chunk }
    my $exit = unpack 'l>', substr($buf, 0, 4);
    is $exit, 4, 'the action ran to its own end (exit 4, not stopped)';
    like $buf, qr/quick-ok/, 'output delivered';
};

kill 'TERM', $epid;
waitpid $epid, 0;
done_testing;
