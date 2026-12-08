#!/usr/bin/perl
# t/agent-run-deadline.t  (T-124)
#
# The direct run path (Exec::Agent::Runner, no executor):
# - every run's script leads its own process group, with or without a deadline,
#   so a stop reaches what the script started and a script's `kill 0` reaches
#   only its own group;
# - with stop_at, the run is stopped at the deadline: SIGTERM to the group,
#   SIGKILL after the grace, exit -1 with stopped => 'deadline' and the output
#   written so far;
# - with watch (the caller's connection), the run is stopped when the caller
#   goes away;
# - an async run given a deadline is stopped there and the record says so;
# - without either, a run is untouched.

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
use Socket     qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use Time::HiRes qw();

use Exec::Agent::Runner qw();

plan skip_all => '/proc not available' unless -r '/proc/self/stat';

my $TMP = ChildGuard::dir(tempdir(CLEANUP => 1));

sub script {
    my ($name, $body) = @_;
    my $p = "$TMP/$name";
    open my $fh, '>', $p or die "$p: $!";
    print $fh "#!/bin/sh\n$body";
    close $fh;
    chmod 0755, $p;
    return $p;
}

# Alive and not a zombie.
sub running {
    my ($pid) = @_;
    open my $fh, '<', "/proc/$pid/stat" or return 0;
    my $st = <$fh> // return 0;
    my ($state) = $st =~ /\)\s+(\S)/;
    return ($state // 'Z') ne 'Z';
}

sub read_pid {
    my ($f) = @_;
    for (1 .. 50) {
        if (open my $fh, '<', $f) { my $p = <$fh>; if (defined $p && $p =~ /(\d+)/) { return $1 } }
        Time::HiRes::sleep(0.05);
    }
    return;
}

my $pg = script('pg.sh', 'read -r a b c d pgid rest < /proc/$$/stat' . "\n" . 'echo "pid=$$ pgid=$pgid"' . "\n");
my $slow = script('slow.sh', "sleep 20 &\necho \$! > \"\$1\"\necho partial-out\nwait\n");
my $stubborn = script('stubborn.sh', "trap '' TERM\necho \$\$ > \"\$1\"\necho stubborn-out\nsleep 20\n");

subtest 'the script leads its own process group' => sub {
    my $r = Exec::Agent::Runner::run_script($pg, [], undef);
    is $r->{exit}, 0, 'exit 0';
    my ($pid, $pgid) = ($r->{stdout} // '') =~ /pid=(\d+) pgid=(\d+)/;
    ok defined $pid, 'pid and pgid reported' or diag $r->{stdout};
    is $pgid, $pid, 'pgid is the script\'s own pid';
    isnt $pgid, getpgrp(), 'not the caller\'s process group';
};

subtest 'deadline: TERM to the group, partial output, exit -1' => sub {
    my $bgf = "$TMP/bg.pid";
    my $t0  = Time::HiRes::time();
    my $r = Exec::Agent::Runner::run_script($slow, [$bgf], undef, undef,
        { stop_at => $t0 + 1, grace => 2 });
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 8, "stopped soon after the deadline (${took}s)";
    is $r->{exit}, -1, 'exit -1';
    is $r->{stopped}, 'deadline', "stopped => 'deadline'";
    like $r->{stdout} // '', qr/partial-out/, 'output written before the stop is returned';
    my $bg = read_pid($bgf);
    ok defined $bg, 'background child pid recorded';
    my $gone = 0;
    for (1 .. 50) { if (!running($bg)) { $gone = 1; last } Time::HiRes::sleep(0.1) }
    ok $gone, 'the script\'s background child was stopped with it';
};

subtest 'deadline: a script that ignores TERM is killed after the grace' => sub {
    my $pf = "$TMP/stubborn.pid";
    my $t0 = Time::HiRes::time();
    my $r = Exec::Agent::Runner::run_script($stubborn, [$pf], undef, undef,
        { stop_at => $t0 + 1, grace => 1 });
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 8, "ended after deadline + grace (${took}s)";
    cmp_ok $took, '>=', 1.9, 'not before the grace ran out';
    is $r->{stopped}, 'deadline', "stopped => 'deadline'";
    like $r->{stdout} // '', qr/stubborn-out/, 'partial output returned';
    my $p = read_pid($pf);
    ok defined $p && !running($p), 'the script is gone';
};

subtest 'caller gone: the run is stopped' => sub {
    socketpair(my $mine, my $theirs, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!";
    my $bgf = "$TMP/bg2.pid";
    my $pid = fork() // die;
    if (!$pid) { close $mine; Time::HiRes::sleep(1); close $theirs; exit 0 }
    close $theirs;
    my $t0 = Time::HiRes::time();
    my $r = Exec::Agent::Runner::run_script($slow, [$bgf], undef, undef,
        { watch => $mine, grace => 1 });
    my $took = Time::HiRes::time() - $t0;
    waitpid $pid, 0;
    cmp_ok $took, '<', 8, "stopped soon after the caller left (${took}s)";
    is $r->{exit}, -1, 'exit -1';
    is $r->{stopped}, 'caller-gone', "stopped => 'caller-gone'";
};

subtest 'async: a deadline stops the detached run and is recorded' => sub {
    require Exec::Agent::AsyncRunner;
    my $runs = "$TMP/runs";
    my $bgf  = "$TMP/bg3.pid";
    my $sub = Exec::Agent::AsyncRunner::submit(
        reqid => 'async-dl', script => 'slow', script_path => $slow, args => [$bgf],
        owner => 'disp-1', runs_dir => $runs, deadline => 1, grace => 1,
    );
    ok $sub->{ok}, 'submitted';
    my $rec;
    for (1 .. 100) {
        $rec = Exec::Agent::AsyncRunner::result('async-dl', $runs, 'disp-1');
        last if $rec && ($rec->{status} // '') eq 'done';
        Time::HiRes::sleep(0.1);
    }
    is $rec->{status}, 'done', 'done within 10s, not after the script\'s 20s';
    is $rec->{exit}, -1, 'exit -1';
    ok $rec->{timed_out}, 'timed_out recorded';
    like $rec->{error} // '', qr/stopped at the deadline \(1s\)/, 'error recorded';
    like $rec->{stdout} // '', qr/partial-out/, 'output so far recorded';
    my $bg = read_pid($bgf);
    my $gone = 0;
    for (1 .. 50) { if (defined $bg && !running($bg)) { $gone = 1; last } Time::HiRes::sleep(0.1) }
    ok $gone, 'the detached script\'s background child was stopped';
};

subtest 'no deadline: the run is untouched' => sub {
    my $quick = script('quick.sh', "sleep 1\necho done-ok\nexit 4\n");
    my $r = Exec::Agent::Runner::run_script($quick, [], undef);
    is $r->{exit}, 4, 'exit status unchanged';
    like $r->{stdout}, qr/done-ok/, 'output unchanged';
    ok !$r->{stopped}, 'not stopped';
    my $r2 = Exec::Agent::Runner::run_script($quick, [], undef, undef,
        { stop_at => Time::HiRes::time() + 30 });
    is $r2->{exit}, 4, 'a deadline not reached changes nothing';
};

done_testing;
