#!/usr/bin/perl
# t/agent-stop-reqid.t  (T-125)
#
# POST /stop/<reqid> on the agent: stop a running async run.
# - a real detached run is stopped: its process group gets SIGTERM, a script
#   that ignores TERM is killed after the run's grace, and the record becomes
#   status done, exit -1, stopped, with the output written until then;
# - only the dispatcher that submitted the run may stop it; another dispatcher
#   is answered as for an unknown reqid and the run goes on;
# - an unknown or already finished reqid is answered plainly, nothing stopped;
# - a run nobody stops is untouched.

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
use JSON qw(decode_json);
use Time::HiRes qw();

use Exec::Agent::AsyncRunner qw();
use Exec::Agent::Server      qw();

plan skip_all => '/proc not available' unless -r '/proc/self/stat';

my $TMP  = ChildGuard::dir(tempdir(CLEANUP => 1));
my $runs = "$TMP/runs";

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

sub read_pid {
    my ($f) = @_;
    for (1 .. 100) {
        if (open my $fh, '<', $f) { my $p = <$fh>; if (defined $p && $p =~ /(\d+)/) { return $1 } }
        Time::HiRes::sleep(0.05);
    }
    return;
}

sub gone {
    my ($pid) = @_;
    for (1 .. 60) { return 1 unless running($pid); Time::HiRes::sleep(0.1) }
    return 0;
}

sub record {
    my ($reqid, $owner, $want) = @_;
    my $rec;
    for (1 .. 100) {
        $rec = Exec::Agent::AsyncRunner::result($reqid, $runs, $owner);
        last if $rec && ($rec->{status} // '') eq ($want // 'done');
        Time::HiRes::sleep(0.1);
    }
    return $rec;
}

my $slow     = script('slow.sh',     "echo \$\$ > \"\$1\"\necho partial-out\nsleep 30 &\nwait\n");
my $stubborn = script('stubborn.sh', "trap '' TERM\necho \$\$ > \"\$1\"\necho stubborn-out\nwhile :; do sleep 1; done\n");
my $quick    = script('quick.sh',    "echo quick-out\nexit 3\n");

sub submit {
    my (%o) = @_;
    my $r = Exec::Agent::AsyncRunner::submit(
        runs_dir => $runs, owner => 'disp-1', args => [], %o,
    );
    ok $r->{ok}, "submitted $o{reqid}" or diag explain $r;
    return $r;
}

subtest 'a running async run is stopped by reqid' => sub {
    my $pf = "$TMP/slow1.pid";
    submit(reqid => 'stop-a1', script => 'slow', script_path => $slow, args => [$pf], grace => 1);
    my $pid = read_pid($pf);
    ok defined $pid && running($pid), 'the script is running';
    is record('stop-a1', 'disp-1', 'running')->{status}, 'running', 'record says running';

    my $t0 = Time::HiRes::time();
    my $r  = Exec::Agent::AsyncRunner::stop('stop-a1', $runs, 'disp-1');
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 10, "returned soon (${took}s), not after the script's 30s";
    is $r->{result}, 'stopped', 'result: stopped';
    my $rec = $r->{record};
    is $rec->{status}, 'done', 'record status done';
    is $rec->{exit}, -1, 'exit -1';
    ok $rec->{stopped}, 'stopped marker';
    ok !$rec->{timed_out}, 'not a timeout';
    like $rec->{error} // '', qr/stopped by request/, 'error says so';
    like $rec->{stdout} // '', qr/partial-out/, 'output so far kept';
    ok gone($pid), 'the script is gone';
    my $again = Exec::Agent::AsyncRunner::result('stop-a1', $runs, 'disp-1');
    ok $again->{stopped} && $again->{status} eq 'done', 'the stored record is the stopped one';
    ok !-e "$runs/disp-1/stop-a1.stop", 'no stop marker left behind';
};

subtest 'a script that ignores TERM is killed after the grace' => sub {
    my $pf = "$TMP/stub.pid";
    submit(reqid => 'stop-b1', script => 'stubborn', script_path => $stubborn, args => [$pf], grace => 1);
    my $pid = read_pid($pf);
    ok defined $pid, 'running';
    my $t0 = Time::HiRes::time();
    my $r  = Exec::Agent::AsyncRunner::stop('stop-b1', $runs, 'disp-1');
    my $took = Time::HiRes::time() - $t0;
    is $r->{result}, 'stopped', 'stopped';
    cmp_ok $took, '>=', 0.9, "TERM first, KILL after the grace (${took}s)";
    cmp_ok $took, '<', 10, 'and not later';
    like $r->{record}{stdout} // '', qr/stubborn-out/, 'output so far kept';
    ok defined $pid && gone($pid), 'the script is gone';
};

subtest 'another dispatcher cannot stop the run' => sub {
    my $pf = "$TMP/slow2.pid";
    submit(reqid => 'stop-c1', script => 'slow', script_path => $slow, args => [$pf], grace => 1);
    my $pid = read_pid($pf);
    my $r = Exec::Agent::AsyncRunner::stop('stop-c1', $runs, 'disp-2');
    is $r->{result}, 'unknown', 'answered as an unknown reqid';
    ok !exists $r->{record}, 'nothing of the run disclosed';
    my $none = Exec::Agent::AsyncRunner::stop('stop-c1', $runs, undef);
    is $none->{result}, 'unknown', 'no owner: unknown too';
    Time::HiRes::sleep(0.7);
    ok running($pid), 'the run goes on';
    is Exec::Agent::AsyncRunner::result('stop-c1', $runs, 'disp-1')->{status}, 'running', 'still running';
    my $own = Exec::Agent::AsyncRunner::stop('stop-c1', $runs, 'disp-1');
    is $own->{result}, 'stopped', 'its own dispatcher stops it';
    ok gone($pid), 'gone';
};

subtest 'unknown and finished reqids are answered plainly' => sub {
    is Exec::Agent::AsyncRunner::stop('no-such-run', $runs, 'disp-1')->{result}, 'unknown', 'unknown reqid';
    submit(reqid => 'stop-d1', script => 'quick', script_path => $quick);
    record('stop-d1', 'disp-1');
    my $r = Exec::Agent::AsyncRunner::stop('stop-d1', $runs, 'disp-1');
    is $r->{result}, 'finished', 'a finished run: finished';
    is $r->{record}{exit}, 3, 'its own result is returned, unchanged';
    ok !$r->{record}{stopped}, 'not marked stopped';
    ok !-e "$runs/disp-1/stop-d1.stop", 'no marker left for a run that had ended';
    my $s = Exec::Agent::AsyncRunner::stop('stop-c1', $runs, 'disp-1');
    is $s->{result}, 'finished', 'a run stopped before: finished';
    ok $s->{record}{stopped}, 'and the record still says stopped';
};

# The HTTP handler: the trusted-serial gate and the owner lookup, as /result.
subtest 'handle_stop over the agent handler' => sub {
    my @sent;
    no warnings 'redefine';
    local *Exec::Agent::Server::_send_raw = sub { my ($c, $code, $body) = @_; push @sent, [$code, $body] };
    local *Exec::Agent::AgentPairing::dispatcher_trusted = sub {
        my ($serial) = @_;
        return { s1 => 'disp-1', s2 => 'disp-2' }->{$serial // ''};
    };
    local *Exec::Log::log_action = sub {};
    use warnings 'redefine';
    my $config = { async_runs_dir => $runs };
    my $pf = "$TMP/slow3.pid";
    submit(reqid => 'stop-e1', script => 'slow', script_path => $slow, args => [$pf], grace => 1);
    my $pid = read_pid($pf);

    Exec::Agent::Server::handle_stop(undef, 'stop-e1', 'peer', $config, {}, 'bad');
    is $sent[-1][0], 403, 'an untrusted serial is refused';
    ok running($pid), 'nothing stopped';

    Exec::Agent::Server::handle_stop(undef, 'stop-e1', 'peer', $config, {}, 's2');
    is $sent[-1][0], 404, 'another trusted dispatcher: 404';
    is decode_json($sent[-1][1])->{status}, 'unknown', 'status unknown';
    ok running($pid), 'run untouched';

    Exec::Agent::Server::handle_stop(undef, 'stop-e1', 'peer', $config, {}, 's1');
    is $sent[-1][0], 200, 'the submitter: 200';
    my $d = decode_json($sent[-1][1]);
    is $d->{stop}, 'stopped', 'stop => stopped';
    is $d->{exit}, -1, 'exit -1';
    ok $d->{stopped}, 'stopped marker';
    ok gone($pid), 'script gone';

    Exec::Agent::Server::handle_stop(undef, 'stop-e1', 'peer', $config, {}, 's1');
    is decode_json($sent[-1][1])->{stop}, 'finished', 'again: finished';
    Exec::Agent::Server::handle_stop(undef, 'zzz-none', 'peer', $config, {}, 's1');
    is $sent[-1][0], 404, 'unknown reqid: 404';
};

subtest 'a run nobody stops is untouched' => sub {
    submit(reqid => 'stop-f1', script => 'quick', script_path => $quick);
    my $rec = record('stop-f1', 'disp-1');
    is $rec->{exit}, 3, 'exit status as the script gave it';
    ok !$rec->{stopped}, 'not stopped';
};

done_testing;
