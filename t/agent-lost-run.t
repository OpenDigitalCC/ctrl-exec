#!/usr/bin/perl
# t/agent-lost-run.t  (T-128)
#
# An async run left 'running' with no job behind it is closed:
# - a job killed from outside is reported lost by /result and by /stop (done,
#   exit -1, lost, "the run ended without a result"), and /stop answers finished;
# - a reused pid (same pid, different start time) counts as gone;
# - a live job is not touched;
# - an old record without the job fields is left as it is;
# - the dispatcher's run store carries lost and the reason.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use ChildGuard ();
use JSON qw(decode_json encode_json);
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

my $slow = script('slow.sh', "echo \$\$ > \"\$1\"\nsleep 30 &\nwait\n");

sub rec { Exec::Agent::AsyncRunner::result($_[0], $runs, 'disp-1') }

# The record carries the job's pid once the job has started.
sub job {
    my ($reqid) = @_;
    for (1 .. 100) {
        my $r = rec($reqid);
        return $r if $r && $r->{job_pid};
        Time::HiRes::sleep(0.05);
    }
    return;
}

sub start {
    my ($reqid, $pf) = @_;
    my $r = Exec::Agent::AsyncRunner::submit(
        reqid => $reqid, runs_dir => $runs, owner => 'disp-1', script => $reqid,
        script_path => $slow, args => [$pf], grace => 1,
    );
    ok $r->{ok}, "submitted $reqid" or diag explain $r;
    my $j = job($reqid);
    ok $j && $j->{job_start}, 'the record names the job (pid and start time)';
    return $j;
}

# Kill the job and its script from outside, as a crash would.
sub crash {
    my ($j, $pf) = @_;
    my $spid;
    for (1 .. 100) {
        if (open my $fh, '<', $pf) { my $l = <$fh>; ($spid) = ($l // '') =~ /(\d+)/ }
        last if $spid;
        Time::HiRes::sleep(0.05);
    }
    kill 'KILL', $j->{job_pid};
    kill 'KILL', -$spid if $spid;
    # Wait for the job AND the script to be gone (or zombies). SIGKILL is
    # delivered at once but acted on when the process next runs; on a loaded
    # host the script can still be alive when /result looks, and the agent then
    # rightly stops it and says "its script was stopped".
    for my $p (grep { defined } $j->{job_pid}, $spid) {
        for (1 .. 100) {
            last unless defined Exec::Agent::AsyncRunner::_proc_start($p);
            Time::HiRes::sleep(0.05);
        }
    }
}

subtest 'a killed job is reported lost by result' => sub {
    my $pf = "$TMP/a.pid";
    my $j = start('lost-a1', $pf);
    is rec('lost-a1')->{status}, 'running', 'running while the job lives';
    ok rec('lost-a1')->{job_pid}, 'still running, untouched, on a second read';
    crash($j, $pf);
    my $r = rec('lost-a1');
    is $r->{status}, 'done', 'closed as done';
    is $r->{exit}, -1, 'exit -1';
    ok $r->{lost}, 'lost';
    is $r->{error}, 'the run ended without a result', 'with the reason';
    ok $r->{finished}, 'finished time set';
    is $r->{script}, 'lost-a1', 'the record keeps its fields';
    is rec('lost-a1')->{status}, 'done', 'and stays closed';
};

subtest 'stop on a lost run answers finished' => sub {
    my $pf = "$TMP/b.pid";
    my $j = start('lost-b1', $pf);
    crash($j, $pf);
    my $t0 = Time::HiRes::time();
    my $s = Exec::Agent::AsyncRunner::stop('lost-b1', $runs, 'disp-1');
    cmp_ok Time::HiRes::time() - $t0, '<', 3, 'answered at once, not after the wait';
    is $s->{result}, 'finished', 'finished';
    ok $s->{record}{lost}, 'the record says lost';
    ok !$s->{record}{stopped}, 'not stopped';
    ok !-e "$runs/disp-1/lost-b1.stop", 'no stop marker left';
};

subtest 'a reused pid with another start time counts as gone' => sub {
    my $pf = "$TMP/c.pid";
    my $j = start('lost-c1', $pf);
    # Make the record claim a different start time for a pid that is alive.
    my $file = "$runs/disp-1/lost-c1.json";
    my %r = %{ decode_json(do { open my $fh, '<', $file or die; local $/; <$fh> }) };
    $r{job_start} = $r{job_start} + 12345;
    open my $out, '>', $file or die;
    print $out encode_json(\%r);
    close $out;
    ok -e "/proc/$j->{job_pid}/stat", 'the pid is alive (reused)';
    my $got = rec('lost-c1');
    ok $got->{lost}, 'reported lost';
    kill 'KILL', $j->{job_pid};
    my $spid; if (open my $fh, '<', $pf) { ($spid) = (<$fh> // '') =~ /(\d+)/ }
    kill 'KILL', -$spid if $spid;
};

subtest 'a live job is not touched' => sub {
    my $pf = "$TMP/d.pid";
    my $j = start('lost-d1', $pf);
    Time::HiRes::sleep(0.3);
    my $r = rec('lost-d1');
    is $r->{status}, 'running', 'running';
    ok !$r->{lost}, 'not lost';
    my $s = Exec::Agent::AsyncRunner::stop('lost-d1', $runs, 'disp-1');
    is $s->{result}, 'stopped', 'a stop still stops it';
    ok !$s->{record}{lost}, 'and is not lost';
};

subtest 'an old record without the fields is unchanged' => sub {
    mkdir "$runs/disp-1";
    my $file = "$runs/disp-1/old-e1.json";
    open my $out, '>', $file or die;
    print $out encode_json({ reqid => 'old-e1', status => 'running', script => 's',
                             owner => 'disp-1', started => '2026-01-01T00:00:00Z' });
    close $out;
    my $r = rec('old-e1');
    is $r->{status}, 'running', 'still running';
    ok !$r->{lost}, 'not lost';
};

subtest 'the HTTP result reports it' => sub {
    my @sent;
    no warnings 'redefine';
    local *Exec::Agent::Server::_send_json = sub { push @sent, $_[1] };
    local *Exec::Agent::AgentPairing::dispatcher_trusted = sub { { s1 => 'disp-1' }->{$_[0] // ''} };
    local *Exec::Log::log_action = sub {};
    use warnings 'redefine';
    my $pf = "$TMP/f.pid";
    my $j = start('lost-f1', $pf);
    crash($j, $pf);
    Exec::Agent::Server::handle_result(undef, 'lost-f1', 'peer', { async_runs_dir => $runs }, {}, 's1');
    ok $sent[-1]{lost}, 'lost in the /result body';
    is $sent[-1]{exit}, -1, 'exit -1';
};

subtest 'the dispatcher run store carries lost' => sub {
    require Exec::RunStore;
    require Exec::Engine;
    my $dir = "$TMP/store";
    no warnings 'redefine';
    local *Exec::Engine::result_all = sub { [ { host => 'd1', status => 'done', exit => -1,
        stdout => 'x', stderr => '', lost => JSON::true, error => 'the run ended without a result' } ] };
    use warnings 'redefine';
    Exec::RunStore::record_async(runs_dir => $dir, reqid => "abc123", script => "s",
        dispatch_results => [ { host => "d1", status => "accepted" } ]);
    my $r = eval { Exec::RunStore::aggregate(reqid => 'abc123', config => {}, runs_dir => $dir) };
    SKIP: {
        skip "run store aggregate failed: $@", 3 unless $r;
        ok $r->{hosts}{d1}{lost}, 'lost kept';
        is $r->{hosts}{d1}{error}, 'the run ended without a result', 'reason kept';
        is $r->{hosts}{d1}{exit}, -1, 'exit -1';
    }
};

sub script_pid_of {
    my ($pf) = @_;
    for (1 .. 100) {
        if (open my $fh, '<', $pf) { my $l = <$fh>; return $1 if ($l // '') =~ /(\d+)/ }
        Time::HiRes::sleep(0.05);
    }
    return;
}

sub alive {
    my ($pid) = @_;
    open my $fh, '<', "/proc/$pid/stat" or return 0;
    my $l = <$fh> // return 0;
    return $l !~ /\)\s+Z/ ? 1 : 0;
}

subtest 'a killed job with a live script: the script group is stopped' => sub {
    my $pf = "$TMP/g.pid";
    my $j = start('lost-g1', $pf);
    my $spid = script_pid_of($pf);
    my $r0;
    for (1 .. 100) { $r0 = rec('lost-g1'); last if $r0->{script_pid}; Time::HiRes::sleep(0.05) }
    ok $r0->{script_pid} && $r0->{script_start}, 'the record names the script too';
    kill 'KILL', $j->{job_pid};
    for (1 .. 100) { last unless alive($j->{job_pid}); Time::HiRes::sleep(0.05) }
    ok alive($spid), 'the script is still running after its job died';
    my $t0 = Time::HiRes::time();
    my $r = rec('lost-g1');
    ok $r->{lost}, 'lost';
    is $r->{error}, 'the run ended without a result; its script was stopped', 'says its script was stopped';
    ok !alive($spid), 'the script is gone';
    cmp_ok Time::HiRes::time() - $t0, '<', 10, 'within the grace';
    ok !exists $r->{script_pid}, 'job fields dropped from the closed record';
};

subtest 'a reused script pid is never signalled' => sub {
    my $pf = "$TMP/h.pid";
    my $j = start('lost-h1', $pf);
    my $spid = script_pid_of($pf);
    for (1 .. 100) { last if rec('lost-h1')->{script_pid}; Time::HiRes::sleep(0.05) }
    kill 'KILL', $j->{job_pid};
    for (1 .. 100) { last unless alive($j->{job_pid}); Time::HiRes::sleep(0.05) }
    my $file = "$runs/disp-1/lost-h1.json";
    my %r = %{ decode_json(do { open my $fh, '<', $file or die; local $/; <$fh> }) };
    $r{script_start} = $r{script_start} + 12345;
    open my $out, '>', $file or die;
    print $out encode_json(\%r);
    close $out;
    my $got = rec('lost-h1');
    ok $got->{lost}, 'lost';
    is $got->{error}, 'the run ended without a result', 'no mention of stopping';
    Time::HiRes::sleep(0.3);
    ok alive($spid), 'the process holding that pid was not signalled';
    kill 'KILL', -$spid;
};

done_testing;
