#!/usr/bin/perl
# t/agent-async-executor.t  (T-017)
#
# Async runs under privilege separation: with executor_socket set, an async
# run's detached job (the agent's own user) hands the run to the executor in a
# v4 frame and holds the connection for the run's lifetime; the executor runs
# the script under its profile and the job records the outcome in the agent's
# run store. Driven through the agent's /run handler and a test build of
# src/ctrl-exec-executor.c (unprivileged 'default' profile,
# CTRL_EXEC_EXEC_ALLOW_UNPRIV, as in t/exec-run-deadline.t):
# - the run is accepted (202) and the script runs as the executor's action;
#   /result returns it to the submitting dispatcher only;
# - /stop stops it: SIGTERM to the action's group, SIGKILL after the grace;
# - the run deadline stops it the same way (timed_out);
# - a job killed from outside is closed as lost, and the executor stops its
#   script (SIGTERM, the grace, SIGKILL) when the job's connection closes;
# - a sync run whose connection closes is not stopped (unchanged);
# - an executor older than this (no v4), one that refuses the script, and one
#   that is not there: the async run is refused with the reason, nothing is
#   recorded.
# The profile's identity, capabilities and writable paths under root are in
# t/agent-async-executor-root.t.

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
use IO::Socket::UNIX qw();
use JSON::PP ();
use POSIX qw();
use Time::HiRes qw();

use Exec::Agent::AsyncRunner qw();
use Exec::Agent::Config      qw();
use Exec::Agent::ExecClient  qw();
use Exec::Agent::Server      qw();
use Exec::Log                qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;
plan skip_all => '/proc not available' unless -r '/proc/self/stat';
alarm 300;   # never hang the suite

my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}
my $JSON = JSON::PP->new->canonical;

umask 022;   # nothing group-writable: the executor refuses it (T-045)
my $TMP = ChildGuard::dir(tempdir(CLEANUP => 1));
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $TMP;
mkdir "$TMP/s" or die;
my $runs = "$TMP/runs";

my $BIN = "$TMP/ctrl-exec-executor";
system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }

# who: which process started it (the executor's handler, not the agent's job).
write_file("$TMP/s/who.sh", "#!/bin/sh\necho \"parent=\$(cat /proc/\$PPID/comm)\"\necho \"caller=\$ENVEXEC_CALLER_NAME\"\necho who-err >&2\nexit 3\n", 0755);
# slow: its pid, some output, then a long wait on a child in its group.
write_file("$TMP/s/slow.sh", "#!/bin/sh\necho \$\$ > \"$TMP/slow.pid\"\necho partial-out\nsleep 30 &\nwait\n", 0755);
# stubborn: ignores SIGTERM, so only the SIGKILL after the grace ends it.
write_file("$TMP/s/stubborn.sh", "#!/bin/sh\ntrap '' TERM\necho \$\$ > \"$TMP/stubborn.pid\"\necho stubborn-out\nwhile :; do sleep 1; done\n", 0755);
# late: leaves a mark after a second (a sync run whose connection closes).
write_file("$TMP/s/late.sh", "#!/bin/sh\nsleep 1\ntouch \"$TMP/late.done\"\n", 0755);
# hidden: the agent lists it, the executor's scripts.conf does not.
write_file("$TMP/s/hidden.sh", "#!/bin/sh\ntouch \"$TMP/hidden.ran\"\n", 0755);

my $agent_scripts = "who = $TMP/s/who.sh\nslow = $TMP/s/slow.sh\nstubborn = $TMP/s/stubborn.sh\n"
                  . "late = $TMP/s/late.sh\nhidden = $TMP/s/hidden.sh\n";
write_file("$TMP/scripts.conf", $agent_scripts);
(my $exec_scripts = $agent_scripts) =~ s/^hidden = .*\n//m;
write_file("$TMP/exec-scripts.conf", $exec_scripts);
my ($allowlist, $skipped);
{
    local $SIG{__WARN__} = sub {};
    ($allowlist, $skipped) = Exec::Agent::Config::load_allowlist_full("$TMP/scripts.conf", ["$TMP/s"]);
}

my $agent_conf = "$TMP/agent.conf";
write_file($agent_conf, "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $TMP/s\n[profile default]\n");
my $sock = "$TMP/exec.sock";
my $epid = ChildGuard::guarded_fork() // die "fork: $!";
if (!$epid) {
    open STDERR, '>>', "$TMP/executor.log" or POSIX::_exit(127);
    $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
    $ENV{CE_TEST_TRUSTED_UID} = $>;
    $ENV{CE_TEST_TRUSTED_TOP} = $TMP;
    exec($BIN, 'serve', $sock, $agent_conf, "$TMP/exec-scripts.conf", scalar getpwuid($>))
        or POSIX::_exit(127);
}
for (1 .. 100) { last if -S $sock; Time::HiRes::sleep(0.05) }
ok -S $sock, 'executor started' or BAIL_OUT('executor did not start');

my %trusted = (deadbeef => 'disp-1', cafe01 => 'disp-2');
my %config  = (script_dirs => ["$TMP/s"], executor_socket => $sock, async_runs_dir => $runs);

# One request through the agent's handler, as the serve loop makes it.
sub http {
    my ($request, $serial, %cfg) = @_;
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    print $client $request;
    $client->shutdown(1);
    Exec::Agent::Server::handle_connection(
        $server, '10.0.0.5', $allowlist, { %config, %cfg }, {}, \%trusted,
        $serial // 'deadbeef', {}, '9.9.9', $skipped,
    );
    $server->close;
    # By Content-Length, as the dispatcher reads it: a detached job holds a
    # copy of the handler's connection for its lifetime, so no EOF comes yet.
    my $resp = '';
    while (1) {
        my $n = sysread $client, my $chunk, 65536;
        last unless $n;
        $resp .= $chunk;
        if ($resp =~ /\A(.*?\r\n\r\n)/s) {
            my $hl = length $1;
            my ($len) = $1 =~ /Content-Length:\s*(\d+)/i;
            last if defined $len && length($resp) >= $hl + $len;
        }
    }
    $client->close;
    my ($head, $json) = split /\r\n\r\n/, $resp, 2;
    my ($code) = ($head // '') =~ m{^HTTP/\S+ (\d+)};
    return (eval { JSON::PP::decode_json($json // '') } // { raw => $resp }, $code);
}
sub submit {
    my ($script, $reqid, %o) = @_;
    my %cfg = %{ delete $o{config} // {} };
    my $body = $JSON->encode({ script => $script, args => [], reqid => $reqid, username => 'u',
                               async => JSON::PP::true, %o });
    return http("POST /run HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body",
                undef, %cfg);
}
sub result { my ($reqid, $serial) = @_; http("GET /result/$reqid HTTP/1.0\r\n\r\n", $serial) }
sub stop   { my ($reqid, $serial) = @_; http("POST /stop/$reqid HTTP/1.0\r\nContent-Length: 0\r\n\r\n", $serial) }

sub record { Exec::Agent::AsyncRunner::result($_[0], $runs, 'disp-1') }
sub done_record {
    my ($reqid, $secs) = @_;
    for (1 .. ($secs // 20) * 10) {
        my $r = record($reqid);
        return $r if $r && ($r->{status} // '') eq 'done';
        Time::HiRes::sleep(0.1);
    }
    return record($reqid);
}
sub running {
    my ($pid) = @_;
    open my $fh, '<', "/proc/$pid/stat" or return 0;
    my ($state) = (<$fh> // '') =~ /\)\s+(\S)/;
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

subtest 'an async run goes through the executor; its result is the owner\'s only' => sub {
    my ($r, $code) = submit('who', 'ax-who1', caller_name => 'alice@example.com');
    is $code, 202, 'accepted (202)' or diag explain $r;
    is $r->{status}, 'accepted', 'status accepted';
    my $rec = done_record('ax-who1');
    is $rec->{status}, 'done', 'the job recorded the outcome';
    is $rec->{exit}, 3, 'the script\'s exit status';
    like $rec->{stdout}, qr/^parent=ctrl-exec-exec/m, 'the script ran as the executor\'s action';
    like $rec->{stderr}, qr/who-err/, 'its stderr';
    like $rec->{stdout}, qr/^caller=alice\@example\.com$/m, 'the caller name reaches the script (v4 carries it)';
    ok $rec->{executor}, 'the record says it ran through the executor';
    ok !exists $rec->{script_pid}, 'no script pid: the script is the executor\'s';

    my ($other, $oc) = result('ax-who1', 'cafe01');
    is $oc, 404, 'another dispatcher: 404';
    is $other->{status}, 'unknown', 'answered as unknown';
    unlike $JSON->encode($other), qr/parent=/, 'and none of the output';
    my ($own, $c) = result('ax-who1', 'deadbeef');
    is $c, 200, 'the submitter: 200';
    is $own->{exit}, 3, 'its result';
    like $own->{stdout}, qr/parent=ctrl-exec-exec/, 'with the output';
    ok !grep({ ($_->{ACTION} // '') eq 'run-async-refused' } @logs), 'nothing refused';
};

subtest '/stop: SIGTERM to the action\'s group, SIGKILL after the grace' => sub {
    unlink "$TMP/stubborn.pid";
    my ($r, $code) = submit('stubborn', 'ax-stop1', deadline => 120, deadline_grace => 1);
    is $code, 202, 'accepted' or diag explain $r;
    my $pid = read_pid("$TMP/stubborn.pid");
    ok $pid && running($pid), 'the script is running';

    my ($o, $oc) = stop('ax-stop1', 'cafe01');
    is $oc, 404, 'another dispatcher cannot stop it';
    ok running($pid), 'still running';

    my $t0 = Time::HiRes::time();
    my ($s, $sc) = stop('ax-stop1', 'deadbeef');
    my $took = Time::HiRes::time() - $t0;
    is $sc, 200, 'the submitter: 200';
    is $s->{stop}, 'stopped', 'stop => stopped' or diag explain $s;
    is $s->{exit}, -1, 'exit -1';
    ok $s->{stopped}, 'stopped true';
    like $s->{stdout} // '', qr/stubborn-out/, 'the output written until then';
    cmp_ok $took, '>=', 0.9, "not before the grace ran out (${took}s)";
    ok gone_within($pid, 5), 'the script that ignored SIGTERM is gone';
    my $rec = record('ax-stop1');
    is $rec->{status}, 'done', 'the record is closed';
    ok $rec->{stopped}, 'as stopped';
};

subtest 'the run deadline stops it' => sub {
    unlink "$TMP/slow.pid";
    my $t0 = Time::HiRes::time();
    my ($r, $code) = submit('slow', 'ax-dl1', deadline => 1, deadline_grace => 1);
    is $code, 202, 'accepted' or diag explain $r;
    my $pid = read_pid("$TMP/slow.pid");
    my $rec = done_record('ax-dl1', 15);
    my $took = Time::HiRes::time() - $t0;
    is $rec->{status}, 'done', 'done';
    is $rec->{exit}, -1, 'exit -1';
    ok $rec->{timed_out}, 'timed_out';
    like $rec->{error} // '', qr/deadline/i, 'the error names the deadline';
    like $rec->{stdout} // '', qr/partial-out/, 'the output written until then';
    cmp_ok $took, '<', 8, "soon after the deadline (${took}s)";
    ok $pid && gone_within($pid, 5), 'the script is gone';
};

subtest 'a job killed from outside: lost, and the executor stops its script' => sub {
    unlink "$TMP/stubborn.pid";
    my ($r, $code) = submit('stubborn', 'ax-lost1', deadline => 120, deadline_grace => 1);
    is $code, 202, 'accepted' or diag explain $r;
    my $pid = read_pid("$TMP/stubborn.pid");
    my $rec;
    for (1 .. 100) { $rec = record('ax-lost1'); last if $rec && $rec->{job_pid}; Time::HiRes::sleep(0.05) }
    ok $rec && $rec->{job_pid}, 'the record names the job';
    ok $pid && running($pid), 'the script is running';

    kill 'KILL', $rec->{job_pid} if $rec && $rec->{job_pid};
    ok gone_within($pid, 8), 'the executor stopped the script (it ignores SIGTERM: SIGKILL after the grace)';
    my ($res, $c) = result('ax-lost1', 'deadbeef');
    is $c, 200, '/result answers';
    is $res->{status}, 'done', 'closed';
    ok $res->{lost}, 'as lost';
    is $res->{exit}, -1, 'exit -1';
    like $res->{error}, qr/the run ended without a result; the executor stops its script/, 'the reason';
    open my $lf, '<', "$TMP/executor.log";
    my $elog = do { local $/; <$lf> // '' };
    like $elog, qr/async job has gone; SIGTERM/, 'the executor logged the SIGTERM';
    like $elog, qr/async run's grace is over; SIGKILL/, 'and the SIGKILL';

    # The script's lock went with the job: the same script runs again.
    my ($again, $ac) = submit('stubborn', 'ax-lost2', deadline => 1, deadline_grace => 0);
    is $ac, 202, 'the script can run again';
    done_record('ax-lost2', 10);
};

subtest 'a sync run whose connection closes is not stopped' => sub {
    unlink "$TMP/late.done";
    my $c = IO::Socket::UNIX->new(Peer => $sock, Type => IO::Socket::UNIX::SOCK_STREAM()) or die $!;
    my $inner = pack('N', 0xCE0E0003) . join '', map { pack('N', length) . $_ }
        'caller-x', 'r-sync', 'disp-1', 'late', '', '';
    $inner .= pack('N', 0) . pack('N', 0);
    syswrite $c, pack('N', length $inner) . $inner;
    close $c;
    my $ok = 0;
    for (1 .. 60) { if (-e "$TMP/late.done") { $ok = 1; last } Time::HiRes::sleep(0.1) }
    ok $ok, 'the script ran to its end';
};

subtest 'refused: the reason, nothing started, nothing recorded' => sub {
    # An executor older than v4 answers any frame it cannot parse like this,
    # before it reads scripts.conf or starts anything.
    my $old = "$TMP/old.sock";
    my $opid = ChildGuard::guarded_fork() // die "fork: $!";
    if (!$opid) {
        my $l = IO::Socket::UNIX->new(Local => $old, Type => IO::Socket::UNIX::SOCK_STREAM(), Listen => 5)
            or POSIX::_exit(1);
        while (my $c = $l->accept) {
            my $h = ''; sysread $c, $h, 4;
            my $n = unpack 'N', $h; my $buf = '';
            while ($n > 0 && length $buf < $n) { sysread($c, my $chunk, $n - length $buf) or last; $buf .= $chunk }
            my $m = "executor: malformed request\n";
            syswrite $c, pack('l>', -1) . pack('N', 0) . pack('N', length $m) . $m;
            close $c;
        }
        POSIX::_exit(0);
    }
    for (1 .. 100) { last if -S $old; Time::HiRes::sleep(0.05) }

    @logs = ();
    my ($r, $code) = submit('who', 'ax-old1', config => { executor_socket => $old });
    is $code, 200, 'not accepted';
    is $r->{exit}, -1, 'exit -1';
    like $r->{error}, qr/does not support async runs.*Restart ctrl-exec-executor/, 'the reason, and what to do';
    ok !record('ax-old1'), 'no record';
    ok grep({ ($_->{ACTION} // '') eq 'run-async-refused'
              && ($_->{REASON} // '') eq 'executor does not support async runs' } @logs),
        'logged';
    kill 'TERM', $opid; waitpid $opid, 0;

    my ($h, $hc) = submit('hidden', 'ax-hid1');
    is $hc, 200, 'a script the executor does not permit: not accepted';
    is $h->{exit}, -1, 'exit -1';
    like $h->{error}, qr/executor: script not permitted/, 'the executor\'s reason';
    ok !record('ax-hid1'), 'no record';
    ok !-e "$TMP/hidden.ran", 'nothing ran';

    my ($u, $uc) = submit('who', 'ax-none1', config => { executor_socket => "$TMP/none.sock" });
    is $u->{exit}, -1, 'no executor: not accepted';
    like $u->{error}, qr/ctrl-exec-executor is not available/, 'the reason';
    ok !record('ax-none1'), 'no record';

    # And the script's lock was let go each time.
    my ($w, $wc) = submit('who', 'ax-who2');
    is $wc, 202, 'the script runs async afterwards';
    is done_record('ax-who2')->{exit}, 3, 'and completes';
};

kill 'TERM', $epid; waitpid $epid, 0;
done_testing;
