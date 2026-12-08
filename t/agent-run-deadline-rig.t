#!/usr/bin/perl
# t/agent-run-deadline-rig.t  (T-124)
#
# A real agent (t/lib/AgentRig), on the direct path and through a test build of
# the executor:
# - a /run body with a deadline is stopped there: the reply has exit -1,
#   timed_out, the error and the output written so far, and what the script
#   started is gone;
# - with a deadline, a caller that closes its connection stops the run (logged
#   ACTION=run-stopped REASON=caller-gone);
# - without one (every existing dispatcher), a run outlives a caller that went
#   away, exactly as before;
# - an invalid deadline is dropped and logged, and the run goes on.
#
# Unprivileged: CTRL_EXEC_EXEC_ALLOW_UNPRIV, as in t/agent-reap-handlers.t.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use ChildGuard ();
use JSON::PP ();
use POSIX qw();
use IO::Socket::SSL qw(SSL_VERIFY_NONE);
use Time::HiRes qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;
plan skip_all => '/proc not available' unless -r '/proc/self/stat';
require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();

umask 022;
my $JSON = JSON::PP->new;

sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }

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

# One rig: the scripts, and an executor when $with_executor.
sub make_rig {
    my ($with_executor) = @_;
    my $rig = AgentRig->new;
    my $d   = $rig->{dir};
    mkdir "$d/s" or die;
    write_file("$d/s/slow.sh", "#!/bin/sh\nsleep 20 &\necho \$! > $d/bg.pid\necho partial-out\nwait\n", 0755);
    write_file("$d/s/later.sh", "#!/bin/sh\nsleep 3\necho done > $d/later.done\n", 0755);
    write_file("$d/s/quick.sh", "#!/bin/sh\necho quick-ok\nexit 4\n", 0755);
    my ($epid, $extra) = (undef, "script_dirs = $d/s\n");
    if ($with_executor) {
        my $bin = "$d/ctrl-exec-executor";
        system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $bin, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
            or return;
        my $sock = "$d/exec.sock";
        $extra .= "executor_socket = $sock\n";
        $rig->set_conf($extra);
        $epid = ChildGuard::guarded_fork() // die "fork: $!";
        if (!$epid) {
            open STDERR, '>>', "$d/executor.log" or POSIX::_exit(127);
            $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
            $ENV{CE_TEST_TRUSTED_UID} = $>;
            $ENV{CE_TEST_TRUSTED_TOP} = $d;
            exec($bin, 'serve', $sock, $rig->{conf}, $rig->{allow}, scalar getpwuid($>))
                or POSIX::_exit(127);
        }
        for (1 .. 100) { last if -S $sock; Time::HiRes::sleep(0.05) }
        -S $sock or return;
    }
    else {
        $rig->set_conf($extra);
    }
    write_file($rig->{allow}, "slow = $d/s/slow.sh\nlater = $d/s/later.sh\nquick = $d/s/quick.sh\n");
    $rig->start or return;
    return ($rig, $epid);
}

# Send a /run and close the connection after $secs without reading the reply.
sub run_and_leave {
    my ($rig, $body, $secs) = @_;
    my $d = $rig->{dir};
    my $c = IO::Socket::SSL->new(
        PeerAddr => '127.0.0.1', PeerPort => $rig->{port},
        SSL_cert_file => "$d/trusted.crt", SSL_key_file => "$d/trusted.key",
        SSL_ca_file => "$d/ca.crt", SSL_verify_mode => SSL_VERIFY_NONE, Timeout => 15,
    ) or die "connect: $IO::Socket::SSL::SSL_ERROR";
    print $c "POST /run HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    Time::HiRes::sleep($secs);
    close $c;
}

for my $path ('direct', 'executor') {
    subtest "$path path" => sub {
        my ($rig, $epid) = make_rig($path eq 'executor');
        plan skip_all => "could not start the $path rig" unless $rig;
        my $d = $rig->{dir};

        # Stopped at the deadline.
        unlink "$d/bg.pid";
        my $t0 = Time::HiRes::time();
        my ($status, $body) = $rig->call(POST => '/run', $JSON->encode({
            script => 'slow', args => [], reqid => 'dl-1', deadline => 1, deadline_grace => 2 }));
        my $took = Time::HiRes::time() - $t0;
        my $r = eval { $JSON->decode($body // '') } // {};
        is $status, 200, 'HTTP 200';
        cmp_ok $took, '<', 6, "reply soon after the deadline (${took}s)";
        is $r->{exit}, -1, 'exit -1';
        ok $r->{timed_out}, 'timed_out: true';
        like $r->{error} // '', qr/stopped at the deadline \(1s\)/, 'error says why';
        like $r->{stdout} // '', qr/partial-out/, 'output written before the stop';
        my $bg = read_pid("$d/bg.pid");
        ok defined $bg && gone_within($bg, 5), 'what the script started is gone';
        like $rig->log_text, qr/ACTION=run-stopped .*REASON=deadline/, 'logged run-stopped';

        # With a deadline, a caller that goes away stops the run.
        unlink "$d/bg.pid";
        my $from = $rig->log_len;
        run_and_leave($rig, $JSON->encode({
            script => 'slow', args => [], reqid => 'dl-2', deadline => 30, deadline_grace => 1 }), 1.5);
        ok $rig->wait_log(qr/ACTION=run-stopped .*REASON=caller-gone/, 8, $from),
            'caller gone: logged run-stopped REASON=caller-gone';
        $bg = read_pid("$d/bg.pid");
        ok defined $bg && gone_within($bg, 5), 'caller gone: what the script started is gone';

        # Without a deadline: the run outlives its caller, as before.
        unlink "$d/later.done";
        run_and_leave($rig, $JSON->encode({ script => 'later', args => [], reqid => 'dl-3' }), 0.5);
        my $done = 0;
        for (1 .. 80) { if (-e "$d/later.done") { $done = 1; last } Time::HiRes::sleep(0.1) }
        ok $done, 'no deadline: the run finished after its caller went away';

        # An invalid deadline is dropped; the run goes on.
        $from = $rig->log_len;
        ($status, $body) = $rig->call(POST => '/run', $JSON->encode({
            script => 'quick', args => [], reqid => 'dl-4', deadline => 'soon' }));
        $r = eval { $JSON->decode($body // '') } // {};
        is $r->{exit}, 4, 'invalid deadline: the run completes (exit 4)';
        ok !$r->{timed_out}, 'invalid deadline: not timed out';
        like substr($rig->log_text, $from), qr/ACTION=run-deadline .*RESULT=dropped/,
            'invalid deadline: logged as dropped';

        $rig->stop;
        if ($epid) { kill 'TERM', $epid; waitpid $epid, 0 }
    };
}

done_testing;
