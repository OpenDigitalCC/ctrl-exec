#!/usr/bin/perl
# t/agent-reap-handlers.t  (T-119)
#
# The agent and the executor each fork one handler per connection. Both serve
# loops reaped finished handlers only when the NEXT connection arrived, so while
# idle the handler of the last run stayed a zombie: one defunct child under
# ctrl-exec-agent and one under ctrl-exec-executor, replaced (never added to) by
# each run. Seen with ps on an OpenWrt router; the loops are the same on every
# platform. Here a real agent (t/lib/AgentRig) runs scripts through a test build
# of the executor, and after the runs neither process may keep a zombie child.
# The executor's reaping must not take the exit status of the action it runs,
# so the runs also check that a non-zero exit comes back exactly.
#
# Unprivileged: CTRL_EXEC_EXEC_ALLOW_UNPRIV, as in t/agent-scripts-autoreload.t.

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

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;
plan skip_all => '/proc not available' unless -r '/proc/self/stat';
require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();

umask 022;
my $rig = AgentRig->new;
my $d   = $rig->{dir};
my $BIN = "$d/ctrl-exec-executor";
system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }
mkdir "$d/s" or die;
write_file("$d/s/three.sh", "#!/bin/sh\necho three-ok\nexit 3\n", 0755);
my $sock = "$d/exec.sock";
$rig->set_conf("executor_socket = $sock\nscript_dirs = $d/s\n");
write_file($rig->{allow}, "three = $d/s/three.sh\n");

my $epid = ChildGuard::guarded_fork() // die "fork: $!";
if (!$epid) {
    open STDERR, '>>', "$d/executor.log" or POSIX::_exit(127);
    $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
    $ENV{CE_TEST_TRUSTED_UID} = $>;
    $ENV{CE_TEST_TRUSTED_TOP} = $d;
    exec($BIN, 'serve', $sock, $rig->{conf}, $rig->{allow}, scalar getpwuid($>))
        or POSIX::_exit(127);
}
for (1 .. 100) { last if -S $sock; select undef, undef, undef, 0.05 }
ok -S $sock, 'executor started' or BAIL_OUT('executor did not start');
ok $rig->start, 'agent started' or BAIL_OUT('agent did not start: ' . $rig->log_text);

# Zombie children of $ppid, from /proc/<pid>/stat ("pid (comm) state ppid ...";
# comm may hold spaces or parentheses, so split after the LAST ')').
sub zombies_of {
    my ($ppid) = @_;
    my @z;
    opendir my $dh, '/proc' or return ();
    for my $p (grep { /\A\d+\z/ } readdir $dh) {
        open my $fh, '<', "/proc/$p/stat" or next;
        my $st = <$fh> // next;
        close $fh;
        my ($rest) = $st =~ /\)\s+(.*)\z/s or next;
        my ($state, $pp) = split ' ', $rest;
        push @z, $p if $state eq 'Z' && $pp == $ppid;
    }
    return @z;
}

# Wait up to $secs for $ppid to have no zombie child; returns those left.
sub zombies_after {
    my ($ppid, $secs) = @_;
    my @z;
    for (1 .. $secs * 10) {
        @z = zombies_of($ppid);
        return () unless @z;
        select undef, undef, undef, 0.1;
    }
    return @z;
}

my $JSON = JSON::PP->new;
for my $n (1 .. 3) {
    my ($status, $body) = $rig->call(POST => '/run',
        $JSON->encode({ script => 'three', args => [], reqid => "reap-$n" }));
    my $r = eval { $JSON->decode($body // '') } // {};
    is $r->{exit}, 3, "run $n: the action's exit status comes back exactly"
        or diag explain { http => $status, %$r };
    like $r->{stdout} // '', qr/three-ok/, "run $n: stdout delivered";
}

# Idle now: no further connection will arrive to trigger the old reap.
my @za = zombies_after($rig->{pid}, 5);
is scalar(@za), 0, 'agent: no handler left as a zombie once the runs are done'
    or diag "zombie children of the agent: @za";
my @ze = zombies_after($epid, 5);
is scalar(@ze), 0, 'executor: no handler left as a zombie once the runs are done'
    or diag "zombie children of the executor: @ze";
ok $rig->alive && kill(0, $epid), 'agent and executor still serving';

$rig->stop;
kill 'TERM', $epid;
waitpid $epid, 0;
done_testing;
