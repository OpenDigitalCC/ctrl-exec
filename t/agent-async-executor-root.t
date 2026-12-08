#!/usr/bin/perl
# t/agent-async-executor-root.t  (T-017)
#
# Async runs through the executor apply the script's profile exactly as sync
# runs do: the privilege-drop path (run_as, capability set, writable paths)
# only runs as root, so this file needs root and skips without it, as
# t/exec-privilege-root.t and t/exec-writable-root.t do:
#
#     sudo prove -Ilib t/agent-async-executor-root.t
#
# - an async run's probe reports the profile's uid/gid, exactly its declared
#   capabilities, and writes only where the profile allows;
# - /stop and a killed job stop the profiled script (another uid than the
#   agent's job), through the executor.
# The unprivileged cases (stop, deadline, lost, refusals) are in
# t/agent-async-executor.t.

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
use POSIX qw();
use Time::HiRes qw();

use Exec::Agent::AsyncRunner qw();

plan skip_all => 'must run as root (the executor privilege-drop path)' unless $> == 0;
my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;
plan skip_all => '/proc not available' unless -r '/proc/self/stat';
my @nobody = getpwnam('nobody');
plan skip_all => 'no "nobody" user to drop to' unless @nobody;
my ($nobody_uid, $nobody_gid) = @nobody[2, 3];
alarm 300;

my $CAP_NBS_HEX = '0000000000000400';   # CAP_NET_BIND_SERVICE only

# Under /var/lib (root-owned, 0755, and unlike /run never mounted noexec): the
# profile mounts a private /tmp, and the
# executor refuses a script under a directory others can write (T-045).
umask 022;
my $TMP = ChildGuard::dir(tempdir(DIR => '/var/lib', CLEANUP => 1));
chmod 0755, $TMP;
my $BIN = "$TMP/ctrl-exec-executor";
system($cc, '-O2', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile the executor';

my $WOK     = "$TMP/writable"; mkdir $WOK;     chown $nobody_uid, $nobody_gid, $WOK;
my $OUTSIDE = "$TMP/outside";  mkdir $OUTSIDE; chmod 0777, $OUTSIDE;   # only the profile stops it
my $runs    = "$TMP/runs";

sub write_file { my ($p, $c) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod 0755, $p }
write_file("$TMP/probe.sh", <<"SH");
#!/bin/sh
echo "UID=\$(id -u)"
echo "GID=\$(id -g)"
grep -E '^(CapEff|CapBnd|NoNewPrivs):' /proc/self/status | sed 's/:[[:space:]]*/=/'
if echo ok > "$WOK/f" 2>/dev/null;     then echo "INSIDE=ok";  else echo "INSIDE=denied";  fi
if echo ok > "$OUTSIDE/f" 2>/dev/null; then echo "OUTSIDE=ok"; else echo "OUTSIDE=denied"; fi
SH
write_file("$TMP/sleeper.sh", "#!/bin/sh\ntrap '' TERM\necho \$\$ > \"$WOK/sleeper.pid\"\necho \"UID=\$(id -u)\"\nwhile :; do sleep 1; done\n");

my $agent_conf = "$TMP/agent.conf";
open my $a, '>', $agent_conf or die $!;
print $a "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $TMP\n"
       . "[profile confined]\nrun_as = nobody\ncaps = CAP_NET_BIND_SERVICE\nwritable = $WOK\n";
close $a;
my $scripts_conf = "$TMP/scripts.conf";
open my $s, '>', $scripts_conf or die $!;
print $s "probe = $TMP/probe.sh profile=confined\nsleeper = $TMP/sleeper.sh profile=confined\n";
close $s;

my $sock = "$TMP/exec.sock";
my $epid = ChildGuard::guarded_fork() // die "fork: $!";
if (!$epid) {
    open STDERR, '>', "$TMP/serve.err";
    exec($BIN, 'serve', $sock, $agent_conf, $scripts_conf, 'root') or POSIX::_exit(127);
}
for (1 .. 100) { last if -S $sock; Time::HiRes::sleep(0.05) }
ok -S $sock, 'executor started' or BAIL_OUT('executor did not start');

sub submit {
    my ($script, $reqid, %o) = @_;
    return Exec::Agent::AsyncRunner::submit(
        reqid => $reqid, script => $script, script_path => "$TMP/unused", owner => 'disp-1',
        runs_dir => $runs, grace => 1, %o,
        executor => { socket => $sock, reqid => $reqid, dispatcher_id => 'disp-1',
                      script => $script, args => [], stdin => '{}' },
    );
}
sub record { Exec::Agent::AsyncRunner::result($_[0], $runs, 'disp-1') }
sub done_record {
    my ($reqid) = @_;
    for (1 .. 200) {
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
sub sleeper_pid {
    for (1 .. 100) {
        if (open my $fh, '<', "$WOK/sleeper.pid") { my $p = <$fh>; return $1 if defined $p && $p =~ /(\d+)/ }
        Time::HiRes::sleep(0.05);
    }
    return;
}
sub uid_of {
    my ($pid) = @_;
    open my $fh, '<', "/proc/$pid/status" or return;
    while (<$fh>) { return $1 if /^Uid:\s+(\d+)/ }
    return;
}

subtest 'the async run has the profile: run_as, exactly its caps, its writable paths' => sub {
    my $r = submit('probe', 'axr-probe1');
    ok $r->{ok}, 'accepted' or diag explain $r;
    my $rec = done_record('axr-probe1');
    is $rec->{status}, 'done', 'done' or diag explain $rec;
    my %kv = map { /^(\w+)=(.+)$/ ? ($1 => $2) : () } split /\n/, $rec->{stdout} // '';
    is $kv{UID}, $nobody_uid, 'runs as the profile\'s run_as user';
    is $kv{GID}, $nobody_gid, 'and its group';
    is $kv{CapEff}, $CAP_NBS_HEX, 'effective caps are exactly the declared ones';
    is $kv{CapBnd}, $CAP_NBS_HEX, 'the bounding set too';
    is $kv{NoNewPrivs}, 1, 'no_new_privileges';
    is $kv{INSIDE}, 'ok', 'writes inside its writable path';
    is $kv{OUTSIDE}, 'denied', 'and nowhere else';
};

subtest '/stop ends the profiled script (another uid), TERM then KILL' => sub {
    unlink "$WOK/sleeper.pid";
    my $r = submit('sleeper', 'axr-stop1');
    ok $r->{ok}, 'accepted' or diag explain $r;
    my $pid = sleeper_pid();
    ok $pid && running($pid), 'running';
    is uid_of($pid), $nobody_uid, 'as the profile\'s user';
    my $st = Exec::Agent::AsyncRunner::stop('axr-stop1', $runs, 'disp-1');
    is $st->{result}, 'stopped', 'stopped' or diag explain $st;
    ok gone_within($pid, 5), 'the script is gone';
};

subtest 'a killed job: the executor stops the profiled script, the run is lost' => sub {
    unlink "$WOK/sleeper.pid";
    my $r = submit('sleeper', 'axr-lost1');
    ok $r->{ok}, 'accepted' or diag explain $r;
    my $pid = sleeper_pid();
    my $rec;
    for (1 .. 100) { $rec = record('axr-lost1'); last if $rec && $rec->{job_pid}; Time::HiRes::sleep(0.05) }
    ok $rec && $rec->{job_pid}, 'the record names the job';
    kill 'KILL', $rec->{job_pid} if $rec && $rec->{job_pid};
    ok $pid && gone_within($pid, 8), 'the executor stopped the script';
    my $now = record('axr-lost1');
    ok $now->{lost}, 'the run is closed as lost';
};

kill 'TERM', $epid; waitpid $epid, 0;
done_testing;
