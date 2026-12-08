#!/usr/bin/perl
# t/agent-early-hup.t
#
# T-133: a reload (SIGHUP) that arrives while the agent is still starting must
# not end it. `systemctl enable --now` then `systemctl reload` sent the HUP
# before serve had installed its handler; the default action ended the agent
# and systemd took that for a clean exit, so it stayed down. The agent now
# takes a HUP from its first statement as a flag and applies it as one reload
# once it can.
#
# 1. Deterministic: agent.conf is a FIFO, so serve blocks reading it at
#    start-up; a HUP then (twice) leaves it alive, and once the config is
#    written it serves and logs exactly one signal reload.
# 2. Many runs: a HUP a few milliseconds after the agent has started (from its
#    first statement on, with a spread of delays across its start-up), each
#    run alive afterwards with the reload applied.
# 3. Other modes keep the default: a HUP still ends a CLI command.
# 4. A HUP that comes after the handler is in place but before the agent
#    serves is applied once it serves, not inside start-up code (T-167): run
#    there, the reload could free the values of the statement it interrupted
#    and end the agent ("Bizarre copy of HASH in list assignment"). Start-up
#    is held inside the ML-DSA probe by a stand-in openssl on PATH.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin     qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use POSIX       qw(mkfifo WNOHANG);
use Time::HiRes qw(time sleep);
use ChildGuard;

require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();
plan skip_all => 'needs /proc' unless -r "/proc/$$/status";

my $agent = "$Bin/../bin/ctrl-exec-agent";
my $RUNS  = $ENV{EARLY_HUP_RUNS} // 20;
# Every wait is for what the agent does (a state in /proc, a log line, its
# end), bounded by $WAIT: generous, as under the suite (prove -j2, nice 19 on
# two cores shared with the host) a start-up can stall. An agent that ends is
# reported with its wait status and log at once, and counted as not alive: it
# was reaped twice before, so an agent that died at start-up (its port taken
# by another connection between two runs - AgentRig now holds the port) read
# as alive with its reload missing (T-167).
my $WAIT  = 120;

sub slurp { open(my $f, '<', $_[0]) or return ''; local $/; return <$f> // '' }

# start(rig, conf path, mode): the agent exec'd with output to the rig's log
sub start {
    my ($rig, $conf, @mode) = @_;
    my $pid = ChildGuard::guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        open STDERR, '>>', $rig->{log} or die;
        open STDOUT, '>>', $rig->{log} or die;
        exec $^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog', $agent,
            '--config', $conf, '--allowlist', $rig->{allow}, @mode or die "exec: $!";
    }
    return $pid;
}

# until(secs, sub): poll every millisecond; true when sub is
sub until_ok {
    my ($secs, $cb) = @_;
    my $end = time + $secs;
    while (time < $end) { return 1 if $cb->(); sleep 0.001 }
    return 0;
}

# SIGHUP blocked or caught: the agent's start-up hold, or serve's handler
sub hup_held {
    my $st = slurp("/proc/$_[0]/status");
    return grep { $st =~ /^$_:\s*([0-9a-f]+)/m && hex($1) & 1 } qw(SigBlk SigCgt);
}
sub execd      { slurp("/proc/$_[0]/cmdline") =~ /ctrl-exec-agent/ }
sub gone       { my ($pid) = @_; return waitpid($pid, WNOHANG) == $pid ? ($? || -1) : 0 }

my $rig = AgentRig->new(allowlist => "hello = /bin/true\n");
my $conf_text = slurp($rig->{conf});

# --- 1. HUP while serve is blocked reading agent.conf --------------------------
{
    my $fifo = "$rig->{dir}/agent-fifo.conf";
    mkfifo($fifo, 0600) or die "mkfifo: $!";
    my $from = $rig->log_len;
    my $pid = start($rig, $fifo, 'serve');
    ok until_ok($WAIT, sub { execd($pid) && slurp("/proc/$pid/wchan") =~ /wait_for_partner|fifo|pipe/ }),
        'serve is blocked opening agent.conf (a FIFO with no writer)';
    kill 'HUP', $pid;
    sleep 0.05;
    kill 'HUP', $pid;
    sleep 0.3;
    my $st = gone($pid);
    is $st, 0, 'two HUPs during start-up: the agent is still running'
        or diag sprintf 'ended: wait status %d (signal %d)', $st, $st & 127;
    # feed agent.conf for every open of it (start-up and the reload)
    my $writer = ChildGuard::guarded_fork() // die;
    if ($writer == 0) {
        $SIG{PIPE} = 'IGNORE';
        while (1) {
            open(my $w, '>', $fifo) or exit 1;
            print $w $conf_text;
            close $w;
            sleep 0.01;
        }
    }
    SKIP: {
        skip 'the agent ended', 3 if $st;
        ok $rig->wait_log(qr/ACTION=start PORT=$rig->{port}/, $WAIT, $from), 'it then started serving'
            or diag substr($rig->log_text, $from);
        ok $rig->wait_log(qr/ACTION=allowlist-reload REASON=signal/, $WAIT, $from),
            'and applied the HUPs as a reload';
        sleep 0.5;
        my @reloads = substr($rig->log_text, $from) =~ /ACTION=allowlist-reload REASON=signal/g;
        is scalar @reloads, 1, 'one reload for the HUPs that came during start-up';
    }
    kill 'TERM', $writer; waitpid $writer, 0;
    kill 'TERM', $pid; waitpid $pid, 0;
}

# --- 2. a HUP within milliseconds of start, many runs ---------------------------
{
    my ($alive, $reloaded, $early) = (0, 0, 0);
    my @why;
    for my $i (0 .. $RUNS - 1) {
        my $from = $rig->log_len;
        my $pid = start($rig, $rig->{conf}, 'serve');
        # from the agent's first statement on, a spread of
        # delays across start-up: 0, 10, 20 ... ms (the handler in place: SIGHUP
        # blocked from the first statement, caught once serve can reload)
        # (until then a HUP would end it: the run is not made)
        if (!until_ok($WAIT, sub { execd($pid) && hup_held($pid) })) {
            push @why, "run $i: SIGHUP neither blocked nor caught after ${WAIT}s";
            kill 'TERM', $pid; waitpid $pid, 0;
            next;
        }
        sleep(($i % 20) * 0.010);
        $early++ unless substr($rig->log_text, $from) =~ /ACTION=start/;
        kill 'HUP', $pid;
        # Start-up, or the agent's end: then its wait status (reaped once, so
        # it counts as not alive) and what it logged are reported.
        my ($st, $end) = (0, time + $WAIT);
        my $started = sub { substr($rig->log_text, $from) =~ /ACTION=start PORT=$rig->{port}/ };
        sleep 0.05 until $started->() || ($st = gone($pid)) || time > $end;
        if (!$started->()) {
            push @why, "run $i: no start ("
                . ($st ? sprintf('ended: wait status %d, signal %d', $st, $st & 127) : 'running')
                . "), its log:\n" . substr($rig->log_text, $from);
        }
        elsif (!$rig->wait_log(qr/ACTION=allowlist-reload REASON=signal/, $WAIT, $from)) {
            push @why, "run $i: no reload logged";
        }
        else { $reloaded++ }
        $st ||= gone($pid);
        $alive++ unless $st;
        next if $st;
        kill 'TERM', $pid; waitpid $pid, 0;
    }
    is $alive, $RUNS, "$RUNS runs, a HUP within milliseconds of start: alive every time"
        or diag join "\n", @why;
    is $reloaded, $RUNS, 'and every one applied the reload' or diag join "\n", @why;
    cmp_ok $early, '>', 0, "the HUP came before the agent was serving in $early of $RUNS runs";
}

# --- 3. other modes keep the default action -------------------------------------
{
    my $fifo = "$rig->{dir}/cli-fifo.conf";
    mkfifo($fifo, 0600) or die "mkfifo: $!";
    my $pid = start($rig, $fifo, 'self-check');
    ok until_ok($WAIT, sub { execd($pid) && slurp("/proc/$pid/wchan") =~ /wait_for_partner|fifo|pipe/ }), 'self-check blocked on agent.conf';
    kill 'HUP', $pid;
    ok until_ok($WAIT, sub { waitpid($pid, WNOHANG) == $pid }), 'self-check ended by the HUP';
    is $? & 127, 1, 'by SIGHUP, as before';
}

# --- 4. a HUP during start-up is applied once the agent serves -------------------
{
    my $bin = "$rig->{dir}/probe-bin";
    mkdir $bin or die "mkdir: $!";
    my ($real) = grep { -x } map { "$_/openssl" } split /:/, $ENV{PATH};
    $real // BAIL_OUT('openssl not on PATH');
    # The ML-DSA probe waits (at most 60s) for the test; every other call is
    # the real openssl.
    open my $o, '>', "$bin/openssl" or die;
    print $o <<"SH";
#!/bin/sh
case "\$*" in
*ML-DSA*)
    : > "$bin/probe-started"
    n=0
    while [ ! -e "$bin/release" ] && [ \$n -lt 1200 ]; do sleep 0.05; n=\$((n + 1)); done
    exit 1 ;;
esac
exec "$real" "\$@"
SH
    close $o;
    chmod 0755, "$bin/openssl";
    local $ENV{PATH} = "$bin:$ENV{PATH}";

    my $from = $rig->log_len;
    my $pid = start($rig, $rig->{conf}, 'serve');
    ok until_ok($WAIT, sub { -e "$bin/probe-started" }), 'start-up is held in the ML-DSA probe';
    my $st = slurp("/proc/$pid/status");
    ok $st =~ /^SigCgt:\s*([0-9a-f]+)/m && hex($1) & 1, 'the HUP handler is in place';
    kill 'HUP', $pid;
    open my $r, '>', "$bin/release" or die;
    close $r;
    my $log = $rig->wait_log(qr/ACTION=start PORT=$rig->{port}.*ACTION=allowlist-reload REASON=signal|ACTION=allowlist-reload REASON=signal.*ACTION=start PORT=$rig->{port}/s, $WAIT, $from) // '';
    ok index($log, 'ACTION=allowlist-reload REASON=signal') > index($log, "ACTION=start PORT=$rig->{port}")
        && index($log, "ACTION=start PORT=$rig->{port}") >= 0,
        'the HUP is applied as one reload after the agent starts serving'
        or diag substr($rig->log_text, $from);
    ok !gone($pid), 'and the agent runs';
    kill 'TERM', $pid; waitpid $pid, 0;
}

done_testing;
