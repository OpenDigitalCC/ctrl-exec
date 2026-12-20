package Exec::Agent::ExecClient;

# Front-end -> executor client. The unprivileged agent serve loop uses this to
# hand an authorised run to the privileged executor (ctrl-exec-executor) over its
# unix socket, and to read back the captured result. The executor re-derives the
# script path and profile from its own root-owned config and applies the profile
# before exec; this side only frames the request and parses the response.
#
# Wire framing (big-endian, length-prefixed throughout; see src/ctrl-exec-executor.c):
#   request v1: [u32 total][field reqid][field disp][field script][field stdin]
#               [u32 argc] argc*[field arg]      where field = [u32 len][bytes]
#   request v2: [u32 total][u32 FRAME_V2_MAGIC][field reqid][field disp]
#               [field script][field stdin][field context]
#               [u32 argc] argc*[field arg]
#               [u32 nfields] nfields*([field name][field value])
#   request v3: [u32 total][u32 FRAME_V3_MAGIC][field caller] then v2 from
#               [field reqid] on
#   request v4: [u32 total][u32 FRAME_V4_MAGIC][u32 grace][field caller] then
#               v2 from [field reqid] on (an empty caller is none)
#   response:   [i32 exit][field stdout][field stderr]; for v4, when the run
#               starts, [u32 FRAME_V4_MAGIC] first
#
# v2 carries confidential run input (T-013): stdin is the context JSON for an
# input=context script (with 'input' when there is input), context is the JSON
# for CTRL_EXEC_CONTEXT (no input, no token), and the fields are the input as
# UTF-8 bytes. The executor picks which to deliver from its own scripts.conf.
# v1 is sent when there is nothing new to say (no input, and the script is
# input=context here), so such runs work with an executor of either age. An
# executor that predates v2 fails the magic as a field length and replies
# "executor: malformed request" without running anything; run() reports that
# as an executor without input support.
#
# v3 (T-101) is v2 with the authenticated caller's name in front, for the
# executor to export as ENVEXEC_CALLER_NAME. It is sent only when there is a
# name, so a run without one is framed exactly as before. An executor older
# than v3 reads the magic as v1's first field length, which is larger than
# any frame, and replies "executor: malformed request" before it looks up
# or runs anything; run() then sends the same run once more without the
# name (v1/v2 as above) and says so (executor_no_caller).
#
# v4 (T-017) is an async run: the agent's detached job (its own user) sends it
# and holds the connection for the run's lifetime. The executor decides the
# run exactly as for v1-v3; when the action is about to start it writes
# FRAME_V4_MAGIC ("accepted"), and the usual response when it ends. A refusal
# is the usual response with nothing before it. While the action runs, the
# connection closing stops it (SIGTERM, the grace, SIGKILL), so a job that is
# killed does not leave its script running. An executor older than v4 replies
# "executor: malformed request" without running anything: run() reports it
# (executor_no_async) and the agent refuses the async run with that reason.

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use Carp qw(croak);
use Encode qw();
use IO::Socket::UNIX qw();
use Time::HiRes qw();
use Errno qw(ENOENT ECONNREFUSED EACCES EPERM);

# The message for "cannot reach the executor". Names the executor, the socket and
# the cause, and says how to start it - so an operator reading a failed run does
# not have to guess that "connection refused" means the executor service is down.
sub unavailable_message ($path, $errno) {
    my $why = $errno == ENOENT       ? 'the socket does not exist'
            : $errno == ECONNREFUSED ? 'nothing is listening on the socket'
            : $errno == EACCES || $errno == EPERM
                                     ? 'permission denied on the socket'
            :                          do { local $! = $errno; "$!" };
    return "ctrl-exec-executor is not available ($why: $path). This agent has "
         . "executor_socket set, so every run goes through the executor and none "
         . "can proceed without it. Start it: systemctl start "
         . "ctrl-exec-executor.service (on a tarball install without gcc the "
         . "executor was never built: install gcc and libcap-dev, re-run "
         . "install.sh --agent). Or comment out executor_socket in agent.conf to "
         . "run without per-script profiles.";
}

# probe($path): undef when the executor accepts a connection, otherwise the
# unavailable_message. Used by self-check; opens and closes a connection only.
sub probe ($path) {
    my $sock = IO::Socket::UNIX->new(Peer => $path, Type => IO::Socket::UNIX::SOCK_STREAM());
    return unavailable_message($path, $! + 0) unless $sock;
    close $sock;
    return;
}

sub _field ($s) { pack('N', length $s) . $s }

# A field given as characters (a name or an argument, decoded from the
# request's JSON): its UTF-8 bytes (T-174). The JSON documents (stdin,
# context) are bytes already and go through _field.
sub _text ($s) { utf8::encode($s); return _field($s) }

use constant {
    FRAME_V2_MAGIC => 0xCE0E0002,
    FRAME_V3_MAGIC => 0xCE0E0003,
    FRAME_V4_MAGIC => 0xCE0E0004,
    MAX_GRACE      => 300,                 # the executor's bound for a v4 grace
    STOP_POLL      => 0.25,                # seconds between looks at a stop_check
    MAX_FRAME      => 16 * 1024 * 1024,    # the executor's request cap
    STOP_TERM      => 'T',                 # T-124 stop bytes (src/ctrl-exec-executor.c)
    STOP_KILL      => 'K',
    KILL_WAIT      => 3,                   # seconds to wait for the reply after STOP_KILL
};

# The old executor's reply to a frame it cannot parse.
my $OLD_EXECUTOR_REPLY = "executor: malformed request\n";

sub old_executor_async_message () {
    return "ctrl-exec-executor does not support async runs: it is older than this "
         . "agent. Restart ctrl-exec-executor.service so the upgraded executor "
         . "runs, or run synchronously.";
}

sub old_executor_message () {
    return "ctrl-exec-executor does not support run input: it is older than this "
         . "agent. Restart ctrl-exec-executor.service so the upgraded executor "
         . "runs (input, and scripts declared input=raw, raw:<name> or fields, "
         . "need it).";
}

sub _read_all ($sock, $n) {
    my $buf = '';
    while (length $buf < $n) {
        my $r = $sock->sysread(my $chunk, $n - length $buf);
        return unless defined $r && $r > 0;   # closed / error
        $buf .= $chunk;
    }
    return $buf;
}

sub _read_field ($sock) {
    my $lh = _read_all($sock, 4) // return;
    my $len = unpack 'N', $lh;
    return '' if $len == 0;
    return _read_all($sock, $len);
}

# Stopping a run (T-124). The frame is unchanged. While the action runs the
# executor reads the connection for stop bytes: STOP_TERM sends SIGTERM to the
# action's process group, STOP_KILL sends SIGKILL. So at the deadline
# (stop_at) or when the caller has gone (watch readable) run() sends
# STOP_TERM, waits up to the grace for the executor's reply (the output
# written until the action ended), then sends STOP_KILL and waits briefly
# again. Closing the connection or shutting down its writing half stops
# nothing (clients do that to end the request). An executor that predates this
# never reads the bytes: the action then runs on, the connection is closed
# after the waits, and the agent's caller still gets the stopped reply.

# run(%opts): socket, reqid, dispatcher_id, script, args (arrayref of character
# strings, sent as UTF-8), stdin (bytes),
# and for a v2 frame (T-013) context and/or input:
#   context - the JSON for CTRL_EXEC_CONTEXT (bytes; no input, no token)
#   input   - hashref of named string fields (character strings)
# A v2 frame is sent when either is given. With caller_name (T-101; already
# validated by the caller) a v3 frame is sent, and against an executor that
# predates v3 the run is sent once more without it, the result marked
# executor_no_caller. Returns { exit, stdout, stderr } or
# { exit => -1, error => ... } on a transport failure or a refusal before the
# executor ran anything (so the caller can report it like any other run error).
# With stop_at (absolute Time::HiRes time), grace (seconds, default 5) and/or
# watch (a handle readable when the caller has gone) the run is stopped as
# described above; the result then has exit -1 and stopped => 'deadline' or
# 'caller-gone', with the output when the executor replied within the grace.
#
# With async => 1 (T-017) a v4 frame is sent: on_accept (a coderef) is called
# when the executor has accepted the run and its action is starting, and
# stop_check (a coderef, polled every STOP_POLL seconds) stops the run like
# the deadline does (stopped => 'requested'). A run the executor did not start
# returns refused => 1 with its reply (exit, stdout, stderr, error), or
# executor_no_async when the executor predates v4; on_accept is not called.
sub run (%o) {
    my $caller = $o{caller_name};
    return _run_once($caller, %o) if $o{async};
    return _run_once(undef, %o) unless defined $caller && length $caller;
    my $r = _run_once($caller, %o);
    return $r unless $r->{executor_no_v3};
    # Nothing ran: the old executor refused the frame at its first length
    # check, before looking up the script. Safe to send the run again.
    my $again = _run_once(undef, %o);
    $again->{executor_no_caller} = 1;
    return $again;
}

sub _run_once ($caller, %o) {
    my $path = $o{socket} or croak "socket required";
    my $script = defined $o{script} ? $o{script} : croak "script required";
    my @args = @{ $o{args} // [] };
    my $stdin = defined $o{stdin} ? $o{stdin} : '';
    my $reqid = $o{reqid} // '';
    my $disp  = $o{dispatcher_id} // '';
    my $v4    = $o{async} ? 1 : 0;
    my $v3    = $v4 || defined $caller;
    my $v2    = $v3 || defined $o{context} || defined $o{input};

    my $inner;
    if ($v2) {
        my $input = $o{input} // {};
        my $fields = '';
        for my $name (sort keys %$input) {
            $fields .= _text($name) . _text($input->{$name});
        }
        my $grace = int($o{grace} // 5);
        $grace = MAX_GRACE if $grace > MAX_GRACE;
        $grace = 0 if $grace < 0;
        $inner = ($v4 ? pack('NN', FRAME_V4_MAGIC, $grace) . _text($caller // '')
                 : $v3 ? pack('N', FRAME_V3_MAGIC) . _text($caller) : pack('N', FRAME_V2_MAGIC))
               . _text($reqid) . _text($disp) . _text($script) . _field($stdin)
               . _field($o{context} // '')
               . pack('N', scalar @args) . join('', map { _text($_) } @args)
               . pack('N', scalar keys %$input) . $fields;
    }
    else {
        $inner = _text($reqid) . _text($disp) . _text($script) . _field($stdin)
               . pack('N', scalar @args) . join('', map { _text($_) } @args);
    }
    # The executor drops a larger request without a reply; say why here.
    return { exit => -1, error => 'request too large for the executor ('
                                . length($inner) . ' bytes; the limit is ' . MAX_FRAME . ')' }
        if length $inner > MAX_FRAME;

    my $sock = IO::Socket::UNIX->new(Peer => $path, Type => IO::Socket::UNIX::SOCK_STREAM())
        or return { exit => -1, error => unavailable_message($path, $! + 0),
                    executor_unavailable => 1 };
    binmode $sock;

    my $frame = pack('N', length $inner) . $inner;

    {
        local $SIG{PIPE} = 'IGNORE';
        my $w = $sock->syswrite($frame);
        return { exit => -1, error => "executor write failed: $!" }
            unless defined $w && $w == length $frame;
    }

    # v4: "accepted" before the action starts, or a refusal (the usual reply).
    my $eh;
    if ($v4) {
        $eh = _read_all($sock, 4);
        return { exit => -1, error => 'executor closed before responding', refused => 1 }
            unless defined $eh;
        if ($eh eq pack('N', FRAME_V4_MAGIC)) {
            undef $eh;
            $o{on_accept}->() if $o{on_accept};
        }
        else {
            my $exit = unpack 'l>', $eh;
            my $out  = _read_field($sock);
            my $err  = _read_field($sock);
            return { exit => -1, error => 'truncated executor response', refused => 1 }
                unless defined $out && defined $err;
            return { exit => -1, error => old_executor_async_message(), refused => 1,
                     executor_no_async => 1 }
                if $exit == -1 && $out eq '' && $err eq $OLD_EXECUTOR_REPLY;
            (my $why = Encode::decode('UTF-8', $err)) =~ s/\s+\z//;
            return { exit => $exit, stdout => Encode::decode('UTF-8', $out),
                     stderr => Encode::decode('UTF-8', $err), refused => 1,
                     error => (length $why ? $why : 'the executor did not start the run') };
        }
    }

    my $stopped;
    if (defined $o{stop_at} || $o{watch} || $o{stop_check}) {
        $stopped = _await_reply($sock, $o{stop_at}, $o{grace}, $o{watch}, $o{stop_check});
        return { exit => -1, stdout => '', stderr => '', stopped => $stopped->{reason} }
            if $stopped && $stopped->{closed};
        $stopped = $stopped->{reason} if $stopped;
    }

    $eh = _read_all($sock, 4);
    return { exit => -1, stdout => '', stderr => '', stopped => $stopped } if $stopped && !defined $eh;
    return { exit => -1, error => 'executor closed before responding' } unless defined $eh;
    my $exit = unpack 'l>', $eh;                  # signed 32-bit big-endian
    my $out  = _read_field($sock);
    my $err  = _read_field($sock);
    return { exit => -1, error => 'truncated executor response' }
        unless defined $out && defined $err;

    return { exit => -1, error => 'executor predates caller names', executor_no_v3 => 1 }
        if $v3 && $exit == -1 && $out eq '' && $err eq $OLD_EXECUTOR_REPLY;
    return { exit => -1, error => old_executor_message(), executor_no_input => 1 }
        if $v2 && $exit == -1 && $out eq '' && $err eq $OLD_EXECUTOR_REPLY;

    # The frame carries the action's output as bytes; decode it as the direct
    # path does (Runner::_slurp_pair_utf8): UTF-8 once, anything else as U+FFFD.
    return { exit   => ($stopped ? -1 : $exit),
             stdout => Encode::decode('UTF-8', $out),
             stderr => Encode::decode('UTF-8', $err),
             ($stopped ? (stopped => $stopped) : ()) };
}

# Wait for the executor's reply until stop_at, until $watch is readable
# (T-124) or until $check returns true (T-017; polled every STOP_POLL
# seconds). Returns undef when the reply is ready to read before any of them.
# Otherwise STOP_TERM is sent and the reply awaited for the grace, then
# STOP_KILL and the reply awaited for KILL_WAIT; returns { reason } when it
# came, or { reason, closed => 1 } when the connection was closed without one.
sub _await_reply ($sock, $stop_at, $grace, $watch, $check = undef) {
    my $reason;
    while (1) {
        my $rin = '';
        vec($rin, fileno($sock), 1) = 1;
        vec($rin, fileno($watch), 1) = 1 if $watch;
        my $wait;
        if (defined $stop_at) {
            $wait = $stop_at - Time::HiRes::time();
            $wait = 0 if $wait < 0;
        }
        $wait = STOP_POLL if $check && (!defined $wait || $wait > STOP_POLL);
        my $n = select(my $rout = $rin, undef, undef, $wait);
        next if $n < 0 && $!{EINTR};
        return if $n > 0 && vec($rout, fileno($sock), 1);
        if ($n > 0 && $watch && vec($rout, fileno($watch), 1)) { $reason = 'caller-gone'; last }
        if (defined $stop_at && Time::HiRes::time() >= $stop_at) { $reason = 'deadline'; last }
        if ($check && $check->()) { $reason = 'requested'; last }
        return if $n < 0;    # a select error: read the reply as usual
    }
    for my $step ([ STOP_TERM, $grace // 5 ], [ STOP_KILL, KILL_WAIT ]) {
        {
            local $SIG{PIPE} = 'IGNORE';
            $sock->syswrite($step->[0]);
        }
        return { reason => $reason } if _readable_within($sock, $step->[1]);
    }
    close $sock;
    return { reason => $reason, closed => 1 };
}

# True when $sock becomes readable within $secs.
sub _readable_within ($sock, $secs) {
    my $until = Time::HiRes::time() + $secs;
    while (1) {
        my $left = $until - Time::HiRes::time();
        return 0 if $left <= 0;
        my $rin = '';
        vec($rin, fileno($sock), 1) = 1;
        my $n = select(my $rout = $rin, undef, undef, $left);
        next if $n < 0 && $!{EINTR};
        return $n > 0 ? 1 : 0;
    }
}

1;
