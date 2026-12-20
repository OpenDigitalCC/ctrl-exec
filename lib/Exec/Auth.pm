package Exec::Auth;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON  qw(encode_json);
use Carp  qw(croak);
use POSIX qw(strftime WNOHANG);
use IO::Handle ();

use Exec::Log qw();


# Exit codes returned by auth hooks
use constant {
    AUTH_OK          => 0,
    AUTH_DENIED      => 1,
    AUTH_BAD_CREDS   => 2,
    AUTH_INSUFFICIENT => 3,
};

my %CODE_REASON = (
    AUTH_DENIED,       'denied',
    AUTH_BAD_CREDS,    'bad credentials',
    AUTH_INSUFFICIENT, 'insufficient privilege',
);

# Check authorisation for a request by running the configured auth hook.
#
# If no hook is configured (auth_hook absent or empty in config), the call
# is unconditionally authorised. This preserves backwards compatibility for
# CLI use without a hook configured.
#
# Required opts:
#   action    => 'run' | 'ping' | ... ('status' and 'stop' check a stored run)
#   config    => \%config          (may contain auth_hook path)
#
# Optional opts:
#   script    => $name             (empty string for ping)
#   hosts     => \@hosts           (default [])
#   args      => \@args            (default [])
#   username  => $str              (default '')
#   token     => $str              (default '')
#   source_ip => $str              (default '127.0.0.1'; 'unix:<path>' for an
#                                   API caller on the unix socket)
#   peer_uid  => $n                (the socket caller's uid from SO_PEERCRED;
#                                   undef for TCP callers and the CLI)
#   listener  => $str              (API callers: unix | tcp | tls, the listener the
#                                   connection arrived on, set by the API's accept
#                                   loop. With 'caller' it reaches the hook as
#                                   ENVEXEC_CALLER / ENVEXEC_LISTENER. The agent side
#                                   passes neither, and neither variable is set)
#   submitter => \%rec             ('status' and 'stop' only: the stored submitter; its
#                                   peer_uid reaches the hook as owner_peer_uid)
#   dispatcher        => $str      (calling dispatcher's stable identity, default '')
#   dispatcher_serial => $str      (calling dispatcher's cert serial, default '')
#   input_names => \@names         (names of the run's input fields, default [])
#   input_bytes => $n              (total bytes of the input values, default 0)
#
# Input values never reach a hook: a hook sees only the field names and the
# total size. Passing the values (opt 'input') is a programming error.
#
# A dispatcher-side hook (one given 'caller') may name the authenticated
# caller (T-101): on an allow, one line 'caller=<name>' on its standard output.
# A valid name is returned as caller_name; an invalid one, or more than one
# caller= line, is dropped and logged and the call is still allowed. Any other
# output is ignored, and on a deny all of it is. The agent-side hook's output
# is never read for a name.
#
# Returns:
#   { ok => 1 }  or  { ok => 1, caller_name => $name }
#   { ok => 0, reason => $str, code => $n }
sub check (%opts) {
    my $action    = $opts{action}    or croak "action required";
    my $config    = $opts{config}    or croak "config required";
    my $script    = $opts{script}    // '';
    my $hosts     = $opts{hosts}     // [];
    my $args      = $opts{args}      // [];
    my $username  = $opts{username}  // '';
    my $token     = $opts{token}     // '';
    my $source_ip = $opts{source_ip} // '127.0.0.1';
    my $caller    = $opts{caller}    // 'api';   # 'api' | 'cli'
    my $dispatcher        = $opts{dispatcher}        // '';
    my $dispatcher_serial = $opts{dispatcher_serial} // '';
    # For result-access ('status', 'stop') checks: the run id being read, and the
    # recorded submitter, so a hook can owner-gate (compare the caller to who
    # submitted the run).
    my $reqid     = $opts{reqid}     // '';
    my $submitter = $opts{submitter};   # hashref { username, source_ip } or undef
    my $input_names = $opts{input_names} // [];
    my $input_bytes = $opts{input_bytes} // 0;
    my $peer_uid    = $opts{peer_uid};

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';
    croak "args must be an arrayref"  unless ref $args  eq 'ARRAY';
    croak "input_names must be an arrayref" unless ref $input_names eq 'ARRAY';
    croak "input values must never be passed to the auth hook" if exists $opts{input};

    my $hook = $config->{auth_hook} // '';

    # No hook configured.
    # CLI callers (bin/ctrl-exec-dispatcher modes) are already gated by system user
    # permissions - unconditional pass preserves the original CLI behaviour.
    # API callers apply api_auth_default (default: deny) so that an API
    # endpoint without a hook fails closed rather than open.
    unless ($hook) {
        if ($caller eq 'cli') {
            Exec::Log::log_action('INFO', {
                ACTION     => 'auth',
                RESULT     => 'pass',
                REASON     => 'no-hook-cli',
                AUTHACTION => $action,
                USER       => $username || '(none)',
                DISPATCHER => $dispatcher,
                IP         => $source_ip,
            });
            return { ok => 1 };
        }

        my $default = lc($config->{api_auth_default} // 'deny');
        if ($default eq 'allow') {
            Exec::Log::log_action('INFO', {
                ACTION     => 'auth',
                RESULT     => 'pass',
                REASON     => 'no-hook-allow',
                AUTHACTION => $action,
                USER       => $username || '(none)',
                DISPATCHER => $dispatcher,
                IP         => $source_ip,
            });
            return { ok => 1 };
        }
        else {
            Exec::Log::log_action('WARNING', {
                ACTION     => 'auth',
                RESULT     => 'deny',
                REASON     => 'no-hook-deny',
                AUTHACTION => $action,
                USER       => $username || '(none)',
                DISPATCHER => $dispatcher,
                IP         => $source_ip,
            });
            return { ok => 0, reason => 'no auth hook configured', code => AUTH_DENIED };
        }
    }

    unless (-f $hook && -x $hook) {
        Exec::Log::log_action('ERR', {
            ACTION => 'auth',
            RESULT => 'error',
            REASON => 'hook-not-executable',
            HOOK   => $hook,
        });
        return { ok => 0, reason => "auth hook not found or not executable: $hook", code => AUTH_DENIED };
    }

    my $context = _build_context(
        action            => $action,
        script            => $script,
        hosts             => $hosts,
        args              => $args,
        username          => $username,
        token             => $token,
        source_ip         => $source_ip,
        dispatcher        => $dispatcher,
        dispatcher_serial => $dispatcher_serial,
        reqid             => $reqid,
        submitter         => $submitter,
        input_names       => $input_names,
        input_bytes       => $input_bytes,
        peer_uid          => $peer_uid,
        (exists $opts{caller} ? (caller => $opts{caller}, listener => $opts{listener}) : ()),
    );

    my $hook_timeout = $config->{auth_hook_timeout} // 10;
    my ($exit_code, $stdout, $truncated) = _run_hook($hook, $context, $hook_timeout);

    if ($exit_code == AUTH_OK) {
        Exec::Log::log_action('INFO', {
            ACTION     => 'auth',
            RESULT     => 'pass',
            AUTHACTION => $action,
            USER       => $username || '(none)',
            IP         => $source_ip,
        });
        my $name = exists $opts{caller} ? _caller_from_stdout($stdout, $truncated) : undef;
        return { ok => 1, (defined $name ? (caller_name => $name) : ()) };
    }

    my $reason = $CODE_REASON{$exit_code} // "hook exited $exit_code";

    Exec::Log::log_action('WARNING', {
        ACTION     => 'auth',
        RESULT     => 'deny',
        REASON     => $reason,
        AUTHACTION => $action,
        USER       => $username || '(none)',
        IP         => $source_ip,
    });

    return { ok => 0, reason => $reason, code => $exit_code };
}

# Whether generic (reason-less) auth denials are enabled. When the config flag
# auth_deny_generic is on, denial responses to callers omit the specific reason
# and code, reducing information disclosure to unauthorised callers. The full
# reason is still logged server-side by check(). Default off.
sub generic_denials_enabled ($config) {
    my $v = $config->{auth_deny_generic} // '';
    return ($v =~ /^\s*[1y]/i) ? 1 : 0;
}

# Whether the API forwards the caller's token to the agents on a run (default
# yes). api_forward_token = no/0/off/false sends them an empty token once the
# API's own hook has passed; an unrecognised value keeps the default.
sub forward_token_enabled ($config) {
    my $v = $config->{api_forward_token} // '';
    return ($v =~ /^\s*(?:0|n|no|off|false)\s*$/i) ? 0 : 1;
}

# Disclosable fields for a denied auth result, to be merged into a 403 body.
# With auth_deny_generic off (default): the specific reason and code. With it
# on: a generic message only. Returns a hashref (no 'ok' key - the caller adds
# it with its own JSON false value).
sub deny_fields ($auth, $config) {
    return { error => 'forbidden' } if generic_denials_enabled($config);
    return { error => $auth->{reason}, code => $auth->{code} };
}

# The authenticated caller's name as a hook states it (T-101): a short plain
# token, letters, digits, '.', '_', '@' and '-', 1 to 64 characters. Checked
# on the hook's output here and again by the agent on the run body.
sub valid_caller_name ($n) {
    return (defined $n && !ref $n && $n =~ /\A[A-Za-z0-9._\@-]{1,64}\z/) ? 1 : 0;
}

# --- private ---

# The caller name from a dispatcher-side hook's captured stdout (T-101): the
# single line 'caller=<name>'. Other lines are ignored; a last line cut off by
# the capture limit is not read. undef when no line names a caller; a line
# that does but is invalid, or more than one such line, is dropped with a
# WARNING (the value itself is not logged: it may hold anything).
sub _caller_from_stdout ($out, $truncated) {
    return unless defined $out && length $out;
    my @lines = split /\n/, $out, -1;
    pop @lines if $truncated;
    my @named = grep { /\Acaller=/ } @lines;
    return unless @named;
    if (@named == 1) {
        my $name = substr $named[0], length 'caller=';
        return $name if valid_caller_name($name);
    }
    Exec::Log::log_action('WARNING', {
        ACTION => 'auth-caller-name',
        RESULT => 'dropped',
        REASON => @named > 1 ? 'more than one caller= line' : 'invalid name',
    });
    return;
}

# Build the context hashref passed to the hook as env vars and JSON stdin
sub _build_context (%opts) {
    return {
        action            => $opts{action},
        script            => $opts{script},
        hosts             => $opts{hosts},
        args              => $opts{args},
        username          => $opts{username},
        token             => $opts{token},
        source_ip         => $opts{source_ip},
        dispatcher        => $opts{dispatcher}        // '',
        dispatcher_serial => $opts{dispatcher_serial} // '',
        reqid             => $opts{reqid}             // '',
        submitter         => $opts{submitter},
        # The uid of the socket caller that started the run being read (from
        # the stored submitter); null for a TCP-started or older run.
        owner_peer_uid    => _owner_peer_uid($opts{submitter}),
        input_names       => $opts{input_names} // [],
        input_bytes       => 0 + ($opts{input_bytes} // 0),
        peer_uid          => (defined $opts{peer_uid} ? 0 + $opts{peer_uid} : undef),
        (exists $opts{caller} ? (caller => $opts{caller}, listener => $opts{listener}) : ()),
        timestamp         => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
    };
}

sub _owner_peer_uid ($submitter) {
    my $u = ref $submitter eq 'HASH' ? $submitter->{peer_uid} : undef;
    return (defined $u && $u =~ /^\d+$/) ? 0 + $u : undef;
}

# Run the hook, passing context as env vars and JSON on stdin.
# Returns ($exit_code, $stdout, $truncated): the hook's exit code, the first
# HOOK_STDOUT_MAX bytes of its stdout, and whether it wrote more.
# On a pipe or fork failure, or a timeout, returns AUTH_DENIED alone.
sub _run_hook ($hook, $context, $timeout = undef) {
    $timeout //= 10;

    my $json_in = encode_json($context);

    # Build environment for hook
    local %ENV = %ENV;
    $ENV{ENVEXEC_ACTION}    = $context->{action};
    $ENV{ENVEXEC_SCRIPT}    = $context->{script};
    $ENV{ENVEXEC_HOSTS}     = join(',', @{ $context->{hosts} });
    my $args_text = join ' ', @{ $context->{args} };
    utf8::encode($args_text);
    $ENV{ENVEXEC_ARGS}      = $args_text;   # DEPRECATED: lossy if args contain spaces or newlines; use ENVEXEC_ARGS_JSON
    $ENV{ENVEXEC_ARGS_JSON} = encode_json($context->{args});       # reliable JSON array
    $ENV{ENVEXEC_USERNAME}  = $context->{username};
    $ENV{ENVEXEC_TOKEN}     = $context->{token};
    $ENV{ENVEXEC_SOURCE_IP} = $context->{source_ip};
    # The kernel-reported uid of a caller on the API's unix socket; empty for
    # TCP callers, where no such identity exists.
    $ENV{ENVEXEC_PEER_UID}  = $context->{peer_uid} // '';
    # Dispatcher-side hooks: who is asking (cli | api) and, for api, which listener
    # (unix | tcp | tls; empty for cli). Set by the code path, never from the
    # request. The agent-side hook is given neither, so they are cleared there.
    if (exists $context->{caller}) {
        $ENV{ENVEXEC_CALLER}   = $context->{caller};
        $ENV{ENVEXEC_LISTENER} = $context->{caller} eq 'api' ? ($context->{listener} // '') : '';
    }
    else {
        delete @ENV{qw(ENVEXEC_CALLER ENVEXEC_LISTENER)};
    }
    # The calling dispatcher's stable identity (and its cert serial). Hooks
    # author per-dispatcher policy against ENVEXEC_DISPATCHER, never the serial,
    # which rotates. Empty when the caller did not resolve a dispatcher.
    $ENV{ENVEXEC_DISPATCHER}        = $context->{dispatcher}        // '';
    $ENV{ENVEXEC_DISPATCHER_SERIAL} = $context->{dispatcher_serial} // '';
    # Result-access ('status') context: the run id being read and who submitted
    # it, so a hook can owner-gate (e.g. deny unless the caller matches the
    # submitter). Empty on non-status actions and on runs recorded before this.
    $ENV{ENVEXEC_REQID}        = $context->{reqid} // '';
    $ENV{ENVEXEC_SUBMITTER}    = ($context->{submitter} && $context->{submitter}{username})  // '';
    $ENV{ENVEXEC_SUBMITTER_IP} = ($context->{submitter} && $context->{submitter}{source_ip}) // '';
    # The socket uid that started the run (empty if it came over TCP, or was
    # recorded before this was stored), to compare with ENVEXEC_PEER_UID.
    $ENV{ENVEXEC_OWNER_PEER_UID} = $context->{owner_peer_uid} // '';
    # Confidential input (T-013): the field names and total size only.
    $ENV{ENVEXEC_INPUT_NAMES_JSON} = encode_json($context->{input_names});
    $ENV{ENVEXEC_INPUT_BYTES}      = $context->{input_bytes};
    $ENV{ENVEXEC_TIMESTAMP} = $context->{timestamp};

    # Fork: child execs hook with JSON on stdin, parent waits.
    # Block SIGCHLD before forking so the API server reaper cannot collect
    # the hook child between fork() and waitpid(). local restores on scope exit.
    local $SIG{CHLD} = 'DEFAULT';

    pipe my $stdin_r, my $stdin_w or return AUTH_DENIED;
    pipe my $out_r,   my $out_w   or return AUTH_DENIED;

    my $pid = fork();
    return AUTH_DENIED unless defined $pid;

    if ($pid == 0) {
        close $stdin_w;
        close $out_r;
        open STDIN, '<&', $stdin_r or exit AUTH_DENIED;
        close $stdin_r;

        # stdout goes to the parent, which reads it only for the caller= line
        # (T-101). stderr to /dev/null - logging is the ctrl-exec's
        # responsibility.
        open STDOUT, '>&', $out_w or exit AUTH_DENIED;
        close $out_w;
        open STDERR, '>', '/dev/null';

        # An ignored SIGPIPE survives exec; the hook gets the default (T-157).
        $SIG{PIPE} = 'DEFAULT';
        exec { $hook } $hook;
        exit AUTH_DENIED;   # only reached if exec fails
    }

    close $stdin_r;
    close $out_w;
    # Guard against SIGPIPE if the hook exits before reading all of stdin.
    # Without this, a broken pipe would kill the current process (the forked
    # API request handler). The write simply fails silently instead.
    local $SIG{PIPE} = 'IGNORE';

    # Bound the hook's run time. A hook that hangs - e.g. blocking on an
    # unreachable identity service - must not wedge the forked request handler
    # forever. On timeout the hook is killed and the request fails closed.
    my ($exit_code, $stdout, $truncated) = (undef, '', 0);
    my $ok = eval {
        local $SIG{ALRM} = sub { die "hook-timeout\n" };
        alarm($timeout);
        my $status = _converse($pid, $stdin_w, $out_r, $json_in, \$stdout, \$truncated);
        alarm(0);
        # If waitpid was raced (ret -1), $? is -1 and ($? >> 8) & 0xff = 255 -
        # guarded against by the local SIGCHLD = DEFAULT above.
        $exit_code = ($status >> 8) & 0xff;
        1;
    };
    alarm(0);

    unless ($ok) {
        # Timeout (or any unexpected die): KILL the hook - uncatchable, so the
        # reap returns promptly and leaves no zombie - and deny.
        kill 'KILL', $pid;
        waitpid $pid, 0;
        Exec::Log::log_action('WARNING', {
            ACTION  => 'auth-hook-timeout',
            TIMEOUT => $timeout,
        });
        return AUTH_DENIED;
    }

    return ($exit_code, $stdout, $truncated);
}

use constant HOOK_STDOUT_MAX => 4096;

# Feed the hook its stdin JSON and read its stdout at the same time, until the
# hook has exited (T-101); returns its wait status. Neither side can block the
# other: a hook that writes more than a pipe buffer before (or instead of)
# reading stdin keeps being read, and the writes never block. The first
# HOOK_STDOUT_MAX bytes are kept, the rest read and discarded. Once the hook is
# reaped what it left in the pipe is drained and reading stops, so a background
# process that inherited its stdout cannot hold the request open. The caller's
# alarm bounds the whole exchange.
sub _converse ($pid, $in_w, $out_r, $data, $out, $truncated) {
    $in_w->blocking(0);
    $out_r->blocking(0);
    my $off = 0;
    unless (length $data) { close $in_w; $in_w = undef }
    while (1) {
        unless ($in_w || $out_r) { waitpid $pid, 0; return $? }
        my ($rin, $win) = ('', '');
        vec($rin, fileno($out_r), 1) = 1 if $out_r;
        vec($win, fileno($in_w),  1) = 1 if $in_w;
        my $n = select(my $rout = $rin, my $wout = $win, undef, 0.05);
        if ($n > 0 && $in_w && vec($wout, fileno($in_w), 1)) {
            my $w = syswrite $in_w, $data, length($data) - $off, $off;
            if    (defined $w)                { $off += $w }
            elsif (!$!{EAGAIN} && !$!{EINTR}) { $off = length $data }   # the hook closed its stdin
            if ($off >= length $data) { close $in_w; $in_w = undef }
        }
        if ($n > 0 && $out_r && vec($rout, fileno($out_r), 1)) {
            if (_read_some($out_r, $out, $truncated) == 0) { close $out_r; $out_r = undef }
        }
        if (waitpid($pid, WNOHANG) == $pid) {
            my $status = $?;
            if ($out_r) { 1 while _read_some($out_r, $out, $truncated) > 0 }
            return $status;
        }
    }
}

# One non-blocking read of the hook's stdout into $$out, bounded. Returns 1 when
# something was read, 0 at EOF (or an error), -1 when nothing is there yet.
sub _read_some ($fh, $out, $truncated) {
    my $r = sysread $fh, my $buf, 65536;
    return -1 if !defined $r && ($!{EAGAIN} || $!{EINTR});
    return 0 unless $r;
    my $room = HOOK_STDOUT_MAX - length $$out;
    $$out .= substr $buf, 0, $room if $room > 0;
    $$truncated = 1 if $r > $room;
    return 1;
}

1;
