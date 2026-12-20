package Exec::Agent::Runner;

use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use JSON   qw(encode_json);
use File::Path qw(remove_tree);
use File::Temp qw(tempdir);
use File::Spec qw();
use Encode     qw();
use IO::Select;
use Time::HiRes qw();
use Fcntl  qw(O_WRONLY O_CREAT O_EXCL O_NOFOLLOW);
use POSIX  qw(WIFEXITED WEXITSTATUS EINTR EAGAIN EPIPE);
use Fcntl  qw(F_GETFL F_SETFL O_NONBLOCK);
use Exec::Log qw();   # _write_stdin logs a stdin-timeout; load it directly rather
                      # than relying on a caller having pulled it in first.
use Exec::Agent::Config qw();   # DEFAULT_SCRIPT_PATH
use Exec::Auth          qw();   # valid_caller_name


# Execute a script with no shell, capture stdout/stderr/exit.
# Pipes full request context as JSON to the script's stdin.
#
# Arguments:
#   $script_path  - absolute path to executable (caller does allowlist check)
#   $args         - arrayref of positional arguments (may be empty)
#   $context      - optional hashref piped as JSON to stdin
#                   Keys: script, args, reqid, peer_ip, username, token, timestamp
#                   If undef, stdin is closed immediately (empty).
#   $timeout      - seconds allowed for writing stdin (default 10)
#   $in           - optional hashref, confidential run input (T-013):
#                     mode   => 'context' | 'raw' | 'raw:<name>' | 'fields'
#                               (default 'context'; the caller has already
#                               checked the input fits the mode)
#                     input  => hashref of named string fields (may be empty)
#                     tmpdir => parent for the 'fields' directory (default the
#                               system temp dir)
#                   context: the stdin JSON gains an 'input' object (only when
#                   there is input). raw: stdin is the one field's bytes and the
#                   context JSON (without input or token) is in CTRL_EXEC_CONTEXT.
#                   fields: stdin is empty, each field is a 0600 file in a 0700
#                   per-run directory named by CTRL_EXEC_INPUT (CTRL_EXEC_CONTEXT
#                   as for raw), removed once the script has been reaped
#                   whatever way it ended. Input values go nowhere else.
#                     caller_name => the authenticated caller's name (T-101),
#                               exported as ENVEXEC_CALLER_NAME in every mode
#                               when it is a valid name; otherwise the variable
#                               is absent (never set empty)
#                     stop_at => absolute time (Time::HiRes) at which the run
#                               is stopped (T-124); undef: no deadline
#                     grace   => seconds between SIGTERM and SIGKILL when the
#                               run is stopped (default 5)
#                     watch   => a handle (the caller's connection) that
#                               becomes readable when the caller has gone; the
#                               run is then stopped the same way
#                     on_start => a coderef called with the script's pid once it
#                                 is forked (T-128: the run record names it)
#                     stop_check => a coderef polled while the run is going
#                               (T-125); when it returns true the run is
#                               stopped the same way (stopped => 'requested')
#   $path         - the script's PATH (T-074): Exec::Agent::Config::script_path
#                   of the agent's config; default DEFAULT_SCRIPT_PATH, the
#                   fixed PATH. Never taken from the request.
#
# The script leads its own process group (T-124), whatever the options: a
# stop signals the group, so what the script started goes too, and a script's
# `kill 0` reaches only its own group, never the agent's.
#
# Returns hashref: { stdout => '', stderr => '', exit => N }
#   exit  0+    script exit code
#   exit  126   killed by signal or exec failed
#   exit  -1    fork or pipe failure (error in stderr), or the run was
#               stopped: then also stopped => 'deadline' | 'caller-gone' |
#               'requested', and
#               stdout/stderr hold what the script wrote before it ended
sub run_script ($script_path, $args = undef, $context = undef, $timeout = undef, $in = undef,
                $path = undef) {
    $args    //= [];
    $timeout //= 10;

    my $mode  = $in->{mode}  // 'context';
    my $input = $in->{input} // {};
    my $has_input = %$input ? 1 : 0;

    # Decide what goes to stdin and the environment before forking.
    my ($stdin_data, %extra_env, $fields_dir);
    if ($mode eq 'context') {
        if ($context || $has_input) {
            $stdin_data = encode_json($has_input ? { %{ $context // {} }, input => $input } : $context);
        }
    }
    else {
        # The environment reaches every child the script starts, so the
        # caller's token stays out of it (it is on stdin only, in context mode).
        my %ctx = %{ $context // {} };
        delete $ctx{token};
        $extra_env{CTRL_EXEC_CONTEXT} = encode_json(\%ctx);
        if ($mode eq 'fields') {
            $fields_dir = eval { _make_fields_dir($input, $in->{tmpdir}) };
            unless (defined $fields_dir) {
                (my $why = $@) =~ s/\s+\z//;
                return _error("cannot prepare input files: $why");
            }
            $extra_env{CTRL_EXEC_INPUT} = $fields_dir;
        }
        else {
            # raw / raw:<name>: the caller guaranteed which field it is.
            my ($field) = $mode =~ /\Araw:(.*)\z/s;
            $field = (sort keys %$input)[0] unless defined $field;
            my $bytes = $input->{$field} // '';
            utf8::encode($bytes);
            $stdin_data = $bytes;
        }
    }
    $extra_env{ENVEXEC_CALLER_NAME} = $in->{caller_name}
        if Exec::Auth::valid_caller_name($in->{caller_name});

    my %stop = (stop_at => $in->{stop_at}, grace => $in->{grace}, watch => $in->{watch},
                stop_check => $in->{stop_check}, on_start => $in->{on_start});
    my $result = _run_forked($script_path, $args, $stdin_data, \%extra_env, $timeout,
                             $path // Exec::Agent::Config::DEFAULT_SCRIPT_PATH,
                             (defined $stop{stop_at} || $stop{watch} || $stop{stop_check}) ? \%stop : undef);
    # The directory goes whether the script exited, was killed by a signal or
    # failed to start.
    remove_tree($fields_dir) if defined $fields_dir;
    return $result;
}

sub _run_forked ($script_path, $args, $stdin_data, $extra_env, $timeout, $path, $stop = undef) {

    # The arguments are characters (from the request's JSON); the script gets
    # their UTF-8 bytes, as it does from the executor (T-174).
    my @argv = @$args;
    utf8::encode($_) for @argv;

    # Pipes for stdin (JSON context), stdout, and stderr
    pipe my $stdin_r,  my $stdin_w  or return _error("pipe(stdin): $!");
    pipe my $stdout_r, my $stdout_w or return _error("pipe(stdout): $!");
    pipe my $stderr_r, my $stderr_w or return _error("pipe(stderr): $!");

    my $pid = fork();
    return _error("fork failed: $!") unless defined $pid;

    if ($pid == 0) {
        # Child. Its own process group first (T-124); the parent sets it too,
        # so it holds whichever runs first.
        POSIX::setpgid(0, 0);
        close $stdin_w;
        close $stdout_r;
        close $stderr_r;
        open STDIN,  '<&', $stdin_r  or POSIX::_exit(127);
        open STDOUT, '>&', $stdout_w or POSIX::_exit(127);
        open STDERR, '>&', $stderr_w or POSIX::_exit(127);
        close $stdin_r;
        close $stdout_w;
        close $stderr_w;

        _sanitise_env($path);
        $ENV{$_} = $extra_env->{$_} for keys %$extra_env;

        # An ignored SIGPIPE survives exec. If the agent was started with it
        # ignored (systemd does), put the default back so the script sees
        # ordinary pipe semantics.
        $SIG{PIPE} = 'DEFAULT';

        # exec without shell - args passed as list
        exec { $script_path } $script_path, @argv
            or POSIX::_exit(127);
    }

    # Parent
    POSIX::setpgid($pid, $pid);
    $stop->{on_start}->($pid) if $stop && $stop->{on_start};
    close $stdin_r;
    close $stdout_w;
    close $stderr_w;

    # Write context JSON to script stdin with timeout, then close to signal EOF
    if (defined $stdin_data) {
        _write_stdin($stdin_w, $stdin_data, $timeout);
    }
    close $stdin_w;

    # Read both pipes together: draining one to EOF first deadlocks a script that
    # fills the other (64 KiB) before it closes this one.
    $stop->{pid} = $pid if $stop;
    my ($stdout, $stderr) = _slurp_pair_utf8($stdout_r, $stderr_r, $stop);
    close $stdout_r;
    close $stderr_r;

    waitpid $pid, 0;
    my $exit = WIFEXITED($?) ? WEXITSTATUS($?) : 126;

    return {
        stdout  => $stdout,
        stderr  => $stderr,
        exit    => -1,
        stopped => $stop->{stopped},
    } if $stop && $stop->{stopped};

    return {
        stdout => $stdout,
        stderr => $stderr,
        exit   => $exit,
    };
}

# Seconds to keep draining output after SIGKILL: a process that left the group
# (setsid) can hold the pipes open, and must not hold the run with them.
use constant KILL_DRAIN => 1;

# Seconds between looks at a stop_check (T-125).
use constant STOP_POLL => 0.2;

# The grace (seconds between SIGTERM and SIGKILL) when none is given.
use constant DEFAULT_GRACE => 5;

# Stop the run in $stop (T-124) for $reason: SIGTERM to its process group, and
# the time the next step is due. Returns (phase, due).
sub _stop_group ($stop, $reason) {
    $stop->{stopped} = $reason;
    my $grace = $stop->{grace} // DEFAULT_GRACE;
    kill 'TERM', -$stop->{pid};
    return ('term', Time::HiRes::time() + $grace) if $grace > 0;
    kill 'KILL', -$stop->{pid};
    return ('kill', Time::HiRes::time() + KILL_DRAIN);
}

# The text a stopped run reports as its error (T-124).
sub stopped_error ($reason, $deadline = undef) {
    return 'stopped by request' if $reason eq 'requested';
    return $reason eq 'deadline'
        ? 'stopped at the deadline' . (defined $deadline ? " (${deadline}s)" : '')
        : 'stopped: the caller disconnected';
}

# The per-run directory for input=fields: created by the agent as its own user,
# mode 0700 (File::Temp, unpredictable name), one 0600 file per field. Only the
# agent user (and root) can enter it. Any failure removes what was made.
sub _make_fields_dir ($input, $parent) {
    $parent //= File::Spec->tmpdir;
    my $dir = tempdir('ctrl-exec-input-XXXXXXXXXX', DIR => $parent, CLEANUP => 0);
    chmod 0700, $dir;
    my $ok = eval {
        for my $name (sort keys %$input) {
            my $bytes = $input->{$name};
            utf8::encode($bytes);
            sysopen(my $fh, "$dir/$name", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)
                or die "cannot create input file '$name': $!\n";
            chmod 0600, $fh;
            my $off = 0;
            while ($off < length $bytes) {
                my $n = syswrite($fh, $bytes, length($bytes) - $off, $off);
                die "cannot write input file '$name': $!\n" unless defined $n;
                $off += $n;
            }
            close $fh or die "cannot write input file '$name': $!\n";
        }
        1;
    };
    unless ($ok) {
        my $err = $@;
        remove_tree($dir);
        die $err;
    }
    return $dir;
}

# Write to the script's stdin pipe with a timeout.
# Uses O_NONBLOCK + select to avoid blocking indefinitely if the script
# does not read stdin. On timeout or unrecoverable error, closes the write
# end and returns — the script receives EOF and may exit normally or with
# a JSON parse error. Either is preferable to the agent child hanging.
#
# A script that exits (or closes stdin) without reading its context leaves the
# write with no reader: EPIPE, and SIGPIPE at its default would kill this
# process. SIGPIPE is ignored for the duration of the write only, and EPIPE is
# taken to mean "the script did not read its input" - not an error (T-038).
sub _write_stdin ($fh, $data, $timeout = undef) {
    $timeout //= 10;
    local $SIG{PIPE} = 'IGNORE';

    my $flags = fcntl($fh, F_GETFL, 0) or return;
    fcntl($fh, F_SETFL, $flags | O_NONBLOCK) or return;

    my $deadline = time + $timeout;
    my $offset   = 0;
    my $len      = length $data;

    while ($offset < $len) {
        if (time >= $deadline) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'stdin-timeout',
                BYTES  => $len - $offset,
            });
            return;
        }

        my $ready = '';
        vec($ready, fileno($fh), 1) = 1;
        my $found = select undef, $ready, undef, ($deadline - time);
        next if $found == -1 && $! == EINTR;
        last unless $found;

        my $n = syswrite $fh, $data, $len - $offset, $offset;
        if (!defined $n) {
            next if $! == EAGAIN || $! == EINTR;
            last if $! == EPIPE;    # script did not read its input; not an error
            last;    # real error — close and let script see EOF
        }
        $offset += $n;
    }
}

# Script output as text: read the bytes, decode UTF-8 once, and replace any
# byte sequence that is not UTF-8 with U+FFFD, so the JSON reply always
# encodes (a malformed string made encode_json die). Exec::Agent::ExecClient
# decodes executor output the same way.
# Read two pipes to EOF concurrently (select), returning both decoded as UTF-8.
# With $stop (T-124: stop_at, grace, watch, pid) the run is stopped at stop_at
# or when watch becomes readable, or when stop_check says so (polled every
# STOP_POLL seconds): SIGTERM to the group, SIGKILL after the
# grace, and reading ends KILL_DRAIN seconds after that whatever still holds
# the pipes. $stop->{stopped} then says why.
sub _slurp_pair_utf8 ($out_fh, $err_fh, $stop = undef) {
    my %buf = (out => '', err => '');
    my %fh  = (out => $out_fh, err => $err_fh);
    binmode $_, ':raw' for values %fh;
    my $sel = IO::Select->new(values %fh);
    my $open  = 2;
    my $watch = $stop ? $stop->{watch} : undef;
    $sel->add($watch) if $watch;
    my $phase = 'run';
    my $due   = $stop ? $stop->{stop_at} : undef;
    my $check = $stop ? $stop->{stop_check} : undef;
    while ($open) {
        if ($check && $phase eq 'run' && $check->()) {
            ($phase, $due) = _stop_group($stop, 'requested');
        }
        my $wait;
        if (defined $due) {
            $wait = $due - Time::HiRes::time();
            $wait = 0 if $wait < 0;
        }
        $wait = STOP_POLL if $check && $phase eq 'run' && (!defined $wait || $wait > STOP_POLL);
        my @ready = $sel->can_read($wait);
        if (!@ready && defined $due && Time::HiRes::time() >= $due) {
            if    ($phase eq 'run')  { ($phase, $due) = _stop_group($stop, 'deadline') }
            elsif ($phase eq 'term') {
                kill 'KILL', -$stop->{pid};
                ($phase, $due) = ('kill', Time::HiRes::time() + KILL_DRAIN);
            }
            else { last }
            next;
        }
        for my $h (@ready) {
            if ($watch && $h == $watch) {
                # Nothing more is due from the caller once the request is read:
                # readable means it closed the connection.
                $sel->remove($watch);
                $watch = undef;
                ($phase, $due) = _stop_group($stop, 'caller-gone') if $phase eq 'run';
                next;
            }
            my ($which) = grep { $fh{$_} == $h } keys %fh;
            my $n = sysread $h, my $chunk, 65536;
            if (!defined $n) {
                next if $!{EINTR} || $!{EAGAIN};
                $n = 0;
            }
            if ($n) { $buf{$which} .= $chunk; next }
            $sel->remove($h);
            $open--;
        }
    }
    return (Encode::decode('UTF-8', $buf{out}), Encode::decode('UTF-8', $buf{err}));
}

sub _error ($msg) {
    return { stdout => '', stderr => $msg, exit => -1 };
}

# Replace the environment with a minimal, known-safe set before exec. The agent
# runs no shell, but allowlisted scripts are commonly shell/perl/python, for
# which an inherited PATH/LD_*/BASH_ENV/IFS/PERL5LIB would be live attack
# surface. Request context reaches the script on stdin (JSON), never via env.
# A small whitelist is preserved from the agent's own (operator-controlled,
# systemd-supplied) environment; everything else, including the dangerous
# loader/shell variables, is dropped. PATH is $path: the operator's
# script_path from root-owned agent.conf, or the fixed default (T-074) - never
# the agent's own PATH.
sub _sanitise_env ($path) {
    my %keep;
    for my $k (qw(HOME LANG LC_ALL TZ TERM USER LOGNAME)) {
        $keep{$k} = $ENV{$k} if exists $ENV{$k};
    }
    %ENV = (
        PATH => $path,
        %keep,
    );
}

1;
