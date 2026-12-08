package Exec::Agent::AsyncRunner;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON       qw(encode_json decode_json);
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use File::Basename qw(dirname);
use Fcntl      qw(LOCK_EX LOCK_NB);
use POSIX      qw(setsid strftime);
use Carp       qw(croak);
use Time::HiRes qw();
use Exec::FileUtil qw(slurp_maybe flock_path_nb sweep_lock_files);

use Exec::Agent::Runner qw();
use Exec::Agent::ExecClient qw();
use Exec::Log qw();
use Exec::Paths ();


my $DEFAULT_RUNS_DIR = "$Exec::Paths::AGENT_STATE_DIR/runs";
my $DEFAULT_TTL      = 86400;   # seconds; results older than this are purged
my $START_WAIT       = 30;      # seconds submit waits for an executor job to start


# Start an allowlisted script detached and persist its result, keyed by reqid,
# in the agent's run store. Returns immediately after recording the 'running'
# state - the script runs in a detached grandchild that survives this process
# (and the connection that triggered it) and writes the 'done' result when the
# script exits.
#
# NOTE: detachment here is setsid + double-fork, which survives the triggering
# connection and this handler process. Surviving `systemctl restart
# ctrl-exec-agent` additionally requires `KillMode=process` on the agent unit so
# the restart kills only the main process and leaves the detached grandchild
# running - that is wired in at the packaging step; this is the store +
# detached-exec foundation.
#
# Concurrency: a second async run of the SAME script is refused while one is
# still detached. This is enforced agent-side with a per-script flock held by
# the detached grandchild for the job's lifetime (the dispatcher lock releases
# as soon as the async submit returns, so it cannot cover the job). The lock fd
# is inherited across the double-fork and shared via the open file description,
# so the lock stays held until the grandchild exits.
#
# Required opts:
#   reqid       => $hex      (the dispatch request id; used as the store key)
#   script_path => $path     (absolute path; caller has done the allowlist check)
#
# Optional opts:
#   script      => $name     (allowlist name; the concurrency key and record tag)
#   args        => \@args     (default [])
#   context     => \%context  (JSON piped to the script's stdin)
#   owner       => $id        (submitting dispatcher's stable identity; the run
#                              is stored in this owner's namespace and the
#                              /result owner-gate enforces it. Must be a safe
#                              token; empty stores flat. See _record_path)
#   input       => \%fields   (confidential run input, T-013; held in memory in
#                              the detached job only, never written to a record)
#   input_mode  => $mode      (context|raw|raw:<name>|fields; default context)
#   input_tmpdir => $path     (parent of the per-run 'fields' directory)
#   caller_name => $name      (T-101: validated caller name; passed to
#                              Runner::run_script for ENVEXEC_CALLER_NAME)
#   runs_dir   => $path      (default /var/lib/ctrl-exec-agent/runs)
#   stdin_timeout => $sec     (passed to Runner::run_script)
#   path        => $PATH      (the script's PATH, T-074: Config::script_path of
#                              the agent's config; default the fixed PATH)
#   deadline    => $sec       (T-124: stop the run this many seconds after it
#                              starts; the record then has exit -1, timed_out
#                              and the output written until then)
#   grace       => $sec       (seconds between SIGTERM and SIGKILL when the
#                              run is stopped, at the deadline or by stop();
#                              default 5)
#   executor    => \%req      (T-017: run the script through the privileged
#                              executor, under its profile, instead of
#                              Runner. %req is the Exec::Agent::ExecClient::run
#                              request: socket, reqid, dispatcher_id, script,
#                              args, stdin, context, input, caller_name. The
#                              detached job - this agent's own user - is the
#                              helper: it holds the executor's connection for
#                              the run's lifetime, stops the run through it
#                              (stop marker, deadline) and writes the record
#                              itself; the executor writes nothing here.
#                              script_path, input_mode, input_tmpdir and path
#                              are then unused: the executor decides them
#                              from its own root-owned config.)
#
# Returns a hashref:
#   { ok => 1 }                       job spawned and recorded 'running'
#   { ok => 0, reason => 'busy' }     same script already running (no record written)
#   { ok => 0, reason => 'error' }    fork failed; could not spawn
#   { ok => 0, reason => 'refused', error => $why, ... }
#                                     executor only: it did not start the run
#                                     (no record kept). Also exit, stdout and
#                                     stderr of its reply, and executor_no_async
#                                     or executor_unavailable when that is why.
#
# With an executor, submit returns once the executor has accepted the run (its
# action is starting) or refused it, so a refusal reaches the caller as it
# does for a sync run.
sub submit (%opts) {
    my $reqid       = $opts{reqid}       or croak "reqid required";
    my $script_path = $opts{script_path} or croak "script_path required";
    croak "invalid reqid '$reqid'" unless $reqid =~ /^[A-Za-z0-9_-]+\z/;

    my $args     = $opts{args}     // [];
    my $context  = $opts{context};
    my $script   = $opts{script}   // '';
    my $owner    = $opts{owner}    // '';
    my $runs_dir = $opts{runs_dir} // $DEFAULT_RUNS_DIR;
    my $timeout  = $opts{stdin_timeout};
    my $input      = $opts{input};
    my $input_mode = $opts{input_mode} // 'context';

    # The owner (submitting dispatcher's identity) becomes a directory component
    # under which this run is stored, so it must be a safe token. An empty owner
    # stores flat in $runs_dir (legacy / no-dispatcher callers).
    croak "invalid owner '$owner'"
        if length $owner && $owner !~ /^[A-Za-z0-9][A-Za-z0-9._-]*\z/;

    make_path($runs_dir) unless -d $runs_dir;

    # Opportunistic TTL sweep on each new submit so the result store cannot grow
    # unbounded (the common case needs no separate timer). Bounded to async-submit
    # frequency; uses the default 24h TTL.
    purge_expired($runs_dir);

    # Acquire the per-script concurrency lock before writing any record. If a
    # job for this script is already detached, refuse without clobbering the
    # store. A blank script name carries no concurrency guarantee (callers
    # always pass the allowlist name); skip the lock in that case.
    my $lock_fh;
    if (length $script) {
        $lock_fh = _acquire_script_lock($runs_dir, $script);
        return { ok => 0, reason => 'busy' } unless $lock_fh;
    }

    my $started = _now();

    # Record 'running' before spawning so a fetch between spawn and completion
    # sees a pending result rather than a missing one.
    _write_record($runs_dir, $owner, $reqid, {
        reqid   => $reqid,
        status  => 'running',
        script  => $script,
        owner   => $owner,
        started => $started,
        (defined $opts{grace} ? (grace => $opts{grace}) : ()),
        ($opts{executor} ? (executor => JSON::true) : ()),
    });

    # With an executor the job says whether the run started: one JSON line.
    my ($ready_r, $ready_w);
    if ($opts{executor}) {
        pipe($ready_r, $ready_w) or do {
            unlink _record_path($runs_dir, $owner, $reqid);
            return { ok => 0, reason => 'error' };
        };
    }

    my $stop_file = _stop_path($runs_dir, $owner, $reqid);
    my $spawned = _spawn_detached(sub {
        close $ready_r if $ready_r;
        # T-128: say what this job is, so a reader can tell it is gone. The pid
        # alone is not enough (a pid is reused); its start time makes it unique.
        my $start = _proc_start($$);
        my %running = (
            reqid   => $reqid,
            status  => 'running',
            script  => $script,
            owner   => $owner,
            started => $started,
            (defined $opts{grace} ? (grace => $opts{grace}) : ()),
            ($opts{executor} ? (executor => JSON::true) : ()),
            job_pid => $$, job_start => $start,
        );
        _write_record($runs_dir, $owner, $reqid, { %running }) if defined $start;
        # The script too, so a lost run does not leave it running.
        my $on_start = sub ($spid) {
            my $sstart = _proc_start($spid);
            return unless defined $start && defined $sstart;
            _write_record($runs_dir, $owner, $reqid,
                { %running, script_pid => $spid, script_start => $sstart });
        };
        my $deadline = $opts{deadline};
        my $stop_at  = defined $deadline ? Time::HiRes::time() + $deadline : undef;
        my $result;
        if (my $req = $opts{executor}) {
            # T-017: the executor runs the script under its profile; this job
            # holds the connection, stops the run through it and records it.
            # The script's pid is the executor's to know: a lost run's script
            # is stopped by the executor when this job's connection closes.
            my $accepted = 0;
            my $r = Exec::Agent::ExecClient::run(
                %$req, async => 1, grace => $opts{grace},
                (defined $stop_at ? (stop_at => $stop_at) : ()),
                stop_check => sub { -e $stop_file },
                on_accept  => sub { $accepted = 1; _report($ready_w, { ok => 1 }) },
            );
            unless ($accepted) {
                # Nothing ran: no record is kept, as for a busy script, and
                # the script's lock is let go before the caller hears.
                unlink _record_path($runs_dir, $owner, $reqid);
                unlink $stop_file;
                undef $lock_fh;
                my $why = $r->{error} // 'the executor did not start the run';
                return if _report($ready_w, { ok => 0, reason => 'refused', error => $why,
                    map { defined $r->{$_} ? ($_ => $r->{$_}) : () }
                        qw(exit stdout stderr executor_no_async executor_unavailable) });
                # submit stopped waiting (START_WAIT) and reported the run
                # accepted: the refusal is its result.
                _write_record($runs_dir, $owner, $reqid, {
                    reqid => $reqid, status => 'done', script => $script, owner => $owner,
                    started => $started, finished => _now(), exit => -1,
                    stdout => $r->{stdout} // '', stderr => $r->{stderr} // '',
                    executor => JSON::true, error => $why,
                });
                return;
            }
            $result = { exit => $r->{exit}, stdout => $r->{stdout} // '',
                        stderr => $r->{stderr} // ($r->{error} // ''),
                        stopped => $r->{stopped} };
        }
        else {
            $result = Exec::Agent::Runner::run_script(
                $script_path, $args, $context, $timeout,
                { mode => $input_mode, input => $input, tmpdir => $opts{input_tmpdir},
                  caller_name => $opts{caller_name},
                  (defined $stop_at ? (stop_at => $stop_at) : ()),
                  grace => $opts{grace}, on_start => $on_start,
                  # A stop request (T-125) is a marker file beside the record.
                  stop_check => sub { -e $stop_file } },
                $opts{path},
            );
        }
        my $stopped = $result->{stopped};
        if ($stopped) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'run-stopped', REASON => $stopped, SCRIPT => $script,
                REQID  => $reqid, DEADLINE => $deadline,
            });
        }
        _write_record($runs_dir, $owner, $reqid, {
            reqid    => $reqid,
            status   => 'done',
            script   => $script,
            owner    => $owner,
            started  => $started,
            finished => _now(),
            exit     => $result->{exit},
            stdout   => $result->{stdout},
            stderr   => $result->{stderr},
            ($opts{executor} ? (executor => JSON::true) : ()),
            ($stopped
                ? (($stopped eq 'requested' ? (stopped => JSON::true) : (timed_out => JSON::true)),
                   error => Exec::Agent::Runner::stopped_error($stopped, $deadline))
                : ()),
        });
        unlink $stop_file;
        # The lock is released when this grandchild exits and its inherited fd
        # closes. Reference it here so it stays open for the job's lifetime.
        undef $lock_fh;
    });

    return { ok => 0, reason => 'error' } unless $spawned;
    return { ok => 1 } unless $ready_r;

    # The executor job's word on whether the run started (T-017). A job that
    # ends without one has not started it (it says so first when it has); one
    # still silent after START_WAIT is left to finish and record the run itself.
    close $ready_w;
    my $line = _read_line_within($ready_r, $START_WAIT);
    close $ready_r;
    return { ok => 1 } unless defined $line;
    my $said = eval { decode_json($line) };
    return $said if ref $said eq 'HASH';
    unlink _record_path($runs_dir, $owner, $reqid);
    return { ok => 0, reason => 'error' };
}

# One line from $fh within $secs: the line, '' when $fh closed first, or undef
# on timeout.
sub _read_line_within ($fh, $secs) {
    my $buf = '';
    my $until = Time::HiRes::time() + $secs;
    while (1) {
        my $left = $until - Time::HiRes::time();
        return if $left <= 0;
        my $rin = '';
        vec($rin, fileno($fh), 1) = 1;
        my $n = select(my $rout = $rin, undef, undef, $left);
        next if $n < 0 && $!{EINTR};
        next if $n == 0;
        my $r = sysread($fh, my $chunk, 4096);
        next if !defined $r && $!{EINTR};
        return $buf unless $r;
        $buf .= $chunk;
        return $1 if $buf =~ /\A([^\n]*)\n/;
    }
}

# The job's word to submit (T-017): one JSON line on the ready pipe, once.
# True when it was written (false when submit has stopped listening).
sub _report ($fh, $said) {
    return 0 unless $fh && defined fileno $fh;
    local $SIG{PIPE} = 'IGNORE';
    my $line = encode_json($said) . "\n";
    my $w = syswrite $fh, $line;
    close $fh;
    return (defined $w && $w == length $line) ? 1 : 0;
}

# Stop a running async run (T-125). The same owner-scoped lookup and owner
# gate as /result: a reqid that is not $owner's - or not here, or purged - is
# 'unknown', never revealing that another dispatcher's run exists. The stop is
# a marker file beside the record; the detached job looks for it, stops the
# script's process group (SIGTERM, the run's grace - default 5 s - then
# SIGKILL) and writes the final record: status done, exit -1, stopped true.
# Waits for that record, at most the grace plus a few seconds.
#
# Returns { result => ..., record => ... }:
#   unknown   no such run for this owner
#   finished  the run had already ended (record returned; nothing was stopped)
#   stopped   the run was stopped (the final record)
#   stopping  asked, but the final record is not written yet
sub stop ($reqid, $runs_dir = undef, $owner = undef) {
    $runs_dir //= $DEFAULT_RUNS_DIR;
    my $record = result($reqid, $runs_dir, $owner);
    return { result => 'unknown' } unless $record && owned_by($record, $owner);
    return { result => 'finished', record => $record }
        unless ($record->{status} // '') eq 'running';

    my $file = _stop_path($runs_dir, $owner, $reqid);
    if (open my $fh, '>>', $file) { close $fh; chmod 0640, $file }
    else { return { result => 'stopping', record => $record, error => "cannot record the stop: $!" } }

    my $wait = ($record->{grace} // 5) + 4;
    $wait = 30 if $wait > 30;
    my $until = Time::HiRes::time() + $wait;
    while (1) {
        my $now = result($reqid, $runs_dir, $owner) // $record;
        if (($now->{status} // '') ne 'running') {
            return { result => ($now->{stopped} ? 'stopped' : 'finished'), record => $now };
        }
        last if Time::HiRes::time() >= $until;
        Time::HiRes::sleep(0.1);
    }
    return { result => 'stopping', record => $record };
}

# Return the stored result record for a reqid, or undef if none. The store is
# partitioned by owner: a run submitted by dispatcher $owner lives under its own
# subdirectory, so a lookup scoped to $owner can only ever see that dispatcher's
# runs. This makes cross-dispatcher isolation structural - a different
# dispatcher's reqid is simply not present in this owner's namespace - rather
# than a field check after the fact. An empty/omitted $owner reads the flat
# layout (legacy / no-dispatcher callers).
sub result ($reqid, $runs_dir = undef, $owner = undef) {
    $runs_dir //= $DEFAULT_RUNS_DIR;
    my $file = _record_path($runs_dir, $owner, $reqid);
    return unless -f $file;
    my $rec = eval { decode_json(scalar slurp_maybe($file)) };
    return $rec unless ref $rec eq 'HASH';
    return _close_if_lost($rec, $runs_dir, $owner, $reqid);
}

# T-128: a record still 'running' whose detached job is gone (agent crash, host
# reboot, job killed from outside) is closed as done, exit -1 and lost, keeping
# the fields it has. The job is identified by the pid and /proc start time it
# recorded; a pid that is now another process (different start time) is gone.
# A record without those fields (an older agent's, or one read before the job
# wrote them) is left as it is.
sub _close_if_lost ($rec, $runs_dir, $owner, $reqid) {
    return $rec unless ($rec->{status} // '') eq 'running';
    my ($pid, $start) = ($rec->{job_pid}, $rec->{job_start});
    return $rec unless defined $pid && $pid =~ /^\d+\z/ && defined $start && length $start;
    return $rec unless -r '/proc/self/stat';   # no /proc: cannot tell, so do not close
    return $rec if (_proc_start($pid) // '') eq $start;

    # The job may have written its result between the read and the check.
    my $file = _record_path($runs_dir, $owner, $reqid);
    my $now  = eval { decode_json(scalar slurp_maybe($file)) };
    return $now unless ref $now eq 'HASH' && ($now->{status} // '') eq 'running';

    # The script outlives its job: stop its process group, only if that pid is
    # still the process the job started (same start time, never a reused pid).
    # Through the executor (T-017) the script is the executor's: it stops it
    # itself when the job's connection closes, so there is nothing to signal.
    my $stopped = $now->{executor}
        ? 'executor'
        : _stop_script($now->{script_pid}, $now->{script_start}, $now->{grace});

    my %lost = (
        %$now,
        status   => 'done',
        finished => _now(),
        exit     => -1,
        lost     => JSON::true,
        error    => 'the run ended without a result'
                  . ($stopped eq 'executor' ? '; the executor stops its script'
                     : $stopped           ? '; its script was stopped' : ''),
    );
    delete @lost{qw(job_pid job_start script_pid script_start)};
    _write_record($runs_dir, $owner, $reqid, \%lost);
    unlink _stop_path($runs_dir, $owner, $reqid);
    Exec::Log::log_action('WARNING', {
        ACTION => 'run-lost', SCRIPT => $now->{script} // '', REQID => $reqid,
    });
    return \%lost;
}

# Stop the process group led by $pid if $pid is still the process with start
# time $start: SIGTERM, the run's grace (default 5 s), SIGKILL. Returns 1 when
# it was alive and was signalled, else 0 - a pid with another start time is
# never signalled.
sub _stop_script ($pid, $start, $grace = undef) {
    return 0 unless defined $pid && $pid =~ /^\d+\z/ && $pid > 1 && defined $start && length $start;
    return 0 unless (_proc_start($pid) // '') eq $start;
    $grace //= 5;
    kill 'TERM', -$pid;
    my $until = Time::HiRes::time() + $grace;
    while (Time::HiRes::time() < $until) {
        return 1 unless (_proc_start($pid) // '') eq $start;
        Time::HiRes::sleep(0.1);
    }
    kill 'KILL', -$pid if (_proc_start($pid) // '') eq $start;
    return 1;
}

# The start time of a process (field 22 of /proc/<pid>/stat, clock ticks since
# boot), or undef when there is no such process, it is a zombie, or /proc is not
# readable. The comm field may hold spaces and parens, so parse after the last ')'.
sub _proc_start ($pid) {
    open my $fh, '<', "/proc/$pid/stat" or return;
    my $st = <$fh>;
    close $fh;
    return unless defined $st && $st =~ /\A.*\)\s+(\S)\s+(.*)\z/s;
    my ($state, $rest) = ($1, $2);
    return if $state eq 'Z' || $state eq 'X';
    my @f = split ' ', $rest;    # fields 4 onward: starttime (22) is index 18
    return $f[18];
}

# True if a run record belongs to the dispatcher whose stable identity is $id.
# The /result owner-gate uses this so a run's output is disclosed only to the
# dispatcher that submitted it. Fails closed: a record carrying no owner (length
# 0) is owned by nobody and matches no dispatcher. Records are never written
# without an owner under the multi-dispatcher model, so this only rejects
# malformed or pre-upgrade records.
sub owned_by ($record, $id) {
    return 0 unless ref $record eq 'HASH';
    my $owner = $record->{owner};
    return 0 unless defined $owner && length $owner;
    return 0 unless defined $id    && length $id;
    return $owner eq $id ? 1 : 0;
}

# Delete result records older than $ttl seconds (by mtime). Returns the count
# removed. Safe to call when the dir does not exist. Records live either flat in
# $runs_dir (legacy / no-owner) or one level down in a per-owner subdirectory;
# both are swept. The .locks dir is skipped.
sub purge_expired ($runs_dir = undef, $ttl = undef) {
    $runs_dir //= $DEFAULT_RUNS_DIR;
    $ttl      //= $DEFAULT_TTL;
    return 0 unless -d $runs_dir;
    my $cutoff = time() - $ttl;

    # The run store: $runs_dir itself (flat records) plus each per-owner subdir.
    my @dirs = ($runs_dir);
    if (opendir my $top, $runs_dir) {
        while (my $e = readdir $top) {
            next if $e eq '.' || $e eq '..' || $e eq '.locks';
            my $sub = "$runs_dir/$e";
            push @dirs, $sub if -d $sub;
        }
        closedir $top;
    }

    # Idle per-script lock files are swept here too (release never unlinks).
    sweep_lock_files("$runs_dir/.locks", qr/\.lock\z/) if -d "$runs_dir/.locks";

    my $removed = 0;
    for my $dir (@dirs) {
        opendir my $dh, $dir or next;
        while (my $entry = readdir $dh) {
            next unless $entry =~ /^[A-Za-z0-9_-]+\.(?:json|stop)\z/;
            my $path = "$dir/$entry";
            next unless (stat $path)[9] < $cutoff;
            $removed++ if unlink $path;
        }
        closedir $dh;
    }
    return $removed;
}

# --- private ---

# Acquire the per-script concurrency lock non-blocking. Returns the open
# filehandle (caller keeps it in scope to hold the lock) or undef if the lock
# is already held by another running job. The lock files live in a sibling
# `.locks` dir under the run store; the flock is released when the last fd
# referring to it closes (i.e. when the detached grandchild exits).
sub _acquire_script_lock ($runs_dir, $script) {
    my $lock_dir = "$runs_dir/.locks";
    make_path($lock_dir) unless -d $lock_dir;
    (my $safe = $script) =~ s/[^\w.\-]/_/g;
    my $path = "$lock_dir/$safe.lock";
    # O_NOFOLLOW open: a symlink planted at the lock path is refused (undef, so
    # the submit reports busy) rather than followed.
    my ($fh, $got) = flock_path_nb($path);
    return unless $fh;
    unless ($got) {
        close $fh;
        return;
    }
    return $fh;
}

# Run $worker in a detached grandchild (double-fork + setsid) so it survives
# this process and the connection that triggered it. Returns 1 on spawn.
sub _spawn_detached ($worker) {
    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid) {
        waitpid $pid, 0;   # reap the intermediate child immediately
        return 1;
    }

    # Intermediate child: detach from the controlling session, fork again, and
    # exit so the grandchild is reparented away from this handler.
    POSIX::setsid();
    my $pid2 = fork();
    if (!defined $pid2 || $pid2) {
        POSIX::_exit(0);
    }

    # Grandchild: detach std handles so it holds nothing of the caller (e.g.
    # the agent's client socket), then run the job and exit.
    open STDIN,  '<', '/dev/null';
    open STDOUT, '>', '/dev/null';
    open STDERR, '>', '/dev/null';
    eval { $worker->() };
    POSIX::_exit(0);
}

sub _now {
    return strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);
}

# Path to a run record, partitioned by owner: "$runs_dir/$owner/$reqid.json"
# when an owner is given, else flat "$runs_dir/$reqid.json". The owner is
# validated to a safe token at submit time, so it cannot escape $runs_dir.
sub _record_path ($runs_dir, $owner, $reqid) {
    return (defined $owner && length $owner)
        ? "$runs_dir/$owner/$reqid.json"
        : "$runs_dir/$reqid.json";
}

# The stop-request marker of a run (T-125), beside its record.
sub _stop_path ($runs_dir, $owner, $reqid) {
    return _record_path($runs_dir, $owner, $reqid) =~ s/\.json\z/.stop/r;
}

sub _write_record ($runs_dir, $owner, $reqid, $record) {
    my $path = _record_path($runs_dir, $owner, $reqid);
    my $dir  = dirname($path);
    make_path($dir) unless -d $dir;
    my ($fh, $tmp) = tempfile(DIR => $dir, SUFFIX => '.tmp', UNLINK => 0);
    print {$fh} encode_json($record);
    close $fh;
    chmod 0640, $tmp;
    unless (rename $tmp, $path) {
        unlink $tmp;
        Exec::Log::log_action('ERR', {
            ACTION => 'async-store-fail',
            REQID  => $reqid,
            ERROR  => "cannot write $path: $!",
        });
    }
}

1;
