package Exec::RunStore;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON       qw(encode_json decode_json);
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use Carp       qw(croak);
use Exec::FileUtil qw(slurp_maybe);

use Exec::Log    qw();
use Exec::Engine qw();
use Exec::Paths ();


my $DEFAULT_RUNS_DIR = "$Exec::Paths::DISPATCHER_STATE_DIR/runs";
my $DEFAULT_TTL      = 86400;   # seconds; records older than this are purged

# Terminal per-host states need no further fetching; pending ones are re-fetched
# on the next status aggregation.
my %PENDING = map { $_ => 1 } qw(accepted running);


# Record a synchronous run result, keyed by reqid. This preserves the existing
# dispatcher store shape (reqid/script/hosts/results/completed) and adds
# mode/complete so async and sync records are read uniformly.
#
# A result the agent marked output_confidential (T-053: its script is declared
# output=confidential in the agent's scripts.conf) is stored without its stdout
# and stderr: exit status and metadata only, with the marker kept so a later
# /status shows why the output is absent. An unmarked result is stored whole -
# the dispatcher cannot know a script's output is secret unless its agent says.
#
#   reqid    => $hex
#   script   => $name
#   hosts    => \@hostnames        (as dispatched)
#   results  => \@result_hashrefs  (from dispatch_all)
#   runs_dir => $path              (default /var/lib/ctrl-exec/runs)
sub record_sync (%opts) {
    my $reqid    = $opts{reqid}   or croak "reqid required";
    _valid_reqid($reqid) or croak "invalid reqid '$reqid'";
    my $runs_dir = $opts{runs_dir} // $DEFAULT_RUNS_DIR;

    _write($runs_dir, $reqid, {
        reqid     => $reqid,
        script    => $opts{script} // '',
        mode      => 'sync',
        hosts     => $opts{hosts}   // [],
        results   => $opts{results} // [],
        completed => time(),
        complete  => JSON::true,
        # Who submitted the run, so /status can owner-gate via the auth hook.
        ($opts{submitter} ? (submitter => $opts{submitter}) : ()),
    });
    return 1;
}

# Record an asynchronous dispatch, keyed by reqid. Captures the host list and
# the per-host acceptance state so a later status aggregation knows which hosts
# to fetch results from.
#
#   reqid             => $hex
#   script            => $name
#   dispatch_results  => \@results   (from dispatch_all with async => 1; each is
#                                      { host, status => accepted|busy|error })
#   runs_dir          => $path
#
# Per-host status after recording:
#   accepted -> job is running on the agent (pending; will be fetched)
#   busy     -> agent refused a concurrent run (terminal; no job)
#   error    -> submit failed, no job was started (terminal)
sub record_async (%opts) {
    my $reqid    = $opts{reqid}   or croak "reqid required";
    _valid_reqid($reqid) or croak "invalid reqid '$reqid'";
    my $results  = $opts{dispatch_results} or croak "dispatch_results required";
    my $runs_dir = $opts{runs_dir} // $DEFAULT_RUNS_DIR;

    my %hosts;
    for my $r (@$results) {
        my $host = $r->{host} // next;
        $hosts{$host} = { status => $r->{status} // 'error' };
        $hosts{$host}{error} = $r->{error} if defined $r->{error};
        # The address the dispatcher connected to (T-096): metadata, kept.
        $hosts{$host}{addr}  = $r->{addr}  if defined $r->{addr};
    }

    my $record = {
        reqid   => $reqid,
        script  => $opts{script} // '',
        mode    => 'async',
        hosts   => \%hosts,
        created => time(),
        # Who submitted the run, so /status can owner-gate via the auth hook.
        ($opts{submitter} ? (submitter => $opts{submitter}) : ()),
    };
    _summarise($record);
    _write($runs_dir, $reqid, $record);
    return 1;
}

# Load a stored record by reqid, or undef if absent/corrupt.
sub load ($reqid, $runs_dir = undef) {
    $runs_dir //= $DEFAULT_RUNS_DIR;
    return unless _valid_reqid($reqid);
    my $file = "$runs_dir/$reqid.json";
    return unless -f $file;
    return eval { decode_json(scalar slurp_maybe($file)) };
}

# Aggregate the current status of an async run: fetch results from every host
# still pending, merge them into the stored record, persist, and return the
# updated record. A sync record (already complete) is returned unchanged.
#
#   reqid    => $hex
#   config   => \%config        (cert/key/ca for the mTLS fetch)
#   runs_dir => $path
#   port     => $default_port
#   resolver => sub { my $host = shift; return $connect_target }
#               (default: Exec::Registry::resolve_target; lets the dispatcher
#                connect to a resolved IP/port while keying by registry name)
#
# Per-host transitions when fetched:
#   done    -> terminal, with exit/stdout/stderr (and stopped / timed_out when
#              the run was stopped, with the reason in error)
#   running -> still pending (re-fetched next time)
#   unknown -> expired (the agent purged the result, or never held it)
#   error   -> transient fetch failure; status kept, fetch_error annotated
# A fetched result marked output_confidential (T-053) is in the returned record
# but never in the stored one: a later aggregation shows exit status only.
# (Agents refuse async runs of such scripts; this keeps an agent that did not
# from putting the output on the dispatcher's disk.)
# Returns the record, or undef if no such reqid.
sub aggregate (%opts) {
    my $reqid    = $opts{reqid}  or croak "reqid required";
    my $config   = $opts{config} or croak "config required";
    my $runs_dir = $opts{runs_dir} // $DEFAULT_RUNS_DIR;
    my $port     = $opts{port};
    my $resolver = $opts{resolver} // \&_default_resolver;

    my $record = load($reqid, $runs_dir) or return;
    return $record unless ($record->{mode} // '') eq 'async';

    my @pending = grep { $PENDING{ $record->{hosts}{$_}{status} // '' } }
                  sort keys %{ $record->{hosts} };

    if (@pending) {
        my @entries = map { { name => $_, target => $resolver->($_) } } @pending;
        my $fetched = Exec::Engine::result_all(
            hosts  => \@entries,
            config => $config,
            reqid  => $reqid,
            ($port ? (port => $port) : ()),
        );

        for my $f (@$fetched) {
            my $host  = $f->{host} // next;
            my $entry = $record->{hosts}{$host} or next;
            my $st    = $f->{status} // 'error';

            if ($st eq 'done') {
                %$entry = (
                    status => 'done',
                    (defined $entry->{addr} ? (addr => $entry->{addr}) : ()),
                    exit   => $f->{exit},
                    stdout => $f->{stdout},
                    stderr => $f->{stderr},
                    # Confidential output (T-053) is returned by this call
                    # only; the record written below leaves it out.
                    ($f->{output_confidential} ? (output_confidential => JSON::true) : ()),
                    # A run the agent stopped (T-125) or timed out (T-124) says so.
                    ($f->{stopped}   ? (stopped   => JSON::true) : ()),
                    ($f->{timed_out} ? (timed_out => JSON::true) : ()),
                    # A run whose job vanished (T-128) is closed by the agent as lost.
                    ($f->{lost}      ? (lost      => JSON::true) : ()),
                    (($f->{stopped} || $f->{timed_out} || $f->{lost}) && defined $f->{error}
                        ? (error => $f->{error}) : ()),
                );
            }
            elsif ($st eq 'running') {
                $entry->{status} = 'running';
                delete $entry->{fetch_error};
            }
            elsif ($st eq 'unknown') {
                $entry->{status} = 'expired';
                delete $entry->{fetch_error};
            }
            else {
                # Transient fetch failure (host down, TLS error). Keep the host
                # pending and annotate so the next poll retries it.
                $entry->{fetch_error} = $f->{error} // 'fetch failed';
            }
        }
    }

    _summarise($record);
    _write($runs_dir, $reqid, $record);
    return $record;
}

# Poll an async run until it is complete or $opts{timeout} seconds (default
# 300) have passed (`ctrl-exec-dispatcher wait`, T-033): aggregate() every 2
# seconds. Takes aggregate()'s opts and timeout. Returns the last record
# (complete or not), or undef when there is no such reqid (or it could not be
# read) at any poll.
sub wait_for (%opts) {
    my $timeout  = delete $opts{timeout} // 300;
    my $deadline = time + $timeout;

    my $record;
    while (1) {
        $record = eval { aggregate(%opts) };
        return unless $record;
        last if $record->{complete};
        last if time >= $deadline;
        sleep 2;
    }
    return $record;
}

# A host counts as failed for the `wait` exit code if it did not finish with
# exit 0: refused (busy), submit/fetch error, expired, or non-zero exit.
sub host_failed ($h) {
    my $s = $h->{status} // '';
    return 1 if $s eq 'busy' || $s eq 'error' || $s eq 'expired';
    return 1 if $s eq 'done' && ($h->{exit} // -1) != 0;
    return 0;
}

# Stop an async run on the hosts it is still running on (T-125): POST
# /stop/<reqid> to every host whose state is pending (accepted or running),
# then re-fetch the run (aggregate) so the stored record shows each host's
# outcome - a stopped host is done with exit -1 and a stopped marker, the
# output written until then kept. Hosts already finished, refused or expired
# are not contacted. Sync runs are not stoppable here: their deadline (T-124)
# covers them.
#
# Takes the same opts as aggregate(). Returns undef if there is no such reqid,
# else { record => $aggregated, stop => { $host => { status, error? } } } where
# a host's status is stopped | stopping | finished | unknown | unsupported |
# error (Exec::Engine::stop_all), or not-running for a host with nothing to
# stop; and sync => 1 when the run was a sync one (nothing done).
sub stop (%opts) {
    my $reqid    = $opts{reqid}  or croak "reqid required";
    my $config   = $opts{config} or croak "config required";
    my $runs_dir = $opts{runs_dir} // $DEFAULT_RUNS_DIR;
    my $resolver = $opts{resolver} // \&_default_resolver;

    my $record = load($reqid, $runs_dir) or return;
    return { record => $record, stop => {}, sync => 1 }
        unless ($record->{mode} // '') eq 'async';

    my %stop;
    my @pending;
    for my $host (sort keys %{ $record->{hosts} }) {
        my $st = $record->{hosts}{$host}{status} // '';
        if    ($PENDING{$st}) { push @pending, $host }
        elsif ($st eq 'done') { $stop{$host} = { status => 'finished' } }
        else                  { $stop{$host} = { status => 'not-running', error => "host state is '$st'" } }
    }

    if (@pending) {
        my @entries = map { { name => $_, target => $resolver->($_) } } @pending;
        my $stopped = Exec::Engine::stop_all(
            hosts  => \@entries,
            config => $config,
            reqid  => $reqid,
            ($opts{port} ? (port => $opts{port}) : ()),
        );
        for my $s (@$stopped) {
            my $host = $s->{host} // next;
            $stop{$host} = { status => $s->{status} // 'error',
                             (defined $s->{error} ? (error => $s->{error}) : ()) };
        }
    }

    my $updated = aggregate(%opts) // $record;
    return { record => $updated, stop => \%stop };
}

# Whether a per-host result carries the agent's confidential-output marker.
sub _confidential ($r) {
    return ref $r eq 'HASH' && $r->{output_confidential} ? 1 : 0;
}

# The record as it may be written: a copy in which every result marked
# output_confidential has no stdout or stderr. Sync records hold results in an
# array, async ones in a per-host map; both are covered. The caller's record is
# not changed.
sub _storable ($record) {
    my %copy = %$record;
    if (ref $copy{results} eq 'ARRAY') {
        $copy{results} = [ map {
            _confidential($_) ? _without_output($_) : $_
        } @{ $copy{results} } ];
    }
    if (ref $copy{hosts} eq 'HASH') {
        my %h = %{ $copy{hosts} };
        for my $k (keys %h) {
            $h{$k} = _without_output($h{$k}) if _confidential($h{$k});
        }
        $copy{hosts} = \%h;
    }
    return \%copy;
}

sub _without_output ($r) {
    my %c = %$r;
    delete @c{qw(stdout stderr)};
    $c{output_confidential} = JSON::true;
    return \%c;
}

# Remove records older than $ttl seconds (by mtime). Returns the count removed.
sub purge ($runs_dir = undef, $ttl = undef) {
    $runs_dir //= $DEFAULT_RUNS_DIR;
    $ttl      //= $DEFAULT_TTL;
    return 0 unless -d $runs_dir;
    my $cutoff  = time() - $ttl;
    my $removed = 0;
    opendir my $dh, $runs_dir or return 0;
    while (my $entry = readdir $dh) {
        next unless $entry =~ /^[A-Za-z0-9_-]+\.json\z/;
        my $path = "$runs_dir/$entry";
        next unless ((stat $path)[9] // 0) < $cutoff;
        $removed++ if unlink $path;
    }
    closedir $dh;
    return $removed;
}

# --- private ---

# Recompute the run-level summary: complete (no host still pending) and the
# sorted list of hosts still pending.
sub _summarise ($record) {
    my @pending = grep { $PENDING{ $record->{hosts}{$_}{status} // '' } }
                  keys %{ $record->{hosts} };
    $record->{pending}  = [ sort @pending ];
    $record->{complete} = @pending ? JSON::false : JSON::true;
    return $record;
}

sub _default_resolver ($host) {
    require Exec::Registry;
    return Exec::Registry::resolve_target(hostname => $host);
}

sub _valid_reqid ($reqid) {
    return defined $reqid && $reqid =~ /^[A-Za-z0-9_-]+\z/;
}

sub _write ($runs_dir, $reqid, $record) {
    unless (-d $runs_dir) {
        eval { make_path($runs_dir, { mode => 0750 }) };
        if ($@) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'run-store-fail',
                REQID  => $reqid,
                ERROR  => "cannot create $runs_dir: $@",
            });
            return;
        }
    }

    my $path = "$runs_dir/$reqid.json";
    my ($fh, $tmp) = tempfile(DIR => $runs_dir, SUFFIX => '.tmp', UNLINK => 0);
    print {$fh} encode_json(_storable($record));
    close $fh;
    chmod 0640, $tmp;
    unless (rename $tmp, $path) {
        unlink $tmp;
        Exec::Log::log_action('WARNING', {
            ACTION => 'run-store-fail',
            REQID  => $reqid,
            ERROR  => "cannot write $path: $!",
        });
    }
}

1;
