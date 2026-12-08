package Exec::Registry;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON      qw(encode_json decode_json);
use File::Path qw(make_path);
use Fcntl     qw(:flock);
use Carp      qw(croak);
use Exec::FileUtil qw(slurp slurp_maybe write_atomic open_lock);
use Exec::Paths ();
use Time::HiRes    qw();


my $REGISTRY_DIR = "$Exec::Paths::DISPATCHER_STATE_DIR/agents";
my $DEFAULT_PORT = 7443;

# T-025: this process's cache of each registry directory (see list_agents),
# and the record files the last list_agents of each skipped.
my (%CACHE, %SKIPPED);

# Write or overwrite the registry entry for an agent.
# Called by Exec::Pairing::approve_request at pairing time.
#
# Required opts:
#   hostname => $str
#   ip       => $str
#   paired   => $iso8601
#   expiry   => $str      (openssl notAfter string, may be '')
#   reqid    => $str
#
# Optional serial tracking opts (written at pairing time):
#   dispatcher_serial => $hex    (serial agent has stored)
#   serial_status     => $str    (current|pending|stale|unknown)
#   serial_broadcast  => $iso8601
#   serial_confirmed  => $iso8601
#
# Optional dispatch-resolution opts:
#   lookup_by => 'ip' | 'hostname'   how dispatch resolves the connect
#       address for this agent. Default 'hostname'. Any other value
#       normalises to 'hostname'. See resolve_target.
#   port      => $int   the agent's operational port. Default 7443. Used by
#       resolve_target so non-default-port agents are reachable without a
#       per-command --port. Out-of-range values normalise to 7443.
#   read_timeout => $int   seconds the dispatcher waits for this agent's
#       response (T-094). Positive integer, else croak; omitted = no field
#       (the dispatcher's global read_timeout applies).
#
# Optional pinned CA (keep-certificate pairing, T-062):
#   agent_ca     => $pem   the CA that issued the agent's certificate
#   agent_ca_fpr => $hex   its SHA-256 fingerprint
# A record written without them (an ordinary pairing, or a re-pair) has none.
#
# Optional agent identity (T-109):
#   agent_cn        => $str   the subject CN of the agent's certificate, which
#       the dispatcher requires the agent to present on every connection
#       (Exec::Engine); defaults to the registry name when absent
#   agent_cn_source => $str   how it was recorded: 'pairing', 'operator'
#       (edit-agent --agent-cn), 'registry-name' (an older record whose agent
#       presented its registry name) or 'first-use' (deprecated, see
#       Exec::Engine::$IDENTITY_FIRST_USE)
#
# Optional certificate algorithm (T-154):
#   cert_algorithm => 'rsa' | 'ml-dsa'   the algorithm of this dispatcher's
#       CA and certificate this agent trusts and is verified against (see
#       cert_algorithm below); a record without it is rsa
#   mldsa          => 0|1   the agent reported it can take ML-DSA certificates
sub register_agent (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    valid_agent_name($hostname)
        or croak "invalid hostname '$hostname' - refusing to use as a registry key";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;

    make_path($dir) unless -d $dir;

    my $record = {
        hostname          => $hostname,
        ip                => $opts{ip}                // '',
        paired            => $opts{paired}            // '',
        expiry            => $opts{expiry}            // '',
        reqid             => $opts{reqid}             // '',
        lookup_by         => _norm_lookup_by($opts{lookup_by}),
        port              => _norm_port($opts{port}),
        tags              => (ref $opts{tags} eq 'HASH' ? $opts{tags} : {}),
        dispatcher_serial => $opts{dispatcher_serial} // '',
        serial_status     => $opts{serial_status}     // 'unknown',
        serial_broadcast  => $opts{serial_broadcast}  // '',
        serial_confirmed  => $opts{serial_confirmed}  // '',
    };
    if (defined $opts{read_timeout}) {
        valid_read_timeout($opts{read_timeout})
            or croak "invalid read_timeout '$opts{read_timeout}' - a positive whole number of seconds";
        $record->{read_timeout} = int($opts{read_timeout});
    }
    # Pinned issuing CA (T-062): an agent that kept a certificate another
    # dispatcher's CA issued is verified against this CA alone (Exec::Engine),
    # and this dispatcher does not renew its certificate.
    if (defined $opts{agent_ca} && length $opts{agent_ca}) {
        $record->{agent_ca}     = $opts{agent_ca};
        $record->{agent_ca_fpr} = $opts{agent_ca_fpr} // '';
    }
    if (defined $opts{agent_cn} && length $opts{agent_cn}) {
        valid_agent_cn($opts{agent_cn})
            or croak "invalid agent_cn '$opts{agent_cn}'";
        $record->{agent_cn}        = $opts{agent_cn};
        $record->{agent_cn_source} = $opts{agent_cn_source} // 'pairing';
    }
    if (defined $opts{cert_algorithm}) {
        croak "invalid cert_algorithm '$opts{cert_algorithm}'"
            unless $opts{cert_algorithm} =~ /\A(?:rsa|ml-dsa)\z/;
        $record->{cert_algorithm} = $opts{cert_algorithm};
    }
    $record->{mldsa} = $opts{mldsa} ? 1 : 0 if defined $opts{mldsa};

    write_atomic("$dir/$hostname.json", encode_json($record));
}

# The certificate algorithm of a registry record (T-154): 'ml-dsa' when it says
# so, else 'rsa' (every record written before 0.14.28). It names this
# dispatcher's CA and certificate the agent trusts: the dispatcher presents the
# certificate of that algorithm to the agent and, unless the record pins
# another CA, accepts the agent's certificate only from the CA of that
# algorithm.
sub cert_algorithm ($record) {
    return (ref $record eq 'HASH' && ($record->{cert_algorithm} // '') eq 'ml-dsa')
        ? 'ml-dsa' : 'rsa';
}

# Record that agent $hostname now presents a certificate of $algorithm (T-154):
# set cert_algorithm, and forget a staged key change. Under the registry lock.
# presented: the serial this dispatcher presents for $algorithm now (T-165).
# Returns 1 when the record changed, 0 when not (or not registered).
sub set_cert_algorithm (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $alg      = $opts{algorithm} // '';
    croak "invalid cert_algorithm '$alg'" unless $alg =~ /\A(?:rsa|ml-dsa)\z/;
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";
    return 0 unless -f $path;
    return _locked($dir, sub {
        my $record = eval { decode_json(slurp($path)) } or return 0;
        my $changed = 0;
        if (cert_algorithm($record) ne $alg || !defined $record->{cert_algorithm}) {
            # serial_status tracks the rotation of the dispatcher certificate of
            # the agent's algorithm (Exec::Rotation): on a move it says nothing
            # about the other one's, so the next broadcast of that one reaches
            # it (adding the serial it already pinned is a no-op). The serial it
            # pins now is the one its key change delivered (T-165): recorded as
            # dispatcher_serial, so that broadcast reaches it with the pair of
            # that serial, and current when it is the one presented
            # (presented, the caller's) - which serial-status then shows.
            if (cert_algorithm($record) ne $alg) {
                $record->{serial_status} = 'unknown';
                my $pin = lc($record->{key_change_serial} // '');
                if (length $pin && ($record->{cert_algorithm_staged} // '') eq $alg) {
                    $record->{dispatcher_serial} = $pin;
                    if ($pin eq lc($opts{presented} // '')) {
                        require POSIX;
                        $record->{serial_status}    = 'current';
                        $record->{serial_confirmed} = POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);
                    }
                }
            }
            $record->{cert_algorithm} = $alg;
            $changed = 1;
        }
        if (exists $record->{cert_algorithm_staged}) {
            delete $record->{cert_algorithm_staged};
            $changed = 1;
        }
        if (exists $record->{key_change_serial}) {
            delete $record->{key_change_serial};
            $changed = 1;
        }
        if (exists $record->{key_change_error}) {
            delete @$record{qw(key_change_error key_change_error_at)};
            $changed = 1;
        }
        write_atomic($path, encode_json($record)) if $changed;
        return $changed;
    });
}

# Record the identity (certificate CN) of an agent whose record has none, under
# the registry lock (T-109). Compare-and-set: a record that already carries an
# agent_cn is left as it is. Returns the agent_cn the record holds afterwards
# (the one given, or the one another process recorded first), or undef when
# the agent is not registered.
sub record_agent_cn (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $cn       = $opts{agent_cn};
    croak "agent_cn required" unless defined $cn && length $cn;
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    return unless -f $path;
    return _locked($dir, sub {
        my $record = eval { decode_json(slurp($path)) } or return;
        my $have = $record->{agent_cn};
        return $have if defined $have && length $have;
        $record->{agent_cn}        = $cn;
        $record->{agent_cn_source} = $opts{source} // 'registry-name';
        write_atomic($path, encode_json($record));
        return $cn;
    });
}

# Update serial tracking fields for an existing agent record.
# Merges the provided fields into the existing record without touching
# other fields (hostname, ip, paired, expiry, etc.).
#
# Required opts:
#   hostname => $str
#   status   => 'current' | 'pending' | 'stale' | 'unknown'
#
# Optional opts:
#   serial           => $hex      (update stored serial)
#   serial_broadcast => $iso8601
#   serial_confirmed => $iso8601
# Serialize registry read-modify-write so concurrent updates do not lost-update.
# The atomic temp+rename write gives torn-free reads, but two
# processes that load the same record, change different fields and write both
# would lose one change. A single registry-wide lock is enough: registry writes
# (rotation broadcast, renewal expiry, discovery tags) are infrequent, not hot.
# Best-effort: if the lock file cannot be opened the update proceeds unlocked.
sub _locked ($dir, $code) {
    my $lk = open_lock("$dir/.registry.lock") or return $code->();
    flock $lk, LOCK_EX;
    my @r = eval { $code->() };
    my $err = $@;
    flock $lk, LOCK_UN;
    close $lk;
    die $err if $err;
    return wantarray ? @r : $r[0];
}

# Apply one serial-status update (read-modify-write of a single record). NOT
# locked - the caller holds the registry lock. $u is a hashref:
#   { hostname, status, serial?, serial_broadcast?, serial_confirmed? }
sub _apply_serial_update ($dir, $u) {
    my $hostname = $u->{hostname};
    my $path     = "$dir/$hostname.json";

    my $record = -f $path
        ? (eval { decode_json(slurp($path)) } // {})
        : {};

    $record->{hostname}      = $hostname;
    $record->{serial_status} = $u->{status};
    $record->{dispatcher_serial}  = $u->{serial}           if defined $u->{serial};
    $record->{serial_broadcast}   = $u->{serial_broadcast} if defined $u->{serial_broadcast};
    $record->{serial_confirmed}   = $u->{serial_confirmed} if defined $u->{serial_confirmed};

    write_atomic($path, encode_json($record));
}

sub update_agent_serial_status (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $status   = $opts{status}   or croak "status required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;

    _locked($dir, sub { _apply_serial_update($dir, { %opts }) });
}

# Apply a BATCH of serial-status updates under a SINGLE registry lock, instead
# of taking the registry-wide lock once per agent. A fleet-wide rotation touches
# every agent (mark-pending, then confirm, then retire/stale), so the per-agent
# lock+RMW was an O(n) storm of lock acquisitions and rename()s through one
# mutex that stalls concurrent dispatch resolves. Each update is the same
# hashref _apply_serial_update takes. Returns the count applied. No-op for an
# empty list (so it does not even open the lock).
sub update_serials_bulk ($updates, %opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;
    return 0 unless $updates && @$updates;

    return _locked($dir, sub {
        my $n = 0;
        for my $u (@$updates) {
            next unless $u->{hostname} && $u->{status};
            _apply_serial_update($dir, $u);
            $n++;
        }
        return $n;
    });
}

# Update the cert expiry for an existing agent record. Merges the new expiry
# into the existing record without touching other fields. Called by
# Exec::Engine::_renew_one after a successful cert renewal so list-agents
# reflects the new expiry.
#
# Required opts:
#   hostname => $str
#   expiry   => $str    (openssl notAfter string)
sub update_expiry (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    croak "expiry required" unless defined $opts{expiry};
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    _locked($dir, sub {
        my $record = -f $path
            ? (eval { decode_json(slurp($path)) } // {})
            : {};

        $record->{hostname} = $hostname;
        $record->{expiry}   = $opts{expiry};

        write_atomic($path, encode_json($record));
    });
}

# Record what is known of an agent's certificates (T-152), leaving every other
# field alone. `expiry` is the expiry of the certificate the agent SERVES, as
# its last successful ping reported it; `staged_expiry` is that of a renewed
# certificate the agent has staged but not yet adopted (set when the dispatcher
# delivers a renewal, cleared once a ping shows nothing staged). A record that
# predates these fields has `expiry` only and no `staged_expiry`; both stay
# optional. Writes only when something changes. No-op (returns 0) when the
# agent is not registered.
#
# Required opts:
#   hostname => $str
# Optional opts:
#   served   => $str   (openssl notAfter string) the served certificate's expiry
#   staged   => $str   the staged certificate's expiry
#   clear_staged => 1  forget the staged expiry (the agent adopted or lost it)
#   key_bits => $n     the RSA key size of the served certificate (T-162), stored
#                      as cert_key_bits for the dispatcher doctor
#   staged_algorithm => 'rsa'|'ml-dsa'   a key-change renewal of that algorithm
#                      was delivered (T-154), stored as cert_algorithm_staged;
#                      clear_staged forgets it too
#   key_change_serial => $hex   with staged_algorithm: the serial of this
#                      dispatcher's certificate of that algorithm the key change
#                      delivered, the one the agent pins when it adopts (T-164);
#                      clear_staged forgets it too
#   serial_mismatch => 1 | 0   the agent refused this dispatcher's certificate
#                      serial (forbidden: serial mismatch) on the last contact,
#                      stored as serial_mismatch_at; 0 clears it (T-164)
#   mldsa    => 0|1    the agent's ML-DSA capability, as its ping reported it
#   version  => $str   the agent's version, as its ping reported it, stored as
#                      agent_version
sub update_cert_state (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";
    my $changed  = 0;

    _locked($dir, sub {
        return unless -f $path;
        my $record = eval { decode_json(slurp($path)) } // return;
        if (defined $opts{served} && length $opts{served}
                && ($record->{expiry} // '') ne $opts{served}) {
            $record->{expiry} = $opts{served};
            $changed = 1;
        }
        if (defined $opts{staged} && length $opts{staged}
                && ($record->{staged_expiry} // '') ne $opts{staged}) {
            $record->{staged_expiry} = $opts{staged};
            $changed = 1;
        }
        if (defined $opts{key_bits} && $opts{key_bits} =~ /\A\d+\z/
                && ($record->{cert_key_bits} // '') ne $opts{key_bits}) {
            $record->{cert_key_bits} = $opts{key_bits} + 0;
            $changed = 1;
        }
        if ($opts{clear_staged} && exists $record->{staged_expiry}) {
            delete $record->{staged_expiry};
            $changed = 1;
        }
        if ($opts{clear_staged} && exists $record->{cert_algorithm_staged}) {
            delete $record->{cert_algorithm_staged};
            $changed = 1;
        }
        if ($opts{clear_staged} && exists $record->{key_change_serial}) {
            delete $record->{key_change_serial};
            $changed = 1;
        }
        if (defined $opts{staged_algorithm} && $opts{staged_algorithm} =~ /\A(?:rsa|ml-dsa)\z/
                && ($record->{cert_algorithm_staged} // '') ne $opts{staged_algorithm}) {
            $record->{cert_algorithm_staged} = $opts{staged_algorithm};
            $changed = 1;
        }
        if (defined $opts{key_change_serial} && $opts{key_change_serial} =~ /\A[0-9a-fA-F]+\z/
                && ($record->{key_change_serial} // '') ne lc $opts{key_change_serial}) {
            $record->{key_change_serial} = lc $opts{key_change_serial};
            $changed = 1;
        }
        if (defined $opts{serial_mismatch}) {
            if ($opts{serial_mismatch} && !exists $record->{serial_mismatch_at}) {
                $record->{serial_mismatch_at} = _now_iso8601_utc();
                $changed = 1;
            }
            elsif (!$opts{serial_mismatch} && exists $record->{serial_mismatch_at}) {
                delete $record->{serial_mismatch_at};
                $changed = 1;
            }
        }
        # Why the last key change to cert_algorithm failed (T-154), as the
        # agent or the dispatcher gave it; cleared by a renewal that worked.
        if (defined $opts{key_change_error} && length $opts{key_change_error}
                && ($record->{key_change_error} // '') ne $opts{key_change_error}) {
            $record->{key_change_error}    = $opts{key_change_error};
            $record->{key_change_error_at} = _now_iso8601_utc();
            $changed = 1;
        }
        if ($opts{clear_key_change_error} && exists $record->{key_change_error}) {
            delete @$record{qw(key_change_error key_change_error_at)};
            $changed = 1;
        }
        if (defined $opts{mldsa} && ($record->{mldsa} // '') ne ($opts{mldsa} ? 1 : 0)) {
            $record->{mldsa} = $opts{mldsa} ? 1 : 0;
            $changed = 1;
        }
        if (defined $opts{version} && !ref $opts{version} && length $opts{version}
                && $opts{version} =~ /\A[\w.+~-]{1,64}\z/
                && ($record->{agent_version} // '') ne $opts{version}) {
            $record->{agent_version} = $opts{version};
            $changed = 1;
        }
        write_atomic($path, encode_json($record)) if $changed;
    });
    return $changed;
}

# Refresh the cached tags for an existing agent. Tags are reported live by the
# agent in /capabilities; discovery calls this to cache them in the registry so
# list-agents --tags can filter offline (Option C). Replaces the tags field.
# No-op (returns 0) if the agent is not registered; returns 1 when updated.
#
# Required opts:
#   hostname => $str
#   tags     => \%hash   (non-hash normalises to {})
sub update_agent_tags (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    return 0 unless -f $path;
    return _locked($dir, sub {
        my $record = eval { decode_json(slurp($path)) } or return 0;
        $record->{tags} = (ref $opts{tags} eq 'HASH' ? $opts{tags} : {});
        write_atomic($path, encode_json($record));
        return 1;
    });
}

# Return a list of all registered agents as an arrayref of hashrefs,
# sorted by hostname. Each call returns fresh hashrefs: a caller may change
# them.
#
# Optional opts:
#   registry_dir => $path
#
# T-025: the records are read through a cache held by this process, checked
# against the directory on every call, so a call never returns a record older
# than its file on disk:
#   - the directory is read on every call (readdir): a record added or removed
#     since is seen;
#   - every record file is stat()ed: a file whose device, inode, size, mtime or
#     ctime differ from the cached ones is read
#     again;
#   - a file read within $SETTLE (2) seconds of its last change is read again
#     on the next call whatever its stat says: this covers the one rewrite the
#     stat check cannot see, in the same second, same size, same or reused
#     inode (see _sweep). Any writer is covered, ctrl-exec's or another program's.
# What is saved is opening, reading and closing each unchanged file; the JSON
# is decoded again on every call (the decode is the copy a caller may change).
# In one process (maintain, rotation, doctor, the pairing check loop) the second
# and later calls are cheaper; the API server reads the registry in its parent
# (Exec::API::run, warm_cache), so each request's child starts with the cache
# filled.
#
# T-118: a registry that cannot be read dies, as before: never an empty list. A
# record that does not decode is skipped, as before, and counted: see
# skipped_records.
sub list_agents (%opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;

    # T-118: a registry that cannot be read is an error, not an empty list.
    if (defined(my $why = unreadable_registry($dir))) { die "$why\n" }
    return [] unless -d $dir;

    my $files = _sweep($dir);
    my (@agents, @skipped);
    for my $f (sort keys %$files) {
        my $bytes = $files->{$f}{bytes};
        my $data = eval { decode_json($bytes // die "unreadable\n") };
        if ($@) {
            push @skipped, $f;
            next;
        }
        push @agents, $data;
    }
    $SKIPPED{$dir} = \@skipped;

    return [ sort { $a->{hostname} cmp $b->{hostname} } @agents ];
}

# The record files (names, "<hostname>.json") the last list_agents of this
# registry skipped because they do not decode or cannot be read (T-025); empty when none, or
# when list_agents has not run on it in this process.
sub skipped_records (%opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;
    return [ @{ $SKIPPED{$dir} // [] } ];
}

# Fill (or bring up to date) this process's cache of the registry without
# decoding it, for a process that forks workers which read the registry: the
# API server's parent (T-025). Never dies: an unreadable registry is for the
# reader to report.
sub warm_cache (%opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;
    return if defined unreadable_registry($dir) || !-d $dir;
    eval { _sweep($dir) };
    return;
}

# Bring this process's cache of $dir up to date with the disk and return it:
# { "<name>.json" => { sig, bytes, unsettled } }. bytes is undef for a file
# that could not be read (it is skipped, as before).
#
# A cached file is used again only when its stat signature is unchanged and it
# was settled when read: its ctime $SETTLE seconds or more before the read. A
# rewrite can keep every field of the signature (same inode, size and times,
# which stat gives in whole seconds) only within the same second as the write
# before it; a file read that soon after its last change is read again on the
# next call, and one read later cannot be rewritten without a new ctime. This
# holds for any writer, ctrl-exec's or another program's, with no file of its
# own. A clock stepped back only makes a file unsettled (read again).
my $SETTLE = 2;

sub _sweep ($dir) {
    my $files = $CACHE{$dir} //= {};
    # Taken before any file is read: a file counts as settled only when it
    # changed $SETTLE seconds before this, so before its read.
    my $now = Time::HiRes::time();

    opendir my $dh, $dir or croak "Cannot open registry dir '$dir': $!";
    my %seen;
    while (my $f = readdir $dh) {
        next unless $f =~ /^(.+)\.json$/;
        $seen{$f} = 1;
        my ($sig, $ctime) = _stat("$dir/$f");
        my $e = $files->{$f};
        next if $e && !$e->{unsettled} && defined $sig && $e->{sig} eq $sig;
        $files->{$f} = { sig => $sig // '', bytes => slurp_maybe("$dir/$f"),
                         unsettled => (!defined $ctime || $now - $ctime < $SETTLE) ? 1 : 0 };
    }
    closedir $dh;
    delete @$files{ grep { !$seen{$_} } keys %$files };
    return $files;
}

# A file's signature - device, inode, size, mtime and ctime (whole seconds,
# hence $SETTLE = 2) - and its ctime; the empty list when it cannot be
# stat()ed.
sub _stat ($path) {
    my @s = stat $path or return;
    return (join(':', @s[0, 1, 7, 9, 10]), $s[10]);
}

# Resolve an operator-supplied agent name to the full connect target
# ("address" or "address:port") dispatch should use. Appends the agent's stored operational port when it differs from the
# default 7443, so agents on non-standard ports are reachable without a
# per-command --port. Returns the supplied name unchanged when it is not a
# registered agent.
#
# Required opts:
#   hostname => $str
sub resolve_target (%opts) {
    my $name = $opts{hostname};
    croak "hostname required" unless defined $name && length $name;
    my $dir  = $opts{registry_dir} // $REGISTRY_DIR;

    my $record = eval { get_agent(hostname => $name, registry_dir => $dir) };
    return $name unless $record;

    my $addr = _record_address($record, $name);
    my $port = _norm_port($record->{port});
    return $port == $DEFAULT_PORT ? $addr : "$addr:$port";
}

# The single addressing path for dispatch (ping / run / discovery / status).
# Resolves a list of operator-supplied agent references to connect targets,
# registry-only: every reference MUST be a registered agent. An unregistered
# reference is reported back, never silently treated as a DNS name - so all
# verbs address agents the same way and an unknown name fails loudly rather
# than leaking out to whatever DNS resolves it to. An optional ":<port>" suffix
# overrides the agent's stored operational port for that one call.
#
#   resolve_dispatch(\@refs)
#     -> { ok => 1, hosts => [ { name => <registry name>, target => <addr[:port]> }, ... ] }
#     -> { ok => 0, unknown => [ <ref>, ... ] }     one or more not registered
#     -> { ok => 0, unreadable => <message> }        the registry cannot be read
#         (T-118: its directory, or the record, is not readable by this user;
#         naming it, never reporting the agent as unknown)
#
# T-025: a long list (the API's every-agent discovery and /openapi-live.json,
# maintain) reads the registry once, through the list_agents cache, instead of
# opening each record; a record is decoded only when it is asked for. Same
# results: a name not found either way goes through unreadable_registry.
my $BULK_RESOLVE = 256;

sub resolve_dispatch ($refs, %opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;
    my $files = @$refs >= $BULK_RESOLVE && -d $dir && !defined unreadable_registry($dir)
        ? _sweep($dir) : undef;
    my (@hosts, @unknown);
    for my $ref (@$refs) {
        # IPv4-only: ctrl-exec addresses agents by IPv4 or hostname (ip_allowed
        # rejects ':'), so this "host:port" split assumes no colons in the host.
        # A bare IPv6 literal would misparse - unsupported by design.
        my ($name, $oport) = $ref =~ /^(.+):(\d+)$/ ? ($1, $2) : ($ref, undef);
        my $record = $files
            ? eval { decode_json(($files->{"$name.json"} // {})->{bytes} // die "absent\n") }
            : eval { get_agent(hostname => $name, registry_dir => $dir) };
        unless ($record) {
            my $why = unreadable_registry($dir, $name);
            return { ok => 0, unreadable => $why } if defined $why;
            push @unknown, $ref;
            next;
        }
        my $addr = _record_address($record, $name);
        my $port = defined $oport ? _norm_port($oport) : _norm_port($record->{port});
        push @hosts, {
            name   => $name,
            target => ($port == $DEFAULT_PORT ? $addr : "$addr:$port"),
        };
    }
    return { ok => 0, unknown => \@unknown } if @unknown;
    return { ok => 1, hosts => \@hosts };
}

# T-118: why a registry lookup found nothing when the cause is access, not an
# unknown name: the directory (or the mount above it) cannot be searched, or the
# agent's record exists and cannot be read. A message naming the path, or undef
# when the registry is readable (a missing name is then simply unknown).
sub unreadable_registry ($dir, $name = undef) {
    if (-d $dir) {
        return "cannot read the agent registry $dir: not readable by this user"
            unless -r _ && -x _;
    }
    elsif ($!{EACCES}) {
        return "cannot read the agent registry $dir: $!"
            . " (check the owner and mode of the directory and the mount above it)";
    }
    else {
        return;
    }
    if (defined $name) {
        my $path = "$dir/$name.json";
        return "cannot read the agent record $path: not readable by this user"
            if -e $path && !-r _;
    }
    return;
}

# T-076: "Did you mean <fqdn>?\n" lines for unknown agent references, one per
# reference when exactly one registered name is that reference (without any
# :port) followed by a dot (ced ping d1 when d1.example.com is registered).
# Empty when there is no single match.
sub did_you_mean ($unknown, %opts) {
    my $agents = eval { list_agents(%opts) } // [];
    my @hints;
    for my $u (@$unknown) {
        my ($name) = $u =~ /^(.+?)(?::\d+)?$/;
        my @m = grep { index($_, "$name.") == 0 } map { $_->{hostname} // () } @$agents;
        push @hints, "Did you mean $m[0]?\n" if @m == 1;
    }
    return join '', @hints;
}

# Return the registry record for a single agent, or undef if not found.
#
# Required opts:
#   hostname => $str
sub get_agent (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    return unless -f $path;
    return eval { decode_json(slurp($path)) };
}

# Remove a registered agent from the registry.
# Returns the deleted record so the caller can log details.
# Dies if the agent is not found.
#
# Required opts:
#   hostname => $str
#
# Note: the agent's certificate remains valid until its natural expiry.
# The cert is not revoked - the agent should be decommissioned promptly.
sub remove_agent (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    croak "No registry entry for '$hostname'" unless -f $path;

    my $record = eval { decode_json(slurp($path)) } // {};
    unlink $path or croak "Cannot remove registry entry '$path': $!";

    return $record;
}

# Edit a registered agent's dispatch-relevant fields in place, and/or rename
# it, without re-pairing. Only ip, port, and lookup_by are editable here;
# cert/serial fields are managed by pairing and rotation and are left intact.
# Dies if the agent is not found, if a rename target name is invalid, or if a
# rename would clobber an existing agent. Returns the updated record.
#
# Required opts:
#   hostname => $str        the agent to edit
#
# Optional opts (at least one expected by callers):
#   new_name  => $str       rename: move the record to this name
#   ip        => $str       new address
#   port      => $int       new operational port (normalised)
#   lookup_by => $str       'ip' | 'hostname' (normalised)
#   read_timeout => $int|'default'  seconds to wait for this agent (positive
#       integer, else croak); 'default' removes the field (global applies)
#   agent_cn  => $str       the certificate CN this agent must present (T-109);
#       recorded with agent_cn_source 'operator'
# A rename keeps agent_cn: the agent's certificate is unchanged, so it still
# presents the CN it was recorded with.
sub edit_agent (%opts) {
    my $hostname = $opts{hostname} or croak "hostname required";
    my $dir      = $opts{registry_dir} // $REGISTRY_DIR;
    my $path     = "$dir/$hostname.json";

    return _locked($dir, sub {
        croak "No registry entry for '$hostname'" unless -f $path;
        my $record = eval { decode_json(slurp($path)) }
            or croak "Registry entry for '$hostname' is unreadable";

        $record->{ip}        = $opts{ip}                       if defined $opts{ip};
        $record->{port}      = _norm_port($opts{port})         if defined $opts{port};
        $record->{lookup_by} = _norm_lookup_by($opts{lookup_by}) if defined $opts{lookup_by};

        if (defined $opts{read_timeout}) {
            if ($opts{read_timeout} eq 'default') {
                delete $record->{read_timeout};
            }
            else {
                valid_read_timeout($opts{read_timeout})
                    or croak "invalid read_timeout '$opts{read_timeout}' - a positive whole number of seconds";
                $record->{read_timeout} = int($opts{read_timeout});
            }
        }

        if (defined $opts{agent_cn}) {
            valid_agent_cn($opts{agent_cn})
                or croak "invalid agent certificate name '$opts{agent_cn}'";
            $record->{agent_cn}        = $opts{agent_cn};
            $record->{agent_cn_source} = 'operator';
        }

        my $new = $opts{new_name};
        if (defined $new && length $new && $new ne $hostname) {
            valid_agent_name($new)
                or croak "invalid agent name '$new' (use letters, digits, '.', '-', '_')";
            croak "agent '$new' already exists" if -f "$dir/$new.json";

            $record->{hostname} = $new;
            write_atomic("$dir/$new.json", encode_json($record));
            unlink $path or croak "Cannot remove old registry entry '$path': $!";
            return $record;
        }

        write_atomic($path, encode_json($record));
        return $record;
    });
}

# Parse a --tags filter string into a hashref of wanted tag key => value.
# Accepts "key=value" or comma-separated "k1=v1,k2=v2"; all pairs must match
# (AND). Dies on a malformed entry (no '=' or empty key) or an empty filter.
sub parse_tag_filter ($spec) {
    my %want;
    for my $pair (split /,/, ($spec // '')) {
        next unless length $pair;
        my ($k, $v) = split /=/, $pair, 2;
        croak "invalid tag filter '$pair' (expected key=value)"
            unless defined $k && length $k && defined $v;
        $want{$k} = $v;
    }
    croak "empty tag filter (expected key=value[,key=value...])" unless %want;
    return \%want;
}

# True if an agent's cached tags satisfy the filter: every wanted key is
# present with the exact value.
sub tags_match ($tags, $want) {
    $tags //= {};
    for my $k (keys %$want) {
        return 0 unless defined $tags->{$k} && $tags->{$k} eq $want->{$k};
    }
    return 1;
}

# Return list of hostnames only - convenience for building host lists to pass
# to Engine functions (the /discovery and /openapi-live default host set).
#
# The registry key IS the filename ("<hostname>.json", kept in sync by
# register_agent/edit_agent), so derive the names straight from the directory
# entries WITHOUT opening and JSON-decoding every record. At fleet scale this
# turns an O(fleet) parse-every-file sweep on each discovery request into a
# single readdir - the per-request full scan was the dominant cost flagged for
# this path. (A registry-wide index/pagination for list_agents is deferred: the
# API server forks per request, so an in-process cache would not survive across
# requests, and an on-disk index adds a consistency burden.)
sub list_hostnames (%opts) {
    my $dir = $opts{registry_dir} // $REGISTRY_DIR;
    if (defined(my $why = unreadable_registry($dir))) { die "$why\n" }
    return [] unless -d $dir;

    opendir my $dh, $dir or croak "Cannot open registry dir '$dir': $!";
    my @names;
    while (my $f = readdir $dh) {
        next unless $f =~ /^(.+)\.json$/;
        push @names, $1;
    }
    closedir $dh;
    return [ sort @names ];
}

# --- private ---

# Normalise a lookup_by value to 'ip' or the default 'hostname'.
sub _norm_lookup_by ($v) {
    return (defined $v && $v eq 'ip') ? 'ip' : 'hostname';
}

# Validate an agent name/hostname for use as a registry key (filename
# component). Must start with an alphanumeric and contain only letters,
# digits, dot, hyphen, underscore - which excludes '/' and a leading '.', so
# it cannot escape the registry directory. Public so the pairing path can
# reject a hostile agent-supplied hostname before it becomes a filename.
sub valid_agent_name ($name) {
    return defined $name && $name =~ /^[A-Za-z0-9][A-Za-z0-9._-]*\z/;
}

# True when $v can be an agent certificate CN to record (T-109): a printable
# string of 1-255 characters. Wider than valid_agent_name, since a CN recorded
# from a certificate already in use (an older name such as 'host..') must be
# accepted as it is.
sub valid_agent_cn ($v) {
    return defined $v && !ref $v && $v =~ /\A[\x21-\x7e](?:[\x20-\x7e]{0,253}[\x21-\x7e])?\z/ ? 1 : 0;
}

# True when $v is a usable per-agent read timeout: a positive whole number of
# seconds (a JSON number or a numeric string). Records are read as written, so
# this also judges a value found on disk.
sub valid_read_timeout ($v) {
    return defined $v && !ref $v && $v =~ /^[1-9][0-9]{0,8}\z/ ? 1 : 0;
}

# Normalise a port to an integer in 1..65535, or the default 7443.
sub _norm_port ($v) {
    return (defined $v && $v =~ /^\d+$/ && $v >= 1 && $v <= 65535)
        ? int($v) : $DEFAULT_PORT;
}

# Connect address from a record, honouring lookup_by (see resolve_target).
sub _record_address ($record, $fallback) {
    if (_norm_lookup_by($record->{lookup_by}) eq 'ip'
        && defined $record->{ip} && length $record->{ip}) {
        return $record->{ip};
    }
    return $record->{hostname} // $fallback;
}



sub _now_iso8601_utc () {
    require POSIX;
    return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);
}

1;
