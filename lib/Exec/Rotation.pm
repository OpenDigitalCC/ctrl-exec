package Exec::Rotation;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON        qw(encode_json decode_json);
use POSIX       qw(strftime);
use Carp        qw(croak);
use Exec::CertInfo qw();
use Exec::FileUtil qw(slurp);

use Exec::CA       qw();
use Exec::Registry qw();
use Exec::Engine   qw();
use Exec::Pairing  qw();
use Exec::Log      qw();
use Exec::DispatcherConfig qw();
use Exec::Paths ();


my $ROTATION_FILE  = "$Exec::Paths::DISPATCHER_STATE_DIR/rotation.json";
sub _default_ca_dir () { return Exec::DispatcherConfig::conf_dir() }

# --- one rotation per certificate algorithm (T-154) ---------------------------
#
# The dispatcher holds one certificate per algorithm it uses: the RSA one
# (ctrl-exec.conf 'cert'/'key') and, with ML-DSA in use, the ML-DSA one
# (Exec::CertAlg::dispatcher_pair). Each is rotated on its own by the same
# steps, trigger and thresholds, with its own state file (rotation.json,
# rotation-mldsa.json), signed by the CA of its algorithm, and its new serial
# broadcast only to the agents recorded with that algorithm: an agent trusts
# this dispatcher by the serial of the certificate of its own algorithm, and
# serial_status in its registry record tracks that rotation. The functions
# below the public ones take a "rotation config": the config itself for RSA
# (unchanged), or a copy whose cert/key are the ML-DSA pair (_ctx).

# The algorithms with a dispatcher certificate to rotate: rsa always; ml-dsa
# when it is the setting or an agent is recorded ml-dsa, and its certificate
# exists.
sub algorithms ($config) {
    my @algs = ('rsa');
    require Exec::CertAlg;
    return @algs unless defined $config->{cert} && defined $config->{key};
    my $set = eval { Exec::CertAlg::parse_setting($config->{cert_algorithm}) } // 'rsa';
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } // [];
    my $in_use = $set eq 'ml-dsa' || grep { Exec::Registry::cert_algorithm($_) eq 'ml-dsa'
        || ($_->{cert_algorithm_staged} // '') eq 'ml-dsa' } @$agents;
    my ($crt) = Exec::CertAlg::dispatcher_pair($config, 'ml-dsa');
    push @algs, 'ml-dsa' if $in_use && -f $crt;
    return @algs;
}

# The rotation config of $alg (see above).
sub _ctx ($config, $alg) {
    return $config if $alg eq 'rsa' || ($config->{_alg} // '') eq $alg;
    require Exec::CertAlg;
    my ($crt, $key) = Exec::CertAlg::dispatcher_pair($config, $alg);
    return { %$config, _alg => $alg, cert => $crt, key => $key, mldsa_cert => $crt, mldsa_key => $key,
             rotation_file => state_path($config, $alg) };
}

sub _alg ($config) { return $config->{_alg} // 'rsa' }

# The agents with a key change to $alg delivered and not yet adopted (T-164).
# Each pins the serial the change delivered; a rotation of $alg now would
# replace that serial before the agent adopts it, and the agent, outside the
# rotation's broadcast (it is still recorded with the other algorithm), would
# refuse this dispatcher from its adoption on.
sub staged_agents ($config, $alg = undef) {
    require Exec::Registry;
    $alg //= _alg($config);
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } // [];
    return [ sort map { $_->{hostname} } grep {
        ($_->{cert_algorithm_staged} // '') eq $alg && Exec::Registry::cert_algorithm($_) ne $alg
    } @$agents ];
}

# Why a new rotation of this config's certificate waits (T-164), or undef: the
# certificate was made in this run, or agents have a key change to its
# algorithm staged. An interrupted rotation is finished regardless.
sub _deferral ($config) {
    my $state = load_state(path => $config->{rotation_file});
    return if $state && $state->{staged} && _staged_usable($config, $state);
    my $staged = staged_agents($config);
    return { reason => 'key-change-staged', agents => $staged } if @$staged;
    require Exec::CertAlg;
    if (_alg($config) ne 'rsa' && Exec::CertAlg::created_this_run($config->{cert})) {
        return { reason => 'created-this-run', agents => [] };
    }
    return;
}

# The text maintain and rotate-cert print for a deferral.
sub deferral_text ($alg, $d) {
    my $what = ($alg eq 'rsa' ? 'RSA' : 'ML-DSA') . ' certificate rotation deferred: ';
    return $what . 'the certificate was made in this run; the next run rotates it'
        if $d->{reason} eq 'created-this-run';
    return $what . "a key change to $alg is staged on " . join(', ', @{ $d->{agents} })
        . ' (not yet adopted); it rotates once they have adopted it (they restart within'
        . ' the hour; the next maintain or ced ping that reaches them records it)';
}

# Log fields naming the algorithm of a rotation other than RSA (the RSA lines
# are as they were).
sub _alg_log ($config) { return _alg($config) eq 'rsa' ? () : (ALGORITHM => _alg($config)) }

# The state file of $alg's rotation: rotation.json, rotation-mldsa.json.
sub state_path ($config, $alg = 'rsa') {
    my $rsa = $config->{rotation_file} // $ROTATION_FILE;
    return $rsa if $alg eq 'rsa';
    require Exec::CertAlg;
    return Exec::CertAlg::mldsa_path($rsa);
}

# The agents a rotation concerns: those recorded with its algorithm. An agent
# on ML-DSA is never marked pending, sent a new serial, expired as stale or
# retired by the RSA rotation, nor an RSA agent by the ML-DSA one.
sub _alg_agents ($config) {
    require Exec::Registry;
    my $alg = _alg($config);
    return [ grep { (Exec::Registry::cert_algorithm($_) eq 'ml-dsa' ? 'ml-dsa' : 'rsa') eq $alg }
        @{ Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } ];
}

# Default configuration values - overridden by ctrl-exec.conf
my $DEFAULT_RENEWAL_DAYS    = 90;    # renew when this many days remain
my $DEFAULT_OVERLAP_DAYS    = 30;    # keep old serial trusted this long after rotation
my $DEFAULT_CHECK_INTERVAL  = 14400; # seconds between internal expiry checks (4 hours)


# Check whether the dispatcher cert needs renewal and rotate if so.
# Called on startup and periodically by the internal check loop.
#
# Required opts:
#   config => \%config
#
# Returns:
#   { rotated => 0 }                         - no action needed
#   { rotated => 1, serial => $hex, ... }    - rotation performed
#   { rotated => 0, error => $str }          - check failed non-fatally
#
# With ML-DSA in use (algorithms) its certificate is checked too, and its
# outcome returned under 'mldsa' (the same keys).
sub check_and_rotate (%opts) {
    my $config = $opts{config} or croak "config required";
    my $r = _check_and_rotate($config);
    for my $alg (grep { $_ ne 'rsa' } algorithms($config)) {
        $r->{mldsa} = _check_and_rotate(_ctx($config, $alg));
    }
    return $r;
}

sub _check_and_rotate ($config) {
    my $renewal_days = $config->{cert_renewal_days} // $DEFAULT_RENEWAL_DAYS;
    my $ca_dir       = $config->{ca_dir}            // _default_ca_dir();
    # The cert this dispatcher serves with (ctrl-exec.conf 'cert') is the single
    # source of truth - never a hardcoded name.
    my $disp_crt     = $config->{cert}
        or return { rotated => 0, error => "no 'cert' configured" };

    unless (-f $disp_crt) {
        return { rotated => 0, error => "dispatcher cert not found at $disp_crt" };
    }

    my $days_left = _cert_days_remaining($disp_crt);
    unless (defined $days_left) {
        return { rotated => 0, error => "cannot read cert expiry from $disp_crt" };
    }

    Exec::Log::log_action('INFO', {
        ACTION    => 'cert-check',
        DAYS_LEFT => $days_left,
        THRESHOLD => $renewal_days,
        _alg_log($config),
    });

    if ($days_left > $renewal_days) {
        return { rotated => 0, days_left => $days_left };
    }

    if (my $d = _deferral($config)) {
        Exec::Log::log_action('NOTICE', {
            ACTION    => 'rotate-deferred',
            ALGORITHM => _alg($config),
            REASON    => $d->{reason},
            AGENTS    => join(',', @{ $d->{agents} }),
            DAYS_LEFT => $days_left,
        });
        return { rotated => 0, days_left => $days_left, deferred => $d };
    }

    # Within renewal window - rotate
    Exec::Log::log_action('INFO', {
        ACTION    => 'cert-renewal-start',
        DAYS_LEFT => $days_left,
        _alg_log($config),
    });

    return _do_rotation(config => $config);
}

# Perform rotation unconditionally - called by 'ctrl-exec-dispatcher rotate-cert'
# and by check_and_rotate when the threshold is reached.
#
# Required opts:
#   config => \%config
# Optional: algorithm => 'ml-dsa' rotates the ML-DSA dispatcher certificate.
# Optional: force => 1 rotates even while agents have a key change to the
# algorithm staged (T-164); their staged changes are delivered again by the
# caller (Exec::Engine::redeliver_key_changes), or by the next maintain.
# Without it such a rotation is refused: { rotated => 0, refused => 1,
# agents => [...], error => $text }.
sub rotate (%opts) {
    my $config = $opts{config} or croak "config required";
    my $ctx = _ctx($config, $opts{algorithm} // 'rsa');
    unless ($opts{force}) {
        my $d = _deferral($ctx);
        if ($d && $d->{reason} eq 'key-change-staged') {
            my $alg = _alg($ctx);
            return { rotated => 0, refused => 1, agents => $d->{agents},
                error => "a key change to $alg is staged on " . join(', ', @{ $d->{agents} })
                    . ' and not yet adopted: they pin the serial of the current certificate,'
                    . ' and a rotation now would leave them refusing this dispatcher. Wait until'
                    . ' they have adopted it (maintain says so), or run rotate-cert'
                    . ($alg eq 'rsa' ? '' : " --algorithm $alg")
                    . ' --force, which delivers their key change again with the new serial' };
        }
    }
    return _do_rotation(config => $ctx);
}

# Return the current rotation state, or undef if no rotation has occurred.
sub load_state (%opts) {
    my $path = $opts{path} // $ROTATION_FILE;
    return unless -f $path;
    my $data = eval { decode_json(slurp($path)) };
    if ($@) {
        Exec::Log::log_action('ERR', {
            ACTION => 'rotation-state-corrupt',
            PATH   => $path,
            ERROR  => $@,
            REASON => 'JSON parse failed - rotation state unreadable',
        });
        return;
    }
    return $data;
}

# What `serial-status` shows (T-165; moved from the CLI, T-033). Each agent is
# listed under the rotation of its own recorded algorithm: an agent on RSA with
# the RSA rotation's state, one on ML-DSA with the ML-DSA one's. Returns
#   agents      every registered agent
#   state       { rsa => $state|undef, 'ml-dsa' => $state|undef }
#   on          { $alg => [agents recorded with it] }
#   algorithms  the rotations to show: rsa always; ml-dsa when it has a
#               rotation on record or an agent
# Dies when the registry cannot be read (T-118).
sub serial_status () {
    my $agents = Exec::Registry::list_agents();
    my %state  = (rsa => scalar load_state(),
                  'ml-dsa' => scalar load_state(path => state_path({}, 'ml-dsa')));
    my %on;
    push @{ $on{ Exec::Registry::cert_algorithm($_) } }, $_ for @$agents;
    my @algs = ('rsa', grep { $state{$_} || $on{$_} } 'ml-dsa');
    return { agents => $agents, state => \%state, on => \%on, algorithms => \@algs };
}

# Mark any pending agents whose overlap window has expired as stale.
# Called on startup and after each broadcast attempt.
# Returns the number of agents marked stale (undef/empty when nothing is due).
sub expire_stale_agents (%opts) {
    my $config = $opts{config} or croak "config required";
    my ($n, $any);
    for my $alg (algorithms($config)) {
        my $c = _expire_stale_agents(_ctx($config, $alg));
        ($n, $any) = (($n // 0) + $c, 1) if defined $c;
    }
    return $any ? $n : undef;
}

sub _expire_stale_agents ($config) {
    my $state = load_state(path => $config->{rotation_file});
    return unless $state && $state->{overlap_expires};

    my $now     = time();
    my $expires = _parse_iso8601($state->{overlap_expires});
    return unless defined $expires && $now > $expires;

    my $agents = _alg_agents($config);
    my @stale = grep { ($_->{serial_status} // '') eq 'pending' } @$agents;
    Exec::Registry::update_serials_bulk(
        [ map { { hostname => $_->{hostname}, status => 'stale' } } @stale ],
        registry_dir => $config->{registry_dir},
    );
    for my $agent (@stale) {
        Exec::Log::log_action('WARNING', {
            ACTION   => 'serial-stale',
            AGENT    => $agent->{hostname},
            REASON   => 'overlap window expired without confirmation',
            _alg_log($config),
        });
    }
    # A pair kept only for agents now stale goes (T-165).
    prune_kept_pairs($config);
    return scalar @stale;
}

# Broadcast the current dispatcher serial to all pending agents, then finish a
# staged rotation (install the new certificate) if one is waiting.
# Calls each agent's built-in /rotate-serial control-plane op (Engine::rotate_all)
# to ADD the new serial. Updates registry on success. Reports results.
#
# The broadcast is authenticated with the certificate each agent already
# trusts: the one whose serial it pins, kept as '<cert>.<serial>' /
# '<key>.<serial>' until no agent pins it (T-165; see "kept pairs" below),
# never the new one, whose serial no pending agent trusts yet. An agent
# accepts a serial only from a caller whose own serial it already trusts
# (Exec::Agent::Server::handle_rotate_serial); this side meets
# that check, it does not get around it. Each agent is contacted at its
# registered address and port (Exec::Registry::resolve_target).
#
# Required opts:
#   config => \%config
#
# Returns arrayref of { hostname, status => 'ok'|'failed', error? }
#
# Every algorithm in use (algorithms) is broadcast in turn; the reports are
# joined.
sub broadcast_serial (%opts) {
    my $config = $opts{config} or croak "config required";
    return [ map { @{ _broadcast_serial(_ctx($config, $_)) } } algorithms($config) ];
}

sub _broadcast_serial ($config) {
    _migrate_prev($config);
    my $state = load_state(path => $config->{rotation_file});
    unless ($state && $state->{current_serial}) {
        return [];
    }

    if ($state->{staged} && !_staged_usable($config, $state)) {
        # The staged certificate is gone and was never installed: its serial
        # can never be presented, so it is not broadcast. rotate-cert (or the
        # automatic rotation near expiry) starts a new rotation.
        Exec::Log::log_action('ERR', {
            ACTION => 'cert-switch-fail',
            SERIAL => $state->{current_serial},
            ERROR  => "staged certificate $config->{cert}.next is missing or not the"
                    . " staged serial - run 'ctrl-exec-dispatcher rotate-cert'",
            _alg_log($config),
        });
        return [];
    }

    my $report = _broadcast($config, $state);

    # Install the new certificate once the round has run. Agents that confirmed
    # trust both serials now; the rest stay 'pending' and are retried with the
    # previous certificate until the overlap window closes.
    _switch($config, $state) if $state->{staged};

    # The agents that took the serial no longer pin the pairs kept for them.
    prune_kept_pairs($config);

    return $report;
}

sub _broadcast ($config, $state) {
    my $serial  = $state->{current_serial};
    # The agent maps the broadcast serial to this dispatcher's stable identity,
    # so a rotated serial lands under the same identity it was paired with -
    # trust and attribution carry over without re-pairing.
    my $dispatcher_id = Exec::Pairing::resolve_dispatcher_id($config);
    my $agents  = _alg_agents($config);
    my @pending = grep {
        my $s = $_->{serial_status} // 'unknown';
        $s eq 'pending' || $s eq 'unknown'
    } @$agents;

    return [] unless @pending;

    # Each agent is reached with the pair whose serial it pins (T-165): the
    # served one, or one kept for it; an agent whose pinned serial is not
    # recorded, or has no pair, with the previous pair as before 0.14.30.
    my (%by_cert, %creds_of);
    for my $a (@pending) {
        my @pair  = pair_for_agent($config, $a, $state);
        my $creds = @pair ? _creds($config, @pair) : $config;
        $creds_of{ $creds->{cert} } //= $creds;
        push @{ $by_cert{ $creds->{cert} } }, $a->{hostname};
    }

    # Tell each pending agent to ADD the new serial via the built-in
    # /rotate-serial control-plane operation (no script, works with or without
    # the executor). The agent maps it to THIS dispatcher's identity, derived
    # from our authenticated serial - we do not send the id.
    # retire_previous_serial removes the old one after the overlap window.
    my @results;
    for my $crt (sort keys %by_cert) {
        my $creds     = $creds_of{$crt};
        my @hostnames = @{ $by_cert{$crt} };
        Exec::Log::log_action('INFO', {
            ACTION     => 'serial-broadcast',
            HOSTS      => join(',', @hostnames),
            SERIAL     => $serial,
            DISPATCHER => $dispatcher_id,
            CERT       => $creds->{cert},
            _alg_log($config),
        });
        my $results = eval {
            Exec::Engine::rotate_all(
                hosts  => _targets($config, \@hostnames),
                serial => $serial,
                action => 'add',
                config => $creds,
            );
        };
        if ($@) {
            Exec::Log::log_action('ERR', {
                ACTION => 'serial-broadcast-error',
                ERROR  => $@,
            });
            next;
        }

        # An agent whose recorded pin is out of date (it took a serial the
        # registry did not record) may trust the served certificate: it is
        # sent the serial with that one (T-164 audit, T-165).
        if ($creds != $config) {
            my @retry = map { $_->{host} } grep {
                ($_->{exit} // -1) != 0 && ($_->{error} // '') =~ /serial mismatch/
            } @$results;
            if (@retry) {
                my $again = eval {
                    Exec::Engine::rotate_all(hosts => _targets($config, \@retry), serial => $serial,
                        action => 'add', config => $config);
                } // [];
                my %again = map { $_->{host} => $_ } @$again;
                $results = [ map { $again{ $_->{host} } // $_ } @$results ];
            }
        }
        push @results, @$results;
    }
    my $results = \@results;

    my @report;
    my @confirmed;
    my $confirmed_at = _now_iso8601();
    for my $r (@$results) {
        my $host = $r->{host};
        if (($r->{exit} // -1) == 0) {
            push @confirmed, {
                hostname         => $host,
                status           => 'current',
                serial           => $serial,
                serial_confirmed => $confirmed_at,
            };
            push @report, { hostname => $host, status => 'ok' };
            Exec::Log::log_action('INFO', {
                ACTION => 'serial-confirmed',
                AGENT  => $host,
            });
        }
        else {
            my $err = $r->{error} // "exit ${\($r->{exit} // -1)}";
            push @report, { hostname => $host, status => 'failed', error => $err };
            Exec::Log::log_action('WARNING', {
                ACTION => 'serial-broadcast-fail',
                AGENT  => $host,
                ERROR  => $err,
            });
        }
    }

    # Persist every confirmation under one registry lock.
    Exec::Registry::update_serials_bulk(
        \@confirmed, registry_dir => $config->{registry_dir});

    return \@report;
}

# Retire the previous (pre-rotation) dispatcher serial once the overlap window
# has elapsed - the "remove" half of add-then-remove rotation. Removes the old
# serial from the trusted-dispatcher map of every agent that has adopted the new
# one (serial_status 'current'), so the retired cert is no longer trusted. Agents
# still 'pending' never received the new serial and keep the old one untouched.
# Idempotent: clears previous_serial from the rotation state after one attempt so
# it does not repeat. No-op until a rotation's overlap window has passed.
# Returns the number of agents the old serial was removed from (undef/empty
# when nothing was due).
#
# Required opts:
#   config => \%config
sub retire_previous_serial (%opts) {
    my $config = $opts{config} or croak "config required";
    my ($n, $any);
    for my $alg (algorithms($config)) {
        my $c = _retire_previous_serial(_ctx($config, $alg));
        ($n, $any) = (($n // 0) + $c, 1) if defined $c;
    }
    return $any ? $n : undef;
}

sub _retire_previous_serial ($config) {
    _migrate_prev($config);
    my $state = load_state(path => $config->{rotation_file});
    return unless $state
              && defined $state->{previous_serial}
              && length $state->{previous_serial};

    # A staged rotation has not installed its new certificate: the dispatcher
    # still presents the previous serial, and removing it would cut every agent
    # off. The switch (broadcast_serial) comes first.
    return if $state->{staged};

    my $expires = _parse_iso8601($state->{overlap_expires} // '');
    return unless defined $expires && time() > $expires;

    my $old = $state->{previous_serial};

    # A serial replaced by a rotation made inside the last one's overlap window
    # (see _stage) goes with it.
    my @old = ($old, grep { defined && length } @{ $state->{superseded_serials} // [] });

    # Never retire the serial this dispatcher presents (a state file that does
    # not match the served certificate, e.g. restored from a backup).
    my $served = ($config->{cert} && _read_cert_serial($config->{cert})) // '';
    if (grep { $_ eq $served } @old) {
        Exec::Log::log_action('ERR', {
            ACTION => 'serial-retire-error',
            SERIAL => $served,
            ERROR  => "the served certificate $config->{cert} still has the serial to retire",
        });
        return;
    }

    # A key change delivered with a serial to retire and not yet adopted
    # (T-164: only after rotate-cert --force, which re-delivers it): the agent
    # will pin that serial, and the kept pair is what reaches it then.
    my %old = map { lc($_) => 1 } @old;
    my $all = eval { Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } // [];
    my @holding = grep {
        ($_->{cert_algorithm_staged} // '') eq _alg($config)
        && $old{ lc($_->{key_change_serial} // '') }
    } @$all;
    if (@holding) {
        Exec::Log::log_action('NOTICE', {
            ACTION => 'serial-retire-deferred', _alg_log($config),
            AGENTS => join(',', sort map { $_->{hostname} } @holding),
            REASON => 'a staged key change pins the serial to retire',
        });
        return;
    }

    my $agents  = _alg_agents($config);
    my @current = grep { ($_->{serial_status} // '') eq 'current' } @$agents;

    if (@current) {
        my @hostnames = map { $_->{hostname} } @current;
        for my $serial (@old) {
            Exec::Log::log_action('INFO', {
                ACTION => 'serial-retire',
                HOSTS  => join(',', @hostnames),
                SERIAL => $serial,
            });
            eval {
                Exec::Engine::rotate_all(
                    hosts  => _targets($config, \@hostnames),
                    serial => $serial,
                    action => 'remove',
                    config => $config,
                );
            };
            Exec::Log::log_action('WARNING', { ACTION => 'serial-retire-error', ERROR => $@ })
                if $@;
        }
    }

    # Mark the previous serial retired (drop it, stamp when) so this runs once.
    # Preserve the rest of the rotation state.
    my %retired = %$state;
    delete $retired{previous_serial};
    delete $retired{superseded_serials};
    $retired{previous_retired} = _now_iso8601();
    _write_atomic($config->{rotation_file} // $ROTATION_FILE, encode_json(\%retired));

    # The kept pairs served only to broadcast to agents that still trusted
    # nothing newer; each goes once no agent pins it (T-165).
    prune_kept_pairs($config);

    return scalar @current;
}

# Run the internal renewal check loop. Blocks indefinitely.
# Called from the ctrl-exec serve loop in a separate process or thread.
# In practice called via a forked child in bin/ctrl-exec-dispatcher.
#
# Required opts:
#   config => \%config
sub run_check_loop (%opts) {
    my $config   = $opts{config} or croak "config required";
    my $interval = $config->{cert_check_interval} // $DEFAULT_CHECK_INTERVAL;

    while (1) {
        sleep $interval;
        # A certificate made at this process's start is held back from the
        # rotation of that run only (T-164), not for the life of the listener.
        %Exec::CertAlg::CREATED = ();

        eval { expire_stale_agents(config => $config) };
        Exec::Log::log_action('WARNING', { ACTION => 'expire-stale-error', ERROR => $@ })
            if $@;

        # Remove the previous serial from agents that adopted the new one, once
        # the overlap window has passed (add-then-remove rotation).
        eval { retire_previous_serial(config => $config) };
        Exec::Log::log_action('WARNING', { ACTION => 'serial-retire-loop-error', ERROR => $@ })
            if $@;

        _check_once(_ctx($config, $_)) for algorithms($config);
    }
}

# One pass of the check loop for one algorithm's certificate.
sub _check_once ($config) {
    {
        my $result = eval { _check_and_rotate($config) };
        if ($@) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'cert-check-error',
                ERROR  => $@,
                _alg_log($config),
            });
            return;
        }

        if ($result->{rotated}) {
            # The rotation broadcast the new serial and installed the new
            # certificate itself (_do_rotation).
        }
        elsif ($result->{error}) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'cert-check-warn',
                ERROR  => $result->{error},
                _alg_log($config),
            });
        }
        else {
            # No rotation needed - retry any pending agents on each check, and
            # finish a staged rotation that was interrupted.
            my $agents   = _alg_agents($config);
            my @pending  = grep { ($_->{serial_status} // '') eq 'pending' } @$agents;
            my $state    = load_state(path => $config->{rotation_file});
            if (@pending || ($state && $state->{staged})) {
                eval { _broadcast_serial($config) };
                Exec::Log::log_action('WARNING', { ACTION => 'broadcast-retry-error', ERROR => $@ })
                    if $@;
            }
        }
    }
    return;
}

# --- private ---

# A rotation runs in three steps, so that the broadcast is authenticated with a
# certificate the agents already trust:
#
#   1. stage   - the new key and certificate are written to '<key>.next' and
#                '<cert>.next'; the served pair is copied to '<key>.<serial>'
#                and '<cert>.<serial>' (a kept pair, T-165); rotation.json
#                records both serials with staged => 1; every agent is marked
#                'pending'. Nothing served has changed yet.
#   2. broadcast - each pending agent is told to ADD the new serial, over mTLS
#                with the pair whose serial it pins (broadcast_serial).
#   3. switch  - '<key>.next' and '<cert>.next' are renamed over the served
#                pair, and staged is dropped from rotation.json.
#
# A crash at any point leaves a state the next run finishes: before the state
# file says staged, nothing served changed and a new rotation starts afresh;
# after it, broadcast_serial (run by maintain, the check loop and the pairing
# listener's startup) or rotate-cert broadcasts again (adding a serial an agent
# already has is a no-op) and renames whichever '.next' file is still there.
# Agents that missed the broadcast are retried, each with the kept pair whose
# serial it pins, until they take the new serial or the overlap window closes
# (stale); retire_previous_serial then removes the old serial from the agents
# that confirmed. A kept pair is deleted once no agent pins it.
sub _do_rotation (%opts) {
    my $config = $opts{config};
    $config->{cert} or return { rotated => 0, error => "no 'cert' configured" };
    $config->{key}  or return { rotated => 0, error => "no 'key' configured" };

    # An interrupted rotation is finished, not replaced: its new serial may
    # already be in some agents' maps.
    my $state = load_state(path => $config->{rotation_file});
    my $resumed = 0;
    if ($state && $state->{staged} && _staged_usable($config, $state)) {
        $resumed = 1;
        Exec::Log::log_action('INFO', {
            ACTION     => 'cert-rotation-resume',
            NEW_SERIAL => $state->{current_serial},
            _alg_log($config),
        });
    }
    else {
        my $staged = _stage($config);
        return $staged if $staged->{error};
        $state = load_state(path => $config->{rotation_file});
    }

    my $pending = grep {
        my $s = $_->{serial_status} // 'unknown';
        $s eq 'pending' || $s eq 'unknown'
    } @{ _alg_agents($config) };

    my $report = _broadcast_serial($config);

    my $after = load_state(path => $config->{rotation_file}) // {};
    if ($after->{staged}) {
        return { rotated => 0, error => "the new certificate (serial $state->{current_serial})"
            . " is staged but not installed - see the ctrl-exec log (ACTION=cert-switch-fail);"
            . " the next maintenance run retries" };
    }

    return {
        rotated          => 1,
        resumed          => $resumed,
        serial           => $state->{current_serial},
        old_serial       => $state->{previous_serial} // '',
        overlap_expires  => $state->{overlap_expires},
        agents_pending   => $pending,   # the agents the broadcast was sent to
        broadcast        => $report,
    };
}

# Step 1 of a rotation (see above). Returns { staged => 1 } or { error => ... }.
sub _stage ($config) {
    _migrate_prev($config);
    my $ca_dir       = $config->{ca_dir}            // _default_ca_dir();
    my $cert_days    = Exec::CA::cert_days($config);
    my $overlap_days = $config->{cert_overlap_days} // $DEFAULT_OVERLAP_DAYS;
    # Re-key the cert this dispatcher actually serves with (ctrl-exec.conf
    # 'cert'/'key'), so the new serial is the one agents will see on connect.
    my ($disp_crt, $disp_key) = @$config{qw(cert key)};
    my %p = _paths($config);

    my $old_serial = -f $disp_crt ? (_read_cert_serial($disp_crt) // '') : '';

    unlink $p{next_crt}, $p{next_key};
    my $new_serial = eval {
        Exec::CA::generate_dispatcher_cert(
            ca_dir    => $ca_dir,
            cert      => $p{next_crt},
            key       => $p{next_key},
            days      => $cert_days,
            force     => 1,
            key_owner => $config->{service_user} // 'ctrl-exec',
            algorithm => _alg($config),   # signed by the CA of its algorithm (T-154)
        );
        _read_cert_serial($p{next_crt})
            // die "cannot read the new certificate's serial from $p{next_crt}\n";
    };
    unless (defined $new_serial) {
        my $err = $@ || 'unknown error';
        unlink $p{next_crt}, $p{next_key};
        Exec::Log::log_action('ERR', {
            ACTION => 'cert-rotation-fail',
            ERROR  => $err,
            _alg_log($config),
        });
        return { error => "cert generation failed: $err" };
    }

    # Keep the served pair under its serial (T-165): every agent that misses
    # this rotation pins it, and the broadcast reaches each such agent with it
    # until the agent takes the new serial or goes stale (prune_kept_pairs).
    # When the last rotation is still in its overlap window with agents that
    # have not taken its serial, its previous serial stays the one retired at
    # the end of the overlap, and the serial being replaced is retired with it.
    my $prev_serial = $old_serial;
    my @superseded;
    if (my $last = _prev_still_needed($config)) {
        $prev_serial = $last->{previous_serial};
        @superseded  = (@{ $last->{superseded_serials} // [] }, $old_serial);
    }
    if (length $old_serial && -f $disp_key) {
        my ($kc, $kk) = kept_pair_paths($config, $old_serial);
        my $ok = (-f $kc && -f $kk) || eval {
            _copy_keeping_mode($disp_key, $kk);
            _copy_keeping_mode($disp_crt, $kc);
            1;
        };
        unless ($ok) {
            my $err = $@;
            unlink $p{next_crt}, $p{next_key};
            Exec::Log::log_action('ERR', { ACTION => 'cert-rotation-fail', ERROR => $err });
            return { error => "cannot keep the current certificate for the broadcast: $err" };
        }
    }

    my $now          = _now_iso8601();
    my $overlap_exp  = strftime('%Y-%m-%dT%H:%M:%SZ',
                          gmtime(time() + $overlap_days * 86400));

    # From here on the rotation is recorded: a crash is finished by the next
    # broadcast_serial (see above).
    _write_atomic($config->{rotation_file} // $ROTATION_FILE, encode_json({
        current_serial   => $new_serial,
        previous_serial  => $prev_serial,
        (@superseded ? (superseded_serials => \@superseded) : ()),
        rotated_at       => $now,
        overlap_expires  => $overlap_exp,
        overlap_days     => $overlap_days,
        staged           => 1,
    }));

    # Mark all agents as pending - they need to receive the new serial.
    # Rotation is seamless (no re-pair) via add-then-remove against the agent's
    # trusted-dispatcher map: broadcast_serial ADDS the new serial to each agent
    # (mapped to this dispatcher's stable identity) while the old serial stays
    # trusted through the overlap window. retire_previous_serial REMOVES the old
    # serial from confirmed agents once the overlap window passes. The overlap
    # window therefore bounds how long both serials are trusted, and how long
    # the dispatcher keeps retrying (with the previous certificate) before
    # declaring an agent (one offline throughout) stale; a stale agent missed
    # the rotation and must be re-paired. All endpoints (/run, /ping, /result,
    # /capabilities) gate on the map, so a confirmed agent never sees a gap.
    my $agents = _alg_agents($config);
    # One lock acquisition for the whole fleet, not one per agent.
    Exec::Registry::update_serials_bulk(
        [ map { {
            hostname         => $_->{hostname},
            status           => 'pending',
            serial_broadcast => $now,
        } } @$agents ],
        registry_dir => $config->{registry_dir},
    );

    Exec::Log::log_action('INFO', {
        ACTION          => 'cert-rotated',
        OLD_SERIAL      => $old_serial,
        NEW_SERIAL      => $new_serial,
        (@superseded ? (KEPT_PREVIOUS => $prev_serial) : ()),
        OVERLAP_EXPIRES => $overlap_exp,
        AGENTS          => scalar @$agents,
        _alg_log($config),
    });
    return { staged => 1 };
}

# Step 3 of a rotation: install the staged pair. Each rename is atomic and
# renames only what is still there, so running it again after a crash between
# the two finishes the job. Returns 1 when the served certificate has the new
# serial and the state says so; logs and returns 0 otherwise.
sub _switch ($config, $state) {
    my %p = _paths($config);
    my $ok = eval {
        _install($p{next_key}, $config->{key})  if -e $p{next_key};
        _install($p{next_crt}, $config->{cert}) if -e $p{next_crt};
        my $live = _read_cert_serial($config->{cert}) // '';
        die "the served certificate $config->{cert} has serial '$live', not the staged"
          . " $state->{current_serial}\n" unless $live eq $state->{current_serial};
        my %switched = %$state;
        delete $switched{staged};
        $switched{switched_at} = _now_iso8601();
        _write_atomic($config->{rotation_file} // $ROTATION_FILE, encode_json(\%switched));
        1;
    };
    unless ($ok) {
        my $err = $@ || 'unknown error'; chomp $err;
        Exec::Log::log_action('ERR', {
            ACTION => 'cert-switch-fail',
            SERIAL => $state->{current_serial},
            ERROR  => $err,
            _alg_log($config),
        });
        return 0;
    }
    # Long-running processes pick the new pair up without a restart: every
    # outbound mTLS connection (Engine::_build_ua) loads the files named in
    # ctrl-exec.conf when it is made.
    Exec::Log::log_action('INFO', {
        ACTION     => 'cert-switch',
        NEW_SERIAL => $state->{current_serial},
        CERT       => $config->{cert},
        _alg_log($config),
    });
    return 1;
}

# The staged rotation in $state can still be finished: its new certificate is
# either waiting at '<cert>.next' or already served.
sub _staged_usable ($config, $state) {
    return 0 unless defined $config->{cert} && defined $config->{key};
    my %p = _paths($config);
    my $want = $state->{current_serial} // return 0;
    for my $c ($p{next_crt}, $config->{cert}) {
        return 1 if -f $c && (_read_cert_serial($c) // '') eq $want;
    }
    return 0;
}

# The state of the last rotation when its kept previous pair is still needed:
# its overlap window is open, some agent is still 'pending', and the kept
# certificate is the previous serial's. Else undef.
sub _prev_still_needed ($config) {
    my $state = load_state(path => $config->{rotation_file}) or return;
    return if $state->{staged};
    my $prev = $state->{previous_serial} // '';
    return unless length $prev;
    my $expires = _parse_iso8601($state->{overlap_expires} // '');
    return unless defined $expires && time() <= $expires;
    my $agents = _alg_agents($config);
    return unless grep { ($_->{serial_status} // '') eq 'pending' } @$agents;
    return unless kept_pair($config, $prev);
    return $state;
}

# A config that authenticates with the pair ($crt, $key) of this rotation's
# algorithm: the config itself for the served pair.
sub _creds ($config, $crt, $key) {
    return $config if $crt eq $config->{cert};
    return { %$config, cert => $crt, key => $key,
             # the ML-DSA rotation: Engine picks this pair for ML-DSA agents
             (_alg($config) eq 'rsa' ? () : (mldsa_cert => $crt, mldsa_key => $key)) };
}

sub _paths ($config) {
    my ($crt, $key) = @$config{qw(cert key)};
    return (next_crt => "$crt.next", next_key => "$key.next");
}

# --- kept pairs (T-165) --------------------------------------------------------
#
# A rotation keeps the pair it replaces beside the served one, named by its
# serial (lower-case hex): '<cert>.<serial>' and '<key>.<serial>' (for ML-DSA
# '<mldsa cert>.<serial>', e.g. dispatcher-mldsa.crt.<serial>), with the
# served pair's mode and owner. An agent that misses a rotation pins the serial
# it last took (registry dispatcher_serial, or for a staged key change
# key_change_serial); the broadcast reaches it with the pair of that serial.
# A kept pair is deleted once no registered agent pins it: every agent that
# did has taken the current serial, gone stale (the overlap rule) or been
# removed. So at most one pair is kept per distinct serial pinned by an agent
# still pending, plus the previous one (below). 0.14.29 and earlier kept one
# pair, '<cert>.prev' / '<key>.prev'; it is renamed to its serial's name the
# first time a rotation step runs (_migrate_prev).

# The kept pair paths of $serial.
sub kept_pair_paths ($config, $serial) {
    my $s = lc $serial;
    return ("$config->{cert}.$s", "$config->{key}.$s");
}

# Every kept pair of this rotation: [ { serial, cert, key } ] by serial.
sub kept_pairs ($config) {
    return [] unless defined $config->{cert} && defined $config->{key};
    require File::Basename;
    my ($dir, $base) = (File::Basename::dirname($config->{cert}),
                        File::Basename::basename($config->{cert}));
    opendir my $dh, $dir or return [];
    my @out;
    for my $f (sort readdir $dh) {
        next unless $f =~ /\A\Q$base\E\.([0-9a-f]+)\z/;
        my ($c, $k) = kept_pair_paths($config, $1);
        push @out, { serial => $1, cert => $c, key => $k } if -f $k;
    }
    closedir $dh;
    return \@out;
}

# The kept pair (cert, key) of $serial, or (): its files exist and the
# certificate has that serial. A '.prev' pair not yet renamed counts (an HA
# peer may still run 0.14.29).
sub kept_pair ($config, $serial) {
    return unless defined $serial && length $serial
        && defined $config->{cert} && defined $config->{key};
    my $s = lc $serial;
    for my $p ([ kept_pair_paths($config, $s) ],
               [ "$config->{cert}.prev", "$config->{key}.prev" ]) {
        return @$p if -f $p->[0] && -f $p->[1] && _cached_serial($p->[0]) eq $s;
    }
    return;
}

# The pair (cert, key) of $serial this rotation holds: a kept one, else the
# served one; () when there is none. The kept copy comes first: a rotation
# interrupted between its two renames serves the new key with the old
# certificate, and only the copy kept at staging is still a matching pair.
sub pair_for_serial ($config, $serial) {
    return unless defined $serial && length $serial && defined $config->{cert};
    my @kept = kept_pair($config, $serial);
    return @kept if @kept;
    return ($config->{cert}, $config->{key})
        if -f $config->{cert} && _cached_serial($config->{cert}) eq lc $serial;
    return;
}

# The serial (lower-case hex, '' when unreadable) of the certificate at $path,
# read once per file (device, inode, mtime): a broadcast looks up the pair of
# each pending agent, and a rotation replaces a file by renaming over it.
my %SERIAL_CACHE;
sub _cached_serial ($path) {
    my @st = stat $path or return '';
    my $id = join ':', @st[0, 1, 9];
    my $c = $SERIAL_CACHE{$path};
    return $c->{serial} if $c && $c->{id} eq $id;
    my $serial = lc(_read_cert_serial($path) // '');
    $SERIAL_CACHE{$path} = { id => $id, serial => $serial };
    return $serial;
}

# The pair that reaches agent record $a in this rotation: of the serial it
# pins (dispatcher_serial) when held; else (no serial recorded, or its pair is
# not held) the previous serial's pair when kept, as before 0.14.30; else ()
# (the served pair is all there is).
sub pair_for_agent ($config, $a, $state = undef) {
    my @p = pair_for_serial($config, $a->{dispatcher_serial});
    return @p if @p;
    $state //= load_state(path => $config->{rotation_file}) // {};
    return kept_pair($config, $state->{previous_serial});
}

# The serials pinned by registered agents, for this rotation's algorithm:
# { serial => [ names ] }. An agent of the algorithm that is pending or unknown
# pins its dispatcher_serial; one with a key change to the algorithm staged
# pins key_change_serial (T-164). The key '' holds those whose serial is not
# recorded. A current or stale agent pins nothing kept.
# A registry that cannot be read dies here: "no agent" would read as "nothing
# pinned" and let prune_kept_pairs delete what offline agents need.
sub pinned_serials ($config) {
    require Exec::Registry;
    my $alg = _alg($config);
    my $all = Exec::Registry::list_agents(registry_dir => $config->{registry_dir});
    my %pin;
    for my $a (@$all) {
        my $on = Exec::Registry::cert_algorithm($a);
        my $st = $a->{serial_status} // 'unknown';
        if ($on eq $alg && ($st eq 'pending' || $st eq 'unknown')) {
            push @{ $pin{ lc($a->{dispatcher_serial} // '') } }, $a->{hostname};
        }
        if (($a->{cert_algorithm_staged} // '') eq $alg && $on ne $alg
            && length($a->{key_change_serial} // '')) {
            push @{ $pin{ lc $a->{key_change_serial} } }, $a->{hostname};
        }
    }
    return \%pin;
}

# Delete every kept pair no registered agent pins (above). The previous
# serial's pair stays while an agent pending or unknown has no pair of its own
# (it is reached with that one, as before 0.14.30). Nothing is deleted while a
# rotation is staged (its broadcast and switch come first). Nothing is deleted
# either when the registry cannot be read. Returns the number deleted.
sub prune_kept_pairs ($config) {
    return 0 unless defined $config->{cert} && defined $config->{key};
    _migrate_prev($config);
    my $state = load_state(path => $config->{rotation_file});
    return 0 if $state && $state->{staged};
    my $pins = eval { pinned_serials($config) };
    unless ($pins) {
        Exec::Log::log_action('WARNING', {
            ACTION => 'kept-pair-prune-skipped',
            REASON => 'registry-unreadable',
            ERROR  => ($@ =~ s/\s+\z//r),
            _alg_log($config),
        });
        return 0;
    }
    my %keep = map { $_ => 1 } grep { length } keys %$pins;
    if (grep { !length $_ || !pair_for_serial($config, $_) } keys %$pins) {
        $keep{ lc($state->{previous_serial} // '') } = 1 if $state;
    }
    my $n = 0;
    for my $k (@{ kept_pairs($config) }) {
        next if $keep{ $k->{serial} };
        unlink $k->{cert}, $k->{key};
        Exec::Log::log_action('INFO', {
            ACTION => 'kept-pair-delete',
            SERIAL => $k->{serial},
            CERT   => $k->{cert},
            _alg_log($config),
        });
        $n++;
    }
    return $n;
}

# 0.14.29 and earlier kept the previous pair as '<cert>.prev' / '<key>.prev':
# rename it to its serial's name (a rename keeps its mode and owner). When a
# pair of that name exists already the '.prev' copy goes. Left as it is when
# its serial cannot be read.
sub _migrate_prev ($config) {
    return unless defined $config->{cert} && defined $config->{key};
    my ($pc, $pk) = ("$config->{cert}.prev", "$config->{key}.prev");
    return unless -f $pc && -f $pk;
    my $s = lc(_read_cert_serial($pc) // '');
    return unless length $s;
    my ($c, $k) = kept_pair_paths($config, $s);
    my $ok = (-f $c && -f $k) ? unlink($pc, $pk) == 2
           : (rename($pk, $k) && rename($pc, $c));
    Exec::Log::log_action($ok ? 'INFO' : 'WARNING', {
        ACTION => 'kept-pair-migrate',
        SERIAL => $s,
        CERT   => $c,
        ($ok ? () : (ERROR => "$!")),
        _alg_log($config),
    });
    return;
}

# Registry names to { name, target } entries: each agent's registered address
# and port, as every other dispatch path uses (a plain name would be contacted
# on 7443 by name, ignoring lookup_by and port).
sub _targets ($config, $names) {
    return [ map { {
        name   => $_,
        target => Exec::Registry::resolve_target(
            hostname => $_, registry_dir => $config->{registry_dir}),
    } } @$names ];
}

# Move $from over $to. A rename, unless $to cannot be replaced (a file bind
# mount): then its content is overwritten in place, which keeps its owner and
# mode.
sub _install ($from, $to) {
    return if rename $from, $to;
    require File::Copy;
    File::Copy::copy($from, $to) or die "cannot install $from as $to: $!\n";
    unlink $from;
}

# Copy $from to $to with $from's mode and owner (a key stays 0600 and owned by
# the service user), written to a temporary name and renamed into place.
sub _copy_keeping_mode ($from, $to) {
    require File::Copy;
    my @st  = stat $from or die "cannot stat $from: $!\n";
    my $tmp = "$to.tmp$$";
    unlink $tmp;
    my $old_umask = umask 0077;
    my $ok = File::Copy::copy($from, $tmp);
    umask $old_umask;
    $ok or do { unlink $tmp; die "cannot copy $from to $tmp: $!\n" };
    chown $st[4], $st[5], $tmp;   # best effort: only root can give a file away
    chmod $st[2] & 07777, $tmp;
    rename $tmp, $to or do { unlink $tmp; die "cannot rename $tmp to $to: $!\n" };
}

sub _read_cert_serial ($cert_path) {
    return Exec::CertInfo::serial_from_path($cert_path);
}

sub _cert_days_remaining ($cert_path) {
    my $expiry = Exec::CertInfo::expiry_epoch(
        Exec::CertInfo::expiry_from_path($cert_path));
    return unless defined $expiry;
    return int(($expiry - time()) / 86400);
}

sub _parse_iso8601 ($str) {
    return unless defined $str;
    if ($str =~ /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/) {
        require Time::Local;
        return Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1 - 1900);
    }
    return;
}

sub _now_iso8601 () {
    return strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);
}

sub _write_atomic ($path, $content) {
    return Exec::FileUtil::write_atomic($path, $content, mode => 0640);
}

1;
