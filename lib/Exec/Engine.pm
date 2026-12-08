package Exec::Engine;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON  qw(encode_json decode_json);
use Carp  qw(croak);
use IO::Select;
use Exec::CertInfo qw();
use Exec::Random   qw();
use Exec::TLS      qw();
use Exec::CertAlg  qw();

use Exec::Log qw();
use Exec::DispatcherConfig qw();


my $DEFAULT_PORT = 7443;

# T-109: trust on first use for agents registered before 0.14.11. A registry
# entry with no recorded agent_cn whose agent presents a certificate CN other
# than the entry's name has that CN recorded at the first connection (logged
# WARNING, ACTION=agent-identity RESULT=recorded-first-use) and is checked
# strictly from then on. DEPRECATED: 0.15.0 sets this to 0, and such an entry is
# then refused with the edit-agent --agent-cn instruction (_identity_verdict).
our $IDENTITY_FIRST_USE            = 1;
our $IDENTITY_FIRST_USE_REMOVED_IN = '0.15.0';

# Run a script on one or more hosts in parallel.
# Each host gets a forked child; results are collected via pipes.
#
# Required opts:
#   hosts   => \@host_strings   (may include host:port)
#   script  => $name
#   config  => \%config         (cert, key, ca, optional timeout)
#
# Optional opts:
#   args     => \@script_args   (default [])
#   reqid    => $id             (generated if absent)
#   port     => $default_port   (default 7443)
#   username => $str            (forwarded to agent for downstream use)
#   token    => $str            (forwarded to agent for downstream use)
#   async    => $bool           (submit detached; collect acceptance, not result)
#   input    => \%fields       (confidential named string fields, already
#                               validated by Exec::Input; sent unchanged to
#                               every host as the request body's 'input'; never
#                               logged or recorded)
#   caller_name => $name       (T-101: the caller the dispatcher's auth hook
#                               named, from Exec::Auth::check's result only;
#                               sent as the body's own 'caller_name' field)
#   timeout  => $sec            (T-124: the caller's run timeout, a positive
#                               whole number; sends each agent a run deadline
#                               (see run_deadline_for) even when the
#                               dispatcher's run_deadline is off)
#   watch    => $fh             (T-124: the caller's connection; when it
#                               becomes readable the caller has gone and the
#                               fan-out workers are stopped, which closes
#                               their agent connections)
#
# Returns arrayref of result hashrefs. Synchronous (default):
#   { host, addr, script, exit, stdout, stderr, reqid, rtt }
#   { host, addr, script, exit => -1, error, reqid, rtt }
# Asynchronous (async => 1) - the agent runs the script detached and the
# result is fetched later via result_all():
#   { host, addr, script, status => 'accepted', reqid, rtt }
#   { host, addr, script, status => 'busy',  error, reqid, rtt }
#   { host, addr, script, status => 'error', error, reqid, rtt }
sub dispatch_all (%opts) {
    my $hosts    = $opts{hosts}    or croak "hosts required";
    my $script   = $opts{script}   or croak "script required";
    my $config   = $opts{config}   or croak "config required";
    my $args     = $opts{args}     // [];
    my $reqid    = $opts{reqid}    // gen_reqid();
    my $port     = $opts{port}     // $DEFAULT_PORT;
    my $username = $opts{username} // '';
    my $token    = $opts{token}    // '';
    my $async    = $opts{async}    // 0;
    my $input    = $opts{input};
    my $caller_name = $opts{caller_name};

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';
    croak "args must be an arrayref"  unless ref $args  eq 'ARRAY';
    croak "input must be a hashref"   if defined $input && ref $input ne 'HASH';
    my $timeout = $opts{timeout};
    croak "timeout must be a positive whole number of seconds"
        if defined $timeout && !valid_run_timeout($timeout);

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    Exec::Log::log_action('INFO', {
        ACTION => 'dispatch',
        SCRIPT => $script,
        HOSTS  => join(',', map { $_->[0] } @entries),
        REQID  => $reqid,
        MODE   => $async ? 'async' : 'sync',
    });

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport)  = parse_host($target, $port);
        return _dispatch_one(
            name     => $name,   # registry name: its pinned CA, if any
            host     => $host,
            port     => $hport,
            script   => $script,
            args     => $args,
            reqid    => $reqid,
            config   => $config,
            username => $username,
            token    => $token,
            async    => $async,
            (defined $input ? (input => $input) : ()),
            (defined $caller_name ? (caller_name => $caller_name) : ()),
            run_deadline_for($config, $name, $timeout, $async),
        );
    }, $opts{watch});

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { script => $script, exit => -1,
                 error => 'no response from child' . _lost($f), reqid => $reqid };
        _canonicalise($result, $f->{name});
        $result->{addr} = _connect_addr($f->{target}, $port);
        push @results, $result;
    }

    return \@results;
}

# Fetch the result of an async dispatch from one or more hosts in parallel.
# Each host is queried with GET /result/<reqid>; the reqid is the one returned
# by an async dispatch_all(). Used by the dispatcher to poll a still-pending
# async run and aggregate per-host state.
#
# Required opts:
#   hosts   => \@host_strings   (the hosts the reqid was dispatched to)
#   config  => \%config
#   reqid   => $id              (the async request id; the agent store key)
#
# Optional opts:
#   port    => $default_port
#
# Returns arrayref of result hashrefs:
#   { host, status => 'running', reqid, rtt }
#   { host, status => 'done', exit, stdout, stderr, script, reqid, rtt }
#   { host, status => 'unknown', reqid, rtt }   (agent has no such record)
#   { host, status => 'error', error, reqid, rtt }
sub result_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $config = $opts{config} or croak "config required";
    my $reqid  = $opts{reqid}  or croak "reqid required";
    my $port   = $opts{port}   // $DEFAULT_PORT;

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport)  = parse_host($target, $port);
        return _result_one(
            name     => $name,   # registry name: its pinned CA, if any
            host   => $host,
            port   => $hport,
            reqid  => $reqid,
            config => $config,
        );
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', error => 'no response from child' . _lost($f), reqid => $reqid };
        _canonicalise($result, $f->{name});
        push @results, $result;
    }

    return \@results;
}

# Stop an async run on one or more hosts in parallel (T-125). Each host is sent
# POST /stop/<reqid>; the agent checks that this dispatcher submitted the run
# and stops its process group (SIGTERM, the run's grace, SIGKILL). Same opts as
# result_all().
#
# Returns arrayref of result hashrefs, status being one of:
#   stopped      the run was stopped (the agent's record is final)
#   stopping     asked; the agent's final record is not written yet
#   finished     the run had already ended; nothing was stopped
#   unknown      the agent has no such run for this dispatcher (never run
#                there, purged, or another dispatcher's)
#   unsupported  the agent is older than the stop endpoint
#   error        transport or other failure, with error
sub stop_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $config = $opts{config} or croak "config required";
    my $reqid  = $opts{reqid}  or croak "reqid required";
    my $port   = $opts{port}   // $DEFAULT_PORT;

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport) = parse_host($target, $port);
        return _stop_one(
            name   => $name,
            host   => $host,
            port   => $hport,
            reqid  => $reqid,
            config => $config,
        );
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', error => 'no response from child' . _lost($f), reqid => $reqid };
        _canonicalise($result, $f->{name});
        push @results, $result;
    }

    return \@results;
}

# Ping one or more hosts in parallel.
#
# Required opts:
#   hosts   => \@host_strings
#   config  => \%config
#
# Optional opts:
#   reqid   => $id
#   port    => $default_port
#
# Returns arrayref of result hashrefs:
#   { host, status => 'ok', version, expiry, rtt, reqid }
#   { host, status => 'error', error, rtt }
sub ping_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $config = $opts{config} or croak "config required";
    my $reqid  = $opts{reqid}  // gen_reqid();
    my $port   = $opts{port}   // $DEFAULT_PORT;
    # Whether to trigger cert renewal for aging certs as a side effect of pinging.
    # Renewal signs a CSR, which needs the root-owned CA key - so callers without
    # it (the unprivileged API server) pass renew => 0. The root CLI/maintenance
    # paths leave it at the default.
    my $renew  = $opts{renew}  // 1;

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport)  = parse_host($target, $port);
        return _ping_one(
            name     => $name,   # registry name: its pinned CA, if any
            host   => $host,
            port   => $hport,
            reqid  => $reqid,
            config => $config,
        );
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', error => 'no response from child' . _lost($f) };

        # Trigger cert renewal if the cert is past half-life. Renewal connects to
        # the resolved target, not the canonical name. Skip when the agent already
        # has a renewed cert staged (awaiting its next restart): its live expiry
        # still reads old, so re-renewing each run would just re-sign and re-stage
        # redundantly until the agent restarts.
        # An agent whose CA is pinned (keep-certificate pairing, T-062) holds a
        # certificate another dispatcher issued; that dispatcher renews it.
        # Renewing it here would sign with this dispatcher's CA, which the agent
        # refuses (renewal stays with the issuing CA). The expiry it reports is
        # recorded, so list-agents follows the issuing dispatcher's renewals.
        my $pinned = defined _pinned_ca($config, $f->{name});
        # Record the expiry of the certificate the agent serves (and forget a
        # staged one once nothing is staged), and flag an agent whose served
        # certificate has expired or is about to (T-152).
        _note_cert_state($result, $f->{name}, $config, $f->{target}, $port);
        # A staged key change that pins a serial this dispatcher no longer
        # presents is delivered again, so the agent replaces its staged set and
        # adopts the current serial (T-164).
        require Exec::Registry;
        my $redeliver = ($renew && !$pinned && ($result->{status} // '') eq 'ok' && $result->{staged})
            ? stale_key_change($config, scalar eval { Exec::Registry::get_agent(
                  hostname => $f->{name}, registry_dir => $config->{registry_dir}) })
            : undef;
        if (defined $redeliver) {
            my ($rhost, $rport) = parse_host($f->{target}, $port);
            Exec::Log::log_action('NOTICE', { ACTION => 'key-change-redeliver', AGENT => $f->{name},
                ALGORITHM => $redeliver, SERIAL => presented_serial($config, $redeliver),
                REASON => 'the staged key change pins a serial this dispatcher no longer presents' });
            my $ok = eval {
                _renew_one(host => $rhost, port => $rport, name => $f->{name}, config => $config,
                    reqid => gen_reqid(), algorithm => $redeliver);
                1;
            };
            if ($ok) { $result->{renewed} = 1; $result->{redelivered} = 1 }
            else {
                my $err = $@ || 'renewal failed';
                Exec::Log::log_action('ERR', { ACTION => 'renew', TARGET => "$rhost:$rport", ERROR => $err });
                ($result->{renew_error} = $err) =~ s/\s+\z//;
                _note_key_change($config, $f->{name}, $result->{renew_error});
            }
        }
        elsif ($renew && !$pinned && ($result->{status} // '') eq 'ok' && $result->{expiry}
                && !$result->{staged}) {
            require Exec::CA;
            my $cert_days = Exec::CA::cert_days($config);
            # An agent whose certificate algorithm is not cert_algorithm is due
            # now (T-154): its next renewal is the key change that moves it.
            my $target = target_algorithm($config);
            my $moving = ($result->{cert_algorithm} // Exec::CertAlg::RSA) ne $target;
            if ($moving || _renewal_due($result->{expiry}, $cert_days)) {
                my ($rhost, $rport) = parse_host($f->{target}, $port);
                my $renewed = eval {
                    # With cert_algorithm = ml-dsa an agent that cannot take an
                    # ML-DSA certificate is not renewed at all (T-154).
                    die mldsa_refusal($f->{name}, $result) . "\n"
                        if $target eq Exec::CertAlg::MLDSA && !$result->{mldsa};
                    _renew_one(
                        host   => $rhost,
                        port   => $rport,
                        name   => $f->{name},   # registry key, not the resolved address
                        config => $config,
                        reqid  => gen_reqid(),
                    );
                    1;
                };
                if ($renewed) {
                    # Additive mark for `maintain` (T-100); absent when no renewal ran.
                    $result->{renewed} = 1;
                    _note_key_change($config, $f->{name}, undef);
                }
                else {
                    my $err = $@ || 'renewal failed';
                    Exec::Log::log_action('ERR', {
                        ACTION => 'renew',
                        TARGET => "$rhost:$rport",
                        ERROR  => $err,
                    });
                    ($result->{renew_error} = $err) =~ s/\s+\z//;
                    # A key change that failed: its reason is what
                    # mldsa_blockers reports for the agent (T-154).
                    _note_key_change($config, $f->{name}, $result->{renew_error}) if $moving;
                }
            }
        }

        _canonicalise($result, $f->{name});
        push @results, $result;
    }

    return \@results;
}

# Query one or more hosts for their capabilities (allowlisted scripts) in parallel.
#
# Required opts:
#   hosts   => \@host_strings
#   config  => \%config
#
# Optional opts:
#   port    => $default_port
#
# Returns arrayref of result hashrefs:
#   { host, status => 'ok', version, scripts => [{name, path, executable},...] }
#   { host, status => 'error', error }
sub capabilities_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $config = $opts{config} or croak "config required";
    my $port   = $opts{port}   // $DEFAULT_PORT;

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport)  = parse_host($target, $port);
        return _capabilities_one(
            name     => $name,   # registry name: its pinned CA, if any
            host   => $host,
            port   => $hport,
            config => $config,
        );
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', error => 'no response from child' . _lost($f) };
        _canonicalise($result, $f->{name});
        push @results, $result;
    }

    return \@results;
}

# Ask one or more hosts what this dispatcher can do there and as whom (T-123):
# GET /audit on each, in parallel. Same options as capabilities_all.
#
# Returns arrayref of result hashrefs, one per host:
#   { host, status => 'ok', version, agent_user, executor, scripts => [...] }
#   { host, status => 'unsupported', error }  agent has no /audit (older)
#   { host, status => 'denied', error }       the agent refused (serial or hook)
#   { host, status => 'error', error }        unreachable, bad reply
# An old agent is reported as unsupported, never an error that stops the audit.
sub audit_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $config = $opts{config} or croak "config required";
    my $port   = $opts{port}   // $DEFAULT_PORT;

    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';

    my $max_hosts = $opts{max_hosts} // 500;
    croak "too many hosts (max $max_hosts)" if @$hosts > $max_hosts;

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport) = parse_host($target, $port);
        return _audit_one(name => $name, host => $host, port => $hport, config => $config);
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', error => 'no response from child' . _lost($f) };
        _canonicalise($result, $f->{name});
        push @results, $result;
    }
    return \@results;
}

sub _audit_one (%opts) {
    my ($host, $port, $config) = @opts{qw(host port config)};

    my $ua   = _build_ua($config, $opts{name}, $host, $port);
    my $resp = eval { $ua->get("https://$host:$port/audit") };

    if ($@ || !$resp || !$resp->is_success) {
        my $at = $@;
        my $code = $resp ? $resp->code : 0;
        my $id   = _identity_error($ua);
        my ($status, $err) =
              defined $id    ? ('error', $id)
            : $code == 404   ? ('unsupported', 'the agent has no /audit endpoint (older than 0.14.13)')
            : $code == 403   ? ('denied', 'the agent refused the audit: '
                                 . ((_json_hash($resp->content) // {})->{error} // 'forbidden'))
            :                  ('error', _transport_error($at || ($resp ? $resp->status_line : 'no response'),
                                                          $host, $port, $config));
        Exec::Log::log_action($status eq 'error' ? 'ERR' : 'WARNING', {
            ACTION => 'audit', TARGET => "$host:$port", RESULT => $status, ERROR => $err,
        });
        return { host => $host, status => $status, error => $err };
    }

    my $decoded = _json_hash($resp->content);
    my $result  = $decoded // { status => 'error', error => 'invalid JSON' };
    $result->{reported_hostname} = $decoded->{host}
        if $decoded && defined $decoded->{host} && length $decoded->{host};

    Exec::Log::log_action('INFO', {
        ACTION  => 'audit',
        TARGET  => "$host:$port",
        SCRIPTS => scalar @{ ref $result->{scripts} eq 'ARRAY' ? $result->{scripts} : [] },
    });
    return $result;
}

# The fleet summary of audit_all results: per-status host counts, and the
# entries the executor will run as root or with any capability kept. Pure.
#   { hosts => N, ok => N, unsupported => [h], denied => [h], error => [h],
#     scripts => N, allowed => N,
#     root => [{host, script, caps}], caps => [{host, script, user, caps}],
#     no_executor => [h] }
sub audit_summary ($results) {
    my %s = (hosts => scalar @$results, ok => 0, scripts => 0, allowed => 0,
             unsupported => [], denied => [], error => [], root => [], caps => [],
             no_executor => []);
    for my $r (@$results) {
        my $st = $r->{status} // 'error';
        if ($st ne 'ok') {
            push @{ $s{ exists $s{$st} && ref $s{$st} ? $st : 'error' } }, $r->{host};
            next;
        }
        $s{ok}++;
        push @{ $s{no_executor} }, $r->{host} unless $r->{executor};
        for my $e (@{ ref $r->{scripts} eq 'ARRAY' ? $r->{scripts} : [] }) {
            $s{scripts}++;
            next unless ($e->{decision} // '') eq 'allow';
            $s{allowed}++;
            my $caps = ref $e->{caps} eq 'ARRAY' ? $e->{caps} : [];
            my $user = $e->{user} // '';
            if ($user eq 'root' || $user eq '0') {
                push @{ $s{root} }, { host => $r->{host}, script => $e->{name}, caps => $caps };
            }
            elsif (@$caps) {
                push @{ $s{caps} }, { host => $r->{host}, script => $e->{name},
                                      user => $user, caps => $caps };
            }
        }
    }
    return \%s;
}

# Normalise a host entry into (canonical_name, connect_target). An entry may
# be a plain string (the name is also the connect target) or a hashref
# { name => $canonical, target => $connect_target }. The canonical name is
# what results are keyed/displayed by; the target is what we connect to. This
# lets callers address an agent by its registry name while connecting to a
# resolved IP/port (see Exec::Registry::resolve_target).
sub _host_entry ($entry) {
    if (ref $entry eq 'HASH') {
        my $name   = $entry->{name}   // $entry->{target};
        my $target = $entry->{target} // $entry->{name};
        return ($name, $target);
    }
    return ($entry, $entry);
}

# Set a result's canonical host to the name it was addressed by (the registry
# name), and keep the agent-reported hostname only when it differs. Callers
# display $result->{host} as canonical and may show reported_hostname in
# brackets when present.
sub _canonicalise ($result, $name) {
    $result->{host} = $name;
    if (defined $result->{reported_hostname}
        && (!length $result->{reported_hostname}
            || $result->{reported_hostname} eq $name)) {
        delete $result->{reported_hostname};
    }
    return $result;
}

# The address a run connected to: the host part of the connect target, no
# port, an IPv6 literal bare (no brackets). Under lookup_by=hostname it is the
# registry name itself. Callers that open their own connection to the agent
# (ce-push-blob) use it where the registry name may not resolve. (T-096)
sub _connect_addr ($target, $default_port = undef) {
    my ($host) = parse_host($target, $default_port);
    $host =~ s/^\[(.*)\]\z/$1/;
    return $host;
}

# Parse a host string into (host, port).
# Accepts "hostname" or "hostname:port".
sub parse_host ($host_str, $default_port = undef) {
    if ($host_str =~ /^(.+):(\d+)$/) {
        return ($1, $2);
    }
    return ($host_str, $default_port // $DEFAULT_PORT);
}

# Generate a cryptographically random 16-hex-character request ID. Delegates to
# the one urandom reader (Exec::Random) - no rand() fallback, because a reqid is
# the unguessable capability that gates async result fetches.
sub gen_reqid () {
    return Exec::Random::hex_bytes(8);
}

# --- private ---

# Fan out a per-host worker across @$entries (each [name, target]) with at most
# $max children alive at once, collecting each child's JSON result. This bounds
# the fork/fd/memory cost of a large fleet: a 500-host operation no longer forks
# 500 TLS clients simultaneously (which would exhaust the default 1024 fd limit
# before the host cap). $worker->($name, $target) runs in the child and returns
# a result hashref, JSON-encoded over a pipe. Returns an arrayref of
# { name => $name, target => $target, result => $decoded_or_undef } in completion
# order; callers supply their own fallback for an undef result and canonicalise.
#
# $watch (T-124, optional): the caller's connection. When it becomes readable
# the caller has gone: the workers still running get SIGTERM (their agent
# connections close, and an agent given a run deadline stops the run), hosts
# not yet started are not started, and each such host is reported with the
# failure 'the caller disconnected'.
sub _fan_out ($entries, $max, $worker, $watch = undef) {
    $max = 1 unless $max && $max >= 1;

    # Preload the HTTP/TLS stack ONCE in the parent so every forked worker
    # inherits it (copy-on-write) instead of each compiling LWP and
    # IO::Socket::SSL afresh - for a large fan-out that is N-1 redundant module
    # compiles saved. Every worker in this codebase is an HTTP client, so this is
    # always wanted. (Reusing a TLS session across hosts - a persistent worker
    # pool - is a larger change left as future work.)
    eval { require LWP::UserAgent; require IO::Socket::SSL; require Exec::TLS; 1 };

    my @pending = @$entries;
    my %pipes;       # pid => { fh, name, target }
    my @out;

    while (@pending || %pipes) {
        while (@pending && keys(%pipes) < $max) {
            my ($name, $target) = @{ shift @pending };
            pipe my $r, my $w or die "pipe: $!";
            my $pid = fork();
            die "fork: $!" unless defined $pid;
            if ($pid == 0) {
                close $r;
                # The worker inherits the API server's INT/TERM handlers (which
                # exit 0 silently) and Perl's default SIGPIPE (terminate). Either
                # would end it with an empty pipe and no trace of why. Let a
                # signal death show up in the wait status instead, and turn a
                # die inside the worker into a message the parent can report.
                local $SIG{PIPE} = 'IGNORE';
                local $SIG{INT}  = 'DEFAULT';
                local $SIG{TERM} = 'DEFAULT';
                my $result = eval { $worker->($name, $target) };
                $result = { _worker_died => "$@" } if $@;
                $result //= { _worker_died => 'worker returned no result' };
                print $w encode_json($result);
                close $w;
                exit 0;
            }
            close $w;
            $pipes{$pid} = { fh => $r, name => $name, target => $target, raw => '' };
        }

        # Drain the pipes BEFORE reaping. A worker writes its whole result to
        # its pipe and only then exits; a result over the pipe buffer (64 KiB
        # on Linux) blocks it in print until someone reads. Reaping first (the
        # old waitpid -1) therefore deadlocked the parent and the worker for
        # good. So read whatever arrives from any open pipe, and reap a worker
        # only once its pipe has reached EOF (it has finished writing).
        my $sel = IO::Select->new(map { $_->{fh} } values %pipes);
        $sel->add($watch) if $watch;
        my @ready = $sel->can_read;
        next unless @ready;          # EINTR: look again
        for my $fh (@ready) {
            if ($watch && $fh == $watch) {
                # Nothing more is due from the caller once its request is
                # read: readable means it closed the connection.
                $watch = undef;
                Exec::Log::log_action('WARNING', {
                    ACTION => 'caller-gone', RUNNING => scalar(keys %pipes),
                    NOT_STARTED => scalar(@pending),
                });
                kill 'TERM', keys %pipes;
                push @out, map { { name => $_->[0], target => $_->[1], result => undef,
                                   failure => 'the caller disconnected' } } @pending;
                @pending = ();
                next;
            }
            my ($pid) = grep { $pipes{$_}{fh} == $fh } keys %pipes;
            next unless defined $pid;
            my $n = sysread $fh, my $chunk, 65536;
            if (!defined $n) {
                next if $!{EINTR} || $!{EAGAIN};
                $n = 0;              # a read error ends this worker's output
            }
            if ($n) {
                $pipes{$pid}{raw} .= $chunk;
                next;
            }

            # EOF: the worker has finished writing. Reap it for its wait status.
            my $w = delete $pipes{$pid};
            close $fh;
            my $raw = $w->{raw};
            my $reaped = waitpid $pid, 0;
            my $status = $?;
            my $decoded = length $raw ? scalar eval { decode_json($raw) } : undef;
            if ($reaped != $pid) {
                # ECHILD: the worker was reaped elsewhere (e.g. by an inherited
                # SIGCHLD reaper), so there is no wait status. A result that
                # arrived intact is still good; otherwise report the worker as
                # lost, with the errno, instead of dropping it silently.
                if (ref $decoded eq 'HASH' && !exists $decoded->{_worker_died}) {
                    push @out, { name => $w->{name}, target => $w->{target}, result => $decoded };
                } else {
                    push @out, {
                        name    => $w->{name},
                        target  => $w->{target},
                        result  => undef,
                        failure => "waitpid: $!",
                    };
                }
                next;
            }
            my ($result, $failure) = _worker_outcome($decoded, $status, length $raw);
            push @out, {
                name   => $w->{name},
                target => $w->{target},
                result => $result,
                (defined $failure ? (failure => $failure) : ()),
            };
        }
    }

    return \@out;
}

# Reduce a reaped worker's decoded pipe output and wait status to
# (result, failure). result is the worker's hashref on success, else undef with
# failure saying why - so the caller's "no response from child" carries the
# reason ("worker killed by signal 13", "worker exited 1 with no output",
# "worker died: ...") instead of leaving the next incident to guesswork.
sub _worker_outcome ($decoded, $status, $len) {
    if (ref $decoded eq 'HASH') {
        return ($decoded, undef) unless exists $decoded->{_worker_died};
        my $msg = $decoded->{_worker_died} // '';
        $msg =~ s/\s+\z//;
        return (undef, "worker died: $msg");
    }
    my $sig  = $status & 127;
    return (undef, "worker killed by signal $sig") if $sig;
    my $code = $status >> 8;
    return (undef, "worker exited $code with no output") unless $len;
    return (undef, "worker exited $code with unparseable output");
}

# Decode an agent response body, returning a hashref or undef. Agents always
# answer with a JSON object; a scalar/array/invalid body must not become a
# "Not a HASH reference" die inside a fan-out worker (which would surface as an
# empty result), it becomes the ordinary 'invalid JSON response' error.
sub _json_hash ($content) {
    my $d = eval { decode_json($content // '') };
    return ref $d eq 'HASH' ? $d : undef;
}

# An agent result with exit -1 is the agent's own failure, never a script's exit
# code (those are 0-255): the executor transport ("executor closed before
# responding"), a fork/pipe failure, a malformed request. The agent reports the
# reason in stderr only, so a caller reading `error` saw it empty (T-034). Copy
# the stderr text into `error` when the agent gave none; stdout and stderr are
# left exactly as the agent sent them.
sub _error_from_stderr ($result) {
    return unless defined $result->{exit} && "$result->{exit}" eq '-1';
    return if defined $result->{error} && length $result->{error};
    my $why = $result->{stderr} // '';
    $why =~ s/\s+\z//;
    $result->{error} = length $why ? $why : 'agent reported exit -1 with no reason';
    return;
}

# The suffix a caller appends to its 'no response from child' fallback.
sub _lost ($f) {
    return defined $f->{failure} ? ": $f->{failure}" : '';
}

sub _dispatch_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $config = $opts{config};
    my $reqid  = $opts{reqid};
    my $async  = $opts{async} // 0;

    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my %body = (
        script   => $opts{script},
        args     => $opts{args} // [],
        reqid    => $reqid,
        username => $opts{username} // '',
        token    => $opts{token}    // '',
    );
    $body{async} = JSON::true if $async;
    $body{input} = $opts{input} if defined $opts{input};
    $body{caller_name} = $opts{caller_name} if defined $opts{caller_name};
    if (defined $opts{deadline}) {
        $body{deadline}       = $opts{deadline};
        $body{deadline_grace} = $opts{deadline_grace};
    }
    my $payload = encode_json(\%body);

    my $resp = eval {
        $ua->post(
            "https://$host:$port/run",
            'Content-Type' => 'application/json',
            Content        => $payload,
        );
    };

    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;

    if ($@ || !$resp || !$resp->is_success) {
        # In async mode a 409 is not a transport failure: the agent is up and
        # refusing because the same script is already running. Surface it as a
        # distinct 'busy' status rather than a generic error.
        if ($async && $resp && $resp->code == 409) {
            my $body = _json_hash($resp->content) // {};
            Exec::Log::log_action('WARNING', {
                ACTION => 'run-async',
                SCRIPT => $opts{script},
                TARGET => "$host:$port",
                STATUS => 'busy',
                RTT    => $rtt,
                REQID  => $reqid,
            });
            return {
                host   => $host,
                script => $opts{script},
                status => 'busy',
                error  => $body->{error} // 'script already running',
                rtt    => $rtt,
                reqid  => $reqid,
            };
        }

        my $err = _identity_error($ua);
        if (defined $err) {
            # refused in the handshake: nothing was sent (T-109)
        }
        elsif ($resp && $resp->code == 403) {
            my $body = _json_hash($resp->content) // {};
            $err = 'forbidden: ' . ($body->{error} // $resp->status_line);
        }
        elsif ($resp && $resp->code == 413) {
            $err = 'request too large';
        }
        else {
            my $raw_err = $@ || ($resp ? $resp->status_line : 'no response');
            my $timeout = $ua->timeout;
            $err = ($raw_err =~ /read timeout/i)
                ? "read timeout after ${timeout}s"
                : _transport_error($raw_err, $host, $port, $config);
        }
        Exec::Log::log_action('ERR', {
            ACTION => $async ? 'run-async' : 'run',
            SCRIPT => $opts{script},
            TARGET => "$host:$port",
            ERROR  => $err,
            RTT    => $rtt,
            REQID  => $reqid,
        });
        return {
            host   => $host,
            script => $opts{script},
            ($async ? (status => 'error') : (exit => -1)),
            error  => $err,
            rtt    => $rtt,
            reqid  => $reqid,
        };
    }

    my $decoded = _json_hash($resp->content);

    if ($async) {
        # The agent returns 202 { status => 'accepted', reqid } - the job is
        # detached. No exit/stdout/stderr yet; those come from result_all().
        my $result = $decoded // { status => 'error', error => 'invalid JSON response' };
        $result->{rtt}    = $rtt;
        $result->{reqid} //= $reqid;
        my $kex = _kex($result, $resp);
        # An agent that refuses the run (e.g. an output=confidential script,
        # T-053) answers with an error and no status: that is not an
        # acceptance, and the run store and CLI already read it as 'error'.
        Exec::Log::log_action('INFO', {
            ACTION => 'run-async',
            SCRIPT => $opts{script},
            TARGET => "$host:$port",
            KEX    => $kex,
            STATUS => $result->{status} // 'error',
            RTT    => $rtt,
            REQID  => $reqid,
        });
        return $result;
    }

    my $result  = $decoded // { exit => -1, error => 'invalid JSON response' };
    _error_from_stderr($result);

    # Keep the agent's self-reported hostname; the caller sets the canonical
    # host from the name the agent was addressed by.
    $result->{reported_hostname} = $decoded->{host}
        if $decoded && defined $decoded->{host} && length $decoded->{host};
    $result->{rtt}     = $rtt;
    $result->{reqid} //= $reqid;
    my $kex = _kex($result, $resp);

    Exec::Log::log_action('INFO', {
        ACTION => 'run',
        SCRIPT => $opts{script},
        TARGET => "$host:$port",
        KEX    => $kex,
        EXIT   => $result->{exit},
        RTT    => $rtt,
        REQID  => $reqid,
    });

    return $result;
}

sub _result_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $config = $opts{config};
    my $reqid  = $opts{reqid};

    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my $resp = eval {
        $ua->get("https://$host:$port/result/$reqid");
    };

    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;

    if ($@ || !$resp || !$resp->is_success) {
        # 404 is an expected outcome, not a transport error: the agent has no
        # record for this reqid - it was never run there, or it has been
        # TTL-purged. The dispatcher distinguishes purged-vs-never from its own
        # registry; here it is reported uniformly as 'unknown'.
        if ($resp && $resp->code == 404) {
            return {
                host   => $host,
                status => 'unknown',
                reqid  => $reqid,
                rtt    => $rtt,
            };
        }

        my $err = _identity_error($ua) // _classify_error($resp, $@, $host, $port, $config);
        Exec::Log::log_action('ERR', {
            ACTION => 'result',
            TARGET => "$host:$port",
            ERROR  => $err,
            RTT    => $rtt,
            REQID  => $reqid,
        });
        return {
            host   => $host,
            status => 'error',
            error  => $err,
            reqid  => $reqid,
            rtt    => $rtt,
        };
    }

    my $decoded = _json_hash($resp->content);
    my $result  = $decoded // { status => 'error', error => 'invalid JSON' };
    _error_from_stderr($result);
    $result->{rtt}    = $rtt;
    $result->{reqid} //= $reqid;

    Exec::Log::log_action('INFO', {
        ACTION => 'result',
        TARGET => "$host:$port",
        STATUS => $result->{status} // 'unknown',
        RTT    => $rtt,
        REQID  => $reqid,
    });

    return $result;
}

sub _stop_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $config = $opts{config};
    my $reqid  = $opts{reqid};

    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my $resp = eval {
        $ua->post(
            "https://$host:$port/stop/$reqid",
            'Content-Type' => 'application/json',
            Content        => '{}',
        );
    };

    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;
    my %base = (host => $host, reqid => $reqid, rtt => $rtt);

    my $decoded = $resp ? _json_hash($resp->content) : undef;

    if ($@ || !$resp || !$resp->is_success) {
        if ($resp && $resp->code == 404) {
            # An agent with the stop endpoint answers an unknown reqid with
            # status 'unknown'; an older agent has no such route at all.
            my $st = ($decoded && ($decoded->{status} // '') eq 'unknown') ? 'unknown' : 'unsupported';
            Exec::Log::log_action('INFO', {
                ACTION => 'stop', TARGET => "$host:$port", STATUS => $st, RTT => $rtt, REQID => $reqid,
            });
            return { %base, status => $st,
                     ($st eq 'unsupported' ? (error => 'this agent does not support stop (upgrade it)') : ()) };
        }

        my $err = _identity_error($ua) // _classify_error($resp, $@, $host, $port, $config);
        Exec::Log::log_action('ERR', {
            ACTION => 'stop', TARGET => "$host:$port", ERROR => $err, RTT => $rtt, REQID => $reqid,
        });
        return { %base, status => 'error', error => $err };
    }

    unless ($decoded && defined $decoded->{stop}) {
        return { %base, status => 'error', error => 'invalid response from the agent' };
    }

    Exec::Log::log_action('INFO', {
        ACTION => 'stop', TARGET => "$host:$port", STATUS => $decoded->{stop}, RTT => $rtt, REQID => $reqid,
    });
    return { %base, status => $decoded->{stop},
             (defined $decoded->{error} ? (error => $decoded->{error}) : ()) };
}

# The key-exchange group this connection negotiated (T-153), from the response
# (Exec::TLS::install_lwp_group_header). Sets the additive result fields kex
# (the group, 'unknown' when it cannot be read) and kex_pq, and returns the group.
sub _kex ($result, $resp) {
    my $k = Exec::TLS::response_kex($resp);
    $result->{kex}    = $k->{group};
    $result->{kex_pq} = $k->{pq} ? JSON::true : JSON::false;
    return $k->{group};
}

sub _ping_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $config = $opts{config};
    my $reqid  = $opts{reqid};

    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my $resp = eval {
        $ua->post(
            "https://$host:$port/ping",
            'Content-Type' => 'application/json',
            Content        => encode_json({ reqid => $reqid }),
        );
    };

    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;

    if ($@ || !$resp || !$resp->is_success) {
        my $at  = $@;
        my $err = _identity_error($ua) // (($resp && $resp->code == 413)
            ? 'request too large'
            : _classify_error($resp, $at, $host, $port, $config));
        Exec::Log::log_action('ERR', {
            ACTION => 'ping',
            TARGET => "$host:$port",
            ERROR  => $err,
            RTT    => $rtt,
            REQID  => $reqid,
        });
        return { host => $host, status => 'error', error => $err, rtt => $rtt };
    }

    my $decoded = _json_hash($resp->content);
    my $result  = $decoded // { status => 'error', error => 'invalid JSON' };

    $result->{reported_hostname} = $decoded->{host}
        if $decoded && defined $decoded->{host} && length $decoded->{host};
    $result->{rtt}  = $rtt;
    # The certificate algorithm this connection used (T-154), and the agent's
    # ML-DSA capability as it reports it (absent: an agent before 0.14.28, which
    # cannot take an ML-DSA certificate).
    $result->{cert_algorithm} = ($ua->{exec_algorithm} // {})->{use} // Exec::CertAlg::RSA;
    $result->{mldsa} = ($decoded && $decoded->{mldsa}) ? JSON::true : JSON::false;
    # The RSA key size of the certificate the agent presented (T-162), recorded
    # for the dispatcher doctor; absent for a key that is not RSA.
    my $bits = ($ua->{exec_identity} // {})->{key_bits};
    $result->{cert_key_bits} = $bits if defined $bits;
    my $kex = _kex($result, $resp);

    Exec::Log::log_action('INFO', {
        ACTION => 'ping',
        TARGET => "$host:$port",
        RESULT => 'ok',
        KEX    => $kex,
        RTT    => $rtt,
        REQID  => $reqid,
    });

    return $result;
}

sub _capabilities_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $config = $opts{config};

    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my $resp = eval {
        $ua->get("https://$host:$port/capabilities");
    };

    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;

    if ($@ || !$resp || !$resp->is_success) {
        my $at  = $@;
        my $err = _identity_error($ua)
            // _transport_error($at || ($resp ? $resp->status_line : 'no response'),
                                $host, $port, $config);
        Exec::Log::log_action('ERR', {
            ACTION => 'capabilities',
            TARGET => "$host:$port",
            ERROR  => $err,
            RTT    => $rtt,
        });
        return { host => $host, status => 'error', error => $err, rtt => $rtt };
    }

    my $decoded = _json_hash($resp->content);
    my $result  = $decoded // { status => 'error', error => 'invalid JSON' };

    $result->{reported_hostname} = $decoded->{host}
        if $decoded && defined $decoded->{host} && length $decoded->{host};
    $result->{rtt}  = $rtt;

    Exec::Log::log_action('INFO', {
        ACTION  => 'capabilities',
        TARGET  => "$host:$port",
        SCRIPTS => scalar @{ $result->{scripts} // [] },
        RTT     => $rtt,
    });

    return $result;
}

# Classify a failed agent response into an error string: a 403 surfaces the
# agent's forbidden reason (its trusted-serial gate), anything else is a
# transport-level failure. Shared by the per-host workers with this exact
# 403-or-transport split (ping/rotate/result); callers handle any
# endpoint-specific code (a ping's 413, a result's 404) before calling this.
# $at is the request eval's $@, captured at the call site before the decode
# below can clobber it.
sub _classify_error ($resp, $at, $host, $port, $config = undef) {
    if ($resp && $resp->code == 403) {
        my $body = _json_hash($resp->content) // {};
        return 'forbidden: ' . ($body->{error} // $resp->status_line);
    }
    return _transport_error($at || ($resp ? $resp->status_line : 'no response'),
                            $host, $port, $config);
}

# Translate a raw transport failure (LWP status_line or $@) into a concise,
# status-like message: a connection failure arrives as a 5xx whose status_line
# embeds the socket reason in parentheses ("500 Can't connect to host:port
# (Connection refused)"), which reads like a crash rather than a reachability
# status. Rewrite only recognised transport causes; anything else (including a
# genuine HTTP status such as 403) is returned unchanged, so this never mislabels
# an authorisation response as a network problem.
#
# $config (ctrl-exec.conf) is optional: with it, a handshake failure is followed
# by the hint of _old_cert_hint when this dispatcher's certificate predates 0.14.
sub _transport_error ($raw, $host, $port, $config = undef) {
    $raw  //= '';
    $host //= 'host';

    return "host '$host' did not resolve - check the name or use an IP address"
        if $raw =~ /bad \s* hostname | name \s or \s service \s not \s known |
                    nodename \s nor \s servname | temporary \s failure \s in \s name |
                    cannot \s resolve | no \s address \s associated/xi;

    return "host '$host' did not respond on port $port - connection refused "
         . "(agent not running, or wrong port?)"
        if $raw =~ /connection \s refused/xi;

    return "host '$host' is unreachable - no route to host or network down"
        if $raw =~ /no \s route \s to \s host | network \s is \s unreachable |
                    host \s is \s unreachable/xi;

    return "host '$host' did not respond - connection timed out"
        if $raw =~ /timed \s out | \btimeout\b/xi;

    return "TLS handshake with '$host' failed - certificate or trust mismatch"
         . _old_cert_hint($config)
        if $raw =~ /ssl \s connect | \bssl\b | \btls\b | certificate | handshake |
                    verify \s failed/xi;

    # Under TLS 1.3 the client's side of the handshake is over before the agent
    # checks the client certificate, so an agent refusing it reaches LWP as a
    # connection closed with no reply (T-068). Older LWP (Debian 11, Ubuntu
    # 20.04) words the same close "Status read failed", or "read failed" when
    # the request body was written first. The refusal can also win the race with
    # the client's own request write, which then sees the reset instead of a
    # close ("write failed: Connection reset by peer", T-138).
    return $raw . _old_cert_hint($config)
        if $raw =~ /closed \s connection \s without \s sending \s any \s data |
                    \bread \s failed | \bwrite \s failed |
                    connection \s reset \s by \s peer/xi;

    return "agent rate-limited this dispatcher (HTTP 429) - its certificate serial "
         . "is not in the agent's trusted-dispatcher map (pair it), or raise "
         . "rate_limit_volume on the agent"
        if $raw =~ /^\s*429\b/;

    return $raw;   # unrecognised - leave as-is (may be a real HTTP status)
}

# The text added to a failed handshake with an agent when this dispatcher's own
# certificate (ctrl-exec.conf 'cert') has no Authority Key Identifier, else ''
# (T-068). Such a certificate was issued before 0.14 on an OpenSSL 1.1 host. An
# agent that trusts this dispatcher's CA and another CA with the same name (the
# pre-0.14 default "ctrl-exec CA") checks it against the first CA of that name
# and refuses it when that is the other one. The dispatcher cannot see which CAs
# the agent trusts, so the hint says when it applies; the agent's tls-failure
# log line says whether it did. rotate-cert issues a certificate with the AKI;
# the agent then needs pairing again, as the rotation broadcast cannot reach
# an agent that refuses this certificate.
sub _old_cert_hint ($config) {
    return '' unless ref $config eq 'HASH' && defined $config->{cert};
    my $has = Exec::CertInfo::has_aki_path($config->{cert});
    return '' unless defined $has && !$has;
    return " - this dispatcher's certificate predates 0.14 (it has no Authority Key Identifier):"
         . ' an agent that trusts another CA with the same name as this dispatcher\'s CA refuses it;'
         . " run 'ctrl-exec-dispatcher rotate-cert', then pair that agent again";
}

# Broadcast a trusted-serial change to agents during cert rotation. POSTs to the
# agent's /rotate-serial control-plane endpoint (no script, no executor): the
# agent derives the dispatcher identity from the caller's authenticated serial
# and adds/removes the given serial under it. Returns an arrayref of per-host
# { host, status, exit, error?, rtt } (exit 0 == success), mirroring dispatch_all.
sub rotate_all (%opts) {
    my $hosts  = $opts{hosts}  or croak "hosts required";
    my $serial = $opts{serial} or croak "serial required";
    my $action = $opts{action} // 'add';
    my $config = $opts{config} or croak "config required";
    my $port   = $opts{port}   // $DEFAULT_PORT;
    croak "hosts must be an arrayref" unless ref $hosts eq 'ARRAY';
    croak "action must be add or remove" unless $action eq 'add' || $action eq 'remove';

    my @entries = map { [ _host_entry($_) ] } @$hosts;

    my $max_par = $opts{max_parallel} // $config->{max_parallel} // 64;
    my $fanned  = _fan_out(\@entries, $max_par, sub ($name, $target) {
        my ($host, $hport)  = parse_host($target, $port);
        return _rotate_one(
            name     => $name,   # registry name: its pinned CA, if any
            host => $host, port => $hport,
            serial => $serial, action => $action, config => $config,
        );
    });

    my @results;
    for my $f (@$fanned) {
        my $result = $f->{result}
            // { status => 'error', exit => -1, error => 'no response from child' . _lost($f) };
        $result->{host} = $f->{name};     # report by the registry name, not the resolved address
        push @results, $result;
    }
    return \@results;
}

sub _rotate_one (%opts) {
    my ($host, $port, $config) = @opts{qw(host port config)};
    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ua = _build_ua($config, $opts{name}, $host, $port);

    my $payload = encode_json({ serial => $opts{serial}, action => $opts{action} });
    my $resp = eval {
        $ua->post("https://$host:$port/rotate-serial",
            'Content-Type' => 'application/json', Content => $payload);
    };
    my $rtt = sprintf '%.0fms', (Time::HiRes::time() - $t0) * 1000;

    if ($@ || !$resp || !$resp->is_success) {
        my $err = _identity_error($ua) // _classify_error($resp, $@, $host, $port, $config);
        return { host => $host, status => 'error', exit => -1, error => $err, rtt => $rtt };
    }

    my $decoded = _json_hash($resp->content)
        // { status => 'error', error => 'invalid JSON' };
    $decoded->{rtt}  = $rtt;
    $decoded->{exit} //= (($decoded->{status} // '') eq 'ok') ? 0 : -1;
    return $decoded;
}

# The agent's TLS certificate is verified against this dispatcher's CA
# (ctrl-exec.conf 'ca'), unless the agent's registry entry pins another CA
# (keep-certificate pairing, T-062): then against that CA alone, for that agent
# alone - never a bundle shared by every agent, so one agent's CA cannot vouch
# for another agent. $name is the agent's registry name; undef, or a name with
# no registry entry, uses the dispatcher's CA as before.
#
# The certificate's subject CN must then be the identity of the entry $name
# (T-109, _identity_verdict): its recorded agent_cn, or $name itself when it is
# not a registry entry. Every connection to an agent is made with a UA from
# here, so every one is checked; callers read a refusal with _identity_error.
#
# Per-agent certificate algorithm (T-154): the dispatcher presents the
# certificate of the algorithm recorded for the agent (_agent_algorithm), and,
# unless the agent's CA is pinned, accepts the agent's certificate only from
# the CA of that algorithm: once an agent is ml-dsa, an RSA certificate for its
# name is refused even though this dispatcher's RSA CA signed it. $host and
# $port are where the agent is reached; they are used only while a key change
# is staged on it.
sub _build_ua ($config, $name = undef, $host = undef, $port = undef) {
    require LWP::UserAgent;
    require IO::Socket::SSL;
    require Exec::TLS;

    Exec::CertAlg::assert_startable();   # cert_algorithm = ml-dsa without ML-DSA (T-154)
    my $alg = _agent_algorithm($config, $name, $host, $port);
    my ($cert, $key) = $alg->{pair} ? @{ $alg->{pair} }
                                    : Exec::CertAlg::dispatcher_pair($config, $alg->{use});

    my %ca = (SSL_ca_file => Exec::CertAlg::verify_ca($config, $alg->{use}), SSL_ca => undef);
    if (defined(my $pem = _pinned_ca($config, $name))) {
        my $x509 = _x509_cached($pem)
            // die "the CA pinned for agent '$name' in the registry is unreadable\n";
        %ca = (SSL_ca_file => undef, SSL_ca => [ $x509 ]);
    }

    # LWP's ssl_opts hash does not pass SSL_cert_file/SSL_key_file through
    # to IO::Socket::SSL for client cert presentation. Set them as global
    # SSL defaults so every outbound connection uses the dispatcher cert.
    # Exec::TLS::hardening adds the shared cipher/version policy. The CA
    # options are set on every call (both of them), so a pinned CA from an
    # earlier call in this process never carries over.
    Exec::TLS::install_lwp_group_header();   # Client-SSL-Group on responses (T-153)
    Exec::TLS::assert_pq_startable();   # tls_require_pq without ML-KEM (T-153)
    IO::Socket::SSL::set_defaults(
        SSL_cert_file    => $cert,
        SSL_key_file     => $key,
        %ca,
        SSL_verify_mode  => 0x01,
        Exec::TLS::hardening(),
    );

    # The agent's identity (T-109): after the CA check, the certificate's
    # subject CN must be the identity of the registry entry addressed. The
    # check runs in the handshake, so a refused agent is sent nothing - LWP
    # writes the request only once the connection is up.
    my $identity = _identity_state($config, $name);

    my $ua = LWP::UserAgent->new(
        ssl_opts => {
            %ca,
            SSL_verify_mode => 0x01,
            verify_hostname => 0,   # the CN is checked by the callback below
            (defined $identity
                ? (SSL_verify_callback => sub ($ok, $store, $certname, $err, $leaf, $depth) {
                       return $ok unless $ok && $depth == 0;
                       $identity->{key_bits}  = Exec::CertInfo::rsa_key_bits($leaf);
                       $identity->{algorithm} = Exec::CertAlg::x509_algorithm($leaf);
                       return _identity_verdict($config, $identity,
                           Exec::CertInfo::x509_cn($leaf));
                   })
                : ()),
        },
        timeout => _read_timeout($config, $name),
    );
    $ua->{exec_identity}  = $identity;
    $ua->{exec_algorithm} = $alg;

    # The agent has adopted a key change (T-154): it was reached with the staged
    # algorithm's credentials. It is marked as of that algorithm once a
    # connection with them has completed and the agent answered (a response
    # header, which LWP reads only after the handshake, the agent's proof of its
    # key included), never at signing or at the probe: a renewal that is
    # delivered but not adopted leaves the record as it was.
    if (defined $identity && $alg->{use} ne $alg->{recorded}) {
        $ua->add_handler(response_header => sub ($resp, $u, $h) {
            return if $alg->{marked}++;
            return unless ($identity->{algorithm} // '') eq $alg->{use};
            _mark_algorithm($config, $name, $alg->{use}, $alg->{recorded});
            return;
        });
    }
    return $ua;
}

# The algorithm to use with agent $name (T-154):
#   { recorded => 'rsa'|'ml-dsa', staged => alg or undef, use => alg }
# recorded is the registry's (rsa for a record without one, or no record).
# While a key change of another algorithm is staged on the agent, the
# certificate it serves decides which one it has: read with the T-155 probe
# (verification off, nothing sent), used only to choose the credentials. The
# handshake that follows verifies against that algorithm's CA as always, so a
# probe answered by someone else can only make the connection fail.
sub _agent_algorithm ($config, $name, $host = undef, $port = undef) {
    my %a = (recorded => Exec::CertAlg::RSA, staged => undef);
    if (defined $name && length $name) {
        require Exec::Registry;
        my $rec = Exec::Registry::valid_agent_name($name)
            ? eval { Exec::Registry::get_agent(hostname => $name,
                         registry_dir => $config->{registry_dir}) }
            : undef;
        $a{recorded} = Exec::Registry::cert_algorithm($rec);
        my $st = ref $rec eq 'HASH' ? $rec->{cert_algorithm_staged} : undef;
        $a{staged} = $st if defined $st && $st =~ /\A(?:rsa|ml-dsa)\z/ && $st ne $a{recorded};
    }
    $a{use} = $a{recorded};
    if (defined $a{staged} && defined $host && defined $port) {
        my $served = _read_served_cert($host, $port);
        $a{use} = $a{staged} if $served && ($served->{algorithm} // '') eq $a{staged};
    }
    # T-164: an agent that adopted a key change trusts this dispatcher by the
    # serial the change delivered. When a forced rotation has replaced that
    # certificate since, its pair is kept while the agent pins it (T-165):
    # present it, so the agent is reached and marked; the rotation's broadcast
    # then sends it the current serial (set_cert_algorithm records the serial
    # it pins, with serial_status unknown).
    if (defined $a{staged} && $a{use} eq $a{staged}) {
        require Exec::Registry;
        my $rec = eval { Exec::Registry::get_agent(hostname => $name,
            registry_dir => $config->{registry_dir}) } // {};
        my $sent = lc($rec->{key_change_serial} // '');
        if (length $sent && $sent ne presented_serial($config, $a{use})) {
            # The pair of that serial, kept beside the served one (T-165).
            require Exec::Rotation;
            my @kept = Exec::Rotation::kept_pair(Exec::Rotation::_ctx($config, $a{use}), $sent);
            $a{pair} = [ @kept ] if @kept;
        }
    }
    return \%a;
}

# The serial (lower-case hex) of this dispatcher's certificate of $alg as it
# presents it now; '' when unreadable (T-164).
sub presented_serial ($config, $alg) {
    my ($crt) = Exec::CertAlg::dispatcher_pair($config, $alg);
    return lc(Exec::CertInfo::serial_from_path($crt) // '');
}

# The algorithm of a staged key change whose delivered serial is not the one
# this dispatcher presents for that algorithm now (a forced rotation since the
# delivery, or a key change delivered by 0.14.28, which recorded no serial), so
# the agent would pin a serial that is gone: it is delivered again (T-164).
# Undef when there is none, or it is current.
sub stale_key_change ($config, $rec) {
    return unless ref $rec eq 'HASH';
    my $alg = $rec->{cert_algorithm_staged} // return;
    return unless $alg =~ /\A(?:rsa|ml-dsa)\z/;
    require Exec::Registry;
    return if Exec::Registry::cert_algorithm($rec) eq $alg;
    my $now = presented_serial($config, $alg);
    return unless length $now;
    my $sent = $rec->{key_change_serial};
    return $alg if !defined $sent || lc $sent ne $now;
    return;
}

# Deliver the key change again to the agents named whose staged change pins a
# serial no longer presented (rotate-cert --force, T-164). Returns ping_all's
# results for them.
sub redeliver_key_changes ($config, $names) {
    require Exec::Registry;
    return [] unless @$names;
    my @hosts = map { { name => $_, target => Exec::Registry::resolve_target(
        hostname => $_, registry_dir => $config->{registry_dir}) } } @$names;
    return ping_all(hosts => \@hosts, config => $config, renew => 1);
}

# Record that agent $name presented a certificate of $alg on a completed
# connection (T-154), and log it once.
sub _mark_algorithm ($config, $name, $alg, $was) {
    require Exec::Registry;
    my $changed = eval { Exec::Registry::set_cert_algorithm(hostname => $name,
        algorithm => $alg, registry_dir => $config->{registry_dir},
        presented => presented_serial($config, $alg)) };
    if ($@) {
        (my $err = $@) =~ s/\s+\z//;
        Exec::Log::log_action('WARNING', { ACTION => 'cert-algorithm', AGENT => $name,
            ALGORITHM => $alg, RESULT => 'not-recorded', ERROR => $err });
        return;
    }
    Exec::Log::log_action('NOTICE', { ACTION => 'cert-algorithm', AGENT => $name,
        ALGORITHM => $alg, PREVIOUS => $was, RESULT => 'adopted' }) if $changed;
    return;
}

# The identity state for a connection to agent $name, which the verify
# callback reads and updates:
#   { name, expected }      the CN required: the entry's agent_cn, or its name
#                           when it is not a registry entry
#   { name, unrecorded }    a registry entry with no agent_cn (registered before
#                           0.14.11): decided at the first connection
# 'refused' is set to the error when the callback refuses. Undef (no check)
# only when no name is given, which no caller in this module does.
sub _identity_state ($config, $name) {
    return unless defined $name && length $name;
    require Exec::Registry;
    my $rec = Exec::Registry::valid_agent_name($name)
        ? eval { Exec::Registry::get_agent(hostname => $name,
                     registry_dir => $config->{registry_dir}) }
        : undef;
    return { name => $name, expected => $name } unless ref $rec eq 'HASH';
    my $cn = $rec->{agent_cn};
    return { name => $name, expected => $cn } if defined $cn && !ref $cn && length $cn;
    return { name => $name, unrecorded => 1 };
}

# Decide whether the agent presenting certificate CN $cn may receive this
# connection's request. Returns 1 to go on, 0 to refuse (the handshake fails;
# $state->{refused} carries the error, logged at ERR). An entry with no recorded
# identity gets one here, in place.
sub _identity_verdict ($config, $state, $cn) {
    my $name = $state->{name};
    $cn //= '';

    if (defined $state->{expected}) {
        return 1 if length $cn && $cn eq $state->{expected};
        my $why = $state->{expected} eq $name
            ? "certificate name '$cn' does not match agent '$name'"
            : "certificate name '$cn' does not match agent '$name' (recorded '$state->{expected}')";
        return _identity_refuse($state, $cn, 'mismatch', $why
            . "; if this is the right agent run: ced edit-agent $name --agent-cn $cn"
            . ' (or re-pair)');
    }

    # A registry entry recorded before 0.14.11. Its agent presenting the
    # entry's name is the pairing invariant: record it silently.
    return _identity_record($config, $state, $cn, 'registry-name') if length $cn && $cn eq $name;

    return _identity_refuse($state, $cn, 'no-cn', "the certificate of agent '$name' has no name (CN)")
        unless length $cn;

    # Another registered agent at this entry's address (an address that moved
    # between agents, R-044): never recorded, even at first use.
    if (defined(my $other = _agent_known_as($config, $cn, $name))) {
        return _identity_refuse($state, $cn, 'other-agent',
            "certificate name '$cn' is registered agent '$other', not agent '$name'"
            . " - check the address of '$name' (ced edit-agent $name --ip <addr>)");
    }

    unless ($IDENTITY_FIRST_USE) {
        return _identity_refuse($state, $cn, 'unrecorded',
            "certificate name '$cn' does not match agent '$name'; if this is the right agent run:"
            . " ced edit-agent $name --agent-cn $cn (or re-pair)");
    }
    return _identity_record($config, $state, $cn, 'first-use');
}

# Record $cn as the identity of the unrecorded entry in $state, then judge the
# connection against what the record holds (another process may have recorded
# a different CN first). A registry that cannot be written (an API user without
# group write) leaves the entry unrecorded and the connection is judged as if
# it had been recorded; a later connection records it.
sub _identity_record ($config, $state, $cn, $source) {
    my $name = $state->{name};
    my $held = eval { Exec::Registry::record_agent_cn(hostname => $name, agent_cn => $cn,
        source => $source, registry_dir => $config->{registry_dir}) };
    my $failed = $@;
    $held //= $cn;
    delete $state->{unrecorded};
    $state->{expected} = $held;
    return _identity_verdict($config, $state, $cn) if $held ne $cn;

    if ($source eq 'first-use') {
        Exec::Log::log_action('WARNING', {
            ACTION => 'agent-identity',
            RESULT => 'recorded-first-use',
            AGENT  => $name,
            CN     => $cn,
            NOTE   => "trusted on first use: deprecated, removed in $IDENTITY_FIRST_USE_REMOVED_IN;"
                    . " if this is not the right agent: ced edit-agent $name --agent-cn <cn> or re-pair",
        });
    }
    if ($failed) {
        chomp $failed;
        Exec::Log::log_action('WARNING', {
            ACTION => 'agent-identity', RESULT => 'not-recorded', AGENT => $name,
            CN => $cn, ERROR => $failed,
        });
    }
    return 1;
}

sub _identity_refuse ($state, $cn, $reason, $error) {
    $state->{refused} = $error;
    Exec::Log::log_action('ERR', {
        ACTION => 'agent-identity',
        RESULT => 'refused',
        REASON => $reason,
        AGENT  => $state->{name},
        CN     => $cn,
        ERROR  => $error,
    });
    return 0;
}

# The registry entry other than $self whose name or recorded agent_cn is $cn,
# or undef.
sub _agent_known_as ($config, $cn, $self) {
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } // [];
    for my $a (@$agents) {
        my $h = $a->{hostname} // next;
        next if $h eq $self;
        return $h if $h eq $cn || ($a->{agent_cn} // '') eq $cn;
    }
    return;
}

# The identity error of a request made with $ua, when the verify callback
# refused the agent, else undef. Read before classifying a failed request.
sub _identity_error ($ua) {
    my $s = eval { $ua->{exec_identity} };
    return ref $s eq 'HASH' ? $s->{refused} : undef;
}

# Seconds to wait for agent $name: its registry record's read_timeout (T-094)
# when set, else the dispatcher's global read_timeout (60 by default). A value
# on disk that is not a positive whole number is logged and the global value
# used - a hand-edited record never fails a call.
sub _read_timeout ($config, $name) {
    my $global = $config->{read_timeout} // $config->{timeout} // 60;
    return $global unless defined $name && length $name;
    require Exec::Registry;
    return $global unless Exec::Registry::valid_agent_name($name);
    my $rec = eval {
        Exec::Registry::get_agent(hostname => $name, registry_dir => $config->{registry_dir})
    } or return $global;
    return $global unless exists $rec->{read_timeout};
    my $v = $rec->{read_timeout};
    return int($v) if Exec::Registry::valid_read_timeout($v);
    Exec::Log::log_action('WARNING', {
        ACTION => 'read-timeout-invalid',
        AGENT  => $name,
        VALUE  => (ref $v ? 'non-scalar' : $v // ''),
        USING  => "${global}s (global read_timeout)",
    });
    return $global;
}

# --- run deadline (T-124) ---
#
# A run's deadline travels to the agent in the /run body ('deadline', whole
# seconds from when the agent receives it, and 'deadline_grace'), and the agent
# stops the run there: SIGTERM to the script's process group, SIGKILL after the
# grace. It is sent only when the dispatcher's run_deadline is on, or the caller
# gave a timeout; otherwise nothing is sent and a run outlives the dispatcher's
# read timeout as it always has.

use constant {
    DEFAULT_RUN_DEADLINE_GRACE => 5,
    MAX_RUN_DEADLINE_GRACE     => 300,
    RUN_DEADLINE_MARGIN        => 2,    # seconds for the stopped reply to arrive
};

# A caller's run timeout: a positive whole number of seconds.
sub valid_run_timeout ($v) {
    return defined $v && !ref $v && $v =~ /\A[0-9]{1,9}\z/ && $v >= 1 ? 1 : 0;
}

# True when the dispatcher's run_deadline is on. Values: off (the default) or
# on; anything else is logged and read as off.
sub run_deadline_on ($config) {
    my $v = lc($config->{run_deadline} // 'off');
    return 1 if $v eq 'on';
    return 0 if $v eq 'off';
    Exec::Log::log_action('WARNING', {
        ACTION => 'run-deadline-invalid', VALUE => $v, USING => 'off',
    });
    return 0;
}

# The grace in seconds between SIGTERM and SIGKILL: run_deadline_grace, a
# whole number 0..300, default 5; anything else is logged and the default used.
sub run_deadline_grace ($config) {
    my $v = $config->{run_deadline_grace};
    return DEFAULT_RUN_DEADLINE_GRACE unless defined $v && length $v;
    return 0 + $v if $v =~ /\A[0-9]{1,3}\z/ && $v <= MAX_RUN_DEADLINE_GRACE;
    Exec::Log::log_action('WARNING', {
        ACTION => 'run-deadline-grace-invalid', VALUE => $v,
        USING  => DEFAULT_RUN_DEADLINE_GRACE . 's',
    });
    return DEFAULT_RUN_DEADLINE_GRACE;
}

# The deadline for one agent's run, as _dispatch_one options: (deadline =>
# $sec, deadline_grace => $sec), or () when none is sent.
#   sync:  sent when run_deadline is on or the caller gave $timeout. The
#          deadline is the dispatcher's wait for this agent (_read_timeout)
#          less the grace and RUN_DEADLINE_MARGIN, so the stopped reply arrives
#          before the dispatcher gives up; a caller's timeout can shorten it,
#          never lengthen it. At least 1.
#   async: sent only with the caller's $timeout (an async run has no read
#          timeout to follow); the deadline is $timeout.
sub run_deadline_for ($config, $name, $timeout, $async) {
    if ($async) {
        return () unless defined $timeout;
        return (deadline => 0 + $timeout, deadline_grace => run_deadline_grace($config));
    }
    return () unless defined $timeout || run_deadline_on($config);
    my $grace = run_deadline_grace($config);
    my $d = _read_timeout($config, $name) - $grace - RUN_DEADLINE_MARGIN;
    $d = $timeout if defined $timeout && $timeout < $d;
    $d = 1 if $d < 1;
    return (deadline => int($d), deadline_grace => $grace);
}

# The CA certificate (PEM) pinned in agent $name's registry entry, or undef
# when it has none (an ordinary agent of this dispatcher) or $name is not a
# registered agent.
sub _pinned_ca ($config, $name) {
    return unless defined $name && length $name;
    require Exec::Registry;
    return unless Exec::Registry::valid_agent_name($name);
    my $rec = eval {
        Exec::Registry::get_agent(hostname => $name, registry_dir => $config->{registry_dir})
    } or return;
    my $pem = $rec->{agent_ca};
    return (defined $pem && !ref $pem && length $pem) ? $pem : undef;
}

# A parsed CA certificate for SSL_ca, kept for the life of the process (the
# context that loads it takes its own reference).
my %X509_CACHE;
sub _x509_cached ($pem) {
    return $X509_CACHE{$pem} if $X509_CACHE{$pem};
    my $bio = Net::SSLeay::BIO_new(Net::SSLeay::BIO_s_mem()) or return;
    Net::SSLeay::BIO_write($bio, $pem);
    my $x509 = Net::SSLeay::PEM_read_bio_X509($bio);
    Net::SSLeay::BIO_free($bio);
    return $x509 ? ($X509_CACHE{$pem} = $x509) : undef;
}

# A served certificate that ends before the next maintenance run (the shipped
# ctrl-exec-maintenance.timer is every 4 h) counts as about to expire.
our $MAINTENANCE_INTERVAL = 4 * 3600;

# What a ping (or its failure) says about the certificate an agent serves
# (T-152). Updates the registry (`expiry` = the served certificate's expiry as
# last seen by a successful ping; `staged_expiry` cleared once the agent shows
# nothing staged) and marks the result:
#   cert_state    'expired' | 'expiring'   (absent for a healthy agent)
#   cert_expiry   the served expiry the state is about
#   staged_expiry a renewal staged on the agent and not yet adopted, if any
# An agent that serves an expired certificate cannot be pinged at all (the
# dispatcher verifies the agent's certificate), so the failed ping is the
# evidence only together with the recorded expiry: a TLS failure alone is not
# proof, a TLS failure with a recorded expiry in the past is.
sub _note_cert_state ($result, $name, $config, $target = undef, $default_port = undef) {
    my $dir = $config->{registry_dir};
    my $now = time();
    my $rec = eval { Exec::Registry::get_agent(hostname => $name,
        registry_dir => $dir) } // {};

    if (($result->{status} // '') eq 'ok') {
        my $served = $result->{expiry};
        my $epoch  = Exec::CertInfo::expiry_epoch($served);
        return unless defined $epoch;
        eval { Exec::Registry::update_cert_state(hostname => $name,
            served => $served, clear_staged => ($result->{staged} ? 0 : 1),
            serial_mismatch => 0,
            key_bits => $result->{cert_key_bits},
            mldsa => ($result->{mldsa} ? 1 : 0), version => $result->{version},
            registry_dir => $dir) };
        $result->{staged_expiry} = $rec->{staged_expiry}
            if $result->{staged} && defined $rec->{staged_expiry};
        # A staged renewal is adopted within the hour; only an agent with nothing
        # staged is left to expire.
        return if $result->{staged} && $epoch > $now;
        if    ($epoch <= $now)                         { $result->{cert_state} = 'expired' }
        elsif ($epoch - $now < $MAINTENANCE_INTERVAL)  { $result->{cert_state} = 'expiring' }
        $result->{cert_expiry} = $served if $result->{cert_state};
        return;
    }

    # The agent refused this dispatcher's serial (T-164): recorded for doctor,
    # which names the agent and how to recover it.
    if (($result->{error} // '') =~ /serial mismatch/) {
        eval { Exec::Registry::update_cert_state(hostname => $name, serial_mismatch => 1,
            registry_dir => $dir) };
        return;
    }
    return unless ($result->{error} // '') =~ /^TLS handshake/;

    # The handshake failed, so the ping said nothing about the certificate.
    # What the agent serves decides (T-155): read it from a probe connection.
    # The registry's stored expiry can be wrong (0.14.22 recorded expiries of
    # certificates the agent never served), so it is only the fallback for when
    # the served certificate cannot be read.
    my $served = defined $target
        ? _read_served_cert(parse_host($target, $default_port // $DEFAULT_PORT)) : undef;
    my ($expiry, $epoch);
    if ($served && defined($epoch = Exec::CertInfo::expiry_epoch($served->{not_after}))) {
        $expiry = $served->{not_after};
        # The served certificate is the agent's real expiry: record it.
        eval { Exec::Registry::update_cert_state(hostname => $name, served => $expiry,
            registry_dir => $dir) };
        $result->{cert_serial}     = $served->{serial}     if length($served->{serial} // '');
        $result->{cert_not_before} = $served->{not_before} if length($served->{not_before} // '');
        $result->{cert_source}     = 'served';
    }
    else {
        $expiry = $rec->{expiry};
        $epoch  = Exec::CertInfo::expiry_epoch($expiry);
        $result->{cert_source} = 'registry';
    }
    unless (defined $epoch && $epoch <= $now) {
        delete $result->{cert_source};
        return;
    }
    $result->{cert_state}  = 'expired';
    $result->{cert_expiry} = $expiry;
    $result->{staged_expiry} = $rec->{staged_expiry} if defined $rec->{staged_expiry};
    return;
}

# The certificate an agent presents, read on a connection of its own (T-155):
# { not_after, not_before, serial } or undef. A seam over
# Exec::TLS::read_served_cert, which explains why this is safe: verification is
# off and nothing is sent, so the result is for reporting the served expiry
# and for nothing else.
sub _read_served_cert ($host, $port) {
    require Exec::TLS;
    return Exec::TLS::read_served_cert($host, $port);
}

# Returns true if the cert should be renewed.
# Renewal is due when remaining validity is less than half of cert_days.
# Returns false (safe default) if the expiry string cannot be parsed.
sub _renewal_due ($expiry_str, $cert_days) {
    my $expiry_epoch = Exec::CertInfo::expiry_epoch($expiry_str);
    return 0 unless defined $expiry_epoch;

    my $remaining  = $expiry_epoch - time();
    my $half_life  = ($cert_days / 2) * 86400;
    return $remaining < $half_life ? 1 : 0;
}

# The certificate algorithm this dispatcher issues (T-154): cert_algorithm of
# $config, rsa when unset. A malformed value dies (load_config refuses it
# first).
sub target_algorithm ($config) {
    return Exec::CertAlg::parse_setting(ref $config eq 'HASH' ? $config->{cert_algorithm} : undef);
}

# The refusal of a renewal (or pairing) of an agent that cannot take an ML-DSA
# certificate while cert_algorithm = ml-dsa (T-154). $r holds what its ping
# reported (version).
# Record (or, with $err undef, clear) why the last key change of agent $name
# failed. Best effort: a registry that cannot be written is logged.
sub _note_key_change ($config, $name, $err) {
    require Exec::Registry;
    eval {
        Exec::Registry::update_cert_state(hostname => $name, registry_dir => $config->{registry_dir},
            (defined $err ? (key_change_error => $err) : (clear_key_change_error => 1)));
        1;
    } or Exec::Log::log_action('WARNING', { ACTION => 'cert-algorithm', AGENT => $name,
        RESULT => 'not-recorded', ERROR => ($@ =~ s/\s+\z//r) });
    return;
}

# The fix for a recorded key-change refusal, from the refusal itself: the
# dispatchers it names for an agent also paired elsewhere, else the refusal's
# own instruction.
sub _key_change_fix ($name, $err) {
    if ($err =~ /also paired with dispatcher\(s\) (.+?), which verify/) {
        my @ids = split /,\s*/, $1;
        return "on $name: " . join('; ', map { "sudo ctrl-exec-agent remove-dispatcher $_" } @ids)
             . ' (or pair ' . join(', ', @ids) . ' again after the change),'
             . ' then: sudo ctrl-exec-dispatcher maintain';
    }
    if ($err =~ /cannot (?:make|take) (?:ML-DSA|an ML-DSA)/) {
        return "upgrade $name to OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later,"
             . ' then: sudo ctrl-exec-dispatcher maintain';
    }
    return "resolve the refusal above, then: sudo ctrl-exec-dispatcher maintain";
}

sub mldsa_refusal ($name, $r = {}) {
    my $v = (ref $r eq 'HASH' && defined $r->{version} && !ref $r->{version}) ? $r->{version} : 'unknown';
    return "renewal refused: agent '$name' cannot take an ML-DSA certificate"
         . " (cert_algorithm = ml-dsa): it needs OpenSSL 3.5 or later and ctrl-exec-agent"
         . " 0.14.28 or later; it reports version $v and no ML-DSA capability";
}

# The agents that keep this dispatcher's fleet from being all ML-DSA (T-154),
# from the registry (what the last ping or maintain recorded):
#   [ { agent, cert_algorithm, mldsa (0|1|undef), version, reason } ]
# Empty when every agent is ml-dsa. Listed whatever the setting, so a fleet can
# be checked before it is turned on.
sub mldsa_blockers ($config) {
    require Exec::Registry;
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $config->{registry_dir}) } // [];
    my @out;
    for my $r (sort { ($a->{hostname} // '') cmp ($b->{hostname} // '') } @$agents) {
        my $name = $r->{hostname} // next;
        my $alg  = Exec::Registry::cert_algorithm($r);
        my $pin  = defined $r->{agent_ca} && length $r->{agent_ca};
        next if $alg eq Exec::CertAlg::MLDSA && !$pin;
        my $reason = $pin
            ? 'keeps a certificate another dispatcher issued (pinned CA); that dispatcher renews it'
            : !defined $r->{mldsa}
            ? 'capability not known yet (no ping since 0.14.28); run ced ping or maintain'
            : !$r->{mldsa}
            ? 'cannot take an ML-DSA certificate: needs OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later'
            : defined $r->{cert_algorithm_staged}
            ? "a key change to $r->{cert_algorithm_staged} is staged; it is adopted when the agent restarts"
            : defined $r->{key_change_error}
            ? "its key change to ML-DSA failed (" . ($r->{key_change_error_at} // '?') . "): $r->{key_change_error}"
            : 'can take ML-DSA; moves at its next renewal (ced maintain) once cert_algorithm = ml-dsa';
        my $fix = defined $r->{mldsa} && !$r->{mldsa}
            ? "upgrade $name to OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later,"
              . ' then: sudo ctrl-exec-dispatcher maintain'
            : !$pin && defined $r->{mldsa} && !defined $r->{cert_algorithm_staged}
              && defined $r->{key_change_error}
            ? _key_change_fix($name, $r->{key_change_error})
            : 'sudo ctrl-exec-dispatcher maintain';
        push @out, {
            agent          => $name,
            cert_algorithm => $alg,
            mldsa          => (defined $r->{mldsa} ? ($r->{mldsa} ? 1 : 0) : undef),
            version        => $r->{agent_version},
            reason         => $reason,
            fix            => $fix,
        };
    }
    return \@out;
}

# One line for a blocker (maintain, doctor).
sub mldsa_blocker_line ($b) {
    return "$b->{agent}: certificate " . $b->{cert_algorithm}
         . ', ML-DSA capable ' . (!defined $b->{mldsa} ? 'unknown' : $b->{mldsa} ? 'yes' : 'no')
         . ', version ' . ($b->{version} // 'unknown') . " - $b->{reason}";
}

# Perform cert renewal for a single agent over the existing mTLS connection.
# POSTs /renew to get a CSR, signs it, POSTs /renew-complete to deliver.
# Updates the registry expiry on success. Dies on any failure.
#
# Key change (T-154): when the agent's certificate algorithm (the one this
# connection used) is not cert_algorithm, /renew asks for a new key of
# cert_algorithm; the CSR must be of it (sign_csr refuses anything else), the
# CA of that algorithm signs, and /renew-complete delivers that CA and this
# dispatcher's certificate serial of that algorithm, which the agent stages
# with its new key until it restarts. The registry marks the agent as of the
# new algorithm only when it presents the new certificate (_build_ua).
sub _renew_one (%opts) {
    my $host   = $opts{host};
    my $port   = $opts{port};
    my $name   = $opts{name} // $host;   # registry key for the expiry update
    my $config = $opts{config};
    my $reqid  = $opts{reqid};

    require Exec::CA;
    require Exec::Registry;

    Exec::Log::log_action('INFO', {
        ACTION => 'renew',
        TARGET => "$host:$port",
        REQID  => $reqid,
        STATUS => 'starting',
    });

    my $ua = _build_ua($config, $name, $host, $port);
    # algorithm: a staged key change delivered again (T-164) keeps its own
    # algorithm, whatever cert_algorithm is now.
    my $target  = $opts{algorithm} // target_algorithm($config);
    my $current = ($ua->{exec_algorithm} // {})->{use} // Exec::CertAlg::RSA;
    my $key_change = $target ne $current;

    # Request CSR from agent
    my $resp = $ua->post(
        "https://$host:$port/renew",
        'Content-Type' => 'application/json',
        Content        => encode_json({ reqid => $reqid,
            ($key_change ? (cert_algorithm => $target) : ()) }),
    );
    if (defined(my $iderr = _identity_error($ua))) { die "renew refused: $iderr\n" }
    die "renew request failed: " . $resp->status_line unless $resp->is_success;

    my $data = _json_hash($resp->content)
        or die "invalid JSON in renew response";
    if (($data->{status} // '') eq 'error') {
        (my $why = $data->{error} // 'no reason given') =~ s/\s+/ /g;
        die "agent refused the renewal: $why\n";
    }
    my $csr_pem = $data->{csr} or die "no CSR in renew response";
    die "renew refused: the agent did not make a new key for the change to "
        . Exec::CertAlg::label($target) . " (ctrl-exec-agent older than 0.14.28?)\n"
        if $key_change && !$data->{key_change};

    # Sign the CSR, binding the subject CN to the agent's known identity: the
    # CN recorded in its registry entry (T-109), else its registry name (the
    # pairing invariant). The connection above has just checked the agent
    # presented that CN, and a renamed agent keeps its CN, so it renews too.
    # This stops a compromised agent returning a CSR for a different identity
    # and having it signed - the renewal would then fail closed rather than
    # mint a cert that impersonates another host.
    my $cert_pem = Exec::CA::sign_csr(
        csr_pem     => $csr_pem,
        ca_dir      => $config->{ca_dir} // Exec::DispatcherConfig::conf_dir(),
        days        => Exec::CA::cert_days($config),
        expected_cn => ($ua->{exec_identity} // {})->{expected} // $name,
        algorithm   => $target,
    );
    my $ca_pem = Exec::CA::read_ca_cert(
        ca_dir    => $config->{ca_dir} // Exec::DispatcherConfig::conf_dir(),
        algorithm => $target,
    );
    # The agent trusts this dispatcher, after the change, by the serial of its
    # certificate of the new algorithm.
    my %change;
    if ($key_change) {
        my ($disp_cert) = Exec::CertAlg::dispatcher_pair($config, $target);
        my $serial = Exec::CertInfo::serial_from_path($disp_cert) // '';
        die "cannot read the serial of this dispatcher's " . Exec::CertAlg::label($target)
            . " certificate $disp_cert\n" unless length $serial;
        %change = (cert_algorithm => $target, dispatcher_serial => $serial);
    }

    # Deliver new cert
    my $resp2 = $ua->post(
        "https://$host:$port/renew-complete",
        'Content-Type' => 'application/json',
        Content        => encode_json({
            cert  => $cert_pem,
            ca    => $ca_pem,
            reqid => $reqid,
            %change,
        }),
    );
    if (defined(my $iderr = _identity_error($ua))) { die "renew refused: $iderr\n" }
    die "renew-complete failed: " . $resp2->status_line unless $resp2->is_success;

    # The agent answers HTTP 200 whether or not it staged the certificate; a
    # refusal (it does not verify, wrong key, cannot write) is in the body as
    # {"status":"error","error":...}. Treat that as a failed renewal: nothing
    # is recorded as the agent's expiry, and the caller logs and counts it
    # (T-150). A body that is not JSON, or has no status, is an older or
    # unknown agent's success reply and is accepted as before.
    my $reply = _json_hash($resp2->content);
    if (ref $reply eq 'HASH' && ($reply->{status} // '') eq 'error') {
        my $why = $reply->{error} // 'no reason given';
        $why =~ s/\s+/ /g;
        die "agent refused the renewed certificate: $why\n";
    }

    # Extract new expiry and update registry by the canonical name (not the
    # resolved connect address, which under lookup_by=ip would create a stray
    # IP-keyed record).
    my $expiry = _extract_expiry($cert_pem) // 'unknown';
    # The agent has only STAGED this certificate: it serves the old one until its
    # next restart (T-151), so record it as staged. The served expiry is recorded
    # from the next ping that sees it.
    # A key change records the serial it delivered (T-164): no rotation of that
    # algorithm starts until the agent has adopted it (Exec::Rotation).
    Exec::Registry::update_cert_state(hostname => $name, staged => $expiry,
        ($key_change ? (staged_algorithm => $target,
                        key_change_serial => $change{dispatcher_serial}) : ()),
        registry_dir => $config->{registry_dir});

    Exec::Log::log_action('INFO', {
        ACTION => 'renew-complete',
        TARGET => "$host:$port",
        REQID  => $reqid,
        EXPIRY => $expiry,
        ($key_change ? (KEY_CHANGE => "$current->$target",
                        DISPATCHER_SERIAL => $change{dispatcher_serial}) : ()),
    });
}

# Extract notAfter date string from a PEM cert via openssl subprocess.
sub _extract_expiry ($cert_pem) {
    return Exec::CertInfo::expiry_from_pem($cert_pem);
}

1;
