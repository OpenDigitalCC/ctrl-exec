package Exec::Maintain;

# One `ctrl-exec-dispatcher maintain` pass (T-033: moved here from the CLI,
# which keeps the options and the printing). Periodic, hands-free maintenance -
# intended to be run by a systemd timer as root (it needs the CA key to sign
# renewals). It drives both halves of the cert lifecycle without operator
# involvement:
#   1. Pings every registered agent. ping_all() checks each cert against half-life
#      and, when due, runs the renewal exchange (POST /renew -> sign -> POST
#      /renew-complete). The agent stages the new cert and adopts it on its next
#      restart (its own renew timer triggers that).
#   2. Rotates the dispatcher's own cert when it nears expiry, broadcasts the new
#      serial to agents (finishing an interrupted rotation), expires agents long
#      out of contact, and retires the previous serial once the overlap window
#      has passed.
# Each phase is independent: a failure in one is logged and does not stop the rest.
# Failed phases are collected and reported in the run's report ("failed", always
# present, empty when all passed); the CLI exits 1 when it is not empty.

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use Exec::Log      qw();
use Exec::Engine   qw();
use Exec::Registry qw();
use Exec::Rotation qw();
use Exec::RunStore qw();
use Exec::Pairing  qw();

# run(config => $config, port => $port, resolve_hosts => $code)
#
# resolve_hosts turns the registered names into the targets to connect to (the
# CLI's _resolve_dispatch_hosts: lookup_by, port, the readable-key check); it
# runs inside the ping phase, so a die there fails that phase only.
#
# Returns the report:
#   ok, agents (count), pinged, failed [phase], renewed [agent],
#   renew_failed [{agent, error}], rotate {rotated, serial, error, deferred,
#   mldsa {...}}, expired, retired, purged, cert_expired [rec],
#   cert_expiring [rec], expired_lines [text], expiring_lines [text],
#   cert_algorithm, mldsa_blockers [blocker]
# Everything it logs is logged before it returns.
sub run (%opts) {
    my $config = $opts{config};
    my $resolve = $opts{resolve_hosts} // sub ($h) { $h };

    my $agents = eval { Exec::Registry::list_agents() } // [];
    my @hosts  = map { $_->{hostname} } grep { defined $_->{hostname} } @$agents;

    my @failed;
    my $pinged = 0;
    my (@renewed, @renew_failed, @cert_expired, @cert_expiring);
    if (@hosts) {
        my $results = eval {
            Exec::Engine::ping_all(
                hosts  => $resolve->(\@hosts),
                config => $config,
                port   => $opts{port},
            );
        };
        if ($@) {
            Exec::Log::log_action('ERR', { ACTION => 'maintain', PHASE => 'ping', ERROR => $@ });
            push @failed, 'ping';
        }
        else {
            $pinged = scalar @$results;
            # ping_all marks a renewal it ran: renewed => 1, or renew_error => $str.
            for my $r (grep { ref $_ eq 'HASH' } @$results) {
                my $who = $r->{host} // $r->{name} // '';
                push @renewed, $who if $r->{renewed};
                push @renew_failed, { agent => $who, error => $r->{renew_error} }
                    if defined $r->{renew_error};
                # An agent whose served certificate has expired, or will before
                # the next run (T-152).
                my $cs = $r->{cert_state} // next;
                my $rec = { agent => $who, expiry => $r->{cert_expiry} };
                $rec->{serial} = $r->{cert_serial} if defined $r->{cert_serial};
                $rec->{source} = $r->{cert_source} if defined $r->{cert_source};
                $rec->{staged_expiry} = $r->{staged_expiry} if defined $r->{staged_expiry};
                push @{ $cs eq 'expired' ? \@cert_expired : \@cert_expiring }, $rec;
            }
        }
    }

    # The dispatcher's own cert lifecycle (the one-shot checks the pairing
    # listener also runs at startup), each guarded independently. The run-store
    # purge runs here too: expired async run records were previously reaped only
    # when a client happened to GET /status, so a workload that rarely polls let
    # the store grow unbounded and then paid an O(records) sweep on a
    # latency-sensitive request. On the timer it is decoupled from request latency.
    my %out;    # each phase's return value, for the report
    for my $step (
        [ 'rotate',    sub { Exec::Rotation::check_and_rotate(config => $config) } ],
        [ 'broadcast', sub { Exec::Rotation::broadcast_serial(config => $config) } ],
        [ 'expire',    sub { Exec::Rotation::expire_stale_agents(config => $config) } ],
        [ 'retire',    sub { Exec::Rotation::retire_previous_serial(config => $config) } ],
        [ 'purge',    sub { Exec::RunStore::purge() } ],
    ) {
        next if eval { $out{ $step->[0] } = $step->[1]->(); 1 };
        Exec::Log::log_action('ERR',
            { ACTION => 'maintain', PHASE => $step->[0], ERROR => $@ });
        push @failed, $step->[0];
    }

    # The outcome of each step (T-100). rotate is check_and_rotate's hash; the
    # others are counts: expired = agents marked stale, retired = agents the old
    # serial was removed from, purged = run records removed.
    my $rotate = ref $out{rotate} eq 'HASH' ? $out{rotate} : {};
    my %rotate = (rotated => ($rotate->{rotated} ? 1 : 0));
    $rotate{serial} = $rotate->{serial} if $rotate{rotated} && defined $rotate->{serial};
    $rotate{error}  = $rotate->{error}  if defined $rotate->{error};
    $rotate{deferred} = $rotate->{deferred} if ref $rotate->{deferred} eq 'HASH';   # T-164
    # The ML-DSA dispatcher certificate's own rotation (T-154), when in use.
    if (ref $rotate->{mldsa} eq 'HASH') {
        my $m = $rotate->{mldsa};
        $rotate{mldsa} = { rotated => ($m->{rotated} ? 1 : 0),
            ($m->{rotated} && defined $m->{serial} ? (serial => $m->{serial}) : ()),
            (defined $m->{error} ? (error => $m->{error}) : ()),
            (ref $m->{deferred} eq 'HASH' ? (deferred => $m->{deferred}) : ()) };
    }
    my ($expired, $retired, $purged) = map { $out{$_} && !ref $out{$_} ? $out{$_} + 0 : 0 }
        qw(expire retire purge);
    # A non-fatal rotation error is not a dead phase (failed stays "phases that
    # died") but the pass is not ok.
    my $ok = (@failed || defined $rotate{error} || defined(($rotate{mldsa} // {})->{error})) ? 0 : 1;

    # One line per agent whose served certificate has expired or is about to
    # (T-152), each naming the agent, the expiry and what recovers it.
    my (@expired_lines, @expiring_lines);
    for my $c (@cert_expired) {
        my $msg = cert_expired_message($c, $config);
        push @expired_lines, $msg;
        Exec::Log::log_action('ERR', { ACTION => 'cert-expired', AGENT => $c->{agent},
            EXPIRY => $c->{expiry}, (defined $c->{serial} ? (SERIAL => $c->{serial}) : ()),
            (defined $c->{staged_expiry} ? (STAGED => $c->{staged_expiry}) : ()),
            MESSAGE => $msg });
    }
    for my $c (@cert_expiring) {
        my $msg = cert_expiring_message($c, $config);
        push @expiring_lines, $msg;
        Exec::Log::log_action('WARNING', { ACTION => 'cert-expiring', AGENT => $c->{agent},
            EXPIRY => $c->{expiry}, MESSAGE => $msg });
    }

    # The agents that keep the fleet from being all ML-DSA (T-154), from what
    # this run recorded: listed whatever cert_algorithm is, so a fleet can be
    # checked before the setting is turned on.
    my $blockers = eval { Exec::Engine::mldsa_blockers($config) } // [];
    my $target   = eval { Exec::Engine::target_algorithm($config) } // 'rsa';

    Exec::Log::log_action('INFO', {
        ACTION => 'maintain', AGENTS => scalar @hosts, PINGED => $pinged,
        CERT_ALGORITHM => $target, MLDSA_BLOCKERS => scalar @$blockers,
        RENEWED => scalar @renewed, RENEW_FAILED => scalar @renew_failed,
        ROTATED => $rotate{rotated}, EXPIRED => $expired, RETIRED => $retired,
        PURGED => $purged,
        CERT_EXPIRED => scalar @cert_expired, CERT_EXPIRING => scalar @cert_expiring,
    });

    return {
        ok             => $ok,
        agents         => scalar @hosts,
        pinged         => $pinged,
        failed         => \@failed,
        renewed        => \@renewed,
        renew_failed   => \@renew_failed,
        rotate         => \%rotate,
        expired        => $expired,
        retired        => $retired,
        purged         => $purged,
        cert_expired   => \@cert_expired,
        cert_expiring  => \@cert_expiring,
        expired_lines  => \@expired_lines,
        expiring_lines => \@expiring_lines,
        cert_algorithm => $target,
        mldsa_blockers => $blockers,
    };
}

# The maintain line for an agent whose served certificate has expired (T-152).
# The dispatcher verifies the certificate an agent serves, so it cannot connect
# to the agent, and therefore cannot renew it: renewal needs that connection.
# A renewal the agent has staged is adopted by restarting it; otherwise only
# pairing it again recovers it.
sub cert_expired_message ($c, $config = undef) {
    my $msg = "Agent '$c->{agent}': its certificate expired on $c->{expiry}"
        . (($c->{source} // '') eq 'served' ? ' (read from the certificate it serves)' : '')
        . ', so this dispatcher can no longer connect to it or renew it.';
    if (defined $c->{staged_expiry}) {
        $msg .= " A renewed certificate (to $c->{staged_expiry}) is staged on the agent but not adopted:"
            . " on $c->{agent}: sudo systemctl restart ctrl-exec-agent (the agent's"
            . ' ctrl-exec-agent-renew.timer does this within the hour); if it stays unreachable, re-pair it.';
    }
    else {
        $msg .= " Re-pair it: on $c->{agent}: sudo ctrl-exec-agent request-pairing --dispatcher " . Exec::Pairing::dispatcher_address($config) . ','
            . ' then: sudo ctrl-exec-dispatcher approve <reqid>';
    }
    return $msg;
}

# The maintain line for an agent whose served certificate expires before the
# next run with no renewal staged (T-152).
sub cert_expiring_message ($c, $config = undef) {
    return "Agent '$c->{agent}': its certificate expires on $c->{expiry}, before the next"
        . ' maintenance run, and no renewed certificate is staged. Check the renewal errors above and'
        . " the agent's log; if renewal cannot succeed, re-pair it before then: on $c->{agent}:"
        . " sudo ctrl-exec-agent request-pairing --dispatcher " . Exec::Pairing::dispatcher_address($config) . ','
        . ' then: sudo ctrl-exec-dispatcher approve <reqid>';
}

1;
