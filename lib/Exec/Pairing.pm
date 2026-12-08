package Exec::Pairing;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use File::Path  qw(make_path);
use File::Temp  qw(tempfile);
use Fcntl       qw(:flock);
use JSON        qw(encode_json decode_json);
use POSIX       qw(strftime);
use Carp        qw(croak);
use Exec::CertInfo qw();
use Exec::CertAlg  qw();
use Exec::Digest   qw();
use Exec::FileUtil qw(slurp);
use Exec::Random   qw();
use Sys::Hostname qw(hostname);
use Exec::Pairing::Identity qw();

use Exec::RateLimit qw();
use Exec::Http      qw();
use Exec::DispatcherConfig qw();
use Exec::Paths ();


my $PAIRING_DIR = "$Exec::Paths::DISPATCHER_STATE_DIR/pairing";

# Upper bound on a pairing request body before we read it. The only legitimate
# body is a JSON wrapper around a CSR (itself capped at 10 KiB by sign_csr), so
# 64 KiB is generous. The pairing port is unauthenticated by design (bootstrap),
# so without this an attacker could declare a huge Content-Length and make the
# child buffer it - a memory-exhaustion DoS. Mirrors the operational server's
# pre-read cap.
my $MAX_PAIR_BODY = 64 * 1024;

# Cache of the dispatcher's served-cert serial, keyed by path + mtime. approve
# reads it on every approval; long-running interactive pairing mode re-forked
# openssl per approval. The cert changes only on rotation, which rewrites the
# file (new mtime) and invalidates the entry, so the cache is always correct.
my %DISP_SERIAL_CACHE;
sub _cached_disp_serial ($cert_path) {
    return '' unless defined $cert_path && -f $cert_path;
    my $mtime = (stat $cert_path)[9] // 0;
    my $c = $DISP_SERIAL_CACHE{$cert_path};
    return $c->{serial} if $c && $c->{mtime} == $mtime;
    my $serial = Exec::CertInfo::serial_from_path($cert_path) // '';
    $DISP_SERIAL_CACHE{$cert_path} = { mtime => $mtime, serial => $serial };
    return $serial;
}


# Build a rate-limit config hashref for the pairing port from the dispatcher
# config. The pairing port reuses the operational-port volume limiter
# (Exec::RateLimit); it is volume-only, since the pairing listener requires no
# client certificate and so has no TLS-handshake-failure (probe) vector.
#
# Recognised keys in ctrl-exec.conf:
#   pairing_rate_limit_disable = 1                  disable rate limiting
#   pairing_rate_limit_volume  = limit/window/block e.g. 10/60/300
#
# Absent or malformed values leave the Exec::RateLimit defaults in place.
# Returns a hashref suitable as the third argument to Exec::RateLimit::check.
sub build_rate_config ($config = undef) {
    $config //= {};

    my %rl;
    if ($config->{pairing_rate_limit_disable}
        && $config->{pairing_rate_limit_disable} =~ /^[1y]/i) {
        $rl{disabled} = 1;
    }

    if (my $raw = $config->{pairing_rate_limit_volume}) {
        if (my $t = Exec::RateLimit::parse_limit_spec($raw)) {
            @rl{qw(volume_limit volume_window volume_block)} = @$t;
        }
        # Malformed value: fall back to defaults silently.
    }

    return \%rl;
}

# Resolve this dispatcher's stable identity, delivered to agents at pairing and
# at cert rotation so they attribute and authorise per dispatcher. Explicit
# ctrl-exec.conf 'dispatcher_id' wins; otherwise the host's name. Sanitised to
# the agent's valid_dispatcher_id charset (start alphanumeric, then
# [A-Za-z0-9._-], capped at 64) so the agent never rejects it. Because the id is
# stable across cert rotation - it is not derived from the serial - the agent
# maps a rotated serial to the same identity, leaving trust and attribution
# undisturbed.
sub resolve_dispatcher_id ($config = undef) {
    $config //= {};
    my $id = $config->{dispatcher_id};
    $id = hostname() unless defined $id && length $id;
    $id //= '';
    $id =~ s/[^A-Za-z0-9._-]/-/g;   # map disallowed chars to hyphen
    $id =~ s/^[^A-Za-z0-9]+//;      # must start alphanumeric
    $id = substr($id, 0, 64);
    $id = 'dispatcher' unless length $id;
    return $id;
}

# The address an agent is told to re-pair against in the messages of
# maintain and doctor (T-155). The registry does not record the address an
# agent paired against, and ctrl-exec.conf has no address setting, so the one
# configured name is an explicit dispatcher_id; without one the placeholder
# stays (the hostname the id would default to is not known to be one the agent
# can reach). A value that is not a plain name is never put in a command.
sub dispatcher_address ($config = undef) {
    my $id = ref $config eq 'HASH' ? $config->{dispatcher_id} : undef;
    return (defined $id && $id =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/) ? $id : '<this-host>';
}

# Start pairing mode - listen on port for agent CSR requests
# Blocks until interrupted (SIGINT/SIGTERM)
sub run_pairing_mode (%opts) {
    my $port      = $opts{port}      // 7444;
    my $bind      = $opts{bind};   # undef/empty: every address
    my $on        = defined $bind && length $bind;
    my $ca_dir    = $opts{ca_dir}    // Exec::DispatcherConfig::conf_dir();
    my $cert      = $opts{cert}      or croak "cert required";
    my $key       = $opts{key}       or croak "key required";
    my $log_fn    = $opts{log_fn}    // sub {};
    my $max_queue = $opts{max_queue} // 10;
    my $rate_config = $opts{rate_limit} // {};
    # Absolute session timeout (seconds). When set, pairing mode auto-stops
    # after this many seconds so an unattended or backgrounded window cannot be
    # left open indefinitely. undef/0 means no timeout (legacy behaviour).
    my $timeout   = $opts{timeout};
    my $deadline  = ($timeout && $timeout > 0) ? time + $timeout : undef;
    # This dispatcher's stable identity, threaded to interactive approvals so
    # agents paired here record who paired them (see approve_request).
    my $dispatcher_id = $opts{dispatcher_id} // '';
    my $cert_days     = $opts{cert_days};
    # Queue directory; overridable so the listener can be exercised in tests
    # without writing under /var/lib.
    my $pairing_dir = $opts{pairing_dir} // $PAIRING_DIR;
    # The certificate algorithm this dispatcher issues (T-154). With ml-dsa the
    # listener also holds the ML-DSA dispatcher certificate (chained to the
    # ML-DSA CA): OpenSSL presents it to an agent whose OpenSSL offers ML-DSA,
    # and the RSA one to an older agent, which then hears why it is refused.
    require Exec::CertAlg;
    my $cert_alg = Exec::CertAlg::parse_setting($opts{cert_algorithm});
    my ($ml_cert, $ml_key) = ($opts{mldsa_cert} // Exec::CertAlg::mldsa_path($cert),
                              $opts{mldsa_key}  // Exec::CertAlg::mldsa_path($key));
    my (undef, $ml_ca) = Exec::CertAlg::ca_files($ca_dir, Exec::CertAlg::MLDSA);
    my $ml_chain;
    if ($cert_alg eq Exec::CertAlg::MLDSA) {
        Exec::CertAlg::assert_startable();
        for ($ml_cert, $ml_key, $ml_ca) {
            die "Cannot start pairing with cert_algorithm = ml-dsa: $_ does not exist"
              . " (sudo ctrl-exec-dispatcher maintain creates it)\n" unless -f $_;
        }
        $ml_chain = File::Temp->new(SUFFIX => '.crt', TMPDIR => 1, UNLINK => 1);
        print $ml_chain slurp($ml_cert), "\n", slurp($ml_ca);
        close $ml_chain;
    }
    my %own_cas = map { my $f = Exec::CertInfo::fingerprint_from_path($_); defined $f ? ($f => 1) : () }
        "$ca_dir/ca.crt", $ml_ca;

    make_path($pairing_dir) unless -d $pairing_dir;

    _expire_stale_requests($pairing_dir);

    require IO::Socket::SSL;
    require IO::Select;

    # The CA that issued the served certificate. Verified pairing (T-041): an
    # agent run with --dispatcher-fingerprint checks the listener's certificate
    # chains to the CA with that fingerprint, so the listener sends the CA
    # certificate after its own. When the CA cannot be used (absent, or it did
    # not issue the served cert) the listener serves as before and the banner
    # says verified pairing is unavailable.
    my $ca = ca_fingerprint(ca_dir => $ca_dir, cert => $cert);
    $log_fn->({ ACTION => 'pairing-ca-unavailable', REASON => $ca->{error} })
        unless $ca->{ok};

    # Pairing port: TLS server cert only, no client cert required
    require Exec::TLS;
    Exec::TLS::assert_pq_startable();   # tls_require_pq without ML-KEM (T-153)
    my $server = IO::Socket::SSL->new(
        (defined $bind && length $bind ? (LocalAddr => $bind) : ()),
        LocalPort       => $port,
        Listen          => 5,
        ReuseAddr       => 1,
        SSL_cert_file   => $cert,
        SSL_key_file    => $key,
        SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
        (($ca->{ok} || $ml_chain) ? (SSL_create_ctx_callback => sub ($ctx) {
            _add_chain_cert($ctx, $ca->{ca_file}) if $ca->{ok};
            _add_mldsa_cert($ctx, $ml_chain->filename, $ml_key) if $ml_chain;
        }) : ()),
        Exec::TLS::hardening(),
    ) or die _bind_failure($bind, $port);
    # The port actually bound: the same as asked for, except for port 0 (any
    # free port, which the tests use), where the log and banner show the real one.
    $port = $server->sockport;

    # Fingerprint of the certificate this listener presents, read from the same
    # file it was just loaded from (and once, so a rotation that rewrites the
    # file mid-session cannot make it disagree with what agents see). The v2
    # pairing code binds to it; see Exec::Digest.
    my $cert_fpr = Exec::CertInfo::fingerprint_from_path($cert)
        // die "Cannot fingerprint the pairing certificate '$cert'\n";

    $log_fn->({ ACTION => 'pairing-mode-start', PORT => $port,
        ($on ? (BIND => $bind) : ()) });
    # The listener is bound and serving: a detached start reports this to its
    # parent (ctrl-exec-dispatcher pairing-mode start).
    $opts{on_ready}->() if $opts{on_ready};

    my $interactive = -t STDIN;
    local $| = 1 if $interactive;  # unbuffered output so prompts appear immediately

    my $where = ($on ? "$bind " : '') . "port $port";
    my $auto = $deadline ? " (auto-stops in ${timeout}s)" : "";
    if ($interactive) {
        print "Pairing mode active on $where$auto. Ctrl-C or 'quit' to stop.\n";
    }
    else {
        print "Pairing mode active on $where$auto. Ctrl-C to stop.\n";
    }
    # With cert_algorithm = ml-dsa an agent that can pair here sees the ML-DSA
    # chain, so the fingerprint to pin is the ML-DSA CA's (T-154).
    my $banner_ca = $ml_chain
        ? ca_fingerprint(ca_dir => $ca_dir, cert => $ml_cert, algorithm => Exec::CertAlg::MLDSA)
        : $ca;
    print "$_\n" for verified_pairing_lines($banner_ca, $port, $bind);
    if ($interactive) {
        print "Waiting for pairing requests...\n";
    }
    else {
        print "Use 'ctrl-exec-dispatcher list-requests' to see pending requests.\n";
    }

    # Stop reason is set by a signal, the deadline, or the interactive 'quit'
    # command; the loop exits on it and a single cleanup path logs and returns
    # (so the caller can reap its renewal-check child on every exit).
    my $stopped = '';
    # local: the handlers end with this sub, so after it returns a signal
    # reaches the caller's own handling (it reaps the renewal-check child).
    my $stop = sub { $stopped ||= 'signal'; };
    local @SIG{qw(INT TERM)} = ($stop, $stop);
    # A peer that closes mid-handshake must not kill the listener (T-157): the
    # write to it fails with EPIPE instead of raising SIGPIPE. Local, so the
    # caller's disposition returns with the sub.
    local $SIG{PIPE} = 'IGNORE';

    my $sel = IO::Select->new($server);
    $sel->add(\*STDIN) if $interactive;

    # Per-IP rate-limit state for the pairing port, kept in the parent loop.
    my %rate_state;
    # The per-connection handler children still running (T-163): every stop
    # path sends them TERM, so none outlives the listener waiting for an
    # approval that can no longer come.
    my %kids;

    while (!$stopped) {
        # Poll at most every 5 seconds to reap finished children, but never
        # sleep past the session deadline.
        my $wait = 5;
        if ($deadline) {
            my $remaining = $deadline - time;
            if ($remaining <= 0) { $stopped = 'timeout'; last; }
            $wait = $remaining if $remaining < $wait;
        }
        my @ready = $sel->can_read($wait);
        last if $stopped;   # a signal arrived during can_read

        while ((my $k = waitpid(-1, POSIX::WNOHANG())) > 0) { delete $kids{$k} }

        for my $fh (@ready) {
            if ($fh == $server) {
                # Incoming pairing connection
                my $conn = $server->accept or next;
                my $peer_ip = $conn->peerhost // 'unknown';

                # Per-IP rate limit (volume) before forking, mirroring the
                # operational port. Exec::RateLimit::check logs the block.
                if (Exec::RateLimit::check($peer_ip, \%rate_state, $rate_config)) {
                    $conn->close(SSL_no_shutdown => 1);
                    next;
                }
                Exec::RateLimit::record_connection($peer_ip, \%rate_state);

                my $pid = fork();
                if (!defined $pid) {
                    warn "fork failed: $!\n";
                    $conn->close;
                    next;
                }
                if ($pid == 0) {
                    $server->close;
                    # T-163: TERM (the listener stopping) or INT (Ctrl-C to the
                    # terminal's process group) ends a handler at once. Before
                    # its request is queued there is nothing to deny: it exits.
                    # After, the waiting loop denies the request with the reason
                    # and tells the agent.
                    my $stop_state = { stop => 0, queued => 0 };
                    @SIG{qw(INT TERM)} = (sub {
                        $stop_state->{stop} = 1;
                        POSIX::_exit(0) unless $stop_state->{queued};
                    }) x 2;
                    # The v2 code binds to the certificate presented on THIS
                    # connection: with cert_algorithm = ml-dsa that is the RSA
                    # or the ML-DSA one (T-154).
                    my $served_fpr = _served_cert_fpr($conn) // $cert_fpr;
                    _handle_pair_request($conn, $peer_ip, $log_fn, $max_queue, $pairing_dir, $served_fpr,
                        { cert_algorithm => $cert_alg, own_cas => \%own_cas, stop => $stop_state });
                    $conn->close;
                    exit 0;
                }
                $kids{$pid} = 1;
                $conn->close(SSL_no_shutdown => 1);

                if ($interactive) {
                    # Wait (bounded) for the child to write the new queue file,
                    # then prompt. The child writes it early in
                    # _handle_pair_request (before it blocks awaiting approve/deny),
                    # so polling for the file to appear normally returns in tens of
                    # milliseconds - faster than the old fixed 1s sleep, and more
                    # robust than a timing assumption: it waits (up to ~1s) until
                    # the request is actually queued, without complicating the
                    # fork/select loop with a child->parent pipe. A rejected
                    # request (no file written) simply falls through at the cap.
                    my $before = () = glob "$pairing_dir/*.json";
                    for (1 .. 20) {
                        last if (() = glob "$pairing_dir/*.json") > $before;
                        select undef, undef, undef, 0.05;
                    }
                    _interactive_prompt($log_fn);
                }
            }
            elsif ($interactive) {
                # Operator typed a command
                my $line = <STDIN>;
                unless (defined $line) {
                    # EOF on STDIN - drop back to non-interactive
                    $sel->remove(\*STDIN);
                    $interactive = 0;
                    next;
                }
                chomp $line;
                $line =~ s/^\s+|\s+$//g;
                next unless length $line;

                if ($line eq 'quit' || $line eq 'q') {
                    $stopped = 'quit';
                    last;
                }
                elsif ($line eq 'list' || $line eq 'l') {
                    _interactive_prompt($log_fn);
                }
                elsif ($line =~ /^a(\d+)$/) {
                    _interactive_approve($1, $log_fn, $dispatcher_id, $cert, $cert_days, $cert_alg);
                }
                elsif ($line =~ /^d(\d+)$/) {
                    _interactive_deny($1, $log_fn);
                }
                elsif ($line =~ /^[aA]$/) {
                    # Shorthand approve when only one request pending
                    my $reqs = list_requests();
                    if (@$reqs == 1) {
                        _do_approve($reqs->[0]{id}, $log_fn, $dispatcher_id, $cert, $cert_days, $cert_alg);
                    }
                    elsif (@$reqs == 0) {
                        print "No pending requests.\n";
                    }
                    else {
                        print "Multiple requests pending - use a1, a2, etc.\n";
                        _print_queue($reqs);
                    }
                }
                elsif ($line =~ /^[dD]$/) {
                    # Shorthand deny when only one request pending
                    my $reqs = list_requests();
                    if (@$reqs == 1) {
                        _do_deny($reqs->[0]{id}, $log_fn);
                    }
                    elsif (@$reqs == 0) {
                        print "No pending requests.\n";
                    }
                    else {
                        print "Multiple requests pending - use d1, d2, etc.\n";
                        _print_queue($reqs);
                    }
                }
                elsif ($line eq 's' || $line eq 'skip') {
                    print "Skipped. Request remains pending.\n";
                }
                else {
                    print "Unknown command '$line'. Commands: a/d/s/list/quit or a1/d1 for multiple.\n";
                }
            }
        }
    }

    # Single cleanup path for every stop reason (signal, deadline, or quit).
    # Handlers still waiting deny their requests (T-163); they are reaped here,
    # within a bound, so the listener returns with none left behind.
    _stop_handlers(\%kids);
    if ($stopped eq 'timeout') {
        print "\nPairing mode timed out after ${timeout}s. Stopped.\n";
        $log_fn->({ ACTION => 'pairing-mode-timeout', PORT => $port });
    }
    else {
        print "\nPairing mode stopped.\n";
        $log_fn->({ ACTION => 'pairing-mode-stop' });
    }
    return $stopped;
}

# Send TERM to the listener's handler children still running and reap them,
# waiting at most about 3 seconds (T-163). A handler denies its queued request
# ("pairing listener stopped") and exits on TERM, so this normally returns in
# milliseconds.
sub _stop_handlers ($kids) {
    delete $kids->{$_} for grep { waitpid($_, POSIX::WNOHANG()) != 0 } keys %$kids;
    return unless %$kids;
    kill 'TERM', keys %$kids;
    for (1 .. 60) {
        delete $kids->{$_} for grep { waitpid($_, POSIX::WNOHANG()) != 0 } keys %$kids;
        last unless %$kids;
        select undef, undef, undef, 0.05;
    }
}

# The ca_fingerprint() options for this dispatcher's config: the CA an agent
# pins for verified pairing. With cert_algorithm = ml-dsa it is the ML-DSA CA,
# whose certificate the listener presents to a capable agent (T-154). Used by
# `ca-fingerprint` and the pairing-mode banner (moved from the CLI, T-033).
sub ca_fingerprint_opts ($config) {
    require Exec::CertAlg;
    my $alg = eval { Exec::CertAlg::parse_setting($config->{cert_algorithm}) } // Exec::CertAlg::RSA;
    return (ca_dir => Exec::DispatcherConfig::conf_dir(), cert => $config->{cert})
        unless $alg eq Exec::CertAlg::MLDSA;
    return (ca_dir => Exec::DispatcherConfig::conf_dir(), algorithm => $alg,
            cert => Exec::CertAlg::mldsa_path($config->{cert} // ''));
}

# The SHA-256 fingerprint of this dispatcher's CA certificate ($ca_dir/ca.crt,
# the CA that signs agent certificates and is delivered to them at pairing),
# for verified pairing (T-041). It is stable across rotation of the dispatcher
# certificate, which the same CA reissues. When cert is given, the CA must have
# issued it - otherwise an agent checking the fingerprint could never pair, and
# the fingerprint is not offered.
# Returns { ok => 1, fpr => '<64 hex>', ca_file => $path }
#      or { ok => 0, error => '...' }
#
# algorithm => 'ml-dsa' (T-154): the ML-DSA CA, which issues the certificate the
# listener presents to an agent of 0.14.28 or later with OpenSSL 3.5 (cert
# must then be the ML-DSA dispatcher certificate).
sub ca_fingerprint (%opts) {
    my $ca_dir  = $opts{ca_dir} // Exec::DispatcherConfig::conf_dir();
    require Exec::CertAlg;
    my $ca_file = (Exec::CertAlg::ca_files($ca_dir, $opts{algorithm} // Exec::CertAlg::RSA))[1];
    return { ok => 0, error => "no CA certificate at $ca_file" } unless -f $ca_file;
    my $fpr = Exec::CertInfo::fingerprint_from_path($ca_file)
        // return { ok => 0, error => "cannot read the CA certificate $ca_file" };
    if (defined(my $cert = $opts{cert})) {
        my $out = `openssl verify -CAfile \Q$ca_file\E \Q$cert\E 2>&1`;
        return { ok => 0, error => "the served certificate $cert was not "
                                 . "issued by the CA $ca_file" }
            unless $? == 0;
    }
    return { ok => 1, fpr => $fpr, ca_file => $ca_file };
}

# The address agents reach a listener bound to $bind by: that address, unless it
# is a wildcard or unset (then undef, and the caller names this host).
sub _reach_host ($bind) {
    return if !defined $bind || $bind eq '' || $bind =~ /^(?:0\.0\.0\.0|::|\[::\])$/;
    return $bind;
}

# The error for a listener that could not bind: the system error, the address
# and port tried, and what usually holds a port.
sub _bind_failure ($bind, $port) {
    my $err  = $! ? "$!" : ($IO::Socket::SSL::SSL_ERROR || $@ || 'unknown error');
    my $addr = (defined $bind && length $bind) ? $bind : '*';
    return "Cannot start pairing server on $addr:$port: $err\n"
         . "  Another pairing listener, or a container publishing the port, may hold it:\n"
         . "      ss -ltnp 'sport = :$port'\n"
         . "  Pair on another address or port with --bind <address> and --port <n>"
         . " (or pairing_bind / pairing_port in the config).\n";
}

# The agent command for verified pairing with this dispatcher, ready to paste.
# The host is this host's name, which the operator may need to replace with the
# name or address the agent reaches it by.
sub agent_pairing_command ($fpr, $port = 7444, $host = undef) {
    $host = hostname() unless defined $host && length $host;
    return "ctrl-exec-agent request-pairing --dispatcher $host"
         . ($port == 7444 ? '' : " --port $port")
         . ' --dispatcher-fingerprint '
         . Exec::CertInfo::format_sha256_fingerprint($fpr);
}

# Banner lines about verified pairing for the pairing-mode start: the CA
# fingerprint and the agent command, or why they are unavailable. $ca is the
# result of ca_fingerprint.
sub verified_pairing_lines ($ca, $port = 7444, $bind = undef) {
    return ("Verified pairing unavailable: $ca->{error}.") unless $ca->{ok};
    return (
        'Dispatcher CA fingerprint: '
            . Exec::CertInfo::format_sha256_fingerprint($ca->{fpr}),
        'On the agent (verified pairing; use it on any untrusted network):',
        '    ' . agent_pairing_command($ca->{fpr}, $port, scalar(_reach_host($bind))),
    );
}

# Add the ML-DSA dispatcher certificate to a listener's context beside the RSA
# one (T-154): $chain_file holds it followed by the ML-DSA CA certificate, sent
# as its chain (verified pairing). OpenSSL keeps one certificate per key type
# and presents the one the client's signature algorithms allow, ML-DSA first.
sub _add_mldsa_cert ($ctx, $chain_file, $key_file) {
    require Net::SSLeay;
    Net::SSLeay::CTX_use_certificate_chain_file($ctx, $chain_file)
        or die "Cannot load the ML-DSA dispatcher certificate for pairing\n";
    Net::SSLeay::CTX_use_PrivateKey_file($ctx, $key_file, Net::SSLeay::FILETYPE_PEM())
        or die "Cannot load the ML-DSA dispatcher key '$key_file' for pairing\n";
}

# The SHA-256 fingerprint (64 lowercase hex) of the certificate this side
# presented on a TLS connection, or undef.
sub _served_cert_fpr ($conn) {
    my $fpr = eval {
        my $ssl  = $conn->_get_ssl_object or return;
        my $x509 = Net::SSLeay::get_certificate($ssl) or return;   # owned by the SSL
        my $f = Net::SSLeay::X509_get_fingerprint($x509, 'sha256') // return;
        $f =~ s/://g;
        lc $f;
    };
    return (defined $fpr && $fpr =~ /\A[0-9a-f]{64}\z/) ? $fpr : undef;
}

# Add the CA certificate in $ca_file to the chain a TLS context sends after its
# own certificate (SSL_create_ctx_callback). The context takes ownership.
sub _add_chain_cert ($ctx, $ca_file) {
    require Net::SSLeay;
    my $bio = Net::SSLeay::BIO_new_file($ca_file, 'r')
        or die "Cannot open CA certificate '$ca_file'\n";
    my $x509 = Net::SSLeay::PEM_read_bio_X509($bio);
    Net::SSLeay::BIO_free($bio);
    die "Cannot read CA certificate '$ca_file'\n" unless $x509;
    Net::SSLeay::CTX_add_extra_chain_cert($ctx, $x509)
        or die "Cannot add CA certificate '$ca_file' to the pairing chain\n";
}

# Return list of pending requests sorted by received time
sub list_requests (%opts) {
    my $dir = $opts{pairing_dir} // $PAIRING_DIR;
    return [] unless -d $dir;

    _expire_stale_requests($dir);

    my @requests;
    opendir my $dh, $dir or croak "Cannot open '$dir': $!";
    while (my $f = readdir $dh) {
        next unless $f =~ /^([a-f0-9]+)\.json$/;
        my $id   = $1;
        my $path = "$dir/$f";
        my $data = eval { decode_json(slurp($path)) };
        next if $@;
        push @requests, $data;
    }
    closedir $dh;

    return [ sort { $a->{received} cmp $b->{received} } @requests ];
}

# T-082: names of other registered agents whose registered address is the
# address this request came from. The same name is an ordinary re-pair (the
# record is simply replaced), so only another name counts.
sub agents_at_address ($req, %opts) {
    my $src = $req->{source_ip};
    return () unless defined $src && length $src;
    require Exec::Registry;
    # An unreadable registry gives no note rather than failing the listing.
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $opts{registry_dir}) } // [];
    my @names = sort map { $_->{hostname} }
        grep { defined $_->{ip} && $_->{ip} eq $src
               && lc($_->{hostname} // '') ne lc($req->{hostname} // '') } @$agents;
    return @names;
}

# The note shown beside a request whose address is another agent's registered
# one (list-requests, the interactive queue, approve). One line, or none.
sub replace_note_lines ($req, %opts) {
    my @o = agents_at_address($req, %opts) or return ();
    my $who = @o == 1 ? "$o[0] is" : join(', ', @o) . ' are';
    my $it  = @o == 1 ? 'it' : 'them';
    return $opts{approving}
        ? "  $who registered at this address; not removed (approve --replace removes $it)."
        : "$who registered at this address (approve --replace to remove $it)";
}

# Approve a pending request: sign CSR, deliver cert to waiting agent
# The agent's connection is held in a response file keyed by reqid
sub approve_request (%opts) {
    my $reqid       = $opts{reqid}       or croak "reqid required";
    my $ca_dir      = $opts{ca_dir}      // Exec::DispatcherConfig::conf_dir();
    my $pairing_dir = $opts{pairing_dir} // $PAIRING_DIR;
    my $log_fn      = $opts{log_fn}      // sub {};
    # This dispatcher's stable identity, delivered to the agent so it can key
    # permission and attribution on it (serials rotate; the identity does not).
    my $dispatcher_id = $opts{dispatcher_id} // '';
    # The cert this dispatcher actually presents to agents (ctrl-exec.conf
    # 'cert'). Its serial is what the agent records and checks on every request,
    # so it MUST be read from the same file the dispatcher serves with - never a
    # hardcoded name. Required: callers pass $config->{cert}. A wrong/missing
    # path yields an empty serial, no trust entry, and a permanent "serial
    # mismatch", which the empty-serial warning below flags at approve time.
    my $dispatcher_cert = $opts{dispatcher_cert}
        or croak "dispatcher_cert required (the served cert path, ctrl-exec.conf 'cert')";
    # The algorithm this dispatcher issues now (T-154): the CA of that algorithm
    # signs, its certificate is delivered alone, and the serial the agent is told
    # to trust is that of this dispatcher's certificate of that algorithm.
    require Exec::CertAlg;
    my $cert_alg = Exec::CertAlg::parse_setting($opts{cert_algorithm});

    my $req_file = "$pairing_dir/$reqid.json";
    -f $req_file or croak "No pending request '$reqid'";

    my $req = decode_json(slurp($req_file));

    # T-135: approve only a request that is what the caller expected. Nothing
    # is signed, written or registered on a mismatch.
    my @mismatch = check_expectations($req, %{ $opts{expect} // {} });
    if (@mismatch) {
        $log_fn->({ ACTION => 'pair-approve-refused', REQID => $reqid,
            FIELDS => join(',', map { $_->{field} } @mismatch) });
        return { approved => 0, mismatch => \@mismatch };
    }

    # Dispatch-resolution preferences: operator override (approve flags) wins
    # over the agent-suggested/reported value in the request; then the default.
    my $lookup_by = _effective_lookup_by($opts{lookup_by}, $req->{lookup_by});
    # T-079: nobody chose a lookup_by and the name was found not to resolve at
    # queue time (recorded then, so no DNS here): register by IP.
    my $by_ip_default = 0;
    if (!defined $opts{lookup_by} && $lookup_by eq 'hostname'
        && Exec::Pairing::Identity::lookup_defaults_to_ip($req)) {
        $lookup_by     = 'ip';
        $by_ip_default = 1;
    }
    my $port      = _effective_port($opts{port}, $req->{port});
    # Registered by IP on that default: the address the request came from, the
    # one this dispatcher has seen work (the agent's self-reported IP may be on
    # another network), unless approve --ip names one.
    my $ip        = $by_ip_default
                  ? _effective_ip($opts{ip}, $req->{source_ip}, $req->{ip})
                  : _effective_ip($opts{ip}, $req->{ip});

    # T-082: other agents registered at this request's source address, found
    # before the new record is written; removed only with --replace, and only
    # once the new agent is registered.
    my @others = agents_at_address($req, registry_dir => $opts{registry_dir});

    require Exec::CA;
    my $cert_days = Exec::CA::cert_days({ cert_days => $opts{cert_days} });

    # Keep-certificate request (T-062): nothing is signed. The agent keeps the
    # certificate another dispatcher's CA issued; this dispatcher pins that CA
    # in this agent's registry entry and verifies the agent against it alone
    # (Exec::Engine). When the CA is this dispatcher's own (an agent re-pairing
    # with the dispatcher that issued its certificate) nothing is pinned: the
    # agent is an ordinary agent of this dispatcher, which renews it as before.
    my $keep = defined $req->{agent_cert} && length $req->{agent_cert};
    my ($cert_pem, $pin_ca);
    # The setting may have changed since the request was queued: check again.
    my %own_cas = map { my $f = Exec::CertInfo::fingerprint_from_path(
                            (Exec::CertAlg::ca_files($ca_dir, $_))[1]); defined $f ? ($f => $_) : () }
        Exec::CertAlg::RSA, Exec::CertAlg::MLDSA;
    my $why_alg = alg_refusal($req, ($keep ? { ca_fpr => $req->{agent_ca_fpr} } : undef),
        $cert_alg, \%own_cas);
    if ($why_alg) {
        # Denied with the reason, so the agent waiting on it hears why and its
        # connection ends now rather than at the request's timeout.
        _write_file("$pairing_dir/$reqid.denied", encode_json({
            status => 'denied', reason => $why_alg->{reason} }));
        unlink "$pairing_dir/$reqid.json";
        $log_fn->({ ACTION => 'pair-approve-refused', REQID => $reqid, REASON => $why_alg->{code},
            CERT_ALGORITHM => $cert_alg, AGENT => $req->{hostname} // '?' });
        croak "$why_alg->{reason}\n";
    }
    # The algorithm recorded for the agent: of the CA it is verified against
    # when it is one of ours, else (a pinned CA) of what it is sent now.
    my $agent_alg = $cert_alg;
    if ($keep) {
        $cert_pem = $req->{agent_cert};
        my $by = $own_cas{ $req->{agent_ca_fpr} // '' };
        $pin_ca = !defined $by;
        $agent_alg = $by if defined $by;
    }
    else {
        # Serialise concurrent signing through an exclusive lock on ca.serial.
        # Prevents duplicate serial numbers when multiple pairing approvals race.
        my $serial_file = "$ca_dir/ca.serial";
        open my $serial_lock, '<', $serial_file
            or croak "Cannot open serial file for locking: $!";
        flock $serial_lock, LOCK_EX
            or croak "Cannot lock serial file: $!";

        $cert_pem = Exec::CA::sign_csr(
            csr_pem   => $req->{csr},
            ca_dir    => $ca_dir,
            days      => $cert_days,
            algorithm => $cert_alg,
        );

        flock $serial_lock, LOCK_UN;
        close $serial_lock;
    }
    my $ca_pem = Exec::CA::read_ca_cert(ca_dir => $ca_dir, algorithm => $cert_alg);

    # Read the dispatcher cert serial so the agent can store it and use it
    # to restrict /capabilities to the genuine ctrl-exec only. Cached by
    # path+mtime so a run of interactive approvals does not re-fork openssl each
    # time (the cert only changes on rotation, which changes the file's mtime).
    my $disp_cert   = $cert_alg eq Exec::CertAlg::MLDSA
                    ? ($opts{mldsa_cert} // Exec::CertAlg::mldsa_path($dispatcher_cert))
                    : $dispatcher_cert;
    my $disp_serial = _cached_disp_serial($disp_cert);
    # An empty serial means the agent is paired but trusts no serial for this
    # dispatcher, so it rejects every subsequent request as a "serial mismatch".
    # That is almost always a wrong/missing 'cert' path - surface it now, at the
    # one moment the operator can fix it, rather than leaving a silent failure.
    unless (length $disp_serial) {
        warn "WARNING: could not read this dispatcher's cert serial from "
           . "'$disp_cert'.\n"
           . "  The agent will trust no serial for this dispatcher and will "
           . "reject every\n  request as a 'serial mismatch'. Check the 'cert' "
           . "setting in ctrl-exec.conf\n  points to the cert this dispatcher "
           . "serves with, then re-pair.\n";
    }

    # Extract cert expiry for the registry record
    my $expiry = _cert_expiry_from_pem($cert_pem);

    # The identity the dispatcher requires this agent to present (T-109): the
    # CN of the certificate it will use - the one just signed (its CSR's CN,
    # the request's hostname), or the one it keeps, which another dispatcher
    # issued under the name it was paired with there.
    my $agent_cn = Exec::CertInfo::cn_from_pem($cert_pem);

    # Write approval response - the waiting child process reads this
    my $resp_file = "$pairing_dir/$reqid.approved";
    _write_file($resp_file, encode_json({
        status          => 'approved',
        ($keep ? (cert_mode => 'keep') : (cert => $cert_pem)),
        ca              => $ca_pem,
        nonce           => $req->{nonce} // '',
        dispatcher_serial => $disp_serial,
        dispatcher_id   => $dispatcher_id,
    }));

    # Persist agent record - source of truth for all paired agents
    require Exec::Registry;
    Exec::Registry::register_agent(
        registry_dir      => $opts{registry_dir},
        hostname          => $req->{hostname},
        ip                => $ip,
        paired            => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
        expiry            => $expiry // '',
        reqid             => $reqid,
        lookup_by         => $lookup_by,
        port              => $port,
        (defined $opts{read_timeout} ? (read_timeout => $opts{read_timeout}) : ()),
        dispatcher_serial => $disp_serial,
        serial_status     => (length $disp_serial ? 'current' : 'unknown'),
        serial_confirmed  => (length $disp_serial
                                ? strftime('%Y-%m-%dT%H:%M:%SZ', gmtime)
                                : ''),
        ($pin_ca ? (agent_ca     => $req->{agent_ca},
                    agent_ca_fpr => $req->{agent_ca_fpr}) : ()),
        (defined $agent_cn && Exec::Registry::valid_agent_cn($agent_cn)
            ? (agent_cn => $agent_cn, agent_cn_source => 'pairing') : ()),
        cert_algorithm    => $agent_alg,
        mldsa             => ($req->{mldsa} ? 1 : 0),
    );

    $log_fn->({ ACTION => 'pair-approve', AGENT => $req->{hostname}, REQID => $reqid,
        CERT_ALGORITHM => $agent_alg,
        ($keep ? (CERT_MODE => 'keep', AGENT_CA => $req->{agent_ca_fpr} // '',
                  PINNED => ($pin_ca ? 1 : 0)) : ()) });

    # Report exactly what was registered and how the dispatcher will reach it,
    # then how to change it without re-pairing. edit-agent only rewrites the
    # registry record, and a rename keeps the recorded certificate CN (T-109),
    # so renaming or switching to IP needs no new certificate.
    my $name = $req->{hostname};
    my $addr = ($lookup_by eq 'hostname') ? $name : ($ip // '?');
    print "Approved '$name' ($reqid). Cert delivered on next poll.\n";
    printf "  Code:        %s\n", code_label($req);
    print "$_\n" for kept_cert_lines($req, $pin_ca);
    printf "  Registered:  %s   lookup_by=%s   addr=%s:%s\n",
        $name, $lookup_by, $addr, ($port // '?');
    print "  Certificate: $agent_cn (the name this agent must present)\n"
        if defined $agent_cn && $agent_cn ne $name;
    print "  Registered by IP: $name does not resolve here.\n" if $by_ip_default;
    if (length($req->{source_ip} // '') || $req->{reverse_confirmed}) {
        # F-2: the seen address is where the request came from; behind NAT or a
        # router that is the router's address, so it is never offered as the
        # address to register.
        print "  The address this request came from is $req->{source_ip}; behind NAT or a router\n"
            . "  that is the router's address, not the agent's own.\n"
            if length($req->{source_ip} // '');
        print "  If this dispatcher cannot reach the agent that way, register the agent's own\n"
            . "  address instead, without re-pairing:\n";
        printf "    ctrl-exec-dispatcher edit-agent %s --lookup-by ip --ip <agent-address>\n", $name;
        printf "    ctrl-exec-dispatcher edit-agent %s --lookup-by hostname\n", $name
            if $by_ip_default;
        printf "    ctrl-exec-dispatcher edit-agent %s --rename %s\n",
            $name, $req->{reverse_dns}
            if $req->{reverse_confirmed} && length($req->{reverse_dns} // '')
               && lc $req->{reverse_dns} ne lc $name;
    }

    if (@others && $opts{replace}) {
        for my $old (@others) {
            my $rec = eval { Exec::Registry::remove_agent(
                registry_dir => $opts{registry_dir}, hostname => $old) };
            if ($@) {
                chomp(my $err = $@);
                print "  Could not remove '$old': $err\n";
                next;
            }
            my $exp = $rec->{expiry} // 'unknown';
            $log_fn->({ ACTION => 'unpair', AGENT => $old, EXPIRY => $exp,
                        REPLACED_BY => $name });
            print "  Replaced:    unregistered '$old' (same address, $req->{source_ip}).\n";
            print "  WARNING: '$old' certificate remains valid until: $exp\n";
        }
        print "  Decommission the old agent(s) promptly or add their serials to the revocation list.\n";
    }
    elsif (@others) {
        print "$_\n" for replace_note_lines($req, registry_dir => $opts{registry_dir}, approving => 1);
    }
    return { approved => 1 };
}

# T-135: what a pending request would be approved as. Each expectation given
# (name, ip, code; any combination) must match; returns one
# { field, expected, seen } for each that does not, or () when all match.
# name: case-insensitive, as host names are; ip: the address the request was
# seen from (source_ip), not what the agent reports; code: the six digits.
sub check_expectations ($req, %expect) {
    my @bad;
    if (defined $expect{name}) {
        my $seen = $req->{hostname} // '';
        push @bad, { field => 'name', expected => $expect{name}, seen => $seen }
            unless lc $seen eq lc $expect{name};
    }
    if (defined $expect{ip}) {
        my $seen = $req->{source_ip} // '';
        push @bad, { field => 'ip', expected => $expect{ip}, seen => $seen }
            unless lc $seen eq lc $expect{ip};
    }
    if (defined $expect{code}) {
        my $seen = $req->{code} // '';
        (my $want = $expect{code}) =~ s/\s+//g;
        push @bad, { field => 'code', expected => $expect{code}, seen => $seen }
            unless length $seen && $seen eq $want;
    }
    return @bad;
}

# The id of the one pending request with this name (case-insensitive).
# Returns ($id) or (undef, $reason): none pending, or several (never a guess).
sub find_request_by_name ($name, %opts) {
    my @hit = grep { lc($_->{hostname} // '') eq lc $name } @{ list_requests(%opts) };
    return (undef, "no pending request has the name '$name'") unless @hit;
    return (undef, sprintf "%d pending requests have the name '%s' (%s); approve one by its id",
        scalar @hit, $name, join(', ', map { $_->{id} } @hit)) if @hit > 1;
    return ($hit[0]{id});
}

# A request's expiry: it is dropped 600 seconds after it was received.
sub request_expiry ($req) {
    my @p = ($req->{received} // '')
        =~ /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)Z$/ or return;
    require Time::Local;
    my $t = eval { Time::Local::timegm($p[5], $p[4], $p[3], $p[2], $p[1] - 1, $p[0]) };
    return unless defined $t;
    return strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($t + 600));
}

# The pending requests as one JSON document (list-requests --json), with every
# field the human listing shows. Booleans are JSON booleans; an absent value
# is null, never a missing key.
sub list_requests_json (%opts) {
    my @out;
    for my $r (@{ list_requests(%opts) }) {
        push @out, {
            id                => $r->{id},
            name              => $r->{hostname},
            seen_address      => $r->{source_ip} // $r->{ip},
            reported_address  => $r->{ip},
            reverse_dns       => (length($r->{reverse_dns} // '') ? $r->{reverse_dns} : undef),
            reverse_confirmed => ($r->{reverse_confirmed} ? JSON::true : JSON::false),
            code              => $r->{code},
            code_version      => int($r->{code_version} // 1),
            received          => $r->{received},
            expires           => scalar(request_expiry($r)),
            registered_by     => (Exec::Pairing::Identity::lookup_defaults_to_ip($r) ? 'ip' : 'hostname'),
            replaces          => [ agents_at_address($r, registry_dir => $opts{registry_dir}) ],
            keeps_certificate => (length($r->{agent_cert} // '') ? JSON::true : JSON::false),
            agent_cert_fpr    => $r->{agent_cert_fpr},
            agent_ca_fpr      => $r->{agent_ca_fpr},
        };
    }
    return JSON->new->canonical->encode({ requests => \@out });
}

# Deny and remove a pending request
sub deny_request (%opts) {
    my $reqid       = $opts{reqid}       or croak "reqid required";
    my $pairing_dir = $opts{pairing_dir} // $PAIRING_DIR;
    my $log_fn      = $opts{log_fn}      // sub {};

    my $req_file = "$pairing_dir/$reqid.json";
    -f $req_file or croak "No pending request '$reqid'";

    my $req = eval { decode_json(slurp($req_file)) } // {};

    # Write denial so any waiting child can respond to agent
    my $resp_file = "$pairing_dir/$reqid.denied";
    _write_file($resp_file, encode_json({
        status => 'denied',
        reason => 'rejected by operator',
    }));

    unlink $req_file;

    $log_fn->({ ACTION => 'pair-deny', AGENT => $req->{hostname} // '?', REQID => $reqid });
    print "Denied request '$reqid'.\n";
}

# --- private ---

# Return $v if it is a valid lookup_by value ('ip' or 'hostname'), else undef.
# Used to sanitise the optional agent-suggested hint off the wire.
sub _valid_lookup_by ($v) {
    return (defined $v && ($v eq 'ip' || $v eq 'hostname')) ? $v : undef;
}

# Effective lookup_by for an approval: operator override wins over the
# agent-suggested value; default 'hostname'. Returns 'ip' or 'hostname'.
sub _effective_lookup_by ($override, $suggested) {
    for my $v ($override, $suggested) {
        return $v if defined $v && ($v eq 'ip' || $v eq 'hostname');
    }
    return 'hostname';
}

# Return $v as an integer if it is a valid TCP port (1..65535), else undef.
sub _valid_port ($v) {
    return (defined $v && $v =~ /^\d+$/ && $v >= 1 && $v <= 65535)
        ? int($v) : undef;
}

# Effective operational port for an approval: operator override
# (approve --agent-port) wins over the agent-reported port; default 7443.
sub _effective_port ($override, $reported) {
    for my $v ($override, $reported) {
        my $p = _valid_port($v);
        return $p if defined $p;
    }
    return 7443;
}

# Return $v if it looks like an IPv4 or IPv6 literal, else undef. Rejects empty,
# 'unknown', and hostnames so a garbage agent-reported value is never stored as
# an address. Deliberately loose - a sanity check, not full address validation.
sub _valid_ip ($v) {
    return unless defined $v && length $v;
    return $v if $v =~ /^\d{1,3}(?:\.\d{1,3}){3}$/;      # IPv4
    return $v if $v =~ /^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$/;  # IPv6 (loose)
    return;
}

# Effective IP for an approval, in priority order: operator override
# (approve --ip) wins over the value queued at request time (the agent's
# self-reported source IP, falling back to the connection source). '' if none.
sub _effective_ip (@candidates) {
    for my $v (@candidates) {
        my $ip = _valid_ip($v);
        return $ip if defined $ip;
    }
    return '';
}

# --- interactive pairing helpers ---

# Display pending requests and prompt for a command.
# Called when a new request arrives or the operator types 'list'.
sub _interactive_prompt ($log_fn) {
    my $reqs = list_requests();

    if (!@$reqs) {
        print "No pending pairing requests.\n";
        print "Waiting... (Commands: list, quit)\n";
        return;
    }

    if (@$reqs == 1) {
        my $r = $reqs->[0];
        print "\n";
        printf "Pairing request from %s (%s) - ID: %s\n",
            $r->{hostname} // '?', $r->{ip} // '?', $r->{id} // '?';
        printf "  Code:     %s   (verify this matches the agent display)\n",
            code_label($r);
        print "$_\n" for code_note($r);
        printf "  Received: %s\n", $r->{received} // '?';
        print "$_\n" for kept_cert_lines($r);
        print "$_\n" for Exec::Pairing::Identity::identity_lines($r);
        print "  $_\n" for replace_note_lines($r);
        if (my $rec = Exec::Pairing::Identity::identity_recommendation($r)) {
            print "$rec\n";
        }
        print "Accept, Deny, or Skip? [a/d/s]: ";
    }
    else {
        print "\n";
        printf "%d pending pairing requests:\n", scalar @$reqs;
        _print_queue($reqs);
        print "Command (a1/d1/a2/d2/list/quit): ";
    }
}

# Print a numbered queue of pending requests.
sub _print_queue ($reqs) {
    my $i = 1;
    for my $r (@$reqs) {
        printf "  [%d] %-30s  %-16s  code: %s  %s\n",
            $i++,
            $r->{hostname} // '?',
            $r->{ip}       // '?',
            code_label($r),
            $r->{received} // '?';
        printf "      lookup: ip (%s does not resolve here)\n", $r->{hostname}
            if Exec::Pairing::Identity::lookup_defaults_to_ip($r);
        print "      $_\n" for replace_note_lines($r);
    }
}

# Approve the Nth request in the current queue (1-based index).
sub _interactive_approve ($n, $log_fn, $dispatcher_id, $dispatcher_cert, $cert_days = undef, $cert_alg = undef) {
    my $reqs = list_requests();
    my $r    = $reqs->[$n - 1];
    unless ($r) {
        print "No request at position $n.\n";
        return;
    }
    _do_approve($r->{id}, $log_fn, $dispatcher_id, $dispatcher_cert, $cert_days, $cert_alg);
}

# Deny the Nth request in the current queue (1-based index).
sub _interactive_deny ($n, $log_fn) {
    my $reqs = list_requests();
    my $r    = $reqs->[$n - 1];
    unless ($r) {
        print "No request at position $n.\n";
        return;
    }
    _do_deny($r->{id}, $log_fn);
}

# Approve a request by reqid, with error handling for interactive context.
sub _do_approve ($reqid, $log_fn, $dispatcher_id, $dispatcher_cert, $cert_days = undef, $cert_alg = undef) {
    eval {
        approve_request(
            reqid           => $reqid,
            dispatcher_id   => $dispatcher_id,
            dispatcher_cert => $dispatcher_cert,
            cert_days       => $cert_days,
            cert_algorithm  => $cert_alg,
            log_fn          => $log_fn,
        );
    };
    if ($@) {
        chomp(my $err = $@);
        print "Approve failed: $err\n";
    }
    else {
        print "Waiting for next request... (Ctrl-C to exit pairing mode)\n";
    }
}

# Deny a request by reqid, with error handling for interactive context.
sub _do_deny ($reqid, $log_fn) {
    eval {
        deny_request(
            reqid  => $reqid,
            log_fn => $log_fn,
        );
    };
    if ($@) {
        chomp(my $err = $@);
        print "Deny failed: $err\n";
    }
    else {
        print "Waiting for next request... (Ctrl-C to exit pairing mode)\n";
    }
}

# $cert_fpr is the SHA-256 fingerprint of the certificate the pairing listener
# presents (run_pairing_mode); the v2 code binds to it.
#
# $alg (T-154): { cert_algorithm => 'rsa'|'ml-dsa', own_cas => { fpr => 1 } },
# the algorithm this dispatcher issues and the fingerprints of its own CAs;
# and stop => { stop, queued } (T-163), shared with the child's TERM handler:
# queued is set before the request is written, stop by the signal.
sub _handle_pair_request ($conn, $peer_ip, $log_fn, $max_queue = undef, $pairing_dir = undef, $cert_fpr = undef, $alg = undef) {
    $max_queue  //= 10;
    $pairing_dir //= $PAIRING_DIR;
    $alg //= {};
    require Exec::CertAlg;
    my $want = $alg->{cert_algorithm} // Exec::CertAlg::RSA;

    # Read raw HTTP request
    my $raw = '';
    while (my $line = <$conn>) {
        $raw .= $line;
        last if $raw =~ /\r\n\r\n/;
    }

    my ($content_length) = $raw =~ /Content-Length:\s*(\d+)/i;
    if ($content_length && $content_length > $MAX_PAIR_BODY) {
        _send_raw($conn, encode_json({ status => 'error', reason => 'request too large' }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, REASON => 'body-too-large' });
        return;
    }
    my $body = '';
    if ($content_length) {
        $body = Exec::Http::read_body($conn, $content_length);
        unless (defined $body) {
            _send_raw($conn, encode_json({ status => 'error', reason => 'request body incomplete' }));
            $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, REASON => 'body-incomplete' });
            return;
        }
    }

    my $data = eval { decode_json($body) };
    unless ($data && ref $data eq 'HASH' && $data->{csr} && $data->{hostname}) {
        _send_raw($conn, encode_json({ status => 'error', reason => 'invalid request' }));
        return;
    }

    # The hostname becomes the registry key (a filename). Reject anything that
    # is not a plain agent name/hostname so a hostile pairing client cannot
    # traverse out of the registry directory on approval.
    # A new request must also have no empty label, as 'host..' (T-084);
    # existing registry records are not checked and keep loading.
    require Exec::Registry;
    require Exec::Hostname;
    unless (Exec::Registry::valid_agent_name($data->{hostname})
            && !Exec::Hostname::has_empty_label($data->{hostname})) {
        _send_raw($conn, encode_json({ status => 'error', reason => 'invalid hostname' }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, REASON => 'invalid-hostname' });
        return;
    }

    # The CSR must be exactly as openssl writes it. openssl ignores text around
    # the PEM block, so extra text would change the bytes the code is computed
    # from without changing the request that is signed - letting a relay try
    # variants until its code matched the agent's. Agents send openssl's own
    # output, so a genuine request always passes.
    my $canonical = Exec::Digest::canonical_csr($data->{csr});
    unless (defined $canonical && $canonical eq $data->{csr}) {
        my $why = defined $canonical ? 'non-canonical-csr' : 'invalid-csr';
        _send_raw($conn, encode_json({ status => 'error',
            reason => (defined $canonical ? 'CSR has unexpected extra content'
                                          : 'invalid CSR') }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, REASON => $why });
        return;
    }

    # Keep-certificate form (T-062): an agent already paired with another
    # dispatcher sends its certificate and the CA that issued it with the CSR,
    # and keeps them. This dispatcher signs nothing for it; on approval it pins
    # that CA for this agent alone. The CSR (made from the agent's existing key)
    # proves the agent holds the key of the certificate it presents.
    my $kept;
    if (defined $data->{agent_cert} || defined $data->{agent_ca}) {
        $kept = check_kept_cert($data->{csr}, $data->{agent_cert}, $data->{agent_ca});
        unless ($kept->{ok}) {
            _send_raw($conn, encode_json({ status => 'error',
                reason => "agent certificate refused: $kept->{error}" }));
            $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip,
                REASON => 'kept-cert-invalid', ERROR => $kept->{error} });
            return;
        }
    }

    # The certificate algorithm (T-154), checked before the request is queued so
    # the agent hears at once why it cannot pair here.
    my $why_alg = alg_refusal($data, $kept, $want, $alg->{own_cas});
    if (defined $why_alg) {
        _send_raw($conn, encode_json({ status => 'error', reason => $why_alg->{reason} }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, AGENT => $data->{hostname},
            REASON => $why_alg->{code}, CERT_ALGORITHM => $want });
        return;
    }

    # Code version: the agent states the one it computed. None means an agent
    # older than 0.13, which computes v1. Anything else is refused rather than
    # shown as a code the agent does not display.
    my $code_version = $data->{code_version} // 1;
    unless (($code_version eq '1' || $code_version eq '2')
            && ($code_version eq '1' || defined $cert_fpr)) {
        _send_raw($conn, encode_json({ status => 'error',
            reason => 'unsupported pairing code version' }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip,
            REASON => 'unsupported-code-version' });
        return;
    }
    $code_version = int $code_version;

    my $reqid      = _gen_reqid();
    my $hostname   = $data->{hostname};
    my $csr        = $data->{csr};
    my $nonce      = $data->{nonce} // '';
    my $lookup_by  = _valid_lookup_by($data->{lookup_by});  # agent-suggested hint
    my $agent_port = _valid_port($data->{port});            # agent-reported serve port
    my $reported_ip = _valid_ip($data->{ip});               # agent-reported source IP
    # The address to register: the agent's self-reported source IP when valid,
    # else the connection's source IP (unreliable behind NAT). An operator can
    # still override it at 'approve --ip'.
    my $eff_ip     = $reported_ip // $peer_ip;
    my $received   = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);
    my $code       = _pairing_code($code_version,
        Exec::Digest::pairing_input($csr, ($kept ? @$data{qw(agent_cert agent_ca)} : ())),
        $cert_fpr);

    # Resolve the network's canonical name for the connection's source IP once,
    # now, so the operator can see how this dispatcher resolves the agent before
    # approving (and so list-requests/approve never block on DNS). Bounded by a
    # short timeout; absent/slow PTR just yields no reverse name.
    my $rev = Exec::Pairing::Identity::reverse_lookup($peer_ip);
    # Likewise whether the requested name resolves here at all, so approve can
    # register by IP when the agent did not choose and the name cannot work
    # (T-079). undef (timeout / unknown) is simply not recorded.
    my $name_resolves = Exec::Pairing::Identity::forward_lookup($hostname);

    # Queue depth check - expire stale entries first, then count remaining
    _expire_stale_requests($pairing_dir);
    my @pending = glob "$pairing_dir/*.json";
    if (@pending >= $max_queue) {
        _send_raw($conn, encode_json({
            status => 'error',
            reason => 'pairing queue full',
        }));
        $log_fn->({ ACTION => 'pair-reject', IP => $peer_ip, REASON => 'queue-full' });
        return;
    }

    # Queue the request. From here a TERM no longer ends the handler at once:
    # the waiting loop denies the request and tells the agent (T-163).
    my $st = $alg->{stop} // {};
    $st->{queued} = 1;
    make_path($pairing_dir) unless -d $pairing_dir;
    _write_file("$pairing_dir/$reqid.json", encode_json({
        id        => $reqid,
        hostname  => $hostname,
        ip        => $eff_ip,
        source_ip => $peer_ip,
        csr       => $csr,
        nonce     => $nonce,
        lookup_by => $lookup_by,
        (defined $name_resolves ? (name_resolves => $name_resolves) : ()),
        port      => $agent_port,
        received  => $received,
        code      => $code,
        code_version => $code_version,
        reverse_dns       => ($rev ? $rev->{ptr} : ''),
        reverse_confirmed => ($rev && $rev->{confirmed} ? 1 : 0),
        mldsa             => ($data->{mldsa} ? 1 : 0),
        ($kept ? (
            agent_cert       => $data->{agent_cert},
            agent_ca         => $data->{agent_ca},
            agent_cert_fpr   => $kept->{cert_fpr},
            agent_ca_fpr     => $kept->{ca_fpr},
            agent_ca_subject => $kept->{ca_subject},
        ) : ()),
    }));

    $log_fn->({ ACTION => 'pair-request', AGENT => $hostname, IP => $peer_ip,
        ($reported_ip ? (REPORTED_IP => $reported_ip) : ()),
        REQID => $reqid, CODE_VERSION => $code_version, STATUS => 'pending',
        ($kept ? (CERT_MODE => 'keep', AGENT_CA => $kept->{ca_fpr}) : ()) });
    print "Pairing request queued: $hostname ($eff_ip) - ID: $reqid\n";

    # Send reqid to agent immediately so orchestrators can use it to call
    # 'ctrl-exec-dispatcher approve <reqid>' without waiting for the connection to close.
    # The agent reads this first response, extracts the reqid, then reads
    # a second response for the approval or denial.
    # code_version tells a 0.13+ agent this dispatcher computed the code version
    # it asked for; older agents ignore the extra field.
    # cert_mode tells a 0.14+ agent that sent its certificate that this
    # dispatcher will keep it rather than sign the CSR; an agent that gets no
    # such confirmation (a dispatcher before 0.14) withdraws.
    _send_raw($conn, encode_json({ status => 'pending', reqid => $reqid,
        code_version => $code_version, ($kept ? (cert_mode => 'keep') : ()),
        cert_algorithm => $want }));

    # Poll for approval or denial (max 10 minutes)
    my $resp_approved = "$pairing_dir/$reqid.approved";
    my $resp_denied   = "$pairing_dir/$reqid.denied";
    my $deadline      = time + 600;

    while (time < $deadline) {
        if (-f $resp_approved) {
            my $resp = slurp($resp_approved);
            _send_raw($conn, $resp);
            unlink $resp_approved;
            unlink "$pairing_dir/$reqid.json";
            return;
        }
        if (-f $resp_denied) {
            my $resp = slurp($resp_denied);
            _send_raw($conn, $resp);
            unlink $resp_denied;
            return;
        }
        if ($st->{stop}) {
            # The listener is stopping (T-163): the request is no longer
            # pending, so an approval that starts now finds nothing; one that
            # already wrote its response is delivered as it stands.
            unlink "$pairing_dir/$reqid.json";
            next if -f $resp_approved || -f $resp_denied;
            _send_raw($conn, encode_json({ status => 'denied', reason => 'pairing listener stopped' }));
            $log_fn->({ ACTION => 'pair-deny', AGENT => $hostname, REQID => $reqid,
                REASON => 'listener-stopped' });
            return;
        }
        sleep 2;   # a signal ends the sleep early
    }

    # Timeout
    _send_raw($conn, encode_json({ status => 'denied', reason => 'approval timeout' }));
    unlink "$pairing_dir/$reqid.json";
}

# Why a pairing request cannot be served with cert_algorithm $want (T-154):
# { code, reason } or undef. $data is the request, $kept the keep-certificate
# check (or undef), $own the fingerprints of this dispatcher's CAs.
#   ml-dsa: a new key must be ML-DSA-65 (an agent before 0.14.28, or with an
#           OpenSSL before 3.5, sends RSA); a kept certificate needs an agent
#           that can check this dispatcher's ML-DSA certificate, and must not be
#           one this dispatcher's RSA CA issued (that agent moves at renewal).
#   rsa:    a new key must not be ML-DSA.
sub alg_refusal ($data, $kept, $want, $own = {}) {
    require Exec::CA;
    if ($kept) {
        return unless $want eq Exec::CertAlg::MLDSA;
        return { code => 'no-mldsa', reason => 'this dispatcher requires ML-DSA (cert_algorithm ='
            . ' ml-dsa) and this agent cannot check an ML-DSA certificate: it needs OpenSSL 3.5 or'
            . ' later and ctrl-exec-agent 0.14.28 or later' } unless $data->{mldsa};
        my $rsa_own = Exec::CertAlg::pem_algorithm($data->{agent_cert}) eq Exec::CertAlg::RSA
            && $own->{ $kept->{ca_fpr} // '' };
        return { code => 'kept-rsa-own', reason => "this agent's certificate is an RSA one this"
            . ' dispatcher issued; it moves to ML-DSA at its next renewal (ctrl-exec-dispatcher'
            . ' maintain), or pair it again with --rekey' } if $rsa_own;
        return;
    }
    my $have = Exec::CA::csr_algorithm($data->{csr});
    return if $have eq $want || ($want eq Exec::CertAlg::RSA && $have ne Exec::CertAlg::MLDSA);
    return { code => ($want eq Exec::CertAlg::MLDSA ? 'csr-not-mldsa' : 'csr-mldsa'),
             reason => 'pairing refused: ' . Exec::CA::algorithm_refusal($have, $want) };
}

sub _send_raw ($conn, $body) {
    Exec::Http::send_raw($conn, 200, $body);
}

sub _gen_reqid () {
    return Exec::Random::hex_bytes(8);
}

# Delete pending .json request files older than 10 minutes that have no
# corresponding .approved or .denied response. These are left behind by
# failed pairing attempts (e.g. run without sudo on the agent side).
sub _expire_stale_requests ($pairing_dir) {
    my $cutoff = time() - 600;
    opendir my $dh, $pairing_dir or return;
    while (my $f = readdir $dh) {
        next unless $f =~ /^([a-f0-9]+)\.json$/;
        my $base = $1;
        my $path = "$pairing_dir/$f";
        next if -f "$pairing_dir/$base.approved";
        next if -f "$pairing_dir/$base.denied";
        unlink $path if (stat $path)[9] < $cutoff;
    }
    closedir $dh;
}

sub _write_file ($path, $content) {
    return Exec::FileUtil::write_atomic($path, $content);
}

# Compute the 6-digit confirmation code of the given version (see
# Exec::Digest). Identical computation to the agent side - both derive the code
# independently, the agent from the certificate it saw and the dispatcher from
# the certificate it presents, so no extra round-trip is required. The operator
# verifies both displays match before approving.
sub _pairing_code ($version, $csr_pem, $cert_fpr = undef) {
    return Exec::Digest::pairing_code_for($version, $csr_pem, $cert_fpr);
}

# A pending request's code for display, with its version so an operator can
# tell a bound v2 code from the weaker v1 code of an agent older than 0.13. A
# record without a version was queued as v1 (before 0.13).
sub code_label ($r) {
    my $code = $r->{code} // '??????';
    return ($r->{code_version} // 1) == 2
        ? "$code (v2)"
        : "$code (v1, pre-0.13 agent)";
}

# Explanation printed under a v1 code in the single-request interactive
# prompt, where there is room for it; nothing for v2.
sub code_note ($r) {
    return () if ($r->{code_version} // 1) == 2;
    return "  Note:     a v1 code (agent older than 0.13) is not bound to this "
         . "dispatcher,\n            so a matching code does not rule out a relay.";
}

# Check a keep-certificate pairing request (T-062): $cert and $ca are the
# agent's certificate and the CA that issued it, each one canonical PEM
# certificate (they are hashed into the pairing code); the CSR, made from the
# agent's existing key, carries the certificate's public key and a valid
# self-signature (so the sender holds that key); and the certificate verifies
# with that CA as the only trust anchor.
# Returns { ok => 1, cert_fpr, ca_fpr, ca_subject, expiry }
#      or { ok => 0, error => '...' }
sub check_kept_cert ($csr, $cert, $ca) {
    for ([certificate => $cert], [CA => $ca]) {
        my ($what, $pem) = @$_;
        return { ok => 0, error => "no $what" } unless defined $pem && !ref $pem && length $pem;
        my $canon = Exec::Digest::canonical_cert($pem);
        return { ok => 0, error => "the $what is not exactly one PEM certificate" }
            unless defined $canon && $canon eq $pem;
    }
    my $req_key  = Exec::CertInfo::public_key_from_pem($csr, 'req');
    my $cert_key = Exec::CertInfo::public_key_from_pem($cert);
    return { ok => 0, error => "the certificate's key is not the CSR's key" }
        unless defined $req_key && defined $cert_key && $req_key eq $cert_key;
    my $tmp = File::Temp->new(SUFFIX => '.csr', UNLINK => 1);
    print $tmp $csr;
    close $tmp;
    my $out = `openssl req -verify -noout -in \Q${\ $tmp->filename}\E 2>&1`;
    return { ok => 0, error => 'the CSR signature does not verify' } unless $? == 0;
    my $why = Exec::CertInfo::verify_issued_by($cert, $ca);
    return { ok => 0, error => "the certificate does not verify against its CA ($why)" }
        if defined $why;
    return {
        ok         => 1,
        cert_fpr   => Exec::CertInfo::fingerprint_from_pem($cert) // '',
        ca_fpr     => Exec::CertInfo::fingerprint_from_pem($ca)   // '',
        ca_subject => Exec::CertInfo::subject_from_pem($ca)       // '',
        expiry     => Exec::CertInfo::expiry_from_pem($cert)      // '',
    };
}

# Lines describing a keep-certificate request for the operator (list-requests,
# the interactive prompt, approve): the agent's certificate and the CA it
# chains to, by fingerprint, so what is approved is what is seen. Empty for an
# ordinary (CSR) request. $pinned, when known (approve), says what happens.
sub kept_cert_lines ($r, $pinned = undef) {
    return () unless defined $r->{agent_cert} && length $r->{agent_cert};
    my @l = (
        '  Keeps cert: ' . Exec::CertInfo::format_sha256_fingerprint($r->{agent_cert_fpr} // ''),
        '  Issued by:  ' . Exec::CertInfo::format_sha256_fingerprint($r->{agent_ca_fpr} // '')
            . (length($r->{agent_ca_subject} // '') ? " ($r->{agent_ca_subject})" : ''),
    );
    if (defined $pinned) {
        push @l, $pinned
            ? '  This dispatcher verifies this agent against that CA (pinned for it '
              . "alone)\n  and does not renew its certificate; the issuing dispatcher does."
            : "  That is this dispatcher's own CA: an ordinary agent of this dispatcher.";
    }
    else {
        push @l, '  The agent keeps that certificate (already paired with another '
               . 'dispatcher);\n  approving pins its CA for this agent alone.';
    }
    return @l;
}

# Extract the notAfter date from a PEM cert string (via Exec::CertInfo).
sub _cert_expiry_from_pem ($cert_pem) {
    return Exec::CertInfo::expiry_from_pem($cert_pem);
}

1;
