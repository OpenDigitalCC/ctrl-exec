package Exec::Agent::Server;

# The agent's HTTP request handlers, extracted from bin/ctrl-exec-agent so the
# request-handling core is a testable library rather than inline in a ~1500-line
# program. The bin keeps the CLI/exit-code modes and the accept loop; this module
# owns handle_connection and the per-endpoint handlers plus their small response
# helpers. The runtime version is threaded in from the bin (which carries the
# install-stamped $VERSION) so this module needs no packaging-coupled version
# lookup.

use strict;
use warnings;
use feature                   qw(signatures);
no warnings                   qw(experimental::signatures);
use JSON                      qw(encode_json decode_json);
use Sys::Hostname             qw(hostname);
use POSIX                      qw();
use Time::HiRes               qw();
use Errno                     qw(EINTR EAGAIN EWOULDBLOCK ECONNABORTED EBADF EINVAL ENOTSOCK);

use Exec::Agent::Config       qw();
use Exec::TLS                 qw();
use Exec::Agent::Runner       qw();
use Exec::Agent::AsyncRunner  qw();
use Exec::Agent::Schema       qw();
use Exec::Agent::AgentPairing qw();
use Exec::Agent::ExecClient   qw();
use Exec::CertInfo            qw();
use Exec::Hostname            qw();
use Exec::Auth                qw();
use Exec::Http                qw();
use Exec::Input               qw();
use Exec::Log                 qw();
use Exec::Paths ();

# --- connection handler (runs in forked child) ---
# Reads raw HTTP/1.0 request from IO::Socket::SSL, dispatches, sends response.

# Authenticate the calling dispatcher by its cert serial against the trusted map
# (the view for the CA that issued the caller's cert, so an entry under another
# CA never matches).
# Returns the dispatcher id on success. On a serial mismatch it sends the 403,
# logs a serial-reject (with the request's reqid, or '(none)' where there is none
# yet), and returns undef - the caller then returns. The single place run/ping/
# rotate-serial/result enforce the trusted-serial gate.
sub _require_dispatcher ($conn, $peer, $peer_serial, $trusted, $reqid = undef) {
    my $dispatcher = Exec::Agent::AgentPairing::dispatcher_trusted($peer_serial, $trusted);
    return $dispatcher if defined $dispatcher;
    _send_raw($conn, 403, encode_json({ error => 'serial mismatch', status => 'forbidden' }));
    Exec::Log::log_action('WARNING', {
        ACTION      => 'serial-reject',
        PEER        => $peer,
        PEER_SERIAL => $peer_serial,
        REQID       => (defined $reqid ? $reqid : '(none)'),
    });
    return;
}

# $revoked and $trusted are the views for the peer's issuing CA
# (AgentPairing::revoked_for_issuers / trusted_for_issuers), keyed by serial;
# $peer_issuers is that CA's fingerprint list (peer_issuers), which rotation
# records against the serials it adds.
sub handle_connection ($conn, $peer, $allowlist, $config, $revoked, $trusted, $peer_serial = undef, $schemas = undef, $version = undef, $skipped = undef, $peer_issuers = undef) {
    # $peer_serial is extracted before fork() in the accept loop - after the
    # parent closes its copy of $conn the SSL object is invalid in the child.
    $peer_serial //= '';

    if (length $peer_serial &&
        Exec::Agent::AgentPairing::serial_revoked($peer_serial, $revoked)) {
        Exec::Log::log_action('WARNING', {
            ACTION => 'revoked-cert',
            PEER   => $peer,
            SERIAL => $peer_serial,
        });
        _send_raw($conn, 403, encode_json({ error => 'certificate revoked' }));
        return;
    }

    # Read request line
    my $request_line = <$conn>;
    unless ($request_line) {
        _send_raw($conn, 400, encode_json({ error => 'empty request' }));
        return;
    }
    chomp $request_line;
    $request_line =~ s/\r//;

    my ($method, $path) = split ' ', $request_line;

    my %headers;
    my $header_count = 0;
    while (my $line = <$conn>) {
        $line =~ s/\r\n$//;
        $line =~ s/\n$//;
        last if $line eq '';
        if (++$header_count > 32) {
            _send_raw($conn, 431, encode_json({ error => 'too many headers' }));
            return;
        }
        if ($line =~ /^([^:]+):\s*(.*)$/) {
            $headers{ lc $1 } = $2;
        }
    }

    # Read body
    my $body = '';
    if (my $len = $headers{'content-length'}) {
        # Room for confidential run input (T-013); same limit as the API.
        if ($len > Exec::Input::max_body($config)) {
            _send_raw($conn, 413, encode_json({ error => 'request too large' }));
            return;
        }
        # The whole body or a 400: one read on a TLS connection returns at most
        # one record (R-034), and a truncated body must never reach a handler.
        $body = Exec::Http::read_body($conn, $len);
        unless (defined $body) {
            _send_raw($conn, 400, encode_json({ error => 'request body incomplete' }));
            return;
        }
    }

    if ($method eq 'POST' && $path eq '/run') {
        handle_run($conn, $body, $peer, $allowlist, $config, $trusted, $peer_serial, $skipped);
    }
    elsif ($method eq 'POST' && $path eq '/ping') {
        handle_ping($conn, $body, $peer, $config, $trusted, $peer_serial, $version);
    }
    elsif ($method eq 'GET' && $path eq '/capabilities') {
        handle_capabilities($conn, $peer, $allowlist, $config, $trusted, $peer_serial, $schemas, $version);
    }
    elsif ($method eq 'GET' && $path eq '/audit') {
        handle_audit($conn, $peer, $allowlist, $config, $trusted, $peer_serial, $version);
    }
    elsif ($method eq 'GET' && $path =~ m{^/result/([A-Za-z0-9_-]+)\z}) {
        handle_result($conn, $1, $peer, $config, $trusted, $peer_serial);
    }
    elsif ($method eq 'POST' && $path =~ m{^/stop/([A-Za-z0-9_-]+)\z}) {
        handle_stop($conn, $1, $peer, $config, $trusted, $peer_serial);
    }
    elsif ($method eq 'POST' && $path eq '/rotate-serial') {
        handle_rotate_serial($conn, $body, $peer, $config, $trusted, $peer_serial, $peer_issuers);
    }
    elsif ($method eq 'POST' && $path eq '/renew') {
        handle_renew($conn, $body, $peer, $config, $trusted, $peer_serial, $peer_issuers);
    }
    elsif ($method eq 'POST' && $path eq '/renew-complete') {
        handle_renew_complete($conn, $body, $peer, $config, $trusted, $peer_serial, $peer_issuers);
    }
    else {
        _send_raw($conn, 404, encode_json({ error => 'not found' }));
    }
}

# Cert-rotation control-plane operation: trust (or retire) a dispatcher serial.
# This is a built-in the front-end performs directly - NOT a script and NOT run
# via the executor - so it works in both modes, and the trust map (which the
# executor keeps read-only for every action) is only ever written here, by the
# agent's own authenticated, hook-gated handler.
#
# The dispatcher identity is derived from the CALLER's authenticated serial, never
# from the request body: a dispatcher can only add/retire serials under its own
# identity. This chains trust - each new serial is authorised by the
# currently-trusted one, back to the original human-approved pairing.
#
# The issuing CA comes from the caller too: a rotated dispatcher cert is issued
# by the same dispatcher's CA, so the new serial is recorded under the CA that
# issued the caller's cert, and a retire only touches entries under it.
sub handle_rotate_serial ($conn, $body, $peer, $config, $trusted, $peer_serial, $peer_issuers = undef) {
    my $dispatcher = _require_dispatcher($conn, $peer, $peer_serial, $trusted);
    return unless defined $dispatcher;

    my $data       = eval { decode_json($body) } // {};
    my $new_serial = $data->{serial};
    my $action     = $data->{action} // 'add';
    unless (defined $new_serial && length $new_serial) {
        _send_json($conn, { status => 'error', error => 'serial required' });
        return;
    }
    unless ($action eq 'add' || $action eq 'remove') {
        _send_json($conn, { status => 'error', error => "invalid action '$action'" });
        return;
    }

    # Auth hook (action 'rotate'), so operators can gate rotation per dispatcher.
    if ($config->{auth_hook}) {
        my $auth = Exec::Auth::check(
            action            => 'rotate',
            config            => $config,
            script            => '',
            args              => [ $action, $new_serial ],
            username          => '',
            token             => $data->{token} // '',
            source_ip         => $peer,
            dispatcher        => $dispatcher,
            dispatcher_serial => $peer_serial,
        );
        unless ($auth->{ok}) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'rotate-deny', DISPATCHER => $dispatcher, REASON => $auth->{reason},
            });
            _send_raw($conn, 403, encode_json({ error => 'not authorised: ' . $auth->{reason} }));
            return;
        }
    }

    my $trusted_path = $config->{trusted_dispatchers_path}
                    // "$Exec::Paths::AGENT_STATE_DIR/ctrl-exec-dispatchers";
    my @issuers = ref $peer_issuers eq 'ARRAY' ? @$peer_issuers : ();

    my $ok = eval {
        # Fail closed: a serial is never recorded without its issuing CA.
        die "issuing CA of the caller's certificate is not in the agent's CA bundle\n"
            unless @issuers;
        if ($action eq 'add') {
            Exec::Agent::AgentPairing::add_trusted_dispatcher(
                path => $trusted_path, serial => $new_serial, id => $dispatcher,
                issuer => \@issuers, ca_path => $config->{ca});
        }
        else {
            # Retire: only a serial that currently belongs to THIS dispatcher's
            # identity under its CA - never another dispatcher's, and a no-op
            # if absent.
            my $hex = Exec::CertInfo::serial_to_hex($new_serial);
            my $map = Exec::Agent::AgentPairing::trusted_for_issuers(
                Exec::Agent::AgentPairing::load_trusted_dispatchers(
                    path => $trusted_path, ca_path => $config->{ca}),
                \@issuers);
            die "serial not owned by '$dispatcher'\n"
                if exists $map->{$hex} && $map->{$hex} ne $dispatcher;
            Exec::Agent::AgentPairing::remove_trusted_dispatcher(
                path => $trusted_path, serial => $new_serial,
                issuer => \@issuers, ca_path => $config->{ca});
        }
        1;
    };
    unless ($ok) {
        my $err = $@ || 'rotation failed'; chomp $err;
        Exec::Log::log_action('ERR', {
            ACTION => 'rotate-fail', DISPATCHER => $dispatcher, ERROR => $err,
        });
        _send_json($conn, { status => 'error', error => $err });
        return;
    }

    # Make the running agent (this child's parent) reload its in-memory trust map
    # so the change takes effect for subsequent connections - same mechanism the
    # operator's SIGHUP reload uses.
    kill 'HUP', getppid();

    Exec::Log::log_action('INFO', {
        ACTION => 'rotate', DISPATCHER => $dispatcher,
        SERIAL_ACTION => $action, SERIAL => $new_serial, PEER => $peer,
    });
    _send_json($conn, {
        status => 'ok', action => $action, serial => $new_serial, dispatcher => $dispatcher,
    });
}

sub handle_run ($conn, $body, $peer, $allowlist, $config, $trusted, $peer_serial, $skipped = undef) {
    my $dispatcher = _require_dispatcher($conn, $peer, $peer_serial, $trusted);
    return unless defined $dispatcher;

    my $data = eval { decode_json($body) };
    if ($@) {
        _send_json($conn, { exit => -1, error => 'invalid JSON' });
        return;
    }

    my $name     = $data->{script}   // '';
    my $args     = $data->{args}     // [];
    my $reqid    = $data->{reqid}    // '';
    my $username = $data->{username} // '';
    my $token    = $data->{token}    // '';

    # Real boundary for args typing: refuse refs/undef before allowlist, auth
    # or exec ever see them.
    if (defined(my $problem = Exec::Http::args_problem($args))) {
        _send_json($conn, { exit => -1, error => $problem, reqid => $reqid });
        return;
    }

    # The authenticated caller's name (T-101), as the dispatcher's auth hook
    # stated it. Its shape is checked again here, never trusted from the body;
    # an invalid one is dropped (logged without the value) and the run goes on
    # without it. It reaches the script as ENVEXEC_CALLER_NAME and this agent's
    # run line, and nothing else: not this agent's hook, not the stdin context.
    my $caller_name = $data->{caller_name};
    if (defined $caller_name && !Exec::Auth::valid_caller_name($caller_name)) {
        Exec::Log::log_action('WARNING', {
            ACTION     => 'caller-name',
            RESULT     => 'dropped',
            REASON     => 'invalid name',
            SCRIPT     => $name,
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
        });
        $caller_name = undef;
    }

    # Run deadline (T-124): the dispatcher sends one only when its operator
    # opted in (run_deadline = on) or its caller gave a timeout. Checked again
    # here; an invalid one is dropped (logged without the value) and the run
    # goes on without a deadline, as before. With a deadline the caller's
    # connection is watched too: a caller that goes away stops the run.
    my ($deadline, $grace) = run_deadline($data);
    if (exists $data->{deadline} && !defined $deadline) {
        Exec::Log::log_action('WARNING', {
            ACTION => 'run-deadline', RESULT => 'dropped', REASON => 'invalid deadline',
            SCRIPT => $name, PEER => $peer, DISPATCHER => $dispatcher, REQID => $reqid,
        });
    }
    my $stop_at = defined $deadline ? Time::HiRes::time() + $deadline : undef;

    # Confidential input (T-013): refuse a bad shape or size before the allowlist,
    # any hook or exec. Errors name fields, never values; nothing below logs,
    # records or forwards the values except the delivery to the script.
    my $input = $data->{input};
    my $iv = Exec::Input::validate($input, Exec::Input::max_bytes($config));
    unless ($iv->{ok}) {
        Exec::Log::log_action('WARNING', {
            ACTION => 'deny', REASON => 'invalid input', SCRIPT => $name,
            PEER => $peer, REQID => $reqid,
        });
        _send_json($conn, {
            script => $name, exit => -1, reqid => $reqid,
            error  => 'invalid input: ' . $iv->{error},
        });
        return;
    }
    $input = undef unless @{ $iv->{names} };   # {} is no input

    my $script_path = Exec::Agent::Config::validate_script(
        $name, $allowlist, $config->{script_dirs}
    );
    # Re-apply the ownership rule at run time (T-045) when script_ownership is
    # strict: the script or a directory on its path may have changed since the
    # allowlist was loaded. Without an executor this is the enforcement; with
    # one, the executor enforces the same rule and this only refuses early, with
    # the same reason. With 'warn' (T-054, the default) a script that breaks the
    # rule runs; the reason was logged when the allowlist was loaded, and is not
    # logged again on each run.
    my $ownership = $config->{script_ownership} // 'warn';
    $script_path = undef
        if $script_path && $ownership eq 'strict'
        && defined Exec::Agent::Config::script_owner_problem($script_path);

    unless ($script_path) {
        # Say why (T-044): the reason a scripts.conf entry was skipped, or that
        # the name is not in scripts.conf at all.
        my $why = Exec::Agent::Config::not_permitted_reason(
            $name, $allowlist, $skipped, $config->{script_dirs}, $ownership
        );
        Exec::Log::log_action('WARNING', {
            ACTION => 'deny',
            SCRIPT => $name,
            PEER   => $peer,
            REQID  => $reqid,
        });
        _send_json($conn, {
            script => $name,
            exit   => -1,
            error  => "script not permitted: $why",
            reqid  => $reqid,
        });
        return;
    }

    # dispatchers= (T-063): a script limited to named dispatchers runs only for
    # them. $dispatcher is the id this agent resolved from its own trusted map
    # for the connection's certificate (issuing CA + serial), never a value
    # from the request. The executor checks the same limit from its own read
    # of scripts.conf.
    unless (Exec::Agent::Config::script_permits_dispatcher($name, $allowlist, $dispatcher)) {
        Exec::Log::log_action('WARNING', {
            ACTION     => 'deny',
            REASON     => 'dispatcher not in dispatchers=',
            SCRIPT     => $name,
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
        });
        _send_json($conn, {
            script => $name,
            exit   => -1,
            error  => "script not permitted: dispatcher '$dispatcher' is not in its dispatchers= list",
            reqid  => $reqid,
        });
        return;
    }

    # The script's declared input mode must be satisfiable by this request.
    my $input_mode = Exec::Agent::Config::script_input_mode($name, $allowlist);
    if (defined(my $why = _input_mode_problem($input_mode, $iv->{names}))) {
        Exec::Log::log_action('WARNING', {
            ACTION => 'deny', REASON => 'input does not fit mode', SCRIPT => $name,
            PEER => $peer, REQID => $reqid,
        });
        _send_json($conn, {
            script => $name, exit => -1, reqid => $reqid,
            error  => "invalid input: $why",
        });
        return;
    }

    # Agent auth hook - called after allowlist validation
    if ($config->{auth_hook}) {
        my $auth = Exec::Auth::check(
            action            => 'run',
            config            => $config,
            script            => $name,
            args              => $args,
            input_names       => $iv->{names},
            input_bytes       => $iv->{bytes},
            username          => $username,
            token             => $token,
            source_ip         => $peer,
            dispatcher        => $dispatcher,
            dispatcher_serial => $peer_serial,
        );
        unless ($auth->{ok}) {
            Exec::Log::log_action('WARNING', {
                ACTION     => 'deny',
                REASON     => $auth->{reason},
                SCRIPT     => $name,
                PEER       => $peer,
                DISPATCHER => $dispatcher,
                REQID      => $reqid,
            });
            _send_json($conn, {
                script => $name,
                exit   => -1,
                error  => 'not authorised: ' . $auth->{reason},
                reqid  => $reqid,
            });
            return;
        }
    }

    my $context = {
        script     => $name,
        args       => $args,
        reqid      => $reqid,
        peer_ip    => $peer,
        username   => $username,
        token      => $token,
        dispatcher => $dispatcher,
        timestamp  => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
    };

    # Asynchronous path: start the script detached, persist its result to the
    # agent's run store keyed by reqid, and return 202 immediately. The caller
    # fetches the result later via GET /result/<reqid>. A valid reqid is
    # required because it is the store key.
    # Confidential output (T-053): a script declared output=confidential in
    # scripts.conf has its stdout and stderr returned to the caller and marked
    # so the dispatcher does not store them. Nothing on the agent logs them.
    my $confidential = Exec::Agent::Config::script_output_mode($name, $allowlist) eq 'confidential';

    if ($data->{async}) {
        # An async result exists to be stored (here until fetched, then in the
        # dispatcher's run store until polled), so a script whose output must
        # never be stored cannot run async. Refused before anything is started
        # or recorded.
        if ($confidential) {
            Exec::Log::log_action('WARNING', {
                ACTION => 'deny', REASON => 'async run of an output=confidential script',
                SCRIPT => $name, PEER => $peer, REQID => $reqid,
            });
            _send_json($conn, {
                script => $name, exit => -1, reqid => $reqid,
                error  => "script '$name' is output=confidential: its output is never "
                        . 'stored, so it cannot run async; run it synchronously',
            });
            return;
        }
        unless (length $reqid && $reqid =~ /^[A-Za-z0-9_-]+\z/) {
            _send_json($conn, {
                script => $name, exit => -1, reqid => $reqid,
                error  => 'async run requires a valid reqid',
            });
            return;
        }

        my $sub = Exec::Agent::AsyncRunner::submit(
            reqid         => $reqid,
            script        => $name,
            script_path   => $script_path,
            args          => $args,
            context       => $context,
            input         => $input,
            input_mode    => $input_mode,
            input_tmpdir  => $config->{input_dir},
            caller_name   => $caller_name,
            owner         => $dispatcher,
            runs_dir      => _async_runs_dir($config),
            stdin_timeout => $config->{stdin_timeout} // 10,
            path          => Exec::Agent::Config::script_path($config),
            (defined $deadline ? (deadline => $deadline, grace => $grace) : ()),
            # With an executor (T-017) the detached job - this agent's user -
            # hands the run to the executor, which applies the script's
            # profile exactly as for a sync run, and records the outcome here
            # itself. Without one the job runs the script directly, as before.
            ($config->{executor_socket}
                ? (executor => _executor_request($config, $reqid, $dispatcher, $name, $args,
                                                 $context, $input, $input_mode, $caller_name))
                : ()),
        );

        if (!$sub->{ok} && ($sub->{reason} // '') eq 'busy') {
            Exec::Log::log_action('WARNING', {
                ACTION => 'run-async-busy',
                SCRIPT => $name,
                PEER   => $peer,
                REQID  => $reqid,
            });
            _send_raw($conn, 409, encode_json({
                script => $name, status => 'busy', reqid => $reqid,
                error  => 'script already running',
            }));
            return;
        }
        if (!$sub->{ok} && ($sub->{reason} // '') eq 'refused') {
            # The executor did not start it: the reason, as a sync run gets it.
            my $why = $sub->{executor_no_async}    ? 'executor does not support async runs'
                    : $sub->{executor_unavailable} ? 'executor unavailable'
                    :                                'refused by the executor';
            Exec::Log::log_action('ERR', {
                ACTION => 'run-async-refused', REASON => $why, SCRIPT => $name,
                PEER => $peer, DISPATCHER => $dispatcher, REQID => $reqid,
                ERROR => $sub->{error},
            });
            _send_json($conn, {
                script => $name, exit => $sub->{exit} // -1, reqid => $reqid,
                stdout => $sub->{stdout} // '', stderr => $sub->{stderr} // '',
                error  => $sub->{error},
            });
            return;
        }
        if (!$sub->{ok}) {
            _send_json($conn, {
                script => $name, exit => -1, reqid => $reqid,
                error  => 'could not start async job',
            });
            return;
        }

        Exec::Log::log_action('INFO', {
            ACTION     => 'run-async',
            SCRIPT     => $name,
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
            KEX        => Exec::TLS::kex_name($conn),
            (defined $caller_name ? (CALLER => $caller_name) : ()),
        });
        _send_raw($conn, 202, encode_json({
            script => $name, status => 'accepted', reqid => $reqid,
        }));
        return;
    }

    # Run path. With an executor_socket configured (privilege separation), hand
    # the run to the privileged executor, which re-derives the path and profile
    # from its own config and applies the profile before exec. Otherwise run it
    # directly (legacy, unprivileged-front-end-only). The executor resolves the
    # script by name; the context JSON goes to the script's stdin as before.
    my %stop = defined $stop_at ? (stop_at => $stop_at, grace => $grace, watch => $conn) : ();
    my $result;
    if ($config->{executor_socket}) {
        my $r = Exec::Agent::ExecClient::run(
            %{ _executor_request($config, $reqid, $dispatcher, $name, $args,
                                 $context, $input, $input_mode, $caller_name) },
            %stop,
        );
        if ($r->{executor_no_caller}) {
            # The executor running is older than this agent (not restarted
            # since the upgrade): it refused the caller frame before running
            # anything, and the run was sent again without the name.
            Exec::Log::log_action('WARNING', {
                ACTION => 'caller-name',
                RESULT => 'dropped',
                REASON => 'executor does not support caller names; restart ctrl-exec-executor.service',
                SCRIPT => $name, PEER => $peer, REQID => $reqid,
            });
            $caller_name = undef;   # the run line says what the script got
        }
        if ($r->{executor_no_input}) {
            Exec::Log::log_action('ERR', {
                ACTION => 'deny', REASON => 'executor does not support input',
                SCRIPT => $name, PEER => $peer, REQID => $reqid,
            });
            _send_json($conn, {
                script => $name, exit => -1, reqid => $reqid, error => $r->{error},
            });
            return;
        }
        if ($r->{executor_unavailable}) {
            Exec::Log::log_action('ERR', {
                ACTION => 'executor-unavailable',
                SCRIPT => $name,
                PEER   => $peer,
                REQID  => $reqid,
                ERROR  => $r->{error},
            });
        }
        $result = {
            exit    => $r->{exit},
            stdout  => $r->{stdout} // '',
            stderr  => $r->{stderr} // ($r->{error} // ''),
            stopped => $r->{stopped},
        };
    }
    else {
        $result = Exec::Agent::Runner::run_script(
            $script_path, $args, $context,
            $config->{stdin_timeout} // 10,
            { mode => $input_mode, input => $input, tmpdir => $config->{input_dir},
              caller_name => $caller_name, %stop },
            Exec::Agent::Config::script_path($config),
        );
    }

    my $stopped = $result->{stopped};
    if ($stopped) {
        # Never the output: it may be confidential, and goes only to the caller.
        Exec::Log::log_action('WARNING', {
            ACTION     => 'run-stopped',
            REASON     => $stopped,
            SCRIPT     => $name,
            DEADLINE   => $deadline,
            GRACE      => $grace,
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
        });
    }

    Exec::Log::log_action('INFO', {
        ACTION     => 'run',
        SCRIPT     => $name,
        EXIT       => $result->{exit},
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        REQID      => $reqid,
        KEX        => Exec::TLS::kex_name($conn),
        (defined $caller_name ? (CALLER => $caller_name) : ()),
    });

    # A caller that has gone gets no reply.
    return if $stopped && $stopped eq 'caller-gone';

    _send_json($conn, {
        script => $name,
        exit   => $result->{exit},
        stdout => $result->{stdout},
        stderr => $result->{stderr},
        reqid  => $reqid,
        ($stopped
            ? (timed_out => JSON::true,
               error     => Exec::Agent::Runner::stopped_error($stopped, $deadline))
            : ()),
        ($confidential ? (output_confidential => JSON::true) : ()),
    });
}

# The executor request for a run (Exec::Agent::ExecClient::run's arguments,
# without the stop options), sync or async (T-017).
# Confidential input (T-013): the executor takes the input mode from its own
# scripts.conf, so it is given everything any mode needs, built as Runner
# builds it: the stdin JSON for input=context (with 'input' when there is any),
# the CTRL_EXEC_CONTEXT JSON for raw and fields (no input, and no token: the
# environment reaches every child the script starts), and the fields. With no
# input for an input=context script a sync frame is the old one, so such runs
# work with an executor of either age.
sub _executor_request ($config, $reqid, $dispatcher, $name, $args, $context, $input,
                       $input_mode, $caller_name) {
    my %frame_input;
    if ($input || $input_mode ne 'context') {
        my %ctx = %$context;
        delete $ctx{token};
        %frame_input = (context => encode_json(\%ctx), input => $input // {});
    }
    return {
        socket        => $config->{executor_socket},
        reqid         => $reqid,
        dispatcher_id => $dispatcher,
        script        => $name,
        args          => $args,
        stdin         => encode_json($input ? { %$context, input => $input } : $context),
        %frame_input,
        (defined $caller_name ? (caller_name => $caller_name) : ()),
    };
}

# Largest deadline and grace an agent accepts (T-124), in seconds.
use constant MAX_DEADLINE => 31_536_000;   # a year: a bound, not a policy
use constant MAX_GRACE    => 300;

# The run deadline and grace from a /run body (T-124): (deadline, grace), or
# () when the body has no valid deadline. deadline is a whole number of
# seconds, 1..MAX_DEADLINE; deadline_grace 0..MAX_GRACE, and the default (5)
# when absent or invalid. Only the dispatcher's request decides there is a
# deadline; nothing here sets one.
sub run_deadline ($data) {
    my $d = $data->{deadline};
    return unless defined $d && !ref $d && $d =~ /\A[0-9]{1,9}\z/
               && $d >= 1 && $d <= MAX_DEADLINE;
    my $g = $data->{deadline_grace};
    $g = Exec::Agent::Runner::DEFAULT_GRACE()
        unless defined $g && !ref $g && $g =~ /\A[0-9]{1,3}\z/ && $g <= MAX_GRACE;
    return (0 + $d, 0 + $g);
}

# Why the request's input fields cannot be delivered in the script's input mode
# (undef when they can). Names fields, never values.
sub _input_mode_problem ($mode, $names) {
    if ($mode eq 'raw') {
        return 'script takes input=raw: exactly one input field is required, got ' . scalar(@$names)
            unless @$names == 1;
    }
    elsif ($mode =~ /\Araw:(.+)\z/s) {
        my $want = $1;
        return "script takes input=raw:$want but input field '$want' is missing"
            unless grep { $_ eq $want } @$names;
    }
    return;
}

sub handle_ping ($conn, $body, $peer, $config, $trusted, $peer_serial, $version) {
    my $dispatcher = _require_dispatcher($conn, $peer, $peer_serial, $trusted);
    return unless defined $dispatcher;

    my $data  = eval { decode_json($body) } // {};
    my $reqid = $data->{reqid} // '';

    # The expiry of the certificate this agent serves (agent.conf's cert), not
    # of one in the default directory (T-166).
    my $expiry = $config && $config->{cert}
        ? Exec::CertInfo::expiry_from_path($config->{cert}) : undef;

    Exec::Log::log_action('INFO', {
        ACTION     => 'ping',
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        REQID      => $reqid,
        KEX        => Exec::TLS::kex_name($conn),
    });

    # Report whether a renewed cert is already staged (awaiting the next restart
    # to be adopted), so the dispatcher does not re-renew on every maintenance run
    # while a cert sits staged - the live expiry still reads old until restart.
    my $staged_path = ($config && $config->{cert_staging_path})
                   // "$Exec::Paths::AGENT_STATE_DIR/agent.crt.staged";

    _send_json($conn, {
        status  => 'ok',
        host    => fqdn(),
        version => $version,
        expiry  => $expiry // 'unknown',
        staged  => ((-f $staged_path || Exec::Agent::AgentPairing::key_change_staged($config))
                       ? JSON::true : JSON::false),
        cert_algorithm_fields($config),
        reqid   => $reqid,
    });
}

# What /ping and /capabilities say about certificates (T-154): mldsa, whether
# this agent can take an ML-DSA certificate (detected once at start), and
# cert_algorithm, the algorithm of the certificate it serves.
sub cert_algorithm_fields ($config) {
    require Exec::CertAlg;
    return (
        mldsa          => (Exec::CertAlg::mldsa_supported() ? JSON::true : JSON::false),
        cert_algorithm => Exec::CertAlg::path_algorithm($config && $config->{cert}),
    );
}

# The CN for a renewal CSR: the CN of the agent's current certificate, which is
# the name it is registered under (the dispatcher binds the CSR CN to it). Falls
# back to fqdn() when the certificate is missing, unreadable or has no CN.
sub renewal_cn ($config) {
    return Exec::CertInfo::cn_from_path($config->{cert}) // fqdn();
}

# POST /renew - the dispatcher asks the agent to begin a cert renewal. The agent
# generates a CSR from its EXISTING key (key continuity preserved - no new key)
# carrying its current identity (CN), and returns it. Intentionally exempt from
# the trusted-dispatcher map check: during a dispatcher cert rotation the caller
# may present a new serial not yet in the map. mTLS with a CA-signed cert still
# applies (enforced at the TLS layer). See docs/SECURITY.md, Cert Rotation.
#
# Key change (T-154): a body with cert_algorithm other than that of the
# agent's certificate asks for a new key of that algorithm. That is not
# exempt: the caller must pass AgentPairing::key_change_refusal (a trusted
# dispatcher, the one whose CA issued this agent's certificate, the only one
# this agent trusts). The new key is kept pending until /renew-complete.
sub handle_renew ($conn, $body, $peer, $config, $trusted = undef, $peer_serial = undef, $peer_issuers = undef) {
    my $data  = eval { decode_json($body) } // {};
    my $reqid = $data->{reqid} // '';

    my $key = $config->{key};
    unless (defined $key && -f $key) {
        _send_json($conn, { status => 'error', error => 'agent key not available' });
        return;
    }

    require Exec::CertAlg;
    my $want = $data->{cert_algorithm};
    if (defined $want && !ref $want && $want ne Exec::CertAlg::path_algorithm($config->{cert})) {
        my ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $config, alg => $want,
            peer_serial => $peer_serial, trusted => $trusted, peer_issuers => $peer_issuers);
        my $r = defined $why ? undef : eval {
            Exec::Agent::AgentPairing::begin_key_change(config => $config, alg => $want,
                cn => renewal_cn($config));
        };
        $why //= 'could not make the new key: ' . ($@ || 'no CSR') unless $r && $r->{csr_pem};
        if (defined $why) {
            (my $e = $why) =~ s/\s+\z//;
            Exec::Log::log_action('ERR', { ACTION => 'renew', PEER => $peer, REQID => $reqid,
                KEY_CHANGE => $want, ERROR => $e });
            _send_json($conn, { status => 'error', error => $e });
            return;
        }
        Exec::Log::log_action('INFO', { ACTION => 'renew', PEER => $peer, REQID => $reqid,
            STATUS => 'csr-generated', KEY_CHANGE => $want });
        _send_json($conn, { status => 'ok', csr => $r->{csr_pem}, reqid => $reqid,
            key_change => JSON::true, cert_algorithm => $want });
        return;
    }

    my $r = eval {
        Exec::Agent::AgentPairing::generate_csr_only(hostname => renewal_cn($config), key_path => $key);
    };
    if (!$r || !$r->{csr_pem}) {
        Exec::Log::log_action('ERR', {
            ACTION => 'renew', PEER => $peer, REQID => $reqid,
            ERROR  => ($@ || 'CSR generation failed'),
        });
        _send_json($conn, { status => 'error', error => 'could not generate CSR' });
        return;
    }

    Exec::Log::log_action('INFO', {
        ACTION => 'renew', PEER => $peer, REQID => $reqid, STATUS => 'csr-generated',
    });
    _send_json($conn, { status => 'ok', csr => $r->{csr_pem}, reqid => $reqid });
}

# POST /renew-complete - the dispatcher delivers the signed cert. The agent
# validates it (verifies against its CA and that the public key matches its own
# key) and writes it, atomically, to the staging file in its own writable state
# dir. The cert is public material the agent owns, so it stages it itself - no
# privileged writer needed. The live cert (root-owned) is replaced from the
# staged copy by a root step at the next agent start (promote-cert), and the
# server adopts it on that restart. The existing cert stays valid in the meantime
# (renewal runs well before expiry). Exempt from the trusted-map check; mTLS
# still applies.
sub handle_renew_complete ($conn, $body, $peer, $config, $trusted = undef, $peer_serial = undef, $peer_issuers = undef) {
    my $data  = eval { decode_json($body) } // {};
    my $reqid = $data->{reqid} // '';
    my $cert  = $data->{cert};

    unless (defined $cert && length $cert) {
        _send_json($conn, { status => 'error', error => 'cert required' });
        return;
    }

    # A certificate for the pending key of a key change (T-154): staged with
    # its key and the new CA bundle, after the same caller checks as /renew.
    if (!ref $cert && Exec::Agent::AgentPairing::is_key_change_cert(config => $config, cert_pem => $cert)) {
        my $alg = $data->{cert_algorithm} // '';
        my ($why, $id) = Exec::Agent::AgentPairing::key_change_refusal(config => $config,
            alg => $alg, peer_serial => $peer_serial, trusted => $trusted,
            peer_issuers => $peer_issuers);
        my $r = defined $why ? { ok => 0, error => $why }
              : Exec::Agent::AgentPairing::stage_key_change(config => $config, cert_pem => $cert,
                    ca_pem => $data->{ca}, alg => $alg, dispatcher_serial => $data->{dispatcher_serial},
                    dispatcher_id => $id, peer_issuers => $peer_issuers);
        if ($r->{ok}) {
            Exec::Log::log_action('INFO', { ACTION => 'renew-complete', PEER => $peer, REQID => $reqid,
                STATUS => 'key-change-staged', KEY_CHANGE => $alg });
            _send_json($conn, { status => 'ok', reqid => $reqid, staged => JSON::true,
                key_change => JSON::true });
        }
        else {
            Exec::Log::log_action('ERR', { ACTION => 'renew-complete', PEER => $peer, REQID => $reqid,
                KEY_CHANGE => $alg, ERROR => $r->{error} });
            _send_json($conn, { status => 'error', error => $r->{error} });
        }
        return;
    }

    my $staged = $config->{cert_staging_path}
              // "$Exec::Paths::AGENT_STATE_DIR/agent.crt.staged";

    my $r = Exec::Agent::AgentPairing::stage_renewed_cert(
        cert_pem    => $cert,
        ca_path     => $config->{ca},
        key_path    => $config->{key},
        cert_path   => $config->{cert},
        staged_path => $staged,
    );

    if ($r->{ok}) {
        Exec::Log::log_action('INFO', {
            ACTION => 'renew-complete', PEER => $peer, REQID => $reqid, STATUS => 'cert-staged',
        });
        _send_json($conn, { status => 'ok', reqid => $reqid, staged => JSON::true });
    }
    else {
        Exec::Log::log_action('ERR', {
            ACTION => 'renew-complete', PEER => $peer, REQID => $reqid, ERROR => $r->{error},
        });
        _send_json($conn, { status => 'error', error => $r->{error} });
    }
}

sub handle_capabilities ($conn, $peer, $allowlist, $config, $trusted, $peer_serial = undef, $schemas = undef, $version = undef) {
    $schemas //= {};

    my $dispatcher = _discovery_gate($conn, $peer, $config, $trusted, $peer_serial,
                                     'discovery', 'capabilities-deny');
    return unless defined $dispatcher;

    my @scripts;
    for my $name (sort keys %$allowlist) {
        # A script limited to other dispatchers (dispatchers=, T-063) is not
        # disclosed to this one.
        next unless Exec::Agent::Config::script_permits_dispatcher($name, $allowlist, $dispatcher);
        my $path  = Exec::Agent::Config::validate_script($name, $allowlist);
        my $entry = {
            name       => $name,
            path       => $path,
            executable => ((defined $path && -x $path) ? JSON::true : JSON::false),
            profile    => scalar(Exec::Agent::Config::script_profile($name, $allowlist)),
            input      => Exec::Agent::Config::script_input_mode($name, $allowlist),
            output     => Exec::Agent::Config::script_output_mode($name, $allowlist),
        };
        # Advertise the script's schema sidecar when present (the agent only
        # transports it; the consumer interprets it). See docs/SCHEMA-SIDECAR.md.
        if (my $sc = $schemas->{$name}) {
            $entry->{schema}         = $sc->{schema};
            $entry->{schema_version} = $sc->{schema_version};
        }
        push @scripts, $entry;
    }

    Exec::Log::log_action('INFO', {
        ACTION     => 'capabilities',
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        SCRIPTS    => scalar @scripts,
    });

    _send_json($conn, {
        status  => 'ok',
        host    => fqdn(),
        version => $version,
        scripts => \@scripts,
        tags    => $config->{tags} // {},
        cert_algorithm_fields($config),
    });
}

# The gate /capabilities and /audit share: the caller's cert serial must be in
# the trusted map, then the agent's auth hook (if any) must allow $action.
# Returns the dispatcher id, or sends the 403, logs $deny_action and returns
# undef. One gate, so the audit is never readable by anyone discovery is not.
sub _discovery_gate ($conn, $peer, $config, $trusted, $peer_serial, $action, $deny_action) {
    $peer_serial //= '';
    $trusted     //= {};

    # Restrict discovery to a trusted dispatcher cert.
    # Each entry in the trusted-dispatcher map was recorded at pairing time from
    # the dispatcher's own cert. Any CA-signed peer whose serial is not in the
    # map is rejected - this closes lateral reconnaissance from a compromised
    # agent peer. The resolved identity also attributes the discovery.
    #
    # Fail closed when the map is empty (agent not yet paired, or its map was
    # lost): an empty map means no dispatcher is trusted, so the allowlist - the
    # script names, paths and schemas - is not disclosed to any CA-signed peer.
    # This matches /run, /ping, /rotate-serial and /result, which all hard-deny
    # on an unresolved dispatcher. Re-pair to repopulate the map.
    my $dispatcher = Exec::Agent::AgentPairing::dispatcher_trusted($peer_serial, $trusted);
    unless (defined $dispatcher) {
        Exec::Log::log_action('WARNING', {
            ACTION      => $deny_action,
            PEER        => $peer,
            PEER_SERIAL => $peer_serial,
            REASON      => (%$trusted ? 'serial-mismatch'
                                      : 'no trusted dispatchers stored'),
        });
        _send_raw($conn, 403, encode_json({ error => 'forbidden' }));
        return;
    }

    # Auth hook - called after serial check, before building scripts list.
    # username and token are not present on these requests (no body); hooks
    # that require a token will correctly deny unauthenticated callers.
    if ($config->{auth_hook}) {
        my $auth = Exec::Auth::check(
            action            => $action,
            config            => $config,
            script            => '',
            args              => [],
            username          => '',
            token             => '',
            source_ip         => $peer,
            dispatcher        => $dispatcher,
            dispatcher_serial => $peer_serial,
        );
        unless ($auth->{ok}) {
            Exec::Log::log_action('WARNING', {
                ACTION     => $deny_action,
                PEER       => $peer,
                DISPATCHER => $dispatcher,
                REASON     => $auth->{reason},
            });
            _send_raw($conn, 403, encode_json({ error => 'not authorised' }));
            return;
        }
    }
    return $dispatcher;
}

# --- capability audit (T-123) ---
#
# GET /audit: for each script this dispatcher may run (dispatchers= applied, as
# /capabilities), what the executor will actually do with it - its own
# `ctrl-exec-executor resolve` decision (path, profile, run_as, caps, writable,
# no_new_privileges, input, output, or DENY and why) and its ownership verdict
# (`check-path`) - plus the facts that decide the rest: whether the executor is
# in use (without it every script runs as the agent's own user, profiles not
# applied), the agent's user, script_path, script_ownership, script_dirs and
# version. Gated exactly as /capabilities (trusted serial, then the auth hook,
# here with action 'audit'). Nothing secret is read or returned: no key, cert,
# token, hook output or input value - only what agent.conf's profiles and
# scripts.conf already say, as the executor reads them.
#
# The executor is asked by running its binary's read-only `resolve` and
# `check-path` subcommands as the agent user, with no shell, on the same two
# files this agent loaded: the code the serving executor runs for every request
# (parse_agent_conf, find_script, path_in_dirs, find_profile, the ownership
# check), so the answer is its own, and the executor's socket protocol is
# unchanged. Neither subcommand needs privilege or writes anything.

# Where the executor binary is installed: /usr/sbin by the packages,
# /usr/local/sbin by install.sh. Fixed paths, never a PATH search.
our @EXECUTOR_BINS = ('/usr/sbin/ctrl-exec-executor', '/usr/local/sbin/ctrl-exec-executor');

# The files this agent serves from; `serve` sets them to the paths it loaded.
our $AGENT_CONF   = "$Exec::Paths::AGENT_CONF_DIR/agent.conf";
our $SCRIPTS_CONF = "$Exec::Paths::AGENT_CONF_DIR/scripts.conf";

# The fields of an executor `resolve` OK line, in its order.
my @RESOLVE_KEYS = qw(path profile run_as nnp caps writable input output
                      ownership dispatchers script_path input_source output_source sidecar);

sub _executor_bin () {
    for my $b (@EXECUTOR_BINS) { return $b if -f $b && -x _ }
    return;
}

# Run the executor binary with @args (no shell); returns (stdout, exit code).
sub _executor_out ($bin, @args) {
    local $SIG{CHLD} = 'DEFAULT';
    open(my $fh, '-|', $bin, @args) or return ('', -1);
    local $/;
    my $out = <$fh> // '';
    close $fh;
    return ($out, $? == -1 ? -1 : $? >> 8);
}

# Parse a `resolve` line into a hash, or undef when it is neither OK nor DENY.
sub parse_resolve ($line) {
    $line =~ s/\n\z//;
    return { decision => 'deny', reason => $1 } if $line =~ /\ADENY (.*)\z/s;
    return unless $line =~ s/\AOK //;
    my $alt = join '|', @RESOLVE_KEYS;
    my %r;
    for my $kv (split /\|(?=(?:$alt)=)/, $line) {
        my ($k, $v) = split /=/, $kv, 2;
        return unless defined $v;
        $r{$k} = $v;
    }
    return unless defined $r{path} && defined $r{profile} && defined $r{run_as};
    $r{decision} = 'allow';
    return \%r;
}

# One script's audit entry, through the executor ($bin) or, without one, as the
# agent runs it itself.
sub _audit_entry ($name, $allowlist, $config, $bin, $agent_user) {
    my $path = Exec::Agent::Config::validate_script($name, $allowlist);
    my $d    = Exec::Agent::Config::script_dispatchers($name, $allowlist);
    my %e = (
        name        => $name,
        profile     => scalar(Exec::Agent::Config::script_profile($name, $allowlist)),
        input       => Exec::Agent::Config::script_input_mode($name, $allowlist),
        output      => Exec::Agent::Config::script_output_mode($name, $allowlist),
        # Where the two modes came from (T-056): scripts.conf, the script's
        # schema sidecar or the default.
        input_source  => Exec::Agent::Config::script_input_source($name, $allowlist),
        output_source => Exec::Agent::Config::script_output_source($name, $allowlist),
        # Whether dispatchers= limits it - never the list, which names other
        # dispatchers.
        limited     => ($d ? JSON::true : JSON::false),
        # The file the entry came from (scripts.conf or a file in scripts.d,
        # T-137). Not 'source': that names who decides, the executor or the agent.
        defined_in  => (ref $allowlist->{$name} eq 'HASH' ? $allowlist->{$name}{source} : undef),
    );

    unless ($config->{executor_socket}) {
        # No executor: the agent runs the script itself, as its own user; the
        # profile is parsed but not applied.
        my $p = do { local $SIG{__WARN__} = sub {}; Exec::Agent::Config::validate_script(
                         $name, $allowlist, $config->{script_dirs}) };
        return {
            %e,
            source          => 'agent',
            profile_applied => JSON::false,
            path            => $path,
            executable      => ((defined $path && -x $path) ? JSON::true : JSON::false),
            (defined $p ? (decision => 'allow')
                        : (decision => 'deny', reason => 'not-in-script-dirs')),
            user     => $agent_user,
            run_as   => undef,
            nnp      => undef,
            caps     => [],
            writable => [],
        };
    }

    return { %e, source => 'executor', path => $path, decision => 'unknown',
             reason => 'the executor binary was not found (' . join(', ', @EXECUTOR_BINS) . ')' }
        unless defined $bin;

    my ($out, $rc) = _executor_out($bin, 'resolve', $AGENT_CONF, $SCRIPTS_CONF, $name);
    my $r = $rc == 0 ? parse_resolve($out) : undef;
    unless ($r) {
        return { %e, source => 'executor', path => $path, decision => 'unknown',
                 reason => ($rc == 2 ? 'the executor cannot read its configuration'
                                     : 'the executor gave no decision') };
    }
    if ($r->{decision} eq 'deny') {
        return { %e, source => 'executor', path => $path, decision => 'deny',
                 reason => $r->{reason} };
    }

    my %x = (
        %e,
        source          => 'executor',
        profile_applied => JSON::true,
        decision        => 'allow',
        path            => $r->{path},
        executable      => (-x $r->{path} ? JSON::true : JSON::false),
        profile         => $r->{profile},
        input           => $r->{input}  // $e{input},
        output          => $r->{output} // $e{output},
        # The executor's own reading of scripts.conf and the sidecar, as it
        # will act on it; the warnings are why a sidecar was not used.
        input_source    => $r->{input_source}  // $e{input_source},
        output_source   => $r->{output_source} // $e{output_source},
        (length($r->{sidecar} // '') ? (sidecar_warnings => [ split /; (?=schema sidecar )/, $r->{sidecar} ]) : ()),
        run_as          => $r->{run_as},
        # No run_as: the action keeps the executor's own user, root.
        user            => (length $r->{run_as} ? $r->{run_as} : 'root'),
        nnp             => ($r->{nnp} ? JSON::true : JSON::false),
        caps            => [ grep { length } split /,/, $r->{caps} // '' ],
        # Empty: the filesystem is not confined (the control dirs stay read-only).
        writable        => [ grep { length } split /:/, $r->{writable} // '' ],
    );

    # The ownership rule (T-045/T-054), checked as the executor checks it
    # before every run; with script_ownership = strict a DENY is a refusal.
    my ($own) = _executor_out($bin, 'check-path', $r->{path});
    $own =~ s/\n\z//;
    $x{ownership_check} = length $own ? $own : 'UNKNOWN no verdict';
    if (($r->{ownership} // '') eq 'strict' && $own =~ /\ADENY (.*)\z/s) {
        $x{decision} = 'deny';
        $x{reason}   = "ownership: $1";
    }
    return \%x;
}

sub handle_audit ($conn, $peer, $allowlist, $config, $trusted, $peer_serial = undef, $version = undef) {
    my $dispatcher = _discovery_gate($conn, $peer, $config, $trusted, $peer_serial,
                                     'audit', 'audit-deny');
    return unless defined $dispatcher;

    my $agent_user = scalar(getpwuid($<)) // "$<";
    my $executor   = $config->{executor_socket} ? 1 : 0;
    my $bin        = $executor ? _executor_bin() : undef;

    my @scripts;
    for my $name (sort keys %$allowlist) {
        next unless Exec::Agent::Config::script_permits_dispatcher($name, $allowlist, $dispatcher);
        push @scripts, _audit_entry($name, $allowlist, $config, $bin, $agent_user);
    }

    Exec::Log::log_action('INFO', {
        ACTION     => 'audit',
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        SCRIPTS    => scalar @scripts,
    });

    _send_json($conn, {
        status           => 'ok',
        host             => fqdn(),
        version          => $version,
        agent_user       => $agent_user,
        executor         => ($executor ? JSON::true : JSON::false),
        ($executor ? (
            executor_available => (defined Exec::Agent::ExecClient::probe($config->{executor_socket})
                                       ? JSON::false : JSON::true),
            executor_bin       => $bin,
        ) : ()),
        script_ownership => $config->{script_ownership} // 'warn',
        script_path      => Exec::Agent::Config::script_path($config),
        script_dirs      => $config->{script_dirs} // [],
        scripts          => \@scripts,
    });
}

# Return the stored result for an async run keyed by reqid.
# Gated by the same dispatcher-serial check as /run: only the genuine
# ctrl-exec cert may fetch results. The reqid is a 64-bit unguessable token,
# so an agent only holds a result for a reqid it actually ran.
#
# Responses:
#   200 { status => 'running', ... }   job still detached
#   200 { status => 'done', exit, stdout, stderr, ... }
#   404 { status => 'unknown' }        no record (never ran here, or TTL-purged)
sub handle_result ($conn, $reqid, $peer, $config, $trusted, $peer_serial) {
    my $dispatcher = _require_dispatcher($conn, $peer, $peer_serial, $trusted, $reqid);
    return unless defined $dispatcher;

    my $record = Exec::Agent::AsyncRunner::result($reqid, _async_runs_dir($config), $dispatcher);

    unless ($record) {
        Exec::Log::log_action('INFO', {
            ACTION     => 'result-miss',
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
        });
        _send_raw($conn, 404, encode_json({ status => 'unknown', reqid => $reqid }));
        return;
    }

    # Owner-gate: a run's result is returned only to the dispatcher that
    # submitted it. A trusted-but-different dispatcher is answered exactly as if
    # the reqid were unknown - never confirming the run exists, and never
    # disclosing another dispatcher's output.
    unless (Exec::Agent::AsyncRunner::owned_by($record, $dispatcher)) {
        Exec::Log::log_action('WARNING', {
            ACTION     => 'result-deny',
            PEER       => $peer,
            DISPATCHER => $dispatcher,
            REQID      => $reqid,
            REASON     => 'not-owner',
        });
        _send_raw($conn, 404, encode_json({ status => 'unknown', reqid => $reqid }));
        return;
    }

    Exec::Log::log_action('INFO', {
        ACTION     => 'result',
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        REQID      => $reqid,
        STATUS     => $record->{status} // 'unknown',
    });
    _send_json($conn, $record);
}

# Stop a running async run by reqid (T-125). The same gate as /result: the
# trusted-serial check, and the run is looked up in the calling dispatcher's
# own namespace and owner-checked, so another dispatcher's reqid is answered
# exactly as an unknown one. The script's process group gets SIGTERM, then
# SIGKILL after the run's grace (5 s unless the run was given one); the run's
# record becomes status done, exit -1, stopped true. Sync runs have no reqid
# here and are stopped by their deadline (T-124).
#
# Responses:
#   200 { reqid, stop => 'stopped',  status => 'done', exit => -1, stdout, stderr, ... }
#   200 { reqid, stop => 'stopping' }   asked; the final record is not written yet
#   200 { reqid, stop => 'finished', status => 'done', exit, ... }  already ended
#   404 { status => 'unknown' }         no such run for this dispatcher
sub handle_stop ($conn, $reqid, $peer, $config, $trusted, $peer_serial) {
    my $dispatcher = _require_dispatcher($conn, $peer, $peer_serial, $trusted, $reqid);
    return unless defined $dispatcher;

    my $r = Exec::Agent::AsyncRunner::stop($reqid, _async_runs_dir($config), $dispatcher);

    Exec::Log::log_action(($r->{result} eq 'unknown' ? 'WARNING' : 'INFO'), {
        ACTION     => 'stop',
        PEER       => $peer,
        DISPATCHER => $dispatcher,
        REQID      => $reqid,
        RESULT     => $r->{result},
    });
    if ($r->{result} eq 'unknown') {
        _send_raw($conn, 404, encode_json({ status => 'unknown', reqid => $reqid }));
        return;
    }
    _send_json($conn, { %{ $r->{record} // {} }, reqid => $reqid, stop => $r->{result},
                        (defined $r->{error} ? (error => $r->{error}) : ()) });
}

# Resolve the agent-side async run store directory from config, with the
# packaged default.
sub _async_runs_dir ($config) {
    return $config->{async_runs_dir} // "$Exec::Paths::AGENT_STATE_DIR/runs";
}

# Extract the peer certificate serial number from an IO::Socket::SSL
# connection as a lowercase hex string.
# IO::Socket::SSL's peer_certificate('serialNumber') is not supported in
# all versions - use Net::SSLeay directly to read the ASN1 integer.
# Returns '' if no peer cert or serial cannot be read.
#
# Public (not _private): the agent's accept loop calls this from the bin BEFORE
# it forks - the serial must be read in the parent while the SSL object is still
# valid - so it is part of this module's cross-package interface alongside
# handle_connection, not an internal helper.
sub peer_serial ($conn) {
    my $ssl  = eval { $conn->_get_ssl_object } or return '';
    # SSL_get_peer_certificate hands back a counted reference that the caller
    # owns and must X509_free. This runs in the long-lived accept-loop parent
    # once per connection; without the free it leaked one parsed certificate
    # per connection (~230 MB RSS after two weeks of dashboard polling).
    my $cert = eval { Net::SSLeay::get_peer_certificate($ssl) } or return '';
    my $hex  = eval {
        my $asn1 = Net::SSLeay::X509_get_serialNumber($cert) or die "no serial\n";
        Net::SSLeay::P_ASN1_INTEGER_get_hex($asn1);
    } // '';
    Net::SSLeay::X509_free($cert);
    return lc $hex;
}

# The fingerprints of the CAs in $bundle (AgentPairing::load_ca_bundle) that
# issued the peer's certificate on $conn: an arrayref, normally of one. Empty
# when there is no peer certificate or no bundle CA issued it - such a peer
# matches no issuer-keyed entry in the trusted map. Called in the accept-loop
# parent before fork, like peer_serial, and from the certificate itself rather
# than the handshake, so it holds for a resumed session too.
sub peer_issuers ($conn, $bundle) {
    my $ssl  = eval { $conn->_get_ssl_object } or return [];
    my $cert = eval { Net::SSLeay::get_peer_certificate($ssl) } or return [];
    my @fprs = eval { Exec::Agent::AgentPairing::cert_issuers($cert, $bundle) };
    Net::SSLeay::X509_free($cert);
    return \@fprs;
}

# The REASON of a tls-failure log line (T-068): $reason is the handshake's own
# error; $peer_pem the peer certificate that failed verification, as the
# listener's verify callback recorded it (undef when none failed). When it was
# refused for the same-name reason (AgentPairing::same_name_refusal) the cause
# and the fix are added, since OpenSSL's "certificate verify failed" does not
# say that the dispatcher is too old. The refusal itself is unchanged.
sub tls_failure_reason ($reason, $peer_pem, $bundle) {
    return $reason unless defined $peer_pem;
    my $why = Exec::Agent::AgentPairing::same_name_refusal($peer_pem, $bundle) or return $reason;
    return "$reason - the dispatcher certificate (serial $why->{serial}) predates 0.14: it has no"
         . " Authority Key Identifier and its CA has the same name ($why->{issuer}) as another CA"
         . ' this agent trusts, so it is not compatible. Upgrade that dispatcher to 0.14 or later'
         . " and run 'ctrl-exec-dispatcher rotate-cert' there (an upgrade alone keeps the old"
         . " certificate), then pair this agent with it again: sudo ctrl-exec-agent request-pairing"
         . ' --dispatcher <that-dispatcher>';
}

# Give the TLS listener a new set of trusted CAs without a restart (T-062):
# $ctx is the listener's SSL_CTX (from SSL_create_ctx_callback), $bundle the CA
# bundle as AgentPairing::load_ca_bundle returns it. A fresh certificate store
# holding exactly those CAs replaces the context's store (the context frees the
# old one), with the verification flags IO::Socket::SSL sets. It runs in the
# accept-loop parent between connections; a handshake already done keeps the
# result it had, and every later handshake verifies against the new set.
# Returns 1, or 0 when the store could not be built (the old one stays).
sub set_listener_cas ($ctx, $bundle) {
    return 0 unless $ctx && ref $bundle eq 'ARRAY' && @$bundle;
    my $store = Net::SSLeay::X509_STORE_new() or return 0;
    for my $ca (@$bundle) {
        unless ($ca->{x509} && Net::SSLeay::X509_STORE_add_cert($store, $ca->{x509})) {
            Net::SSLeay::X509_STORE_free($store);
            Net::SSLeay::ERR_clear_error();
            return 0;
        }
    }
    my $flags = eval { Net::SSLeay::X509_V_FLAG_TRUSTED_FIRST() } // 0;
    Net::SSLeay::X509_STORE_set_flags($store, $flags) if $flags;
    Net::SSLeay::CTX_set_cert_store($ctx, $store);
    return 1;
}

# Bounds for draining a refused connection (see drain_refused).
use constant DRAIN_MAX_BYTES => 65536;
use constant DRAIN_TIMEOUT   => 1;

# After a refusal (the 429) has been written on $conn: send close_notify, half-
# close the write side, then read and discard whatever the client already sent
# until it closes, DRAIN_MAX_BYTES have arrived or DRAIN_TIMEOUT seconds (in
# total, not per read) have passed. Closing a socket with unread data makes the
# kernel send a reset, which can discard the reply before the client reads it.
# This runs in the accept-loop parent, so the bound is also the longest one
# refused client can hold the loop. The raw descriptor is read, not the SSL
# handle: the bytes are discarded, so they need not be decrypted.
sub drain_refused ($conn) {
    my $fd = fileno($conn);
    return unless defined $fd;
    my $ssl = eval { $conn->_get_ssl_object };
    eval { Net::SSLeay::shutdown($ssl) } if $ssl;
    shutdown($conn, 1);
    my $got = 0;
    my $buf;
    my $deadline = Time::HiRes::time() + DRAIN_TIMEOUT;
    while ($got < DRAIN_MAX_BYTES) {
        my $left = $deadline - Time::HiRes::time();
        last if $left <= 0;
        my $rin = '';
        vec($rin, $fd, 1) = 1;
        my $n = select(my $rout = $rin, undef, undef, $left);
        next if $n < 0 && $! == EINTR;
        last if $n <= 0;
        my $r = POSIX::read($fd, $buf, 4096);
        last if !defined $r && $! != EINTR && $! != EAGAIN;
        last if defined $r && $r == 0;
        $got += $r if $r;
    }
    return;
}

# Seconds the serve loop allows a connecting peer to complete the TLS handshake
# (the whole handshake, not each read). It runs in the accept-loop parent, so
# this is also the longest one silent client can hold the loop for everyone else.
use constant HANDSHAKE_TIMEOUT => 5;

# Classify a failed $server->accept for the serve loop. $errno is $!+0 captured
# IMMEDIATELY after accept returned undef (any later call clobbers it), $ssl_err
# is $IO::Socket::SSL::SSL_ERROR at that moment. Returns:
#   'retry'     - interrupted or transient (EINTR from a SIGHUP reload, EAGAIN,
#                 ECONNABORTED): go straight back to accept.
#   'fatal'     - the listening socket itself is gone/invalid (EBADF, EINVAL,
#                 ENOTSOCK): nothing further can be accepted, exit the loop.
#   'handshake' - everything else: a peer that failed the TLS handshake, or a
#                 peer-side reset mid-handshake. Count it for the probe limit
#                 and carry on serving.
# The pre-0.12.4 loop asked the LISTENING socket for its peerhost before testing
# $!, which always sets ENOTCONN, so every failed accept - a stranger's bad
# handshake, or the EINTR a reload produces - looked fatal and stopped the agent.
sub accept_failure_action ($errno, $ssl_err) {
    $errno   //= 0;
    $ssl_err //= '';
    return 'retry' if $errno == EINTR || $errno == EAGAIN
                   || $errno == EWOULDBLOCK || $errno == ECONNABORTED;
    return 'fatal' if $errno == EBADF || $errno == EINVAL || $errno == ENOTSOCK;
    return 'handshake';
}

sub _send_json ($conn, $data) {
    _send_raw($conn, 200, encode_json($data));
}

sub _send_raw ($conn, $code, $body) {
    Exec::Http::send_raw($conn, $code, $body);
}


# What identifies the on-disk state of the given files (T-059): device, inode,
# size, modification and change time (sub-second), or 'missing'. The serve loop
# keeps the signature of agent.conf and scripts.conf as last read and reloads
# both when it differs, so an edit is picked up at the next connection - by a
# rename (new inode), an in-place write (size, mtime) or a chmod (ctime).
#
# A directory in the list (scripts.d, profiles.d: T-137) stands for itself and
# for each of its NAME.conf files, by name, so a file added, changed or removed
# there changes the signature too.
sub config_files_signature (@paths) {
    my $one = sub ($p) {
        my @st = Time::HiRes::stat($p);
        return @st ? join(':', @st[0, 1, 7, 9, 10]) : 'missing';
    };
    return join '|', map {
        my $p = $_;
        if (-d $p) {
            my $state = eval { Exec::Agent::Config::conf_dir_state($p) };
            join '|', $one->($p), ($state
                ? (map { "$_=" . $one->($_) } @{ $state->{files} })
                : 'unreadable');
        }
        else { $one->($p) }
    } @paths;
}

# The agent's fully-qualified hostname. This is the value reported at pairing -
# which becomes the dispatcher's registry key and, under lookup_by=hostname, the
# address it connects back on - and the self-reported host in run/capabilities
# responses. A bare short hostname (what Sys::Hostname::hostname returns on most
# hosts) does not resolve across subdomains, so a dispatcher on a different
# network cannot reach the agent by it; an FQDN also stays consistent if the
# dispatcher itself moves. Prefer Net::Domain::hostfqdn(); fall back to the short
# name only when no domain is configured. Memoised - the name does not change
# while the process runs, and the serve path calls this per request.
our $FQDN;
sub fqdn {
    return $FQDN if defined $FQDN;
    my $f = eval { require Net::Domain; Net::Domain::hostfqdn() };
    # hostfqdn() can return 'host..' on a node with no DNS domain: strip the
    # trailing dots, and keep the result only if it still has a domain and no
    # empty label.
    if (defined $f) { $f =~ s/\.+\z//; }
    $FQDN = (defined $f && $f =~ /\./ && !Exec::Hostname::has_empty_label($f)) ? $f : hostname();
    return $FQDN;
}

1;
