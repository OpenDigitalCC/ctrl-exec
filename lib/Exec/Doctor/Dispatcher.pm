package Exec::Doctor::Dispatcher;

# The checks of 'ctrl-exec-dispatcher doctor' (T-055): the config directory
# (T-047/T-065, Exec::DispatcherConfig::conf_dir_state), ctrl-exec.conf, the
# dispatcher's certificate and CA, the auth hook, the API listener settings
# (Exec::API::listen_plan, as ctrl-exec-api checks them at start) and its unix
# socket, the agent registry (agents whose certificate another
# dispatcher's CA issued, T-062), and certificate rotation (an interrupted
# rotation, agents that missed one, T-069). Report only, except under --fix.
#
# The automatic fixes (--fix), and why each is safe:
#   api-socket-mode   the API's unix socket gets mode 0660 again, the mode
#       ctrl-exec-api gives it at every start: it narrows access (no 'other'
#       bits), and only back to what the next start of the API sets anyway.
#   api-socket-group  the socket gets api_socket_group again, as the API sets
#       it at every start; same reasoning.
# Everything else is reported with its fix and left alone: moving the config
# directory is the installers' job (only they run while nothing else can), and
# auth, certificates and agents need the operator's decision.

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use Exec::Doctor           qw();
use Exec::DispatcherConfig qw();
use Exec::Agent::Config    qw();
use Exec::CertInfo         qw();
use Exec::CA               qw();
use Exec::Registry         qw();
use Exec::APIClient        qw();
use Exec::TLS              qw();
use Exec::Pairing          qw();
use Exec::Paths ();

use constant EXPIRY_PROBLEM_DAYS => 30;

sub _err ($e) {
    $e //= 'unknown error';
    $e =~ s/ at \S+ line \d+\.?\s*$//;
    $e =~ s/\s+\z//;
    return $e;
}

sub _q ($p) { return $p =~ m{\A[\w./:+@%=-]+\z} ? $p : "'" . ($p =~ s/'/'\\''/gr) . "'" }

sub _days_left ($expiry) {
    my $epoch = Exec::CertInfo::expiry_epoch($expiry);
    return defined $epoch ? int(($epoch - time) / 86400) : undef;
}

# How the installers' move is re-run on this host: the package's configure,
# or install.sh for a tarball install. Seam for tests.
our $DPKG_INFO = '/var/lib/dpkg/info/ctrl-exec-dispatcher.list';
sub _rerun_installer () {
    return -e $DPKG_INFO ? 'sudo dpkg-reconfigure ctrl-exec-dispatcher'
                         : 'sudo ./install.sh --dispatcher (from the release tarball)';
}

# A hook that authorises everything: after comments and blank lines, nothing
# but 'exit 0' (or true, or ':'). The shipped auth-hook.example is one.
sub hook_allows_all ($text) {
    my @cmd = grep { /\S/ && !/^\s*#/ } split /\n/, $text;
    return !grep { !/^\s*(?:exit\s+0|true|:)\s*;?\s*$/ } @cmd;
}

# checks(config => <ctrl-exec.conf or undef for the default>)
# Returns an arrayref of findings (Exec::Doctor).
sub checks (%o) {
    my @f;
    my $P = \&Exec::Doctor::problem;
    my $N = \&Exec::Doctor::note;
    my ($old, $new) = ($Exec::DispatcherConfig::LEGACY_DIR, $Exec::DispatcherConfig::CONF_DIR);
    my $as_root = 'sudo ctrl-exec-dispatcher doctor';

    # Which directory holds the config (T-047/T-065). A directory this user
    # cannot search would be judged absent, so say so instead of guessing.
    for my $d ($old, $new) {
        next unless -d $d && !-x _;
        # T-076: for a non-root caller this is also why ced will not work for them.
        push @f, $> ? $P->('access', "Could not search $d (permission denied) as " . _me()
                          . ", so ced will not work for this user, and nothing else was checked.",
                          "use sudo (sudo ctrl-exec-dispatcher ...) or the API; the dispatcher's key is"
                          . ' root and service user only by design, not for the ctrl-exec group; with api_socket set, ced run|ping use the API by themselves')
                  : $N->('access', "Could not search $d (permission denied), so nothing else was checked.",
                      $as_root);
        return \@f;
    }
    my $state = Exec::DispatcherConfig::conf_dir_state();
    if ($state->{action} eq 'refuse') {
        my $both = $state->{message} =~ /^Both /m ? ' Both hold a CA (ca.key).' : '';
        push @f, $P->('config-dir', "ced and ctrl-exec-api refuse to start (exit 78): $old exists and is"
            . " not a symlink to $new, and it is not the layout an upgrade moves.$both",
            "keep the directory whose CA your agents trust: merge it into $new, then: sudo rm -r $old,"
            . " and change $old/ to $new/ in $new/ctrl-exec.conf");
        return \@f unless defined $o{config};
    }
    elsif ($state->{action} eq 'in-place') {
        if ($state->{mount}) {
            push @f, $N->('config-dir-in-place', "The dispatcher config is a mount at $old and is used"
                . ' there; it works as it is.',
                "mount the volume at $new instead, change $old/ to $new/ in its ctrl-exec.conf, and"
                . ' recreate the container');
        }
        else {
            my $first = -l $new ? "sudo rm $new (a symlink), then: "
                      : (-e "$new.seeded" || -l "$new.seeded") ? "sudo rm -r $new.seeded, then: "
                      : '';
            push @f, $N->('config-dir-in-place', "The dispatcher config is still at $old and is used"
                . " there; it works as it is, but has not been moved to $new.",
                $first . _rerun_installer() . " (moves it and leaves a symlink at $old)");
        }
    }

    my $path = $o{config} // "$state->{dir}/ctrl-exec.conf";
    if (defined(my $p = Exec::Agent::Config::unreadable_path($path))) {
        push @f, $N->('access', "Could not read $p (permission denied), so nothing else was checked.",
                      $as_root);
        return \@f;
    }
    my $config = eval { Exec::DispatcherConfig::load_config($path) };
    unless ($config) {
        push @f, $P->('config', "$path cannot be loaded: " . _err($@) . '.', 'sudoedit ' . _q($path));
        return \@f;
    }

    my $sock = $config->{api_socket};
    if ($> && defined Exec::Agent::Config::unreadable_path($config->{key})
        && defined $sock && length $sock && !defined Exec::APIClient::unusable_reason($sock)) {
        # T-080: ced run|ping take the API socket for this user, so they work.
        push @f, $N->('key-unreadable', "Could not read $config->{key} as " . _me()
            . "; ced run and ping go through the API socket ($sock) instead, other commands"
            . ' that contact agents need sudo.', 'nothing to do; the key is root and service user only by design');
    }
    elsif ($> && defined Exec::Agent::Config::unreadable_path($config->{key})) {
        push @f, $P->('key-unreadable', "Could not read $config->{key} (permission denied) as " . _me()
            . ", so ced will not work for this user.",
            'use sudo (sudo ctrl-exec-dispatcher ...) or the API; the key is readable by root and the'
            . ' service user only, by design, so the ctrl-exec group cannot read it; with api_socket set, ced run|ping use the API by themselves');
    }
    push @f, _cert_checks($config);
    push @f, Exec::TLS::findings($config);
    push @f, _cert_algorithm_checks($config);
    push @f, _auth_checks($config, $path);
    push @f, _api_checks($config, $path);
    push @f, _registry_checks($config);
    push @f, _rotation_checks($config);
    return \@f;
}

# cert_algorithm (T-154): the setting's own problems (Exec::CertAlg::findings),
# then, with ml-dsa, one note per agent not on ML-DSA yet, as maintain lists
# them.
sub _cert_algorithm_checks ($config) {
    require Exec::CertAlg;
    my @f = Exec::CertAlg::findings($config);
    return @f unless Exec::CertAlg::setting() eq Exec::CertAlg::MLDSA;
    require Exec::Engine;
    for my $b (@{ Exec::Engine::mldsa_blockers($config) }) {
        push @f, Exec::Doctor::note('mldsa-blocker', 'Not on ML-DSA yet: '
            . Exec::Engine::mldsa_blocker_line($b) . '.', $b->{fix});
    }
    return @f;
}

sub _me () { scalar(getpwuid($>)) // $> }

sub _cert_checks ($config) {
    my @f;
    my $P = \&Exec::Doctor::problem;
    # A fresh install: no CA, no dispatcher certificate, no agent registered.
    my $agents = eval { Exec::Registry::list_agents(registry_dir => _registry_dir($config)) } // [];
    if (!-e $config->{ca} && !-e $config->{cert} && !@$agents) {
        return Exec::Doctor::note('not-set-up', 'This dispatcher has no CA and no certificate yet'
            . ' (a fresh install): it cannot pair or reach agents until it has.',
            'sudo ctrl-exec-dispatcher setup-ca, then: sudo ctrl-exec-dispatcher setup-ctrl-exec');
    }
    unless (-e $config->{ca}) {
        push @f, $P->('ca-cert', "The CA certificate $config->{ca} is missing: agents cannot be"
            . ' verified or paired.', 'restore it from a backup of this dispatcher (a new CA, setup-ca,'
            . ' means re-pairing every agent)');
    }
    my $cert = $config->{cert};
    unless (-e $cert) {
        push @f, $P->('dispatcher-cert', "The dispatcher certificate $cert is missing: no agent can be reached.",
                      'sudo ctrl-exec-dispatcher setup-ctrl-exec');
        return @f;
    }
    my $expiry = Exec::CertInfo::expiry_from_path($cert);
    my $days   = _days_left($expiry);
    # Rotation (maintain) renews it cert_renewal_days (default 90) before
    # expiry; closer than that and 30 days, it has not been happening.
    my $renew  = $config->{cert_renewal_days} // 90;
    my $limit  = $renew =~ /^\d+$/ && $renew < EXPIRY_PROBLEM_DAYS ? $renew : EXPIRY_PROBLEM_DAYS;
    if (defined $days && $days < $limit) {
        push @f, $P->('dispatcher-cert-expiry', "The dispatcher certificate $cert "
            . ($days < 0 ? "expired on $expiry" : "expires on $expiry ($days days)")
            . ': rotation has not renewed it (is ctrl-exec-maintenance.timer running?).',
            'sudo ctrl-exec-dispatcher rotate-cert');
    }
    # T-068: issued before 0.14 on an OpenSSL 1.1 host. It works with every
    # agent except one that also trusts another CA with this CA's name.
    if (defined(my $aki = Exec::CertInfo::has_aki_path($cert))) {
        push @f, Exec::Doctor::note('dispatcher-cert-no-aki', "The dispatcher certificate $cert"
            . ' predates 0.14: it has no Authority Key Identifier, so an agent that also trusts'
            . " another CA with the same name as this dispatcher's CA refuses it at the TLS handshake.",
            'sudo ctrl-exec-dispatcher rotate-cert (then pair again any agent that refused it)')
            unless $aki;
    }
    return @f;
}

sub _auth_checks ($config, $path) {
    my $hook = $config->{auth_hook};
    return () unless defined $hook && length $hook;
    my $P = \&Exec::Doctor::problem;
    my $off = "comment out auth_hook in $path (then api_auth_default applies)";
    return $P->('auth-hook-missing', "auth_hook names $hook, which does not exist: every request,"
        . ' CLI and API, is denied.', "install the hook there, or $off") unless -e $hook;
    return $P->('auth-hook-not-executable', "The auth hook $hook is not executable: every request,"
        . ' CLI and API, is denied.', 'sudo chmod 755 ' . _q($hook)) unless -x $hook;
    if (defined(my $p = Exec::Agent::Config::unreadable_path($hook))) {
        return Exec::Doctor::note('access', "Could not read $p (permission denied): the auth hook's"
            . ' rules were not checked.', 'sudo ctrl-exec-dispatcher doctor');
    }
    my $text = do { open my $fh, '<', $hook or return (); local $/; <$fh> } // '';
    return () unless hook_allows_all($text);
    return $P->('auth-hook-allow-all', "The auth hook $hook allows every request (it is the shipped"
        . ' example, or does nothing but exit 0): every API and CLI request is authorised.',
        'add real rules (examples: /usr/share/ctrl-exec/examples/auth-hook.example): sudoedit '
        . _q($hook) . "; or $off");
}

sub _api_checks ($config, $path) {
    require Exec::API;
    my @f;
    my $P = \&Exec::Doctor::problem;
    my $plan = Exec::API::listen_plan($config);
    unless ($plan->{ok}) {
        return $P->('api-config', "ctrl-exec-api refuses to start (exit 78): $plan->{error}.",
                    'sudoedit ' . _q($path));
    }
    my $s = $plan->{socket} or return ();
    my $sock = $s->{path};
    unless (-S $sock) {
        return Exec::Doctor::note('api-socket-absent', "The API socket $sock does not exist:"
            . ' ctrl-exec-api is not running (or not on this host).', 'sudo systemctl start ctrl-exec-api');
    }
    my @st = stat $sock;
    my $mode = $st[2] & 07777;
    if ($mode & ~0660) {
        push @f, $P->('api-socket-mode', sprintf("The API socket %s is mode %04o: %s; ctrl-exec-api"
            . ' creates it 0660.', $sock, $mode,
            ($mode & 0007) ? 'every local user can call the API' : 'it is wider than the API makes it'),
            "sudo chmod 0660 " . _q($sock),
            autofix => sub { chmod(0660, $sock) ? undef : "chmod: $!" });
    }
    if (defined $s->{gid} && $st[5] != $s->{gid}) {
        my $want = getgrgid($s->{gid}) // $s->{gid};
        my $has  = getgrgid($st[5]) // $st[5];
        push @f, $P->('api-socket-group', "The API socket $sock has group $has, not api_socket_group"
            . " $want: the members of $want cannot call the API, and those of $has can.",
            "sudo chgrp $want " . _q($sock),
            autofix => sub { chown(-1, $s->{gid}, $sock) ? undef : "chgrp: $!" });
    }
    return @f;
}

sub _registry_dir ($config) { return $config->{registry_dir} // "$Exec::Paths::DISPATCHER_STATE_DIR/agents" }

sub _registry_checks ($config) {
    my @f;
    my $dir = _registry_dir($config);
    if (-d $dir && !(-r _ && -x _)) {
        return Exec::Doctor::note('access', "Could not read $dir (permission denied): the registered"
            . ' agents were not checked.', 'sudo ctrl-exec-dispatcher doctor');
    }
    my $agents = eval { Exec::Registry::list_agents(registry_dir => $dir) } // [];
    # T-025: a record that does not decode (or cannot be read) is skipped by
    # every command, so the agent is not reached: say which.
    my $skipped = Exec::Registry::skipped_records(registry_dir => $dir);
    push @f, Exec::Doctor::note('registry-unreadable-records', scalar(@$skipped)
        . ' agent record(s) in ' . $dir . ' could not be read as JSON and are skipped by every'
        . ' command: ' . join(', ', @$skipped) . '.',
        'restore each from a backup, or remove it and pair the agent again') if @$skipped;
    push @f, _identity_checks($agents);
    for my $a (@$agents) {
        my $h    = $a->{hostname} // '?';
        # T-162: the dispatcher refuses to renew a certificate whose RSA key is
        # under the minimum. The size is what the last ping saw the agent
        # present (the registry holds it from then on).
        if (defined $a->{cert_key_bits} && $a->{cert_key_bits} =~ /\A\d+\z/
                && $a->{cert_key_bits} < Exec::CA::MIN_RSA_BITS) {
            push @f, Exec::Doctor::problem('agent-cert-key-small', "Agent '$h': its certificate key is RSA"
                . " $a->{cert_key_bits} bits; the minimum is " . Exec::CA::MIN_RSA_BITS
                . ', so this dispatcher refuses to renew it.',
                "re-pair it with a new key: on $h: sudo ctrl-exec-agent request-pairing --dispatcher "
                . Exec::Pairing::dispatcher_address($config) . ' --rekey, then: sudo ctrl-exec-dispatcher approve <reqid>');
        }
        my $days = _days_left($a->{expiry});
        next unless defined $days;
        if (length($a->{agent_ca_fpr} // '')) {
            # Keep-certificate pairing (T-062): the dispatcher that issued the
            # agent's certificate renews it; this one never does.
            next unless $days < EXPIRY_PROBLEM_DAYS;
            push @f, Exec::Doctor::problem('agent-cert-pinned-expiry', "Agent '$h' keeps a certificate"
                . ' issued by another dispatcher\'s CA ('
                . Exec::CertInfo::format_sha256_fingerprint($a->{agent_ca_fpr}) . '), which this'
                . ' dispatcher never renews; it ' . ($days < 0 ? 'expired' : 'expires') . " on $a->{expiry}"
                . ($days < 0 ? '' : " ($days days)") . '.',
                "renew it on the dispatcher that issued it (sudo ctrl-exec-dispatcher maintain there),"
                . " or re-key it with this one: on $h: sudo ctrl-exec-agent request-pairing --dispatcher"
                . ' ' . Exec::Pairing::dispatcher_address($config) . ' --rekey');
        }
        elsif ($days < 0) {
            push @f, Exec::Doctor::problem('agent-cert-expired', "Agent '$h': its certificate expired on"
                . " $a->{expiry}, so this dispatcher can no longer reach it.",
                "re-pair it: on $h: sudo ctrl-exec-agent request-pairing --dispatcher " . Exec::Pairing::dispatcher_address($config) . ","
                . ' then: sudo ctrl-exec-dispatcher approve <reqid>');
        }
    }
    return @f;
}

# The agent identity each registry entry requires (T-109). An entry registered
# before 0.14.11 has none until the dispatcher next connects to its agent; one
# whose agent presented a name other than the entry's was recorded by trust on
# first use, which is deprecated (Exec::Engine::$IDENTITY_FIRST_USE): review it.
# Both are notes - the entries work.
sub _identity_checks ($agents) {
    require Exec::Engine;
    no warnings 'once';
    my $gone = $Exec::Engine::IDENTITY_FIRST_USE_REMOVED_IN;
    my @f;
    for my $a (@$agents) {
        my $h  = $a->{hostname} // next;
        my $cn = $a->{agent_cn};
        if (!defined $cn || !length $cn) {
            push @f, Exec::Doctor::note('agent-identity-unrecorded', "Agent '$h' has no recorded"
                . ' certificate name: it is recorded at the next connection to it (ping, run).'
                . ' A name other than the agent\'s is trusted on first use, which is deprecated'
                . " and removed in $gone; after that it is refused.",
                "sudo ctrl-exec-dispatcher ping $h");
        }
        elsif (($a->{agent_cn_source} // '') eq 'first-use') {
            push @f, Exec::Doctor::note('agent-identity-first-use', "Agent '$h' presented the"
                . " certificate name '$cn', recorded by trust on first use (deprecated, removed"
                . " in $gone): check '$cn' is this agent, then confirm it.",
                "sudo ctrl-exec-dispatcher edit-agent $h --agent-cn $cn (or re-pair if it is not)");
        }
    }
    return @f;
}

# Certificate rotation (T-069). A rotation stages the new certificate,
# broadcasts its serial with the current one, then installs it; an interrupted
# one is finished by the next maintain or rotate-cert. An agent still 'pending'
# is retried with the certificate whose serial it pins (kept as
# '<cert>.<serial>', T-165) until the overlap window closes. One that is
# 'stale', or 'pending' with no certificate this dispatcher holds to reach it -
# the state a rotation before 0.14 left, which replaced the certificate before
# telling the agents - refuses this dispatcher until it is paired again.
sub _rotation_checks ($config) {
    require Exec::Rotation;
    # One rotation per certificate algorithm in use (T-154): the RSA one and,
    # with ML-DSA in use, the ML-DSA one, each with its own state and agents.
    my @algs = eval { Exec::Rotation::algorithms($config) };
    @algs = ('rsa') unless @algs;
    return (map { _rotation_checks_for($config, $_) } @algs),
           (map { _kept_pair_checks($config, $_) } @algs),
           (map { _rotation_deferred($config, $_) } @algs),
           _serial_mismatch_checks($config);
}

# A rotation that is due and waits for a staged key change (T-164).
sub _rotation_deferred ($config, $alg) {
    require Exec::CertAlg;
    my $ctx = $alg eq 'rsa' ? $config : { %$config, _alg => $alg };
    my $staged = eval { Exec::Rotation::staged_agents($ctx, $alg) } // [];
    return () unless @$staged;
    my ($crt) = Exec::CertAlg::dispatcher_pair($config, $alg);
    my $days = defined $crt && -f $crt ? Exec::Rotation::_cert_days_remaining($crt) : undef;
    my $renew = $config->{cert_renewal_days} // 90;
    return () unless defined $days && $renew =~ /\A\d+\z/ && $days <= $renew;
    my $label = $alg eq 'rsa' ? 'RSA' : 'ML-DSA';
    return Exec::Doctor::note('rotation-deferred', "The $label dispatcher certificate is due for"
        . " rotation ($days days left) and waits: a key change to $alg is staged on "
        . join(', ', @$staged) . ' and not yet adopted, and a rotation now would leave '
        . (@$staged > 1 ? 'them' : 'it') . ' pinned to a serial this dispatcher no longer presents.',
        'on each: sudo systemctl start ctrl-exec-agent-renew (it adopts within the hour on its own),'
        . ' then: sudo ctrl-exec-dispatcher maintain');
}

# An agent that refused this dispatcher's certificate serial on its last
# contact (T-164), outside a rotation that still reaches it with the previous
# certificate (pending within the overlap window, reported above if not).
sub _serial_mismatch_checks ($config) {
    require Exec::CertAlg;
    require Exec::Engine;
    my $agents = eval { Exec::Registry::list_agents(registry_dir => _registry_dir($config)) } // [];
    my @f;
    for my $a (@$agents) {
        my $when = $a->{serial_mismatch_at} // next;
        next if ($a->{serial_status} // '') eq 'pending';
        my $h   = $a->{hostname} // '?';
        my $alg = $a->{cert_algorithm_staged} // Exec::Registry::cert_algorithm($a);
        my $pin = $a->{key_change_serial};
        my $now = eval { Exec::Engine::presented_serial($config, $alg) } // '';
        push @f, Exec::Doctor::problem('agent-serial-mismatch', "Agent '$h' refuses this"
            . " dispatcher: forbidden: serial mismatch (since $when). It pins "
            . (defined $pin ? "dispatcher serial $pin" : 'a dispatcher serial this dispatcher did not'
               . ' record (a key change delivered by 0.14.28)')
            . ", and this dispatcher presents $now on " . ($alg eq 'rsa' ? 'RSA' : 'ML-DSA')
            . ' and no longer has the certificate it pins.',
            "re-pair it: sudo ctrl-exec-dispatcher pairing-mode; on $h: sudo ctrl-exec-agent"
            . ' request-pairing --dispatcher ' . Exec::Pairing::dispatcher_address($config)
            . " --rekey; then: sudo ctrl-exec-dispatcher approve <reqid>; then on $h: sudo systemctl"
            . ' restart ctrl-exec-agent (so it serves the new certificate)');
    }
    return @f;
}

# The dispatcher certificates kept for agents that pin them (T-165): a note
# with their count and serials, and a problem for one past its own notAfter,
# which can no longer reach the agents that pin it.
sub _kept_pair_checks ($config, $alg) {
    my $ctx   = Exec::Rotation::_ctx($config, $alg);
    my $kept  = eval { Exec::Rotation::kept_pairs($ctx) } // [];
    return () unless @$kept;
    my $pins  = eval { Exec::Rotation::pinned_serials($ctx) } // {};
    my $label = $alg eq 'rsa' ? '' : 'ML-DSA ';
    my $who   = sub ($s) { my @n = sort @{ $pins->{$s} // [] }; @n ? join(', ', @n) : 'no agent' };
    my @f = (Exec::Doctor::note('kept-pairs', sprintf('%d %sdispatcher certificate%s kept for agents'
        . ' that have not taken the current serial: %s. Each is deleted once no agent pins it.',
        scalar @$kept, $label, (@$kept == 1 ? '' : 's'),
        join('; ', map { "serial $_->{serial} (" . $who->($_->{serial}) . ')' } @$kept))));
    for my $k (@$kept) {
        my $end = Exec::CertInfo::expiry_from_path($k->{cert});
        my $t   = defined $end ? Exec::CertInfo::expiry_epoch($end) : undef;
        next unless defined $t && $t < time;
        my @n = sort @{ $pins->{ $k->{serial} } // [] };
        push @f, Exec::Doctor::problem('kept-pair-expired', "The kept ${label}dispatcher certificate"
            . " $k->{cert} (serial $k->{serial}) expired on $end: it can no longer reach "
            . (@n ? join(', ', @n) . ', which pin' . (@n == 1 ? 's' : '') . ' it' : 'any agent') . '.',
            @n ? 're-pair each: on the agent: sudo ctrl-exec-agent request-pairing --dispatcher '
                 . Exec::Pairing::dispatcher_address($config) . ', then: sudo ctrl-exec-dispatcher approve <reqid>'
               : 'sudo ctrl-exec-dispatcher maintain (deletes it)');
    }
    return @f;
}

sub _rotation_checks_for ($config, $alg) {
    my $state = Exec::Rotation::load_state(path => Exec::Rotation::state_path($config, $alg))
        or return ();
    my $new   = $state->{current_serial};
    return () unless defined $new && length $new;
    my $when  = $state->{rotated_at} // '?';
    my $what  = $alg eq 'rsa' ? 'A certificate rotation' : 'A rotation of the ML-DSA certificate';
    my $cmd   = $alg eq 'rsa' ? 'rotate-cert' : 'rotate-cert --algorithm ml-dsa';
    if ($state->{staged}) {
        return Exec::Doctor::problem('rotation-unfinished', "$what (new serial"
            . " $new, started $when) was interrupted: this dispatcher still serves its previous"
            . ' certificate, and agents were not all sent the new serial.',
            "sudo ctrl-exec-dispatcher maintain (or $cmd), which finishes it");
    }
    my $ctx = Exec::Rotation::_ctx($config, $alg);
    my $agents = eval { Exec::Registry::list_agents(registry_dir => _registry_dir($config)) } // [];
    my @f;
    for my $a (@$agents) {
        my $on = Exec::Registry::cert_algorithm($a) eq 'ml-dsa' ? 'ml-dsa' : 'rsa';
        next unless $on eq $alg;
        my $st = $a->{serial_status} // '';
        # A pending agent is reached with the pair whose serial it pins, or
        # (none recorded) the previous one, while kept (T-165).
        next unless $st eq 'stale'
            || ($st eq 'pending' && !Exec::Rotation::pair_for_agent($ctx, $a, $state));
        my $h = $a->{hostname} // '?';
        push @f, Exec::Doctor::problem('agent-missed-rotation', "Agent '$h' never took serial $new"
            . ' from the ' . ($alg eq 'rsa' ? '' : 'ML-DSA ') . "certificate rotation of $when, "
            . ($st eq 'stale' ? 'and the overlap window has closed'
                              : 'and the certificate it still trusts is gone (a rotation before'
                              . ' 0.14 replaced it before telling the agents)')
            . ': it refuses this dispatcher.',
            "re-pair it: on $h: sudo ctrl-exec-agent request-pairing --dispatcher " . Exec::Pairing::dispatcher_address($config) . ","
            . ' then: sudo ctrl-exec-dispatcher approve <reqid>');
    }
    return @f;
}

1;
