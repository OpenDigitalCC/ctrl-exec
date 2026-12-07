package Exec::CertAlg;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use File::Basename qw(dirname basename);
use POSIX ();

# The certificate algorithm (T-154): RSA-4096, or ML-DSA-65 (FIPS 204, NIST
# category 3) when ctrl-exec.conf says `cert_algorithm = ml-dsa`. Shared by the
# agent and the dispatcher:
#
#   - whether this host can make and check ML-DSA-65 certificates, detected once
#     per process (as Exec::TLS detects ML-KEM), with a test seam;
#   - the algorithm of a certificate;
#   - the dispatcher's ML-DSA CA and certificate files, which sit beside the RSA
#     ones and are created when the setting is first used;
#   - the setting, its refusal when this OpenSSL cannot meet it, and what doctor
#     and self-check say.

use constant RSA   => 'rsa';
use constant MLDSA => 'ml-dsa';

# The one ML-DSA parameter set ctrl-exec uses, as OpenSSL names it.
use constant MLDSA_NAME => 'ML-DSA-65';

# Public-key algorithm OIDs (RFC 8017, FIPS 204 / NIST CSOR). Read as OIDs, not
# names, so an OpenSSL that does not know ML-DSA still tells the algorithm of a
# certificate it can parse.
my %ALG_BY_OID = (
    '1.2.840.113549.1.1.1'    => RSA,
    '2.16.840.1.101.3.4.3.18' => MLDSA,          # ML-DSA-65
    '2.16.840.1.101.3.4.3.17' => 'ml-dsa-44',    # not used by ctrl-exec
    '2.16.840.1.101.3.4.3.19' => 'ml-dsa-87',    # not used by ctrl-exec
);

# Test seam: a coderef returning true when this host can make and verify
# ML-DSA-65 certificates. undef means probe the real CLI and library.
our $MLDSA_PROBE;

my $probed;           # the real probe's answer, once per process
my $setting = RSA;    # cert_algorithm of the config in force

# A cert_algorithm value: rsa (or unset) or ml-dsa; anything else is an error
# (a security setting is not guessed).
sub parse_setting ($value) {
    return RSA unless defined $value && length $value;
    return RSA   if $value =~ /\Arsa\z/i;
    return MLDSA if $value =~ /\Aml-?dsa\z/i;
    die "cert_algorithm must be rsa or ml-dsa, not '$value'\n";
}

# Set (or read) the setting in force for this process.
sub setting ($set = undef) {
    $setting = $set if defined $set;
    return $setting;
}

# Read the setting from a loaded config hash.
sub configure ($config) {
    return setting(parse_setting(ref $config eq 'HASH' ? $config->{cert_algorithm} : undef));
}

# True when this host can make an ML-DSA-65 key and certificate (the openssl
# CLI, which ctrl-exec uses for every key, CSR and signature) and check one
# (the library the TLS connections run on). Probed once per process.
sub mldsa_supported () {
    return $MLDSA_PROBE->() ? 1 : 0 if $MLDSA_PROBE;
    return $probed //= _probe();
}

# The CLI makes a throwaway ML-DSA-65 key and signs a certificate with it; the
# library parses that certificate and verifies its signature. An OpenSSL older
# than 3.5 fails the first step; a CLI newer than the library fails the second.
sub _probe () {
    my $pem = eval {
        my $pid = open(my $out, '-|') // die "fork: $!\n";
        if (!$pid) {
            open STDERR, '>', '/dev/null';
            no warnings 'exec';
            exec 'openssl', 'req', '-x509', '-newkey', MLDSA_NAME, '-keyout', '/dev/null',
                 '-nodes', '-subj', '/CN=ctrl-exec ML-DSA probe', '-days', '1';
            POSIX::_exit(127);
        }
        local $/;
        my $text = <$out>;
        close $out;
        $? == 0 ? $text : undef;
    };
    return 0 unless defined $pem && $pem =~ /-----BEGIN CERTIFICATE-----/;
    return eval {
        require IO::Socket::SSL;   # loads and initialises Net::SSLeay
        my $x509 = _x509($pem) or return 0;
        my $ok = 0;
        if (x509_algorithm($x509) eq MLDSA) {
            my $pkey = Net::SSLeay::X509_get_pubkey($x509);
            if ($pkey) {
                $ok = (Net::SSLeay::X509_verify($x509, $pkey) // 0) == 1 ? 1 : 0;
                Net::SSLeay::EVP_PKEY_free($pkey);
            }
        }
        Net::SSLeay::X509_free($x509);
        Net::SSLeay::ERR_clear_error();
        $ok;
    } // 0;
}

sub _x509 ($pem) {
    require IO::Socket::SSL;
    my $bio = Net::SSLeay::BIO_new(Net::SSLeay::BIO_s_mem()) or return;
    Net::SSLeay::BIO_write($bio, $pem);
    my $x509 = Net::SSLeay::PEM_read_bio_X509($bio);
    Net::SSLeay::BIO_free($bio);
    Net::SSLeay::ERR_clear_error() unless $x509;
    return $x509 || undef;
}

# The algorithm of the public key of an X509 object: 'rsa', 'ml-dsa'
# (ML-DSA-65), or another name ('ml-dsa-44', 'other:<oid>'); 'unknown' when it
# cannot be read.
sub x509_algorithm ($x509) {
    return 'unknown' unless $x509;
    require IO::Socket::SSL;
    my $oid = eval {
        my $obj = Net::SSLeay::P_X509_get_pubkey_alg($x509) or return;
        Net::SSLeay::OBJ_obj2txt($obj, 1);
    };
    return 'unknown' unless defined $oid && length $oid;
    return $ALG_BY_OID{$oid} // "other:$oid";
}

# As x509_algorithm, for one PEM certificate.
sub pem_algorithm ($pem) {
    my $x509 = _x509($pem // '') or return 'unknown';
    my $alg  = x509_algorithm($x509);
    Net::SSLeay::X509_free($x509);
    return $alg;
}

# As pem_algorithm, for a certificate file.
sub path_algorithm ($path) {
    require Exec::FileUtil;
    my $pem = defined $path ? Exec::FileUtil::slurp_maybe($path) : undef;
    return defined $pem ? pem_algorithm($pem) : 'unknown';
}

# How a value reads to an operator: 'RSA' / 'ML-DSA-65'.
sub label ($alg) {
    return 'RSA'      if ($alg // '') eq RSA;
    return MLDSA_NAME if ($alg // '') eq MLDSA;
    return $alg // 'unknown';
}

# --- the dispatcher's files ---------------------------------------------------

# The CA key and certificate of $alg in $ca_dir: ca.key/ca.crt (RSA, as
# before) or ca-mldsa.key/ca-mldsa.crt.
sub ca_files ($ca_dir, $alg = RSA) {
    return ("$ca_dir/ca.key", "$ca_dir/ca.crt") if $alg eq RSA;
    return ("$ca_dir/ca-mldsa.key", "$ca_dir/ca-mldsa.crt") if $alg eq MLDSA;
    die "unknown certificate algorithm '$alg'\n";
}

# The path of the ML-DSA counterpart of a dispatcher cert/key path: '-mldsa'
# before the extension (dispatcher.crt -> dispatcher-mldsa.crt).
sub mldsa_path ($path) {
    my ($dir, $base) = (dirname($path), basename($path));
    $base .= '-mldsa' unless $base =~ s/(\.[^.]+)\z/-mldsa$1/;
    return $path =~ m{/} ? "$dir/$base" : $base;
}

# This dispatcher's CA directory for a loaded config.
sub ca_dir ($config) {
    return $config->{ca_dir} if ref $config eq 'HASH' && defined $config->{ca_dir};
    require Exec::DispatcherConfig;
    return Exec::DispatcherConfig::conf_dir();
}

# The dispatcher's own certificate and key of $alg (client certificate to an
# agent of that algorithm): ctrl-exec.conf cert/key, or their -mldsa
# counterparts.
sub dispatcher_pair ($config, $alg = RSA) {
    return ($config->{cert}, $config->{key}) if $alg eq RSA;
    # mldsa_cert/mldsa_key: set by Exec::Rotation for its ML-DSA rotation (the
    # previous pair, which agents still trust, authenticates a broadcast).
    return ($config->{mldsa_cert} // mldsa_path($config->{cert}),
            $config->{mldsa_key}  // mldsa_path($config->{key})) if $alg eq MLDSA;
    die "unknown certificate algorithm '$alg'\n";
}

# The CA certificate the dispatcher verifies an agent of $alg against: the
# configured 'ca' (RSA, as before) or the ML-DSA CA certificate.
sub verify_ca ($config, $alg = RSA) {
    return $config->{ca} if $alg eq RSA;
    return (ca_files(ca_dir($config), MLDSA))[1];
}

# The ML-DSA files this dispatcher uses with the setting, in creation order.
sub mldsa_files ($config) {
    my ($ca_key, $ca_crt) = ca_files(ca_dir($config), MLDSA);
    my ($crt, $key) = dispatcher_pair($config, MLDSA);
    return (ca_key => $ca_key, ca_cert => $ca_crt, cert => $crt, key => $key);
}

# The message when cert_algorithm = ml-dsa and this OpenSSL cannot meet it,
# else undef. A daemon refuses to start on it; doctor reports it.
sub setting_problem () {
    return unless setting() eq MLDSA;
    return if mldsa_supported();
    require Exec::TLS;
    return "cert_algorithm = ml-dsa but this host's " . Exec::TLS::openssl_version()
         . " cannot make or check ML-DSA certificates; it needs OpenSSL 3.5 or later."
         . " Set cert_algorithm = rsa, or upgrade OpenSSL.";
}

# Die with that message; call before serving or connecting.
sub assert_startable () {
    my $p = setting_problem();
    die "$p\n" if defined $p;
    return 1;
}

# With cert_algorithm = ml-dsa: make sure the ML-DSA CA and dispatcher
# certificate exist, creating the missing ones (T-154). Never replaces a file;
# the RSA CA is not touched. Each file takes the mode and owner of its RSA
# counterpart. Needs the RSA CA key's directory to be writable (root); a caller
# that cannot write and finds a file missing gets an error naming it.
# Returns the list of files created (empty when nothing was missing, or when
# the setting is rsa, or when there is no RSA CA yet: a fresh install).
# The ML-DSA dispatcher certificates this process made (T-164): one made by a
# maintain run is not rotated in that run, whatever cert_days is.
our %CREATED;
sub created_this_run ($path) { return defined $path && $CREATED{$path} ? 1 : 0 }

sub ensure_dispatcher_files ($config, %o) {
    return () unless setting() eq MLDSA;
    assert_startable();
    my $dir = ca_dir($config);
    my ($rsa_key, $rsa_crt) = ca_files($dir, RSA);
    return () unless -f $rsa_crt;
    my %f = mldsa_files($config);
    my @missing = grep { !-e $f{$_} } qw(ca_key ca_cert cert key);
    return () unless @missing;

    unless (-w $dir && (!-e $rsa_key || -r $rsa_key)) {
        die "cert_algorithm = ml-dsa needs files that do not exist yet: "
          . join(', ', map { $f{$_} } @missing)
          . ". They are created by the first ctrl-exec-dispatcher command run as root with"
          . " the setting: sudo ctrl-exec-dispatcher maintain\n";
    }
    die "the ML-DSA CA certificate $f{ca_cert} exists without its key $f{ca_key};"
      . " restore the key from a backup, or move both aside to make a new ML-DSA CA\n"
        if -e $f{ca_cert} && !-e $f{ca_key};
    die "the ML-DSA CA key $f{ca_key} exists without its certificate $f{ca_cert};"
      . " restore the certificate from a backup, or move both aside to make a new ML-DSA CA\n"
        if -e $f{ca_key} && !-e $f{ca_cert};

    require Exec::CA;
    require Exec::Log;
    # One creator at a time: the same lock approval takes to sign.
    my $lock;
    if (open $lock, '<', "$dir/ca.serial") {
        require Fcntl;
        flock $lock, Fcntl::LOCK_EX();
    }
    my @made;
    unless (-e $f{ca_key}) {
        Exec::CA::generate_ca(ca_dir => $dir, algorithm => MLDSA, id => $o{dispatcher_id});
        _copy_mode($rsa_key, $f{ca_key});
        _copy_mode($rsa_crt, $f{ca_cert});
        push @made, $f{ca_key}, $f{ca_cert};
    }
    if (!-e $f{cert} || !-e $f{key}) {
        die "the ML-DSA dispatcher certificate $f{cert} exists without its key $f{key}; move it"
          . " aside and run the command again\n" if -e $f{cert} && !-e $f{key};
        die "the ML-DSA dispatcher key $f{key} exists without its certificate $f{cert}; move it"
          . " aside and run the command again\n" if -e $f{key} && !-e $f{cert};
        Exec::CA::generate_dispatcher_cert(
            ca_dir    => $dir,
            algorithm => MLDSA,
            cert      => $f{cert},
            key       => $f{key},
            days      => Exec::CA::cert_days($config),
        );
        _copy_mode($config->{key},  $f{key});
        _copy_mode($config->{cert}, $f{cert});
        push @made, $f{cert}, $f{key};
        $CREATED{$f{cert}} = 1;
    }
    close $lock if $lock;
    for my $p (@made) {
        Exec::Log::log_action('NOTICE', { ACTION => 'mldsa-ca-created', FILE => $p });
    }
    return @made;
}

# Give $to the permission bits and owner of $from (best effort: as non-root the
# owner stays the caller's).
# What keeps a server of this dispatcher (the API, pairing) from starting with
# the setting in force, without creating anything: undef, or the reason.
sub start_problem ($config) {
    my $p = setting_problem();
    return $p if defined $p;
    return unless setting() eq MLDSA;
    my %f = mldsa_files($config);
    my @missing = grep { !-e } @f{qw(ca_key ca_cert cert key)};
    return unless @missing;
    return 'cert_algorithm = ml-dsa needs files that do not exist yet: ' . join(', ', @missing)
         . '. They are created by the first ctrl-exec-dispatcher command run as root with the'
         . ' setting: sudo ctrl-exec-dispatcher maintain';
}

sub _copy_mode ($from, $to) {
    my @st = stat $from or return;
    chmod $st[2] & 07777, $to;
    chown $st[4], $st[5], $to;
}

# --- what doctor and self-check say -------------------------------------------

# { setting, mldsa_capable, openssl } for a config hash (undef: the setting in
# force).
sub status ($config = undef) {
    my $set = eval { $config ? parse_setting($config->{cert_algorithm}) : setting() } // RSA;
    require Exec::TLS;
    return {
        setting       => $set,
        mldsa_capable => (mldsa_supported() ? 1 : 0),
        openssl       => Exec::TLS::openssl_version(),
    };
}

# One line: "ML-DSA certificates available; cert_algorithm rsa".
sub status_text ($st) {
    return ($st->{mldsa_capable}
              ? 'ML-DSA (post-quantum) certificates available'
              : 'no ML-DSA certificates (OpenSSL older than 3.5)')
         . '; cert_algorithm ' . $st->{setting};
}

# Dispatcher doctor findings: a problem when the setting is ml-dsa and this
# OpenSSL cannot meet it, or when its files are missing; the ML-DSA
# dispatcher certificate close to expiry, which means its rotation (by
# maintain, cert_renewal_days before expiry, as the RSA one) is failing.
sub findings ($config) {
    require Exec::Doctor;
    my $st = status($config);
    # Back on rsa with agents still on ML-DSA: its certificate is still rotated
    # for them, so its expiry is still checked.
    return _mldsa_expiry($config) unless $st->{setting} eq MLDSA;
    unless ($st->{mldsa_capable}) {
        return Exec::Doctor::problem('cert-algorithm',
            "cert_algorithm = ml-dsa but this host's $st->{openssl} cannot make or check"
            . ' ML-DSA certificates, so ced, pairing and the API refuse to start.',
            'upgrade to OpenSSL 3.5 or later, or set cert_algorithm = rsa');
    }
    my %f = mldsa_files($config);
    my @missing = grep { !-e } @f{qw(ca_key ca_cert cert key)};
    return Exec::Doctor::problem('mldsa-files',
        'cert_algorithm = ml-dsa but these files do not exist yet: ' . join(', ', @missing) . '.',
        'sudo ctrl-exec-dispatcher maintain (creates them)') if @missing;
    return _mldsa_expiry($config);
}

# Days below which an unrenewed certificate is a doctor problem: as for the RSA
# dispatcher certificate (Exec::Doctor::Dispatcher), cert_renewal_days or 30,
# whichever is less - rotation renews it at cert_renewal_days.
sub _mldsa_expiry ($config) {
    my ($crt) = dispatcher_pair($config, MLDSA);
    return () unless defined $crt && -f $crt;
    require Exec::Rotation;
    return () unless grep { $_ eq MLDSA } Exec::Rotation::algorithms($config);
    require Exec::CertInfo;
    my $expiry = Exec::CertInfo::expiry_from_path($crt);
    my $epoch  = Exec::CertInfo::expiry_epoch($expiry);
    my $renew  = $config->{cert_renewal_days} // 90;
    $renew = 90 unless $renew =~ /\A\d+\z/;
    my $limit  = $renew < 30 ? $renew : 30;
    return () unless defined $epoch && $epoch - time() < $limit * 86400;
    my $days = int(($epoch - time()) / 86400);
    return Exec::Doctor::problem('mldsa-dispatcher-cert-expiry',
        "The ML-DSA dispatcher certificate $crt "
        . ($epoch <= time() ? "expired on $expiry" : "expires on $expiry ($days days)")
        . ': rotation has not renewed it (is ctrl-exec-maintenance.timer running?), and agents on'
        . ' ML-DSA refuse this dispatcher once it has expired.',
        'sudo ctrl-exec-dispatcher rotate-cert --algorithm ml-dsa');
}

1;
