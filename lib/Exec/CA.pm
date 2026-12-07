package Exec::CA;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use File::Temp  qw(tempfile tempdir);
use File::Path  qw(make_path);
use Carp        qw(croak);
use Exec::FileUtil qw(slurp);
use Exec::Cmd      qw();
use Exec::Random   qw(hex_bytes);
use Exec::CertInfo qw();
use Exec::DispatcherConfig qw();
use Exec::CertAlg  qw();

# The smallest RSA key the dispatcher signs a certificate for (T-162): pairing and
# renewal refuse a CSR below it. Keys ctrl-exec generates are 4096 bits.
use constant MIN_RSA_BITS => 3072;


# Default CA directory: the dispatcher config dir (see Exec::DispatcherConfig).
sub _default_ca_dir () { return Exec::DispatcherConfig::conf_dir() }

# The one default lifetime, in days, of the certificates this dispatcher
# issues: agent certs at pairing and renewal, and its own cert. The CA
# certificate has its own lifetime (generate_ca).
our $DEFAULT_CERT_DAYS = 365;
my %WARNED_CERT_DAYS;

# The lifetime to issue certificates for: cert_days from the dispatcher config
# when it is a positive integer, else the default. A bad value is logged once
# per process and never stops anything (T-099).
sub cert_days ($config = undef) {
    my $v = ref $config eq 'HASH' ? $config->{cert_days} : undef;
    return $DEFAULT_CERT_DAYS unless defined $v && length $v;
    return $v + 0 if $v =~ /^\d+$/ && $v > 0;
    unless ($WARNED_CERT_DAYS{$v}++) {
        require Exec::Log;
        eval { Exec::Log::log_action('WARNING', {
            ACTION => 'cert-days-invalid', VALUE => $v, USING => $DEFAULT_CERT_DAYS,
        }) };
    }
    return $DEFAULT_CERT_DAYS;
}

# One-time CA setup - generates ca.key and ca.crt
# Dies if CA already exists unless force => 1
#
# algorithm => 'ml-dsa' (T-154) makes the ML-DSA-65 CA instead, in
# ca-mldsa.key and ca-mldsa.crt beside the RSA one (Exec::CertAlg::ca_files);
# its default subject is "ctrl-exec CA [<id> ]ML-DSA <8 hex>". bits is RSA only.
#
# Without an explicit cn the subject is "ctrl-exec CA [<id> ]<8 hex>": the
# dispatcher id when given (opts id) and a random suffix. Every CA made with
# the defaults before 0.14 is called "ctrl-exec CA"; an agent that trusts
# several dispatchers holds their CAs in one bundle, and OpenSSL picks a
# chain's issuer by subject name first, so two same-named CAs are a trap
# (T-062). Existing CAs are not regenerated.
sub generate_ca (%opts) {
    my $days  = $opts{days}  // 3650;
    my $bits  = $opts{bits}  // 4096;
    my $alg   = $opts{algorithm} // Exec::CertAlg::RSA;
    my $cn    = $opts{cn}    // default_ca_cn($opts{id}, $alg);
    my $force = $opts{force} // 0;
    my $ca_dir = $opts{ca_dir} // _default_ca_dir();

    croak "days must be a positive integer"
        unless defined $days && $days =~ /^\d+$/ && $days > 0;

    croak "Invalid CN: must contain only word characters, spaces, hyphens, and dots"
        unless $cn =~ /^[\w\s\-\.]+$/;

    my ($ca_key, $ca_cert) = Exec::CertAlg::ca_files($ca_dir, $alg);

    if (-f $ca_key && !$force) {
        croak "CA already exists at '$ca_key'. Use force => 1 to overwrite.";
    }

    make_path($ca_dir) unless -d $ca_dir;

    _genkey($ca_key, $alg, $bits);

    _run_or_die(
        'openssl', 'req', '-new', '-x509',
        '-key',     $ca_key,
        '-out',     $ca_cert,
        '-days',    $days,
        '-subj',    "/CN=$cn",
        '-set_serial', '0x' . random_serial(),
    );

    # ca.serial is no longer the source of issued serials (every certificate
    # gets a random one, see random_serial). The file is still created: the
    # pairing path takes its flock on it to serialise signing, and existing
    # CA directories carry one. The ML-DSA CA shares the RSA CA's.
    _write_serial("$ca_dir/ca.serial", '01')
        if $alg eq Exec::CertAlg::RSA || !-e "$ca_dir/ca.serial";

    return { ca_key => $ca_key, ca_cert => $ca_cert };
}

# The default CA subject CN: "ctrl-exec CA", the dispatcher id when it is a
# usable token, and 8 random hex digits, so no two dispatcher CAs share a name.
sub default_ca_cn ($id = undef, $alg = Exec::CertAlg::RSA) {
    my $cn = 'ctrl-exec CA';
    $cn .= " $id" if defined $id && $id =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/;
    $cn .= ' ML-DSA' if $alg eq Exec::CertAlg::MLDSA;
    return "$cn " . hex_bytes(4);
}

# Extensions for every certificate the CA issues (agent and dispatcher):
# a non-CA leaf with Subject and Authority Key Identifiers. The Authority Key
# Identifier names the issuing key, so a verifier holding several CAs with the
# same subject (dispatcher CAs made before 0.14 are all "ctrl-exec CA") picks
# the right one. OpenSSL 3 adds the identifiers by default; 1.1 adds none and
# issues a v1 certificate without -extfile.
#
# From 0.14 the certificate is also marked with its role (T-066): 'dispatcher'
# from generate_dispatcher_cert, 'agent' from sign_csr - the CA decides from
# which of the two is signing, and nothing a CSR asks for is used
# (`openssl x509 -req` copies no CSR extension: OpenSSL 1.1 never does, 3.x
# only with -copy_extensions, which is not passed). The mark is a non-critical
# private extension (Exec::CertInfo::$ROLE_OID), which TLS ignores; verified
# pairing refuses a pairing listener presenting an agent-marked certificate.
sub _leaf_extfile ($role) {
    croak "unknown certificate role '$role'" unless $role =~ /\A(?:dispatcher|agent)\z/;
    my $tmp = File::Temp->new(SUFFIX => '.ext', TMPDIR => 1, UNLINK => 1);
    print $tmp "basicConstraints=CA:FALSE\n"
             . "subjectKeyIdentifier=hash\n"
             . "authorityKeyIdentifier=keyid,issuer\n"
             . "$Exec::CertInfo::ROLE_OID=ASN1:UTF8String:$role\n";
    close $tmp;
    return $tmp;
}

# How far before issuance every leaf certificate's notBefore is set (T-150).
# An agent whose clock is behind the dispatcher's would otherwise refuse a
# fresh certificate as "not yet valid" (a renewal delivered to it a second
# before its notBefore was refused for exactly that). notAfter stays
# issuance + days.
our $BACKDATE_SECONDS = 3600;

# Sign a CSR as a leaf certificate with the CA, notBefore backdated by
# $BACKDATE_SECONDS and notAfter = now + days. `openssl x509 -req` has no
# notBefore option before OpenSSL 3.4, and the dispatcher also runs on 1.1.1
# and 3.0 hosts, so this uses `openssl ca -startdate`, which every version
# has. `ca` needs a configuration, an index and a serial file: all three are
# made in a throwaway directory, so nothing in the CA directory is touched.
# Both dates come from one reading of the clock: notBefore = now - backdate,
# notAfter = now + days (-enddate). -days would count from openssl's own clock,
# which under load can be a second later, so a certificate was sometimes one
# second longer than asked.
# UTCTime (YYMMDDHHMMSSZ) for openssl ca -startdate / -enddate. Valid to 2049,
# past any certificate this issues.
sub _asn1_time ($epoch) {
    my @t = gmtime $epoch;
    return sprintf('%02d%02d%02d%02d%02d%02dZ',
        $t[5] % 100, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub _sign_leaf (%o) {
    my $dir = tempdir('ca-sign-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    _write_file("$dir/index.txt", '', 0600);
    _write_file("$dir/serial", uc(random_serial()) . "\n", 0600);
    _write_file("$dir/openssl.cnf", <<"CNF", 0600);
[ ca ]
default_ca = CA_default
[ CA_default ]
database         = $dir/index.txt
serial           = $dir/serial
new_certs_dir    = $dir
default_md       = sha256
unique_subject   = no
policy           = policy_any
[ policy_any ]
commonName       = optional
CNF

    my $ext   = _leaf_extfile($o{role});
    my $now   = time;
    my $start = _asn1_time($now - $BACKDATE_SECONDS);
    my $end   = _asn1_time($now + $o{days} * 86400);
    _run_or_die(
        'openssl', 'ca', '-batch', '-notext', '-preserveDN',
        '-config',    "$dir/openssl.cnf",
        '-in',        $o{csr_path},
        '-cert',      $o{ca_cert},
        '-keyfile',   $o{ca_key},
        '-out',       $o{out_path},
        '-startdate', $start,
        '-enddate',   $end,
        '-extfile',   $ext->filename,
    );
}

# Generate the ctrl-exec's own key and cert, signed by the CA.
# Safe to call after setup-ca. Dies if dispatcher cert already exists
# unless force => 1. algorithm => 'ml-dsa' (T-154): an ML-DSA-65 key and a
# certificate from the ML-DSA CA.
sub generate_dispatcher_cert (%opts) {
    my $days   = $opts{days}   // $DEFAULT_CERT_DAYS;
    my $bits   = $opts{bits}   // 4096;
    my $alg    = $opts{algorithm} // Exec::CertAlg::RSA;
    my $ca_dir = $opts{ca_dir} // _default_ca_dir();
    my $force  = $opts{force}  // 0;

    croak "days must be a positive integer"
        unless defined $days && $days =~ /^\d+$/ && $days > 0;

    # The dispatcher cert/key paths are the caller's to specify - they are the
    # single source of truth (ctrl-exec.conf 'cert'/'key'), the same files the
    # dispatcher serves with and that approve/rotate read the serial from. There
    # is deliberately no default name here: a hardcoded 'dispatcher.crt' is what
    # let setup/rotate target a different file than the one served, producing a
    # permanent "serial mismatch".
    my $disp_crt = $opts{cert} or croak "cert path required";
    my $disp_key = $opts{key}  or croak "key path required";

    my ($ca_key, $ca_cert) = Exec::CertAlg::ca_files($ca_dir, $alg);

    croak "CA key not found at '$ca_key' - run setup-ca first" unless -f $ca_key;

    if (-f $disp_crt && !$force) {
        croak "dispatcher cert already exists at '$disp_crt'. Use force => 1 to overwrite.";
    }

    # The CSR is a throwaway intermediate; a temp file leaves nothing behind.
    my (undef, $disp_csr) = tempfile('disp-XXXXXX', SUFFIX => '.csr', TMPDIR => 1, UNLINK => 1);

    _genkey($disp_key, $alg, $bits);

    # Hand the private key to the service user the API runs as, so the unprivileged
    # API server can read it. Still mode 0600 from _genrsa - only this user and
    # root can read it, never the ctrl-exec group, so group members (operators)
    # still cannot. key_owner is a user name; its primary group is used too.
    if (my $owner = $opts{key_owner}) {
        my ($uid, $gid) = (getpwnam($owner))[2, 3];
        if (defined $uid) {
            chown $uid, (defined $gid ? $gid : -1), $disp_key
                or warn "ctrl-exec: could not chown $disp_key to $owner: $!\n";
        }
    }

    _run_or_die(
        'openssl', 'req', '-new',
        '-key',  $disp_key,
        '-out',  $disp_csr,
        '-subj', '/CN=ctrl-exec-dispatcher',
    );

    _sign_leaf(
        csr_path => $disp_csr, out_path => $disp_crt, days => $days,
        ca_cert  => $ca_cert,  ca_key   => $ca_key,   role => 'dispatcher',
    );

    unlink $disp_csr;

    return { key => $disp_key, cert => $disp_crt };
}


# Writes cert to $out_path if provided, else returns PEM string only
sub sign_csr (%opts) {
    my $csr_pem  = $opts{csr_pem}  or croak "csr_pem required";
    my $days     = $opts{days}     // $DEFAULT_CERT_DAYS;
    my $ca_dir   = $opts{ca_dir}   // _default_ca_dir();
    my $out_path = $opts{out_path};
    # Optional: bind the CSR subject CN to a known identity. Callers that know
    # which agent they are signing for (cert renewal) pass this so a holder of
    # one signed cert cannot mint a cert naming a different identity. Undef at
    # pairing time, where the operator visually confirms the identity instead.
    my $expected_cn = $opts{expected_cn};
    # The algorithm to issue (T-154): the CA of that algorithm signs, and only a
    # CSR whose key is of that algorithm is signed. 'rsa' (the default) is the
    # behaviour before 0.14.28, except that an ML-DSA key is refused.
    my $alg = $opts{algorithm} // Exec::CertAlg::RSA;

    croak "days must be a positive integer"
        unless defined $days && $days =~ /^\d+$/ && $days > 0;

    my ($ca_key, $ca_cert) = Exec::CertAlg::ca_files($ca_dir, $alg);

    croak "CA key not found at '$ca_key'"   unless -f $ca_key;
    croak "CA cert not found at '$ca_cert'" unless -f $ca_cert;

    croak "CSR exceeds maximum size"
        unless length($csr_pem) <= 10_240;

    croak "Invalid CSR format"
        unless $csr_pem =~ /\A-----BEGIN CERTIFICATE REQUEST-----/;

    # Write CSR to temp file.
    # File::Temp->new returns an object; the file is unlinked when the object
    # goes out of scope (success or croak), unlike list-form tempfile() which
    # only unlinks at END.
    my $csr_tmp = File::Temp->new(SUFFIX => '.csr', DIR => $ca_dir, UNLINK => 1);
    my $csr_path = $csr_tmp->filename;
    print $csr_tmp $csr_pem;
    close $csr_tmp;

    # Validate before signing. Without this, sign_csr is a signing oracle: it
    # would sign any subject with any key/algorithm. Reject weak keys and weak
    # self-signatures, confirm the CSR is self-consistent, and - when the caller
    # supplies expected_cn - bind the subject CN to that identity.
    # By design, pairing does NOT pass expected_cn (renewal does): at pairing the
    # operator approves an unknown CSR after verifying a code + host/IP. The CN
    # is the request's hostname (the agent makes both from one name), and the
    # dispatcher records the signed certificate's CN as the identity it requires
    # that agent to present from then on (T-109, Exec::Engine).
    _validate_csr($csr_path, $expected_cn, $alg);

    my $cert_tmp  = File::Temp->new(SUFFIX => '.crt', DIR => $ca_dir, UNLINK => 1);
    my $cert_path = $cert_tmp->filename;
    close $cert_tmp;

    # Every certificate signed from a CSR is an agent certificate (pairing
    # approval, renewal): the role is fixed here, whatever the CSR asks for.
    _sign_leaf(
        csr_path => $csr_path, out_path => $cert_path, days => $days,
        ca_cert  => $ca_cert,  ca_key   => $ca_key,    role => 'agent',
    );

    my $cert_pem = slurp($cert_path);

    if ($out_path) {
        _write_file($out_path, $cert_pem, 0644);
    }

    return $cert_pem;
}

# Read CA cert PEM - for distribution to agents during pairing. algorithm =>
# 'ml-dsa' reads the ML-DSA CA's (T-154).
sub read_ca_cert (%opts) {
    my $ca_dir = $opts{ca_dir} // _default_ca_dir();
    return slurp((Exec::CertAlg::ca_files($ca_dir, $opts{algorithm} // Exec::CertAlg::RSA))[1]);
}

# A fresh random certificate serial, as lowercase hex in the canonical form
# Exec::CertInfo::serial_to_hex produces (no leading zero, no prefix). The
# serial is the trust identity (trusted-dispatcher map, revoked-serials,
# registry), so it must not be predictable: 16 bytes from /dev/urandom, top bit
# cleared so the DER INTEGER stays positive (RFC 5280 allows up to 20 octets),
# second bit set so the value always has exactly 32 hex digits and never needs
# a leading zero. 126 bits of entropy.
sub random_serial () {
    my $hex = hex_bytes(16);
    my $top = (hex(substr $hex, 0, 2) & 0x7f) | 0x40;
    return sprintf('%02x', $top) . substr($hex, 2);
}

# --- private helpers ---

# Generate an RSA private key at $path under a tight umask, so the key is never
# momentarily group/world-readable in the (shared, 0750) CA directory between
# openssl creating the -out file and the chmod. openssl honours the process
# umask when it creates the output file; 0077 forces 0600 at creation time.
sub _genrsa ($path, $bits) {
    my $old_umask = umask 0077;
    my $ok = eval { _run_or_die('openssl', 'genrsa', '-out', $path, $bits); 1 };
    umask $old_umask;
    die $@ unless $ok;
    chmod 0600, $path;   # belt-and-braces in case a prior umask was looser
}

# Generate a private key of $alg at $path: RSA of $bits bits, or ML-DSA-65
# (T-154), under the same tight umask as _genrsa.
sub _genkey ($path, $alg, $bits) {
    return _genrsa($path, $bits) if $alg eq Exec::CertAlg::RSA;
    croak "unknown certificate algorithm '$alg'" unless $alg eq Exec::CertAlg::MLDSA;
    my $old_umask = umask 0077;
    my $ok = eval {
        _run_or_die('openssl', 'genpkey', '-algorithm', Exec::CertAlg::MLDSA_NAME, '-out', $path); 1
    };
    umask $old_umask;
    die $@ unless $ok;
    chmod 0600, $path;
}

# The message for a CSR whose key is RSA when this dispatcher issues ML-DSA, or
# the reverse (T-154). The pairing listener sends it to the agent.
sub algorithm_refusal ($have, $want) {
    return "the agent's key is " . Exec::CertAlg::label($have)
         . " but this dispatcher issues ML-DSA certificates (cert_algorithm = ml-dsa):"
         . ' the agent needs OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later'
        if $want eq Exec::CertAlg::MLDSA;
    return "the agent's key is " . Exec::CertAlg::label($have)
         . " but this dispatcher issues RSA certificates (cert_algorithm = rsa)";
}

# The algorithm of a CSR's key, from `openssl req -text`: 'rsa', 'ml-dsa'
# (ML-DSA-65) or the name openssl prints.
sub _csr_text_algorithm ($text) {
    my ($name) = $text =~ /Public Key Algorithm:\s*(\S+)/;
    return 'unknown' unless defined $name;
    return Exec::CertAlg::RSA   if $name eq 'rsaEncryption';
    return Exec::CertAlg::MLDSA if $name eq Exec::CertAlg::MLDSA_NAME;
    return $name;
}

# The algorithm of the key of a CSR in PEM form ('unknown' when unreadable).
sub csr_algorithm ($csr_pem) {
    my $tmp = File::Temp->new(SUFFIX => '.csr', TMPDIR => 1, UNLINK => 1);
    print $tmp $csr_pem;
    close $tmp;
    my $text = eval { _run_or_capture('openssl', 'req', '-in', $tmp->filename, '-noout', '-text') };
    return defined $text ? _csr_text_algorithm($text) : 'unknown';
}

# Validate a CSR (at $csr_path) before signing. Dies (croaks) on any failure,
# which the caller surfaces as a signing refusal.
sub _validate_csr ($csr_path, $expected_cn = undef, $alg = Exec::CertAlg::RSA) {

    # Self-consistency: the CSR signature must verify against its own public
    # key, proving the requester holds the corresponding private key. A bad
    # signature makes openssl exit non-zero, which _run_or_die turns into a die.
    _run_or_die('openssl', 'req', '-verify', '-noout', '-in', $csr_path);

    my $text = _run_or_capture('openssl', 'req', '-in', $csr_path, '-noout', '-text');

    # The key's algorithm must be the one being issued (T-154): an RSA CA would
    # sign an ML-DSA key and the reverse, so this is checked here.
    my $have = _csr_text_algorithm($text);
    if ($alg eq Exec::CertAlg::MLDSA || $have eq Exec::CertAlg::MLDSA) {
        croak algorithm_refusal($have, $alg) unless $have eq $alg;
    }

    my ($bits) = $text =~ /Public-Key:\s*\((\d+)\s*bit\)/;
    # RSA agent keys: at least MIN_RSA_BITS (T-162; ctrl-exec makes 4096, so a
    # smaller key comes from other tooling). Any other key type: as before.
    if ($text =~ /Public Key Algorithm:\s*rsaEncryption/) {
        croak "agent key is RSA " . ($bits // 'unknown') . " bits; the minimum is "
            . MIN_RSA_BITS
            unless defined $bits && $bits >= MIN_RSA_BITS;
    }
    croak "CSR public key too small (need >= 2048 bits)"
        unless $have eq Exec::CertAlg::MLDSA || (defined $bits && $bits >= 2048);

    # Reject weak digests. Algorithm strings run the digest into the rest of the
    # name (e.g. "sha1WithRSAEncryption", "ecdsa-with-SHA1"), so match the digest
    # token without requiring a trailing word boundary; the (?![0-9]) guard keeps
    # "sha1" from matching the strong "sha256"/"sha512" family.
    my ($sigalg) = $text =~ /Signature Algorithm:\s*(\S+)/;
    croak "CSR uses a weak or unrecognised signature algorithm"
            . (defined $sigalg ? " ($sigalg)" : '')
        if !defined $sigalg || $sigalg =~ /(?:md[245]|sha-?1)(?![0-9])/i;

    if (defined $expected_cn) {
        my ($cn) = $text =~ /Subject:[^\n]*?\bCN\s*=\s*([^,\n]+)/;
        $cn =~ s/\s+$// if defined $cn;
        croak "CSR subject CN does not match the expected identity"
            unless defined $cn && $cn eq $expected_cn;
    }
}

# Like _run_or_die, but captures and returns the command's stdout. stderr is
# left on the inherited fd 2. Used to inspect a CSR with `openssl req -text`.
sub _run_or_capture (@cmd) {

    my ($out_fh, $out_path) = tempfile(UNLINK => 1);
    my $out_fileno = fileno($out_fh);

    require POSIX;
    my $saved_fd1 = POSIX::dup(1)
        or croak "Cannot dup stdout: $!";
    POSIX::dup2($out_fileno, 1)
        or do { POSIX::close($saved_fd1); croak "Cannot redirect stdout: $!" };
    close $out_fh;

    my $rc = system(@cmd);

    POSIX::dup2($saved_fd1, 1);
    POSIX::close($saved_fd1);

    croak "Command failed (@cmd): exit $?" if $rc != 0;
    return slurp($out_path);
}

sub _run_or_die (@args) {
    return Exec::Cmd::run_or_die(@args);
}

sub _write_file ($path, $content, $mode) {
    return Exec::FileUtil::write_atomic($path, $content, mode => $mode);
}

sub _write_serial ($path, $value) {
    _write_file($path, $value, 0600);
}

1;
