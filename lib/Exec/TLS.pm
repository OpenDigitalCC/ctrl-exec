package Exec::TLS;

use strict;
use warnings;
use feature      qw(signatures state);
no warnings      qw(experimental::signatures);

# Shared TLS hardening for every ctrl-exec listener and client, so the policy
# cannot drift between endpoints. Returns a flat list of IO::Socket::SSL
# options to splice into a ->new() or set_defaults() call:
#
#   - SSL_version: negotiate TLS 1.2 or 1.3 only; SSLv2/SSLv3/TLS1.0/1.1 are
#     disabled explicitly rather than relying on the system OpenSSL policy.
#     With tls_require_pq on: TLS 1.3 only.
#   - SSL_cipher_list (TLS 1.2): ECDHE + AES-GCM only. No CBC, RC4, export,
#     or anonymous suites.
#   - SSL_ciphersuites (TLS 1.3): AEAD suites only.
#   - SSL_ecdh_curve (T-153): the key-exchange group list. IO::Socket::SSL
#     hands a colon list to SSL_CTX_set1_groups_list, which on OpenSSL 1.1.1+
#     is the group list for both listeners and clients. Post-quantum hybrid
#     groups (X25519MLKEM768 first) are offered where this host's OpenSSL has
#     them (3.5+), then the classical groups; with tls_require_pq on, only the
#     post-quantum groups.

# The post-quantum hybrid groups, in preference order, and the classical ones.
use constant PQ_GROUPS        => qw(X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024);
use constant CLASSICAL_GROUPS => qw(X25519);

# Test seam: a coderef taking a group name and returning true when this
# OpenSSL knows it. undef means probe the real library.
our $GROUP_PROBE;

my %probed;           # group name -> 0|1, the real library's answers
my $require_pq = 0;   # tls_require_pq of the config in force

# True when this process's OpenSSL accepts the group name.
sub _group_known ($group) {
    return $GROUP_PROBE->($group) ? 1 : 0 if $GROUP_PROBE;
    return $probed{$group} //= do {
        my $ok = 0;
        if (eval { require IO::Socket::SSL; 1 }) {
            my $ctx = eval { Net::SSLeay::CTX_new() };
            if ($ctx) {
                $ok = Net::SSLeay::CTX_set1_groups_list($ctx, $group) ? 1 : 0;
                Net::SSLeay::CTX_free($ctx);
            }
        }
        $ok;
    };
}

# The post-quantum groups this OpenSSL has, preferred first.
sub pq_groups () { return grep { _group_known($_) } PQ_GROUPS }

# True when this host's OpenSSL can do the post-quantum hybrid exchange.
sub pq_supported () { return _group_known('X25519MLKEM768') ? 1 : 0 }

# The OpenSSL this process runs on, e.g. "OpenSSL 3.5.7 9 Jun 2026".
sub openssl_version () {
    return eval { require IO::Socket::SSL; Net::SSLeay::SSLeay_version(0) } // 'unknown';
}

# A tls_require_pq value: true for 1/yes/true/on, false for 0/no/false/off or
# unset; anything else is an error (a security setting is not guessed).
sub parse_flag ($value) {
    return 0 unless defined $value && length $value;
    return 1 if $value =~ /\A(?:1|y|yes|true|on)\z/i;
    return 0 if $value =~ /\A(?:0|n|no|false|off)\z/i;
    die "tls_require_pq must be yes or no, not '$value'\n";
}

# Set (or read) the flag in force for this process's TLS contexts.
sub require_pq ($set = undef) {
    $require_pq = $set ? 1 : 0 if defined $set;
    return $require_pq;
}

# Read the flag from a loaded config hash.
sub configure ($config) {
    require_pq(parse_flag($config->{tls_require_pq}));
    return require_pq();
}

# The message when tls_require_pq is on and this OpenSSL cannot meet it, else
# undef. A daemon refuses to start on it; doctor reports it.
sub require_pq_problem () {
    return unless require_pq();
    return if pq_supported();
    return "tls_require_pq is on but this host's " . openssl_version()
         . " has no ML-KEM (post-quantum) key exchange; it needs OpenSSL 3.5 or later."
         . " Set tls_require_pq = no, or upgrade OpenSSL.";
}

# Die with that message; call before binding a listener.
sub assert_pq_startable () {
    my $p = require_pq_problem();
    die "$p\n" if defined $p;
    return 1;
}

# The group list: post-quantum hybrids first where this OpenSSL has them, then
# the classical groups; only the post-quantum ones with tls_require_pq.
sub group_list () {
    my @pq = pq_groups();
    return join ':', @pq if require_pq() && @pq;
    # tls_require_pq with no ML-KEM leaves nothing valid to offer; the list
    # stays classical so a context can still be built, and the caller must
    # have refused to start (assert_pq_startable).
    return join ':', (require_pq() ? () : @pq), CLASSICAL_GROUPS;
}

sub hardening () {
    return (
        SSL_version      => (require_pq()
                                ? 'SSLv23:!SSLv2:!SSLv3:!TLSv1:!TLSv1_1:!TLSv1_2'
                                : 'SSLv23:!SSLv2:!SSLv3:!TLSv1:!TLSv1_1'),
        SSL_cipher_list  => 'ECDHE-RSA-AES256-GCM-SHA384:'
                          . 'ECDHE-ECDSA-AES256-GCM-SHA384:'
                          . 'ECDHE-RSA-AES128-GCM-SHA256:'
                          . 'ECDHE-ECDSA-AES128-GCM-SHA256',
        SSL_ciphersuites => 'TLS_AES_256_GCM_SHA384:'
                          . 'TLS_CHACHA20_POLY1305_SHA256:'
                          . 'TLS_AES_128_GCM_SHA256',
        SSL_ecdh_curve   => group_list(),
    );
}

# What doctor and self-check say about this host's key exchange (T-153):
#   { openssl, pq_capable, require_pq, groups }
sub status ($config = undef) {
    my $flag = eval { $config ? parse_flag($config->{tls_require_pq}) : require_pq() } // 0;
    return {
        openssl    => openssl_version(),
        pq_capable => (pq_supported() ? 1 : 0),
        require_pq => ($flag ? 1 : 0),
        groups     => [ pq_groups() ],
    };
}

# One line for status(): "OpenSSL 3.5.7 ...: post-quantum key exchange available
# (X25519MLKEM768, ...); tls_require_pq off".
sub status_text ($st) {
    return $st->{openssl} . ': '
         . ($st->{pq_capable}
             ? 'post-quantum key exchange available (' . join(', ', @{ $st->{groups} }) . ')'
             : 'no post-quantum key exchange (OpenSSL older than 3.5; classical groups only)')
         . '; tls_require_pq ' . ($st->{require_pq} ? 'on' : 'off');
}

# Doctor findings for a config hash: a problem when tls_require_pq is on and
# this OpenSSL cannot meet it (the daemon refuses to start); a note when the
# host cannot do post-quantum exchange at all (the clean host says nothing).
sub findings ($config) {
    require Exec::Doctor;
    my $st = status($config);
    if ($st->{require_pq} && !$st->{pq_capable}) {
        return Exec::Doctor::problem('tls-require-pq',
            "tls_require_pq is on but this host's $st->{openssl} has no ML-KEM (post-quantum)"
            . " key exchange, so the daemon refuses to start.",
            'upgrade to OpenSSL 3.5 or later, or set tls_require_pq = no');
    }
    return Exec::Doctor::note('tls-no-pq',
        "This host's $st->{openssl} has no post-quantum key exchange: connections use classical"
        . ' key exchange only.', 'upgrade to OpenSSL 3.5 or later; set tls_require_pq = yes once every peer has it')
        unless $st->{pq_capable};
    return;
}

# --- the negotiated group (T-153) ---
#
# SSL_get_negotiated_group is a macro over SSL_ctrl(ssl, 134, 0, NULL), which
# Net::SSLeay exposes as ctrl() (present in 1.92 and 1.94; Net::SSLeay has no
# wrapper for the macro itself). It returns the group's NID, or, for a group
# OpenSSL has no NID for (the ML-KEM hybrids), the TLS group id with bit 24
# set. 0 means no group (a resumed or non-(EC)DH handshake).
use constant SSL_CTRL_GET_NEGOTIATED_GROUP => 134;
use constant GROUP_ID_FLAG                 => 0x1000000;

my %GROUP_BY_ID = (
    0x11ec => 'X25519MLKEM768',
    0x11eb => 'SecP256r1MLKEM768',
    0x11ed => 'SecP384r1MLKEM1024',
    0x11ee => 'curveSM2MLKEM768',
);
my %GROUP_NAME = (          # OpenSSL short names -> the IANA names
    prime256v1 => 'secp256r1',
    secp384r1  => 'secp384r1',
    secp521r1  => 'secp521r1',
);

sub _group_name ($v) {
    return unless $v;
    if ($v & GROUP_ID_FLAG) {
        my $id = $v & 0xFFFF;
        return $GROUP_BY_ID{$id} // sprintf('group-0x%04x', $id);
    }
    my $sn = eval { Net::SSLeay::OBJ_nid2sn($v) };
    return unless defined $sn && length $sn;
    return $GROUP_NAME{$sn} // $sn;
}

# The key-exchange group a connected IO::Socket::SSL socket (or a Net::SSLeay
# SSL handle) negotiated: { group => 'X25519MLKEM768', pq => 1 }, or
# { group => 'unknown', pq => 0 } when it cannot be read. Never dies.
sub negotiated ($sock) {
    my $unknown = { group => 'unknown', pq => 0 };
    my $name = eval {
        my $ssl = ref $sock && $sock->can('_get_ssl_object') ? $sock->_get_ssl_object : $sock;
        # A Net::SSLeay handle is a pointer (a plain integer): anything else would
        # be handed to C as one.
        return unless defined $ssl && !ref $ssl && $ssl =~ /\A[1-9]\d*\z/;
        _group_name(Net::SSLeay::ctrl($ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, 0));
    };
    return $unknown unless defined $name;
    return { group => $name, pq => ($name =~ /MLKEM/i ? 1 : 0) };
}

# "X25519MLKEM768 (pq)" / "X25519 (classical)" / "unknown", for ping and doctor.
sub kex_label ($kex) {
    return 'unknown' unless ref $kex eq 'HASH' && defined $kex->{group} && $kex->{group} ne 'unknown';
    return "$kex->{group} (" . ($kex->{pq} ? 'pq' : 'classical') . ')';
}

# The group name alone, for log lines and JSON ('unknown' when not readable).
sub kex_name ($sock) { return negotiated($sock)->{group} }

# --- LWP (T-153) ---
# LWP's https protocol class reads the socket once, in _get_sock_info, to put
# Client-SSL-* headers on the response, and keeps nothing the caller can reach
# afterwards. This wraps that method to add the negotiated group as
# Client-SSL-Group. When LWP::Protocol::https lacks the method, the header is
# simply absent and the group reads as 'unknown'.
sub install_lwp_group_header () {
    state $done = 0;
    return if $done;
    require LWP::Protocol::https;
    $done = 1;
    my $orig = LWP::Protocol::https->can('_get_sock_info') or return;
    no warnings 'redefine';
    *LWP::Protocol::https::_get_sock_info = sub {
        my $self = $_[0];
        my @r = $orig->(@_);
        my ($res, $sock) = @_[1, 2];
        eval { $res->header('Client-SSL-Group' => negotiated($sock)->{group}) };
        return wantarray ? @r : $r[0];
    };
    return;
}

# The negotiated group of an LWP response, as negotiated().
sub response_kex ($resp) {
    my $g = $resp ? $resp->header('Client-SSL-Group') : undef;
    return { group => 'unknown', pq => 0 } unless defined $g && length $g && $g ne 'unknown';
    return { group => $g, pq => ($g =~ /MLKEM/i ? 1 : 0) };
}

# The certificate a TLS server presents, read without trusting it (T-155).
#
#   my $c = Exec::TLS::read_served_cert($host, $port, timeout => 5);
#   # { not_after => 'Dec  6 05:10:47 2026 GMT', not_before => ..., serial => 'hex',
#   #   algorithm => 'rsa' | 'ml-dsa' | ... }
#   # or undef when no certificate could be read
#
# Used to REPORT what an agent serves when the dispatcher's own connection
# to it failed at the handshake (an expired certificate is refused there, so
# the ping never sees it), and, while a key change is staged on an agent, to
# choose which of the dispatcher's certificates to try (T-154; the connection
# made with them is verified as every other). Why this is safe:
#   - verification is off, so nothing here decides whether the peer is
#     trustworthy, and the result is never used as such: the caller reads three
#     fields to describe the certificate (expiry, serial) and for nothing else;
#   - nothing is sent on the connection: no HTTP request, and no client
#     certificate (the dispatcher's cert and key are the process-wide SSL
#     defaults, so they are overridden to undef here) - a peer that is not the
#     agent learns nothing and receives no credential;
#   - the connection is closed straight after the handshake.
# The shared hardening() options are kept, so the probe offers what the real
# connection offers. Never dies.
sub read_served_cert ($host, $port, %o) {
    my $timeout = $o{timeout} // 5;
    my $pem = eval { _probe_peer_pem($host, $port, $timeout, 0) }
           // eval { _probe_peer_pem($host, $port, $timeout, 1) };
    return unless defined $pem && length $pem;
    return eval { _describe_pem($pem) };
}

# One probe connection; $via_callback 0: read the peer certificate after a
# handshake with verification off. 1: the same, but capture the leaf in a
# verify callback (which sees it even if the server then aborts the handshake
# because we sent no client certificate).
sub _probe_peer_pem ($host, $port, $timeout, $via_callback) {
    require IO::Socket::SSL;
    require IO::Select;
    require Time::HiRes;
    local $SIG{PIPE} = 'IGNORE';
    my $captured;
    my %mode = $via_callback
        ? (SSL_verify_mode => 0x01, SSL_verify_callback => sub {
              my ($ok, $store, $name, $err, $cert) = @_;
              my $depth = eval { Net::SSLeay::X509_STORE_CTX_get_error_depth($store) } // 0;
              $captured //= Net::SSLeay::PEM_get_string_X509($cert) if $depth == 0 && $cert;
              return 1;   # never a verdict: keep going, nothing is trusted
          })
        : (SSL_verify_mode => 0x00);
    my $sock = IO::Socket::SSL->new(
        PeerAddr => $host, PeerPort => $port, Timeout => $timeout,
        hardening(),
        %mode,
        # No client certificate on a probe, whatever the process defaults are.
        SSL_cert_file => undef, SSL_key_file => undef, SSL_cert => undef, SSL_key => undef,
        # Verification off needs no CA; with the callback, any CA setting is
        # moot (the callback accepts everything) but IO::Socket::SSL wants one.
        ($via_callback ? () : (SSL_ca_file => undef, SSL_ca => undef, SSL_ca_path => undef)),
    );
    my $pem = $captured;
    if ($sock) {
        my $x509 = $sock->peer_certificate;   # the leaf, owned by the socket
        $pem //= Net::SSLeay::PEM_get_string_X509($x509) if $x509;
        # Let the server finish its side before closing: it writes session
        # tickets (TLS 1.3) right after the handshake, and a write that meets
        # our already-closed socket kills an agent older than 0.14.26 (SIGPIPE
        # in its accept loop, T-157). The agents that serve an expired
        # certificate are by definition not yet upgraded, so this stays for as
        # long as such agents are in use. Only reads, and only for a moment:
        # nothing is sent.
        $sock->blocking(0);
        my $sel   = IO::Select->new($sock);
        my $until = Time::HiRes::time() + 1;
        while ((my $left = $until - Time::HiRes::time()) > 0) {
            last unless $sock->pending || $sel->can_read($left);
            my $n = $sock->sysread(my $junk, 1024);
            next if !defined $n && ($IO::Socket::SSL::SSL_ERROR == IO::Socket::SSL::SSL_WANT_READ()
                                 || $IO::Socket::SSL::SSL_ERROR == IO::Socket::SSL::SSL_WANT_WRITE());
            last unless $n;   # EOF (0) or a real error (undef)
        }
        $sock->close(SSL_no_shutdown => 1);
    }
    return $pem;
}

sub _describe_pem ($pem) {
    my $bio = Net::SSLeay::BIO_new(Net::SSLeay::BIO_s_mem()) or return;
    Net::SSLeay::BIO_write($bio, $pem);
    my $x509 = Net::SSLeay::PEM_read_bio_X509($bio);
    Net::SSLeay::BIO_free($bio);
    return unless $x509;
    my $out = eval {
        my $trim = sub { my $t = shift; $t =~ s/\s+\z//; $t };
        my $sn = Net::SSLeay::P_ASN1_INTEGER_get_hex(Net::SSLeay::X509_get_serialNumber($x509));
        {
            not_after  => $trim->(Net::SSLeay::P_ASN1_TIME_put2string(Net::SSLeay::X509_get_notAfter($x509))),
            not_before => $trim->(Net::SSLeay::P_ASN1_TIME_put2string(Net::SSLeay::X509_get_notBefore($x509))),
            serial     => lc($sn // ''),
            # The key's algorithm (T-154): which credentials the dispatcher
            # uses with an agent while a key change is staged on it.
            algorithm  => do { require Exec::CertAlg; Exec::CertAlg::x509_algorithm($x509) },
        };
    };
    Net::SSLeay::X509_free($x509);
    return $out;
}

1;
