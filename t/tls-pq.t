#!/usr/bin/perl
# t/tls-pq.t
#
# T-153: the key-exchange group list in Exec::TLS::hardening(), the
# tls_require_pq flag, the probe for an OpenSSL without ML-KEM, and the
# reporting helpers (group names, doctor findings and output).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json);

use Exec::TLS qw();
use Exec::Doctor qw();

# A host with ML-KEM, whatever this one has.
my $with = sub { 1 };
my $without = sub { $_[0] !~ /MLKEM/i };

sub groups { my %h = Exec::TLS::hardening(); return $h{SSL_ecdh_curve} }
sub opts   { return { Exec::TLS::hardening() } }

{
    local $Exec::TLS::GROUP_PROBE = $with;
    Exec::TLS::require_pq(0);
    my $g = groups();
    like $g, qr/\AX25519MLKEM768:/, 'with ML-KEM, X25519MLKEM768 is first';
    is $g, 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519',
        '... the hybrids, then X25519 as the only classical fallback (T-162)';
    is_deeply [ grep { /\Asecp(?:256|384)r1\z/i } split /:/, $g ], [], '... P-256 and P-384 are not offered on their own';
    like opts()->{SSL_version}, qr/!TLSv1_1\z/, 'flag off: TLS 1.2 stays allowed';
    unlike opts()->{SSL_version}, qr/!TLSv1_2/, '... (TLS 1.2 is not excluded)';

    Exec::TLS::require_pq(1);
    $g = groups();
    unlike $g, qr/X25519(?!MLKEM)|secp/, 'flag on: only post-quantum groups are offered';
    like   $g, qr/\AX25519MLKEM768/,     '... X25519MLKEM768 first';
    like opts()->{SSL_version}, qr/!TLSv1_2/, 'flag on: TLS 1.3 only (1.2 excluded)';
    is scalar(Exec::TLS::require_pq_problem()), undef, 'flag on and ML-KEM present: no problem';
    Exec::TLS::require_pq(0);
}

{
    local $Exec::TLS::GROUP_PROBE = $without;
    Exec::TLS::require_pq(0);
    my $g = groups();
    unlike $g, qr/MLKEM/, 'without ML-KEM the list is classical only (the context still builds)';
    is $g, 'X25519', '... X25519 only: P-256 and P-384 are not offered (T-162)';
    ok !Exec::TLS::pq_supported(), 'pq_supported is false';

    Exec::TLS::require_pq(1);
    my $p = Exec::TLS::require_pq_problem();
    like $p, qr/tls_require_pq/, 'flag on without ML-KEM: the problem names the setting';
    like $p, qr/OpenSSL \d/,     '... and the OpenSSL version';
    like $p, qr/3\.5/,           '... and what is needed';
    eval { Exec::TLS::assert_pq_startable() };
    like $@, qr/tls_require_pq.*OpenSSL/s, 'assert_pq_startable refuses';

    # The API listener builds its context through the same check.
    require Exec::API;
    my $ctx = eval { Exec::API::_make_tls_context({ cert => '/nonexistent', key => '/nonexistent' }) };
    like $@, qr/tls_require_pq/, 'the API listener refuses to start';

    my $f = Exec::TLS::findings({ tls_require_pq => 'yes' });
    is $f->{severity}, 'problem', 'doctor: a problem when the flag cannot be met';
    is $f->{check}, 'tls-require-pq', '... check name';
    like $f->{fix}, qr/OpenSSL 3\.5|tls_require_pq = no/, '... with the fix';

    $f = Exec::TLS::findings({});
    is $f->{severity}, 'note', 'doctor: a note when the host cannot do post-quantum';
    my $st = Exec::TLS::status({});
    is $st->{pq_capable}, 0, 'status: not capable';
    is $st->{require_pq}, 0, 'status: flag off';
    like Exec::TLS::status_text($st), qr/no post-quantum.*tls_require_pq off/, 'status text';
    Exec::TLS::require_pq(0);
}

{
    local $Exec::TLS::GROUP_PROBE = $with;
    my @f = Exec::TLS::findings({});
    is scalar @f, 0, 'doctor: a capable host with the flag off says nothing';
    my $st = Exec::TLS::status({ tls_require_pq => 'on' });
    is $st->{require_pq}, 1, 'status reads the flag from the config';
    like Exec::TLS::status_text($st), qr/post-quantum key exchange available \(X25519MLKEM768.*tls_require_pq on/,
         'status text names the groups and the flag';

    my $json = decode_json(Exec::Doctor::to_json('x', [], $st));
    ok $json->{tls}{pq_capable}, 'doctor JSON: tls.pq_capable (additive)';
    ok $json->{tls}{require_pq}, 'doctor JSON: tls.require_pq';
    like $json->{tls}{openssl}, qr/OpenSSL/, 'doctor JSON: tls.openssl';
    my $text = Exec::Doctor::to_text('x', [], tls => Exec::TLS::status_text($st));
    like $text, qr/^tls\s+.*post-quantum key exchange available/m, 'doctor text has the tls line';
    {
        no warnings 'redefine';
        my $out = '';
        open my $fh, '>', \$out or die;
        local *STDOUT = $fh;
        local *Exec::Doctor::log_findings = sub { 1 };
        Exec::Doctor::report('x', [], tls => { %$st, require_pq => 0 });
        close $fh;
        unlike $out, qr/^tls/m, 'report: a capable host with the flag off keeps the one-line text';
        $out = '';
        open $fh, '>', \$out or die;
        local *STDOUT = $fh;
        Exec::Doctor::report('x', [], tls => $st);   # flag on
        close $fh;
        like $out, qr/^tls\s+.*tls_require_pq on/m, 'report: with the flag on the tls line is shown';
    }
    unlike Exec::Doctor::to_text('x', [], brief => 1, tls => 'z'), qr/^tls/m, 'brief form is unchanged';
}

# --- the flag's values ---
is Exec::TLS::parse_flag(undef), 0, 'unset is off';
is Exec::TLS::parse_flag($_), 1, "'$_' is on" for qw(yes Yes true on 1);
is Exec::TLS::parse_flag($_), 0, "'$_' is off" for qw(no false off 0);
eval { Exec::TLS::parse_flag('maybe') };
like $@, qr/tls_require_pq must be yes or no, not 'maybe'/, 'junk is an error, not off';

# --- group names and labels ---
is Exec::TLS::_group_name(0x1000000 | 0x11ec), 'X25519MLKEM768', 'ML-KEM hybrid id';
is Exec::TLS::_group_name(1034), 'X25519', 'X25519 nid';
is Exec::TLS::_group_name(415), 'secp256r1', 'P-256 nid';
is Exec::TLS::kex_label({ group => 'X25519MLKEM768', pq => 1 }), 'X25519MLKEM768 (pq)', 'label pq';
is Exec::TLS::kex_label({ group => 'X25519', pq => 0 }), 'X25519 (classical)', 'label classical';
is Exec::TLS::kex_label(undef), 'unknown', 'label unknown';
is_deeply Exec::TLS::negotiated(bless {}, 'NotASocket'), { group => 'unknown', pq => 0 }, 'unreadable degrades to unknown';

# The pairing client refuses before connecting when the flag cannot be met:
# no classical fallback. Port 9 on loopback; nothing listens and nothing is
# reached, because the refusal comes first.
{
    require Exec::Agent::AgentPairing;
    local $Exec::TLS::GROUP_PROBE = $without;
    Exec::TLS::require_pq(1);
    my $r = Exec::Agent::AgentPairing::submit_pairing_request(
        q{ctrl-exec} => q{127.0.0.1}, port => 9,
        hostname => q{t-host}, csr_pem => q{x}, timeout => 2);
    ok !$r->{ok}, q{pairing with tls_require_pq and no ML-KEM is refused};
    like $r->{error} // q{}, qr/tls_require_pq is on/, q{... naming the setting, not a connect error};
    Exec::TLS::require_pq(0);
}

done_testing;
