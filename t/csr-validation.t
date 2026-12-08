use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use lib "$Bin/../lib";

use Exec::CA;

# sign_csr must validate the CSR before signing - it is otherwise a signing
# oracle that would mint a cert for any subject with any key/algorithm (S2).
# This exercises the key-size floor, weak-signature rejection, and the optional
# expected_cn identity binding.

my $dir = tempdir(CLEANUP => 1);
Exec::CA::generate_ca(ca_dir => $dir, days => 30, bits => 2048);

# Build a CSR with a given key size, digest and CN. Returns the PEM, or undef
# if openssl could not produce it (e.g. a build that refuses 1024-bit keys).
sub make_csr {
    my (%o) = @_;
    my $bits = $o{bits} // 3072;
    my $md   = $o{md}   // 'sha256';
    my $cn   = $o{cn}   // 'agent-test';
    my $key  = "$dir/k.$bits.$md.$cn.key";
    my $csr  = "$dir/k.$bits.$md.$cn.csr";

    return undef if system('openssl', 'genrsa', '-out', $key, $bits) != 0;
    return undef if system('openssl', 'req', '-new', '-key', $key,
                           '-out', $csr, "-$md", '-subj', "/CN=$cn") != 0;

    open my $fh, '<', $csr or return undef;
    local $/;
    return scalar <$fh>;
}

# Good CSR: 3072-bit, sha256 - signs cleanly (the minimum, T-162).
{
    my $csr = make_csr(bits => 3072, md => 'sha256', cn => 'agent-good');
    ok($csr, 'generated a good 3072-bit sha256 CSR') or BAIL_OUT('openssl unusable');
    my $cert = eval { Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30) };
    is($@, '', 'sign_csr accepts a 3072-bit sha256 CSR');
    like($cert // '', qr/BEGIN CERTIFICATE/, 'returns a signed certificate');
}

# RSA floor 3072 (T-162): 2048 is refused, naming the size found and the
# minimum - at pairing (no expected_cn) and at renewal (expected_cn) alike -
# and 4096, what ctrl-exec makes, is accepted.
is(Exec::CA::MIN_RSA_BITS, 3072, 'the minimum is 3072');
{
    my $csr = make_csr(bits => 2048, md => 'sha256', cn => 'agent-2048');
    ok($csr, 'generated a 2048-bit CSR') or BAIL_OUT('openssl unusable');
    for my $case (['pairing (no expected_cn)', ()], ['renewal (expected_cn)', expected_cn => 'agent-2048']) {
        my ($label, @extra) = @$case;
        my $cert = eval { Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30, @extra) };
        ok(!defined $cert, "$label: no certificate for a 2048-bit key");
        like($@, qr/\Aagent key is RSA 2048 bits; the minimum is 3072\b/, "$label: names the size and the minimum");
    }
    my $csr3 = make_csr(bits => 3000, md => 'sha256', cn => 'agent-3000');
    SKIP: {
        skip 'openssl would not produce a 3000-bit key', 2 unless $csr3;
        my $c = eval { Exec::CA::sign_csr(csr_pem => $csr3, ca_dir => $dir, days => 30) };
        ok(!defined $c, 'a 3000-bit key is refused');
        like($@, qr/\Aagent key is RSA 3000 bits; the minimum is 3072\b/, 'the size found is the size named');
    }
    my $csr4 = make_csr(bits => 4096, md => 'sha256', cn => 'agent-4096');
    my $c4 = eval { Exec::CA::sign_csr(csr_pem => $csr4, ca_dir => $dir, days => 30) };
    is($@, '', 'a 4096-bit key is accepted');
    like($c4 // '', qr/BEGIN CERTIFICATE/, '... and signed');
}

# A key that is not RSA is judged as before (an EC key is far under 2048 bits).
{
    my $key = "$dir/ec.key"; my $csrf = "$dir/ec.csr";
    my $ok = system('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', $key) == 0
          && system('openssl', 'req', '-new', '-key', $key, '-out', $csrf, '-sha256', '-subj', '/CN=agent-ec') == 0;
    SKIP: {
        skip 'openssl would not produce an EC CSR', 2 unless $ok;
        open my $fh, '<', $csrf or die; local $/; my $pem = <$fh>;
        my $c = eval { Exec::CA::sign_csr(csr_pem => $pem, ca_dir => $dir, days => 30) };
        ok(!defined $c, 'an EC key is refused, as before');
        like($@, qr/CSR public key too small \(need >= 2048 bits\)/, 'with the old message, not the RSA one');
    }
}

# Weak key: 1024-bit - rejected.
SKIP: {
    my $csr = make_csr(bits => 1024, md => 'sha256', cn => 'agent-weakkey');
    skip 'openssl would not produce a 1024-bit key', 1 unless $csr;
    my $cert = eval { Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30) };
    ok($@, 'sign_csr rejects a 1024-bit key');
}

# Weak signature: sha1 - rejected.
SKIP: {
    my $csr = make_csr(bits => 3072, md => 'sha1', cn => 'agent-sha1');
    skip 'openssl would not produce a sha1 CSR', 1 unless $csr;
    my $cert = eval { Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30) };
    ok($@, 'sign_csr rejects a sha1 self-signature');
}

# expected_cn binding: a matching CN signs, a mismatched CN is refused.
{
    my $csr = make_csr(bits => 3072, md => 'sha256', cn => 'agent-bound');
    ok($csr, 'generated a CSR for the CN-binding case');

    my $ok = eval {
        Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30,
                           expected_cn => 'agent-bound');
    };
    is($@, '', 'sign_csr accepts when expected_cn matches the subject');
    like($ok // '', qr/BEGIN CERTIFICATE/, 'matching expected_cn yields a cert');

    eval {
        Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $dir, days => 30,
                           expected_cn => 'some-other-agent');
    };
    like($@, qr/does not match/, 'sign_csr refuses a CN that is not the expected identity');
}

done_testing;
