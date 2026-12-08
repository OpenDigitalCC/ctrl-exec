#!/usr/bin/perl
# t/digest.t
#
# Known-answer tests for Exec::Digest. The pairing code is computed
# INDEPENDENTLY by the agent and the dispatcher and the operator compares the
# two displays, so the algorithm (sha256 of the CSR, first 4 bytes as a uint32
# mod 1,000,000) must never drift. A refactor changing the unpack, modulo or
# substr offset would silently make the two sides disagree; these fixed vectors
# catch that.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";

use Exec::Digest qw();

# sha256("abc")  = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
# sha256("")     = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
subtest 'sha256_hex: known-answer vectors' => sub {
    is Exec::Digest::sha256_hex('abc'),
       'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
       'sha256("abc")';
    is Exec::Digest::sha256_hex(''),
       'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
       'sha256("")';
};

# sha256("abc") first 4 bytes = ba 78 16 bf = 0xba7816bf = 3128432319;
# 3128432319 % 1_000_000 = 432319.
subtest 'pairing_code: known-answer for "abc"' => sub {
    is Exec::Digest::pairing_code('abc'), '432319',
       'pairing code of "abc" is the documented 432319';
};

subtest 'pairing_code: deterministic and always 6 digits' => sub {
    my $a = Exec::Digest::pairing_code('-----BEGIN CERTIFICATE REQUEST-----x');
    my $b = Exec::Digest::pairing_code('-----BEGIN CERTIFICATE REQUEST-----x');
    is $a, $b, 'same input -> same code';
    like $a, qr/^\d{6}$/, 'exactly six digits (zero-padded)';
};

subtest 'pairing_code: distinct CSRs generally differ' => sub {
    isnt Exec::Digest::pairing_code('csr-one'),
         Exec::Digest::pairing_code('csr-two'),
         'different CSRs produce different codes';
};

# v2 binds the code to the dispatcher certificate the agent saw:
# sha256(csr || fingerprint bytes), same truncation as v1.
# sha256("abc" . 32 x 0x00) = 1b23f860... -> 0x1b23f860 % 1_000_000 = 342176
# sha256("abc" . 32 x 0x01) = 8b391049... -> 0x8b391049 % 1_000_000 = 772745
subtest 'pairing_code_v2: known-answer vectors' => sub {
    is Exec::Digest::pairing_code_v2('abc', '00' x 32), '342176',
       'abc with an all-zero fingerprint';
    is Exec::Digest::pairing_code_v2('abc', '01' x 32), '772745',
       'abc with an all-0x01 fingerprint';
    is Exec::Digest::pairing_code_v2('abc', 'AB' x 32),
       Exec::Digest::pairing_code_v2('abc', 'ab' x 32),
       'fingerprint hex is case-insensitive';
    eval { Exec::Digest::pairing_code_v2('abc', 'zz') };
    like $@, qr/fingerprint/, 'a malformed fingerprint dies';
};

done_testing;
