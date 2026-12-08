#!/usr/bin/perl
# Two helpers T-033 moved out of bin/ctrl-exec-dispatcher, tested against the
# library: Exec::CertInfo::days_until_expiry (list-agents DAYS LEFT) and
# Exec::Pairing::ca_fingerprint_opts (the CA ca-fingerprint and the pairing-mode
# banner name). t/dispatcher-cli-lib.t checks that the CLI calls them.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use POSIX qw(strftime);

use Exec::CertInfo qw();
use Exec::Pairing  qw();
use Exec::DispatcherConfig qw();

subtest 'days_until_expiry' => sub {
    my $in = sub { strftime('%b %d %H:%M:%S %Y GMT', gmtime(time + $_[0])) };
    is Exec::CertInfo::days_until_expiry($in->(10 * 86400 + 3600)), 10, 'ten days ahead';
    is Exec::CertInfo::days_until_expiry($in->(-3 * 86400 - 3600)), -3, 'expired: negative';
    is Exec::CertInfo::days_until_expiry(undef), undef, 'undef';
    is Exec::CertInfo::days_until_expiry(''), undef, 'empty';
    is Exec::CertInfo::days_until_expiry('not a date'), undef, 'unparseable';
};

subtest 'ca_fingerprint_opts' => sub {
    my $dir = Exec::DispatcherConfig::conf_dir();
    is_deeply { Exec::Pairing::ca_fingerprint_opts({ cert => '/d/dispatcher.crt' }) },
        { ca_dir => $dir, cert => '/d/dispatcher.crt' }, 'default: the RSA CA';
    is_deeply { Exec::Pairing::ca_fingerprint_opts({ cert => '/d/x.crt', cert_algorithm => 'bogus' }) },
        { ca_dir => $dir, cert => '/d/x.crt' }, 'an invalid setting: the RSA CA';
    is_deeply { Exec::Pairing::ca_fingerprint_opts({ cert => '/d/dispatcher.crt', cert_algorithm => 'ml-dsa' }) },
        { ca_dir => $dir, algorithm => 'ml-dsa', cert => '/d/dispatcher-mldsa.crt' },
        'ml-dsa: the ML-DSA CA and certificate';
};

done_testing;
