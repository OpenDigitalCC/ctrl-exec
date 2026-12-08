#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;

# A leaf certificate's lifetime is exactly `days`: notBefore and notAfter come
# from one reading of the clock. Before 0.14.28 notBefore came from Perl's
# time and notAfter from openssl's own clock (-days), so under load a
# certificate was sometimes a second longer than asked (t/pairing-cert-days.t
# failed now and then). Perl's clock is held two seconds behind the real one
# here, which made the old code wrong every time.
BEGIN { *CORE::GLOBAL::time = sub () { CORE::time() - 2 } }

use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw();
use Exec::CA qw();
use Exec::CertInfo qw();
use Exec::Agent::AgentPairing qw();

my $ca = File::Temp::tempdir(CLEANUP => 1);
Exec::CA::generate_ca(ca_dir => $ca, bits => 3072);
my $csr = Exec::Agent::AgentPairing::generate_key_and_csr(
    hostname => 'agent1.example.net', bits => 3072)->{csr_pem};

for my $days (1, 30, 365) {
    my $pem = Exec::CA::sign_csr(csr_pem => $csr, ca_dir => $ca, days => $days);
    my $f = File::Temp->new(SUFFIX => '.pem');
    print $f $pem;
    close $f;
    my @l = `openssl x509 -in $f -noout -startdate -enddate`;
    my ($s) = $l[0] =~ /notBefore=(.+)/;
    my ($e) = $l[1] =~ /notAfter=(.+)/;
    my $span = Exec::CertInfo::expiry_epoch($e) - Exec::CertInfo::expiry_epoch($s);
    is $span, $days * 86400 + $Exec::CA::BACKDATE_SECONDS,
        "days => $days: notAfter - notBefore is exactly $days days plus the backdate hour";
}

done_testing;
