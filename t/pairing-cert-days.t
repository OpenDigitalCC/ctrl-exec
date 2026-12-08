#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";

use File::Temp qw();
use JSON qw();
use Exec::CA qw();
use Exec::CertInfo qw();
use Exec::Pairing qw();
use Exec::Agent::AgentPairing qw();

# T-099: cert_days governs the certificate issued at pairing, the dispatcher's
# own certificate and renewal alike, with one default (365) and a fallback to
# it for a value that is not a positive integer.

my $csr = Exec::Agent::AgentPairing::generate_key_and_csr(
    hostname => 'agent-02.example.com')->{csr_pem};

sub rig {
    my %r = map { $_ => File::Temp::tempdir(CLEANUP => 1) } qw(ca pair reg);
    Exec::CA::generate_ca(ca_dir => $r{ca});
    Exec::CA::generate_dispatcher_cert(
        ca_dir => $r{ca}, cert => "$r{ca}/dispatcher.crt", key => "$r{ca}/dispatcher.key");
    open my $fh, '>', "$r{pair}/abc123.json" or die $!;
    print $fh JSON::encode_json({ id => 'abc123', hostname => 'agent-02.example.com',
        ip => '10.0.0.9', source_ip => '10.0.0.9', csr => $csr,
        nonce => 'n', received => '2026-11-09T00:00:00Z', name_resolves => 1 });
    close $fh;
    return \%r;
}

# Days of validity of a PEM certificate, from its own notBefore/notAfter. A
# certificate starts one hour before issuance (T-150), so that hour is not
# part of the lifetime.
sub validity_days {
    my ($pem) = @_;
    my $f = File::Temp->new(SUFFIX => '.pem');
    print $f $pem;
    close $f;
    my @l = `openssl x509 -in $f -noout -startdate -enddate`;
    my ($s) = $l[0] =~ /notBefore=(.+)/;
    my ($e) = $l[1] =~ /notAfter=(.+)/;
    return (Exec::CertInfo::expiry_epoch($e) - Exec::CertInfo::expiry_epoch($s) - $Exec::CA::BACKDATE_SECONDS) / 86400;
}

sub paired_days {
    my (%extra) = @_;
    my $r = rig();
    open my $save, '>&', \*STDOUT;
    my $out = '';
    close STDOUT; open STDOUT, '>', \$out or die;
    eval {
        Exec::Pairing::approve_request(reqid => 'abc123', ca_dir => $r->{ca},
            pairing_dir => $r->{pair}, registry_dir => $r->{reg},
            dispatcher_cert => "$r->{ca}/dispatcher.crt", dispatcher_id => 'd1',
            log_fn => sub {}, %extra);
    };
    my $err = $@;
    close STDOUT; open STDOUT, '>&', $save;
    die $err if $err;
    my $resp = JSON::decode_json(do { local (@ARGV, $/) = "$r->{pair}/abc123.approved"; <> });
    return validity_days($resp->{cert});
}

subtest 'cert_days() resolves the one setting' => sub {
    is Exec::CA::cert_days({}), 365, 'unset: 365';
    is Exec::CA::cert_days(undef), 365, 'no config: 365';
    is Exec::CA::cert_days({ cert_days => 90 }), 90, 'configured';
    is Exec::CA::cert_days({ cert_days => '45' }), 45, 'string number';
    for my $bad (qw(abc 0 -5 1.5), '') {
        is Exec::CA::cert_days({ cert_days => $bad }), 365, "'$bad' falls back to 365";
    }
};

subtest 'pairing honours cert_days' => sub {
    is paired_days(cert_days => 90), 90, 'cert_days 90 -> 90-day certificate';
};

subtest 'pairing default is 365' => sub {
    is paired_days(), 365, 'unset -> 365';
    is paired_days(cert_days => 'bogus'), 365, 'invalid -> 365';
};

subtest 'dispatcher cert default is 365' => sub {
    my $ca = File::Temp::tempdir(CLEANUP => 1);
    Exec::CA::generate_ca(ca_dir => $ca);
    Exec::CA::generate_dispatcher_cert(ca_dir => $ca,
        cert => "$ca/d.crt", key => "$ca/d.key");
    my $pem = do { local (@ARGV, $/) = "$ca/d.crt"; <> };
    is validity_days($pem), 365, 'default';
};

done_testing;
