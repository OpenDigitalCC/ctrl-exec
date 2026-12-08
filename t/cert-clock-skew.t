#!/usr/bin/perl
# T-150: a renewed certificate must not be refused (or recorded as renewed) when
# the agent's clock is behind the dispatcher's.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::CA                  qw();
use Exec::CertInfo            qw();
use Exec::Engine              qw();
use Exec::Log                 qw();
use Exec::Registry            qw();
use Exec::Agent::AgentPairing qw();

plan skip_all => 'openssl not available' unless system('openssl version >/dev/null 2>&1') == 0;

my $TMP  = tempdir(CLEANUP => 1);
my $CONF = "$TMP/conf"; mkdir $CONF;
sub spit { open my $fh, '>', $_[0] or die "open $_[0]: $!"; print $fh $_[1]; close $fh }
sub dates {
    my ($pem) = @_;
    spit("$TMP/c.pem", $pem);
    my $out = `openssl x509 -in $TMP/c.pem -noout -startdate -enddate`;
    my ($s) = $out =~ /notBefore=(.*)/; my ($e) = $out =~ /notAfter=(.*)/;
    return (Exec::CertInfo::expiry_epoch($s), Exec::CertInfo::expiry_epoch($e));
}

Exec::CA::generate_ca(ca_dir => $CONF, days => 30, bits => 2048);
my $a = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent-host', bits => 3072);
spit("$CONF/agent.key", $a->{key_pem});

subtest 'issued leaf certificates start an hour in the past' => sub {
    my $before = time;
    my $pem = Exec::CA::sign_csr(csr_pem => $a->{csr_pem}, ca_dir => $CONF, days => 3);
    my $after = time;
    my ($nb, $na) = dates($pem);
    cmp_ok $nb, '<=', $before - 3590, 'agent cert notBefore is at least 3590 s before issuance';
    cmp_ok $nb, '>=', $after - 3700,  '... and not much earlier';
    cmp_ok abs($na - ($before + 3 * 86400)), '<=', 10, 'notAfter is issuance + days';

    Exec::CA::generate_dispatcher_cert(ca_dir => $CONF, days => 2, bits => 2048,
        cert => "$CONF/d.crt", key => "$CONF/d.key");
    open my $fh, '<', "$CONF/d.crt" or die; local $/; my $d = <$fh>; close $fh;
    ($nb, $na) = dates($d);
    cmp_ok $nb, '<=', $before - 3590, 'dispatcher cert notBefore is at least 3590 s before issuance';
    cmp_ok abs($na - ($before + 2 * 86400)), '<=', 10, 'dispatcher cert notAfter is issuance + days';
};

subtest 'validate_cert names openssl\'s reason for a not-yet-valid cert' => sub {
    # A CA-signed cert whose notBefore is in the future, made with openssl ca.
    my $d = "$TMP/future"; mkdir $d;
    spit("$d/index.txt", '');
    spit("$d/serial", "0A0B0C\n");
    spit("$d/o.cnf", "[ca]\ndefault_ca=C\n[C]\ndatabase=$d/index.txt\nserial=$d/serial\n"
        . "new_certs_dir=$d\ndefault_md=sha256\nunique_subject=no\npolicy=p\n[p]\ncommonName=optional\n");
    spit("$d/csr", $a->{csr_pem});
    my @t = gmtime(time + 7200);
    my $start = sprintf('%02d%02d%02d%02d%02d%02dZ', $t[5] % 100, $t[4] + 1, @t[3,2,1,0]);
    my $cmd = join ' ', map { "'$_'" } 'openssl', 'ca', '-batch', '-notext', '-preserveDN',
        '-config', "$d/o.cnf", '-in', "$d/csr", '-cert', "$CONF/ca.crt",
        '-keyfile', "$CONF/ca.key", '-out', "$d/future.crt", '-startdate', $start, '-days', 2;
    is system("$cmd >/dev/null 2>&1"), 0, 'built a cert that starts in two hours' or return;
    open my $fh, '<', "$d/future.crt" or die; local $/; my $pem = <$fh>; close $fh;
    my ($ok, $reason) = Exec::Agent::AgentPairing::validate_cert(
        cert_pem => $pem, ca_path => "$CONF/ca.crt", key_path => "$CONF/agent.key");
    ok !$ok, 'refused';
    like $reason, qr/does not verify against the agent CA: .*not yet valid/i,
        'the reason carries openssl\'s "not yet valid"';
    unlike $reason, qr/\n/, 'on one line';
};

subtest 'a certificate the agent refuses is a failed renewal, not a recorded expiry' => sub {
    my $refusal = 'renewed cert does not verify against the agent CA: certificate is not yet valid';
    my %agent_reply = (status => 'error', error => $refusal);
    my (@expiry_calls, @logs);

    no warnings qw(redefine once);
    local *Exec::Engine::_build_ua = sub {
        return bless {}, 'T150::UA';
    };
    local *T150::UA::post = sub {
        my ($self, $url) = @_;
        my $body = $url =~ /renew-complete/ ? \%agent_reply : { status => 'ok', csr => 'CSR' };
        return bless { json => JSON::encode_json($body) }, 'T150::Resp';
    };
    local *T150::Resp::is_success  = sub { 1 };
    local *T150::Resp::status_line = sub { '200 OK' };
    local *T150::Resp::content     = sub { $_[0]{json} };
    local *Exec::CA::sign_csr      = sub { "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n" };
    local *Exec::CA::read_ca_cert  = sub { 'CA' };
    local *Exec::Engine::_extract_expiry = sub { 'Dec  7 12:00:00 2026 GMT' };
    local *Exec::Registry::update_cert_state = sub { my %a = @_; push @expiry_calls, \%a if defined $a{staged} };
    local *Exec::Log::log_action   = sub { push @logs, { level => $_[0], %{ $_[1] } } };
    local *Exec::Engine::_fan_out = sub {
        return [ { name => 'cxa1', target => 'cxa1:7443',
                   result => { status => 'ok', staged => 0,
                               expiry => 'Dec  6 12:00:00 2026 GMT' } } ];
    };
    local *Exec::Engine::_renewal_due = sub { 1 };
    require JSON;

    my $r = Exec::Engine::ping_all(hosts => ['cxa1'], config => { cert_days => 1 }, renew => 1);
    like $r->[0]{renew_error}, qr/^agent refused the renewed certificate: .*not yet valid/,
        'the result carries the agent\'s reason (maintain counts it in RENEW_FAILED)';
    ok !$r->[0]{renewed}, '... and is not marked renewed';
    is scalar(@expiry_calls), 0, 'no expiry is recorded for the agent';
    ok !(grep { ($_->{ACTION} // '') eq 'renew-complete' } @logs), 'no renew-complete line is logged';
    my ($fail) = grep { ($_->{ACTION} // '') eq 'renew' && defined $_->{ERROR} } @logs;
    ok $fail && $fail->{level} eq 'ERR' && $fail->{ERROR} =~ /not yet valid/,
        'the refusal is logged as a failed renewal with the agent\'s reason';

    # A successful reply still records the expiry.
    %agent_reply = (status => 'ok', staged => JSON::true());
    @expiry_calls = (); @logs = ();
    $r = Exec::Engine::ping_all(hosts => ['cxa1'], config => { cert_days => 1 }, renew => 1);
    is $r->[0]{renewed}, 1, 'an accepted renewal is marked renewed';
    is scalar(@expiry_calls), 1, '... and the expiry is recorded';
};

done_testing;
