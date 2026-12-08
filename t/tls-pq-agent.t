#!/usr/bin/perl
# t/tls-pq-agent.t
#
# T-153: real TLS on loopback between ctrl-exec and ctrl-exec (a real agent from
# bin/ctrl-exec-agent, AgentRig), and against `openssl s_client` peers.
#
#   flag off: ctrl-exec <-> ctrl-exec negotiates X25519MLKEM768, and both ends
#             report it; a classical-only (X25519) openssl peer still connects
#   flag on:  the classical-only peer and a TLS 1.2 peer are refused; a
#             post-quantum peer connects
#   flag on, no ML-KEM in the agent's OpenSSL (simulated): the agent refuses to
#             start and says why
#   dispatcher client: ping reports the group (result, log, ced ping column)
#
# The connection tests skip when this host's OpenSSL has no ML-KEM.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use File::Temp qw(tempdir);
use JSON qw(decode_json);

require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();

use Exec::TLS    qw();
use Exec::Engine qw();
use Exec::Log    qw();
{ no warnings 'redefine'; *Exec::Log::log_action = sub { 1 }; }

my $pq_host = Exec::TLS::pq_supported();
my $s_client_ok = system('openssl s_client -help 2>&1 | grep -q -- -groups') == 0;
plan skip_all => 'openssl s_client has no -groups' unless $s_client_ok;

my $tmp = tempdir(CLEANUP => 1);
my $seq = 0;
open my $rq, '>', "$tmp/req" or die;
print $rq "POST /ping HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}";
close $rq;

# An openssl s_client peer: its output, and whether the request got a 200.
sub s_client {
    my ($rig, @args) = @_;
    my $d = $rig->{dir};
    my $out = "$tmp/out." . ++$seq;
    system("timeout 15 openssl s_client -connect 127.0.0.1:$rig->{port} -cert $d/trusted.crt"
         . " -key $d/trusted.key -CAfile $d/ca.crt -quiet @args < $tmp/req > $out 2>&1");
    open my $fh, '<', $out or die; local $/; my $t = <$fh>;
    return $t;
}

sub rig_with ($conf, %o) {
    my $rig = AgentRig->new(extra_conf => $conf);
    $rig->{preload} = $o{preload} if $o{preload};
    return $rig;
}

# --- flag off ---
SKIP: {
    skip 'this host\'s OpenSSL has no ML-KEM', 8 unless $pq_host;
    my $rig = rig_with('');
    ok $rig->start, 'agent starts (tls_require_pq unset)' or BAIL_OUT('agent did not start');

    my $d = $rig->{dir};
    my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $rig->{port},
        SSL_cert_file => "$d/trusted.crt", SSL_key_file => "$d/trusted.key",
        SSL_ca_file => "$d/ca.crt", SSL_verify_mode => 0, Timeout => 10, Exec::TLS::hardening());
    ok $c, 'ctrl-exec client connects to the ctrl-exec agent';
    is Exec::TLS::negotiated($c)->{group}, 'X25519MLKEM768', '(a) the client reports X25519MLKEM768';
    ok Exec::TLS::negotiated($c)->{pq}, '... as post-quantum';
    print $c "POST /ping HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}";
    my $resp = do { local $/; <$c> }; close $c;
    like $resp, qr/\AHTTP\/\S+ 200/, 'the ping is answered';
    my $line = $rig->wait_log(qr/ACTION=ping .*KEX=X25519MLKEM768/, 5);
    ok $line, '(a) the agent log line of the ping carries KEX=X25519MLKEM768' or diag $rig->log_text;

    my $out = s_client($rig, '-groups X25519 -tls1_3');
    like $out, qr/\AHTTP\/\S+ 200|"status"\s*:\s*"ok"/, '(b) a classical-only (X25519) peer still connects, flag off';
    ok $rig->wait_log(qr/ACTION=ping .*KEX=X25519\b(?!MLKEM)/, 5), '... and the agent log says KEX=X25519';
    $rig->stop;
}

# --- flag on ---
SKIP: {
    skip 'this host\'s OpenSSL has no ML-KEM', 8 unless $pq_host;
    my $rig = rig_with("tls_require_pq = yes\n");
    ok $rig->start, 'agent starts with tls_require_pq = yes' or BAIL_OUT('agent did not start');
    my $d = $rig->{dir};

    my $out = s_client($rig, '-groups X25519 -tls1_3');
    unlike $out, qr/"status"\s*:\s*"ok"|HTTP\/\S+ 200/, '(c) flag on: the classical-only peer is refused';
    ok $rig->wait_log(qr/ACTION=tls-failure/, 5), '... the agent logs a tls-failure';

    $out = s_client($rig, '-tls1_2');
    unlike $out, qr/"status"\s*:\s*"ok"|HTTP\/\S+ 200/, '(c) flag on: a TLS 1.2 peer is refused';

    $out = s_client($rig, '-groups X25519MLKEM768 -tls1_3');
    like $out, qr/"status"\s*:\s*"ok"|HTTP\/\S+ 200/, '(c) flag on: a post-quantum peer connects';
    ok $rig->wait_log(qr/ACTION=ping .*KEX=X25519MLKEM768/, 5), '... KEX=X25519MLKEM768 in the agent log';

    # The agent's own client: tls_require_pq on this side too (a dispatcher with
    # the flag on offers only post-quantum groups, TLS 1.3).
    Exec::TLS::require_pq(1);
    my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $rig->{port},
        SSL_cert_file => "$d/trusted.crt", SSL_key_file => "$d/trusted.key",
        SSL_ca_file => "$d/ca.crt", SSL_verify_mode => 0, Timeout => 10, Exec::TLS::hardening());
    ok $c, 'a ctrl-exec client with the flag on connects';
    is $c && $c->get_sslversion, 'TLSv1_3', '... on TLS 1.3';
    close $c if $c;
    Exec::TLS::require_pq(0);
    $rig->stop;
}

# --- flag on, no ML-KEM: the agent refuses to start ---
{
    my $rig = rig_with("tls_require_pq = yes\n", preload => ['-MNoMlkem']);
    ok !$rig->start, '(d) flag on, no ML-KEM: the agent does not start';
    my $log = $rig->log_text;
    like $log, qr/tls_require_pq/, '... the error names the setting' or diag $log;
    like $log, qr/OpenSSL \d/,     '... and the OpenSSL version';
    like $log, qr/3\.5/,           '... and the baseline';
    $rig->stop;
}
{
    my $rig = rig_with("tls_require_pq = no\n", preload => ['-MNoMlkem']);
    ok $rig->start, 'flag off, no ML-KEM: the agent starts on the classical list';
    my $d = $rig->{dir};
    my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $rig->{port},
        SSL_cert_file => "$d/trusted.crt", SSL_key_file => "$d/trusted.key",
        SSL_ca_file => "$d/ca.crt", SSL_verify_mode => 0, Timeout => 10);
    ok $c, '... and a client connects';
    close $c if $c;
    $rig->stop;
}

# --- a malformed value is an error, not 'off' ---
{
    my $rig = rig_with("tls_require_pq = maybe\n");
    ok !$rig->start, 'tls_require_pq = maybe: the agent does not start';
    like $rig->log_text, qr/tls_require_pq must be yes or no, not 'maybe'/, '... and says why';
    $rig->stop;
}

# --- the dispatcher's side: ping result, log, ced ping column ---
SKIP: {
    skip 'this host\'s OpenSSL has no ML-KEM', 7 unless $pq_host;
    {
        no warnings qw(redefine once);
        local *main::main = sub {};
        local $SIG{__WARN__} = sub {};
        do "$Bin/../bin/ctrl-exec-dispatcher";
    }
    my $rig = rig_with('');
    ok $rig->start, 'agent starts';
    my $d = $rig->{dir};
    my $cfg = { cert => "$d/trusted.crt", key => "$d/trusted.key", ca => "$d/ca.crt" };
    my $r = Exec::Engine::_ping_one(host => '127.0.0.1', port => $rig->{port}, config => $cfg, reqid => 'abc');
    is $r->{status}, 'ok', 'a real ping from the dispatcher client';
    is $r->{kex}, 'X25519MLKEM768', 'the ping result carries kex';
    ok $r->{kex_pq}, '... and kex_pq';
    like decode_json(JSON::encode_json($r))->{kex}, qr/MLKEM/, 'additive in JSON';

    open my $o, '>', "$tmp/ping.out" or die;
    { local *STDOUT = $o; main::_format_ping_results([ { host => 'a', %$r }, { host => 'b', status => 'error' } ]); }
    close $o;
    open my $i, '<', "$tmp/ping.out" or die; my $text = do { local $/; <$i> };
    like $text, qr/KEX\s*$/m, 'ced ping has a KEX column';
    like $text, qr/X25519MLKEM768 \(pq\)/, '... showing "X25519MLKEM768 (pq)"';
    like $text, qr/^b .* unknown\s*$/m, '... and unknown where no connection was made';
    $rig->stop;
}

done_testing;
