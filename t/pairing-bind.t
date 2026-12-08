#!/usr/bin/perl
# t/pairing-bind.t
#
# T-107: pairing-mode names a bind failure (system error, address and port,
# a hint) and takes a bind address and port (--bind/--port, pairing_bind /
# pairing_port).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use FindBin qw($Bin);
use lib "$Bin/../lib";

use Exec::Pairing qw();

{
    no warnings 'redefine';
    local *main::main = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}

# --- _pairing_endpoint: flag > config > default ----------------------------

subtest '_pairing_endpoint: precedence and validation' => sub {
    is_deeply [main::_pairing_endpoint({}, {})], [undef, 7444],
        'default: wildcard, 7444';
    is_deeply [main::_pairing_endpoint({}, { pairing_bind => '10.0.0.2', pairing_port => 7500 })],
        ['10.0.0.2', 7500], 'config keys used';
    is_deeply [main::_pairing_endpoint({ bind => '127.0.0.1', port => 7600 },
                                       { pairing_bind => '10.0.0.2', pairing_port => 7500 })],
        ['127.0.0.1', 7600], 'flags override config';
    eval { main::_pairing_endpoint({ port => 70000 }, {}) };
    like $@, qr/--port must be a port number/, 'port out of range refused';
    eval { main::_pairing_endpoint({}, { pairing_port => 'x' }) };
    like $@, qr/pairing_port must be a port number/, 'config port named as the config key';
    eval { main::_pairing_endpoint({ bind => 'bad host' }, {}) };
    like $@, qr/--bind must be an address/, 'bad address refused';
};

# --- the agent command carries the bind address and port -------------------

my $fpr = 'ab' x 32;
like Exec::Pairing::agent_pairing_command($fpr, 7444, 'ced.example.com'),
    qr/--dispatcher ced\.example\.com --dispatcher-fingerprint/, 'default port omitted';
like Exec::Pairing::agent_pairing_command($fpr, 7500, '10.0.0.2'),
    qr/--dispatcher 10\.0\.0\.2 --port 7500 /, 'address and port named';

# --- run_pairing_mode: bind failure and --bind -----------------------------

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;

my $dir  = tempdir(CLEANUP => 1);
my $cert = "$dir/d.crt";
my $key  = "$dir/d.key";
open my $save, '>&', \*STDERR or die;
open STDERR, '>', '/dev/null';
my $made = system('openssl', 'req', '-x509', '-newkey', 'rsa:2048',
    '-keyout', $key, '-out', $cert, '-days', '1', '-nodes',
    '-subj', '/CN=test-dispatcher') == 0;
open STDERR, '>&', $save;
plan skip_all => 'openssl cert generation failed' unless $made;

sub run_pairing (%o) {
    my $out = "$dir/out";
    my $r;
    {
        local *STDOUT;
        open STDOUT, '>', $out or die "redirect: $!";
        $r = eval {
            Exec::Pairing::run_pairing_mode(
                cert => $cert, key => $key, pairing_dir => "$dir/pairing",
                timeout => 1, log_fn => sub { }, %o);
        };
    }
    open my $fh, '<', $out or die;
    local $/;
    return ($r, $@, scalar <$fh>);
}

# Another listener holds the port.
my $holder = IO::Socket::INET->new(Listen => 5, LocalAddr => '127.0.0.1',
    LocalPort => 0, ReuseAddr => 1) or plan skip_all => "no loopback listener: $!";
my $busy = $holder->sockport;

subtest 'bind failure names the system error, address, port and a hint' => sub {
    my (undef, $err) = run_pairing(port => $busy, bind => '127.0.0.1');
    like $err, qr/Cannot start pairing server on 127\.0\.0\.1:$busy: Address already in use/,
        'system error, address and port';
    like $err, qr/ss -ltnp/, 'hint: how to find the holder';
    like $err, qr/--bind|--port/, 'hint: the way out';
    unlike $err, qr/configuration failed/, 'not the bare SSL error';
};

subtest 'wildcard failure says so' => sub {
    my (undef, $err) = run_pairing(port => $busy);
    like $err, qr/Cannot start pairing server on \*:$busy: Address already in use/,
        'wildcard named';
};

subtest '--bind: listens on that address only, banner names it' => sub {
    my ($r, $err, $out) = run_pairing(port => 0, bind => '127.0.0.1');
    is $r, 'timeout', 'served and stopped at the deadline' or diag $err;
    like $out, qr/Pairing mode active on 127\.0\.0\.1 port \d+/, 'banner names the address';
};

done_testing;
