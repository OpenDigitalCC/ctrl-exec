#!/usr/bin/perl
# t/pairing-bind-background.t
#
# T-107 / R-049: a detached 'pairing-mode start' reports "started" only once the
# listener is bound. When the bind fails it dies with the cause on the terminal
# and leaves no pidfile.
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
use POSIX ();
use Time::HiRes qw(sleep);
use FindBin qw($Bin);
use lib "$Bin/../lib";

use Exec::Log qw();

{
    no warnings 'redefine';
    local *main::main = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;

{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { };
}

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

$main::PAIRING_PIDFILE = "$dir/pairing-mode.pid";
my $config = { cert => $cert, key => $key };

sub start ($port) {
    my $out = '';
    open my $fh, '>', \$out or die;
    my $r = do {
        local *STDOUT = $fh;
        eval { main::_pairing_start_background({ port => $port, bind => '127.0.0.1' }, $config, 20); 1 };
    };
    return ($r, $@, $out);
}

sub reachable ($port) {
    return IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Timeout => 3) ? 1 : 0;
}

# A held port.
my $holder = IO::Socket::INET->new(Listen => 5, LocalAddr => '127.0.0.1',
    LocalPort => 0, ReuseAddr => 1) or plan skip_all => "no loopback listener: $!";
my $busy = $holder->sockport;

subtest 'held port: no "started", the cause on the terminal, no pidfile' => sub {
    my ($ok, $err, $out) = start($busy);
    ok !$ok, 'dies (non-zero exit from the CLI)';
    like $err, qr/Cannot start pairing server on 127\.0\.0\.1:$busy: Address already in use/,
        'names the system error, address and port';
    like $err, qr/ss -ltnp/, 'with the hint';
    unlike $out, qr/started in the background/, 'does not say started';
    ok !-e $main::PAIRING_PIDFILE, 'no pidfile left';
};

subtest 'free port: started, listening, then stopped' => sub {
    my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0)
        or die;
    my $free = $probe->sockport;
    close $probe;

    my ($ok, $err, $out) = start($free);
    ok $ok, 'returns' or diag $err;
    like $out, qr/Pairing mode started in the background on 127\.0\.0\.1 port $free \(PID (\d+)\)/,
        'says started';
    my ($pid) = $out =~ /PID (\d+)/;
    ok -e $main::PAIRING_PIDFILE, 'pidfile written';
    ok reachable($free), 'listener is up';

    if ($pid) {
        kill 'TERM', $pid;
        for (1 .. 100) { last if waitpid($pid, POSIX::WNOHANG()) == $pid; sleep 0.1 }
    }
    ok !($pid && kill 0, $pid), q(stopped);
    ok !-e $main::PAIRING_PIDFILE, q(pidfile removed);
};

done_testing;
