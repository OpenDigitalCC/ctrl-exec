#!/usr/bin/perl
# t/api-run-deadline.t  (T-124)
#
# POST /run and the run deadline:
# - 'timeout' must be a positive whole number (400 otherwise);
# - a timeout reaches each agent as the body's deadline; without one, and with
#   run_deadline off, nothing is sent (as before);
# - with a deadline in force, a client that goes away while the run is in
#   progress stops the fan-out workers: the handler returns at once instead of
#   waiting for the agents. With run_deadline off it waits, as before.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use IO::Socket::UNIX qw();
use File::Temp qw(tempdir);
use JSON::PP qw(encode_json decode_json);
use POSIX ();
use Time::HiRes qw();

use Exec::API      qw();
use Exec::Auth     qw();
use Exec::Engine   qw();
use Exec::Lock     qw();
use Exec::Log      qw();
use Exec::Registry qw();
use Exec::RunStore qw();

my $tmp      = tempdir(CLEANUP => 1);
my $runs_dir = "$tmp/runs";
my $sent_dir = "$tmp/sent";
mkdir $sent_dir;

{
    package MockUA;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub timeout { 60 }
    sub post {
        my ($s, $url, %h) = @_;
        my $n = "$url"; $n =~ s/\W+/_/g;
        open my $fh, '>', "$sent_dir/$n.$$" or die $!;
        print $fh $h{Content};
        close $fh;
        sleep 6 if $h{Content} =~ /"script"\s*:\s*"slow"/;
        return HTTP::Response->new(200, 'OK', [ 'Content-Type' => 'application/json' ],
            '{"exit":0,"stdout":"done","stderr":"","reqid":"r1"}');
    }
}
require HTTP::Response;

{
    no warnings 'redefine';
    *Exec::Log::log_action = sub ($level, $fields) { };
    *Exec::Auth::check = sub (%o) { return { ok => 1, reason => 'stub' } };
    *Exec::Lock::check_available = sub { return { ok => 1 } };
    *Exec::Registry::resolve_dispatch = sub { return { ok => 1, hosts => ['h1', 'h2'] } };
    *Exec::Engine::_build_ua   = sub { MockUA->new };
    my $rs = \&Exec::RunStore::record_sync;
    *Exec::RunStore::record_sync = sub (%o) { $rs->(%o, runs_dir => $runs_dir) };
}

sub slurp { open my $fh, '<', $_[0] or die "$_[0]: $!"; local $/; <$fh> }

# Post $req; the client waits for the reply, or with $leave closes after
# $leave seconds without reading it. Returns (reply, seconds the handler took).
sub post_run ($req, $config, $leave = undef) {
    unlink glob "$sent_dir/*";
    my $body = encode_json($req);
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    my $pid = fork() // die "fork: $!";
    if (!$pid) {
        $server->close;
        print $client "POST /run HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
        if (defined $leave) { Time::HiRes::sleep($leave); POSIX::_exit(0) }
        local $/;
        my $resp = <$client> // '';
        open my $out, '>', "$tmp/resp.$$" or die $!;
        print $out $resp;
        close $out;
        POSIX::_exit(0);
    }
    $client->close;
    my $t0 = Time::HiRes::time();
    {
        local $SIG{PIPE} = 'IGNORE';
        Exec::API::_handle_connection($server, '127.0.0.1', $config);
    }
    my $took = Time::HiRes::time() - $t0;
    $server->close;
    waitpid $pid, 0;
    my $resp = -e "$tmp/resp.$pid" ? slurp("$tmp/resp.$pid") : '';
    unlink "$tmp/resp.$pid";
    return ($resp, $took);
}

my %base = (hosts => ['h1', 'h2'], script => 's1');

for my $bad ('x', 0, -5, '1.5') {
    my ($resp) = post_run({ %base, timeout => $bad }, {});
    like $resp, qr{^HTTP/1\.0 400 }, "timeout '$bad': 400";
    like $resp, qr/timeout must be a positive whole number/, "timeout '$bad': says why";
}

{
    my ($resp) = post_run({ %base }, {});
    like $resp, qr{^HTTP/1\.0 200 }, 'no timeout: ok';
    my @sent = glob "$sent_dir/*";
    is scalar(@sent), 2, 'both agents sent a body';
    ok !exists decode_json(slurp($_))->{deadline}, 'no timeout, run_deadline off: no deadline sent'
        for @sent;

    ($resp) = post_run({ %base, timeout => 20 }, { read_timeout => 60 });
    like $resp, qr{^HTTP/1\.0 200 }, 'timeout 20: ok';
    is decode_json(slurp($_))->{deadline}, 20, 'timeout 20: deadline 20 sent' for glob "$sent_dir/*";
}

{
    my (undef, $took) = post_run({ %base, script => 'slow' }, { run_deadline => 'on' }, 0.5);
    cmp_ok $took, '<', 4, "run_deadline on: a client that left stops the run (handler took ${took}s)";
    (undef, $took) = post_run({ %base, script => 'slow', timeout => 30 }, {}, 0.5);
    cmp_ok $took, '<', 4, "timeout given: same (${took}s)";
    (undef, $took) = post_run({ %base, script => 'slow' }, {}, 0.5);
    cmp_ok $took, '>=', 5, "run_deadline off: the run is waited for, as before (${took}s)";
}

done_testing;
