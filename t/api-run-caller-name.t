#!/usr/bin/perl
# t/api-run-caller-name.t  (T-101, R-038)
#
# POST /run carries the caller the auth hook named to every agent as the run
# body's own 'caller_name' field, and nothing a client sends can set it: not a
# body field, a header, an argument, an input field or the username. The real
# Exec::Auth::check runs a real hook; the lock, registry, run store and agent
# UA are stubbed so the test sees each agent body exactly as sent.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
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
    sub post {
        my ($s, $url, %h) = @_;
        my $n = "$url"; $n =~ s/\W+/_/g;
        open my $fh, '>', "$sent_dir/$n.$$" or die $!;
        print $fh $h{Content};
        close $fh;
        my $async = $h{Content} =~ /"async"\s*:\s*true/;
        return HTTP::Response->new($async ? 202 : 200, 'OK',
            [ 'Content-Type' => 'application/json' ],
            $async ? '{"status":"accepted","reqid":"r1"}'
                   : '{"exit":0,"stdout":"done","stderr":"","reqid":"r1"}');
    }
}
require HTTP::Response;

{
    no warnings 'redefine';
    *Exec::Log::log_action = sub ($level, $fields) {};
    *Exec::Lock::check_available = sub { return { ok => 1 } };
    *Exec::Registry::resolve_dispatch = sub { return { ok => 1, hosts => ['agent-01', 'agent-02'] } };
    *Exec::Engine::_build_ua   = sub { MockUA->new };
    my $rs = \&Exec::RunStore::record_sync;
    my $ra = \&Exec::RunStore::record_async;
    *Exec::RunStore::record_sync  = sub (%o) { $rs->(%o, runs_dir => $runs_dir) };
    *Exec::RunStore::record_async = sub (%o) { $ra->(%o, runs_dir => $runs_dir) };
}

sub slurp { open my $fh, '<', $_[0] or die "$_[0]: $!"; local $/; <$fh> }
sub hook {
    my ($name, $body) = @_;
    my $p = "$tmp/$name.sh";
    open my $fh, '>', $p or die $!;
    print $fh "#!/bin/sh\ncat >/dev/null\n$body\nexit 0\n";
    close $fh;
    chmod 0755, $p;
    return $p;
}

sub drive ($request, $config) {
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    my $pid = fork() // die "fork: $!";
    if (!$pid) {
        $server->close;
        print $client $request;
        $client->shutdown(1);
        local $/;
        my $resp = <$client> // '';
        open my $out, '>', "$tmp/resp.$$" or die $!;
        print $out $resp;
        close $out;
        POSIX::_exit(0);
    }
    Exec::API::_handle_connection($server, '127.0.0.1', $config);
    $server->close;
    $client->close;
    waitpid $pid, 0;
    my $resp = slurp("$tmp/resp.$pid");
    unlink "$tmp/resp.$pid";
    return $resp;
}

# POST /run with extra headers; returns (response, [agent bodies]).
sub post_run ($req, $config, @headers) {
    unlink glob "$sent_dir/*";
    my $body = encode_json($req);
    my $resp = drive("POST /run HTTP/1.0\r\n" . join('', map { "$_\r\n" } @headers)
                     . "Content-Length: " . length($body) . "\r\n\r\n$body", $config);
    return ($resp, [ map { decode_json(slurp($_)) } glob "$sent_dir/*" ]);
}

# Every place a client could try to put a name of its own.
my %hostile = (
    hosts       => ['agent-01', 'agent-02'],
    script      => 's1',
    args        => ['caller=mallory', 'caller_name=mallory', '--caller-name=mallory'],
    input       => { caller_name => 'mallory', caller => 'mallory' },
    username    => 'mallory',
    caller_name => 'mallory',
    caller      => 'mallory',
    ENVEXEC_CALLER_NAME => 'mallory',
);
my @hostile_headers = ('Caller-Name: mallory', 'X-Caller-Name: mallory',
                       'X-ENVEXEC-CALLER-NAME: mallory', 'Caller: mallory');

subtest 'the hook names alice: every agent body says alice, whatever the client sent' => sub {
    my $cfg = { auth_hook => hook('alice', 'echo caller=alice') };
    my ($resp, $bodies) = post_run(\%hostile, $cfg, @hostile_headers);
    like $resp, qr{^HTTP/1\.0 200 }, 'HTTP 200';
    is scalar @$bodies, 2, 'two agent bodies';
    for my $b (@$bodies) {
        is $b->{caller_name}, 'alice', 'caller_name is the hook\'s';
        is_deeply $b->{args}, $hostile{args}, 'args unchanged (and carry no authority)';
        is_deeply $b->{input}, $hostile{input}, 'input unchanged';
        ok !exists $b->{caller} && !exists $b->{ENVEXEC_CALLER_NAME}, 'no other client key forwarded';
    }
};

subtest 'async runs carry it too' => sub {
    my $cfg = { auth_hook => hook('alice2', 'echo caller=alice') };
    my ($resp, $bodies) = post_run({ %hostile, async => JSON::PP::true }, $cfg, @hostile_headers);
    like $resp, qr{^HTTP/1\.0 202 }, 'HTTP 202';
    ok scalar @$bodies, 'agent bodies sent';
    for my $b (@$bodies) {
        ok $b->{async}, 'async';
        is $b->{caller_name}, 'alice', 'caller_name';
    }
};

subtest 'the hook names nobody: no caller_name, whatever the client sent' => sub {
    for my $case ([ 'silent hook',   'true' ],
                  [ 'invalid name',  'echo "caller=mal lory"' ],
                  [ 'two names',     'echo caller=alice; echo caller=bob' ],
                  [ 'hook echoes the request', 'echo user=mallory' ]) {
        my ($what, $body) = @$case;
        my $cfg = { auth_hook => hook("none$what" =~ s/\W//gr, $body) };
        my ($resp, $bodies) = post_run(\%hostile, $cfg, @hostile_headers);
        like $resp, qr{^HTTP/1\.0 200 }, "$what: 200";
        ok @$bodies && !grep({ exists $_->{caller_name} } @$bodies), "$what: no caller_name in any body";
    }
};

subtest 'no hook at all (api_auth_default allow): no caller_name' => sub {
    my ($resp, $bodies) = post_run(\%hostile, { api_auth_default => 'allow' }, @hostile_headers);
    like $resp, qr{^HTTP/1\.0 200 }, 'HTTP 200';
    ok @$bodies && !grep({ exists $_->{caller_name} } @$bodies), 'absent';
};

subtest 'the caller name is not echoed to the client or stored with the run' => sub {
    unlink glob "$runs_dir/*";
    my $cfg = { auth_hook => hook('alice3', 'echo caller=alice') };
    my ($resp) = post_run({ hosts => ['agent-01'], script => 's1' }, $cfg);
    unlike $resp, qr/alice/, 'not in the response';
    unlike join('', map { slurp($_) } glob "$runs_dir/*.json"), qr/alice/, 'not in the run store';
};

done_testing;
