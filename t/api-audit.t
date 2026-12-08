#!/usr/bin/perl
# t/api-audit.t  (T-123)
#
# POST/GET /audit on the API: the auth hook is asked with action 'audit' (its
# own name, so a hook can keep the privilege map from callers it lets
# discover), a denial is a 403, and an allowed call returns per-host results
# and the fleet summary. No hosts: every registered agent. The fan-out to
# agents is stubbed; a real hook script runs.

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
use Exec::Engine   qw();
use Exec::Log      qw();
use Exec::Registry qw();

my $tmp = tempdir(CLEANUP => 1);
sub slurp ($p) { open my $fh, '<', $p or return ''; local $/; scalar <$fh> // '' }
sub spew ($p, $c) { open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; $p }

my @asked;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub ($level, $fields) { };
    *Exec::Registry::list_hostnames   = sub (%o) { return ['agent-01', 'agent-02'] };
    *Exec::Registry::resolve_dispatch = sub ($h, %o) { return { ok => 1, hosts => [@$h] } };
    *Exec::Engine::audit_all = sub (%o) {
        @asked = @{ $o{hosts} };
        return [
            { host => 'agent-01', status => 'ok', executor => JSON::PP::true,
              scripts => [ { name => 's', decision => 'allow', user => 'root', caps => [] } ] },
            { host => 'agent-02', status => 'unsupported', error => 'no /audit' },
        ];
    };
}

# The hook records the actions it was asked about; it denies audit for 'bob'.
my $hook = spew("$tmp/hook.sh", <<"SH");
#!/bin/sh
echo "\$ENVEXEC_ACTION" >> "$tmp/actions"
[ "\$ENVEXEC_ACTION" = audit ] && [ "\$ENVEXEC_USERNAME" = bob ] && exit 3
exit 0
SH
chmod 0755, $hook;
my $config = { auth_hook => $hook };

sub drive ($request) {
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    my $pid = fork() // die "fork: $!";
    if (!$pid) {
        $server->close;
        print $client $request;
        $client->shutdown(1);
        local $/;
        spew("$tmp/resp.$$", <$client> // '');
        POSIX::_exit(0);
    }
    Exec::API::_handle_connection($server, 'unix:/run/test.sock', $config, $<);
    $server->close;
    $client->close;
    waitpid $pid, 0;
    my $resp = slurp("$tmp/resp.$pid");
    my ($code) = $resp =~ m{\AHTTP/\S+ (\d+)};
    my (undef, $b) = split /\r\n\r\n/, $resp, 2;
    return ($code, decode_json($b // '{}'));
}
sub post ($req) {
    my $body = encode_json($req);
    return drive("POST /audit HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body");
}

subtest 'allowed: results and summary; the hook saw action audit' => sub {
    unlink "$tmp/actions";
    my ($code, $r) = post({ hosts => ['agent-01'], username => 'alice' });
    is $code, 200, 'HTTP 200';
    is_deeply \@asked, ['agent-01'], 'the named host only';
    is scalar @{ $r->{results} }, 2, 'results carried';
    is $r->{summary}{ok}, 1, 'summary: audited';
    is_deeply $r->{summary}{unsupported}, ['agent-02'], 'summary: unsupported';
    is scalar @{ $r->{summary}{root} }, 1, 'summary: root entry';
    like slurp("$tmp/actions"), qr/^audit$/m, 'hook asked about action audit';
};

subtest 'no hosts: every registered agent (GET)' => sub {
    my ($code) = drive("GET /audit HTTP/1.0\r\n\r\n");
    is $code, 200, 'HTTP 200';
    is_deeply \@asked, ['agent-01', 'agent-02'], 'the registry';
};

subtest 'the hook can refuse the audit' => sub {
    @asked = ();
    my ($code, $r) = post({ hosts => ['agent-01'], username => 'bob' });
    is $code, 403, 'HTTP 403';
    is_deeply \@asked, [], 'no agent asked';
};

done_testing;
