#!/usr/bin/perl
# T-096: every per-host run result carries addr, the address the dispatcher
# connected to (host part only), and the run store keeps it.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use HTTP::Response;
use JSON qw(decode_json);

use Exec::Engine ();
use Exec::RunStore ();

{
    package MockUA;
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub post { my ($s, @a) = @_; $s->{on_post}->(@a) }
    sub get  { my ($s, @a) = @_; $s->{on_get}->(@a) }
}

sub _resp {
    my ($code, $msg, $body) = @_;
    return HTTP::Response->new($code, $msg, [ 'Content-Type' => 'application/json' ], $body);
}

my $ok_ua = sub {
    MockUA->new(on_post => sub {
        _resp(200, 'OK', '{"script":"s","exit":0,"stdout":"hi\n","stderr":"","reqid":"r1"}');
    });
};

sub run_one {
    my ($entry, %extra) = @_;
    my $r = Exec::Engine::dispatch_all(
        hosts => [$entry], script => 's', config => {}, reqid => 'r1', %extra,
    );
    return $r->[0];
}

no warnings 'redefine';

# lookup_by=ip: name is not resolvable, the target is the registry IP
{
    local *Exec::Engine::_build_ua = $ok_ua;
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' });
    is $r->{host}, 'agent-01',  'ip lookup: host is the registry name';
    is $r->{addr}, '10.0.0.21', 'ip lookup: addr is the connect IP';
}

# the port is not part of addr
{
    local *Exec::Engine::_build_ua = $ok_ua;
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21:7450' });
    is $r->{addr}, '10.0.0.21', 'addr has no port';
}

# lookup_by=hostname: the name itself
{
    local *Exec::Engine::_build_ua = $ok_ua;
    my $r = run_one('d1.example.com');
    is $r->{addr}, 'd1.example.com', 'hostname lookup: addr is the name';
    $r = run_one({ name => 'd1', target => 'd1.example.com:7450' });
    is $r->{addr}, 'd1.example.com', 'hostname lookup with port: addr is the name';
}

# a bracketed IPv6 target gives the bare address
{
    local *Exec::Engine::_build_ua = $ok_ua;
    my $r = run_one({ name => 'agent-v6', target => '[2001:db8::1]:7443' });
    is $r->{addr}, '2001:db8::1', 'IPv6: bare address, no brackets, no port';
}

# error results carry it (transport failure)
{
    local *Exec::Engine::_build_ua = sub {
        MockUA->new(on_post => sub { _resp(500, 'Internal Server Error', '{"error":"boom"}') });
    };
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' });
    ok $r->{exit} != 0 || defined $r->{error}, 'error result: is an error';
    is $r->{addr}, '10.0.0.21', 'error result carries addr';
}

# async accepted, busy, error
{
    local *Exec::Engine::_build_ua = sub {
        MockUA->new(on_post => sub {
            _resp(202, 'Accepted', '{"status":"accepted","reqid":"r1"}');
        });
    };
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' }, async => 1);
    is $r->{status}, 'accepted', 'async: accepted';
    is $r->{addr}, '10.0.0.21', 'async accepted carries addr';
}
{
    local *Exec::Engine::_build_ua = sub {
        MockUA->new(on_post => sub { _resp(409, 'Conflict', '{"status":"busy","error":"running"}') });
    };
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' }, async => 1);
    is $r->{status}, 'busy', 'async: busy';
    is $r->{addr}, '10.0.0.21', 'async busy carries addr';
}
{
    local *Exec::Engine::_build_ua = sub {
        MockUA->new(on_post => sub { _resp(403, 'Forbidden', '{"error":"serial mismatch"}') });
    };
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' }, async => 1);
    is $r->{status}, 'error', 'async: error';
    is $r->{addr}, '10.0.0.21', 'async error carries addr';
}

# the 'no response from child' fallback carries it too
{
    local *Exec::Engine::_dispatch_one = sub { die "child died\n" };
    my $r = run_one({ name => 'agent-01', target => '10.0.0.21' });
    like $r->{error}, qr/no response from child/, 'fallback: no response from child';
    is $r->{addr}, '10.0.0.21', 'fallback result carries addr';
}

# run store: sync record keeps addr, confidential output or not
{
    my $dir = tempdir(CLEANUP => 1);
    Exec::RunStore::record_sync(
        reqid => 'aaaa1111', script => 's', hosts => ['agent-01'], runs_dir => $dir,
        results => [ { host => 'agent-01', addr => '10.0.0.21', exit => 0,
                       stdout => 'secret', output_confidential => JSON::true } ],
    );
    my $rec = Exec::RunStore::load('aaaa1111', $dir);
    is $rec->{results}[0]{addr}, '10.0.0.21', 'store: sync confidential result keeps addr';
    ok !exists $rec->{results}[0]{stdout},      'store: confidential stdout still dropped';
}

# run store: async record keeps addr, and it survives a fetched result
{
    my $dir = tempdir(CLEANUP => 1);
    Exec::RunStore::record_async(
        reqid => 'bbbb2222', script => 's', runs_dir => $dir,
        dispatch_results => [
            { host => 'agent-01', addr => '10.0.0.21', status => 'accepted' },
            { host => 'agent-02', addr => '10.0.0.22', status => 'error', error => 'x' },
        ],
    );
    my $rec = Exec::RunStore::load('bbbb2222', $dir);
    is $rec->{hosts}{'agent-01'}{addr}, '10.0.0.21', 'store: async accepted host keeps addr';
    is $rec->{hosts}{'agent-02'}{addr}, '10.0.0.22', 'store: async error host keeps addr';

    local *Exec::Engine::result_all = sub {
        [ { host => 'agent-01', status => 'done', exit => 0, stdout => "o\n", stderr => '' } ];
    };
    $rec = Exec::RunStore::aggregate(
        reqid => 'bbbb2222', config => {}, runs_dir => $dir,
        resolver => sub { $_[0] },
    );
    is $rec->{hosts}{'agent-01'}{status}, 'done',      'store: host finished';
    is $rec->{hosts}{'agent-01'}{addr},   '10.0.0.21', 'store: addr kept after the result is merged';
    $rec = Exec::RunStore::load('bbbb2222', $dir);
    is $rec->{hosts}{'agent-01'}{addr},   '10.0.0.21', 'store: addr kept on disk after merge';
}

done_testing;
