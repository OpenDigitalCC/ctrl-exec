#!/usr/bin/perl
# t/run-stop-dispatcher.t  (T-125)
#
# The dispatcher side of stopping an async run by reqid:
# - Engine::stop_all sends POST /stop/<reqid> to each host and reports
#   stopped / stopping / finished / unknown; an agent without the endpoint (a
#   404 that is not the agent's own 'unknown') is 'unsupported', per host;
# - RunStore::stop contacts only the hosts still pending, then updates the
#   stored record (a stopped host: done, exit -1, stopped, error);
# - POST /stop/<reqid> on the API: the auth hook gets action 'stop' with the
#   reqid and submitter; a denial is a 404 and nothing is stopped; an unknown
#   reqid is a 404; a sync run is a 409.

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
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use HTTP::Response;
use IO::Socket::UNIX qw();
use JSON::PP qw(encode_json decode_json);
use POSIX ();

use Exec::API      qw();
use Exec::Engine   qw();
use Exec::Lock     qw();
use Exec::Log      qw();
use Exec::Registry qw();
use Exec::RunStore qw();

my $tmp  = tempdir(CLEANUP => 1);
my $runs = "$tmp/runs";
mkdir $runs;

sub slurp ($p) { open my $fh, '<', $p or return ''; local $/; scalar <$fh> // '' }
sub spew ($p, $c) { open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; $p }

{
    package MockUA;
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub post { my ($s, @a) = @_; $s->{on_post}->(@a) }
}
sub _resp ($code, $msg, $body) {
    HTTP::Response->new($code, $msg, [ 'Content-Type' => 'application/json' ], $body);
}

{
    no warnings 'redefine';
    *Exec::Log::log_action = sub ($level, $fields) { };
}

# --- Engine::stop_all: per-host outcomes -------------------------------------
subtest 'Engine::stop_all' => sub {
    no warnings 'redefine';
    my %agent = (
        'a-stopped'  => sub { _resp(200, 'OK', '{"stop":"stopped","status":"done","exit":-1,"stopped":true}') },
        'a-stopping' => sub { _resp(200, 'OK', '{"stop":"stopping","status":"running"}') },
        'a-finished' => sub { _resp(200, 'OK', '{"stop":"finished","status":"done","exit":0}') },
        'a-unknown'  => sub { _resp(404, 'Not Found', '{"status":"unknown","reqid":"r1"}') },
        'a-old'      => sub { _resp(404, 'Not Found', '{"error":"not found"}') },
        'a-down'     => sub { _resp(500, "Can't connect to a-down:7443 (Connection refused)", '') },
    );
    my @posted;
    local *Exec::Engine::_build_ua = sub ($config, $name = undef, @where) {
        MockUA->new(on_post => sub { my ($url) = @_; push @posted, $url; $agent{$name}->() });
    };
    my $r = Exec::Engine::stop_all(
        hosts => [ map { { name => $_, target => $_ } } sort keys %agent ],
        config => {}, reqid => 'r1',
    );
    my %by = map { $_->{host} => $_ } @$r;
    is $by{'a-stopped'}{status},  'stopped',     'stopped';
    is $by{'a-stopping'}{status}, 'stopping',    'stopping';
    is $by{'a-finished'}{status}, 'finished',    'already finished';
    is $by{'a-unknown'}{status},  'unknown',     'the agent does not know the reqid';
    is $by{'a-old'}{status},      'unsupported', 'an agent without /stop is unsupported';
    like $by{'a-old'}{error}, qr/does not support stop/, 'and says so';
    is $by{'a-down'}{status},     'error',       'transport failure is an error for that host only';
};

# --- RunStore::stop ------------------------------------------------------------
subtest 'RunStore::stop' => sub {
    no warnings 'redefine';
    Exec::RunStore::record_async(
        reqid => 'aa01', script => 'long', runs_dir => $runs,
        dispatch_results => [
            { host => 'h-run',  status => 'accepted' },
            { host => 'h-done', status => 'accepted' },
            { host => 'h-busy', status => 'busy', error => 'script already running' },
            { host => 'h-old',  status => 'accepted' },
        ],
    );
    # h-done finishes before the stop is asked for.
    my $rec = Exec::RunStore::load('aa01', $runs);
    $rec->{hosts}{'h-done'} = { status => 'done', exit => 0, stdout => 'ok', stderr => '' };
    spew("$runs/aa01.json", encode_json($rec));

    my @asked;
    local *Exec::Engine::stop_all = sub (%o) {
        @asked = map { $_->{name} } @{ $o{hosts} };
        return [ map { { host => $_->{name}, status => $_->{name} eq 'h-old' ? 'unsupported' : 'stopped',
                         ($_->{name} eq 'h-old' ? (error => 'this agent does not support stop (upgrade it)') : ()) } }
                 @{ $o{hosts} } ];
    };
    local *Exec::Engine::result_all = sub (%o) {
        return [ map { $_->{name} eq 'h-run'
            ? { host => 'h-run', status => 'done', exit => -1, stdout => 'partial', stderr => '',
                stopped => JSON::PP::true, error => 'stopped by request' }
            : { host => $_->{name}, status => 'running' } } @{ $o{hosts} } ];
    };

    my $out = Exec::RunStore::stop(reqid => 'aa01', config => {}, runs_dir => $runs, resolver => sub { $_[0] });
    is_deeply [ sort @asked ], [qw(h-old h-run)], 'only the hosts still pending are contacted';
    is $out->{stop}{'h-run'}{status},  'stopped',     'h-run stopped';
    is $out->{stop}{'h-done'}{status}, 'finished',    'h-done: already finished, not contacted';
    is $out->{stop}{'h-busy'}{status}, 'not-running', 'h-busy: nothing to stop';
    is $out->{stop}{'h-old'}{status},  'unsupported', 'h-old: unsupported, reported per host';
    my $h = $out->{record}{hosts}{'h-run'};
    is $h->{status}, 'done', 'the stored record: done';
    is $h->{exit}, -1, 'exit -1';
    ok $h->{stopped}, 'stopped marker kept';
    is $h->{error}, 'stopped by request', 'reason kept';
    is $h->{stdout}, 'partial', 'output so far kept';
    is $out->{record}{hosts}{'h-old'}{status}, 'running', 'the unsupported host stays pending';
    my $stored = Exec::RunStore::load('aa01', $runs);
    ok $stored->{hosts}{'h-run'}{stopped}, 'and it is on disk';

    ok !defined Exec::RunStore::stop(reqid => 'ffff', config => {}, runs_dir => $runs), 'unknown reqid: undef';
    Exec::RunStore::record_sync(reqid => 'bb02', script => 's', hosts => ['h1'], results => [], runs_dir => $runs);
    my $sync = Exec::RunStore::stop(reqid => 'bb02', config => {}, runs_dir => $runs);
    ok $sync->{sync}, 'a sync run: marked sync, nothing stopped';
};

# --- API: POST /stop/<reqid> ---------------------------------------------------
subtest 'API POST /stop' => sub {
    no warnings 'redefine';
    local *Exec::Lock::check_available = sub { return { ok => 1 } };
    my $ld = \&Exec::RunStore::load;
    local *Exec::RunStore::load = sub ($reqid, $dir = undef) { $ld->($reqid, $dir // $runs) };
    my @stopped_reqids;
    local *Exec::RunStore::stop = sub (%o) {
        push @stopped_reqids, $o{reqid};
        return { record => { reqid => $o{reqid}, mode => 'async', complete => JSON::PP::true,
                             hosts => { h1 => { status => 'done', exit => -1, stopped => JSON::PP::true } },
                             submitter => { username => 'alice' } },
                 stop => { h1 => { status => 'stopped' } } };
    };

    Exec::RunStore::record_async(
        reqid => 'cc03', script => 'long', runs_dir => $runs,
        dispatch_results => [ { host => 'h1', status => 'accepted' } ],
        submitter => { username => 'alice', source_ip => '10.0.0.1' },
    );
    Exec::RunStore::record_sync(reqid => 'dd04', script => 's', hosts => ['h1'], results => [],
                                runs_dir => $runs, submitter => { username => 'alice' });

    # The hook allows only the token that equals the recorded submitter, and
    # records what it was asked.
    my $hook = spew("$tmp/hook.sh", <<"SH");
#!/bin/sh
echo "\$ENVEXEC_ACTION \$ENVEXEC_REQID \$ENVEXEC_SUBMITTER" >> "$tmp/hook.log"
case "\$ENVEXEC_ACTION" in
  api) exit 0 ;;
esac
[ "\$ENVEXEC_TOKEN" = "\$ENVEXEC_SUBMITTER" ] && exit 0
exit 1
SH
    chmod 0755, $hook;
    my $config = { auth_hook => $hook, api_auth_default => 'deny' };

    my $drive = sub ($request) {
        my ($client, $server) = IO::Socket::UNIX->socketpair(
            IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
        my $pid = fork() // die "fork: $!";
        if (!$pid) {
            $server->close;
            print $client $request;
            $client->shutdown(1);
            local $/;
            my $resp = <$client> // '';
            spew("$tmp/resp.$$", $resp);
            POSIX::_exit(0);
        }
        Exec::API::_handle_connection($server, '10.0.0.9', $config, undef);
        $server->close;
        $client->close;
        waitpid $pid, 0;
        my $resp = slurp("$tmp/resp.$pid");
        unlink "$tmp/resp.$pid";
        my ($head) = $resp =~ m{^HTTP/\S+ (\d+)};
        my (undef, $b) = split /\r\n\r\n/, $resp, 2;
        return ($head, eval { decode_json($b // '{}') } // {});
    };
    my $post = sub ($reqid, $token) {
        my %h = defined $token ? (Authorization => "Bearer $token") : ();
        return $drive->("POST /stop/$reqid HTTP/1.0\r\n"
            . join('', map { "$_: $h{$_}\r\n" } keys %h) . "Content-Length: 0\r\n\r\n");
    };

    my ($code, $d) = $post->('cc03', 'mallory');
    is $code, 404, 'a caller the hook does not accept: 404';
    is_deeply \@stopped_reqids, [], 'and nothing was stopped';
    unlike encode_json($d), qr/h1|alice/, 'nothing of the run disclosed';

    ($code, $d) = $post->('cc03', 'alice');
    is $code, 200, 'the submitter: 200';
    ok $d->{ok}, 'ok';
    is_deeply \@stopped_reqids, ['cc03'], 'the run was stopped';
    is $d->{stop}{h1}{status}, 'stopped', 'per-host outcome returned';
    ok $d->{hosts}{h1}{stopped}, 'the record after the stop';
    ok !exists $d->{submitter}, 'the submitter is not echoed';
    like slurp("$tmp/hook.log"), qr/^stop cc03 alice$/m, "the hook was asked with action 'stop', the reqid and the submitter";

    ($code) = $post->('eeee05', 'alice');
    is $code, 404, 'unknown reqid: 404';

    # ced over the socket sends its token in the body, not a header.
    @stopped_reqids = ();
    ($code) = $drive->("POST /stop/cc03 HTTP/1.0\r\nContent-Length: 17\r\n\r\n{\"token\":\"alice\"}");
    is $code, 200, 'the token in the body is honoured';
    ($code) = $drive->("POST /stop/cc03 HTTP/1.0\r\nContent-Length: 18\r\n\r\n{\"token\":\"mallor\"}");
    is $code, 404, 'a wrong body token: 404';
    is_deeply \@stopped_reqids, ['cc03'], 'only the right token stopped it';

    @stopped_reqids = ();
    ($code, $d) = $post->('dd04', 'alice');
    is $code, 409, 'a sync run: 409';
    like $d->{detail} // '', qr/deadline/, 'says the deadline covers it';
    is_deeply \@stopped_reqids, [], 'nothing stopped';

    ($code) = $drive->("GET /stop/cc03 HTTP/1.0\r\n\r\n");
    is $code, 404, 'GET is not a route';
};

done_testing;
