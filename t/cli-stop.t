#!/usr/bin/perl
# t/cli-stop.t  (T-125)
# `ced stop <reqid>`: what it prints and its exit status. The run store's stop
# is stubbed; each case runs in a child so the mode's exit can be observed.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json);

{
    no warnings 'redefine';
    local *main::main = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}
use Exec::RunStore ();

my $tmp = tempdir(CLEANUP => 1);

sub run_mode {
    my ($opts, $reqid, $out) = @_;
    my $pid = fork() // die;
    if (!$pid) {
        no warnings 'redefine';
        *main::_load_config          = sub { return {} };
        *main::_require_readable_key = sub { };
        *Exec::RunStore::stop        = sub { return $out };
        open STDOUT, '>', "$tmp/out.$$" or die;
        open STDERR, '>', "$tmp/err.$$" or die;
        main::mode_stop($opts, $reqid);
        POSIX::_exit(99);
    }
    waitpid $pid, 0;
    my $slurp = sub { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> };
    return ($? >> 8, $slurp->("$tmp/out.$pid"), $slurp->("$tmp/err.$pid"));
}

my $rec = {
    reqid => 'abc', script => 'long', mode => 'async', complete => JSON::true, pending => [],
    hosts => { h1 => { status => 'done', exit => -1, stopped => JSON::true, error => 'stopped by request',
                       stdout => "partial\n", stderr => '' } },
};

{
    my ($rc, $o) = run_mode({}, 'abc', { record => $rec, stop => { h1 => { status => 'stopped' } } });
    is $rc, 0, 'stopped: exit 0';
    like $o, qr/h1\s+\[stopped\]/, 'the per-host outcome';
    like $o, qr/partial/, 'the output so far';
}
{
    my ($rc, $o) = run_mode({}, 'abc', { record => $rec, stop => {
        h1 => { status => 'finished' }, h2 => { status => 'finished' } } });
    is $rc, 0, 'already finished everywhere: exit 0';
}
{
    my ($rc, $o) = run_mode({}, 'abc', { record => $rec, stop => {
        h1 => { status => 'stopped' },
        h2 => { status => 'unsupported', error => 'this agent does not support stop (upgrade it)' } } });
    is $rc, 1, 'an old agent: exit 1';
    like $o, qr/h2\s+\[unsupported\]\n\s+this agent does not support stop/, 'reported per host';
}
{
    my ($rc, $o) = run_mode({ json => 1 }, 'abc', { record => $rec, stop => {
        h1 => { status => 'stopping' } } });
    is $rc, 1, 'still stopping: exit 1';
    my $d = decode_json($o);
    is $d->{ok}, 0, 'json ok 0';
    is $d->{stop}{h1}{status}, 'stopping', 'json carries the outcome';
    is $d->{hosts}{h1}{exit}, -1, 'and the record';
}
{
    my ($rc, $o, $e) = run_mode({}, 'zzz', undef);
    is $rc, 1, 'unknown reqid: exit 1';
    like $e, qr/No such request: zzz/, 'says so';
}
{
    my ($rc, $o, $e) = run_mode({}, 'abc', { record => { mode => 'sync' }, stop => {}, sync => 1 });
    is $rc, 1, 'a sync run: exit 1';
    like $e, qr/sync run.*deadline/, 'says the deadline covers it';
}
{
    my ($rc, $o, $e) = run_mode({}, undef, undef);
    ok $rc != 0 && $rc != 99, 'no reqid: refused';
    like $e, qr/Usage: ctrl-exec-dispatcher stop <reqid>/, 'with the usage line';
}

# --- T-125: an unreadable key routes through the API socket ------------------
sub run_routed {
    my ($opts, $reqid, $reply) = @_;
    my $pid = fork() // die;
    if (!$pid) {
        no warnings 'redefine';
        *main::_load_config          = sub { return {} };
        *main::_api_socket_route     = sub { '/run/test.sock' };
        *main::_require_readable_key = sub { print STDERR "KEY-CHECKED\n"; exit 7 };
        *Exec::RunStore::stop        = sub { print STDERR "LOCAL-STOP\n"; return };
        *Exec::APIClient::request    = sub {
            my ($sock, $method, $url, $data) = @_;
            print STDERR "REQ $method $url token=$data->{token}\n";
            return $reply;
        };
        open STDOUT, '>', "$tmp/out.$$" or die;
        open STDERR, '>', "$tmp/err.$$" or die;
        $ENV{ENVEXEC_TOKEN} = 'tok1';
        main::mode_stop($opts, $reqid);
        POSIX::_exit(99);
    }
    waitpid $pid, 0;
    my $slurp = sub { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> };
    return ($? >> 8, $slurp->("$tmp/out.$pid"), $slurp->("$tmp/err.$pid"));
}

{
    my ($rc, $o, $e) = run_routed({}, 'abc', { status => 200,
        data => { ok => JSON::true, %$rec, stop => { h1 => { status => 'stopped' } } } });
    is $rc, 0, 'via the API socket: stopped, exit 0';
    like $e, qr{REQ POST /stop/abc token=tok1}, 'POST /stop/<reqid> with the token';
    unlike $e, qr/KEY-CHECKED|LOCAL-STOP/, 'no key check, no local stop';
    like $o, qr/h1\s+\[stopped\]/, 'same output';
    like $o, qr/partial/, 'with the record';
}
{
    my ($rc, $o) = run_routed({ json => 1 }, 'abc', { status => 200,
        data => { ok => JSON::true, %$rec, stop => { h1 => { status => 'unsupported' } } } });
    is $rc, 1, 'via the API socket: unsupported host, exit 1';
    is decode_json($o)->{stop}{h1}{status}, 'unsupported', 'json outcome';
}
{
    my ($rc, undef, $e) = run_routed({}, 'abc', { status => 404, data => { ok => JSON::false, error => 'not found' } });
    is $rc, 1, 'via the API socket: 404 is an unknown request';
    like $e, qr/No such request: abc/, 'same message';
}
{
    my ($rc, undef, $e) = run_routed({}, 'abc', { status => 409, data => { ok => JSON::false, error => 'not an async run' } });
    is $rc, 1, 'via the API socket: 409 is a sync run';
    like $e, qr/sync run.*deadline/, 'same message';
}
{
    my ($rc, undef, $e) = run_routed({}, 'abc', { error => 'cannot connect to /run/test.sock: refused' });
    is $rc, 7, 'a socket that does not answer falls back to the key message';
    like $e, qr/KEY-CHECKED/, 'which is the readable-key check';
}

done_testing;
