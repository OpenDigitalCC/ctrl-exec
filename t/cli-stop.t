#!/usr/bin/perl
# t/cli-stop.t  (T-125)
# `ced stop <reqid>`: what it prints and its exit status. The run store's stop
# is stubbed; each case runs in a child so the mode's exit can be observed.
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

done_testing;
