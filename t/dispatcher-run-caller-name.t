#!/usr/bin/perl
# t/dispatcher-run-caller-name.t  (T-101, R-038)
#
# `ced run` on the direct path hands Exec::Engine::dispatch_all the caller the
# auth hook named (sync and --async), and nothing the person running ced
# controls can set it: not --username, an argument, an input field or an
# ENVEXEC_CALLER_NAME in ced's own environment. The real Exec::Auth::check
# runs a real hook; registry, lock, run store and dispatch are stubbed. Each
# run is a forked child (mode_run exits).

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
use File::Temp qw(tempdir);
use JSON::PP ();

{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub { warn @_ unless $_[0] =~ /^Subroutine main redefined/ };
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}

my $tmp  = tempdir(CLEANUP => 1);
my $seen = "$tmp/seen";
my $runs = "$tmp/runs";
my $HOOK;

sub spew { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }
sub slurp { open my $fh, '<', $_[0] or return ''; local $/; my $c = <$fh>; $c // '' }

{
    no warnings qw(redefine once);
    *Exec::Log::log_action = sub {};
    *main::_load_config = sub { return { auth_hook => $HOOK } };
    *Exec::Lock::check_available = sub { return { ok => 1 } };
    *Exec::Registry::resolve_dispatch = sub { return { ok => 1, hosts => [ @{ $_[0] } ] } };
    *Exec::Engine::dispatch_all = sub (%o) {
        open my $fh, '>>', $seen or die;
        print {$fh} JSON::PP::encode_json({ exists => exists $o{caller_name} ? 1 : 0,
                                            caller_name => $o{caller_name}, async => $o{async} }), "\n";
        return $o{async}
            ? [ { host => 'agent-01', status => 'accepted', reqid => $o{reqid}, rtt => '1ms' } ]
            : [ { host => 'agent-01', exit => 0, rtt => '1ms', reqid => 'r1', stdout => "ok\n", stderr => '' } ];
    };
    my $rs = \&Exec::RunStore::record_sync;
    my $ra = \&Exec::RunStore::record_async;
    *Exec::RunStore::record_sync  = sub { $rs->(@_, runs_dir => $runs) };
    *Exec::RunStore::record_async = sub { $ra->(@_, runs_dir => $runs) };
}

sub hook ($name, $body) {
    my $p = "$tmp/$name.sh";
    spew($p, "#!/bin/sh\ncat >/dev/null\n$body\nexit 0\n");
    chmod 0755, $p;
    return $p;
}

sub run_ced ($opts, @args) {
    unlink $seen;
    my $pid = fork() // die;
    if (!$pid) {
        open STDIN,  '<', '/dev/null'   or die;
        open STDOUT, '>', "$tmp/out"    or die;
        open STDERR, '>', "$tmp/err"    or die;
        $ENV{ENVEXEC_CALLER_NAME} = 'mallory';
        eval { main::mode_run($opts, @args) };
        print STDERR $@ if $@;
        exit 1 if $@;
        exit 0;
    }
    waitpid $pid, 0;
    my ($d) = map { JSON::PP::decode_json($_) } grep { length } split /\n/, slurp($seen);
    return ($d, $? >> 8);
}

spew("$tmp/in.json", JSON::PP::encode_json({ caller_name => 'mallory' }));
my %hostile = (username => 'mallory', input_json => "$tmp/in.json");
my @args = ('agent-01', 's1', '--', 'caller=mallory', 'caller_name=mallory');

$HOOK = hook('alice', 'echo caller=alice');
my ($d, $rc) = run_ced({ %hostile }, @args);
is $rc, 0, 'sync: exit 0' or diag slurp("$tmp/err");
is $d->{caller_name}, 'alice', "sync: dispatch_all gets the hook's name";

($d, $rc) = run_ced({ username => 'mallory', async => 1 }, @args);
is $rc, 0, 'async: exit 0' or diag slurp("$tmp/err");
ok $d->{async}, 'async dispatch';
is $d->{caller_name}, 'alice', "async: dispatch_all gets the hook's name";

$HOOK = hook('silent', 'true');
($d, $rc) = run_ced({ %hostile }, @args);
is $rc, 0, 'silent hook: exit 0';
is $d->{exists}, 0, 'silent hook: no caller_name, whatever ced was given';
($d) = run_ced({ username => 'mallory', async => 1 }, @args);
is $d->{exists}, 0, 'silent hook, async: no caller_name';

done_testing;
