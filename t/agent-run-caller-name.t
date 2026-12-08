#!/usr/bin/perl
# t/agent-run-caller-name.t  (T-101, R-038)
#
# The run body's caller_name at the agent, direct mode (no executor): a valid
# name reaches the script as ENVEXEC_CALLER_NAME in every input mode, sync and
# async, and the agent's ACTION=run / run-async line as CALLER. Without the
# field, or with an invalid one (dropped and logged), the variable is absent,
# never set empty. The agent's own auth hook never sees the name, nor does the
# script's stdin context. An ENVEXEC_CALLER_NAME in the agent's own
# environment never reaches the script.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use IO::Socket::UNIX qw();
use JSON::PP ();

use Exec::Agent::Config qw();
use Exec::Agent::Server qw();
use Exec::Log           qw();

my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}
my $JSON = JSON::PP->new->canonical;

my $dir = tempdir(CLEANUP => 1);
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $dir;
umask 022;
mkdir "$dir/s" or die;
mkdir "$dir/tmp" or die;
sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }
sub slurp { my ($p) = @_; open my $fh, '<', $p or return undef; local $/; my $c = <$fh>; return $c }

for my $n (qw(ctx rawone flds)) {
    write_file("$dir/s/$n.sh", <<"SH", 0755);
#!/bin/sh
{ echo "--ENV--"; env; echo "--STDIN--"; cat; } > "$dir/seen.$n" 2>&1
SH
}
write_file("$dir/scripts.conf", <<"CONF");
ctx    = $dir/s/ctx.sh
rawone = $dir/s/rawone.sh input=raw
flds   = $dir/s/flds.sh   input=fields
CONF
my ($allowlist, $skipped);
{
    local $SIG{__WARN__} = sub {};
    ($allowlist, $skipped) = Exec::Agent::Config::load_allowlist_full("$dir/scripts.conf", ["$dir/s"]);
}

# The agent's own auth hook records what it saw.
write_file("$dir/hook.sh", <<"SH", 0755);
#!/bin/sh
{ env; echo "--STDIN--"; cat; } > "$dir/hook.seen"
exit 0
SH

my %config = (script_dirs => ["$dir/s"], input_dir => "$dir/tmp", auth_hook => "$dir/hook.sh");

sub post {
    my ($payload, %cfg) = @_;
    my $body = $JSON->encode($payload);
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    print $client "POST /run HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    $client->shutdown(1);
    Exec::Agent::Server::handle_connection(
        $server, '10.0.0.5', $allowlist, { %config, %cfg }, {},
        { deadbeef => 'disp-1' }, 'deadbeef', {}, '9.9.9', $skipped,
    );
    $server->close;
    local $/;
    my $resp = <$client> // '';
    $client->close;
    $resp =~ s/\A.*?\r\n\r\n//s;
    return JSON::PP::decode_json($resp);
}
sub run {
    my ($script, %o) = @_;
    unlink "$dir/seen.$script", "$dir/hook.seen";
    @logs = ();
    return post({ script => $script, args => [], reqid => 'r1', username => 'u', token => 't', %o });
}
sub env_of { my ($n) = @_; my $s = slurp("$dir/seen.$n") // ''; $s =~ /--ENV--\n(.*?)--STDIN--\n(.*)\z/s; return ($1 // '', $2 // '') }
sub run_line { my ($action) = @_; my ($l) = grep { $_->{ACTION} eq ($action // 'run') } @logs; return $l }

local $ENV{ENVEXEC_CALLER_NAME} = 'from-agent-env';

subtest 'a valid name reaches the script, in every input mode' => sub {
    for my $case ([ ctx => undef ], [ rawone => { only => 'v' } ], [ flds => { key => 'v' } ]) {
        my ($s, $input) = @$case;
        my $r = run($s, caller_name => 'alice@example.com', (defined $input ? (input => $input) : ()));
        is $r->{exit}, 0, "$s: ran" or diag explain $r;
        my ($env, $stdin) = env_of($s);
        like $env, qr/^ENVEXEC_CALLER_NAME=alice\@example\.com$/m, "$s: ENVEXEC_CALLER_NAME";
        unlike $stdin, qr/alice/, "$s: not in the stdin context";
        is run_line()->{CALLER}, 'alice@example.com', "$s: CALLER on the run line";
    }
};

subtest 'the agent hook does not see it' => sub {
    run('ctx', caller_name => 'alice');
    unlike slurp("$dir/hook.seen") // '', qr/alice/, 'not in the hook env or stdin';
};

subtest 'no field: the variable is absent, not empty' => sub {
    my $r = run('ctx');
    is $r->{exit}, 0, 'ran';
    my ($env) = env_of('ctx');
    unlike $env, qr/^ENVEXEC_CALLER_NAME=/m, 'absent (and the agent\'s own value is not passed on)';
    ok !exists run_line()->{CALLER}, 'no CALLER on the run line';
};

subtest 'an invalid name sent straight to the agent is dropped and logged' => sub {
    for my $bad ('', 'a b', 'x' x 65, "alice\n", 'a;id', ['alice'], { n => 'alice' }) {
        my $r = run('ctx', caller_name => $bad);
        is $r->{exit}, 0, 'the run still proceeds';
        my ($env) = env_of('ctx');
        unlike $env, qr/^ENVEXEC_CALLER_NAME=/m, 'variable absent';
        my ($w) = grep { $_->{ACTION} eq 'caller-name' } @logs;
        ok $w && $w->{level} eq 'WARNING' && $w->{REASON} eq 'invalid name', 'WARNING logged';
        ok !exists run_line()->{CALLER}, 'no CALLER on the run line';
    }
};

subtest 'async: the detached job gets it too' => sub {
    my $runs = "$dir/runs";
    unlink "$dir/seen.ctx";
    @logs = ();
    my $r = post({ script => 'ctx', args => [], reqid => 'aabbccdd22', caller_name => 'bob',
                   async => JSON::PP::true }, async_runs_dir => $runs);
    is $r->{status}, 'accepted', 'accepted';
    is run_line('run-async')->{CALLER}, 'bob', 'CALLER on the run-async line';
    my $rec;
    for (1 .. 100) {
        $rec = slurp("$runs/disp-1/aabbccdd22.json");
        last if defined $rec && $rec =~ /"done"/;
        select undef, undef, undef, 0.1;
    }
    ok defined $rec && $rec =~ /"done"/, 'job finished';
    my ($env) = env_of('ctx');
    like $env, qr/^ENVEXEC_CALLER_NAME=bob$/m, 'the async script saw it';
};

done_testing;
