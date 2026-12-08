#!/usr/bin/perl
# t/engine-run-deadline.t  (T-124)
#
# The dispatcher's side of the run deadline:
# - run_deadline_for: nothing is sent unless run_deadline = on or the caller
#   gave a timeout; the deadline is the wait for the agent less the grace and
#   the margin; a caller's timeout shortens it, never lengthens it; async only
#   with a timeout; bad config values are read as the defaults;
# - dispatch_all puts deadline and deadline_grace in the /run body only then;
# - _fan_out with a watched caller connection: when the caller goes away the
#   running workers are stopped and the hosts not started are reported.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(encode_json decode_json);
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use Time::HiRes qw();
use HTTP::Response ();

use Exec::Engine qw();
use Exec::Log qw();

{ no warnings 'redefine'; *Exec::Log::log_action = sub { push @main::LOG, $_[1]{ACTION} }; }
our @LOG;

my $D = \&Exec::Engine::run_deadline_for;

subtest 'run_deadline_for' => sub {
    my %c = (read_timeout => 60);
    is_deeply [ $D->({ %c }, undef, undef, 0) ], [], 'off by default: nothing sent';
    is_deeply [ $D->({ %c, run_deadline => 'off' }, undef, undef, 0) ], [], 'off: nothing sent';
    is_deeply [ $D->({ %c, run_deadline => 'on' }, undef, undef, 0) ],
        [ deadline => 53, deadline_grace => 5 ], 'on: read_timeout - grace - 2';
    is_deeply [ $D->({ %c, run_deadline => 'ON' }, undef, undef, 0) ],
        [ deadline => 53, deadline_grace => 5 ], 'value is case-insensitive';
    is_deeply [ $D->({ %c }, undef, 10, 0) ],
        [ deadline => 10, deadline_grace => 5 ], 'a caller timeout opts in, and shortens';
    is_deeply [ $D->({ %c, run_deadline => 'on' }, undef, 600, 0) ],
        [ deadline => 53, deadline_grace => 5 ], 'a caller timeout never lengthens';
    is_deeply [ $D->({ %c, run_deadline => 'on', run_deadline_grace => 0 }, undef, undef, 0) ],
        [ deadline => 58, deadline_grace => 0 ], 'grace 0';
    is_deeply [ $D->({ %c, run_deadline => 'on', run_deadline_grace => 30 }, undef, undef, 0) ],
        [ deadline => 28, deadline_grace => 30 ], 'grace 30';
    is_deeply [ $D->({ read_timeout => 3, run_deadline => 'on' }, undef, undef, 0) ],
        [ deadline => 1, deadline_grace => 5 ], 'at least 1';
    is_deeply [ $D->({ %c }, undef, undef, 1) ], [], 'async without a timeout: nothing sent';
    is_deeply [ $D->({ %c, run_deadline => 'on' }, undef, undef, 1) ], [],
        'async: run_deadline alone sends nothing';
    is_deeply [ $D->({ %c }, undef, 600, 1) ],
        [ deadline => 600, deadline_grace => 5 ], 'async with a timeout: the timeout';

    @LOG = ();
    is_deeply [ $D->({ %c, run_deadline => 'yes' }, undef, undef, 0) ], [], 'invalid run_deadline: off';
    ok((grep { $_ eq 'run-deadline-invalid' } @LOG), 'invalid run_deadline is logged');
    @LOG = ();
    is_deeply [ $D->({ %c, run_deadline => 'on', run_deadline_grace => 301 }, undef, undef, 0) ],
        [ deadline => 53, deadline_grace => 5 ], 'grace over 300: the default';
    is_deeply [ $D->({ %c, run_deadline => 'on', run_deadline_grace => 'x' }, undef, undef, 0) ],
        [ deadline => 53, deadline_grace => 5 ], 'grace not a number: the default';
    ok((grep { $_ eq 'run-deadline-grace-invalid' } @LOG), 'invalid grace is logged');

    ok !Exec::Engine::valid_run_timeout($_), "timeout '$_' refused" for (0, -1, 'x', '1.5', '');
    ok Exec::Engine::valid_run_timeout($_), "timeout '$_' accepted" for (1, 30, '600');
};

# The /run body as each worker would send it: a fake user agent echoes it.
{
    package FakeUA;
    sub new { bless {}, shift }
    sub timeout { 60 }
    sub post {
        my ($self, $url, %h) = @_;
        my $r = HTTP::Response->new(200);
        $r->content(JSON::encode_json({ exit => 0, stdout => '', stderr => '', sent => $h{Content} }));
        return $r;
    }
}
{ no warnings 'redefine'; *Exec::Engine::_build_ua = sub { FakeUA->new }; }

sub body_sent {
    my (%o) = @_;
    my $res = Exec::Engine::dispatch_all(hosts => ['agent-01'], script => 'deploy', %o);
    return decode_json($res->[0]{sent} // '{}');
}

subtest 'the /run body' => sub {
    my $b = body_sent(config => { read_timeout => 60 });
    ok !exists $b->{deadline} && !exists $b->{deadline_grace}, 'off: no deadline fields (as before)';
    $b = body_sent(config => { read_timeout => 60, run_deadline => 'on', run_deadline_grace => 7 });
    is $b->{deadline}, 51, 'on: deadline';
    is $b->{deadline_grace}, 7, 'on: deadline_grace';
    $b = body_sent(config => { read_timeout => 60 }, timeout => 20);
    is $b->{deadline}, 20, 'caller timeout: deadline';
    $b = body_sent(config => { read_timeout => 60 }, timeout => 20, async => 1);
    is $b->{deadline}, 20, 'async with a timeout: deadline';
    ok !eval { body_sent(config => {}, timeout => 0); 1 }, 'an invalid timeout is refused';
};

subtest '_fan_out: a caller that goes away stops the workers' => sub {
    socketpair(my $mine, my $theirs, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!";
    close $theirs;                              # the caller has gone already
    my @entries = map { [ "agent-0$_", "agent-0$_" ] } 1 .. 3;
    my $t0 = Time::HiRes::time();
    my $out = Exec::Engine::_fan_out(\@entries, 1, sub { sleep 30; return { exit => 0 } }, $mine);
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 10, "returned soon (${took}s), not after the workers' 30s";
    is scalar(@$out), 3, 'every host reported';
    is scalar(grep { !defined $_->{result} } @$out), 3, 'none has a result';
    is scalar(grep { ($_->{failure} // '') eq 'the caller disconnected' } @$out), 2,
        'the hosts not started: the caller disconnected';

    my $plain = Exec::Engine::_fan_out([ [ 'a', 'a' ] ], 1, sub { return { exit => 0 } });
    is $plain->[0]{result}{exit}, 0, 'no watch: unchanged';
};

done_testing;
