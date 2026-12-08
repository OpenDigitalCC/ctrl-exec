#!/usr/bin/perl
# Exec::Maintain::run (T-033), the maintain pass the CLI prints: tested against
# the library directly. The dispatcher's own path through it (mode_maintain) is
# t/dispatcher-maintain.t; t/dispatcher-cli-lib.t checks that the CLI calls this
# function and keeps no copy of it.
#
# Real: Exec::Maintain::run, Exec::Registry (a temp registry). Mocked: the
# network edge (Exec::Engine::ping_all), the rotation phases and the run-store
# purge (each returns a set value or dies), Exec::Log::log_action (recorded).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::Maintain qw();
use Exec::Registry qw();

my $TMP = tempdir(CLEANUP => 1);
mkdir "$TMP/agents";
for my $n (qw(m1 m2)) {
    open my $fh, '>', "$TMP/agents/$n.json" or die;
    print $fh qq({"hostname":"$n","ip":"10.0.0.1"});
    close $fh;
}

my (@log, $ping, %die_in, @resolved);
{
    no warnings qw(redefine once);
    my $real_list = \&Exec::Registry::list_agents;
    *Exec::Registry::list_agents = sub { $real_list->(@_, registry_dir => "$TMP/agents") };
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
    *Exec::Engine::ping_all = sub { my %a = @_; die "ping boom\n" if $die_in{ping}; $ping->(%a) };
    *Exec::Engine::mldsa_blockers   = sub { [] };
    *Exec::Engine::target_algorithm = sub { 'rsa' };
    *Exec::Pairing::dispatcher_address = sub { 'ced.example' };
    *Exec::Rotation::check_and_rotate = sub {
        die "rotate boom\n" if $die_in{rotate};
        { rotated => 1, serial => 'ab12', deferred => { agents => ['m2'] } } };
    *Exec::Rotation::broadcast_serial       = sub { die "broadcast boom\n" if $die_in{broadcast}; 1 };
    *Exec::Rotation::expire_stale_agents    = sub { 2 };
    *Exec::Rotation::retire_previous_serial = sub { 3 };
    *Exec::RunStore::purge                  = sub { 4 };
}

sub run_it { @log = (); Exec::Maintain::run(config => {}, port => 7999,
    resolve_hosts => sub ($h) { @resolved = @$h; [ map { { name => $_ } } @$h ] }, @_) }
sub logged ($action) { grep { $_->[1]{ACTION} eq $action } @log }

subtest 'report of a pass' => sub {
    $ping = sub (%a) {
        is $a{port}, 7999, 'ping_all gets the port';
        [ { host => 'm1', renewed => 1 },
          { host => 'm2', renew_error => 'refused', cert_state => 'expired',
            cert_expiry => 'Jan  1 00:00:00 2026 GMT', cert_source => 'served' } ] };
    my $r = run_it();
    is_deeply \@resolved, [qw(m1 m2)], 'the registered names go through resolve_hosts';
    is $r->{ok}, 1, 'ok';
    is $r->{agents}, 2, 'agents';
    is $r->{pinged}, 2, 'pinged';
    is_deeply $r->{failed}, [], 'no failed phase';
    is_deeply $r->{renewed}, ['m1'], 'renewed';
    is_deeply $r->{renew_failed}, [ { agent => 'm2', error => 'refused' } ], 'renew_failed';
    is_deeply $r->{rotate}, { rotated => 1, serial => 'ab12', deferred => { agents => ['m2'] } },
        'rotate summary';
    is_deeply [ @$r{qw(expired retired purged)} ], [2, 3, 4], 'phase counts';
    is scalar @{ $r->{cert_expired} }, 1, 'one expired certificate';
    is_deeply $r->{expired_lines}, [ Exec::Maintain::cert_expired_message($r->{cert_expired}[0], {}) ],
        'its line is cert_expired_message';
    like $r->{expired_lines}[0], qr/\AAgent 'm2': its certificate expired on .* \(read from the certificate it serves\), .*--dispatcher ced\.example,/,
        'the line names the agent, the source and the re-pair command';
    my ($ce) = logged('cert-expired');
    is $ce->[1]{MESSAGE}, $r->{expired_lines}[0], 'cert-expired logged with the same line';
    my ($info) = logged('maintain');
    is_deeply [ @{ $info->[1] }{qw(AGENTS PINGED RENEWED RENEW_FAILED ROTATED EXPIRED RETIRED PURGED CERT_EXPIRED)} ],
        [2, 2, 1, 1, 1, 2, 3, 4, 1], 'closing INFO line';
};

subtest 'a failing phase is reported, the rest still run' => sub {
    $ping = sub (%a) { [] };
    %die_in = (rotate => 1, ping => 1);
    my $r = run_it();
    %die_in = ();
    is $r->{ok}, 0, 'not ok';
    is_deeply $r->{failed}, [qw(ping rotate)], 'failed phases in run order';
    is_deeply [ map { $_->[1]{PHASE} } grep { $_->[0] eq 'ERR' } @log ], [qw(ping rotate)], 'each logged ERR';
    is $r->{retired}, 3, 'a later phase still ran';
    is_deeply $r->{rotate}, { rotated => 0 }, 'rotate summary of a dead phase';
};

subtest 'expiring message' => sub {
    like Exec::Maintain::cert_expiring_message({ agent => 'x', expiry => 'E' }, {}),
        qr/\AAgent 'x': its certificate expires on E, before the next maintenance run, .* then: sudo ctrl-exec-dispatcher approve <reqid>\z/,
        'expiring line';
    like Exec::Maintain::cert_expired_message({ agent => 'x', expiry => 'E', staged_expiry => 'S' }),
        qr/A renewed certificate \(to S\) is staged on the agent but not adopted/, 'staged renewal: restart';
};

done_testing;
