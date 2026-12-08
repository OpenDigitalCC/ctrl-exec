#!/usr/bin/perl
# T-033: logic moved out of bin/ctrl-exec-dispatcher into lib/ stays there.
# The risk named in the task is a tested copy that is not the production copy:
# a lib function with its own unit test while the CLI keeps (or regrows) its own
# version. Two checks per extraction:
#   1. the CLI defines no sub of the moved name and its source holds none of
#      the moved code's markers (so a copy under a new name is caught too);
#   2. the CLI's mode calls the lib function: the lib function is replaced by a
#      stub returning a value no real run produces, and the CLI's output must
#      show it. A CLI that computed the result itself would print its own.
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json);

BEGIN {
    *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') };
}

my $BIN = "$Bin/../bin/ctrl-exec-dispatcher";
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do $BIN;
    die "Could not load dispatcher: $@" if $@;
}
my $src = do { open my $fh, '<', $BIN or die "$BIN: $!"; local $/; <$fh> };

# Whatever a CLI that kept its own copy would reach on this host (the registry,
# the agents, the rotation and run-store state under /var/lib/ctrl-exec) is a
# stub here, so a failing guard never touches an installed dispatcher.
{
    no warnings qw(redefine once);
    *Exec::Registry::list_agents = sub { [] };
    *Exec::Registry::resolve_dispatch = sub { { ok => 1, hosts => [] } };
    *Exec::Engine::ping_all = sub { [] };
    *Exec::Rotation::check_and_rotate       = sub { {} };
    *Exec::Rotation::broadcast_serial       = sub { 0 };
    *Exec::Rotation::expire_stale_agents    = sub { 0 };
    *Exec::Rotation::retire_previous_serial = sub { 0 };
    *Exec::RunStore::purge = sub { 0 };
    *Exec::Log::log_action = sub { };
}

# Run a CLI mode; return (stdout, exit code or undef, error).
sub cli ($code) {
    my $out = '';
    my ($ok, $exit);
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        $ok = eval { $code->(); 1 };
    }
    my $err = $@;
    if (!$ok && ref $err eq 'Test::Exit') { $exit = $err->{code}; $err = '' }
    return ($out, $exit, $err);
}

# --- maintain -> Exec::Maintain ----------------------------------------------
subtest 'maintain: the pass is Exec::Maintain::run' => sub {
    ok !defined &main::_cert_expired_message, 'no _cert_expired_message in the CLI';
    ok defined &Exec::Maintain::run, 'Exec::Maintain::run exists';
    for my $marker ('Exec::Rotation::retire_previous_serial', 'Exec::RunStore::purge',
                    "ACTION => 'cert-expired'", "ACTION => 'cert-expiring'",
                    "ACTION => 'maintain'", 'PHASE =>') {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }

    my %seen;
    no warnings 'redefine';
    local *main::_load_config = sub { { stub => 1 } };
    local *Exec::Maintain::run = sub (%o) {
        %seen = %o;
        return { ok => 0, agents => 7, pinged => 5, failed => ['purge'], renewed => ['r1'],
                 renew_failed => [], rotate => { rotated => 0 }, expired => 11, retired => 12,
                 purged => 13, cert_expired => [], cert_expiring => [], expired_lines => [],
                 expiring_lines => [], cert_algorithm => 'rsa', mldsa_blockers => [] };
    };
    my ($out, $exit) = cli(sub { main::mode_maintain({ json => 1, port => 7555 }) });
    my $j = eval { decode_json($out) } // {};
    is_deeply [ @$j{qw(agents pinged expired retired purged)} ], [7, 5, 11, 12, 13],
        'the --json report is the one Exec::Maintain::run returned';
    is_deeply $j->{failed}, ['purge'], 'failed phases from the lib report';
    is $exit, 1, 'exit 1 on a failed phase from the lib report';
    is $seen{port}, 7555, 'the CLI passes --port';
    is_deeply $seen{config}, { stub => 1 }, 'the CLI passes its config';
    is ref $seen{resolve_hosts}, 'CODE', 'the CLI passes its host resolver';

    ($out, $exit) = cli(sub { main::mode_maintain({}) });
    like $out, qr/^Maintenance run: 5\/7 agents pinged/m, 'the text report too';
};

done_testing;
