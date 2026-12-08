#!/usr/bin/perl
# T-152: maintenance names an agent whose served certificate has expired (or
# will before the next run), and list-agents shows the served expiry apart from
# a staged one. The registry keeps loading records that predate the new fields.
#
# Real: Exec::Engine::ping_all (_note_cert_state), Exec::Registry in a temp dir,
# mode_maintain and mode_list_agents. Mocked: only the network edge
# (Exec::Engine::_fan_out) and the maintenance phases that need a CA.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json encode_json);

BEGIN { *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') } }
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}
require Exec::Engine;
require Exec::Registry;
require Exec::Log;
require Exec::Rotation;
require Exec::RunStore;

my $TMP = tempdir(CLEANUP => 1);
my $REG = "$TMP/agents";
mkdir $REG;
open my $cf, '>', "$TMP/ctrl-exec.conf" or die;
print $cf "cert = $TMP/absent.crt\nkey = $TMP/absent.key\nca = $TMP/absent-ca.crt\n"
        . "registry_dir = $REG\nrotation_file = $TMP/rotation.json\n";
close $cf;
my %CONFIG = (registry_dir => $REG, cert_days => 365);

my @MON = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
sub openssl_date {
    my @t = gmtime($_[0]);
    return sprintf '%s %2d %02d:%02d:%02d %d GMT', $MON[$t[4]], $t[3], $t[2], $t[1], $t[0], $t[5] + 1900;
}
my $NOW = time();
my $PAST   = openssl_date($NOW - 7200);
my $SOON   = openssl_date($NOW + 2 * 3600);
my $LATER  = openssl_date($NOW + 100 * 86400);
my $STAGED = openssl_date($NOW + 365 * 86400);

sub reg { Exec::Registry::register_agent(hostname => $_[0], expiry => $_[1], registry_dir => $REG) }
sub rec { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $REG) }

my @log;
{
    no warnings qw(redefine once);
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
    my $real_list = \&Exec::Registry::list_agents;
    *Exec::Registry::list_agents = sub { $real_list->(@_, registry_dir => $REG) };
    my $real_res = \&Exec::Registry::resolve_dispatch;
    *Exec::Registry::resolve_dispatch = sub { $real_res->(@_, registry_dir => $REG) };
    my $real_load = \&Exec::DispatcherConfig::load_config;
    *Exec::DispatcherConfig::load_config = sub { $real_load->("$TMP/ctrl-exec.conf") };
    *Exec::Rotation::check_and_rotate       = sub { { rotated => 0 } };
    *Exec::Rotation::broadcast_serial       = sub { 0 };
    *Exec::Rotation::expire_stale_agents    = sub { 0 };
    *Exec::Rotation::retire_previous_serial = sub { 0 };
    *Exec::RunStore::purge                  = sub { 0 };
}

# Run ping_all over canned per-agent results.
sub ping_with {
    my (%canned) = @_;
    no warnings 'redefine';
    local *Exec::Engine::_fan_out = sub {
        return [ map { { name => $_, target => "$_:7443", result => { %{ $canned{$_} } } } } sort keys %canned ];
    };
    local *Exec::Engine::_renew_one = sub { 1 };
    my $r = Exec::Engine::ping_all(hosts => [ sort keys %canned ], config => \%CONFIG);
    return { map { $_->{host} => $_ } @$r };
}

my $TLS = "TLS handshake with 'x' failed - certificate or trust mismatch";

subtest 'ping_all marks the served certificate state' => sub {
    reg($_, $LATER) for qw(healthy gone fresh refused tlsok);
    reg('soon', $SOON);
    my $by = ping_with(
        healthy => { status => 'ok', expiry => $LATER, staged => 0 },
        soon    => { status => 'ok', expiry => $SOON,  staged => 0 },
    );
    ok !exists $by->{healthy}{cert_state}, 'a healthy agent is not marked';
    is $by->{soon}{cert_state}, 'expiring', 'a certificate ending before the next run is expiring';
    is $by->{soon}{cert_expiry}, $SOON, '... with its expiry';

    # TLS failure: the stored expiry decides.
    reg('gone', $PAST);
    reg('tlsok', $LATER);
    reg('refused', $PAST);
    $by = ping_with(
        gone    => { status => 'error', error => $TLS },
        tlsok   => { status => 'error', error => $TLS },
        refused => { status => 'error', error => "host 'refused' did not respond - connection refused" },
    );
    is $by->{gone}{cert_state}, 'expired', 'TLS failure + stored expiry in the past: expired';
    is $by->{gone}{cert_expiry}, $PAST, '... naming the stored expiry';
    ok !exists $by->{tlsok}{cert_state}, 'a TLS failure alone (expiry in the future) is not proof';
    ok !exists $by->{refused}{cert_state}, 'a refused connection is not an expired certificate';
};

subtest 'ping_all records the served expiry and clears a staged one' => sub {
    reg('a1', $PAST);       # a record holding an old/issued expiry
    Exec::Registry::update_cert_state(hostname => 'a1', staged => $STAGED, registry_dir => $REG);
    is rec('a1')->{staged_expiry}, $STAGED, 'staged expiry recorded';
    my $by = ping_with(a1 => { status => 'ok', expiry => $LATER, staged => 1 });
    is rec('a1')->{expiry}, $LATER, 'served expiry recorded from the ping';
    is rec('a1')->{staged_expiry}, $STAGED, 'staged expiry kept while the agent reports it staged';
    is $by->{a1}{staged_expiry}, $STAGED, '... and carried on the result';
    ping_with(a1 => { status => 'ok', expiry => $STAGED, staged => 0 });
    is rec('a1')->{expiry}, $STAGED, 'the adopted certificate is now the served one';
    ok !exists rec('a1')->{staged_expiry}, 'staged expiry cleared once nothing is staged';
};

subtest 'a registry record without the new fields still loads' => sub {
    open my $fh, '>', "$REG/old-agent.json" or die;
    print $fh encode_json({ hostname => 'old-agent', ip => '10.0.0.9', paired => '2026-01-01T00:00:00Z',
        expiry => $LATER, reqid => 'abc', lookup_by => 'hostname', port => 7443 });
    close $fh;
    my $r = rec('old-agent');
    is $r->{expiry}, $LATER, 'old record loads with its expiry';
    ok !exists $r->{staged_expiry}, 'no staged expiry';
    ok((grep { $_->{hostname} eq 'old-agent' } @{ Exec::Registry::list_agents() }), 'listed');
    is Exec::Registry::update_cert_state(hostname => 'nobody', served => $LATER, registry_dir => $REG), 0,
        'update_cert_state on an unregistered name is a no-op';
};

sub run_capture {
    my ($code) = @_;
    my $out = '';
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        eval { $code->(); 1 } or do { die $@ unless ref $@ eq 'Test::Exit' };
    }
    return $out;
}

subtest 'maintain counts and names expired and expiring agents' => sub {
    my $mk = sub { { host => $_[0], status => $_[1], rtt => '1ms', ($_[2] ? %{ $_[2] } : ()) } };
    my @results = (
        $mk->('good', 'ok'),
        $mk->('dead', 'error', { error => $TLS, cert_state => 'expired', cert_expiry => $PAST }),
        $mk->('dead2', 'error', { error => $TLS, cert_state => 'expired', cert_expiry => $PAST,
                                  staged_expiry => $STAGED }),
        $mk->('dying', 'ok', { cert_state => 'expiring', cert_expiry => $SOON }),
    );
    no warnings 'redefine';
    local *Exec::Engine::ping_all = sub { [ @results ] };
    @log = ();
    my $out = run_capture(sub { main::mode_maintain({ json => 1 }) });
    my $j = decode_json($out);
    is scalar @{ $j->{cert_expired} }, 2, 'two expired agents counted';
    is_deeply [ map { $_->{agent} } @{ $j->{cert_expired} } ], [qw(dead dead2)], '... named';
    is scalar @{ $j->{cert_expiring} }, 1, 'one expiring agent';
    my ($info) = grep { $_->[1]{ACTION} eq 'maintain' } @log;
    is $info->[1]{CERT_EXPIRED}, 2, 'summary line carries CERT_EXPIRED=2';
    is $info->[1]{CERT_EXPIRING}, 1, 'summary line carries CERT_EXPIRING=1';
    my %err = map { $_->[1]{AGENT} => $_ } grep { $_->[1]{ACTION} eq 'cert-expired' } @log;
    is_deeply [ sort keys %err ], [qw(dead dead2)], 'one ERR line per expired agent, none for the healthy one';
    is $err{dead}[0], 'ERR', 'at ERR level';
    is $err{dead}[1]{EXPIRY}, $PAST, 'with the expiry';
    like $err{dead}[1]{MESSAGE}, qr/request-pairing --dispatcher .*approve/s, 're-pairing is named as the recovery';
    like $err{dead2}[1]{MESSAGE}, qr/staged.*systemctl restart ctrl-exec-agent/s,
        'a staged renewal names the restart that adopts it';
    my ($w) = grep { $_->[1]{ACTION} eq 'cert-expiring' } @log;
    is $w->[1]{AGENT}, 'dying', 'WARNING line names the expiring agent';
    ok !(grep { ($_->[1]{AGENT} // '') eq 'good' } @log), 'the healthy agent is not reported';

    $out = run_capture(sub { main::mode_maintain({}) });
    like $out, qr/^Certificate expired: Agent 'dead': its certificate expired on /m, 'text names the agent';
    like $out, qr/^Certificates: 2 expired, 1 expiring/m, 'text counts them';

    @results = ($mk->('good', 'ok'));
    @log = ();
    $out = run_capture(sub { main::mode_maintain({}) });
    unlike $out, qr/Certificate/, 'a healthy fleet prints no certificate line';
    ok !(grep { $_->[1]{ACTION} =~ /^cert-expir/ } @log), '... and logs none';
};

subtest 'list-agents shows served and staged expiry' => sub {
    for my $h (@{ Exec::Registry::list_hostnames(registry_dir => $REG) }) {
        Exec::Registry::remove_agent(hostname => $h, registry_dir => $REG);
    }
    reg('served-a', $LATER);
    reg('staged-b', $LATER);
    Exec::Registry::update_cert_state(hostname => 'staged-b', staged => $STAGED, registry_dir => $REG);
    my $out = run_capture(sub { main::mode_list_agents({}) });
    my ($a) = $out =~ /^(served-a .*)$/m;
    my ($b) = $out =~ /^(staged-b .*)$/m;
    like $a, qr/\Q$LATER\E/, 'the served expiry is shown';
    unlike $a, qr/staged=/, 'no staged note when nothing is staged';
    like $b, qr/\Q$LATER\E.*staged=\Q$STAGED\E \(not yet adopted\)/, 'a staged expiry is shown beside the served one';
    my $j = decode_json(run_capture(sub { main::mode_list_agents({ json => 1 }) }));
    my %by = map { $_->{hostname} => $_ } @$j;
    is $by{'staged-b'}{staged_expiry}, $STAGED, 'JSON carries staged_expiry';
    ok !exists $by{'served-a'}{staged_expiry}, '... only when staged';
};

done_testing;
