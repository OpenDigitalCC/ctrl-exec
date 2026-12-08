#!/usr/bin/perl
# t/cert-algorithm-rotation.t
#
# T-154 follow-up: the ML-DSA dispatcher certificate is rotated like the RSA
# one, and the ML-DSA blocker reason is the refusal the key change met.
#
#   algorithms      - rsa always; ml-dsa when it is the setting or an agent is
#                     recorded ml-dsa, and its certificate exists
#   trigger         - maintain's check_and_rotate renews the ML-DSA certificate
#                     at cert_renewal_days, as the RSA one, each on its own
#   signing         - the new ML-DSA certificate is ML-DSA, issued by the
#                     ML-DSA CA; the RSA pair is untouched
#   targeting       - the new ML-DSA serial goes to agents recorded ml-dsa only,
#                     authenticated with the ML-DSA pair they pin, kept until
#                     every agent took the new serial (T-165); RSA agents
#                     keep their serial_status; the RSA rotation leaves ML-DSA
#                     agents alone
#   partial failure - an ML-DSA agent that missed the broadcast stays pending,
#                     the pair it pins is kept, the retry reaches only it; the
#                     overlap closing marks it stale (doctor names the ML-DSA
#                     rotation); retire removes the old ML-DSA serial from the
#                     confirmed ML-DSA agents only
#   move            - an agent changing algorithm gets serial_status unknown
#   rotate-cert     - --algorithm ml-dsa
#   doctor          - the ML-DSA expiry finding means rotation is failing
#   C1              - a failed key change is recorded and is the blocker's
#                     reason, with the fix from the refusal; a renewal clears it

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(decode_json encode_json);
use POSIX qw(strftime);
no warnings qw(once);

BEGIN { *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') } }
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}
require Exec::CA;
require Exec::CertAlg;
require Exec::CertInfo;
require Exec::Engine;
require Exec::Registry;
require Exec::Log;
require Exec::Rotation;
require Exec::Doctor::Dispatcher;

plan skip_all => 'openssl not available' unless system('openssl version >/dev/null 2>&1') == 0;
plan skip_all => 'this host cannot make ML-DSA certificates' unless Exec::CertAlg::mldsa_supported();

sub slurp { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> }
sub spit  { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my @log;
{
    no warnings qw(redefine once);
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
}

my $TMP = tempdir(CLEANUP => 1);
my $D   = "$TMP/disp";
my $REG = "$TMP/agents";
mkdir $_ or die for $D, $REG;
Exec::CA::generate_ca(ca_dir => $D, bits => 2048, id => 'd1');
Exec::CA::generate_dispatcher_cert(ca_dir => $D, bits => 2048,
    cert => "$D/dispatcher.crt", key => "$D/dispatcher.key");
chmod 0600, "$D/ca.key";
my %CONFIG = (cert => "$D/dispatcher.crt", key => "$D/dispatcher.key", ca => "$D/ca.crt",
              ca_dir => $D, registry_dir => $REG, rotation_file => "$TMP/rotation.json",
              cert_days => 400, cert_renewal_days => 90, cert_overlap_days => 30,
              cert_algorithm => 'ml-dsa', service_user => scalar getpwuid($<));
Exec::CertAlg::configure(\%CONFIG);
Exec::CertAlg::ensure_dispatcher_files(\%CONFIG, dispatcher_id => 'd1');
%Exec::CertAlg::CREATED = ();   # made by the setup's run; the tests below are later runs (T-164)
my $MCRT = "$D/dispatcher-mldsa.crt";
my $MKEY = "$D/dispatcher-mldsa.key";
ok -f $MCRT && -f $MKEY, 'the ML-DSA dispatcher pair exists';

sub set_alg { $CONFIG{cert_algorithm} = $_[0]; Exec::CertAlg::configure(\%CONFIG) }
sub serial  { Exec::CertInfo::serial_from_path($_[0]) // '' }
sub reg {
    my ($name, %o) = @_;
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => 7443,
        agent_cn => $name, registry_dir => $REG, %o);
}
sub rec { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $REG) }
sub status_of { (rec($_[0]) // {})->{serial_status} // 'unknown' }
sub set_status {
    my ($status, @names) = @_;
    Exec::Registry::update_serials_bulk([ map { { hostname => $_, status => $status } } @names ],
        registry_dir => $REG);
}
sub mstate { Exec::Rotation::load_state(path => "$TMP/rotation-mldsa.json") }
sub rstate { Exec::Rotation::load_state(path => "$TMP/rotation.json") }

# Every /rotate-serial call: who was sent what, with which credentials. The
# hosts in %FAIL do not answer.
my (@CALLS, %FAIL);
{
    no warnings qw(redefine once);
    *Exec::Engine::rotate_all = sub {
        my %o = @_;
        my @names = map { $_->{name} } @{ $o{hosts} };
        my ($mcrt) = Exec::CertAlg::dispatcher_pair($o{config}, 'ml-dsa');
        push @CALLS, { hosts => [ sort @names ], serial => $o{serial}, action => $o{action},
                       cert => $o{config}{cert}, mldsa_cert => $mcrt };
        return [ map { $FAIL{$_} ? { host => $_, exit => -1, error => 'unreachable' }
                                 : { host => $_, exit => 0 } } @names ];
    };
}

subtest 'algorithms' => sub {
    set_alg('rsa');
    is_deeply [ Exec::Rotation::algorithms(\%CONFIG) ], ['rsa'], 'rsa, no ML-DSA agent: rsa only';
    set_alg('ml-dsa');
    is_deeply [ Exec::Rotation::algorithms(\%CONFIG) ], ['rsa', 'ml-dsa'], 'setting ml-dsa: both';
    reg('m1', cert_algorithm => 'ml-dsa');
    set_alg('rsa');
    is_deeply [ Exec::Rotation::algorithms(\%CONFIG) ], ['rsa', 'ml-dsa'],
        'rsa with an agent still on ML-DSA (rollback): both';
    is_deeply [ Exec::Rotation::algorithms({ %CONFIG, cert => "$TMP/none.crt", key => "$TMP/none.key" }) ],
        ['rsa'], 'no ML-DSA certificate: rsa only';
    is Exec::Rotation::state_path(\%CONFIG, 'ml-dsa'), "$TMP/rotation-mldsa.json", 'its own state file';
    set_alg('ml-dsa');
};

reg('m2', cert_algorithm => 'ml-dsa');
reg('r1', cert_algorithm => 'rsa');
reg('r2');
set_status('current', qw(m1 m2 r1 r2));

subtest 'trigger: the ML-DSA certificate is renewed at cert_renewal_days, on its own' => sub {
    @CALLS = ();
    my $r = Exec::Rotation::check_and_rotate(config => { %CONFIG, cert_renewal_days => 10 });
    ok !$r->{rotated}, 'RSA: far from expiry, not rotated';
    ok $r->{mldsa} && !$r->{mldsa}{rotated}, 'ML-DSA: far from expiry, not rotated';
    ok $r->{mldsa}{days_left} > 300, 'ML-DSA: its own days_left';
    is_deeply \@CALLS, [], 'nothing broadcast';

    # The ML-DSA certificate near expiry, the RSA one not: only it rotates.
    my $old_rsa = serial($CONFIG{cert});
    my $old_m   = serial($MCRT);
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, algorithm => 'ml-dsa', cert => $MCRT,
        key => $MKEY, days => 60, force => 1);
    $old_m = serial($MCRT);
    my $days = Exec::Rotation::_cert_days_remaining($MCRT);
    ok $days < 90 && $days > 10, "ML-DSA certificate has $days days";
    $r = Exec::Rotation::check_and_rotate(config => { %CONFIG, cert_renewal_days => 30 });
    ok !$r->{mldsa}{rotated}, 'cert_renewal_days 30: not yet';
    $r = Exec::Rotation::check_and_rotate(config => \%CONFIG);
    ok !$r->{rotated}, 'RSA not rotated';
    is serial($CONFIG{cert}), $old_rsa, 'the RSA certificate is untouched';
    ok $r->{mldsa}{rotated}, 'cert_renewal_days 90: the ML-DSA certificate is rotated';
    isnt serial($MCRT), $old_m, 'the served ML-DSA certificate has a new serial';
    is $r->{mldsa}{serial}, serial($MCRT), '... the one reported';
    is $r->{mldsa}{old_serial}, $old_m, '... replacing the old one';
    ok !-e "$TMP/rotation.json", 'no RSA rotation state';
    my $st = mstate();
    is $st->{current_serial}, serial($MCRT), 'rotation-mldsa.json: current serial';
    is $st->{previous_serial}, $old_m, 'rotation-mldsa.json: previous serial';
    ok !$st->{staged}, 'switched';
    ok((grep { $_->[1]{ACTION} eq 'cert-check' && ($_->[1]{ALGORITHM} // '') eq 'ml-dsa' } @log),
        'cert-check logged with ALGORITHM=ml-dsa');

    # signing
    is Exec::CertAlg::path_algorithm($MCRT), 'ml-dsa', 'signing: the new certificate is ML-DSA';
    my $v = `openssl verify -CAfile $D/ca-mldsa.crt $MCRT 2>&1`;
    like $v, qr/: OK$/m, 'signing: issued by the ML-DSA CA';
    $v = `openssl verify -CAfile $D/ca.crt $MCRT 2>&1`;
    unlike $v, qr/: OK$/m, 'signing: not by the RSA CA';
    ok !-e "$MCRT.$old_m" && !-e "$MCRT.prev",
        'every ML-DSA agent took the new serial: the replaced pair is not kept (T-165)';

    # targeting
    is scalar(@CALLS), 1, 'one broadcast';
    is_deeply $CALLS[0]{hosts}, ['m1', 'm2'], 'targeting: the ML-DSA agents only';
    is $CALLS[0]{serial}, serial($MCRT), 'targeting: the new ML-DSA serial';
    is $CALLS[0]{action}, 'add', 'targeting: add';
    is $CALLS[0]{mldsa_cert}, "$MCRT.$old_m",
        'targeting: authenticated with the previous ML-DSA certificate, which the agents trust';
    is status_of($_), 'current', "$_ confirmed" for qw(m1 m2);
    is status_of($_), 'current', "$_ (RSA) untouched" for qw(r1 r2);
    ok defined rec('m1')->{serial_confirmed}, 'serial_confirmed stamped';
};

subtest 'targeting: the RSA rotation leaves ML-DSA agents alone' => sub {
    @CALLS = ();
    my $before = serial($MCRT);
    my $r = Exec::Rotation::rotate(config => \%CONFIG);
    ok $r->{rotated}, 'RSA rotated';
    is_deeply [ map { @{ $_->{hosts} } } @CALLS ], ['r1', 'r2'], 'the RSA serial goes to the RSA agents only';
    is $CALLS[0]{serial}, serial($CONFIG{cert}), '... the new RSA serial';
    is serial($MCRT), $before, 'the ML-DSA certificate is untouched';
    is rstate()->{current_serial}, serial($CONFIG{cert}), 'rotation.json is the RSA rotation';
    is mstate()->{current_serial}, $before, 'rotation-mldsa.json unchanged';
};

subtest 'partial failure, retry, stale, retire' => sub {
    @CALLS = ();
    local $FAIL{m2} = 1;
    my $old_m = serial($MCRT);
    my $r = Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa');
    ok $r->{rotated}, 'rotate(algorithm => ml-dsa)';
    is $r->{agents_pending}, 2, 'sent to the two ML-DSA agents';
    is_deeply [ map { $_->{status} } sort { $a->{hostname} cmp $b->{hostname} } @{ $r->{broadcast} } ],
        ['ok', 'failed'], 'm1 ok, m2 failed';
    is status_of('m1'), 'current', 'm1 current';
    is status_of('m2'), 'pending', 'm2 pending';
    is status_of('r1'), 'current', 'RSA agent untouched';
    is serial("$MCRT.$old_m"), $old_m, 'the old certificate is kept: m2 still trusts only it';
    my $new_m = serial($MCRT);

    # Retry (maintain's broadcast phase): only m2, still with the old pair.
    @CALLS = ();
    my $rep = Exec::Rotation::broadcast_serial(config => \%CONFIG);
    my ($mcall) = grep { $_->{serial} eq $new_m } @CALLS;
    is_deeply $mcall->{hosts}, ['m2'], 'the retry reaches the pending ML-DSA agent only';
    is $mcall->{mldsa_cert}, "$MCRT.$old_m", '... with the previous ML-DSA certificate';
    ok !(grep { grep { /^m/ } @{ $_->{hosts} } } grep { $_->{serial} ne $new_m } @CALLS),
        'no RSA serial to an ML-DSA agent';
    is status_of('m2'), 'pending', 'still pending (still unreachable)';

    # Overlap closes: m2 goes stale; doctor names the ML-DSA rotation.
    my $st = mstate();
    $st->{overlap_expires} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(time() - 60));
    spit("$TMP/rotation-mldsa.json", encode_json($st));
    set_status('pending', 'r2');   # an RSA agent pending in the RSA rotation (its window open)
    my $n = Exec::Rotation::expire_stale_agents(config => \%CONFIG);
    is $n, 1, 'one agent marked stale';
    is status_of('m2'), 'stale', 'm2 stale';
    is status_of('r2'), 'pending', 'the RSA agent is not expired by the ML-DSA window';
    my @f = grep { $_->{check} eq 'agent-missed-rotation' }
        Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    is scalar(@f), 1, 'doctor: one agent missed a rotation';
    like $f[0]{what}, qr/\AAgent 'm2' never took serial \Q$new_m\E from the ML-DSA certificate rotation/,
        'doctor: m2, the ML-DSA rotation';
    set_status('current', 'r2');

    ok !-e "$MCRT.$old_m", 'm2 stale: the pair kept for it is deleted (T-165)';

    # Retire: the old ML-DSA serial is removed from the confirmed ML-DSA agents.
    my @rsa_kept = map { $_->{serial} } @{ Exec::Rotation::kept_pairs(\%CONFIG) };
    @CALLS = ();
    Exec::Rotation::retire_previous_serial(config => \%CONFIG);
    my @rm = grep { $_->{action} eq 'remove' } @CALLS;
    is scalar(@rm), 1, 'one removal (the RSA window is still open)';
    is_deeply $rm[0]{hosts}, ['m1'], 'from m1 only (m2 is stale)';
    is $rm[0]{serial}, $old_m, 'the old ML-DSA serial';
    ok !-e "$MCRT.$old_m" && !-e "$MKEY.$old_m", 'the previous ML-DSA pair is gone';
    is_deeply [ map { $_->{serial} } @{ Exec::Rotation::kept_pairs(\%CONFIG) } ], \@rsa_kept,
        'the RSA kept pairs are untouched by the ML-DSA retire';
    ok !defined mstate()->{previous_serial}, 'retired once';
};

subtest 'a staged ML-DSA rotation is finished, not replaced' => sub {
    @CALLS = ();
    no warnings 'redefine';
    my $real = \&Exec::Rotation::_switch;
    local *Exec::Rotation::_switch = sub { 0 };   # crash before the switch
    my $r = Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa');
    ok !$r->{rotated}, 'not installed';
    ok mstate()->{staged}, 'staged';
    my $staged = mstate()->{current_serial};
    my @f = grep { $_->{check} eq 'rotation-unfinished' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    like $f[0]{what}, qr/\AA rotation of the ML-DSA certificate \(new serial \Q$staged\E/, 'doctor: unfinished';
    like $f[0]{fix}, qr/rotate-cert --algorithm ml-dsa/, 'doctor: the fix names the algorithm';
    *Exec::Rotation::_switch = $real;
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    ok !mstate()->{staged}, 'the next broadcast finishes it';
    is serial($MCRT), $staged, 'with the staged serial';
};

subtest 'move: serial_status says nothing about the other rotation' => sub {
    reg('mv', cert_algorithm => 'rsa');
    set_status('current', 'mv');
    ok Exec::Registry::set_cert_algorithm(hostname => 'mv', algorithm => 'ml-dsa', registry_dir => $REG),
        'moved';
    is status_of('mv'), 'unknown', 'serial_status unknown: the next ML-DSA broadcast reaches it';
    set_status('current', 'mv');
    Exec::Registry::set_cert_algorithm(hostname => 'mv', algorithm => 'ml-dsa', registry_dir => $REG);
    is status_of('mv'), 'current', 'no move, no change';
    Exec::Registry::unregister_agent(hostname => 'mv', registry_dir => $REG)
        if Exec::Registry->can('unregister_agent');
    unlink "$REG/mv.json";
};

sub run_capture {
    my ($code) = @_;
    my $out = '';
    my $err;
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        eval { $code->(); 1 } or do { $err = $@ unless ref $@ eq 'Test::Exit' };
    }
    return ($out, $err);
}

subtest 'rotate-cert --algorithm ml-dsa' => sub {
    @CALLS = ();
    no warnings 'redefine';
    local *main::_load_config = sub { \%CONFIG };
    my $before = serial($MCRT);
    my ($out, $err) = run_capture(sub { main::mode_rotate_cert({ algorithm => 'ml-dsa' }) });
    is $err, undef, 'no error';
    like $out, qr/\ARotating the ML-DSA dispatcher certificate\.\.\.\n/, 'says which';
    isnt serial($MCRT), $before, 'the ML-DSA certificate is rotated';
    like $out, qr/^New serial:\s+\Q${\ serial($MCRT)}\E$/m, 'the new serial';
    ($out, $err) = run_capture(sub { main::mode_rotate_cert({ algorithm => 'ecdsa' }) });
    is $err, "--algorithm: 'ecdsa' is not rsa or ml-dsa\n", 'an unknown algorithm is refused';
    my $none = { %CONFIG, cert => "$TMP/none.crt", key => "$TMP/none.key" };
    local *main::_load_config = sub { $none };
    ($out, $err) = run_capture(sub { main::mode_rotate_cert({ algorithm => 'ml-dsa' }) });
    like $err, qr/\ANo ML-DSA dispatcher certificate is in use/, 'nothing to rotate: said so';
};

subtest 'doctor: ML-DSA expiry means rotation is failing' => sub {
    my $save = slurp($MCRT);
    my $savek = slurp($MKEY);
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, algorithm => 'ml-dsa', cert => $MCRT,
        key => $MKEY, days => 5, force => 1);
    my ($f) = grep { $_->{check} eq 'mldsa-dispatcher-cert-expiry' } Exec::CertAlg::findings(\%CONFIG);
    ok $f, 'reported under 30 days';
    like $f->{what}, qr/: rotation has not renewed it \(is ctrl-exec-maintenance\.timer running\?\)/,
        'says rotation is failing';
    is $f->{fix}, 'sudo ctrl-exec-dispatcher rotate-cert --algorithm ml-dsa', 'fix: rotate it';
    set_alg('rsa');
    ($f) = grep { $_->{check} eq 'mldsa-dispatcher-cert-expiry' } Exec::CertAlg::findings(\%CONFIG);
    ok $f, 'rsa with agents still on ML-DSA: still checked';
    set_alg('ml-dsa');
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, algorithm => 'ml-dsa', cert => $MCRT,
        key => $MKEY, days => 60, force => 1);
    ok !(grep { $_->{check} eq 'mldsa-dispatcher-cert-expiry' } Exec::CertAlg::findings(\%CONFIG)),
        'inside cert_renewal_days but over 30 days: maintain renews it, no finding (as RSA)';
    spit($MCRT, $save);
    spit($MKEY, $savek);
};

# --- C1: the blocker reason is the refusal ---------------------------------

my $LATER = 'Jan  1 00:00:00 2099 GMT';
my $REFUSAL = "agent refused the renewal: key change refused: this agent is also paired with"
    . " dispatcher(s) other-a, other-b, which verify it by the CA of its current certificate; a new"
    . " key would cut them off. Remove them (ctrl-exec-agent remove-dispatcher) or pair them again"
    . " after the change";
sub ping_with {
    my ($renew, %canned) = @_;
    no warnings 'redefine';
    local *Exec::Engine::_fan_out = sub {
        return [ map { { name => $_, target => "$_:7443", result => { %{ $canned{$_} } } } } sort keys %canned ];
    };
    local *Exec::Engine::_renew_one = $renew;
    my $r = Exec::Engine::ping_all(hosts => [ sort keys %canned ], config => \%CONFIG);
    return { map { $_->{host} => $_ } @$r };
}

subtest 'C1: a refused key change is the blocker reason, with its fix' => sub {
    reg('two', cert_algorithm => 'rsa', mldsa => 1);
    my %canned = (two => { status => 'ok', expiry => $LATER, staged => 0, cert_algorithm => 'rsa',
                           mldsa => 1, version => '0.14.28' });
    my %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%CONFIG) };
    like $b{two}{reason}, qr/moves at its next renewal/, 'before: moves at its next renewal';

    my $by = ping_with(sub { die "$REFUSAL\n" }, %canned);
    is $by->{two}{renew_error}, $REFUSAL, 'the renewal failed with the refusal';
    is rec('two')->{key_change_error}, $REFUSAL, 'recorded in the registry';
    like rec('two')->{key_change_error_at}, qr/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/, '... with when';

    %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%CONFIG) };
    is $b{two}{reason}, "its key change to ML-DSA failed (" . rec('two')->{key_change_error_at} . "): $REFUSAL",
        'the blocker reason is the refusal';
    unlike $b{two}{reason}, qr/moves at its next renewal/, 'not "moves at its next renewal"';
    is $b{two}{fix}, 'on two: sudo ctrl-exec-agent remove-dispatcher other-a; sudo ctrl-exec-agent'
        . ' remove-dispatcher other-b (or pair other-a, other-b again after the change),'
        . ' then: sudo ctrl-exec-dispatcher maintain', 'the fix from the refusal';

    my ($n) = grep { $_->{check} eq 'mldsa-blocker' && $_->{what} =~ /\bother-a\b/ }
        Exec::Doctor::Dispatcher::_cert_algorithm_checks(\%CONFIG);
    ok $n, 'doctor: the note carries the refusal';
    like $n->{what}, qr/\ANot on ML-DSA yet: two: certificate rsa, .* - its key change to ML-DSA failed/,
        'doctor: reason';
    is $n->{fix}, $b{two}{fix}, 'doctor: the same fix';

    no warnings 'redefine';
    local *main::_load_config = sub { \%CONFIG };
    local *Exec::Engine::_fan_out = sub {
        return [ map { { name => $_, target => "$_:7443", result => { %{ $canned{$_} } } } } sort keys %canned ];
    };
    local *Exec::Engine::_renew_one = sub { die "$REFUSAL\n" };
    local *Exec::Registry::list_agents = do {
        my $real = \&Exec::Registry::list_agents;
        sub { my %o = @_; [ grep { $_->{hostname} eq 'two' } @{ $real->(%o, registry_dir => $REG) } ] };
    };
    local *Exec::Rotation::check_and_rotate = sub { { rotated => 0 } };
    local *Exec::Rotation::broadcast_serial = sub { [] };
    local *Exec::Rotation::expire_stale_agents = sub { 0 };
    local *Exec::Rotation::retire_previous_serial = sub { 0 };
    local *Exec::RunStore::purge = sub { 0 };
    my ($text) = run_capture(sub { main::mode_maintain({}) });
    like $text, qr/^ML-DSA blocker: two: .* - its key change to ML-DSA failed .*other-a, other-b/m,
        'maintain: the blocker line has the refusal';
    like $text, qr/^  Fix: on two: sudo ctrl-exec-agent remove-dispatcher other-a;/m, 'maintain: the fix';

    # Another refusal: its own text; a generic fix.
    $by = ping_with(sub { die "renew request failed: 500 Can't connect to two:7443\n" }, %canned);
    %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%CONFIG) };
    like $b{two}{reason}, qr/failed \(.*\): renew request failed: 500 Can't connect to two:7443\z/,
        'any refusal: its own text';
    is $b{two}{fix}, 'resolve the refusal above, then: sudo ctrl-exec-dispatcher maintain', 'generic fix';

    # A renewal that works clears it.
    $by = ping_with(sub { 1 }, %canned);
    ok $by->{two}{renewed}, 'renewed';
    ok !exists rec('two')->{key_change_error}, 'cleared by a renewal that worked';
    %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%CONFIG) };
    like $b{two}{reason}, qr/moves at its next renewal/, 'reason back to the default';

    # Adoption clears it too.
    ping_with(sub { die "$REFUSAL\n" }, %canned);
    ok exists rec('two')->{key_change_error}, 'recorded again';
    Exec::Registry::set_cert_algorithm(hostname => 'two', algorithm => 'ml-dsa', registry_dir => $REG);
    ok !exists rec('two')->{key_change_error}, 'cleared when the agent is on ML-DSA';

    # An RSA renewal that fails (not a key change) is not recorded.
    set_alg('rsa');
    reg('plain', cert_algorithm => 'rsa');
    my $soon = strftime('%b %e %H:%M:%S %Y GMT', gmtime(time() + 86400));
    ping_with(sub { die "renew request failed: 500 x\n" },
        plain => { status => 'ok', expiry => $soon, staged => 0, cert_algorithm => 'rsa', mldsa => 1 });
    ok !exists rec('plain')->{key_change_error}, 'a failed RSA renewal is no key-change refusal';
    set_alg('ml-dsa');
};

done_testing();
