#!/usr/bin/perl
# t/rotation-kept-pairs.t
#
# T-165: a rotation keeps every dispatcher certificate/key pair still pinned by
# a registered agent, not only the one before it, and reaches each agent with
# the pair whose serial it pins.
#
#   layout     the pair a rotation replaces is kept as '<cert>.<serial>' /
#              '<key>.<serial>' with the served pair's mode; none as '.prev'
#   between    agent A misses rotation 1 (pins S0); agent B pairs after it
#              (pins S1) and is offline through rotation 2: both pairs are
#              kept; back within the overlap each is reached with its own pair
#              and moved to the current serial; then both pairs are deleted
#   stale      a pair kept only for an agent that goes stale is deleted
#   unknown    an agent whose pinned serial is not recorded is reached with
#              the previous pair, as before
#   upgrade    a 0.14.29 '.prev' pair is renamed to its serial and used
#   doctor     kept-pairs note; a kept pair past its notAfter is a problem
#   adoption   set_cert_algorithm records the serial a key change pinned
#   status     serial-status lists each agent under its own algorithm
#
# The agents are modelled (Engine::rotate_all replaced): each trusts a set of
# serials, refuses a certificate whose serial it does not trust ("forbidden:
# serial mismatch"), and is unreachable while offline.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Copy qw(copy);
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

my @log;
{
    no warnings qw(redefine once);
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
}
sub logged { my ($action) = @_; return grep { ($_->[1]{ACTION} // '') eq $action } @log }

my $TMP = tempdir(CLEANUP => 1);
my $D   = "$TMP/disp";
my $REG = "$TMP/agents";
mkdir $_ or die for $D, $REG;
my $ME = scalar getpwuid($<);
Exec::CA::generate_ca(ca_dir => $D, bits => 2048, id => 'd1');
chmod 0600, "$D/ca.key";
Exec::CA::generate_dispatcher_cert(ca_dir => $D, bits => 2048, days => 400,
    cert => "$D/dispatcher.crt", key => "$D/dispatcher.key", key_owner => $ME);
my %CONFIG = (cert => "$D/dispatcher.crt", key => "$D/dispatcher.key", ca => "$D/ca.crt",
              ca_dir => $D, registry_dir => $REG, rotation_file => "$TMP/rotation.json",
              cert_days => 400, cert_renewal_days => 90, cert_overlap_days => 30,
              cert_algorithm => 'rsa', service_user => $ME);
my ($CRT, $KEY) = @CONFIG{qw(cert key)};

sub serial { lc(Exec::CertInfo::serial_from_path($_[0]) // '') }
sub rec    { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $REG) }
sub status { rec($_[0])->{serial_status} }
sub kept   { [ map { $_->{serial} } @{ Exec::Rotation::kept_pairs(\%CONFIG) } ] }
sub rstate { decode_json(do { local (@ARGV, $/) = $CONFIG{rotation_file}; <> }) }
sub spit   { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }

# --- the modelled agents -------------------------------------------------------
my (%TRUST, %OFF, @CALLS);
{
    no warnings qw(redefine once);
    *Exec::Engine::rotate_all = sub {
        my %o = @_;
        my $presented = serial($o{config}{cert});
        my @out;
        for my $h (map { $_->{name} } @{ $o{hosts} }) {
            push @CALLS, { host => $h, cert => $o{config}{cert}, serial => $o{serial}, action => $o{action} };
            if ($OFF{$h})                          { push @out, { host => $h, exit => -1, error => 'connect failed' }; next }
            unless ($TRUST{$h}{$presented})        { push @out, { host => $h, exit => -1, error => 'forbidden: serial mismatch' }; next }
            $o{action} eq 'add' ? ($TRUST{$h}{ lc $o{serial} } = 1) : delete $TRUST{$h}{ lc $o{serial} };
            push @out, { host => $h, exit => 0 };
        }
        return \@out;
    };
}
# An agent paired now: it trusts the served serial, recorded as current.
sub pair {
    my ($name, %o) = @_;
    my $s = serial($CRT);
    $TRUST{$name} = { $s => 1 };
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => 7443,
        agent_cn => $name, registry_dir => $REG, dispatcher_serial => $s,
        serial_status => 'current', cert_algorithm => 'rsa', %o);
}
sub unpair { for (@_) { unlink "$REG/$_.json"; delete $TRUST{$_}; delete $OFF{$_} } }
sub calls_for { my ($h) = @_; grep { $_->{host} eq $h && $_->{action} eq 'add' } @CALLS }

subtest 'layout: the replaced pair is kept under its serial' => sub {
    pair('A');
    $OFF{A} = 1;
    my $s0 = serial($CRT);
    my $r = Exec::Rotation::rotate(config => \%CONFIG);
    ok $r->{rotated}, 'rotation 1';
    is status('A'), 'pending', 'A missed it: pending';
    is_deeply kept(), [ $s0 ], 'one kept pair, the replaced serial';
    ok -f "$CRT.$s0" && -f "$KEY.$s0", "named $CRT.<serial> and $KEY.<serial>";
    is serial("$CRT.$s0"), $s0, 'the kept certificate has that serial';
    is((stat "$KEY.$s0")[2] & 07777, (stat $KEY)[2] & 07777, 'the kept key has the served key\'s mode');
    is((stat "$KEY.$s0")[4], (stat $KEY)[4], '... and owner');
    ok !-e "$CRT.prev" && !-e "$KEY.prev", 'no .prev pair';
};

subtest 'between: an agent paired between two rotations and offline across the second' => sub {
    my $s0 = (kept())->[0];
    my $s1 = serial($CRT);
    pair('B');                               # pins S1
    is rec('B')->{dispatcher_serial}, $s1, 'B pins the served serial S1';
    $OFF{B} = 1;
    @CALLS = ();
    my $r = Exec::Rotation::rotate(config => \%CONFIG);
    ok $r->{rotated}, 'rotation 2 (A still pending: within its overlap)';
    my $s2 = serial($CRT);
    is status($_), 'pending', "$_ pending" for qw(A B);
    is_deeply kept(), [ sort $s0, $s1 ], 'both pinned pairs are kept: S0 (A) and S1 (B)';
    is_deeply Exec::Rotation::pinned_serials(\%CONFIG), { $s0 => ['A'], $s1 => ['B'] }, 'pinned_serials';

    # B comes back within the overlap: the retry (maintain, the check loop).
    delete $OFF{B};
    @CALLS = ();
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    my @b = calls_for('B');
    is scalar(@b), 1, 'B: one attempt';
    is $b[0]{cert}, "$CRT.$s1", 'B is reached with the pair whose serial it pins (S1)';
    is status('B'), 'current', 'B moved to the current serial';
    is rec('B')->{dispatcher_serial}, $s2, '... S2';
    ok $TRUST{B}{$s2}, 'B trusts S2';
    is_deeply kept(), [ $s0 ], 'S1 deleted: no agent pins it; S0 kept for A';
    ok((grep { $_->[1]{SERIAL} eq $s1 } logged('kept-pair-delete')), 'ACTION=kept-pair-delete SERIAL=S1');

    # A likewise.
    delete $OFF{A};
    @CALLS = ();
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    my @a = calls_for('A');
    is $a[0]{cert}, "$CRT.$s0", 'A is reached with S0';
    is status('A'), 'current', 'A moved to the current serial';
    is_deeply kept(), [], 'after both moved, the kept pairs are deleted';
};

subtest 'stale: a pair kept only for an agent that goes stale is deleted' => sub {
    pair('C');
    my $sc = serial($CRT);
    $OFF{C} = 1;
    Exec::Rotation::rotate(config => \%CONFIG);
    is status('C'), 'pending', 'C pending';
    is_deeply kept(), [ $sc ], 'its pair is kept';
    Exec::Rotation::expire_stale_agents(config => \%CONFIG);
    is_deeply kept(), [ $sc ], 'not while it is pending within the overlap';
    my $st = rstate();
    $st->{overlap_expires} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(time - 60));
    spit($CONFIG{rotation_file}, encode_json($st));
    is Exec::Rotation::expire_stale_agents(config => \%CONFIG), 1, 'the overlap closes: one stale';
    is status('C'), 'stale', 'C stale';
    is_deeply kept(), [], 'its pair is deleted';
    unpair(qw(A B C));
};

subtest 'unreadable registry: nothing kept is deleted' => sub {
    plan skip_all => 'root reads a mode-000 directory' if $> == 0;
    pair('R');
    my $s = serial($CRT);
    $OFF{R} = 1;
    Exec::Rotation::rotate(config => \%CONFIG);
    is_deeply kept(), [ $s ], 'its pair is kept';
    @log = ();
    chmod 0000, $REG or die "chmod: $!";
    my $n = Exec::Rotation::prune_kept_pairs(\%CONFIG);
    chmod 0700, $REG or die "chmod: $!";
    is $n, 0, 'prune deletes nothing';
    is_deeply kept(), [ $s ], 'the pair R pins is still there';
    my @w = logged('kept-pair-prune-skipped');
    is scalar(@w), 1, 'ACTION=kept-pair-prune-skipped';
    is $w[0][1]{REASON}, 'registry-unreadable', '... REASON=registry-unreadable';
    unpair('R');
    Exec::Rotation::prune_kept_pairs(\%CONFIG);
    is_deeply kept(), [], 'readable again and unpinned: deleted';
};

subtest 'unknown: an agent whose pinned serial is not recorded gets the previous pair' => sub {
    pair('U', dispatcher_serial => '');
    $OFF{U} = 1;
    my $s = serial($CRT);
    Exec::Rotation::rotate(config => \%CONFIG);
    is_deeply kept(), [ $s ], 'the previous pair is kept for it';
    is_deeply [ Exec::Rotation::pair_for_agent(\%CONFIG, rec('U')) ], [ "$CRT.$s", "$KEY.$s" ],
        'pair_for_agent: the previous pair, as before 0.14.30';
    delete $OFF{U};
    @CALLS = ();
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    is((calls_for('U'))[0]{cert}, "$CRT.$s", 'reached with it');
    is status('U'), 'current', 'U current';
    is_deeply kept(), [], 'then deleted';
    unpair('U');
};

subtest 'upgrade: a 0.14.29 .prev pair is renamed to its serial and used' => sub {
    pair('P');
    my $s = serial($CRT);
    $OFF{P} = 1;
    Exec::Rotation::rotate(config => \%CONFIG);
    # The state 0.14.29 leaves: the kept pair as .prev.
    rename "$CRT.$s", "$CRT.prev" or die;
    rename "$KEY.$s", "$KEY.prev" or die;
    is_deeply kept(), [], 'no pair under a serial name';
    is_deeply [ Exec::Rotation::pair_for_agent(\%CONFIG, rec('P')) ], [ "$CRT.prev", "$KEY.prev" ],
        'before the rename the .prev pair is found by its serial';
    delete $OFF{P};
    @CALLS = ();
    @log = ();
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    ok !-e "$CRT.prev" && !-e "$KEY.prev", 'the .prev pair is gone';
    ok((grep { $_->[1]{SERIAL} eq $s } logged('kept-pair-migrate')), 'ACTION=kept-pair-migrate');
    is((calls_for('P'))[0]{cert}, "$CRT.$s", 'P reached with it, renamed to its serial');
    is status('P'), 'current', 'P current';
    is_deeply kept(), [], 'then deleted';

    # A .prev whose serial pair exists already: the copy goes.
    $OFF{P} = 1;
    my $s2 = serial($CRT);
    Exec::Rotation::rotate(config => \%CONFIG);
    copy("$CRT.$s2", "$CRT.prev") or die;
    copy("$KEY.$s2", "$KEY.prev") or die;
    Exec::Rotation::prune_kept_pairs(\%CONFIG);
    ok !-e "$CRT.prev", 'a duplicate .prev is removed';
    is_deeply kept(), [ $s2 ], 'the pair under its serial stays (P pins it)';
};

subtest 'doctor: kept pairs and one past its notAfter' => sub {
    my ($s) = @{ kept() };
    my @f = grep { $_->{check} =~ /^kept-pair/ } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    is_deeply [ map { "$_->{severity} $_->{check}" } @f ], [ 'note kept-pairs' ], 'a note' or diag explain \@f;
    like $f[0]{what}, qr/\A1 dispatcher certificate kept for agents that have not taken the current serial: serial \Q$s\E \(P\)\./,
        'count, serial and the agent that pins it';
    no warnings 'redefine';
    my $real = \&Exec::CertInfo::expiry_from_path;
    local *Exec::CertInfo::expiry_from_path = sub {
        $_[0] eq "$CRT.$s" ? 'Jan  1 00:00:00 2020 GMT' : $real->(@_) };
    @f = grep { $_->{check} eq 'kept-pair-expired' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    is scalar(@f), 1, 'expired: a problem';
    is $f[0]{severity}, 'problem', '... severity problem';
    like $f[0]{what}, qr/\AThe kept dispatcher certificate \Q$CRT.$s\E \(serial \Q$s\E\) expired on Jan  1 00:00:00 2020 GMT: it can no longer reach P, which pins it\./,
        '... naming it and the agent';
    like $f[0]{fix}, qr/request-pairing/, '... fixed by re-pairing';
    unpair('P');
    Exec::Rotation::prune_kept_pairs(\%CONFIG);
    is_deeply kept(), [], 'unregistered: its pair is deleted';
};

subtest 'adoption: the serial a key change delivered is the one recorded' => sub {
    pair('K', cert_algorithm => 'ml-dsa', serial_status => 'current', dispatcher_serial => 'aa11');
    Exec::Registry::update_cert_state(hostname => 'K', registry_dir => $REG,
        staged_algorithm => 'rsa', key_change_serial => serial($CRT));
    Exec::Registry::set_cert_algorithm(hostname => 'K', algorithm => 'rsa', registry_dir => $REG,
        presented => serial($CRT));
    is rec('K')->{dispatcher_serial}, serial($CRT), 'dispatcher_serial: the serial delivered';
    is status('K'), 'current', 'current: it is the one presented';

    pair('K2', cert_algorithm => 'ml-dsa', dispatcher_serial => 'aa11');
    Exec::Registry::update_cert_state(hostname => 'K2', registry_dir => $REG,
        staged_algorithm => 'rsa', key_change_serial => 'bb22');
    Exec::Registry::set_cert_algorithm(hostname => 'K2', algorithm => 'rsa', registry_dir => $REG,
        presented => serial($CRT));
    is rec('K2')->{dispatcher_serial}, 'bb22', 'a serial no longer presented is recorded';
    is status('K2'), 'unknown', '... unknown (the next broadcast reaches it)';
    unpair(qw(K K2));
};

subtest 'serial-status: each agent under the rotation of its own algorithm' => sub {
    pair('r1');
    pair('moved', cert_algorithm => 'ml-dsa');
    Exec::Registry::update_cert_state(hostname => 'moved', registry_dir => $REG,
        staged_algorithm => 'rsa', key_change_serial => serial($CRT));
    Exec::Registry::set_cert_algorithm(hostname => 'moved', algorithm => 'rsa', registry_dir => $REG,
        presented => serial($CRT));
    pair('m1', cert_algorithm => 'ml-dsa', dispatcher_serial => 'cc33');
    my $mfile = "$TMP/rotation-mldsa.json";
    spit($mfile, encode_json({ current_serial => 'cc33', previous_serial => 'dd44',
        rotated_at => '2026-12-08T08:00:00Z', overlap_expires => '2027-01-07T08:00:00Z' }));
    no warnings 'redefine';
    # serial-status reads the default places; here they are the test's.
    my $load = \&Exec::Rotation::load_state;
    local *Exec::Rotation::load_state = sub {
        my %o = @_;
        my $state = $Exec::Paths::DISPATCHER_STATE_DIR;
        my $p = $o{path} // "$state/rotation.json";
        $load->(path => $p eq "$state/rotation.json" ? $CONFIG{rotation_file}
                      : $p eq "$state/rotation-mldsa.json" ? $mfile
                      : die "unexpected path $p");
    };
    my $list = \&Exec::Registry::list_agents;
    local *Exec::Registry::list_agents = sub { my %o = @_; $o{registry_dir} //= $REG; $list->(%o) };

    my $out = '';
    { local *STDOUT; open STDOUT, '>', \$out or die; main::mode_serial_status({}) }
    note $out;
    my ($rsa, $ml) = split /^(?=ML-DSA current serial:)/m, $out;
    like $rsa, qr/^Current serial:  \Q${\ rstate()->{current_serial}}\E$/m, 'RSA section first';
    like $rsa, qr/^moved\s+current\s/m, 'the agent moved back to RSA: under RSA, current';
    like $rsa, qr/^r1\s/m, 'r1 under RSA';
    unlike $rsa, qr/^m1\s/m, 'm1 not under RSA';
    like $ml, qr/^ML-DSA current serial:  cc33$/m, 'then the ML-DSA section';
    like $ml, qr/^m1\s+current\s/m, 'm1 under ML-DSA';
    unlike $ml, qr/^(?:moved|r1)\s/m, 'no RSA agent under ML-DSA';

    $out = '';
    { local *STDOUT; open STDOUT, '>', \$out or die; main::mode_serial_status({ json => 1 }) }
    my $j = decode_json($out);
    is_deeply [ sort map { $_->{hostname} } @{ $j->{algorithms}{rsa}{agents} } ], [ qw(moved r1) ],
        '--json: algorithms.rsa.agents';
    is_deeply [ map { $_->{hostname} } @{ $j->{algorithms}{'ml-dsa'}{agents} } ], [ 'm1' ],
        '--json: algorithms.ml-dsa.agents';
    is $j->{algorithms}{'ml-dsa'}{state}{current_serial}, 'cc33', '--json: each with its own state';
    is $j->{mldsa_state}{current_serial}, 'cc33', '--json: mldsa_state kept';
    is scalar @{ $j->{agents} }, 3, '--json: agents kept (every agent)';

    # The grouping itself, from the library (T-033 moved it out of the CLI).
    my $st = Exec::Rotation::serial_status();
    is_deeply $st->{algorithms}, [ 'rsa', 'ml-dsa' ], 'serial_status: both rotations shown';
    is_deeply { map { $_ => [ sort map { $_->{hostname} } @{ $st->{on}{$_} } ] } keys %{ $st->{on} } },
        { rsa => [ qw(moved r1) ], 'ml-dsa' => [ 'm1' ] }, 'serial_status: agents by their own algorithm';
    is $st->{state}{'ml-dsa'}{current_serial}, 'cc33', 'serial_status: the ML-DSA state';
    is scalar @{ $st->{agents} }, 3, 'serial_status: every agent';
    unpair(qw(r1 moved m1));
    $st = Exec::Rotation::serial_status();
    is_deeply $st->{algorithms}, [ 'rsa', 'ml-dsa' ], 'serial_status: ML-DSA shown while its rotation is on record';
    local *Exec::Rotation::load_state = sub { undef };
    is_deeply Exec::Rotation::serial_status()->{algorithms}, [ 'rsa' ],
        'serial_status: no ML-DSA rotation and no ML-DSA agent: RSA only';
};

subtest 'ML-DSA: the kept pairs are named after the ML-DSA certificate' => sub {
    plan skip_all => 'this host cannot make ML-DSA certificates' unless Exec::CertAlg::mldsa_supported();
    my $ctx = Exec::Rotation::_ctx(\%CONFIG, 'ml-dsa');
    is_deeply [ Exec::Rotation::kept_pair_paths($ctx, 'AB12') ],
        [ "$D/dispatcher-mldsa.crt.ab12", "$D/dispatcher-mldsa.key.ab12" ], 'dispatcher-mldsa.crt.<serial>';
};

done_testing;
