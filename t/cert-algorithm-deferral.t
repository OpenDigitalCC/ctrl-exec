#!/usr/bin/perl
# t/cert-algorithm-deferral.t
#
# T-164: no rotation of a dispatcher certificate strands a staged key change.
#
#   1 record      the registry keeps the serial a key change delivered
#                 (key_change_serial), and forgets it on adoption or when
#                 nothing is staged
#   2 deferral    a rotation of algorithm X due while an agent has a key change
#                 to X staged waits (ACTION=rotate-deferred, maintain, doctor);
#                 the RSA mirror; an interrupted rotation is still finished;
#                 rotate-cert refuses with the agents named, --force rotates and
#                 delivers the key change again
#   3 re-delivery a staged change whose serial is not presented (forced
#                 rotation, or 0.14.28, which recorded none) is delivered
#                 again, in its own algorithm; an agent that adopted with a
#                 serial still kept (<cert>.<serial>, T-165) is reached with
#                 that pair; the
#                 retire of a serial a staged change pins waits; a broadcast
#                 refused with the previous pair is sent with the served one
#                 before the switch
#   4 created     an ML-DSA certificate made in this run is not rotated in it
#   5 mismatch    an agent refusing the dispatcher's serial is recorded and is
#                 a doctor problem naming the serial it pins and the re-pair

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(decode_json encode_json);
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
Exec::CA::generate_dispatcher_cert(ca_dir => $D, bits => 2048, days => 400,
    cert => "$D/dispatcher.crt", key => "$D/dispatcher.key");
chmod 0600, "$D/ca.key";
my %CONFIG = (cert => "$D/dispatcher.crt", key => "$D/dispatcher.key", ca => "$D/ca.crt",
              ca_dir => $D, registry_dir => $REG, rotation_file => "$TMP/rotation.json",
              cert_days => 400, cert_renewal_days => 90, cert_overlap_days => 30,
              cert_algorithm => 'ml-dsa', service_user => $ME);
Exec::CertAlg::configure(\%CONFIG);
Exec::CertAlg::ensure_dispatcher_files(\%CONFIG, dispatcher_id => 'd1');
%Exec::CertAlg::CREATED = ();   # the setup's run is over; subtest 4 sets it itself
my $MCRT = "$D/dispatcher-mldsa.crt";
my $MKEY = "$D/dispatcher-mldsa.key";

sub set_alg { $CONFIG{cert_algorithm} = $_[0]; Exec::CertAlg::configure(\%CONFIG) }
sub serial  { lc(Exec::CertInfo::serial_from_path($_[0]) // '') }
sub reg {
    my ($name, %o) = @_;
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => 7443,
        agent_cn => $name, registry_dir => $REG, mldsa => 1, serial_status => 'current', %o);
}
sub rec   { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $REG) }
sub state { Exec::Registry::update_cert_state(hostname => shift, registry_dir => $REG, @_) }
sub unreg { unlink "$REG/$_.json" for @_ }
sub due_mldsa {   # an ML-DSA dispatcher certificate inside cert_renewal_days
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, algorithm => 'ml-dsa', cert => $MCRT,
        key => $MKEY, days => 30, force => 1, key_owner => $ME);
}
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

my (@CALLS, %FAIL);
{
    no warnings qw(redefine once);
    *Exec::Engine::rotate_all = sub {
        my %o = @_;
        my @names = map { $_->{name} } @{ $o{hosts} };
        my ($mcrt) = Exec::CertAlg::dispatcher_pair($o{config}, 'ml-dsa');
        push @CALLS, { hosts => [ sort @names ], serial => $o{serial}, action => $o{action},
                       cert => $o{config}{cert}, mldsa_cert => $mcrt };
        return [ map {
            my $f = $FAIL{$_};
            $f && $f->($o{config}) ? { host => $_, exit => -1, error => 'forbidden: serial mismatch' }
                                   : { host => $_, exit => 0 }
        } @names ];
    };
}

subtest '1 record: the delivered serial is kept until adoption' => sub {
    reg('a1', cert_algorithm => 'rsa');
    state('a1', staged => 'Jan  1 00:00:00 2099 GMT', staged_algorithm => 'ml-dsa',
          key_change_serial => 'ABC123');
    is rec('a1')->{key_change_serial}, 'abc123', 'recorded, lower case';
    is rec('a1')->{cert_algorithm_staged}, 'ml-dsa', 'with the staged algorithm';
    state('a1', clear_staged => 1);
    ok !exists rec('a1')->{key_change_serial}, 'forgotten when nothing is staged';
    state('a1', staged_algorithm => 'ml-dsa', key_change_serial => 'abc123');
    Exec::Registry::set_cert_algorithm(hostname => 'a1', algorithm => 'ml-dsa', registry_dir => $REG);
    ok !exists rec('a1')->{key_change_serial}, 'forgotten on adoption';
    unreg('a1');
};

subtest '2 deferral: no rotation while a key change to it is staged' => sub {
    due_mldsa();
    my $cur = serial($MCRT);
    reg('m0', cert_algorithm => 'ml-dsa');
    reg('s1', cert_algorithm => 'rsa');
    state('s1', staged_algorithm => 'ml-dsa', key_change_serial => $cur);
    is_deeply Exec::Rotation::staged_agents(\%CONFIG, 'ml-dsa'), ['s1'], 'staged_agents';
    @log = (); @CALLS = ();
    my $r = Exec::Rotation::check_and_rotate(config => \%CONFIG);
    ok !$r->{mldsa}{rotated}, 'the due ML-DSA rotation does not run';
    is_deeply $r->{mldsa}{deferred}, { reason => 'key-change-staged', agents => ['s1'] }, 'deferred, naming s1';
    is serial($MCRT), $cur, 'the presented serial is still the one s1 was sent';
    my ($l) = logged('rotate-deferred');
    is_deeply [ @{ $l->[1] }{qw(ALGORITHM REASON AGENTS)} ], ['ml-dsa', 'key-change-staged', 's1'],
        'ACTION=rotate-deferred ALGORITHM=ml-dsa REASON=key-change-staged AGENTS=s1';
    is_deeply \@CALLS, [], 'nothing broadcast';

    is Exec::Rotation::deferral_text('ml-dsa', $r->{mldsa}{deferred}),
        'ML-DSA certificate rotation deferred: a key change to ml-dsa is staged on s1 (not yet adopted);'
        . ' it rotates once they have adopted it (they restart within the hour; the next maintain or'
        . ' ced ping that reaches them records it)', 'the maintain line';

    # doctor
    my ($n) = grep { $_->{check} eq 'rotation-deferred' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    ok $n, 'doctor: rotation-deferred';
    like $n->{what}, qr/\AThe ML-DSA dispatcher certificate is due for rotation \(\d+ days left\) and waits: a key change to ml-dsa is staged on s1/,
        'doctor: names the agent';
    is $n->{severity}, 'note', 'doctor: a note';

    # rotate-cert refuses, naming s1; --force rotates and re-delivers
    no warnings 'redefine';
    local *main::_load_config = sub { \%CONFIG };
    my @redelivered;
    local *Exec::Engine::redeliver_key_changes = sub { my ($c, $n) = @_; push @redelivered, @$n;
        [ map { { host => $_, redelivered => 1 } } @$n ] };
    my ($out, $err) = run_capture(sub { main::mode_rotate_cert({ algorithm => 'ml-dsa' }) });
    is $err, 'Rotation refused: a key change to ml-dsa is staged on s1 and not yet adopted: they pin'
        . ' the serial of the current certificate, and a rotation now would leave them refusing this'
        . ' dispatcher. Wait until they have adopted it (maintain says so), or run rotate-cert'
        . " --algorithm ml-dsa --force, which delivers their key change again with the new serial.\n",
        'rotate-cert refuses, naming s1';
    is serial($MCRT), $cur, 'nothing rotated';
    ($out, $err) = run_capture(sub { main::mode_rotate_cert({ algorithm => 'ml-dsa', force => 1 }) });
    is $err, undef, '--force rotates';
    isnt serial($MCRT), $cur, 'a new serial';
    is_deeply \@redelivered, ['s1'], '--force delivers the key change again to s1';
    like $out, qr/^Key change delivered again to s1 with the new serial\.$/m, 'and says so';
    unreg('m0', 's1');
};

subtest '2 deferral: the RSA mirror, and an interrupted rotation' => sub {
    reg('back', cert_algorithm => 'ml-dsa');
    state('back', staged_algorithm => 'rsa', key_change_serial => serial($CONFIG{cert}));
    my $r = Exec::Rotation::check_and_rotate(config => { %CONFIG, cert_renewal_days => 500 });
    ok !$r->{rotated}, 'the due RSA rotation waits';
    is_deeply $r->{deferred}{agents}, ['back'], 'for back';
    my $rr = Exec::Rotation::rotate(config => \%CONFIG);
    ok $rr->{refused}, 'rotate (RSA) refused';
    like $rr->{error}, qr/run rotate-cert --force,/, 'the RSA form of the command';

    # An interrupted (staged) rotation is finished regardless.
    unreg('back');
    due_mldsa();
    no warnings 'redefine';
    my $real = \&Exec::Rotation::_switch;
    local *Exec::Rotation::_switch = sub { 0 };
    Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa');
    my $st = Exec::Rotation::load_state(path => "$TMP/rotation-mldsa.json");
    ok $st->{staged}, 'a staged ML-DSA rotation';
    *Exec::Rotation::_switch = $real;
    reg('s2', cert_algorithm => 'rsa');
    state('s2', staged_algorithm => 'ml-dsa', key_change_serial => serial($MCRT));
    $r = Exec::Rotation::check_and_rotate(config => \%CONFIG);
    ok $r->{mldsa}{rotated} && $r->{mldsa}{resumed}, 'finished, not deferred';
    unreg('s2');
};

subtest '2 algorithms: a staged change to ml-dsa keeps the ML-DSA rotation in view' => sub {
    set_alg('rsa');
    reg('only', cert_algorithm => 'rsa');
    is_deeply [ Exec::Rotation::algorithms(\%CONFIG) ], ['rsa'], 'rsa, nothing staged: rsa only';
    state('only', staged_algorithm => 'ml-dsa', key_change_serial => serial($MCRT));
    is_deeply [ Exec::Rotation::algorithms(\%CONFIG) ], ['rsa', 'ml-dsa'], 'a key change to ml-dsa staged: both';
    unreg('only');
    set_alg('ml-dsa');
};

subtest '4 created: not rotated in the run that made it' => sub {
    due_mldsa();
    my $cur = serial($MCRT);
    local $Exec::CertAlg::CREATED{$MCRT} = 1;
    my $r = Exec::Rotation::check_and_rotate(config => \%CONFIG);
    ok !$r->{mldsa}{rotated}, 'not rotated';
    is $r->{mldsa}{deferred}{reason}, 'created-this-run', 'reason created-this-run';
    is serial($MCRT), $cur, 'unchanged';
    is Exec::Rotation::deferral_text('ml-dsa', $r->{mldsa}{deferred}),
        'ML-DSA certificate rotation deferred: the certificate was made in this run; the next run rotates it',
        'the maintain line';
    delete $Exec::CertAlg::CREATED{$MCRT};
    $r = Exec::Rotation::check_and_rotate(config => \%CONFIG);
    ok $r->{mldsa}{rotated}, 'the next run rotates it';
};

subtest '2 maintain: the deferral in the text and --json' => sub {
    due_mldsa();
    reg('s3', cert_algorithm => 'rsa');
    state('s3', staged_algorithm => 'ml-dsa', key_change_serial => serial($MCRT));
    no warnings 'redefine';
    local *main::_load_config = sub { \%CONFIG };
    local *Exec::Registry::list_agents = do {
        my $real = \&Exec::Registry::list_agents;
        sub { my %o = @_; $o{registry_dir} //= $REG; $real->(%o) } };
    local *main::_resolve_dispatch_hosts = sub { [] };
    local *Exec::Engine::ping_all = sub { [] };
    local *Exec::RunStore::purge = sub { 0 };
    my ($text) = run_capture(sub { main::mode_maintain({}) });
    like $text, qr/^ML-DSA certificate rotation deferred: a key change to ml-dsa is staged on s3 /m, 'text';
    my ($json) = run_capture(sub { main::mode_maintain({ json => 1 }) });
    my $j = decode_json($json);
    is_deeply $j->{rotate}{mldsa}{deferred}, { reason => 'key-change-staged', agents => ['s3'] }, 'json';
    unreg('s3');
};

my $LATER = 'Jan  1 00:00:00 2099 GMT';
sub ping_with {
    my (%canned) = @_;
    my @renewed;
    no warnings 'redefine';
    local *Exec::Engine::_fan_out = sub {
        return [ map { { name => $_, target => "$_:7443", result => { %{ $canned{$_} } } } } sort keys %canned ];
    };
    local *Exec::Engine::_renew_one = sub { my %o = @_; push @renewed, [ $o{name}, $o{algorithm} ]; 1 };
    my $r = Exec::Engine::ping_all(hosts => [ sort keys %canned ], config => \%CONFIG);
    return ({ map { $_->{host} => $_ } @$r }, \@renewed);
}

subtest '3 re-delivery: a staged change pinning a serial that is gone' => sub {
    my $cur = serial($MCRT);
    my %up = (status => 'ok', expiry => $LATER, staged => 1, cert_algorithm => 'rsa', mldsa => 1, version => '0.14.29');
    reg($_, cert_algorithm => 'rsa') for qw(fresh old28 forced);
    state('fresh',  staged_algorithm => 'ml-dsa', key_change_serial => $cur);
    state('old28',  staged_algorithm => 'ml-dsa');                       # 0.14.28: no serial recorded
    state('forced', staged_algorithm => 'ml-dsa', key_change_serial => 'deadbeef');
    @log = ();
    my ($by, $renewed) = ping_with(fresh => {%up}, old28 => {%up}, forced => {%up});
    is_deeply $renewed, [ ['forced', 'ml-dsa'], ['old28', 'ml-dsa'] ],
        'delivered again: the stale and the unrecorded one, in ml-dsa; the current one not';
    ok $by->{forced}{redelivered} && $by->{forced}{renewed}, 'marked redelivered';
    ok !$by->{fresh}{renewed}, 'the current one is left alone';
    my @l = logged('key-change-redeliver');
    is scalar(@l), 2, 'ACTION=key-change-redeliver for each';
    is $l[0][1]{SERIAL}, $cur, '... naming the serial delivered now';

    set_alg('rsa');
    ($by, $renewed) = ping_with(forced => {%up});
    is_deeply $renewed, [ ['forced', 'ml-dsa'] ], 'with cert_algorithm = rsa it is still delivered in ml-dsa';
    set_alg('ml-dsa');
    unreg(qw(fresh old28 forced));
};

subtest '3 an adopted agent pinning the kept previous serial is reached with that pair' => sub {
    my $old = serial($MCRT);
    no warnings 'redefine';
    local *Exec::Rotation::_switch = \&Exec::Rotation::_switch;
    @CALLS = ();
    # The key change was delivered with $old; then a forced rotation.
    reg('adopted', cert_algorithm => 'rsa');
    state('adopted', staged_algorithm => 'ml-dsa', key_change_serial => $old);
    Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa', force => 1);
    is serial("$MCRT.$old"), $old, 'the pair the staged change pins is kept';
    local *Exec::Engine::_read_served_cert = sub { { algorithm => 'ml-dsa' } };
    my $a = Exec::Engine::_agent_algorithm(\%CONFIG, 'adopted', '127.0.0.1', 7443);
    is $a->{use}, 'ml-dsa', 'reached on ML-DSA (it serves it)';
    is_deeply $a->{pair}, [ "$MCRT.$old", "$MKEY.$old" ], 'with the previous pair, whose serial it pins';
    state('adopted', key_change_serial => serial($MCRT));
    $a = Exec::Engine::_agent_algorithm(\%CONFIG, 'adopted', '127.0.0.1', 7443);
    ok !$a->{pair}, 'pinning the current serial: the served pair';

    # Retire waits while a staged change pins the serial to retire.
    state('adopted', key_change_serial => $old);
    my $st = Exec::Rotation::load_state(path => "$TMP/rotation-mldsa.json");
    $st->{overlap_expires} = '2000-01-01T00:00:00Z';
    open my $fh, '>', "$TMP/rotation-mldsa.json" or die; print $fh encode_json($st); close $fh;
    @log = ();
    Exec::Rotation::retire_previous_serial(config => \%CONFIG);
    ok -f "$MCRT.$old", 'retire waits: the previous pair is kept';
    ok((grep { ($_->[1]{AGENTS} // '') eq 'adopted' } logged('serial-retire-deferred')),
        'ACTION=serial-retire-deferred AGENTS=adopted');
    Exec::Registry::set_cert_algorithm(hostname => 'adopted', algorithm => 'ml-dsa', registry_dir => $REG);
    is rec('adopted')->{dispatcher_serial}, $old, 'adopted: it pins the serial its key change delivered';
    Exec::Rotation::retire_previous_serial(config => \%CONFIG);
    ok -f "$MCRT.$old", 'adopted, not yet sent the current serial: its pair is kept (T-165)';
    @CALLS = ();
    Exec::Rotation::broadcast_serial(config => \%CONFIG);
    my ($sent) = grep { grep { $_ eq 'adopted' } @{ $_->{hosts} } } @CALLS;
    is $sent->{mldsa_cert}, "$MCRT.$old", 'the broadcast reaches it with the pair it pins';
    is rec('adopted')->{serial_status}, 'current', '... and moves it to the current serial';
    ok !-f "$MCRT.$old", 'then its pair is deleted';
    unreg('adopted');
};

subtest '3 a broadcast refused with the previous pair is sent with the served one' => sub {
    reg('m1', cert_algorithm => 'ml-dsa');
    reg('late', cert_algorithm => 'ml-dsa');
    due_mldsa();
    # A rotation whose broadcast m1 misses: m1 stays pending, the pair kept.
    {
        local $FAIL{m1} = sub { 1 };
        Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa');
    }
    my $between = serial($MCRT);
    is((rec('m1')->{serial_status}), 'pending', 'm1 pending');
    # late was paired after it: it trusts only the served serial.
    Exec::Registry::update_serials_bulk([ { hostname => 'late', status => 'current' } ], registry_dir => $REG);
    @CALLS = ();
    local $FAIL{late} = sub { ($_[0]{mldsa_cert} // '') ne $MCRT };
    my $r = Exec::Rotation::rotate(config => \%CONFIG, algorithm => 'ml-dsa');
    ok $r->{rotated}, 'rotated';
    my @late = grep { grep { $_ eq 'late' } @{ $_->{hosts} } } @CALLS;
    is scalar(@late), 2, 'late: sent with the kept pair, then again';
    like $late[0]{mldsa_cert}, qr/\A\Q$MCRT\E\.[0-9a-f]+\z/, q(... first with the kept previous pair);
    is $late[1]{mldsa_cert}, $MCRT, '... then with the served one (before the switch)';
    is rec('late')->{serial_status}, 'current', 'late confirmed';
    unreg(qw(m1 late));
};

subtest '5 serial mismatch: recorded, and a doctor problem' => sub {
    reg('strand', cert_algorithm => 'rsa');
    state('strand', staged_algorithm => 'ml-dsa', key_change_serial => '660c47');
    my $res = { status => 'error', error => 'forbidden: serial mismatch' };
    Exec::Engine::_note_cert_state($res, 'strand', \%CONFIG);
    like rec('strand')->{serial_mismatch_at}, qr/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/, 'recorded';
    my ($p) = grep { $_->{check} eq 'agent-serial-mismatch' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    ok $p, 'doctor: agent-serial-mismatch';
    is $p->{severity}, 'problem', 'a problem';
    like $p->{what}, qr/\AAgent 'strand' refuses this dispatcher: forbidden: serial mismatch \(since \S+\)\. It pins dispatcher serial 660c47, and this dispatcher presents \Q${\ serial($MCRT)}\E on ML-DSA and no longer has the certificate it pins\.\z/,
        'names the agent, the serial it pins, and what is presented';
    like $p->{fix}, qr/\Are-pair it: sudo ctrl-exec-dispatcher pairing-mode; on strand: sudo ctrl-exec-agent request-pairing --dispatcher \S+ --rekey; then: sudo ctrl-exec-dispatcher approve <reqid>; then on strand: sudo systemctl restart ctrl-exec-agent \(so it serves the new certificate\)\z/,
        'the re-pair';
    state('strand', clear_staged => 1);
    ($p) = grep { $_->{check} eq 'agent-serial-mismatch' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG);
    like $p->{what}, qr/It pins a dispatcher serial this dispatcher did not record \(a key change delivered by 0\.14\.28\)/,
        'a 0.14.28 key change: said so';
    Exec::Registry::update_serials_bulk([ { hostname => 'strand', status => 'pending' } ], registry_dir => $REG);
    ok !(grep { $_->{check} eq 'agent-serial-mismatch' } Exec::Doctor::Dispatcher::_rotation_checks(\%CONFIG)),
        'pending in a rotation (retried with the kept pair): not this problem';
    Exec::Engine::_note_cert_state({ status => 'ok', expiry => $LATER, staged => 0 }, 'strand', \%CONFIG);
    ok !exists rec('strand')->{serial_mismatch_at}, 'a ping that works clears it';
    unreg('strand');
};

done_testing();
