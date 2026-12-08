#!/usr/bin/perl
# T-165 end to end: an agent paired between two rotations and offline across
# the second is still reached when it comes back within the overlap, with the
# dispatcher certificate whose serial it pins; and so is an agent that missed
# both. One dispatcher (this process: the real ctrl-exec-dispatcher's maintain
# with a real ctrl-exec.conf, cert_days 1 shorter than cert_renewal_days, so
# every maintain rotates) and real agents (bin/ctrl-exec-agent serve).
#
# For each algorithm (ML-DSA, then RSA):
#   A offline; maintain (rotation 1): A pending, pins S0; S0 kept
#   B pairs (pins S1); B offline; maintain (rotation 2): S0 and S1 kept
#   B back; maintain: B reached with S1 and moved to the current serial; S1 gone
#   A back; maintain: A reached with S0 and moved; no pair kept
#   C offline; maintain: its pair kept; the overlap closes: C stale, pair gone
#
# On 0.14.29 rotation 2 keeps only S0 ('.prev'); B pins S1 and refuses the
# dispatcher when it comes back ("forbidden: serial mismatch").
#
# Every agent is started through ChildGuard (AgentRig) and stopped at the end;
# every subprocess runs under a timeout. At most four agents run at once.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Copy qw(copy);
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(decode_json encode_json);
use POSIX qw(strftime);

use NoSyslog ();
use ChildGuard ();
use AgentRig ();
use Exec::CA ();
use Exec::CertAlg ();
use Exec::CertInfo ();
use Exec::Engine ();
use Exec::Registry ();
use Exec::Rotation ();
use Exec::RunStore ();

plan skip_all => 'openssl not available' unless AgentRig::available();

BEGIN { *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') } }
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}

ChildGuard::deadline(900);
local $SIG{ALRM} = sub { die "timed out\n" };
alarm 900;

sub slurp { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> }
sub spit  { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }
sub serial { lc(Exec::CertInfo::serial_from_path($_[0]) // '') }

# --- the dispatcher ----------------------------------------------------------
my $D = ChildGuard::dir(tempdir(CLEANUP => 1));
my $C = "$D/disp";
mkdir $C or die;
mkdir "$D/reg" or die;
Exec::CA::generate_ca(ca_dir => $C, bits => 2048, days => 3650, id => 'disp1');
Exec::CA::generate_dispatcher_cert(ca_dir => $C, bits => 2048, days => 400,
    cert => "$C/dispatcher.crt", key => "$C/dispatcher.key");
my $ME = scalar getpwuid($<);

my %conf = (cert => "$C/dispatcher.crt", key => "$C/dispatcher.key", ca => "$C/ca.crt",
    ca_dir => $C, registry_dir => "$D/reg", rotation_file => "$D/rotation.json",
    dispatcher_id => 'disp1', service_user => $ME,
    cert_days => 1, cert_renewal_days => 90, cert_overlap_days => 30, cert_algorithm => 'rsa');
my $CONF = "$C/ctrl-exec.conf";
sub write_conf {
    my (%o) = @_;
    %conf = (%conf, %o);
    spit($CONF, join '', map { "$_ = $conf{$_}\n" } sort keys %conf);
    return Exec::DispatcherConfig::load_config($CONF);
}
# The dispatcher's own _load_config reads this test's ctrl-exec.conf, never the
# host's; a config from anywhere else stops the test (as in
# t/cert-algorithm-adoption-e2e.t).
{
    no warnings qw(redefine once);
    *Exec::DispatcherConfig::conf_path = sub { $CONF };
    my $load = \&Exec::DispatcherConfig::load_config;
    *Exec::DispatcherConfig::load_config = sub {
        BAIL_OUT("config outside the test: $_[0]") unless $_[0] eq $CONF;
        return $load->(@_);
    };
}
write_conf();
sub config { Exec::DispatcherConfig::load_config($CONF) }

# maintain reads the registry at its default place; here it is the test's.
{
    no warnings qw(redefine once);
    my $list = \&Exec::Registry::list_agents;
    *Exec::Registry::list_agents = sub { my %o = @_; $o{registry_dir} //= "$D/reg"; $list->(%o) };
    my $resolve = \&Exec::Registry::resolve_dispatch;
    *Exec::Registry::resolve_dispatch = sub { my ($r, %o) = @_; $o{registry_dir} //= "$D/reg"; $resolve->($r, %o) };
    *Exec::RunStore::purge = sub { 0 };
}

sub maintain {
    %Exec::CertAlg::CREATED = ();
    my $out = '';
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        eval { main::mode_maintain({}); 1 } or do { die $@ unless ref $@ eq 'Test::Exit' };
    }
    note $out;
    return $out;
}

# --- the agents --------------------------------------------------------------
require Exec::Agent::AgentPairing;
my %rig;
# An agent as pairing leaves it now: it trusts the serial this dispatcher
# presents for its algorithm, recorded as current.
sub make_agent {
    my ($name, $alg, @preload) = @_;
    my $rig = AgentRig->new(allowlist => "hello = /bin/true\n");
    my $d = $rig->{dir};
    my $pair = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => $name,
        ($alg eq 'rsa' ? (bits => 3072) : (algorithm => 'ml-dsa')));
    spit("$d/agent.key", $pair->{key_pem});
    chmod 0600, "$d/agent.key";
    spit("$d/agent.crt", Exec::CA::sign_csr(csr_pem => $pair->{csr_pem}, ca_dir => $C,
        days => 30, expected_cn => $name, algorithm => $alg));
    my ($ca, $crt) = $alg eq 'rsa' ? ("$C/ca.crt", "$C/dispatcher.crt")
                                   : ("$C/ca-mldsa.crt", "$C/dispatcher-mldsa.crt");
    copy($ca, $rig->{ca_file}) or die;
    my $s = serial($crt);
    spit("$d/dispatchers", AgentRig::fingerprint($ca) . " $s disp1\n");
    $rig->{preload} = [ @preload ];
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => $rig->{port},
        lookup_by => 'ip', agent_cn => $name, cert_algorithm => $alg, registry_dir => "$D/reg",
        dispatcher_serial => $s, serial_status => 'current', mldsa => ($alg eq 'rsa' ? 0 : 1));
    ok $rig->start, "$name started" or diag $rig->log_text;
    $rig{$name} = $rig;
    return $rig;
}
sub entry { { name => $_[0], target => "127.0.0.1:$rig{$_[0]}{port}" } }
sub rec   { Exec::Registry::get_agent(hostname => $_[0], registry_dir => "$D/reg") }
sub reachable {
    my ($name, $alg, $what) = @_;
    my $p = Exec::Engine::ping_all(hosts => [ entry($name) ], config => config(), renew => 0)->[0];
    is $p->{status}, 'ok', "$what: $name answers a ping" or diag explain $p;
    unlike $p->{error} // '', qr/serial mismatch/, "$what: no serial mismatch";
    is $p->{cert_algorithm}, $alg, "$what: $name on $alg";
    my $r = Exec::Engine::dispatch_all(hosts => [ entry($name) ], script => 'hello', config => config())->[0];
    is $r->{exit}, 0, "$what: a run on $name" or diag explain $r;
}
sub trusts { my ($name, $s) = @_; return slurp("$rig{$name}{dir}/dispatchers") =~ /^\S+ \Q$s\E disp1$/mi }
sub kept   { my ($alg) = @_; [ map { $_->{serial} } @{ Exec::Rotation::kept_pairs(Exec::Rotation::_ctx(config(), $alg)) } ] }
sub drop   { for (@_) { $rig{$_}->stop; delete $rig{$_}; unlink "$D/reg/$_.json" } }

sub kept_pairs_case {
    my ($alg) = @_;
    my $p   = $alg eq 'rsa' ? 'r' : 'm';
    my $crt = $alg eq 'rsa' ? "$C/dispatcher.crt" : "$C/dispatcher-mldsa.crt";
    my ($A, $B, $Cn) = ("${p}a", "${p}b", "${p}c");

    make_agent($A, $alg);
    reachable($A, $alg, 'paired');
    my $s0 = serial($crt);
    $rig{$A}->stop;

    maintain();
    my $s1 = serial($crt);
    isnt $s1, $s0, 'rotation 1';
    is rec($A)->{serial_status}, 'pending', 'A missed it: pending';
    is_deeply kept($alg), [ $s0 ], 'S0 kept (A pins it)';
    ok -f "$crt.$s0", "kept as $crt.<serial>";

    make_agent($B, $alg);                 # paired after rotation 1: pins S1
    reachable($B, $alg, 'B paired between the rotations');
    $rig{$B}->stop;

    maintain();
    my $s2 = serial($crt);
    isnt $s2, $s1, 'rotation 2 (both offline)';
    is rec($_)->{serial_status}, 'pending', "$_ pending" for $A, $B;
    is_deeply kept($alg), [ sort $s0, $s1 ], 'S0 (A) and S1 (B) kept';

    ok $rig{$B}->start, 'B comes back within the overlap';
    maintain();
    my $s3 = serial($crt);
    reachable($B, $alg, 'B back');
    ok trusts($B, $s3), 'B was sent the current serial';
    is rec($B)->{serial_status}, 'current', 'B current';
    is lc(rec($B)->{dispatcher_serial}), $s3, 'B pins the current serial';
    is_deeply kept($alg), [ $s0 ], 'S1 deleted (no agent pins it); S0 kept for A';

    ok $rig{$A}->start, 'A comes back within the overlap';
    maintain();
    my $s4 = serial($crt);
    reachable($A, $alg, 'A back');
    reachable($B, $alg, 'B still');
    ok trusts($A, $s4), 'A was sent the current serial';
    is rec($A)->{serial_status}, 'current', 'A current';
    is_deeply kept($alg), [], 'after both moved, no pair is kept';

    # Stale: an agent offline past the overlap.
    make_agent($Cn, $alg);
    my $sc = serial($crt);
    $rig{$Cn}->stop;
    maintain();
    is rec($Cn)->{serial_status}, 'pending', 'C pending';
    is_deeply kept($alg), [ $sc ], "C's pair kept";
    my $sf = Exec::Rotation::state_path(config(), $alg);
    my $st = decode_json(slurp($sf));
    $st->{overlap_expires} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(time() - 60));
    spit($sf, encode_json($st));
    Exec::Rotation::expire_stale_agents(config => config());
    is rec($Cn)->{serial_status}, 'stale', 'the overlap closed: C stale';
    is_deeply kept($alg), [], "C's pair deleted";

    drop($A, $B, $Cn);
}

subtest 'ML-DSA' => sub {
    plan skip_all => 'this host cannot make ML-DSA certificates (OpenSSL 3.5 or later needed)'
        unless Exec::CertAlg::mldsa_supported();
    # The ML-DSA files are made by this run and not rotated in it; the RSA
    # certificate (400 days) is not due: only the ML-DSA one rotates.
    write_conf(cert_algorithm => 'ml-dsa', cert_renewal_days => 90);
    maintain();
    ok -f "$C/dispatcher-mldsa.crt", 'the ML-DSA dispatcher certificate exists';
    kept_pairs_case('ml-dsa');
};

subtest 'RSA' => sub {
    # cert_renewal_days 500: the RSA certificate (400 days, then 1) is due in
    # every run.
    write_conf(cert_algorithm => 'rsa', cert_renewal_days => 500);
    kept_pairs_case('rsa');
};

$_->stop for values %rig;
alarm 0;
done_testing;
