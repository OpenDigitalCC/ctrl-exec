#!/usr/bin/perl
# T-164: a rotation inside the window between a key change's delivery and its
# adoption, end to end, in the sequence the HPS fleet check ran on 0.14.28.
#
# One dispatcher (this process: the real ctrl-exec-dispatcher's maintain, with
# a real ctrl-exec.conf) and two real agents (bin/ctrl-exec-agent serve), the
# second with ML-DSA forced off (NoMldsa).
#
#   switch     cert_days (1) shorter than cert_renewal_days (90), so every
#              ML-DSA dispatcher certificate is due as soon as it is made;
#              cert_algorithm = ml-dsa and one maintain: the ML-DSA files are
#              made, agent1 is sent a key change, and the rotation that is due
#              in the same run must not leave the serial agent1 was sent behind
#   adopt      promote-cert + restart; then a ping is ok on ML-DSA, and a run
#   later      the next maintain rotates the ML-DSA certificate, and the new
#              serial reaches the adopted agent: ping and run still ok
#   rollback   the mirror: cert_algorithm = rsa with the RSA rotation due in
#              the same run as the key change back to RSA; adopt; ping and run;
#              the next maintain rotates the RSA certificate and reaches it
#   agent2     (rsa, cannot take ML-DSA) answers throughout
#
# On 0.14.28 the adopted agent pins the serial delivered before the rotation
# and refuses the dispatcher: "forbidden: serial mismatch".
#
# Every agent is started through ChildGuard and stopped at the end; every
# subprocess runs under a timeout.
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
use JSON qw(decode_json);

use NoSyslog ();
use ChildGuard ();
use AgentRig ();
use Exec::CA ();
use Exec::CertAlg ();
use Exec::CertInfo ();
use Exec::Engine ();
use Exec::Registry ();
use Exec::RunStore ();

plan skip_all => 'openssl not available' unless AgentRig::available();
plan skip_all => 'this host cannot make ML-DSA certificates (OpenSSL 3.5 or later needed)'
    unless Exec::CertAlg::mldsa_supported();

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

# ctrl-exec.conf, as on the HPS dispatcher: cert_days 1, renewal 90.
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
# The dispatcher's own _load_config (which makes the ML-DSA files) reads this
# test's ctrl-exec.conf, never the host's; a config from anywhere else stops
# the test.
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
    # Each maintain is its own process on a host: what one made, it made.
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
my $rsa_ca_fpr = AgentRig::fingerprint("$C/ca.crt");
# An agent as pairing leaves it: on RSA, or (alg ml-dsa) on ML-DSA as pairing
# with cert_algorithm = ml-dsa leaves a capable agent.
sub make_agent {
    my ($name, @preload) = @_;
    my $alg = 'rsa';
    $alg = shift @preload if @preload && $preload[0] eq 'ml-dsa';
    my $rig = AgentRig->new(allowlist => "hello = /bin/true\n");
    my $d = $rig->{dir};
    mkdir "$d/state" or die;
    $rig->set_conf("cert_staging_path = $d/state/agent.crt.staged\n");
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
        dispatcher_serial => $s, serial_status => 'current', mldsa => 1);
    ok $rig->start, "$name started" or diag $rig->log_text;
    return $rig;
}
my %rig = (agent1 => make_agent('agent1'), agent2 => make_agent('agent2', '-MNoMldsa'));
my $d1 = $rig{agent1}{dir};

sub entry { { name => $_[0], target => "127.0.0.1:$rig{$_[0]}{port}" } }
sub ping {
    my ($name) = @_;
    return Exec::Engine::ping_all(hosts => [ entry($name) ], config => config(), renew => 0)->[0];
}
sub run_hello {
    my ($name) = @_;
    return Exec::Engine::dispatch_all(hosts => [ entry($name) ], script => 'hello', config => config())->[0];
}
sub rec { Exec::Registry::get_agent(hostname => $_[0], registry_dir => "$D/reg") }
sub agent_cmd {
    my ($rig, @args) = @_;
    return system('timeout', '60', $^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog',
        "$Bin/../bin/ctrl-exec-agent", '--config', $rig->{conf}, @args) >> 8;
}
# The dispatcher serial a staged key change will pin (the agent's staged set).
sub staged_serial {
    my ($dir) = @_;
    $dir //= $d1;
    my $set = eval { decode_json(slurp("$dir/state/agent.keychange.staged")) } // {};
    return lc(($set->{trust} // {})->{serial} // '');
}
sub adopt {
    my ($rig) = @_;
    $rig->stop;
    is agent_cmd($rig, 'promote-cert'), 0, 'promote-cert';
    ok $rig->start, 'restarted' or diag $rig->log_text;
}
sub reachable {
    my ($name, $alg, $what) = @_;
    my $p = ping($name);
    is $p->{status}, 'ok', "$what: $name answers a ping" or diag explain $p;
    unlike $p->{error} // '', qr/serial mismatch/, "$what: no serial mismatch";
    is $p->{cert_algorithm}, $alg, "$what: $name on $alg";
    my $r = run_hello($name);
    is $r->{exit}, 0, "$what: a run on $name" or diag explain $r;
}

subtest 'rsa: both agents answer' => sub {
    reachable($_, 'rsa', 'before') for qw(agent1 agent2);
};

subtest 'switch: key change and a due rotation in the same maintain run' => sub {
    write_conf(cert_algorithm => 'ml-dsa');
    my $out = maintain();
    ok -f "$C/dispatcher-mldsa.crt", 'the ML-DSA dispatcher certificate was made';
    ok -f "$d1/state/agent.keychange.staged", 'agent1: key change staged';
    is staged_serial(), serial("$C/dispatcher-mldsa.crt"),
        'the serial agent1 was sent is the one the dispatcher presents after the run';
    is rec('agent1')->{key_change_serial}, serial("$C/dispatcher-mldsa.crt"),
        'registry: the serial delivered is recorded';
    unlike $out, qr/ML-DSA certificate rotated/, 'no ML-DSA rotation in that run';
    like $out, qr/^ML-DSA certificate rotation deferred: .*agent1/m, 'maintain says the rotation waits for agent1';
    reachable('agent2', 'rsa', 'switch');

    # A second maintain before adoption: still deferred.
    $out = maintain();
    is staged_serial(), serial("$C/dispatcher-mldsa.crt"), 'still the presented serial after another run';
    unlike $out, qr/ML-DSA certificate rotated/, 'still no rotation while the change is staged';
};

subtest 'adopt: ping ok on ML-DSA, and a run' => sub {
    adopt($rig{agent1});
    is Exec::CertAlg::path_algorithm("$d1/agent.crt"), 'ml-dsa', 'agent1 serves ML-DSA';
    reachable('agent1', 'ml-dsa', 'adopted');
    is Exec::Registry::cert_algorithm(rec('agent1')), 'ml-dsa', 'registry: agent1 ml-dsa';
};

subtest 'later: the next rotation reaches the adopted agent' => sub {
    my $before = serial("$C/dispatcher-mldsa.crt");
    my $out = maintain();
    like $out, qr/^ML-DSA certificate rotated: new serial (\S+)/m, 'the ML-DSA certificate rotated';
    my $after = serial("$C/dispatcher-mldsa.crt");
    isnt $after, $before, 'a new serial is presented';
    like slurp("$d1/dispatchers"), qr/^\S+ \Q$after\E disp1$/mi, 'agent1 was sent it';
    reachable('agent1', 'ml-dsa', 'after the rotation');
    reachable('agent2', 'rsa', 'after the rotation');
    # And once more: rotations keep reaching it.
    maintain();
    reachable('agent1', 'ml-dsa', 'after a second rotation');
};

subtest 'rollback mirror: key change to rsa and a due RSA rotation in one run' => sub {
    # agent3: paired on ML-DSA (as pairing with cert_algorithm = ml-dsa leaves
    # it), so the mirror does not depend on agent1's own move above.
    $rig{agent3} = make_agent('agent3', 'ml-dsa');
    my $d3 = $rig{agent3}{dir};
    reachable('agent3', 'ml-dsa', 'paired on ML-DSA');

    # The RSA dispatcher certificate (400 days) is due with cert_renewal_days 500.
    write_conf(cert_algorithm => 'rsa', cert_renewal_days => 500);
    my $out = maintain();
    for my $n (qw(agent1 agent3)) {
        my $d = $rig{$n}{dir};
        ok -f "$d/state/agent.keychange.staged", "$n: key change back to RSA staged";
        is staged_serial($d), serial("$C/dispatcher.crt"),
            "$n: the RSA serial it was sent is the one the dispatcher presents after the run";
    }
    like $out, qr/^RSA certificate rotation deferred: .*agent3/m, 'maintain says the RSA rotation waits';
    reachable('agent2', 'rsa', 'rollback, before adoption');

    # A forced rotation inside the window: the key changes are delivered again.
    my ($fout, $ferr) = ('', undef);
    {
        local *STDOUT;
        open STDOUT, '>', \$fout or die;
        %Exec::CertAlg::CREATED = ();
        eval { main::mode_rotate_cert({}); 1 } or $ferr = $@;
    }
    like $ferr // '', qr/^Rotation refused: a key change to rsa is staged on agent1, agent3/,
        'rotate-cert refuses while the change is staged';
    my $presented = serial("$C/dispatcher.crt");
    {
        local *STDOUT;
        open STDOUT, '>', \$fout or die;
        eval { main::mode_rotate_cert({ force => 1 }); 1 } or $ferr = $@;
    }
    note $fout;
    isnt serial("$C/dispatcher.crt"), $presented, 'rotate-cert --force rotated the RSA certificate';
    for my $n (qw(agent1 agent3)) {
        like $fout, qr/^Key change delivered again to $n with the new serial\.$/m, "--force: $n delivered again";
        is staged_serial($rig{$n}{dir}), serial("$C/dispatcher.crt"), "$n: its staged change pins the new serial";
    }
    reachable('agent2', 'rsa', 'after the forced rotation');

    for my $n (qw(agent1 agent3)) {
        adopt($rig{$n});
        is Exec::CertAlg::path_algorithm("$rig{$n}{dir}/agent.crt"), 'rsa', "$n serves RSA";
        reachable($n, 'rsa', 'rolled back');
    }

    my $before = serial("$C/dispatcher.crt");
    $out = maintain();
    my $after = serial("$C/dispatcher.crt");
    isnt $after, $before, 'the RSA certificate rotated in the next run';
    for my $n (qw(agent1 agent3)) {
        like slurp("$rig{$n}{dir}/dispatchers"), qr/^\S+ \Q$after\E disp1$/mi, "$n was sent the new RSA serial";
        reachable($n, 'rsa', 'after the RSA rotation');
    }
    reachable('agent2', 'rsa', 'after the RSA rotation');
};

$_->stop for values %rig;
alarm 0;
done_testing;
