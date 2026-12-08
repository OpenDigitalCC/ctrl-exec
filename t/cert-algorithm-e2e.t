#!/usr/bin/perl
# Post-quantum certificates end to end (T-154): one dispatcher (this process,
# Exec::Engine with a real CA made by Exec::CA) and two real agents
# (bin/ctrl-exec-agent serve), one able to take an ML-DSA certificate and one
# with that capability forced off (NoMldsa, as on an OpenSSL older than 3.5).
#
#   rsa       both agents ping on RSA; capability and version recorded
#   ml-dsa    maintain's ping renews: the capable agent gets a key change,
#             staged, the registry still rsa; the other is refused and listed
#   crash     the capable agent killed and started again without adopting:
#             it serves its old set and answers as before
#   adopt     promote-cert + restart: the first ping that sees the ML-DSA
#             certificate marks the agent ml-dsa
#   refusals  an RSA certificate for its name (from this dispatcher's own RSA
#             CA) is refused by the dispatcher; the RSA dispatcher certificate
#             is refused by the agent
#   rotation  the ML-DSA dispatcher certificate rotated (rotate-cert
#             --algorithm ml-dsa, the path maintain takes near expiry): agent1
#             is sent the new serial with the previous certificate and accepts
#             the new one; once the overlap closes the old serial is retired
#             and agent1 refuses it, as on the RSA path; agent2 (rsa) is not
#             contacted and its map is unchanged
#   rollback  cert_algorithm = rsa: the same path takes it back to RSA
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
use IO::Socket::SSL;

use NoSyslog ();
use ChildGuard ();
use AgentRig ();
use Exec::CA ();
use Exec::CertAlg ();
use Exec::CertInfo ();
use Exec::Engine ();
use Exec::Registry ();
use Exec::Rotation ();
use JSON qw(decode_json encode_json);
use POSIX qw(strftime);

plan skip_all => 'openssl not available' unless AgentRig::available();
plan skip_all => 'this host cannot make ML-DSA certificates (OpenSSL 3.5 or later needed)'
    unless Exec::CertAlg::mldsa_supported();

ChildGuard::deadline(600);
local $SIG{ALRM} = sub { die "timed out\n" };
alarm 600;

sub slurp { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> }
sub spit  { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }

# --- the dispatcher ----------------------------------------------------------
my $D = ChildGuard::dir(tempdir(CLEANUP => 1));
mkdir "$D/disp" or die;
mkdir "$D/reg"  or die;
Exec::CA::generate_ca(ca_dir => "$D/disp", bits => 2048, days => 30, id => 'disp1');
Exec::CA::generate_dispatcher_cert(ca_dir => "$D/disp", bits => 2048, days => 30,
    cert => "$D/disp/dispatcher.crt", key => "$D/disp/dispatcher.key");
my %config = (
    cert          => "$D/disp/dispatcher.crt",
    key           => "$D/disp/dispatcher.key",
    ca            => "$D/disp/ca.crt",
    ca_dir        => "$D/disp",
    registry_dir  => "$D/reg",
    dispatcher_id => 'disp1',
    cert_days     => 30,
    cert_algorithm => 'rsa',
);
Exec::CertAlg::configure(\%config);
my $rsa_serial = Exec::CertInfo::serial_from_path($config{cert});
my $rsa_ca_fpr = AgentRig::fingerprint($config{ca});

# --- the agents --------------------------------------------------------------
# A rig's own CA and leaves are replaced by an RSA identity from this
# dispatcher, as pairing would leave it.
sub make_agent {
    my ($name, @preload) = @_;
    my $rig = AgentRig->new;
    my $d = $rig->{dir};
    mkdir "$d/state" or die;
    $rig->set_conf("cert_staging_path = $d/state/agent.crt.staged\n");
    my $pair = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => $name, bits => 3072);
    spit("$d/agent.key", $pair->{key_pem});
    chmod 0600, "$d/agent.key";
    spit("$d/agent.crt", Exec::CA::sign_csr(csr_pem => $pair->{csr_pem}, ca_dir => "$D/disp",
        days => 30, expected_cn => $name));
    copy($config{ca}, $rig->{ca_file}) or die;
    spit("$d/dispatchers", "$rsa_ca_fpr $rsa_serial disp1\n");
    $rig->{preload} = [ @preload ];
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => $rig->{port},
        lookup_by => 'ip', agent_cn => $name, cert_algorithm => 'rsa', registry_dir => $config{registry_dir},
        dispatcher_serial => $rsa_serial, serial_status => 'current');
    ok $rig->start, "$name started" or diag $rig->log_text;
    return $rig;
}
require Exec::Agent::AgentPairing;
my %rig = (agent1 => make_agent('agent1'), agent2 => make_agent('agent2', '-MNoMldsa'));
my $d1 = $rig{agent1}{dir};

sub ping {
    my (%o) = @_;
    my @names = @{ $o{names} // [ sort keys %rig ] };
    my $res = Exec::Engine::ping_all(
        hosts  => [ map { { name => $_, target => "127.0.0.1:" . ($o{port} // $rig{$_}{port}) } } @names ],
        config => \%config,
        renew  => $o{renew} // 0,
    );
    return { map { $_->{host} => $_ } @$res };
}
sub rec { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $config{registry_dir}) }

# The agent's own command line, bounded.
sub agent_cmd {
    my ($rig, @args) = @_;
    return system('timeout', '60', $^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog',
        "$Bin/../bin/ctrl-exec-agent", '--config', $rig->{conf}, @args) >> 8;
}

# A request to an agent as a dispatcher presenting $cert/$key: the HTTP status,
# or undef when the agent refused the connection.
sub raw_ping {
    my ($rig, $cert, $key) = @_;
    local $SIG{PIPE} = 'IGNORE';
    my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $rig->{port},
        SSL_cert_file => $cert, SSL_key_file => $key,
        SSL_verify_mode => SSL_VERIFY_NONE, Timeout => 15) or return undef;
    print $c "POST /ping HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}";
    my $line = <$c>;
    close $c;
    return defined $line && $line =~ m{^HTTP/\S+\s+(\d+)} ? $1 + 0 : undef;
}

# --- rsa ----------------------------------------------------------------------
subtest 'rsa: both agents ping; capability and version recorded' => sub {
    my $r = ping();
    is $r->{$_}{status}, 'ok', "$_ answers" for qw(agent1 agent2);
    is $r->{$_}{cert_algorithm}, 'rsa', "$_ reached on RSA" for qw(agent1 agent2);
    ok $r->{agent1}{mldsa},  'agent1 reports ML-DSA capability';
    ok !$r->{agent2}{mldsa}, 'agent2 reports none (forced off)';
    is rec('agent1')->{mldsa}, 1, 'registry: agent1 capable';
    is rec('agent2')->{mldsa}, 0, 'registry: agent2 not capable';
    ok length($r->{agent2}{version} // ''), 'agent2 reports a version';
    is rec('agent2')->{agent_version}, $r->{agent2}{version}, 'registry: version recorded';
    my %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%config) };
    is_deeply [ sort keys %b ], [qw(agent1 agent2)], 'before the switch both are listed as not on ML-DSA';
    like $b{agent2}{reason}, qr/cannot take an ML-DSA certificate/, 'agent2: why';
    my $again = ping(renew => 1);
    ok !$again->{$_}{renewed} && !defined $again->{$_}{renew_error}, "rsa: nothing to renew for $_"
        for qw(agent1 agent2);
};

# --- ml-dsa -------------------------------------------------------------------
my %live_before = map { $_ => slurp("$d1/$_") } qw(agent.key agent.crt ca.crt);
subtest 'ml-dsa: capable agent staged, the other refused and listed' => sub {
    $config{cert_algorithm} = 'ml-dsa';
    Exec::CertAlg::configure(\%config);
    my @made = Exec::CertAlg::ensure_dispatcher_files(\%config, dispatcher_id => 'disp1');
    is scalar @made, 4, 'ML-DSA CA and dispatcher certificate created';
    is Exec::CertAlg::path_algorithm("$D/disp/ca-mldsa.crt"), 'ml-dsa', 'ML-DSA CA';
    is Exec::CertAlg::path_algorithm("$D/disp/dispatcher-mldsa.crt"), 'ml-dsa', 'ML-DSA dispatcher cert';

    my $r = ping(renew => 1);
    ok $r->{agent1}{renewed}, 'agent1: key change delivered' or diag explain $r->{agent1};
    ok -f "$d1/state/agent.keychange.staged", 'agent1: key change staged';
    is slurp("$d1/$_"), $live_before{$_}, "agent1: live $_ untouched" for qw(agent.key agent.crt ca.crt);
    is rec('agent1')->{cert_algorithm_staged}, 'ml-dsa', 'registry: staged algorithm';
    is Exec::Registry::cert_algorithm(rec('agent1')), 'rsa', 'registry: still rsa (not adopted)';

    like $r->{agent2}{renew_error} // '',
        qr/\Arenewal refused: agent 'agent2' cannot take an ML-DSA certificate \(cert_algorithm = ml-dsa\): it needs OpenSSL 3\.5 or later and ctrl-exec-agent 0\.14\.28 or later; it reports version \S+ and no ML-DSA capability\z/,
        'agent2: refused with the reason';
    ok !$r->{agent2}{renewed}, 'agent2: not renewed';
    ok !-e "$rig{agent2}{dir}/state/agent.keychange.staged", 'agent2: nothing staged';

    my %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%config) };
    is $b{agent2}{mldsa}, 0, 'blocker: agent2, capability no';
    like $b{agent1}{reason}, qr/staged/, 'blocker: agent1 until it adopts';
    like Exec::Engine::mldsa_blocker_line($b{agent2}),
        qr/\Aagent2: certificate rsa, ML-DSA capable no, version \S+ - cannot take/, 'blocker line';
};

subtest 'crash between stage and adopt: the old set keeps working' => sub {
    kill 'KILL', $rig{agent1}{pid};
    waitpid $rig{agent1}{pid}, 0;
    $rig{agent1}{pid} = undef;
    ok $rig{agent1}->start, 'agent1 started again, without promote-cert';
    my $r = ping(names => ['agent1'], renew => 1);
    is $r->{agent1}{status}, 'ok', 'agent1 answers on its old RSA set';
    is $r->{agent1}{cert_algorithm}, 'rsa', 'still RSA';
    ok $r->{agent1}{staged}, 'reports the staged change';
    ok !$r->{agent1}{renewed}, 'nothing renewed again while staged';
    is Exec::Registry::cert_algorithm(rec('agent1')), 'rsa', 'registry unchanged';
};

my %rsa_set = map { $_ => slurp("$d1/$_") } qw(agent.key agent.crt);
subtest 'adopt: promote-cert, restart, marked ml-dsa on first ML-DSA presentation' => sub {
    $rig{agent1}->stop;
    is agent_cmd($rig{agent1}, 'promote-cert'), 0, 'promote-cert';
    ok !-e "$d1/state/agent.keychange.staged", 'staged set consumed';
    is Exec::CertAlg::path_algorithm("$d1/agent.crt"), 'ml-dsa', 'live certificate is ML-DSA';
    my @ca = Exec::Agent::AgentPairing::pem_certs(slurp("$d1/ca.crt"));
    is_deeply [ map { Exec::CertAlg::pem_algorithm($_) } @ca ], ['ml-dsa'],
        'CA bundle: the RSA CA replaced by the ML-DSA CA';
    like slurp("$d1/dispatchers"), qr/^\S+ \S+ disp1$/m, 'map: disp1 entry';
    unlike slurp("$d1/dispatchers"), qr/^\Q$rsa_ca_fpr\E /m, 'map: RSA CA entries dropped';
    is Exec::Registry::cert_algorithm(rec('agent1')), 'rsa', 'registry: not marked before it is seen';
    ok $rig{agent1}->start, 'agent1 restarted' or diag $rig{agent1}->log_text;

    my $r = ping(renew => 1);
    is $r->{agent1}{status}, 'ok', 'agent1 answers on ML-DSA';
    is $r->{agent1}{cert_algorithm}, 'ml-dsa', 'reached with the ML-DSA credentials';
    is Exec::Registry::cert_algorithm(rec('agent1')), 'ml-dsa', 'registry: marked ml-dsa';
    ok !defined rec('agent1')->{cert_algorithm_staged}, 'registry: staged algorithm cleared';
    ok !$r->{agent1}{renewed}, 'no further renewal';
    is $r->{agent2}{status}, 'ok', 'agent2 still answers on RSA';
    like $r->{agent2}{renew_error} // '', qr/renewal refused/, 'agent2 still refused';
    is_deeply [ map { $_->{agent} } @{ Exec::Engine::mldsa_blockers(\%config) } ], ['agent2'],
        'the only blocker left is agent2';
};

subtest 'refusals after the move' => sub {
    # An RSA certificate for agent1's name, from this dispatcher's own RSA CA,
    # served by a real agent: refused because agent1 is ml-dsa.
    my $imp = AgentRig->new;
    my $d = $imp->{dir};
    spit("$d/agent.key", $rsa_set{'agent.key'});
    chmod 0600, "$d/agent.key";
    spit("$d/agent.crt", $rsa_set{'agent.crt'});
    copy($config{ca}, $imp->{ca_file}) or die;
    spit("$d/dispatchers", "$rsa_ca_fpr $rsa_serial disp1\n");
    ok $imp->start, 'agent with agent1\'s old RSA certificate started';
    my $r = ping(names => ['agent1'], port => $imp->{port});
    isnt $r->{agent1}{status}, 'ok', 'dispatcher refuses an RSA certificate for agent1';
    # Control: the same agent is accepted while agent1 is recorded rsa.
    Exec::Registry::set_cert_algorithm(hostname => 'agent1', algorithm => 'rsa',
        registry_dir => $config{registry_dir});
    $r = ping(names => ['agent1'], port => $imp->{port});
    is $r->{agent1}{status}, 'ok', 'control: accepted when agent1 is recorded rsa';
    Exec::Registry::set_cert_algorithm(hostname => 'agent1', algorithm => 'ml-dsa',
        registry_dir => $config{registry_dir});
    $imp->stop;

    is raw_ping($rig{agent1}, $config{cert}, $config{key}), undef,
        'agent1 refuses the RSA dispatcher certificate';
    is raw_ping($rig{agent1}, "$D/disp/dispatcher-mldsa.crt", "$D/disp/dispatcher-mldsa.key"), 200,
        'control: the ML-DSA dispatcher certificate is accepted';
};

# The agent reloads its map on the HUP the rotate-serial handler sends its
# parent: wait (bounded) for the answer to change.
sub raw_ping_until {
    my ($want, @args) = @_;
    my $got;
    for (1 .. 40) {
        $got = raw_ping(@args);
        return $got if ($got // 0) == 200 ? $want eq 'ok' : $want eq 'refused';
        select undef, undef, undef, 0.25;
    }
    return $got;
}
# Refused: at the handshake (undef), or by the trusted-dispatcher map (403,
# then 429 once the agent rate-limits an untrusted serial).
sub refused { my ($s) = @_; return !defined $s || $s == 403 || $s == 429 }

subtest 'rotation of the ML-DSA dispatcher certificate' => sub {
    $config{rotation_file} = "$D/rotation.json";
    $config{service_user}  = scalar getpwuid($<);
    $config{cert_overlap_days} = 30;
    my $mcrt = "$D/disp/dispatcher-mldsa.crt";
    my $mkey = "$D/disp/dispatcher-mldsa.key";
    copy($mcrt, "$D/old-mldsa.crt") or die;
    copy($mkey, "$D/old-mldsa.key") or die;
    my $old = Exec::CertInfo::serial_from_path($mcrt);
    my $map2    = slurp("$rig{agent2}{dir}/dispatchers");
    my $status2 = rec('agent2')->{serial_status};
    is_deeply [ Exec::Rotation::algorithms(\%config) ], ['rsa', 'ml-dsa'], 'both certificates are rotated';

    my $r = Exec::Rotation::rotate(config => \%config, algorithm => 'ml-dsa');
    ok $r->{rotated}, 'the ML-DSA dispatcher certificate is rotated' or diag explain $r;
    my $new = Exec::CertInfo::serial_from_path($mcrt);
    isnt $new, $old, 'new serial';
    is Exec::CertAlg::path_algorithm($mcrt), 'ml-dsa', 'still ML-DSA';
    is_deeply [ map { "$_->{hostname}=$_->{status}" } @{ $r->{broadcast} } ], ['agent1=ok'],
        'broadcast to agent1 only, confirmed';
    is rec('agent1')->{serial_status}, 'current', 'agent1: serial_status current';
    like slurp("$d1/dispatchers"), qr/^\S+ \Q$new\E disp1$/m, 'agent1 map: the new serial for disp1';

    is raw_ping_until('ok', $rig{agent1}, $mcrt, $mkey), 200, 'agent1 accepts the new ML-DSA certificate';
    my $p = ping(names => ['agent1']);
    is $p->{agent1}{status}, 'ok', 'the dispatcher reaches agent1 with it';
    is $p->{agent1}{cert_algorithm}, 'ml-dsa', '... on ML-DSA';
    is raw_ping($rig{agent1}, "$D/old-mldsa.crt", "$D/old-mldsa.key"), 200,
        'the old one is still accepted in the overlap window';

    # A certificate from the ML-DSA CA whose serial agent1 was never sent.
    Exec::CA::generate_dispatcher_cert(ca_dir => "$D/disp", algorithm => 'ml-dsa', days => 30,
        cert => "$D/other-mldsa.crt", key => "$D/other-mldsa.key", key_owner => $config{service_user});
    my $s = raw_ping($rig{agent1}, "$D/other-mldsa.crt", "$D/other-mldsa.key");
    ok refused($s), 'agent1 refuses an ML-DSA certificate with a serial it was never sent'
        or diag "got " . ($s // 'undef');

    # The overlap window closes: the old serial is retired, as on the RSA path.
    my $st = decode_json(slurp("$D/rotation-mldsa.json"));
    $st->{overlap_expires} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(time() - 60));
    spit("$D/rotation-mldsa.json", encode_json($st));
    is Exec::Rotation::retire_previous_serial(config => \%config), 1, 'retired from one agent';
    unlike slurp("$d1/dispatchers"), qr/ \Q$old\E /, 'agent1 map: the old serial gone';
    $s = raw_ping_until('refused', $rig{agent1}, "$D/old-mldsa.crt", "$D/old-mldsa.key");
    ok refused($s), 'agent1 refuses the stale ML-DSA certificate' or diag "got " . ($s // 'undef');
    is raw_ping($rig{agent1}, $mcrt, $mkey), 200, 'and still accepts the new one';
    ok !-e "$mcrt.prev", 'the previous pair is gone';

    # agent2 (rsa) unaffected.
    is slurp("$rig{agent2}{dir}/dispatchers"), $map2, 'agent2 map unchanged';
    is rec('agent2')->{serial_status}, $status2, 'agent2 serial_status unchanged';
    $p = ping(names => ['agent2']);
    is $p->{agent2}{status}, 'ok', 'agent2 answers on RSA as before';
    is $p->{agent2}{cert_algorithm}, 'rsa', '... RSA';
};

subtest 'rollback to rsa by the same path' => sub {
    $config{cert_algorithm} = 'rsa';
    Exec::CertAlg::configure(\%config);
    my $r = ping(renew => 1);
    ok $r->{agent1}{renewed}, 'agent1: key change back to RSA delivered' or diag explain $r->{agent1};
    ok !defined $r->{agent2}{renew_error}, 'agent2: nothing to do';
    is rec('agent1')->{cert_algorithm_staged}, 'rsa', 'registry: staged rsa';
    $rig{agent1}->stop;
    is agent_cmd($rig{agent1}, 'promote-cert'), 0, 'promote-cert';
    is Exec::CertAlg::path_algorithm("$d1/agent.crt"), 'rsa', 'live certificate is RSA';
    my @ca = Exec::Agent::AgentPairing::pem_certs(slurp("$d1/ca.crt"));
    is_deeply [ map { Exec::CertAlg::pem_algorithm($_) } @ca ], ['rsa'], 'CA bundle: RSA CA only';
    like slurp("$d1/dispatchers"), qr/^\Q$rsa_ca_fpr\E \S+ disp1$/m, 'map: RSA entry back';
    ok $rig{agent1}->start, 'agent1 restarted';
    $r = ping(renew => 1);
    is $r->{agent1}{status}, 'ok', 'agent1 answers on RSA';
    is Exec::Registry::cert_algorithm(rec('agent1')), 'rsa', 'registry: marked rsa';
    is raw_ping($rig{agent1}, "$D/disp/dispatcher-mldsa.crt", "$D/disp/dispatcher-mldsa.key"), undef,
        'agent1 now refuses the ML-DSA dispatcher certificate';
};

$_->stop for values %rig;
alarm 0;
done_testing;
