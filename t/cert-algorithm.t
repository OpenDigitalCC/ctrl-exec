#!/usr/bin/perl
# cert_algorithm on the dispatcher (T-154), unit by unit:
#   setting          rsa | ml-dsa, anything else an error naming the file
#   capability       the seam ($Exec::CertAlg::MLDSA_PROBE): ml-dsa without
#                    ML-DSA refuses to start, connect or pair
#   CA creation      the ML-DSA CA and dispatcher certificate, made once
#   signing          the CA of the setting signs; a CSR of the other algorithm
#                    is refused
#   per agent        the credentials and the CA an agent is reached with
#                    follow its recorded algorithm (and a staged key change)
#   registry         the new fields
#   renewal          an agent with another algorithm is due; one that cannot
#                    take ML-DSA is refused and counted; blockers listed
#   rotation         ML-DSA agents are outside an RSA rotation
#   doctor, display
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
use JSON qw(decode_json);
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
require Exec::RunStore;
require Exec::DispatcherConfig;
require Exec::Doctor::Dispatcher;
require Exec::Agent::AgentPairing;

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
              ca_dir => $D, registry_dir => $REG, cert_days => 30, cert_algorithm => 'rsa');
sub conf_file {
    my ($alg) = @_;
    spit("$TMP/ctrl-exec.conf", "cert = $D/dispatcher.crt\nkey = $D/dispatcher.key\nca = $D/ca.crt\n"
        . "registry_dir = $REG\nrotation_file = $TMP/rotation.json\n"
        . (defined $alg ? "cert_algorithm = $alg\n" : ''));
    return "$TMP/ctrl-exec.conf";
}
sub set_alg { $CONFIG{cert_algorithm} = $_[0]; Exec::CertAlg::configure(\%CONFIG) }

subtest 'setting' => sub {
    is Exec::CertAlg::parse_setting($_->[0]), $_->[1], "'" . ($_->[0] // 'unset') . "' is $_->[1]"
        for [undef, 'rsa'], ['', 'rsa'], ['rsa', 'rsa'], ['RSA', 'rsa'], ['ml-dsa', 'ml-dsa'], ['ML-DSA', 'ml-dsa'];
    eval { Exec::CertAlg::parse_setting('ecdsa') };
    is $@, "cert_algorithm must be rsa or ml-dsa, not 'ecdsa'\n", 'anything else is an error';
    my $path = conf_file('ml-dsa-87');
    eval { Exec::DispatcherConfig::load_config($path) };
    is $@, "cert_algorithm must be rsa or ml-dsa, not 'ml-dsa-87' in $path\n", 'load_config names the file';
    my $c = Exec::DispatcherConfig::load_config(conf_file('ml-dsa'));
    is Exec::CertAlg::setting(), 'ml-dsa', 'load_config sets the setting in force';
    Exec::DispatcherConfig::load_config(conf_file());
    is Exec::CertAlg::setting(), 'rsa', 'unset is rsa';
};

subtest 'capability seam: ml-dsa without ML-DSA refuses to start' => sub {
    local $Exec::CertAlg::MLDSA_PROBE = sub { 0 };
    ok !Exec::CertAlg::mldsa_supported(), 'seam: no ML-DSA';
    set_alg('rsa');
    is Exec::CertAlg::setting_problem(), undef, 'rsa: no problem';
    ok eval { Exec::CertAlg::assert_startable() }, 'rsa: starts';
    set_alg('ml-dsa');
    like Exec::CertAlg::setting_problem(),
        qr/\Acert_algorithm = ml-dsa but this host's OpenSSL 3\S* .*? cannot make or check ML-DSA certificates; it needs OpenSSL 3\.5 or later\. Set cert_algorithm = rsa, or upgrade OpenSSL\.\z/,
        'the problem names the setting and the OpenSSL version';
    ok !eval { Exec::CertAlg::assert_startable(); 1 }, 'assert_startable dies';
    like Exec::CertAlg::start_problem(\%CONFIG), qr/\Acert_algorithm = ml-dsa but this host/, 'the API refuses (start_problem)';
    ok !eval { Exec::Engine::_build_ua(\%CONFIG, 'x'); 1 }, 'no connection to an agent';
    like $@, qr/cannot make or check ML-DSA/, '... with the reason';
    ok !eval { Exec::CertAlg::ensure_dispatcher_files(\%CONFIG); 1 }, 'nothing is created';
    my ($f) = Exec::CertAlg::findings(\%CONFIG);
    is $f->{check}, 'cert-algorithm', 'doctor: problem cert-algorithm';
    is $f->{severity}, 'problem', '... a problem';
    like Exec::CertAlg::status_text(Exec::CertAlg::status(\%CONFIG)),
        qr/\Ano ML-DSA certificates \(OpenSSL older than 3\.5\); cert_algorithm ml-dsa\z/, 'status line';
    set_alg('rsa');
};

subtest 'CA creation' => sub {
    set_alg('rsa');
    is_deeply [ Exec::CertAlg::ensure_dispatcher_files(\%CONFIG) ], [], 'rsa: nothing made';
    set_alg('ml-dsa');
    like Exec::CertAlg::start_problem(\%CONFIG),
        qr/\Acert_algorithm = ml-dsa needs files that do not exist yet: \Q$D\E\/ca-mldsa\.key, .*sudo ctrl-exec-dispatcher maintain\z/,
        'before they exist: start_problem names them';
    SKIP: {
        skip 'running as root', 1 if $> == 0;
        my $ro = "$TMP/ro";
        mkdir $ro or die;
        copy("$D/$_", "$ro/$_") or die for qw(ca.crt ca.key);
        chmod 0555, $ro;
        eval { Exec::CertAlg::ensure_dispatcher_files({ %CONFIG, ca_dir => $ro,
            cert => "$ro/dispatcher.crt", key => "$ro/dispatcher.key" }) };
        like $@, qr/\Acert_algorithm = ml-dsa needs files that do not exist yet: .*They are created by the first ctrl-exec-dispatcher command run as root with the setting: sudo ctrl-exec-dispatcher maintain\n\z/s,
            'not writable: the message says how they are made';
        chmod 0755, $ro;
    }
    my $rsa_ca = slurp("$D/ca.crt");
    my @made = Exec::CertAlg::ensure_dispatcher_files(\%CONFIG, dispatcher_id => 'd1');
    is_deeply [ sort @made ], [ sort map { "$D/$_" } qw(ca-mldsa.key ca-mldsa.crt dispatcher-mldsa.crt dispatcher-mldsa.key) ],
        'the four files are made';
    is Exec::CertAlg::path_algorithm("$D/ca-mldsa.crt"), 'ml-dsa', 'ML-DSA CA';
    like Exec::CertInfo::subject_from_pem(slurp("$D/ca-mldsa.crt")), qr/ML-DSA/, 'its name says ML-DSA';
    is Exec::CertInfo::verify_issued_by(slurp("$D/dispatcher-mldsa.crt"), slurp("$D/ca-mldsa.crt")), undef,
        'the ML-DSA dispatcher certificate is from the ML-DSA CA';
    is((stat "$D/ca-mldsa.key")[2] & 07777, 0600, 'CA key mode copied from ca.key');
    is((stat "$D/dispatcher-mldsa.key")[2] & 07777, (stat "$D/dispatcher.key")[2] & 07777, 'key mode copied');
    is slurp("$D/ca.crt"), $rsa_ca, 'the RSA CA is untouched';
    is_deeply [ Exec::CertAlg::ensure_dispatcher_files(\%CONFIG) ], [], 'made once: never replaced';
    is Exec::CertAlg::start_problem(\%CONFIG), undef, 'nothing keeps the services from starting';
    # Under 30 days left, which rotation (cert_renewal_days 90) would have
    # renewed: doctor says rotation is failing. (A 30-day certificate is on
    # the boundary within the second it is made; 20 days is clear of it.)
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, algorithm => 'ml-dsa', days => 20, force => 1,
        cert => "$D/dispatcher-mldsa.crt", key => "$D/dispatcher-mldsa.key",
        key_owner => scalar getpwuid($<));
    my @f = Exec::CertAlg::findings(\%CONFIG);
    is_deeply [ map { $_->{check} } @f ], ['mldsa-dispatcher-cert-expiry'], 'doctor: the expiry warning only';
    like $f[0]{what}, qr/\AThe ML-DSA dispatcher certificate \Q$D\E\/dispatcher-mldsa\.crt expires on .* \(\d+ days\): rotation has not renewed it/,
        '... naming the certificate';
    is_deeply [ Exec::CertAlg::findings({ %CONFIG, cert_renewal_days => 10 }) ], [],
        'outside cert_renewal_days: nothing to report';

    rename "$D/ca-mldsa.key", "$D/ca-mldsa.key.aside" or die;
    eval { Exec::CertAlg::ensure_dispatcher_files(\%CONFIG) };
    is $@, "the ML-DSA CA certificate $D/ca-mldsa.crt exists without its key $D/ca-mldsa.key;"
         . " restore the key from a backup, or move both aside to make a new ML-DSA CA\n", 'half a CA is an error';
    rename "$D/ca-mldsa.key.aside", "$D/ca-mldsa.key" or die;
};

my %csr = (
    rsa => Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent1', bits => 3072),
    ml  => Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent1', algorithm => 'ml-dsa'),
);
subtest 'signing' => sub {
    is Exec::CA::csr_algorithm($csr{ml}{csr_pem}), 'ml-dsa', 'csr_algorithm: ml-dsa';
    is Exec::CA::csr_algorithm($csr{rsa}{csr_pem}), 'rsa', 'csr_algorithm: rsa';
    my $c = Exec::CA::sign_csr(csr_pem => $csr{ml}{csr_pem}, ca_dir => $D, days => 5, algorithm => 'ml-dsa');
    is Exec::CertAlg::pem_algorithm($c), 'ml-dsa', 'an ML-DSA certificate';
    is Exec::CertInfo::verify_issued_by($c, slurp("$D/ca-mldsa.crt")), undef, 'from the ML-DSA CA';
    isnt Exec::CertInfo::verify_issued_by($c, slurp("$D/ca.crt")), undef, 'not from the RSA CA';
    eval { Exec::CA::sign_csr(csr_pem => $csr{rsa}{csr_pem}, ca_dir => $D, days => 5, algorithm => 'ml-dsa') };
    like $@, qr/\Athe agent's key is RSA but this dispatcher issues ML-DSA certificates \(cert_algorithm = ml-dsa\): the agent needs OpenSSL 3\.5 or later and ctrl-exec-agent 0\.14\.28 or later/,
        'an RSA CSR under ml-dsa is refused';
    eval { Exec::CA::sign_csr(csr_pem => $csr{ml}{csr_pem}, ca_dir => $D, days => 5) };
    like $@, qr/\Athe agent's key is ML-DSA-65 but this dispatcher issues RSA certificates \(cert_algorithm = rsa\)/,
        'an ML-DSA CSR under rsa is refused';
    is Exec::CertInfo::fingerprint_from_pem(Exec::CA::read_ca_cert(ca_dir => $D, algorithm => 'ml-dsa')),
        Exec::CertInfo::fingerprint_from_path("$D/ca-mldsa.crt"), 'read_ca_cert(algorithm => ml-dsa)';
};

sub reg {
    my ($name, %o) = @_;
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => 7443,
        agent_cn => $name, registry_dir => $REG, %o);
}
sub rec { Exec::Registry::get_agent(hostname => $_[0], registry_dir => $REG) }

subtest 'per agent: credentials and CA follow the recorded algorithm' => sub {
    reg('rsa1', cert_algorithm => 'rsa');
    reg('ml1',  cert_algorithm => 'ml-dsa');
    my %seen;
    no warnings 'redefine';
    local *IO::Socket::SSL::set_defaults = sub { %seen = @_ };
    for ([rsa1 => 'rsa', "$D/dispatcher.crt", "$D/ca.crt"],
         [ml1  => 'ml-dsa', "$D/dispatcher-mldsa.crt", "$D/ca-mldsa.crt"]) {
        my ($name, $alg, $cert, $ca) = @$_;
        my $ua = Exec::Engine::_build_ua(\%CONFIG, $name);
        is $ua->{exec_algorithm}{use}, $alg, "$name: $alg";
        is $seen{SSL_cert_file}, $cert, "$name: presents $cert";
        is $ua->ssl_opts('SSL_ca_file'), $ca, "$name: accepts only certificates from $ca";
    }
    # A staged key change: the served certificate decides.
    Exec::Registry::update_cert_state(hostname => 'rsa1', staged => 'x', staged_algorithm => 'ml-dsa',
        registry_dir => $REG);
    local *Exec::Engine::_read_served_cert = sub { { algorithm => 'rsa' } };
    is Exec::Engine::_agent_algorithm(\%CONFIG, 'rsa1', 'h', 1)->{use}, 'rsa', 'staged, not adopted: rsa';
    local *Exec::Engine::_read_served_cert = sub { { algorithm => 'ml-dsa' } };
    my $a = Exec::Engine::_agent_algorithm(\%CONFIG, 'rsa1', 'h', 1);
    is $a->{use}, 'ml-dsa', 'adopted: reached with ML-DSA';
    is $a->{recorded}, 'rsa', '... while still recorded rsa';
    local *Exec::Engine::_read_served_cert = sub { undef };
    is Exec::Engine::_agent_algorithm(\%CONFIG, 'rsa1', 'h', 1)->{use}, 'rsa', 'no answer: the recorded one';
    local *Exec::Engine::_read_served_cert = sub { die 'probe must not run' };
    is Exec::Engine::_agent_algorithm(\%CONFIG, 'ml1', 'h', 1)->{use}, 'ml-dsa', 'nothing staged: no probe';
    is Exec::Engine::_agent_algorithm(\%CONFIG, 'unregistered')->{use}, 'rsa', 'not registered: rsa';
};

subtest 'registry fields' => sub {
    reg('r1');
    is Exec::Registry::cert_algorithm(rec('r1')), 'rsa', 'a record without one is rsa';
    is Exec::Registry::cert_algorithm(undef), 'rsa', 'no record: rsa';
    ok !eval { reg('r2', cert_algorithm => 'dsa'); 1 }, 'register_agent refuses an unknown algorithm';
    Exec::Registry::update_cert_state(hostname => 'r1', staged => 'S', staged_algorithm => 'ml-dsa',
        mldsa => 1, version => '0.14.28', registry_dir => $REG);
    is rec('r1')->{cert_algorithm_staged}, 'ml-dsa', 'staged algorithm';
    is rec('r1')->{mldsa}, 1, 'capability';
    is rec('r1')->{agent_version}, '0.14.28', 'version';
    Exec::Registry::update_cert_state(hostname => 'r1', version => "bad version\n", registry_dir => $REG);
    is rec('r1')->{agent_version}, '0.14.28', 'a malformed version is not recorded';
    is Exec::Registry::set_cert_algorithm(hostname => 'r1', algorithm => 'ml-dsa', registry_dir => $REG), 1,
        'set_cert_algorithm: changed';
    is rec('r1')->{cert_algorithm}, 'ml-dsa', 'recorded';
    ok !exists rec('r1')->{cert_algorithm_staged}, 'staged algorithm cleared';
    is Exec::Registry::set_cert_algorithm(hostname => 'r1', algorithm => 'ml-dsa', registry_dir => $REG), 0,
        'again: unchanged';
    Exec::Registry::update_cert_state(hostname => 'r1', staged => 'S', staged_algorithm => 'rsa', registry_dir => $REG);
    Exec::Registry::update_cert_state(hostname => 'r1', clear_staged => 1, registry_dir => $REG);
    ok !exists rec('r1')->{cert_algorithm_staged}, 'clear_staged clears the staged algorithm too';
};

my $LATER = 'Jan  1 00:00:00 2099 GMT';
sub ping_with {
    my (%canned) = @_;
    my @renewed;
    no warnings 'redefine';
    local *Exec::Engine::_fan_out = sub {
        return [ map { { name => $_, target => "$_:7443", result => { %{ $canned{$_} } } } } sort keys %canned ];
    };
    local *Exec::Engine::_renew_one = sub { my %o = @_; push @renewed, $o{name}; 1 };
    my $r = Exec::Engine::ping_all(hosts => [ sort keys %canned ], config => \%CONFIG);
    return ({ map { $_->{host} => $_ } @$r }, \@renewed);
}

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

subtest 'renewal: moving agents due, incapable ones refused, blockers listed' => sub {
    reg($_, cert_algorithm => 'rsa') for qw(cap old);
    reg('done', cert_algorithm => 'ml-dsa');
    my %canned = (
        cap  => { status => 'ok', expiry => $LATER, staged => 0, cert_algorithm => 'rsa', mldsa => 1, version => '0.14.28' },
        old  => { status => 'ok', expiry => $LATER, staged => 0, cert_algorithm => 'rsa', mldsa => 0, version => '0.14.20' },
        done => { status => 'ok', expiry => $LATER, staged => 0, cert_algorithm => 'ml-dsa', mldsa => 1, version => '0.14.28' },
    );
    set_alg('rsa');
    my ($by, $renewed) = ping_with(%canned);
    is_deeply $renewed, ['done'], 'rsa: only the ML-DSA agent is due (rollback)';
    ok !defined $by->{old}{renew_error}, 'rsa: nothing refused';

    set_alg('ml-dsa');
    ($by, $renewed) = ping_with(%canned);
    is_deeply $renewed, ['cap'], 'ml-dsa: the capable RSA agent is due at once (expiry far off)';
    is $by->{old}{renew_error}, "renewal refused: agent 'old' cannot take an ML-DSA certificate"
        . ' (cert_algorithm = ml-dsa): it needs OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later;'
        . ' it reports version 0.14.20 and no ML-DSA capability', 'the incapable one is refused, with the reason';
    ok !$by->{old}{renewed}, '... not renewed';
    ok !$by->{done}{renewed}, 'an agent already on ML-DSA is not renewed';
    ($by, $renewed) = ping_with(%canned, cap => { %{ $canned{cap} }, staged => 1 });
    is_deeply $renewed, [], 'a staged agent is not renewed again';

    my %b = map { $_->{agent} => $_ } @{ Exec::Engine::mldsa_blockers(\%CONFIG) };
    ok !$b{done}, 'an ML-DSA agent is no blocker';
    is $b{old}{mldsa}, 0, 'old: capability no';
    is $b{old}{version}, '0.14.20', 'old: version';
    is $b{old}{cert_algorithm}, 'rsa', 'old: algorithm';
    is Exec::Engine::mldsa_blocker_line($b{old}), 'old: certificate rsa, ML-DSA capable no, version 0.14.20'
        . ' - cannot take an ML-DSA certificate: needs OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28 or later',
        'blocker line';

    # maintain: the refusal is a counted renewal failure; the blockers are listed.
    my @results = map { { host => $_, %{ $by->{$_} } } } sort keys %$by;
    no warnings qw(redefine once);
    local *Exec::Engine::ping_all = sub { [ @results ] };
    local *Exec::Registry::list_agents = do { my $real = \&Exec::Registry::list_agents;
        sub { $real->(@_, registry_dir => $REG) } };
    local *Exec::Registry::resolve_dispatch = sub { { ok => 1, hosts => [] } };
    local *Exec::DispatcherConfig::load_config = sub { +{ %CONFIG } };
    local *Exec::Rotation::check_and_rotate       = sub { { rotated => 0 } };
    local *Exec::Rotation::broadcast_serial       = sub { 0 };
    local *Exec::Rotation::expire_stale_agents    = sub { 0 };
    local *Exec::Rotation::retire_previous_serial = sub { 0 };
    local *Exec::RunStore::purge                  = sub { 0 };
    @log = ();
    my $j = decode_json(run_capture(sub { main::mode_maintain({ json => 1 }) }));
    is_deeply [ map { $_->{agent} } @{ $j->{renew_failed} } ], ['old'], 'renew_failed names the refused agent';
    like $j->{renew_failed}[0]{error}, qr/\Arenewal refused: agent 'old'/, '... with the reason';
    is $j->{cert_algorithm}, 'ml-dsa', 'cert_algorithm';
    ok((grep { $_->{agent} eq 'old' && !$_->{mldsa} } @{ $j->{mldsa_blockers} }), 'mldsa_blockers lists old');
    my ($sum) = grep { $_->[1]{ACTION} eq 'maintain' } @log;
    is $sum->[1]{RENEW_FAILED}, 1, 'RENEW_FAILED counts it';
    ok $sum->[1]{MLDSA_BLOCKERS} >= 1, 'MLDSA_BLOCKERS';
    my $text = run_capture(sub { main::mode_maintain({}) });
    like $text, qr/^Renewal error: old: renewal refused: agent 'old' cannot take an ML-DSA certificate/m, 'text: renewal error';
    like $text, qr/^ML-DSA blocker: old: certificate rsa, ML-DSA capable no, version 0\.14\.20 - /m, 'text: blocker line';
    local *Exec::DispatcherConfig::load_config = sub { +{ %CONFIG, cert_algorithm => 'rsa' } };
    $text = run_capture(sub { main::mode_maintain({}) });
    unlike $text, qr/ML-DSA blocker/, 'rsa: no blocker lines in the text form';
    set_alg('ml-dsa');
};

subtest 'rotation leaves ML-DSA agents alone' => sub {
    my @names = map { $_->{hostname} } @{ Exec::Rotation::_alg_agents(\%CONFIG) };
    ok((grep { $_ eq 'old' } @names), 'an RSA agent is in an RSA rotation');
    ok(!(grep { $_ eq 'done' || $_ eq 'ml1' } @names), 'ML-DSA agents are not');
};

subtest 'doctor and display' => sub {
    set_alg('ml-dsa');
    my @f = Exec::Doctor::Dispatcher::_cert_algorithm_checks(\%CONFIG);
    my ($old) = grep { $_->{what} =~ /: old: / } @f;
    is $old->{check}, 'mldsa-blocker', 'a note per blocker';
    like $old->{fix}, qr/upgrade old to OpenSSL 3\.5 or later and ctrl-exec-agent 0\.14\.28 or later/, 'fix';
    set_alg('rsa');
    # Back on rsa with agents still on ML-DSA: no blocker notes; the ML-DSA
    # certificate is still rotated for them, so its expiry is still checked.
    is_deeply [ map { $_->{check} } Exec::Doctor::Dispatcher::_cert_algorithm_checks(\%CONFIG) ],
        ['mldsa-dispatcher-cert-expiry'], 'rsa: no blocker notes; the ML-DSA expiry still checked';
    is main::_staged_suffix({ cert_algorithm => 'ml-dsa' }), '  cert=ml-dsa', 'list-agents: cert=ml-dsa';
    is main::_staged_suffix({ staged_expiry => 'X', cert_algorithm_staged => 'ml-dsa' }),
        '  staged=X ml-dsa (not yet adopted)', 'list-agents: a staged key change';
    my $out = run_capture(sub { main::_format_ping_results([
        { host => 'a', status => 'ok', cert_algorithm => 'ml-dsa' },
        { host => 'b', status => 'ok', cert_algorithm => 'rsa' } ]) });
    like $out, qr/^a .*  cert ML-DSA$/m, 'ping: ML-DSA shown';
    unlike $out, qr/^b .*ML-DSA/m, 'ping: RSA not marked';
};

done_testing;
