#!/usr/bin/perl
# Pairing with cert_algorithm (T-154), over a real pairing listener:
#
#   ml-dsa  the listener holds both dispatcher certificates; an agent whose
#           OpenSSL offers ML-DSA sees the ML-DSA one, makes an ML-DSA-65 key
#           and is issued an ML-DSA certificate from the ML-DSA CA, with the
#           serial of the ML-DSA dispatcher certificate to trust; the code is
#           bound to the certificate it saw; verified pairing pins the ML-DSA
#           CA. An agent that sends an RSA CSR (older than 0.14.28, or OpenSSL
#           older than 3.5) is refused with the reason before anything is queued.
#   rsa     the same capable agent is issued RSA, as before.
#   approve the setting is checked again at approval.
#   keep    keep-certificate requests under ml-dsa (alg_refusal).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp  qw(tempdir);
use JSON        qw(decode_json);
use FindBin     qw($Bin);
use POSIX       qw();
use Time::HiRes qw(sleep);
use IO::Select;
use lib         "$Bin/../lib", "$Bin/lib";
use ChildGuard  qw(guarded_fork);
use NoSyslog    ();

use Exec::CA       qw();
use Exec::CertAlg  qw();
use Exec::CertInfo qw();
use Exec::Pairing  qw();
use Exec::Registry qw();
use Exec::Agent::AgentPairing qw();

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;
plan skip_all => 'this host cannot make ML-DSA certificates'
    unless Exec::CertAlg::mldsa_supported();

my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
ChildGuard::deadline(300);
my $STEP = 40;

sub slurp ($p) { open my $fh, '<', $p or die "$p: $!"; local $/; return scalar <$fh> }

sub quiet ($code) {
    open my $so, '>&', \*STDOUT or die;
    open my $se, '>&', \*STDERR or die;
    open STDOUT, '>', '/dev/null';
    open STDERR, '>', '/dev/null';
    my @r = eval { $code->() };
    my $err = $@;
    open STDOUT, '>&', $so;
    open STDERR, '>&', $se;
    die $err if $err;
    return wantarray ? @r : $r[0];
}

sub bounded ($code) {
    local $SIG{ALRM} = sub { die "timed out after ${STEP}s\n" };
    alarm $STEP;
    my $ok  = eval { $code->(); 1 };
    my $err = $@;
    alarm 0;
    return $ok ? undef : ($err || 'failed');
}

# --- the dispatcher: RSA CA and certificate, then the ML-DSA pair ---------------
my $D = "$dir/disp";
mkdir $D or die;
mkdir "$D/registry" or die;
my %config = (cert => "$D/dispatcher.crt", key => "$D/dispatcher.key", ca => "$D/ca.crt",
              ca_dir => $D, registry_dir => "$D/registry", cert_algorithm => 'ml-dsa');
quiet(sub {
    Exec::CA::generate_ca(ca_dir => $D, bits => 2048, id => 'dA');
    Exec::CA::generate_dispatcher_cert(ca_dir => $D, bits => 2048,
        cert => $config{cert}, key => $config{key});
    Exec::CertAlg::configure(\%config);
    Exec::CertAlg::ensure_dispatcher_files(\%config, dispatcher_id => 'dA');
});
my $ml_cert = "$D/dispatcher-mldsa.crt";
my %fpr = (
    rsa_ca  => Exec::CertInfo::fingerprint_from_path("$D/ca.crt"),
    ml_ca   => Exec::CertInfo::fingerprint_from_path("$D/ca-mldsa.crt"),
    rsa_crt => Exec::CertInfo::fingerprint_from_path($config{cert}),
    ml_crt  => Exec::CertInfo::fingerprint_from_path($ml_cert),
);

sub start_listener ($alg) {
    my $pdir = "$D/pairing-" . int(rand 1e9);
    pipe my $r, my $w or die "pipe: $!";
    my $pid = guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        close $r;
        $w->autoflush(1);
        open STDIN,  '<', '/dev/null';
        open STDOUT, '>', "$pdir.out";
        open STDERR, '>', "$pdir.err";
        eval {
            Exec::Pairing::run_pairing_mode(
                port => 0, cert => $config{cert}, key => $config{key},
                ca_dir => $D, pairing_dir => $pdir, timeout => $STEP,
                dispatcher_id => 'dA', cert_algorithm => $alg,
                log_fn => sub ($e) {
                    print $w "$e->{PORT}\n" if $e->{ACTION} eq 'pairing-mode-start';
                    print STDERR join(' ', map { "$_=" . ($e->{$_} // '') } sort keys %$e), "\n";
                },
            );
        };
        print STDERR "died: $@" if $@;
        POSIX::_exit($@ ? 1 : 0);
    }
    close $w;
    my $port;
    $port = <$r> if IO::Select->new($r)->can_read(15);
    close $r;
    chomp $port if defined $port;
    die "pairing listener did not start: " . (-f "$pdir.err" ? slurp("$pdir.err") : '') . "\n"
        unless defined $port && $port =~ /\A\d+\z/;
    return ($pid, $port, $pdir);
}

sub stop_pid ($pid) {
    return unless $pid;
    kill 'TERM', -$pid, $pid;
    waitpid $pid, 0;
}

sub queued ($pdir) {
    for (1 .. 100) {
        my ($f) = glob "$pdir/*.json";
        if ($f) { my $q = eval { decode_json(slurp($f)) }; return $q if $q }
        sleep 0.1;
    }
    return undef;
}

my $rsa_csr = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent1', bits => 3072);

# Submit as an agent: mldsa => capability; make_csr offered when capable.
# Approve with $approve_alg (default: the listener's). Returns what happened.
sub pair (%o) {
    my ($pid, $port, $pdir) = start_listener($o{listener});
    my %out;
    my $err = bounded(sub {
        my $sub = $out{sub} = Exec::Agent::AgentPairing::submit_pairing_request(
            'ctrl-exec' => '127.0.0.1', port => $port, timeout => 10,
            csr_pem => $rsa_csr->{csr_pem}, hostname => $o{name},
            mldsa => $o{mldsa},
            ($o{mldsa} ? (make_csr => sub ($alg) {
                Exec::Agent::AgentPairing::generate_key_and_csr(hostname => $o{name}, algorithm => $alg)
            }) : ()),
            ($o{fpr} ? (dispatcher_ca_fpr => $o{fpr}) : ()));
        return unless $sub->{ok};
        my $q = $out{q} = queued($pdir) or die "nothing queued\n";
        my $ok = eval {
            quiet(sub { Exec::Pairing::approve_request(reqid => $q->{id}, ca_dir => $D,
                pairing_dir => $pdir, registry_dir => $config{registry_dir},
                dispatcher_cert => $config{cert}, dispatcher_id => 'dA',
                cert_algorithm => $o{approve} // $o{listener}) });
            1;
        };
        $out{approve_error} = $@ unless $ok;
        $out{res} = Exec::Agent::AgentPairing::await_pairing_result(
            sock => $sub->{sock}, nonce => $sub->{nonce}, cert_mode => $sub->{cert_mode},
            ($o{fpr} ? (dispatcher_ca_fpr => $o{fpr}) : ()));
    });
    stop_pid($pid);
    die "pairing: $err" if $err;
    return \%out;
}

sub rec ($name) { Exec::Registry::get_agent(hostname => $name, registry_dir => $config{registry_dir}) }

subtest 'ml-dsa: a capable agent is issued ML-DSA' => sub {
    my $o = pair(listener => 'ml-dsa', name => 'agent1', mldsa => 1);
    ok $o->{sub}{ok}, 'request accepted' or diag $o->{sub}{error};
    is $o->{sub}{cert_algorithm}, 'ml-dsa', 'the agent saw the ML-DSA certificate and made an ML-DSA key';
    is Exec::CA::csr_algorithm($o->{q}{csr}), 'ml-dsa', 'queued CSR is ML-DSA-65';
    is $o->{q}{mldsa}, 1, 'capability recorded with the request';
    is $o->{q}{code}, $o->{sub}{code}, 'both sides show the same code (bound to the ML-DSA certificate)';
    is Exec::Digest::pairing_code_for(2, Exec::Digest::pairing_input($o->{q}{csr}, undef, undef),
        $fpr{ml_crt}), $o->{q}{code}, 'the code is that of the ML-DSA dispatcher certificate';
    ok $o->{res}{ok}, 'approved and delivered' or diag explain $o->{res};
    is Exec::CertAlg::pem_algorithm($o->{res}{cert_pem}), 'ml-dsa', 'certificate is ML-DSA';
    is Exec::CertInfo::verify_issued_by($o->{res}{cert_pem}, slurp("$D/ca-mldsa.crt")), undef,
        'issued by the ML-DSA CA';
    is Exec::CertInfo::fingerprint_from_pem($o->{res}{ca_pem}), $fpr{ml_ca}, 'the ML-DSA CA alone is delivered';
    is Exec::CertInfo::serial_to_hex($o->{res}{dispatcher_serial}),
        Exec::CertInfo::serial_from_path($ml_cert), 'serial of the ML-DSA dispatcher certificate';
    ok defined $o->{sub}{key_pem}, 'the new key is returned to be stored';
    is Exec::CertInfo::public_key_from_pem($o->{res}{cert_pem}),
        Exec::CertInfo::public_key_from_pem($o->{q}{csr}, 'req'), 'certificate is for that key';
    is rec('agent1')->{cert_algorithm}, 'ml-dsa', 'registry: ml-dsa';
    is rec('agent1')->{mldsa}, 1, 'registry: capable';
};

subtest 'ml-dsa: verified pairing pins the ML-DSA CA' => sub {
    my $o = pair(listener => 'ml-dsa', name => 'agent3', mldsa => 1, fpr => $fpr{ml_ca});
    ok $o->{sub}{ok} && $o->{res}{ok}, 'paired with the ML-DSA CA fingerprint'
        or diag explain [$o->{sub}{error}, $o->{res}];
    my $bad = pair(listener => 'ml-dsa', name => 'agent4', mldsa => 1, fpr => $fpr{rsa_ca});
    ok !$bad->{sub}{ok}, 'the RSA CA fingerprint does not match what a capable agent sees';
    my $ca = Exec::Pairing::ca_fingerprint(ca_dir => $D, cert => $ml_cert, algorithm => 'ml-dsa');
    is $ca->{fpr}, $fpr{ml_ca}, 'ca_fingerprint(algorithm => ml-dsa) is the ML-DSA CA';
};

subtest 'ml-dsa: an agent that sends an RSA CSR is refused with the reason' => sub {
    my $o = pair(listener => 'ml-dsa', name => 'agent2', mldsa => 0);
    ok !$o->{sub}{ok}, 'refused';
    is $o->{sub}{error}, "pairing refused: the agent's key is RSA but this dispatcher issues ML-DSA"
        . ' certificates (cert_algorithm = ml-dsa): the agent needs OpenSSL 3.5 or later and'
        . ' ctrl-exec-agent 0.14.28 or later', 'the reason, verbatim';
    ok !$o->{q}, 'nothing queued';
    ok !rec('agent2'), 'not registered';
};

subtest 'rsa: the same capable agent is issued RSA' => sub {
    my $o = pair(listener => 'rsa', name => 'agent5', mldsa => 1);
    ok $o->{sub}{ok} && $o->{res}{ok}, 'paired' or diag explain [$o->{sub}{error}, $o->{res}];
    is $o->{sub}{cert_algorithm}, 'rsa', 'the listener presented RSA only';
    is Exec::CertAlg::pem_algorithm($o->{res}{cert_pem}), 'rsa', 'certificate is RSA';
    is Exec::CertInfo::fingerprint_from_pem($o->{res}{ca_pem}), $fpr{rsa_ca}, 'RSA CA delivered';
    is $o->{q}{code}, Exec::Digest::pairing_code_for(2,
        Exec::Digest::pairing_input($o->{q}{csr}, undef, undef), $fpr{rsa_crt}), 'code bound to the RSA certificate';
    is rec('agent5')->{cert_algorithm}, 'rsa', 'registry: rsa';
};

subtest 'approval checks the setting again' => sub {
    my $o = pair(listener => 'rsa', name => 'agent6', mldsa => 0, approve => 'ml-dsa');
    ok $o->{sub}{ok}, 'queued under rsa';
    like $o->{approve_error} // '', qr/\Apairing refused: the agent's key is RSA but this dispatcher issues ML-DSA certificates/,
        'approval under ml-dsa refuses the RSA request';
    ok !rec('agent6'), 'not registered';
    ok !$o->{res}{ok}, 'the waiting agent is answered';
    like $o->{res}{error} // '', qr/\Apairing refused: the agent's key is RSA/, 'with the reason';
};

subtest 'keep-certificate requests (alg_refusal)' => sub {
    my %own = ($fpr{rsa_ca} => 'rsa', $fpr{ml_ca} => 'ml-dsa');
    my $rsa_cert = Exec::CA::sign_csr(csr_pem => $rsa_csr->{csr_pem}, ca_dir => $D, days => 5);
    my $r = Exec::Pairing::alg_refusal({ agent_cert => $rsa_cert, mldsa => 0 },
        { ca_fpr => 'f' x 64 }, 'ml-dsa', \%own);
    is $r->{code}, 'no-mldsa', 'keep without capability refused under ml-dsa';
    like $r->{reason}, qr/cannot check an ML-DSA certificate: it needs OpenSSL 3\.5 or later/, 'reason';
    $r = Exec::Pairing::alg_refusal({ agent_cert => $rsa_cert, mldsa => 1 },
        { ca_fpr => $fpr{rsa_ca} }, 'ml-dsa', \%own);
    is $r->{code}, 'kept-rsa-own', 'keeping an RSA certificate from our own RSA CA refused';
    is Exec::Pairing::alg_refusal({ agent_cert => $rsa_cert, mldsa => 1 },
        { ca_fpr => 'f' x 64 }, 'ml-dsa', \%own), undef, 'a capable agent keeping another CA\'s certificate';
    is Exec::Pairing::alg_refusal({ agent_cert => $rsa_cert, mldsa => 0 },
        { ca_fpr => $fpr{rsa_ca} }, 'rsa', \%own), undef, 'nothing refused under rsa';
    my $ml = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'x', algorithm => 'ml-dsa');
    $r = Exec::Pairing::alg_refusal({ csr => $ml->{csr_pem} }, undef, 'rsa', \%own);
    is $r->{code}, 'csr-mldsa', 'an ML-DSA CSR is refused under rsa';
    is $r->{reason}, "pairing refused: the agent's key is ML-DSA-65 but this dispatcher issues RSA"
        . ' certificates (cert_algorithm = rsa)', 'reason';
};

done_testing;
