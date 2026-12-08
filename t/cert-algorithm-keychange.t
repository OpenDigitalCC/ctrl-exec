#!/usr/bin/perl
# The agent's side of a certificate algorithm change (T-154), on temp files:
#   key_change_refusal  who may ask for one
#   begin/stage         the new key kept pending, the delivered set checked
#                       and staged with the live set untouched
#   promote             adopted together; modes kept; map updated; a crash
#                       part way is completed by the next start; an invalid
#                       set is dropped and the live set kept
#   rollback            ML-DSA back to RSA by the same path
#   ping fields, cert-staged
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Copy qw(copy);
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use NoSyslog ();

use Exec::CA       qw();
use Exec::CertAlg  qw();
use Exec::CertInfo qw();
use Exec::Agent::AgentPairing qw();
use Exec::Agent::Server qw();

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;
plan skip_all => 'this host cannot make ML-DSA certificates'
    unless Exec::CertAlg::mldsa_supported();

my $T = tempdir(CLEANUP => 1);
sub slurp ($p) { open my $fh, '<', $p or return ''; local $/; scalar <$fh> }
sub spit ($p, $t) { open my $fh, '>', $p or die "$p: $!"; print $fh $t; close $fh }
sub quiet ($code) {
    open my $se, '>&', \*STDERR or die;
    open STDERR, '>', '/dev/null';
    my @r = eval { $code->() };
    my $e = $@;
    open STDERR, '>&', $se;
    die $e if $e;
    return wantarray ? @r : $r[0];
}

# Two dispatchers' CAs: dA (RSA + ML-DSA) and dB (RSA).
my %disp;
for my $id (qw(dA dB)) {
    my $d = "$T/$id";
    mkdir $d or die;
    my %c = (cert => "$d/dispatcher.crt", key => "$d/dispatcher.key", ca => "$d/ca.crt",
             ca_dir => $d, cert_algorithm => 'ml-dsa');
    quiet(sub {
        Exec::CA::generate_ca(ca_dir => $d, bits => 2048, id => $id);
        Exec::CA::generate_dispatcher_cert(ca_dir => $d, bits => 2048, cert => $c{cert}, key => $c{key});
        if ($id eq 'dA') {
            Exec::CertAlg::configure(\%c);
            Exec::CertAlg::ensure_dispatcher_files(\%c, dispatcher_id => $id);
        }
    });
    $disp{$id} = { %c,
        rsa_fpr    => Exec::CertInfo::fingerprint_from_path("$d/ca.crt"),
        rsa_serial => Exec::CertInfo::serial_from_path($c{cert}) };
    if ($id eq 'dA') {
        $disp{$id}{ml_fpr}    = Exec::CertInfo::fingerprint_from_path("$d/ca-mldsa.crt");
        $disp{$id}{ml_serial} = Exec::CertInfo::serial_from_path("$d/dispatcher-mldsa.crt");
    }
}
Exec::CertAlg::setting('rsa');

# A fresh agent paired with dA on RSA (and optionally also trusting dB).
my $n = 0;
sub agent (%o) {
    my $d = "$T/agent" . ++$n;
    mkdir $d or die;
    mkdir "$d/state" or die;
    my $pair = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent1', bits => 3072);
    spit("$d/agent.key", $pair->{key_pem});
    chmod 0640, "$d/agent.key";
    spit("$d/agent.crt", Exec::CA::sign_csr(csr_pem => $pair->{csr_pem}, ca_dir => $disp{dA}{ca_dir},
        days => 30));
    chmod 0640, "$d/agent.crt";
    my $bundle = slurp($disp{dA}{ca}) . ($o{with_dB} ? slurp($disp{dB}{ca}) : '');
    spit("$d/ca.crt", $bundle);
    my $map = "$disp{dA}{rsa_fpr} $disp{dA}{rsa_serial} dA\n"
            . ($o{with_dB} ? "$disp{dB}{rsa_fpr} $disp{dB}{rsa_serial} dB\n" : '');
    spit("$d/state/dispatchers", $map);
    return {
        dir => $d,
        config => { cert => "$d/agent.crt", key => "$d/agent.key", ca => "$d/ca.crt",
                    cert_staging_path => "$d/state/agent.crt.staged",
                    trusted_dispatchers_path => "$d/state/dispatchers" },
    };
}

# The caller view handle_connection builds: the trusted map and the issuers of
# the caller's certificate in the agent's bundle.
sub caller_view ($ag, $id, $alg = 'rsa') {
    my $c = $ag->{config};
    my $cert = $alg eq 'rsa' ? $disp{$id}{cert} : "$disp{$id}{ca_dir}/dispatcher-mldsa.crt";
    my $bundle = Exec::Agent::AgentPairing::load_ca_bundle($c->{ca});
    my @iss = Exec::Agent::AgentPairing::pem_issuers(slurp($cert), $bundle);
    Exec::Agent::AgentPairing::free_ca_bundle($bundle);
    my $trusted = Exec::Agent::AgentPairing::trusted_for_issuers(
        Exec::Agent::AgentPairing::load_trusted_dispatchers(
            path => $c->{trusted_dispatchers_path}, ca_path => $c->{ca}), \@iss);
    return (peer_serial => Exec::CertInfo::serial_from_path($cert), trusted => $trusted,
            peer_issuers => \@iss);
}

# The dispatcher's half: sign the pending key's CSR with dA's CA of $alg.
sub deliver ($ag, $alg, %o) {
    my $csr = Exec::Agent::AgentPairing::begin_key_change(config => $ag->{config}, alg => $alg,
        cn => 'agent1');
    my $cert = Exec::CA::sign_csr(csr_pem => $o{csr} // $csr->{csr_pem}, ca_dir => $disp{dA}{ca_dir},
        days => 30, algorithm => $alg);
    my $ca = Exec::CA::read_ca_cert(ca_dir => $disp{dA}{ca_dir}, algorithm => $alg);
    return Exec::Agent::AgentPairing::stage_key_change(config => $ag->{config}, cert_pem => $cert,
        ca_pem => $o{ca} // $ca, alg => $alg,
        dispatcher_serial => $alg eq 'rsa' ? $disp{dA}{rsa_serial} : $disp{dA}{ml_serial},
        dispatcher_id => 'dA');
}

subtest 'key_change_refusal' => sub {
    my $ag = agent();
    my ($why, $id) = Exec::Agent::AgentPairing::key_change_refusal(config => $ag->{config},
        alg => 'ml-dsa', caller_view($ag, 'dA'));
    is $why, undef, 'the issuing dispatcher may change the key';
    is $id, 'dA', 'its id';

    ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $ag->{config}, alg => 'ml-dsa',
        caller_view($ag, 'dA'), peer_serial => 'abcdef');
    is $why, 'key change refused: the caller is not a trusted dispatcher of this agent', 'untrusted caller';

    my $two = agent(with_dB => 1);
    ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $two->{config}, alg => 'ml-dsa',
        caller_view($two, 'dB'));
    is $why, "key change refused: only the dispatcher whose CA issued this agent's certificate may change its key",
        'another trusted dispatcher may not';
    ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $two->{config}, alg => 'ml-dsa',
        caller_view($two, 'dA'));
    like $why, qr/\Akey change refused: this agent is also paired with dispatcher\(s\) dB, which verify it by the CA of its current certificate/,
        'refused while another dispatcher trusts the agent (C1)';

    {
        local $Exec::CertAlg::MLDSA_PROBE = sub { 0 };
        ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $ag->{config}, alg => 'ml-dsa',
            caller_view($ag, 'dA'));
        is $why, 'key change refused: this agent cannot make ML-DSA keys (it needs OpenSSL 3.5 or later)',
            'ML-DSA refused without the capability';
    }
    ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $ag->{config}, alg => 'dsa',
        caller_view($ag, 'dA'));
    is $why, "unknown certificate algorithm 'dsa'", 'unknown algorithm';
};

subtest 'stage: checked, live set untouched; crash before adoption keeps the old set' => sub {
    my $ag = agent();
    my $d = $ag->{dir};
    my %live = map { $_ => slurp("$d/$_") } qw(agent.key agent.crt ca.crt);
    my $r = quiet(sub { deliver($ag, 'ml-dsa') });
    ok $r->{ok}, 'staged' or diag $r->{error};
    ok -f "$d/state/agent.keychange.staged", 'staged file';
    is((stat "$d/state/agent.keychange.staged")[2] & 07777, 0600, 'staged file 0600');
    ok !-e "$d/state/agent.key.keychange", 'pending key consumed';
    is slurp("$d/$_"), $live{$_}, "live $_ untouched" for qw(agent.key agent.crt ca.crt);
    ok Exec::Agent::AgentPairing::key_change_staged($ag->{config}), 'key_change_staged';
    # The "crash": nothing adopts the set; the old one is still whole and valid.
    my ($ok, $why) = Exec::Agent::AgentPairing::validate_cert(cert_pem => $live{'agent.crt'},
        ca_path => "$d/ca.crt", key_path => "$d/agent.key");
    ok $ok, 'old set still valid while staged' or diag $why;
    is Exec::CertAlg::path_algorithm("$d/agent.crt"), 'rsa', 'still serving RSA';
};

subtest 'stage refuses a bad delivery' => sub {
    my $ag = agent();
    my $two = slurp("$disp{dA}{ca_dir}/ca-mldsa.crt") . slurp($disp{dB}{ca});
    my $r = quiet(sub { deliver($ag, 'ml-dsa', ca => $two) });
    is $r->{error}, 'key change: the delivered CA must be exactly one certificate', 'two CAs';
    $r = quiet(sub { deliver($ag, 'ml-dsa', ca => slurp($disp{dA}{ca})) });
    is $r->{error}, 'key change: the delivered CA is not ML-DSA-65', 'CA of the other algorithm';
    my $other = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'agent1', algorithm => 'ml-dsa');
    $r = quiet(sub { deliver($ag, 'ml-dsa', csr => $other->{csr_pem}) });
    is $r->{error}, 'key change: the certificate is not for the new key', 'certificate for another key';
    ok !-e "$ag->{dir}/state/agent.keychange.staged", 'nothing staged';
    my $nopend = Exec::Agent::AgentPairing::stage_key_change(config => $ag->{config},
        cert_pem => slurp("$ag->{dir}/agent.crt"), ca_pem => slurp("$disp{dA}{ca_dir}/ca-mldsa.crt"),
        alg => 'ml-dsa', dispatcher_serial => 'ab', dispatcher_id => 'dA');
    like $nopend->{error}, qr/\Akey change: /, 'refused without a pending key: ' . $nopend->{error};
};

my $moved;
subtest 'promote: adopted together, modes kept, map updated' => sub {
    my $ag = $moved = agent();
    my $d = $ag->{dir};
    ok quiet(sub { deliver($ag, 'ml-dsa') })->{ok}, 'staged';
    my $r = Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config});
    is_deeply $r, { ok => 1, promoted => 1, algorithm => 'ml-dsa' }, 'promoted';
    is Exec::CertAlg::path_algorithm("$d/agent.crt"), 'ml-dsa', 'certificate ML-DSA';
    is Exec::CertInfo::public_key_from_pem(slurp("$d/agent.crt")),
        scalar `openssl pkey -in $d/agent.key -pubout 2>/dev/null`, 'key matches';
    is((stat "$d/$_")[2] & 07777, 0640, "$_ mode kept") for qw(agent.key agent.crt);
    my @ca = Exec::Agent::AgentPairing::pem_certs(slurp("$d/ca.crt"));
    is_deeply [ map { Exec::CertInfo::fingerprint_from_pem($_) } @ca ], [ $disp{dA}{ml_fpr} ],
        'bundle: RSA CA of dA replaced by its ML-DSA CA';
    my $hex = Exec::CertInfo::serial_to_hex($disp{dA}{ml_serial});
    is slurp("$d/state/dispatchers") =~ s/^#.*\n//mgr, "$disp{dA}{ml_fpr} $hex dA\n", 'map: the ML-DSA entry only';
    ok !-e "$d/state/agent.keychange.staged", 'staged file removed';
    is_deeply Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config}),
        { ok => 1, promoted => 0 }, 'nothing left to promote';
};

subtest 'promote interrupted after the files: the next start completes it' => sub {
    my $ag = agent();
    my $d = $ag->{dir};
    ok quiet(sub { deliver($ag, 'ml-dsa') })->{ok}, 'staged';
    # The map cannot be written: promotion stops after installing the files.
    mkdir "$d/ro" or die;
    copy("$d/state/dispatchers", "$d/ro/dispatchers") or die;
    $ag->{config}{trusted_dispatchers_path} = "$d/ro/dispatchers";
    chmod 0555, "$d/ro";
    SKIP: {
        skip 'running as root: a read-only directory does not stop it', 4 if $> == 0;
        my $r = Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config});
        ok !$r->{ok}, 'stopped part way: ' . ($r->{error} // '');
        ok -f "$d/state/agent.keychange.staged", 'staged file kept for the next start';
        chmod 0755, "$d/ro";
        $r = Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config});
        ok $r->{ok} && $r->{promoted}, 'next start completes it';
        like slurp("$d/ro/dispatchers"), qr/^\Q$disp{dA}{ml_fpr}\E \S+ dA$/m, 'map updated';
    }
    chmod 0755, "$d/ro";
};

subtest 'an invalid staged set is dropped, the live set kept' => sub {
    my $ag = agent();
    my $d = $ag->{dir};
    my %live = map { $_ => slurp("$d/$_") } qw(agent.key agent.crt ca.crt);
    spit("$d/state/agent.keychange.staged", '{"key":"x"');
    my $r = Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config});
    is $r->{error}, 'key change dropped: the staged key change is unreadable', 'unreadable dropped';
    ok !-e "$d/state/agent.keychange.staged", 'removed';
    is slurp("$d/$_"), $live{$_}, "live $_ kept" for qw(agent.key agent.crt ca.crt);
    # A set whose certificate is not for its key.
    ok quiet(sub { deliver($ag, 'ml-dsa') })->{ok}, 'staged';
    require JSON;
    my $set = JSON::decode_json(slurp("$d/state/agent.keychange.staged"));
    $set->{key} = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'x', algorithm => 'ml-dsa')->{key_pem};
    spit("$d/state/agent.keychange.staged", JSON::encode_json($set));
    $r = Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config});
    is $r->{error}, 'key change dropped: the certificate is not for the new key', 'mismatched set dropped';
    is slurp("$d/$_"), $live{$_}, "live $_ kept" for qw(agent.key agent.crt ca.crt);
};

subtest 'rollback: ML-DSA back to RSA' => sub {
    my $ag = $moved;
    my $d = $ag->{dir};
    my ($why) = Exec::Agent::AgentPairing::key_change_refusal(config => $ag->{config}, alg => 'rsa',
        caller_view($ag, 'dA', 'ml-dsa'));
    is $why, undef, 'the ML-DSA dispatcher certificate may ask for RSA';
    ok quiet(sub { deliver($ag, 'rsa') })->{ok}, 'staged';
    ok Exec::Agent::AgentPairing::promote_key_change(config => $ag->{config})->{promoted}, 'promoted';
    is Exec::CertAlg::path_algorithm("$d/agent.crt"), 'rsa', 'certificate RSA';
    is_deeply [ map { Exec::CertInfo::fingerprint_from_pem($_) }
        Exec::Agent::AgentPairing::pem_certs(slurp("$d/ca.crt")) ], [ $disp{dA}{rsa_fpr} ], 'bundle: RSA CA';
    like slurp("$d/state/dispatchers"), qr/^\Q$disp{dA}{rsa_fpr}\E \S+ dA$/m, 'map: RSA entry';
    unlike slurp("$d/state/dispatchers"), qr/^\Q$disp{dA}{ml_fpr}\E /m, 'map: ML-DSA entry gone';
};

subtest 'ping fields; cert-staged sees a key change' => sub {
    my $ag = agent();
    my %f = Exec::Agent::Server::cert_algorithm_fields($ag->{config});
    ok $f{mldsa}, 'mldsa true here';
    is $f{cert_algorithm}, 'rsa', 'cert_algorithm of the served certificate';
    {
        local $Exec::CertAlg::MLDSA_PROBE = sub { 0 };
        %f = Exec::Agent::Server::cert_algorithm_fields($ag->{config});
        ok !$f{mldsa}, 'mldsa false without the capability';
    }
    my $conf = "$ag->{dir}/agent.conf";
    spit($conf, join('', map { "$_ = $ag->{config}{$_}\n" } sort keys %{ $ag->{config} })
        . "port = 7443\nrevoked_serials = $ag->{dir}/revoked\nasync_runs_dir = $ag->{dir}/runs\n");
    spit("$ag->{dir}/scripts.conf", '');
    my @cmd = ('timeout', '60', $^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog',
        "$Bin/../bin/ctrl-exec-agent", '--config', $conf, 'cert-staged');
    is system(@cmd) >> 8, 1, 'cert-staged: nothing staged (1)';
    ok quiet(sub { deliver($ag, 'ml-dsa') })->{ok}, 'key change staged';
    is system(@cmd) >> 8, 0, 'cert-staged: a key change is staged (0)';
};

done_testing;
