#!/usr/bin/perl
# t/engine-agent-identity.t
#
# T-109 (R-044): the dispatcher checks the agent certificate's identity against
# the registry entry it addressed, on every connection, in the TLS handshake.
# A stub agent logs, per connection, whether the handshake completed and how
# many request bytes arrived, so "nothing was sent" is measured at the agent.
#
#   - an impostor (a valid certificate from the same CA, another name) at an
#     agent's address is refused for run, async result, ping, capabilities,
#     rotation broadcast and renewal, with 0 bytes delivered;
#   - another registered agent's name is refused even at first use;
#   - renamed, --name, keep-cert, --replace, renewed and rotated agents work;
#   - an entry registered before 0.14.11 is recorded in place: silently when
#     its agent presents the entry's name, by trust on first use (WARNING,
#     deprecated) when it presents another, and strict from then on;
#   - with first use switched off (0.15.0) such an entry is refused with the
#     edit-agent --agent-cn instruction, and --agent-cn makes it work.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp  qw(tempdir);
use JSON        qw(encode_json decode_json);
use FindBin     qw($Bin);
use Fcntl       qw(O_WRONLY O_APPEND O_CREAT);
use Time::HiRes qw(sleep);
use IO::Socket::INET;
use IO::Socket::SSL;
use lib        "$Bin/../lib", "$Bin/lib";
use ChildGuard  qw(guarded_fork);

{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}

use Exec::CA       qw();
use Exec::CertInfo qw();
use Exec::Engine   qw();
use Exec::Log      qw();
use Exec::Pairing  qw();
use Exec::Registry qw();
use Exec::Agent::AgentPairing qw();

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;

my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
ChildGuard::deadline(600);
my $REG = "$dir/registry";
mkdir $REG or die;

sub slurp ($p) { open my $fh, '<', $p or return ''; local $/; return scalar <$fh> }
sub spew ($p, $t) { open my $fh, '>', $p or die "$p: $!"; print $fh $t; close $fh }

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

# Every log line, from this process and the forked workers, to one file.
my $LOG = "$dir/log.jsonl";
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub ($level, $f) {
        sysopen my $fh, $LOG, O_WRONLY | O_APPEND | O_CREAT or return;
        syswrite $fh, encode_json({ LEVEL => $level, %$f }) . "\n";
        close $fh;
    };
}
sub log_lines { return map { decode_json($_) } grep { length } split /\n/, slurp($LOG) }
sub clear_log { spew($LOG, '') }

# The CLI modes use the default registry dir; point them at ours.
{
    no warnings qw(redefine once);
    no strict 'refs';
    for my $fn (qw(edit_agent list_agents)) {
        my $real = \&{"Exec::Registry::$fn"};
        *{"Exec::Registry::$fn"} = sub { $real->(@_, registry_dir => $REG) };
    }
}

# --- a dispatcher CA, a second CA (another dispatcher), certificates ---------

sub new_ca ($id) {
    my $d = "$dir/$id";
    mkdir $d or die;
    quiet(sub {
        Exec::CA::generate_ca(ca_dir => $d, bits => 2048, id => $id);
        Exec::CA::generate_dispatcher_cert(ca_dir => $d, bits => 2048,
            cert => "$d/dispatcher.crt", key => "$d/dispatcher.key");
    });
    return $d;
}
my $CA  = new_ca('d1');
my $CA2 = new_ca('d2');

my %CFG = (cert => "$CA/dispatcher.crt", key => "$CA/dispatcher.key", ca => "$CA/ca.crt",
           ca_dir => $CA, registry_dir => $REG, max_parallel => 2, read_timeout => 20);

my $n = 0;
# A key and a certificate named $cn, signed by the CA in $ca_dir.
sub agent_cert ($cn, $ca_dir = $CA) {
    my $d = "$dir/agent-" . ++$n;
    mkdir $d or die;
    my $k = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => $cn, bits => 3072);
    my $crt = quiet(sub { Exec::CA::sign_csr(csr_pem => $k->{csr_pem}, ca_dir => $ca_dir) });
    spew("$d/agent.crt", $crt);
    spew("$d/agent.key", $k->{key_pem});
    return { dir => $d, cert => "$d/agent.crt", key => "$d/agent.key", cn => $cn, pem => $crt };
}

# --- the stub agent ------------------------------------------------------------
# Serves one certificate over mTLS (trusting this dispatcher's CA) and answers
# each endpoint the dispatcher calls. Per connection it appends to its log
# "handshake-failed" or "bytes=<n> <method> <path>" - n is every byte of the
# request it received.

my %AGENT;   # port => { pid, log }

sub start_agent ($ac) {
    my $srv = IO::Socket::SSL->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 5,
        SSL_server => 1, SSL_cert_file => $ac->{cert}, SSL_key_file => $ac->{key},
        SSL_ca_file => "$CA/ca.crt", SSL_verify_mode => 0x03)
        or die "stub agent: $IO::Socket::SSL::SSL_ERROR";
    my $port = $srv->sockport;
    my $log  = "$ac->{dir}/conn-$port.log";
    spew($log, '');
    my $pid = guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        open STDERR, '>', '/dev/null';
        while (1) {
            my $c = $srv->accept;
            unless ($c) { _append($log, "handshake-failed\n"); next }
            my ($bytes, $req, $len) = (0, '', 0);
            local $SIG{ALRM} = sub { die "slow\n" };
            alarm 10;
            eval {
                while (defined(my $l = <$c>)) {
                    $bytes += length $l;
                    $req   ||= $l;
                    $len = $1 if $l =~ /^Content-Length:\s*(\d+)/i;
                    last if $l eq "\r\n";
                }
                my $body = '';
                while (length $body < $len) {
                    my $got = read $c, my $chunk, $len - length $body;
                    last unless $got;
                    $body .= $chunk;
                }
                $bytes += length $body;
            };
            alarm 0;
            my ($method, $path) = $req =~ /^(\S+)\s+(\S+)/;
            _append($log, "bytes=$bytes " . ($method // '-') . ' ' . ($path // '-') . "\n");
            my $out = _answer($ac, $method // '', $path // '');
            print $c "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                   . 'Content-Length: ' . length($out) . "\r\nConnection: close\r\n\r\n$out";
            $c->close(SSL_fast_shutdown => 1);
        }
    }
    close $srv;
    $AGENT{$port} = { pid => $pid, log => $log };
    return $port;
}

sub _append ($p, $t) { sysopen my $fh, $p, O_WRONLY | O_APPEND | O_CREAT or return; syswrite $fh, $t; close $fh }

sub _answer ($ac, $method, $path) {
    return encode_json({ exit => 0, stdout => "hi\n", stderr => '', host => $ac->{cn} })
        if $path eq '/run';
    # $ac->{ping_expiry}: report the certificate's expiry, as a real agent does.
    return encode_json({ status => 'ok', version => 't', host => $ac->{cn},
        ($ac->{ping_expiry} ? (expiry => Exec::CertInfo::expiry_from_path($ac->{cert})) : ()) })
        if $path eq '/ping';
    return encode_json({ status => 'done', exit => 0, stdout => '', stderr => '' })
        if $path =~ m{^/result/};
    return encode_json({ status => 'ok', scripts => [] }) if $path eq '/capabilities';
    return encode_json({ status => 'ok' }) if $path eq '/rotate-serial' || $path eq '/renew-complete';
    if ($path eq '/renew') {
        # The agent's renewal CSR carries its current certificate's CN.
        my $r = Exec::Agent::AgentPairing::generate_csr_only(hostname => $ac->{cn},
            key_path => $ac->{key});
        return encode_json({ status => 'ok', csr => $r->{csr_pem} });
    }
    return encode_json({ error => 'not found' });
}

sub stop_agents { for (values %AGENT) { kill 'TERM', $_->{pid}; waitpid $_->{pid}, 0 } %AGENT = () }

# What the agent on $port saw since the last call: (handshakes refused,
# request bytes received). Waits briefly for the agent to log a connection.
my %SEEN;
sub seen ($port) {
    my @l;
    for (1 .. 50) {
        @l = split /\n/, slurp($AGENT{$port}{log});
        last if @l > ($SEEN{$port} // 0);
        sleep 0.1;
    }
    my @new = @l[($SEEN{$port} // 0) .. $#l];
    $SEEN{$port} = @l;
    my $refused = grep { /^handshake-failed/ } @new;
    my $bytes = 0;
    $bytes += $_ for map { /^bytes=(\d+)/ ? $1 : () } @new;
    return ($refused, $bytes);
}

sub reg ($name, $port, %o) {
    Exec::Registry::register_agent(hostname => $name, ip => '127.0.0.1', port => $port,
        lookup_by => 'ip', registry_dir => $REG, %o);
}
sub rec ($name) { Exec::Registry::get_agent(hostname => $name, registry_dir => $REG) }
sub entry ($name) { { name => $name, target => Exec::Registry::resolve_target(hostname => $name,
    registry_dir => $REG) } }

sub ping ($name, %cfg) {
    return Exec::Engine::ping_all(hosts => [ entry($name) ], config => { %CFG, %cfg },
        renew => 0)->[0];
}

# --- 1. the impostor ---------------------------------------------------------

my $real     = agent_cert('agent-01');
my $impostor = agent_cert('agent-02');
my $p_real   = start_agent($real);
my $p_imp    = start_agent($impostor);

subtest 'the real agent is reached, and the agent counts what it receives' => sub {
    reg('agent-01', $p_real, agent_cn => 'agent-01');
    my $r = Exec::Engine::dispatch_all(hosts => [ entry('agent-01') ], script => 'hello',
        config => \%CFG, token => 'SECRET', input => { password => 'hunter2' })->[0];
    is $r->{exit}, 0, 'run ok' or diag explain $r;
    my ($refused, $bytes) = seen($p_real);
    is $refused, 0, 'handshake completed';
    cmp_ok $bytes, '>', 0, 'the request reached the agent (control for the byte count)';
};

subtest 'an impostor at the address is refused on every path, sent nothing' => sub {
    # agent-01's entry now points at the impostor's address: a valid
    # certificate from the same CA, named agent-02.
    Exec::Registry::edit_agent(hostname => 'agent-01', ip => '127.0.0.1', port => $p_imp);
    clear_log();
    my $msg = qr/certificate name 'agent-02' does not match agent 'agent-01'/;

    my $r = Exec::Engine::dispatch_all(hosts => [ entry('agent-01') ], script => 'hello',
        config => \%CFG, token => 'SECRET', input => { password => 'hunter2' })->[0];
    is $r->{exit}, -1, 'run: refused';
    like $r->{error}, $msg, 'run: the error names the entry and the certificate';
    like $r->{error}, qr/ced edit-agent agent-01 --agent-cn agent-02/, 'run: and the fix';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'run: handshake refused, 0 bytes received';

    $r = Exec::Engine::dispatch_all(hosts => [ entry('agent-01') ], script => 'hello',
        config => \%CFG, token => 'SECRET', async => 1)->[0];
    is $r->{status}, 'error', 'async run: refused';
    like $r->{error}, $msg, 'async run: named';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'async run: 0 bytes';

    $r = Exec::Engine::result_all(hosts => [ entry('agent-01') ], config => \%CFG,
        reqid => 'abcdef0123456789')->[0];
    is $r->{status}, 'error', 'result fetch: refused';
    like $r->{error}, $msg, 'result fetch: named';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'result fetch: 0 bytes';

    $r = ping('agent-01');
    is $r->{status}, 'error', 'ping: refused';
    like $r->{error}, $msg, 'ping: named';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'ping: 0 bytes';

    $r = Exec::Engine::capabilities_all(hosts => [ entry('agent-01') ], config => \%CFG)->[0];
    is $r->{status}, 'error', 'capabilities (discovery): refused';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'capabilities: 0 bytes';

    $r = Exec::Engine::rotate_all(hosts => [ entry('agent-01') ], serial => 'ab12',
        config => \%CFG)->[0];
    is $r->{status}, 'error', 'rotation broadcast: refused';
    like $r->{error}, $msg, 'rotation broadcast: named';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'rotation broadcast: 0 bytes';

    my $ok = eval { quiet(sub { Exec::Engine::_renew_one(host => '127.0.0.1', port => $p_imp,
        name => 'agent-01', config => \%CFG, reqid => 'r1') }); 1 };
    ok !$ok, 'renewal: refused';
    like $@, qr/renew refused: .*$msg/, 'renewal: named';
    is_deeply [ seen($p_imp) ], [ 1, 0 ], 'renewal: 0 bytes';

    my @err = grep { ($_->{ACTION} // '') eq 'agent-identity' } log_lines();
    is scalar(grep { $_->{LEVEL} eq 'ERR' && $_->{RESULT} eq 'refused'
                     && $_->{AGENT} eq 'agent-01' && $_->{CN} eq 'agent-02' } @err), 7,
        'each refusal logged at ERR with the entry and the CN';
    is rec('agent-01')->{agent_cn}, 'agent-01', 'the recorded identity is unchanged';
};

# --- 2. entries registered before 0.14.11 (no agent_cn) ------------------------

subtest 'an old entry whose agent presents its name is recorded silently' => sub {
    reg('agent-01', $p_real);     # as 0.14.10 wrote it
    ok !exists rec('agent-01')->{agent_cn}, 'no identity recorded';
    clear_log();
    is ping('agent-01')->{status}, 'ok', 'ping ok';
    is rec('agent-01')->{agent_cn}, 'agent-01', 'recorded in place';
    is rec('agent-01')->{agent_cn_source}, 'registry-name', 'source: the registry name';
    is scalar(grep { $_->{LEVEL} ne 'INFO' } log_lines()), 0, 'no warning';
    seen($p_real);
};

subtest 'an old mismatched entry is recorded by first use, then strict' => sub {
    my $old = agent_cert('old-name-01');     # e.g. renamed before 0.14.11
    my $p   = start_agent($old);
    reg('renamed-01', $p);
    clear_log();
    is ping('renamed-01')->{status}, 'ok', 'first use: the request goes through';
    my $r = rec('renamed-01');
    is $r->{agent_cn}, 'old-name-01', 'the presented name is recorded';
    is $r->{agent_cn_source}, 'first-use', 'as recorded by first use';
    my ($w) = grep { ($_->{RESULT} // '') eq 'recorded-first-use' } log_lines();
    ok $w, 'logged';
    is $w->{LEVEL}, 'WARNING', 'at WARNING';
    is "$w->{AGENT} $w->{CN}", 'renamed-01 old-name-01', 'naming the entry and the CN';
    like $w->{NOTE}, qr/deprecated, removed in 0\.15\.0/, 'saying first use is deprecated';
    is +(seen($p))[0], 0, 'the handshake completed';

    # Strict from now on: another name at that address is refused.
    my $other = agent_cert('someone-else');
    my $p2 = start_agent($other);
    Exec::Registry::edit_agent(hostname => 'renamed-01', port => $p2);
    $r = ping('renamed-01');
    is $r->{status}, 'error', 'a different name later is refused';
    like $r->{error}, qr/certificate name 'someone-else' does not match agent 'renamed-01' \(recorded 'old-name-01'\)/,
        'the error names the recorded identity';
    is_deeply [ seen($p2) ], [ 1, 0 ], '0 bytes';
    is rec('renamed-01')->{agent_cn}, 'old-name-01', 'the record is unchanged';
};

subtest 'another registered agent\'s name is refused even at first use' => sub {
    my $a2 = agent_cert('agent-02');
    my $p  = start_agent($a2);
    reg('agent-02', $p, agent_cn => 'agent-02');
    reg('agent-03', $p);          # old entry; the address now answers as agent-02
    clear_log();
    my $r = ping('agent-03');
    is $r->{status}, 'error', 'refused';
    like $r->{error}, qr/certificate name 'agent-02' is registered agent 'agent-02', not agent 'agent-03'/,
        'naming the other agent';
    is_deeply [ seen($p) ], [ 1, 0 ], '0 bytes';
    ok !exists rec('agent-03')->{agent_cn}, 'nothing recorded';
    my ($l) = grep { ($_->{REASON} // '') eq 'other-agent' } log_lines();
    is $l->{LEVEL}, 'ERR', 'logged at ERR';

    # By another entry's recorded name as well (a renamed agent).
    my $leg = agent_cert('legacy-cn');
    my $pl  = start_agent($leg);
    reg('agent-x', 1, agent_cn => 'legacy-cn');
    reg('agent-04', $pl);
    $r = ping('agent-04');
    like $r->{error}, qr/'legacy-cn' is registered agent 'agent-x'/, 'refused by a recorded agent_cn';
    is_deeply [ seen($pl) ], [ 1, 0 ], '0 bytes';
};

subtest 'first use switched off (0.15.0): refused with the instruction; --agent-cn fixes it' => sub {
    my $a5 = agent_cert('old-05');
    my $p  = start_agent($a5);
    reg('agent-05', $p);
    my $r = do {
        local $Exec::Engine::IDENTITY_FIRST_USE = 0;
        ping('agent-05');
    };
    is $r->{status}, 'error', 'refused';
    is $r->{error}, "certificate name 'old-05' does not match agent 'agent-05'; if this is the right"
        . ' agent run: ced edit-agent agent-05 --agent-cn old-05 (or re-pair)', 'the message';
    is_deeply [ seen($p) ], [ 1, 0 ], '0 bytes';
    ok !exists rec('agent-05')->{agent_cn}, 'nothing recorded';

    # The CLI sets it.
    my $out = '';
    {
        open my $save, '>&', \*STDOUT or die;
        close STDOUT;
        open STDOUT, '>', \$out or die;
        eval { main::mode_edit_agent({ agent_cn => 'old-05' }, 'agent-05') };
        close STDOUT;
        open STDOUT, '>&', $save or die;
    }
    is rec('agent-05')->{agent_cn}, 'old-05', 'edit-agent --agent-cn records it';
    is rec('agent-05')->{agent_cn_source}, 'operator', 'as set by the operator';
    $r = do { local $Exec::Engine::IDENTITY_FIRST_USE = 0; ping('agent-05') };
    is $r->{status}, 'ok', 'then the agent is reached';
    seen($p);

    # Switched off, an old entry whose agent presents its name still upgrades.
    reg('agent-01', $p_real);
    $r = do { local $Exec::Engine::IDENTITY_FIRST_USE = 0; ping('agent-01') };
    is $r->{status}, 'ok', 'switched off: CN == name still passes';
    is rec('agent-01')->{agent_cn}, 'agent-01', 'and is recorded';
    seen($p_real);

    eval { main::mode_edit_agent({ agent_cn => "bad\nname" }, 'agent-05') };
    like $@, qr/--agent-cn must be/, 'a CN with a control character is refused';
};

# --- 3. legitimate differences keep working ------------------------------------

subtest 'a renamed agent works and renews' => sub {
    my $a6 = agent_cert('agent-06');
    my $p  = start_agent($a6);
    reg('agent-06', $p, agent_cn => 'agent-06');
    Exec::Registry::edit_agent(hostname => 'agent-06', new_name => 'web-06');
    is rec('web-06')->{agent_cn}, 'agent-06', 'the rename keeps agent_cn';
    is ping('web-06')->{status}, 'ok', 'ping under the new name';
    seen($p);
    my $ok = eval { quiet(sub { Exec::Engine::_renew_one(host => '127.0.0.1', port => $p,
        name => 'web-06', config => \%CFG, reqid => 'r2') }); 1 };
    ok $ok, 'renewal signs the CSR for the recorded name' or diag $@;
    is rec('web-06')->{agent_cn}, 'agent-06', 'agent_cn unchanged by renewal';
    is ping('web-06')->{status}, 'ok', 'still reached after renewal (renewed)';
    seen($p);
};

# Approve a crafted request (as the pairing listener queues it).
sub approve (%o) {
    my $pdir = "$dir/pair-" . ++$n;
    mkdir $pdir or die;
    spew("$pdir/req$n.json", encode_json({ id => "req$n", hostname => $o{hostname},
        ip => '127.0.0.1', source_ip => '127.0.0.1', csr => $o{csr}, nonce => 'x',
        received => '2026-12-01T00:00:00Z', name_resolves => 1, port => $o{port},
        lookup_by => 'ip', %{ $o{extra} // {} } }));
    quiet(sub { Exec::Pairing::approve_request(reqid => "req$n", ca_dir => $CA,
        pairing_dir => $pdir, registry_dir => $REG, dispatcher_cert => $CFG{cert},
        dispatcher_id => 'd1', ($o{replace} ? (replace => 1) : ())) });
    my $a = decode_json(slurp("$pdir/req$n.approved"));
    return $a->{cert};
}

subtest 'an agent paired with --name works' => sub {
    my $k = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'chosen-name', bits => 3072);
    my $crt = approve(hostname => 'chosen-name', csr => $k->{csr_pem}, port => 7443);
    is rec('chosen-name')->{agent_cn}, 'chosen-name', 'pairing records the signed CN';
    is rec('chosen-name')->{agent_cn_source}, 'pairing', 'source: pairing';
    my $d = "$dir/named"; mkdir $d;
    spew("$d/agent.crt", $crt); spew("$d/agent.key", $k->{key_pem});
    my $p = start_agent({ dir => $d, cert => "$d/agent.crt", key => "$d/agent.key", cn => 'chosen-name' });
    Exec::Registry::edit_agent(hostname => 'chosen-name', port => $p);
    is ping('chosen-name')->{status}, 'ok', 'reached';
    seen($p);
};

subtest 'a keep-cert agent whose certificate names it otherwise works' => sub {
    # Paired with d2 as 'kept-cn'; pairs here as 'kept-here', keeping that cert.
    my $kc = agent_cert('kept-cn', $CA2);
    my $csr = Exec::Agent::AgentPairing::generate_csr_only(hostname => 'kept-here',
        key_path => $kc->{key})->{csr_pem};
    approve(hostname => 'kept-here', csr => $csr, port => 7443, extra => {
        agent_cert => $kc->{pem}, agent_ca => slurp("$CA2/ca.crt"),
        agent_ca_fpr => Exec::CertInfo::fingerprint_from_path("$CA2/ca.crt") });
    my $r = rec('kept-here');
    is $r->{agent_cn}, 'kept-cn', "the kept certificate's CN is recorded";
    ok length $r->{agent_ca}, 'and its CA pinned';
    my $p = start_agent($kc);
    Exec::Registry::edit_agent(hostname => 'kept-here', port => $p);
    is ping('kept-here')->{status}, 'ok', 'reached under the pinned CA and recorded CN';
    seen($p);
};

subtest 'approve --replace: the new agent works at the old one\'s address' => sub {
    # The node's own address (every other entry here is on 127.0.0.1).
    Exec::Registry::register_agent(hostname => 'old-node', ip => '192.0.2.7',
        agent_cn => 'old-node', registry_dir => $REG);
    my $k = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'new-node', bits => 3072);
    my $crt = approve(hostname => 'new-node', csr => $k->{csr_pem}, port => 7443, replace => 1,
        extra => { source_ip => '192.0.2.7' });
    ok !rec('old-node'), 'the old entry is removed';
    ok rec('agent-01'), 'entries at other addresses are kept';
    is rec('new-node')->{agent_cn}, 'new-node', 'the new one carries its CN';
    my $d = "$dir/replaced"; mkdir $d;
    spew("$d/agent.crt", $crt); spew("$d/agent.key", $k->{key_pem});
    my $p = start_agent({ dir => $d, cert => "$d/agent.crt", key => "$d/agent.key", cn => 'new-node' });
    Exec::Registry::edit_agent(hostname => 'new-node', port => $p);
    is ping('new-node')->{status}, 'ok', 'reached';
    seen($p);
};

subtest 'after a dispatcher certificate rotation agents are reached' => sub {
    reg('agent-01', $p_real, agent_cn => 'agent-01');
    quiet(sub { Exec::CA::generate_dispatcher_cert(ca_dir => $CA, bits => 2048,
        cert => "$CA/rotated.crt", key => "$CA/rotated.key") });
    my $r = ping('agent-01', cert => "$CA/rotated.crt", key => "$CA/rotated.key");
    is $r->{status}, 'ok', 'ping with the rotated certificate' or diag explain $r;
    $r = Exec::Engine::rotate_all(hosts => [ entry('agent-01') ], serial => 'ab12',
        config => \%CFG)->[0];
    is $r->{status}, 'ok', 'the rotation broadcast reaches the real agent';
    seen($p_real);
};

subtest 'doctor and list-agents show the identity' => sub {
    require Exec::Doctor::Dispatcher;
    my @f = Exec::Doctor::Dispatcher::_identity_checks(Exec::Registry::list_agents());
    my ($fu) = grep { $_->{check} eq 'agent-identity-first-use' } @f;
    ok $fu, 'first-use entry listed';
    like $fu->{what}, qr/'renamed-01'.*'old-name-01'.*removed in 0\.15\.0/, 'with review hint';
    is $fu->{fix}, 'sudo ctrl-exec-dispatcher edit-agent renamed-01 --agent-cn old-name-01'
        . ' (or re-pair if it is not)', 'and the confirm command';
    my @un = map { $_->{what} =~ /'([^']+)'/ ? $1 : () }
        grep { $_->{check} eq 'agent-identity-unrecorded' } @f;
    is_deeply [ sort @un ], [ 'agent-03', 'agent-04' ], 'unrecorded entries listed';
    is scalar(grep { $_->{severity} ne 'note' } @f), 0, 'all notes';

    my $out = '';
    open my $save, '>&', \*STDOUT or die;
    close STDOUT; open STDOUT, '>', \$out or die;
    main::mode_list_agents({});
    close STDOUT; open STDOUT, '>&', $save or die;
    like $out, qr/^renamed-01\s.*agent_cn=old-name-01 \(first use\)$/m, 'list-agents: first use';
    like $out, qr/^web-06\s.*agent_cn=agent-06$/m, 'list-agents: a CN other than the name';
    like $out, qr/^agent-03\s.*agent_cn=unrecorded$/m, 'list-agents: unrecorded';
    unlike $out, qr/^agent-01\s.*agent_cn=/m, 'list-agents: nothing when CN == name';
};

# --- T-162: the RSA floor, seen from the dispatcher -------------------------

# An agent certificate for a key of $bits bits, signed by $CA the way the
# dispatcher signs one, but without the CSR check (an agent whose certificate
# predates the floor, or came from other tooling).
sub weak_agent_cert ($cn, $bits) {
    my $d = "$dir/weak-" . ++$n;
    mkdir $d or die;
    system('openssl', 'genrsa', '-out', "$d/agent.key", $bits) == 0 or die;
    system('openssl', 'req', '-new', '-key', "$d/agent.key", '-out', "$d/agent.csr",
           '-subj', "/CN=$cn") == 0 or die;
    Exec::CA::_sign_leaf(csr_path => "$d/agent.csr", out_path => "$d/agent.crt", days => 30,
        ca_cert => "$CA/ca.crt", ca_key => "$CA/ca.key", role => 'agent');
    return { dir => $d, cert => "$d/agent.crt", key => "$d/agent.key", cn => $cn };
}

subtest 'T-162: approving a pairing request whose key is under 3072 bits is refused' => sub {
    my $small = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'small-key', bits => 2048);
    my $ok = eval { approve(hostname => 'small-key', csr => $small->{csr_pem}, port => 7443); 1 };
    ok !$ok, 'approval fails';
    like $@, qr/agent key is RSA 2048 bits; the minimum is 3072/, 'naming the size and the minimum';
    ok !rec('small-key'), 'the agent is not registered';
    my $big = Exec::Agent::AgentPairing::generate_key_and_csr(hostname => 'big-key', bits => 3072);
    ok eval { approve(hostname => 'big-key', csr => $big->{csr_pem}, port => 7443); 1 }, 'a 3072-bit key is approved'
        or diag $@;
    ok rec('big-key'), 'and registered';
};

subtest 'T-162: the RSA size of the certificate an agent presents is seen at ping' => sub {
    is Exec::CertInfo::rsa_key_bits(undef), undef, 'no certificate: undef';
    my $good = agent_cert('size-ok');
    my $weak = weak_agent_cert('size-small', 2048);
    $_->{ping_expiry} = 1 for $good, $weak;
    my $pg = start_agent($good);
    my $pw = start_agent($weak);
    reg('size-ok',    $pg, agent_cn => 'size-ok');
    reg('size-small', $pw, agent_cn => 'size-small');

    my $r = ping('size-ok');
    is $r->{status}, 'ok', 'ping ok';
    is $r->{cert_key_bits}, 3072, 'the ping result carries the key size (3072 here)';
    is rec('size-ok')->{cert_key_bits}, 3072, 'and the registry records it';

    $r = ping('size-small');
    is $r->{status}, 'ok', 'an agent below the floor is still reached';
    is $r->{cert_key_bits}, 2048, 'its 2048 bits are reported';
    is rec('size-small')->{cert_key_bits}, 2048, 'and recorded';

    require Exec::Doctor::Dispatcher;
    my @f = Exec::Doctor::Dispatcher::_registry_checks({ registry_dir => $REG, ca_dir => $CA });
    my @small = grep { $_->{check} eq 'agent-cert-key-small' } @f;
    is scalar(@small), 1, 'doctor: exactly one agent is reported';
    like $small[0]{what}, qr/Agent 'size-small': its certificate key is RSA 2048 bits; the minimum is 3072, so this dispatcher refuses to renew it\./,
        'doctor: names the agent, the size and the minimum';
    like $small[0]{fix}, qr/on size-small: sudo ctrl-exec-agent request-pairing --dispatcher .* --rekey, then: sudo ctrl-exec-dispatcher approve/,
        'doctor: and the re-pair fix';
    is $small[0]{severity}, 'problem', 'doctor: a problem';

    seen($pg); seen($pw);
};

subtest 'T-162: renewing a certificate whose key is under 3072 bits fails, it does not crash' => sub {
    my $weak = weak_agent_cert('renew-small', 2048);
    $weak->{ping_expiry} = 1;
    my $pw = start_agent($weak);
    reg('renew-small', $pw, agent_cn => 'renew-small');
    my $ok = eval { quiet(sub { Exec::Engine::_renew_one(host => '127.0.0.1', port => $pw,
        name => 'renew-small', config => \%CFG, reqid => 'r162') }); 1 };
    ok !$ok, 'renewal: refused';
    like $@, qr/\Aagent key is RSA 2048 bits; the minimum is 3072\b/, 'with the size and the minimum';
    ok !defined(rec('renew-small')->{staged_expiry}), 'nothing was staged';

    # Through ping_all with the certificate due for renewal, it is the existing
    # renewal-failure path: renew_error set, status still ok, no exception.
    my $r = quiet(sub { Exec::Engine::ping_all(hosts => [ entry('renew-small') ],
        config => { %CFG, cert_days => 3650 }, renew => 1)->[0] });
    is $r->{status}, 'ok', 'ping_all returns normally';
    like $r->{renew_error} // '', qr/agent key is RSA 2048 bits; the minimum is 3072/,
        'the failure is reported as renew_error (counted by maintain as RENEW_FAILED)';
    ok !$r->{renewed}, 'not marked renewed';
    seen($pw);
};


stop_agents();
done_testing();
