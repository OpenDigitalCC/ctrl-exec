#!/usr/bin/perl
# T-155: the expired-certificate report reads the certificate the agent serves,
# not the expiry stored in the registry (which can be wrong: 0.14.22 recorded
# expiries of certificates the agent never served).
#
# Real: a throwaway agent (t/lib/AgentRig.pm) serving a certificate that has
# expired, Exec::Engine::ping_all over a real connection, the probe
# Exec::TLS::read_served_cert, Exec::Registry in a temp dir, mode_maintain.
# Mocked: only what each subtest names (the probe, for the read-failure case).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use POSIX ();
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(decode_json);

# exit in the dispatcher dies (caught below); in a fan-out worker it must end the process.
my $PARENT; BEGIN { $PARENT = $$ }
BEGIN { *CORE::GLOBAL::exit = sub { POSIX::_exit($_[0] // 0) if $$ != $PARENT;
    die bless({ code => $_[0] // 0 }, 'Test::Exit') } }
require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}
require Exec::Engine;
require Exec::Registry;
require Exec::Log;
require Exec::Rotation;
require Exec::RunStore;
require Exec::TLS;
require Exec::CertInfo;

my @MON = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
sub openssl_date {
    my @t = gmtime($_[0]);
    return sprintf '%s %2d %02d:%02d:%02d %d GMT', $MON[$t[4]], $t[3], $t[2], $t[1], $t[0], $t[5] + 1900;
}
sub asn1 { my @t = gmtime($_[0]); sprintf '%02d%02d%02d%02d%02d%02dZ', $t[5] % 100, $t[4] + 1, @t[3,2,1,0] }
sub spit { open my $f, '>', $_[0] or die "$_[0]: $!"; print $f $_[1]; close $f }

my $NOW = time();
# Rate limiting off: the agent counts handshake failures per source address (3 in 10 minutes blocks it for an hour), and this test makes many.
my $rig = AgentRig->new(extra_conf => "rate_limit_disable = 1\n");
my $d   = $rig->{dir};

# Re-issue the agent's certificate so it ended three hours ago.
spit("$d/o.cnf", "[ca]\ndefault_ca=C\n[C]\ndatabase=$d/idx\nserial=$d/ser\nnew_certs_dir=$d\n"
    . "default_md=sha256\nunique_subject=no\npolicy=p\n[p]\ncommonName=optional\n");
spit("$d/idx", '');
spit("$d/ser", "0A0B0C\n");
my $ca = "openssl ca -batch -notext -preserveDN -config $d/o.cnf -in $d/agent.csr -cert $d/ca.crt "
       . "-keyfile $d/ca.key -out $d/agent.crt -startdate " . asn1($NOW - 3 * 86400)
       . ' -enddate ' . asn1($NOW - 3 * 3600) . " -extfile $d/agent.ext >/dev/null 2>&1";
is system($ca), 0, 'issued an agent certificate that expired three hours ago' or BAIL_OUT('openssl ca');
my $SERVED = Exec::CertInfo::expiry_from_path("$d/agent.crt");
my $SERIAL = Exec::CertInfo::serial_from_path("$d/agent.crt");
ok $rig->start, 'the agent serves it' or BAIL_OUT('agent did not start');
my $PORT = $rig->{port};

my $TMP = tempdir(CLEANUP => 1);
my $REG = "$TMP/agents";
mkdir $REG;
my $FUTURE = openssl_date($NOW + 100 * 86400);
my $PAST   = openssl_date($NOW - 7200);

sub write_conf {
    my ($extra) = @_;
    spit("$TMP/ctrl-exec.conf", "cert = $d/trusted.crt\nkey = $d/trusted.key\nca = $d/ca.crt\n"
        . "registry_dir = $REG\nrotation_file = $TMP/rotation.json\n" . ($extra // ''));
}
write_conf();
my %CONFIG = (cert => "$d/trusted.crt", key => "$d/trusted.key", ca => "$d/ca.crt",
              registry_dir => $REG, cert_days => 365);
sub reg { Exec::Registry::register_agent(hostname => 'cxa2', ip => '127.0.0.1', port => $PORT,
    lookup_by => 'ip', expiry => $_[0], registry_dir => $REG) }
sub rec { Exec::Registry::get_agent(hostname => 'cxa2', registry_dir => $REG) }
sub ping { Exec::Engine::ping_all(hosts => [ { name => 'cxa2', target => "127.0.0.1:$PORT" } ],
    config => \%CONFIG, renew => 0) }

my @log;
{
    no warnings qw(redefine once);
    my $real_log = \&Exec::Log::log_action;
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
    my $real_list = \&Exec::Registry::list_agents;
    *Exec::Registry::list_agents = sub { $real_list->(@_, registry_dir => $REG) };
    my $real_res = \&Exec::Registry::resolve_dispatch;
    *Exec::Registry::resolve_dispatch = sub { $real_res->(@_, registry_dir => $REG) };
    my $real_load = \&Exec::DispatcherConfig::load_config;
    *Exec::DispatcherConfig::load_config = sub { $real_load->("$TMP/ctrl-exec.conf") };
    *Exec::Rotation::check_and_rotate       = sub { { rotated => 0 } };
    *Exec::Rotation::broadcast_serial       = sub { 0 };
    *Exec::Rotation::expire_stale_agents    = sub { 0 };
    *Exec::Rotation::retire_previous_serial = sub { 0 };
    *Exec::RunStore::purge                  = sub { 0 };
}

subtest 'the probe reads the served certificate and the agent hears nothing' => sub {
    my $from = $rig->log_len;
    my $c = Exec::TLS::read_served_cert('127.0.0.1', $PORT);
    ok $c, 'a certificate was read, although the agent requires a client certificate and refuses the probe';
    is $c->{not_after}, $SERVED, 'notAfter is the served certificate\'s';
    is Exec::CertInfo::serial_to_hex($c->{serial}), Exec::CertInfo::serial_to_hex($SERIAL), 'serial is the served certificate\'s';
    like $c->{not_before}, qr/GMT\z/, 'notBefore is read too';
    sleep 1;
    my $new = substr($rig->log_text, $from);
    unlike $new, qr/ACTION=(?:ping|run|capabilities|renew|status|audit)\b/, 'the agent logged no request from the probe';
    # Closing on an agent before it has finished its side kills an agent older
    # than the fix (SIGPIPE in its accept loop): probe it repeatedly.
    Exec::TLS::read_served_cert('127.0.0.1', $PORT) for 1 .. 5;
    is waitpid($rig->{pid}, POSIX::WNOHANG()), 0, 'the agent is still running after six probes';
    ok IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $PORT), '... and accepting connections';
};

subtest 'the probe presents no client certificate and sends no bytes' => sub {
    # The dispatcher's certificate is the process-wide SSL default, as _build_ua
    # sets it; the probe must not use it. A server that asks for a client
    # certificate (without requiring one) records what it received.
    require IO::Socket::SSL; require IO::Select;
    IO::Socket::SSL::set_defaults(SSL_cert_file => "$d/trusted.crt", SSL_key_file => "$d/trusted.key",
        SSL_ca_file => "$d/ca.crt", SSL_verify_mode => 0x01);
    my $srv = IO::Socket::SSL->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0,
        SSL_cert_file => "$d/agent.crt", SSL_key_file => "$d/agent.key", SSL_ca_file => "$d/ca.crt",
        SSL_verify_mode => 0x01) or die "listen: " . IO::Socket::SSL::errstr();
    my $sport = $srv->sockport;
    my $out = "$TMP/server-saw";
    my $pid = fork // die;
    if (!$pid) {
        local $SIG{PIPE} = "IGNORE";
        my $saw = eval {
            my $s = $srv->accept or return 'no connection: ' . IO::Socket::SSL::errstr();
            my $peer = $s->peer_certificate ? 'client-cert' : 'no-client-cert';
            my $buf = ''; my $r = IO::Select->new($s);
            $s->sysread($buf, 100) if $r->can_read(1);
            return "$peer bytes=" . length($buf);
        } // "died: $@";
        spit($out, $saw) or warn "spit: $!";
        POSIX::_exit(0);
    }
    my $c = Exec::TLS::read_served_cert('127.0.0.1', $sport);
    waitpid($pid, 0);
    ok $c, 'read from a server that accepts any client';
    open my $f, "<", $out or die "no $out: $! (child status $?)"; my $saw = <$f>;
    is $saw, 'no-client-cert bytes=0', 'no client certificate presented, nothing sent';
    IO::Socket::SSL::set_defaults();
};

subtest 'an expired served certificate is reported with its served date; the registry follows' => sub {
    reg($FUTURE);
    my $r = ping()->[0];
    like $r->{error}, qr/^TLS handshake/, 'the ping fails at the handshake';
    is $r->{cert_state}, 'expired', 'reported expired although the registry holds a future expiry';
    is $r->{cert_expiry}, $SERVED, '... with the served date';
    is $r->{cert_source}, 'served', '... read from the certificate it serves';
    is rec()->{expiry}, $SERVED, 'the registry expiry is now the served one';

    reg($FUTURE);
    @log = ();
    my $out = '';
    {
        local *STDOUT; open STDOUT, '>', \$out or die;
        eval { main::mode_maintain({}); 1 } or do { die $@ unless ref $@ eq 'Test::Exit' };
    }
    my ($e) = grep { $_->[1]{ACTION} eq 'cert-expired' } @log;
    ok $e, 'maintenance logs cert-expired';
    is $e->[1]{EXPIRY}, $SERVED, '... with the served date';
    like $e->[1]{MESSAGE}, qr/expired on \Q$SERVED\E \(read from the certificate it serves\)/, '... said in the message';
    like $out, qr/^Certificates: 1 expired/m, 'and counted';
    is rec()->{expiry}, $SERVED, 'registry updated by maintenance too';
};

subtest 'a failed read falls back to the stored expiry' => sub {
    no warnings 'redefine';
    local *Exec::Engine::_read_served_cert = sub { undef };
    reg($PAST);
    my $r = ping()->[0];
    is $r->{cert_state}, 'expired', 'stored expiry in the past: expired as in 0.14.25';
    is $r->{cert_expiry}, $PAST, '... naming the stored date';
    isnt $r->{cert_source}, 'served', '... not claimed as served';
    reg($FUTURE);
    $r = ping()->[0];
    ok !exists $r->{cert_state}, 'stored expiry in the future, read failed: not marked (a TLS failure alone is not proof)';
    is rec()->{expiry}, $FUTURE, 'the registry is left alone';

    # A real failed read: nothing listens on the port.
    my $closed = AgentRig::_free_port();
    is(Exec::TLS::read_served_cert('127.0.0.1', $closed), undef, 'a closed port gives undef, no die');
};

subtest 'ced ping shows the served expiry of an agent it could not ping' => sub {
    my $out = '';
    { local *STDOUT; open STDOUT, '>', \$out or die;
      main::_format_ping_results([ { host => 'cxa2', status => 'error', rtt => '1ms',
          cert_state => 'expired', cert_expiry => $SERVED } ]); }
    like $out, qr/\Q$SERVED\E \(expired\)/, 'the expired date is in the CERT EXPIRY column';
};

subtest 'the re-pair address: the configured name when there is one, else the placeholder' => sub {
    my $run = sub {
        reg($FUTURE);
        my $out = '';
        {
            local *STDOUT; open STDOUT, '>', \$out or die;
            eval { main::mode_maintain({}); 1 } or do { die $@ unless ref $@ eq 'Test::Exit' };
        }
        return $out;
    };
    like $run->(), qr/request-pairing --dispatcher <this-host>,/, 'no dispatcher_id configured: placeholder kept';
    write_conf("dispatcher_id = ctrl.example.net\n");
    like $run->(), qr/request-pairing --dispatcher ctrl\.example\.net,/, 'dispatcher_id configured: used';
    unlike $run->(), qr/<this-host>/, '... and no placeholder left';
    write_conf("dispatcher_id = bad name;rm\n");
    like $run->(), qr/--dispatcher <this-host>,/, 'a value that is not a plain name is not put in a command';
};

diag $rig->log_text unless Test::More->builder->is_passing;
done_testing;
