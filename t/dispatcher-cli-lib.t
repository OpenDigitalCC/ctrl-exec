#!/usr/bin/perl
# T-033: logic moved out of bin/ctrl-exec-dispatcher into lib/ stays there.
# The risk named in the task is a tested copy that is not the production copy:
# a lib function with its own unit test while the CLI keeps (or regrows) its own
# version. Two checks per extraction:
#   1. the CLI defines no sub of the moved name and its source holds none of
#      the moved code's markers (so a copy under a new name is caught too);
#   2. the CLI's mode calls the lib function: the lib function is replaced by a
#      stub returning a value no real run produces, and the CLI's output must
#      show it. A CLI that computed the result itself would print its own.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json);

BEGIN {
    *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') };
}

my $BIN = "$Bin/../bin/ctrl-exec-dispatcher";
{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do $BIN;
    die "Could not load dispatcher: $@" if $@;
}
my $src = do { open my $fh, '<', $BIN or die "$BIN: $!"; local $/; <$fh> };

# Whatever a CLI that kept its own copy would reach on this host (the registry,
# the agents, the rotation and run-store state under /var/lib/ctrl-exec) is a
# stub here, so a failing guard never touches an installed dispatcher.
{
    no warnings qw(redefine once);
    *Exec::Registry::list_agents = sub { [] };
    *Exec::Registry::resolve_dispatch = sub { { ok => 1, hosts => [] } };
    *Exec::Engine::ping_all = sub { [] };
    *Exec::Rotation::check_and_rotate       = sub { {} };
    *Exec::Rotation::broadcast_serial       = sub { 0 };
    *Exec::Rotation::expire_stale_agents    = sub { 0 };
    *Exec::Rotation::retire_previous_serial = sub { 0 };
    *Exec::Rotation::run_check_loop         = sub { 0 };
    *Exec::Pairing::run_pairing_mode        = sub { die "guard: the real listener was reached\n" };
    *Exec::RunStore::purge = sub { 0 };
    *Exec::RunStore::aggregate = sub { undef };
    *Exec::Rotation::load_state = sub { undef };
    *Exec::RunStore::stop = sub { undef };
    *Exec::Log::log_action = sub { };
}

# Run a CLI mode; return (stdout, exit code or undef, error).
sub cli ($code) {
    my $out = '';
    my ($ok, $exit);
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        $ok = eval { $code->(); 1 };
    }
    my $err = $@;
    if (!$ok && ref $err eq 'Test::Exit') { $exit = $err->{code}; $err = '' }
    return ($out, $exit, $err);
}

# --- maintain -> Exec::Maintain ----------------------------------------------
subtest 'maintain: the pass is Exec::Maintain::run' => sub {
    ok !defined &main::_cert_expired_message, 'no _cert_expired_message in the CLI';
    ok defined &Exec::Maintain::run, 'Exec::Maintain::run exists';
    for my $marker ('Exec::Rotation::retire_previous_serial', 'Exec::RunStore::purge',
                    "ACTION => 'cert-expired'", "ACTION => 'cert-expiring'",
                    "ACTION => 'maintain'", 'PHASE =>') {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }

    my %seen;
    no warnings qw(redefine once);
    local *main::_load_config = sub { { stub => 1 } };
    local *Exec::Maintain::run = sub (%o) {
        %seen = %o;
        return { ok => 0, agents => 7, pinged => 5, failed => ['purge'], renewed => ['r1'],
                 renew_failed => [], rotate => { rotated => 0 }, expired => 11, retired => 12,
                 purged => 13, cert_expired => [], cert_expiring => [], expired_lines => [],
                 expiring_lines => [], cert_algorithm => 'rsa', mldsa_blockers => [] };
    };
    my ($out, $exit) = cli(sub { main::mode_maintain({ json => 1, port => 7555 }) });
    my $j = eval { decode_json($out) } // {};
    is_deeply [ @$j{qw(agents pinged expired retired purged)} ], [7, 5, 11, 12, 13],
        'the --json report is the one Exec::Maintain::run returned';
    is_deeply $j->{failed}, ['purge'], 'failed phases from the lib report';
    is $exit, 1, 'exit 1 on a failed phase from the lib report';
    is $seen{port}, 7555, 'the CLI passes --port';
    is_deeply $seen{config}, { stub => 1 }, 'the CLI passes its config';
    is ref $seen{resolve_hosts}, 'CODE', 'the CLI passes its host resolver';

    ($out, $exit) = cli(sub { main::mode_maintain({}) });
    like $out, qr/^Maintenance run: 5\/7 agents pinged/m, 'the text report too';
};

# --- pairing-mode lifecycle -> Exec::Pairing::Listener ---------------------
subtest 'pairing-mode: the listener lifecycle is Exec::Pairing::Listener' => sub {
    ok !defined &{"main::$_"}, "no $_ in the CLI"
        for qw(_pairing_read_pidfile _pairing_write_pidfile _pairing_assert_not_running);
    for my $marker ('run_check_loop', 'run_pairing_mode', 'setsid', "kill 'TERM'", 'waitpid') {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }

    no warnings qw(redefine once);
    my (%serve, %bg, $asserted);
    local *Exec::Pairing::Listener::serve = sub (%o) { %serve = %o; return };
    local *Exec::Pairing::Listener::stop = sub ($f) { { state => 'running', pid => 424242 } };
    local *Exec::Pairing::Listener::assert_not_running = sub ($f) { $asserted = $f };
    local *Exec::Pairing::Listener::start_background = sub (%o) { %bg = %o; 31337 };
    local *Exec::Pairing::ca_fingerprint = sub (%o) { { ok => 0, error => 'stub' } };
    local *Exec::Pairing::verified_pairing_lines = sub { () };
    local $main::PAIRING_PIDFILE = '/nonexistent/stub.pid';
    my $config = { cert => $BIN, key => $BIN, dispatcher_id => 'stub-id' };

    main::_pairing_serve({ port => 7601, bind => '127.0.0.9' }, $config, 33);
    is_deeply { map { $_ => $serve{$_} } qw(timeout bind port dispatcher_id) },
        { timeout => 33, bind => '127.0.0.9', port => 7601, dispatcher_id => 'stub-id' },
        'the foreground session is Listener::serve with the resolved endpoint';

    my ($out) = cli(sub { main::_pairing_start_background({ port => 7602 }, $config, 44) });
    is $asserted, '/nonexistent/stub.pid', 'background: Listener::assert_not_running on the pidfile';
    is $bg{pidfile}, '/nonexistent/stub.pid', 'background: Listener::start_background with the pidfile';
    like $out, qr/^Pairing mode started in the background on port 7602 \(PID 31337\)\.$/m,
        'background: the PID printed is the one start_background returned';

    ($out) = cli(sub { main::_pairing_stop() });
    is $out, "Sent stop to PID 424242 but it has not exited yet - check syslog.\n",
        'stop: the outcome printed is the one Listener::stop returned';
};

# --- wait -> Exec::RunStore::wait_for / host_failed ---------------------------
subtest 'wait: the poll and the failure rule are Exec::RunStore' => sub {
    ok !defined &main::_host_failed, 'no _host_failed in the CLI';
    for my $marker ('time >= $deadline', 'sleep 2', "eq 'expired'") {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }

    no warnings qw(redefine once);
    my %seen;
    local *main::_load_config = sub { {} };
    # A record whose one host the real rule calls failed (busy), judged a
    # success by the stub: exit 0 can only come from the lib's rule.
    local *Exec::RunStore::wait_for = sub (%o) {
        %seen = %o;
        { reqid => 'r9', complete => 1, hosts => { h => { status => 'busy' } } } };
    local *Exec::RunStore::host_failed = sub ($h) { 0 };
    my ($out, $exit) = cli(sub { main::mode_wait({ json => 1, timeout => 17 }, 'r9') });
    is $exit, 0, 'the exit status follows Exec::RunStore::host_failed';
    is $seen{timeout}, 17, 'the CLI passes --timeout to wait_for';
    is decode_json($out)->{ok}, 1, 'the record printed is the one wait_for returned';
};

# --- serial-status -> Exec::Rotation::serial_status --------------------------
subtest 'serial-status: the grouping is Exec::Rotation::serial_status' => sub {
    for my $marker ('Exec::Rotation::load_state', 'Exec::Registry::cert_algorithm') {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }
    no warnings qw(redefine once);
    # An agent the stub files under ML-DSA whatever its record says.
    my $a = { hostname => 'stubbed-agent', cert_algorithm => 'rsa' };
    local *Exec::Rotation::serial_status = sub {
        { agents => [$a], state => { rsa => undef, 'ml-dsa' => undef },
          on => { 'ml-dsa' => [$a] }, algorithms => [ 'rsa', 'ml-dsa' ] } };
    my ($out) = cli(sub { main::mode_serial_status({}) });
    like $out, qr/No agents on RSA\..*^stubbed-agent\s/ms,
        'the agent is listed where serial_status put it';
};

# --- list-agents DAYS LEFT, the CA fingerprint's CA -> lib helpers ----------
subtest 'helpers: days_until_expiry and ca_fingerprint_opts' => sub {
    ok !defined &{"main::$_"}, "no $_ in the CLI" for qw(_days_until_expiry _ca_fingerprint_opts);
    for my $marker ('strptime', 'Exec::CertAlg::mldsa_path') {
        ok index($src, $marker) < 0, "the CLI source has no '$marker'";
    }
    no warnings qw(redefine once);
    local *Exec::Registry::list_agents = sub { [ { hostname => 'h1', expiry => 'whenever' } ] };
    local *Exec::CertInfo::days_until_expiry = sub { 9876 };
    my ($out) = cli(sub { main::mode_list_agents({}) });
    like $out, qr/^h1\s.*\s9876\b/m, 'list-agents DAYS LEFT is days_until_expiry';

    my %fp;
    local *main::_load_config = sub { { cert => '/stub.crt' } };
    local *Exec::Pairing::ca_fingerprint_opts = sub { (ca_dir => '/stub-ca', marker => 1) };
    local *Exec::Pairing::ca_fingerprint = sub { %fp = @_; { ok => 1, fpr => 'ab' x 32 } };
    cli(sub { main::mode_ca_fingerprint({}) });
    is_deeply \%fp, { ca_dir => '/stub-ca', marker => 1 }, 'ca-fingerprint uses ca_fingerprint_opts';
};

done_testing;
