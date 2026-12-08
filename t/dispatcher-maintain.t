#!/usr/bin/perl
# Direct tests for mode_maintain (bin/ctrl-exec-dispatcher, `ced maintain`).
#
# The dispatcher is loaded as a modulino (its `main() unless caller` guard keeps
# main() from running) and mode_maintain is called in-process, so the real
# phases run: ping fan-out, rotate, broadcast, expire, retire, purge.
#
# What is real: mode_maintain, Exec::Registry (a temp registry dir),
# Exec::Rotation (a temp config, no dispatcher cert), Exec::RunStore::purge (a
# temp runs dir with one aged and one fresh record).
# What is mocked: only the network edge, Exec::Engine::ping_all (it would dial
# the agents). Exec::Registry::list_agents, ::resolve_dispatch and Exec::RunStore::purge are wrapped
# to inject the temp directories (mode_maintain passes none, so it would use
# /var/lib/ctrl-exec) and then call the real function. Exec::Log::log_action is
# wrapped to record what was logged. Exec::DispatcherConfig::load_config is
# wrapped to read the temp config (the path variable is a file lexical). Failing phases are injected by dying from a
# wrapper around the real phase function.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use JSON qw(decode_json);

# mode_maintain exits non-zero when a phase failed. Trap exit so the test can
# read the status; it must be installed before the dispatcher is compiled.
BEGIN {
    *CORE::GLOBAL::exit = sub { die bless({ code => $_[0] // 0 }, 'Test::Exit') };
}

{
    no warnings qw(redefine once);
    local *main::main = sub {};
    local $SIG{__WARN__} = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load dispatcher: $@" if $@;
}

require Exec::Log;
require Exec::Registry;
require Exec::RunStore;
require Exec::Rotation;
require Exec::Engine;

my $TMP = tempdir(CLEANUP => 1);
mkdir "$TMP/agents";
mkdir "$TMP/runs";
open my $cf, '>', "$TMP/ctrl-exec.conf" or die;
print $cf "cert = $TMP/absent.crt\nkey = $TMP/absent.key\nca = $TMP/absent-ca.crt\n"
        . "registry_dir = $TMP/agents\nrotation_file = $TMP/rotation.json\n";
close $cf;

# --- instrumentation -------------------------------------------------------
my (@log, @ping_calls, %phase_ran);
my %die_in;                 # phase name -> 1 to make that phase die
my $ping_result = sub { [] };
my $LAST_EXIT;              # exit status of the last run_maintain
# Result of the rotate phase. Default: a quiet pass (no real certificate in
# the temp tree, so the real check_and_rotate would report a non-fatal error).
# undef = call the real check_and_rotate.
my $rotate_result = sub { { rotated => 0 } };
my $expire_result;          # undef = call the real expire_stale_agents
my $retire_result;          # undef = call the real retire_previous_serial

{
    no warnings 'redefine';
    no strict 'refs';
    no warnings 'once';
    my $real_list  = \&Exec::Registry::list_agents;
    my $real_purge = \&Exec::RunStore::purge;
    my $real_rot   = \&Exec::Rotation::check_and_rotate;
    my $real_bc    = \&Exec::Rotation::broadcast_serial;
    my $real_exp   = \&Exec::Rotation::expire_stale_agents;
    my $real_ret   = \&Exec::Rotation::retire_previous_serial;

    # $CONFIG_PATH is a file lexical in the dispatcher, so redirect the real
    # loader to the temp config instead.
    my $real_load = \&Exec::DispatcherConfig::load_config;
    *Exec::DispatcherConfig::load_config = sub { $real_load->("$TMP/ctrl-exec.conf") };
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
    *Exec::Registry::list_agents = sub { $real_list->(@_, registry_dir => "$TMP/agents") };
    my $real_res = \&Exec::Registry::resolve_dispatch;
    *Exec::Registry::resolve_dispatch = sub { $real_res->(@_, registry_dir => "$TMP/agents") };
    *Exec::Engine::ping_all = sub {
        my %a = @_;
        push @ping_calls, \%a;
        $phase_ran{ping}++;
        die "ping boom\n" if $die_in{ping};
        return $ping_result->(%a);
    };
    *Exec::Rotation::check_and_rotate = sub {
        $phase_ran{rotate}++;  die "rotate boom\n" if $die_in{rotate};
        $rotate_result ? $rotate_result->(@_) : $real_rot->(@_) };
    *Exec::Rotation::broadcast_serial = sub {
        $phase_ran{broadcast}++; die "broadcast boom\n" if $die_in{broadcast};
        $real_bc->(@_) };
    *Exec::Rotation::expire_stale_agents = sub {
        $phase_ran{expire}++;  die "expire boom\n" if $die_in{expire};
        $expire_result ? $expire_result->(@_) : $real_exp->(@_) };
    *Exec::Rotation::retire_previous_serial = sub {
        $phase_ran{retire}++;  die "retire boom\n" if $die_in{retire};
        $retire_result ? $retire_result->(@_) : $real_ret->(@_) };
    *Exec::RunStore::purge = sub {
        $phase_ran{purge}++;   die "purge boom\n" if $die_in{purge};
        $real_purge->("$TMP/runs", 3600) };
}

sub reset_run {
    @log = (); @ping_calls = (); %phase_ran = (); %die_in = ();
    $rotate_result = sub { { rotated => 0 } };
    $expire_result = $retire_result = undef;
}

# The T-100 fields of a quiet pass.
my %QUIET = (renewed => [], renew_failed => [], rotate => { rotated => 0 },
             expired => 0, retired => 0, purged => 0,
             cert_expired => [], cert_expiring => [],
             # T-154: the setting, and the agents not on ML-DSA (none here).
             cert_algorithm => 'rsa', mldsa_blockers => []);

# The T-154 blocker entries of registered RSA agents never pinged by 0.14.28.
sub unknown_blockers {
    return [ map { { agent => $_, cert_algorithm => 'rsa', mldsa => undef, version => undef,
        reason => 'capability not known yet (no ping since 0.14.28); run ced ping or maintain',
        fix => 'sudo ctrl-exec-dispatcher maintain' } } @_ ];
}

sub run_maintain {
    my ($opts) = @_;
    my $out = '';
    my $ok;
    my $code = 0;
    {
        local *STDOUT;
        open STDOUT, '>', \$out or die;
        $ok = eval { main::mode_maintain($opts); 1 };
    }
    my $err = $@;
    if (!$ok && ref $err eq 'Test::Exit') {     # exit() was called: not a die
        $code = $err->{code};
        $ok   = 1;
        $err  = '';
    }
    $LAST_EXIT = $code;
    return ($ok, $err, $out);
}

sub errs { grep { $_->[0] eq 'ERR' } @log }
sub err_phases { sort map { $_->[1]{PHASE} } errs() }

sub add_agent {
    my ($name) = @_;
    open my $fh, '>', "$TMP/agents/$name.json" or die;
    print $fh qq({"hostname":"$name","ip":"10.0.0.1","serial_status":"unknown"});
    close $fh;
}

# --- empty registry --------------------------------------------------------
subtest 'empty registry: runs, harmless, exits normally' => sub {
    reset_run();
    my ($ok, $err, $out) = run_maintain({});
    ok $ok, 'mode_maintain returns without dying' or diag $err;
    is scalar(@ping_calls), 0, 'no agents -> ping fan-out not attempted';
    is_deeply [ err_phases() ], [], 'no phase logged an error';
    is $phase_ran{$_}, 1, "phase $_ still ran" for qw(rotate broadcast expire retire purge);
    like $out, qr/^Maintenance run: 0\/0 agents pinged, dispatcher cert checked\.$/m,
        'text summary reports 0/0';

    reset_run();
    ($ok, $err, $out) = run_maintain({ json => 1 });
    ok $ok, 'json run does not die' or diag $err;
    is_deeply decode_json($out), { ok => 1, agents => 0, pinged => 0, failed => [], %QUIET },
        'empty registry json: ok, 0 agents, 0 pinged, no failed phases';
    is $LAST_EXIT, 0, 'exit status 0';
};

# --- json shape ------------------------------------------------------------
subtest '--json output shape' => sub {
    reset_run();
    add_agent($_) for qw(host-a host-b);
    $ping_result = sub { [ { ok => 1 }, { ok => 1 } ] };
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    ok $ok, 'does not die' or diag $err;
    is scalar(() = $out =~ /\n/g), 1, 'exactly one line of output';
    like $out, qr/\n\z/, 'newline terminated';
    my $j = eval { decode_json($out) };
    ok ref $j eq 'HASH', 'output is a JSON object' or return diag $out;
    is_deeply [ sort keys %$j ], [ sort qw(agents failed ok pinged), keys %QUIET ], 'exact key set';
    like $out, qr/"ok":1\b/,      'ok is a JSON number 1, not a string';
    like $out, qr/"agents":2\b/,  'agents is a JSON number';
    like $out, qr/"pinged":2\b/,  'pinged is a JSON number';
    is_deeply $j, { ok => 1, agents => 2, pinged => 2, failed => [], %QUIET,
        mldsa_blockers => unknown_blockers(qw(host-a host-b)) }, 'values';
    like $out, qr/"failed":\[\]/, 'failed is an empty JSON array when all phases pass';
    is $LAST_EXIT, 0, 'all phases pass: exit status 0';
    is_deeply [ sort map { $_->{name} } @{ $ping_calls[0]{hosts} } ], [ qw(host-a host-b) ],
        'ping_all received the registered hosts';

    # Without --json the output is the human summary, not JSON.
    reset_run();
    ($ok, $err, $out) = run_maintain({});
    like $out, qr/^Maintenance run: 2\/2 agents pinged, dispatcher cert checked\.$/m, 'text mode summary';
    unlike $out, qr/failed/i, 'text mode names no failed phase when all pass';
    like $out, qr/^Renewed: 0, renewal errors: 0, rotated: 0, expired: 0, retired: 0, purged: 0$/m,
        'text mode: counts line';
    is $LAST_EXIT, 0, 'text mode, all pass: exit status 0';
    unlike $out, qr/^\{/, 'text mode is not JSON';
};

# --- phase isolation -------------------------------------------------------
subtest 'phase isolation: one failing phase does not stop the others' => sub {
    my @steps = qw(rotate broadcast expire retire purge);
    for my $bad (qw(ping rotate broadcast expire retire purge)) {
        reset_run();
        $ping_result = sub { [ { ok => 1 }, { ok => 1 } ] };
        $die_in{$bad} = 1;
        my ($ok, $err, $out) = run_maintain({ json => 1 });
        ok $ok, "$bad dies: mode_maintain itself does not die" or diag $err;
        is $LAST_EXIT, 1, "$bad dies: exit status 1";
        is $phase_ran{$_}, 1, "$bad dies: phase $_ ran" for 'ping', @steps;
        is_deeply [ err_phases() ], [ $bad ], "$bad dies: only $bad logged as ERR";
        my ($e) = errs();
        like $e->[1]{ERROR}, qr/\Q$bad\E boom/, "$bad dies: ERR carries the cause";
        is $e->[1]{ACTION}, 'maintain', "$bad dies: ERR is tagged ACTION=maintain";
        my $j = eval { decode_json($out) } || {};
        is $j->{ok}, 0, "$bad dies: json ok is 0";
        is_deeply $j->{failed}, [ $bad ], "$bad dies: json failed lists $bad";
        is $j->{agents}, 2, "$bad dies: json still reports agents";
        is $j->{pinged}, ($bad eq 'ping' ? 0 : 2), "$bad dies: pinged count reflects ping outcome";
        ok scalar(grep { $_->[0] eq 'INFO' && $_->[1]{ACTION} eq 'maintain' } @log),
            "$bad dies: closing INFO summary still logged";
    }

    # Every phase failing at once: all reported, all attempted.
    reset_run();
    %die_in = map { $_ => 1 } qw(ping rotate broadcast expire retire purge);
    my ($ok, undef, $out) = run_maintain({ json => 1 });
    ok $ok, 'all phases failing: still no die';
    is_deeply [ err_phases() ], [ sort qw(ping rotate broadcast expire retire purge) ],
        'all phases failing: each one reported';
    is $LAST_EXIT, 1, 'all phases failing: exit status 1';
    my $aj = eval { decode_json($out) } || {};
    is $aj->{ok}, 0, 'all phases failing: json ok is 0';
    is_deeply $aj->{failed}, [ qw(ping rotate broadcast expire retire purge) ],
        'all phases failing: json lists every phase, in run order';
    ok scalar(grep { $_->[0] eq 'INFO' && $_->[1]{ACTION} eq 'maintain' } @log),
        'all phases failing: closing INFO summary still logged';

    # Text mode names the failed phases and still exits non-zero.
    reset_run();
    %die_in = map { $_ => 1 } qw(rotate purge);
    ($ok, undef, $out) = run_maintain({});
    is $LAST_EXIT, 1, 'text mode: exit status 1';
    like $out, qr/^Maintenance run: 2\/2 agents pinged, dispatcher cert checked\.$/m,
        'text mode: summary line kept';
    like $out, qr/^Maintenance FAILED in phase\(s\): rotate, purge$/m,
        'text mode: failed phases named';
};

# --- real phases against the temp tree --------------------------------------
subtest 'real phases: purge reaps expired run records only' => sub {
    reset_run();
    for my $f (qw(old fresh)) {
        open my $fh, '>', "$TMP/runs/$f.json" or die; print $fh '{}'; close $fh;
    }
    utime time() - 86400, time() - 86400, "$TMP/runs/old.json";
    # Real rotation/expire/broadcast run against a config with no cert/state.
    delete @phase_ran{qw(rotate broadcast expire)};
    $rotate_result = undef;
    my ($ok, $err) = run_maintain({});
    ok $ok, 'runs' or diag $err;
    is $LAST_EXIT, 0, 'real phases: exit status 0 (a rotation error is not a dead phase)';
    ok !-e "$TMP/runs/old.json", 'expired record purged';
    ok -e "$TMP/runs/fresh.json", 'fresh record kept';
    is_deeply [ err_phases() ], [], 'real rotate/broadcast/expire/purge raised no ERR';
};

# --- T-100: outcomes of each step --------------------------------------------
sub json_of { my ($o) = @_; run_maintain({ json => 1 }); }

subtest 'renewals: renewed agents named, renewal errors reported' => sub {
    reset_run();
    add_agent($_) for qw(host-a host-b);
    $ping_result = sub { [ { host => 'host-a', status => 'ok', renewed => 1 },
                           { host => 'host-b', status => 'ok' },
                           { host => 'host-c', status => 'ok',
                             renew_error => 'renew request failed: 500' } ] };
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    my $j = decode_json($out);
    is_deeply $j->{renewed}, [ 'host-a' ], 'renewed lists the agent renewed';
    is_deeply $j->{renew_failed}, [ { agent => 'host-c', error => 'renew request failed: 500' } ],
        'renew_failed carries agent and error';
    is $j->{ok}, 1, 'a renewal failure alone leaves ok at 1 (retried next pass)';
    is_deeply $j->{failed}, [], 'failed stays empty';
    is $j->{pinged}, 3, 'pinged unchanged';

    reset_run();
    ($ok, $err, $out) = run_maintain({});
    like $out, qr/^Renewed: 1, renewal errors: 1, rotated: 0,/m, 'text counts';
    like $out, qr/^Renewal error: host-c: renew request failed: 500$/m, 'text names the renewal error';
    my ($info) = grep { $_->[0] eq 'INFO' && $_->[1]{ACTION} eq 'maintain' } @log;
    is $info->[1]{RENEWED}, 1, 'syslog summary carries RENEWED';
    is $info->[1]{RENEW_FAILED}, 1, 'syslog summary carries RENEW_FAILED';
};

subtest 'rotation: rotated with serial' => sub {
    reset_run();
    $ping_result = sub { [] };
    $rotate_result = sub { { rotated => 1, serial => 'ABC123', overlap_expires => 'x' } };
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    my $j = decode_json($out);
    is_deeply $j->{rotate}, { rotated => 1, serial => 'ABC123' }, 'rotate carries rotated and serial only';
    is $j->{ok}, 1, 'ok';
    is $LAST_EXIT, 0, 'exit 0';
    my ($info) = grep { $_->[0] eq 'INFO' && $_->[1]{ACTION} eq 'maintain' } @log;
    is $info->[1]{ROTATED}, 1, 'syslog summary carries ROTATED';
};

subtest 'rotation: non-fatal error sets ok 0, failed stays empty' => sub {
    reset_run();
    $rotate_result = sub { { rotated => 0, error => "dispatcher cert not found at /x" } };
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    my $j = decode_json($out);
    is $j->{ok}, 0, 'ok is 0';
    is_deeply $j->{failed}, [], 'failed is empty: no phase died';
    is_deeply $j->{rotate}, { rotated => 0, error => 'dispatcher cert not found at /x' }, 'rotate.error';
    is $LAST_EXIT, 0, 'exit status unchanged (no phase died)';

    reset_run();
    $rotate_result = sub { { rotated => 0, error => "no 'cert' configured" } };
    ($ok, $err, $out) = run_maintain({});
    like $out, qr/^Rotation check: no 'cert' configured$/m, 'text names the rotation error';
};

subtest 'expired, retired, purged counts' => sub {
    reset_run();
    $expire_result = sub { 2 };
    $retire_result = sub { 3 };
    for my $f (qw(r1 r2 r3)) {
        open my $fh, '>', "$TMP/runs/$f.json" or die; print $fh '{}'; close $fh;
        utime time() - 86400, time() - 86400, "$TMP/runs/$f.json";
    }
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    my $j = decode_json($out);
    is $j->{expired}, 2, 'expired';
    is $j->{retired}, 3, 'retired';
    is $j->{purged}, 3, 'purged counts the records removed';
    like $out, qr/"expired":2\b/, 'a JSON number';
    reset_run();
    $expire_result = sub { undef };
    ($ok, $err, $out) = run_maintain({ json => 1 });
    is decode_json($out)->{expired}, 0, 'undef (nothing due) reports 0';
};

subtest 'quiet pass: all counts 0, arrays empty, old fields unchanged' => sub {
    reset_run();
    add_agent('host-q');
    $ping_result = sub { [ { host => 'host-q', status => 'ok' } ] };
    my ($ok, $err, $out) = run_maintain({ json => 1 });
    is_deeply decode_json($out), { ok => 1, agents => 3, pinged => 1, failed => [], %QUIET,
        mldsa_blockers => unknown_blockers(qw(host-a host-b host-q)) }, 'quiet pass';
    like $out, qr/"renewed":\[\]/, 'renewed is an empty array';
    like $out, qr/"renew_failed":\[\]/, 'renew_failed is an empty array';
};

done_testing;
