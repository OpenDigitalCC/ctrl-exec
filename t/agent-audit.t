#!/usr/bin/perl
# t/agent-audit.t  (T-123)
#
# GET /audit: per script this dispatcher may run (dispatchers= applied, as
# /capabilities), the executor's OWN decision - its `resolve` and `check-path`
# subcommands run on the agent's files - plus the agent facts: executor in use
# or not, the agent's user, script_path, script_ownership, version. Gated as
# /capabilities: a trusted serial, then the auth hook with action 'audit'.
# Without the executor every script is reported as running as the agent user;
# with the executor configured but its binary missing, scripts are 'unknown',
# never an error. Nothing secret is returned.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use IO::Socket::UNIX qw();
use JSON::PP qw(decode_json);

use Exec::Agent::Config qw();
use Exec::Agent::Server qw();
use Exec::Log           qw();

Exec::Log::init('test');
my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}

my $dir = tempdir(CLEANUP => 1);
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $dir;
umask 022;
mkdir "$dir/s" or die;
mkdir "$dir/other" or die;
sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m; return $p }
for my $n (qw(plain rooty capped d1only)) {
    write_file("$dir/s/$n.sh", "#!/bin/sh\necho ran-$n\n", 0755);
}
write_file("$dir/other/out.sh", "#!/bin/sh\necho out\n", 0755);

my $REQUIRED = "port = 7443\ncert = $dir/agent.crt\nkey = $dir/agent.key\nca = $dir/ca.crt\n";
my $PROFILES = <<"P";
[profile default]
run_as = nobody
no_new_privileges = yes

[profile rooty]

[profile capped]
run_as = www-data
caps = CAP_CHOWN, CAP_KILL
writable = /var/lib/app:/srv/out
no_new_privileges = no
P

my $scripts = write_file("$dir/scripts.conf", <<"CONF");
plain  = $dir/s/plain.sh
rooty  = $dir/s/rooty.sh profile=rooty
capped = $dir/s/capped.sh profile=capped input=fields output=confidential
d1only = $dir/s/d1only.sh dispatchers=d1
CONF

my %TRUSTED = (aa01 => 'd1', bb02 => 'd2');

# Load an agent.conf as serve does, then the allowlist from scripts.conf.
sub setup {
    my ($extra) = @_;
    my $conf = write_file("$dir/agent.conf", $REQUIRED . ($extra // '') . "\n" . $PROFILES);
    local $SIG{__WARN__} = sub {};
    my $config = Exec::Agent::Config::load_config($conf);
    my ($al) = Exec::Agent::Config::load_allowlist_full($scripts);
    $Exec::Agent::Server::AGENT_CONF   = $conf;
    $Exec::Agent::Server::SCRIPTS_CONF = $scripts;
    return ($config, $al);
}

sub audit {
    my ($serial, $config, $al) = @_;
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    print $client "GET /audit HTTP/1.0\r\n\r\n";
    $client->shutdown(1);
    Exec::Agent::Server::handle_connection(
        $server, '10.0.0.5', $al, $config, {}, \%TRUSTED, $serial, {}, '9.9.9', {},
    );
    $server->close;
    local $/;
    my $resp = <$client> // '';
    $client->close;
    my ($code) = $resp =~ m{\AHTTP/\S+ (\d+)};
    my $raw = $resp =~ s/\A.*?\r\n\r\n//sr;
    return ($code, decode_json($raw), $raw);
}
sub by_name { my ($r) = @_; return { map { $_->{name} => $_ } @{ $r->{scripts} } } }

my $me = getpwuid($<) // $<;

subtest 'parse_resolve reads the executor line' => sub {
    my $r = Exec::Agent::Server::parse_resolve(
        "OK path=/opt/a b.sh|profile=p|run_as=|nnp=1|caps=CAP_CHOWN,CAP_KILL|writable=/x:/y"
        . "|input=context|output=stored|ownership=warn|dispatchers=*|script_path=/usr/bin:/bin\n");
    is $r->{decision}, 'allow', 'OK is allow';
    is $r->{path}, '/opt/a b.sh', 'path';
    is $r->{run_as}, '', 'empty run_as kept as empty';
    is $r->{caps}, 'CAP_CHOWN,CAP_KILL', 'caps';
    is $r->{script_path}, '/usr/bin:/bin', 'last field';
    is_deeply Exec::Agent::Server::parse_resolve("DENY not-in-script-dirs\n"),
        { decision => 'deny', reason => 'not-in-script-dirs' }, 'DENY and its reason';
    is Exec::Agent::Server::parse_resolve("garbage\n"), undef, 'anything else: no decision';
};

subtest 'gate: untrusted serial and a hook that denies audit get 403' => sub {
    my ($config, $al) = setup();
    my ($code) = audit('zz99', $config, $al);
    is $code, 403, 'unknown serial refused';
    my $hook = write_file("$dir/hook.sh",
        "#!/bin/sh\n[ \"\$ENVEXEC_ACTION\" = audit ] && exit 1\nexit 0\n", 0755);
    @logs = ();
    ($code) = audit('aa01', { %$config, auth_hook => $hook }, $al);
    is $code, 403, 'a hook denying action audit refuses it';
    ok((grep { $_->{ACTION} eq 'audit-deny' } @logs), 'logged as audit-deny');
};

subtest 'without the executor: every script runs as the agent user' => sub {
    my ($config, $al) = setup();
    my ($code, $r, $raw) = audit('aa01', $config, $al);
    is $code, 200, 'served';
    ok !$r->{executor}, 'executor: false';
    is $r->{agent_user}, $me, 'the agent user';
    is $r->{version}, '9.9.9', 'version';
    is $r->{script_ownership}, 'warn', 'ownership mode';
    my $s = by_name($r);
    is_deeply [sort keys %$s], [qw(capped d1only plain rooty)], 'd1 sees its scripts';
    for my $n (keys %$s) {
        is $s->{$n}{user}, $me, "$n: runs as the agent user";
        ok !$s->{$n}{profile_applied}, "$n: profile not applied";
        is $s->{$n}{source}, 'agent', "$n: source agent";
    }
    unlike $raw, qr/agent\.key|agent\.crt|ca\.crt/, 'no key or cert path disclosed';
};

subtest 'dispatchers= filters the audit as it filters /capabilities' => sub {
    my ($config, $al) = setup();
    my (undef, $r) = audit('bb02', $config, $al);
    ok !exists by_name($r)->{d1only}, 'd2 does not see d1only';
    my (undef, $r1, $raw1) = audit('aa01', $config, $al);
    ok by_name($r1)->{d1only}{limited}, 'd1 sees d1only marked limited';
    ok !by_name($r1)->{plain}{limited}, '... and plain not';
    unlike $raw1, qr/"d1"/, 'the dispatcher ids are not disclosed';
};

subtest 'executor configured, binary missing: unknown, not an error' => sub {
    my ($config, $al) = setup("executor_socket = $dir/none.sock");
    local @Exec::Agent::Server::EXECUTOR_BINS = ("$dir/no-such-executor");
    my ($code, $r) = audit('aa01', $config, $al);
    is $code, 200, 'served';
    ok $r->{executor}, 'executor: true';
    ok !$r->{executor_available}, 'socket not reachable';
    my $s = by_name($r);
    is $s->{plain}{decision}, 'unknown', 'decision unknown';
    like $s->{plain}{reason}, qr/executor binary was not found/, 'reason says why';
};

SKIP: {
    my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
    my $bin = "$dir/ctrl-exec-executor";
    skip 'gcc not available', 2 unless $cc && -x $cc;
    skip 'could not compile the executor', 2
        unless system($cc, '-O2', '-o', $bin, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0;
    local @Exec::Agent::Server::EXECUTOR_BINS = ($bin);

    subtest 'executor: its own resolution per script' => sub {
        my ($config, $al) = setup("executor_socket = $dir/none.sock\nscript_dirs = $dir/s");
        my ($code, $r) = audit('aa01', $config, $al);
        is $code, 200, 'served';
        is $r->{executor_bin}, $bin, 'names the binary it asked';
        my $s = by_name($r);
        is $s->{plain}{source}, 'executor', 'source executor';
        is $s->{plain}{decision}, 'allow', 'plain allowed';
        is $s->{plain}{user}, 'nobody', 'default profile: nobody';
        ok $s->{plain}{nnp}, 'nnp on';
        is $s->{rooty}{run_as}, '', 'no run_as configured';
        is $s->{rooty}{user}, 'root', '... runs as the executor user, root';
        is_deeply $s->{capped}{caps}, ['CAP_CHOWN', 'CAP_KILL'], 'caps';
        is_deeply $s->{capped}{writable}, ['/var/lib/app', '/srv/out'], 'writable';
        ok !$s->{capped}{nnp}, 'nnp off';
        is $s->{capped}{input}, 'fields', 'input mode';
        is $s->{capped}{output}, 'confidential', 'output mode';
        like $s->{plain}{ownership_check}, qr/\A(?:OK|DENY|UNKNOWN)/, 'ownership verdict reported';
    };

    subtest 'executor: DENY reasons and strict ownership' => sub {
        # scripts.conf names a script outside script_dirs: the executor denies it.
        my $sc2 = write_file("$dir/scripts2.conf", "out = $dir/other/out.sh\n");
        my ($config, undef) = setup("executor_socket = $dir/none.sock\nscript_dirs = $dir/s");
        my ($al2) = do { local $SIG{__WARN__} = sub {}; Exec::Agent::Config::load_allowlist_full($sc2) };
        local $Exec::Agent::Server::SCRIPTS_CONF = $sc2;
        my (undef, $r) = audit('aa01', $config, $al2);
        my $s = by_name($r);
        is $s->{out}{decision}, 'deny', 'outside script_dirs: deny';
        is $s->{out}{reason}, 'not-in-script-dirs', 'the executor reason';

        # Strict ownership: a script the executor's check refuses is a deny.
        # The test files are not root-owned unless the test runs as root.
        SKIP: {
            skip 'running as root: the fixtures pass the ownership rule', 2 if $> == 0;
            my ($c3, $al3) = setup("executor_socket = $dir/none.sock\nscript_ownership = strict");
            my (undef, $r3) = audit('aa01', $c3, $al3);
            my $p = by_name($r3)->{plain};
            is $p->{decision}, 'deny', 'strict + failing ownership: deny';
            like $p->{reason}, qr/\Aownership: /, 'reason names the ownership rule';
        }
    };
}

done_testing;
