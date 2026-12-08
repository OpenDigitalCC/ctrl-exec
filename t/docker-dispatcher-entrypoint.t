#!/usr/bin/perl
# t/docker-dispatcher-entrypoint.t  (T-118, R-046 items 1-4)
#
# docs/DOCKER.md shows the dispatcher container's entrypoint in full. Run that
# script, from the guide itself, against a scratch tree with the commands that
# need root or the container (chown, setpriv, ced, id, sleep) stubbed, and check
# what it does with the mount roots, API_SOCKET_GROUP and LOG_DEST. The guide's
# example auth hook is run for the callers it must allow and refuse.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin    qw($Bin);

my $doc = do { open my $fh, '<', "$Bin/../docs/DOCKER.md" or die "DOCKER.md: $!"; local $/; <$fh> };

sub block_after {
    my ($marker, $lang) = @_;
    my $at = index $doc, $marker;
    return undef if $at < 0;
    return substr($doc, $at) =~ /^```\Q$lang\E\n(.*?)^```$/ms ? $1 : undef;
}
sub spew { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh; chmod 0755, $_[0] if $_[2] }
sub slurp { open my $fh, '<', $_[0] or return ''; local $/; scalar <$fh> }

my $entry = block_after('`dispatcher/entrypoint.sh`', 'bash');
ok defined $entry, 'DOCKER.md shows the dispatcher entrypoint' or BAIL_OUT('no entrypoint');

# One run of the entrypoint in a fresh tree. %env is added to the environment;
# $pre, if given, is called with the tree's root before the run.
sub run_entry {
    my ($env, $pre) = @_;
    my $t = tempdir(CLEANUP => 1);
    make_path("$t/bin", "$t/etc/ctrl-exec-dispatcher", "$t/share/ctrl-exec/examples", "$t/var/lib");
    spew("$t/share/ctrl-exec/examples/auth-hook.example", "#!/bin/bash\nexit 0\n");

    # Stubs: record, never act as root.
    spew("$t/bin/chown", "#!/bin/sh\necho \"chown \$*\" >> '$t/calls'\n", 1);
    spew("$t/bin/ced", "#!/bin/sh\necho \"ced \$*\" >> '$t/calls'\n", 1);
    spew("$t/bin/sleep", "#!/bin/sh\nexit 1\n", 1);    # ends the maintenance loop at once
    spew("$t/bin/id", "#!/bin/sh\necho 10001\n", 1);
    spew("$t/bin/setpriv", "#!/bin/sh\necho \"setpriv \$*\" >> '$t/calls'\n"
        . "echo \"CTRL_EXEC_LOG=\${CTRL_EXEC_LOG:-unset}\" >> '$t/calls'\n", 1);

    (my $script = $entry) =~ s{/etc/ctrl-exec-dispatcher|/etc/ctrl-exec(?=[\s/"])|/var/lib/ctrl-exec(?![\w-])|/usr/share/ctrl-exec}{$t$&}g;
    $script =~ s{\Q$t\E/usr/share/ctrl-exec}{$t/share/ctrl-exec}g;
    spew("$t/entrypoint.sh", $script, 1);

    $pre->($t) if $pre;
    local %ENV = (PATH => "$t/bin:/usr/bin:/bin", %$env);
    my $out = `/bin/sh $t/entrypoint.sh 2>&1`;
    return { rc => $? >> 8, out => $out, calls => slurp("$t/calls"), t => $t,
             conf => slurp("$t/etc/ctrl-exec-dispatcher/ctrl-exec.conf") };
}

# --- defaults: nothing new for an existing install ---
{
    my $r = run_entry({});
    is $r->{rc}, 0, 'defaults: the entrypoint runs through' or diag $r->{out};
    like $r->{calls}, qr/^chown root:ctrl-exec \Q$r->{t}\E\/var\/lib\/ctrl-exec$/m, 'defaults: the state mount root is chowned root:ctrl-exec';
    is((stat "$r->{t}/var/lib/ctrl-exec")[2] & 07777, 0750, 'defaults: and set to 0750');
    like $r->{calls}, qr/^setpriv --reuid=ctrl-exec --regid=ctrl-exec --init-groups /m, 'defaults: the API gets --init-groups, as before';
    like $r->{calls}, qr/^CTRL_EXEC_LOG=unset$/m, 'defaults: no log destination is set (syslog)';
    unlike $r->{conf}, qr/api_socket_group/, 'defaults: no api_socket_group in the conf';
}

# --- item 1: API_SOCKET_GROUP ---
{
    my $sock = '/run/ctrl-exec-api/api.sock';
    my $r = run_entry({ API_SOCKET => "/tmp/t118-sock-$$/api.sock", API_SOCKET_GROUP => '1001' });
    is $r->{rc}, 0, 'API_SOCKET_GROUP=1001: runs' or diag $r->{out};
    like $r->{conf}, qr/^api_socket_group = 1001$/m, 'a number: written to the conf as it is';
    like $r->{calls}, qr/^setpriv --reuid=ctrl-exec --regid=ctrl-exec --groups=10001,1001 /m,
        'and the API process joins that group';
    unlike $r->{calls}, qr/--init-groups/, 'in place of --init-groups';
    system 'rm', '-rf', "/tmp/t118-sock-$$";

    my $d = tempdir(CLEANUP => 1);
    $r = run_entry({ API_SOCKET => "$d/api.sock", API_SOCKET_GROUP => 'root' });
    like $r->{conf}, qr/^api_socket_group = 0$/m, 'a name known in the container: resolved to its number';

    $r = run_entry({ API_SOCKET => "$d/api.sock", API_SOCKET_GROUP => 'no-such-group-t118' });
    is $r->{rc}, 1, 'an unknown name: the entrypoint stops';
    like $r->{out}, qr/API_SOCKET_GROUP 'no-such-group-t118' is not a group in this container; use its number/, 'and says what to do';
    unlike $r->{calls}, qr/^setpriv/m, 'without starting the API';

    $r = run_entry({ API_SOCKET => "$d/api.sock", API_SOCKET_GROUP => '1001' }, sub {
        my ($t) = @_;
        spew("$t/etc/ctrl-exec-dispatcher/ctrl-exec.conf", "dispatcher_id = d1\napi_socket_group = 5000\n");
    });
    like $r->{conf}, qr/^api_socket_group = 5000$/m, 'a conf that already has api_socket_group keeps it';
    unlike $r->{conf}, qr/1001/, 'and is not given a second';
    like $r->{out}, qr/api_socket_group is already set/, 'and the log says so';

    $r = run_entry({ API_SOCKET => "$d/api.sock", API_SOCKET_GROUP => '1001' }, sub {
        my ($t) = @_;
        spew("$t/etc/ctrl-exec-dispatcher/ctrl-exec.conf", "dispatcher_id = d1\n");
    });
    like $r->{conf}, qr/^api_socket_group = 1001$/m, 'a conf from an earlier start (no line) gets it';
    is scalar(() = $r->{conf} =~ /api_socket_group/g), 1, 'exactly once';

    $r = run_entry({ API_SOCKET_GROUP => '1001' });
    is $r->{rc}, 0, 'API_SOCKET_GROUP without API_SOCKET: runs';
    unlike $r->{conf}, qr/api_socket_group/, 'and is ignored';
    like $r->{out}, qr/API_SOCKET_GROUP is set but API_SOCKET is not/, 'saying so';
}

# --- item 4: LOG_DEST ---
{
    my $r = run_entry({ LOG_DEST => 'stderr' });
    like $r->{calls}, qr/^CTRL_EXEC_LOG=stderr$/m, 'LOG_DEST=stderr: the API is started with CTRL_EXEC_LOG=stderr';

    my $d = tempdir(CLEANUP => 1);
    $r = run_entry({ LOG_DEST => "file:$d/log/ce.log" });
    like $r->{calls}, qr/^CTRL_EXEC_LOG=file:\Q$d\E\/log\/ce\.log$/m, 'LOG_DEST=file:...: passed on';
    ok -f "$d/log/ce.log", 'the file is created';
    like $r->{calls}, qr/^chown ctrl-exec:ctrl-exec \Q$d\E\/log\/ce\.log$/m, 'and given to the ctrl-exec user';
}

# --- item 3: the guide's example hook allows the container's own CLI ---
{
    like $doc, qr/reach the hook as caller `cli`/, 'DOCKER.md says ced run/ping in the container is caller cli';
    my $hook = block_after('A hook that allows the administrator', 'bash');
    ok defined $hook, 'DOCKER.md shows the example hook' or BAIL_OUT('no hook');
    my $t = tempdir(CLEANUP => 1);
    spew("$t/hook", $hook, 1);
    my $run = sub {
        my (%e) = @_;
        local %ENV = (PATH => $ENV{PATH}, %e);
        my $out = `$t/hook`;
        return ($? >> 8, $out);
    };
    my ($rc, $out) = $run->(ENVEXEC_CALLER => 'cli');
    is $rc, 0, 'the example hook allows caller cli';
    is $out, "caller=admin\n", 'and names it';
    ($rc) = $run->(ENVEXEC_CALLER => 'api', ENVEXEC_LISTENER => 'unix', ENVEXEC_PEER_UID => '1001');
    is $rc, 0, 'it allows the socket user it names';
    ($rc) = $run->(ENVEXEC_CALLER => 'api', ENVEXEC_LISTENER => 'unix', ENVEXEC_PEER_UID => '1002');
    is $rc, 3, 'another socket user is denied';
    ($rc) = $run->(ENVEXEC_CALLER => 'api', ENVEXEC_LISTENER => 'tcp');
    is $rc, 3, 'a TCP caller is denied';
}

# --- the compose example and the variables are documented ---
like $doc, qr/^`API_SOCKET_GROUP`$/m, 'DOCKER.md documents API_SOCKET_GROUP';
like $doc, qr/^`LOG_DEST`$/m,         'DOCKER.md documents LOG_DEST';
like block_after('## compose.yml', 'yaml') // '', qr/# API_SOCKET_GROUP: 1001.*\n.*# LOG_DEST: stderr/s,
    'the compose example shows both';

done_testing;
