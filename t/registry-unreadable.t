#!/usr/bin/perl
# t/registry-unreadable.t  (T-118, R-046 item 2)
#
# A registry the dispatcher or the API cannot read (a bind-mounted
# /var/lib/ctrl-exec owned by another uid) is reported as that, naming the path,
# never as "not a registered agent". A readable registry still reports an
# unknown name as unknown. Skipped as root, which reads every file.

use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";

plan skip_all => 'root reads every file' unless $>;

use Exec::API      qw();
use Exec::Registry qw();
use Exec::Log      qw();
{ no warnings 'redefine'; *Exec::Log::log_action = sub { 1 }; }

sub spew { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }

# A registry under a "mount root" with one registered agent.
sub fixture {
    my $r = tempdir(CLEANUP => 1);
    make_path("$r/mount/agents");
    spew("$r/mount/agents/agent-01.json", '{"hostname":"agent-01","ip":"192.0.2.1"}');
    return $r;
}
sub restore { my ($r) = @_; chmod 0755, "$r/mount", "$r/mount/agents"; chmod 0644, "$r/mount/agents/agent-01.json" }

# --- Exec::Registry::resolve_dispatch ---
{
    my $r = fixture();
    my $dir = "$r/mount/agents";

    my $res = Exec::Registry::resolve_dispatch(['agent-01', 'nope'], registry_dir => $dir);
    is_deeply $res, { ok => 0, unknown => ['nope'] }, 'readable registry: an unknown name is unknown';
    $res = Exec::Registry::resolve_dispatch(['agent-01'], registry_dir => $dir);
    ok $res->{ok}, 'readable registry: a registered name resolves';
    $res = Exec::Registry::resolve_dispatch(['nope'], registry_dir => "$r/missing/agents");
    is_deeply $res, { ok => 0, unknown => ['nope'] }, 'a registry that does not exist yet: still unknown';

    chmod 0, "$r/mount";
    $res = Exec::Registry::resolve_dispatch(['agent-01'], registry_dir => $dir);
    ok !$res->{ok} && !$res->{unknown}, 'the mount root unreadable: not reported as unknown';
    like $res->{unreadable}, qr/^cannot read the agent registry \Q$dir\E: /, 'it names the registry path';
    restore($r);

    chmod 0, $dir;
    $res = Exec::Registry::resolve_dispatch(['agent-01'], registry_dir => $dir);
    like $res->{unreadable}, qr/^cannot read the agent registry \Q$dir\E: /, 'the registry directory unreadable: named';
    restore($r);

    chmod 0, "$dir/agent-01.json";
    $res = Exec::Registry::resolve_dispatch(['agent-01'], registry_dir => $dir);
    like $res->{unreadable}, qr/^cannot read the agent record \Q$dir\E\/agent-01\.json/, 'a record unreadable: named';
    $res = Exec::Registry::resolve_dispatch(['nope'], registry_dir => $dir);
    is_deeply $res, { ok => 0, unknown => ['nope'] }, 'and a name that is not there is still unknown';
    restore($r);
}

# --- the API: 500 naming the path, and 404 for an unknown name ---
{
    my @sent;
    no warnings 'redefine';
    local *Exec::API::_send_error = sub ($conn, $status, $error, $detail = undef) { push @sent, [$status, $error, $detail] };
    my $msg = 'cannot read the agent registry /var/lib/ctrl-exec/agents: Permission denied';
    local *Exec::Registry::resolve_dispatch = sub { { ok => 0, unreadable => $msg } };
    my $got = Exec::API::_resolve_or_404(undef, ['agent-01']);
    ok !$got, 'API: no hosts resolved';
    is_deeply \@sent, [[500, 'registry unreadable', $msg]], 'API: 500 "registry unreadable" with the path, not 404';

    @sent = ();
    local *Exec::Registry::resolve_dispatch = sub { { ok => 0, unknown => ['nope'] } };
    Exec::API::_resolve_or_404(undef, ['nope']);
    is $sent[0][0], 404, 'API: an unknown name is still 404';
    is $sent[0][1], 'unknown agent', 'API: "unknown agent"';
}

# --- ced ping/run: the same message on stderr, exit 1 ---
{
    my $r = fixture();
    my $d = "$r/etc/ctrl-exec-dispatcher";
    make_path($d);
    spew("$d/$_", "x\n") for qw(ca.crt dispatcher.crt dispatcher.key);
    chmod 0600, "$d/dispatcher.key";
    # ced has no registry_dir setting: a preloaded module points the lookup at the fixture.
    spew("$r/RegistryHere.pm", <<'PM');
package RegistryHere;
use Exec::Registry ();
my $real = \&Exec::Registry::resolve_dispatch;
{ no warnings 'redefine';
  *Exec::Registry::resolve_dispatch = sub { $real->($_[0], registry_dir => $ENV{CE_TEST_REGISTRY}) }; }
1;
PM
    spew("$d/ctrl-exec.conf", "cert = $d/dispatcher.crt\nkey = $d/dispatcher.key\nca = $d/ca.crt\n"
       . "registry_dir = $r/mount/agents\n");
    sub ced {
        my (@args) = @_;
        local $ENV{CE_TEST_DISPATCHER_ROOT} = $r;
        local $ENV{CE_TEST_REGISTRY} = "$r/mount/agents";
        my $err = "$r/stderr";
        my @cmd = ($^X, "-I$Bin/../lib", "-I$Bin/lib", "-I$r", '-MNoSyslog', '-MDispatcherRoot', '-MRegistryHere',
                   "$Bin/../bin/ctrl-exec-dispatcher", '--config', "$d/ctrl-exec.conf", @args);
        open my $p, '-|', "@cmd 2>$err" or die "run: $!";
        local $/; my $out = <$p> // ''; close $p;
        my $rc = $? >> 8;
        open my $e, '<', $err or die; my $se = <$e> // ''; close $e;
        return ($out, $se, $rc);
    }
    chmod 0, "$r/mount";
    for my $verb (['ping', 'agent-01'], ['run', 'agent-01', 'backup']) {
        my ($out, $err, $rc) = ced(@$verb);
        is $rc, 1, "ced $verb->[0]: exit 1";
        like $err, qr/cannot read the agent registry \Q$r\E\/mount\/agents/, "ced $verb->[0]: names the registry";
        unlike $err, qr/unknown agent/, "ced $verb->[0]: not 'unknown agent'";
    }
    restore($r);
    my ($out, $err, $rc) = ced('ping', 'nope');
    like $err, qr/unknown agent: nope/, 'ced ping with a readable registry: unknown agent as before';
}

done_testing;
