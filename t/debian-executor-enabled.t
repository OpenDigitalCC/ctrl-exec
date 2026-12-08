#!/usr/bin/perl
# t/debian-executor-enabled.t
#
# T-148: the shipped agent.conf sets executor_socket, so a fresh install of the
# Debian agent package must leave ctrl-exec-executor.service enabled and
# started; 0.14.22 installed it with `dh_installsystemd --no-enable --no-start`
# and every run failed with "ctrl-exec-executor is not available" until the
# operator enabled it by hand. The dh_installsystemd invocation for the executor
# is taken from debian/rules and run as the build runs it, on a scratch package
# tree, and the maintainer-script snippet it generates is checked: the enable
# is unconditional on first install (deb-systemd-helper's was-enabled defaults
# to true) and, being the helper's own, leaves an operator's disable alone on an
# upgrade; the start goes through deb-systemd-invoke, which skips a disabled
# unit. Also: the agent unit is ordered after the executor without pulling it in.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Copy qw(copy);

my $root = "$Bin/..";
sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; <$fh> }

my $rules = slurp("$root/debian/rules");
my ($args) = $rules =~ /^\t(?:dh_installsystemd)\s+([^\n]*--name=ctrl-exec-executor)\s*$/m;
ok defined $args, 'debian/rules installs the executor unit with its own dh_installsystemd call'
    or BAIL_OUT('no executor dh_installsystemd line');
unlike $args, qr/--no-enable/, 'the executor is not installed with --no-enable';
unlike $args, qr/--no-start/,  'the executor is not installed with --no-start';

SKIP: {
    skip 'dh_installsystemd is not installed', 8
        unless grep { -x "$_/dh_installsystemd" } split /:/, $ENV{PATH};
    my $t = tempdir(CLEANUP => 1);
    make_path("$t/debian");
    copy("$root/debian/$_", "$t/debian/$_") for qw(control changelog);
    my $unit = "$t/debian/ctrl-exec-agent.ctrl-exec-executor.service";
    is system('sh', "$root/etc/systemd/render-unit", '/usr/bin', '/usr/sbin',
              "$root/etc/systemd/ctrl-exec-executor.service", $unit), 0, 'executor unit rendered';
    my $out = `cd '$t' && dh_installsystemd -pctrl-exec-agent $args 2>&1`;
    is $? >> 8, 0, 'dh_installsystemd runs with the arguments from debian/rules' or diag($out);
    my $gen = "$t/debian/.debhelper/generated/ctrl-exec-agent";
    my $post = slurp("$gen/postinst.service");
    like $post, qr/deb-systemd-helper --quiet was-enabled 'ctrl-exec-executor\.service'/,
        'postinst: enable is decided by the helper (was-enabled, true on first install)';
    like $post, qr/deb-systemd-helper enable 'ctrl-exec-executor\.service'/,
        'postinst: the executor unit is enabled';
    unlike $post, qr/debian-installed/, 'postinst: no --no-enable guard (which left it disabled on a fresh install)';
    like $post, qr/deb-systemd-invoke start 'ctrl-exec-executor\.service'/,
        'postinst: the executor unit is started';
    like slurp("$gen/prerm.service"), qr/ctrl-exec-executor\.service/,
        'prerm: the unit is stopped on removal';
    like slurp("$t/debian/ctrl-exec-agent.postrm.debhelper"), qr/ctrl-exec-executor\.service/,
        'postrm: the unit state is cleaned on purge';
}

# Ordering: after the executor, no hard dependency (executor_socket unset, or an
# executor the operator disabled, must still let the agent start).
my $agent = slurp("$root/etc/systemd/ctrl-exec-agent.service");
like $agent, qr/^After=ctrl-exec-executor\.service$/m, 'agent unit starts after the executor';
unlike $agent, qr/^(?:Wants|Requires|BindsTo|Requisite)=.*ctrl-exec-executor/m,
    'agent unit does not pull in or require the executor';

# The 0.13 migration still names the new unit, and a disabled old unit keeps the
# new one disabled.
my $post = slurp("$root/debian/ctrl-exec-agent.postinst");
like $post, qr/systemctl enable ctrl-exec-executor\.service/, 'postinst: migration enables the unit the old one had enabled';
like $post, qr/systemctl disable ctrl-exec-executor\.service/, 'postinst: migration keeps a disabled old unit disabled';

done_testing;
