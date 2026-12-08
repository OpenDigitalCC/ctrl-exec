#!/usr/bin/perl
# T-151: a renewed certificate is staged at half the certificate's life and the
# agent adopts it only when ctrl-exec-agent-renew runs, so that timer must run
# hourly (a daily run let a 1-day certificate expire before adoption), and the
# adopting restart must stay conditional on a staged certificate.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);

sub slurp { my $f = shift; open my $h, '<', $f or die "$f: $!"; local $/; <$h> }

sub secs {
    my $v = shift;
    my %m = (s => 1, sec => 1, m => 60, min => 60, h => 3600, hr => 3600, d => 86400);
    return undef unless $v =~ /^\s*(\d+)\s*([a-z]*)\s*$/;
    return $1 * ($m{ $2 || 's' } // return undef);
}

my $timer = slurp("$Bin/../etc/systemd/ctrl-exec-agent-renew.timer");
my ($active) = $timer =~ /^OnUnitActiveSec=(.+)$/m;
is secs($active // ''), 3600, 'systemd timer: OnUnitActiveSec is one hour';
my ($boot) = $timer =~ /^OnBootSec=(.+)$/m;
ok defined $boot && secs($boot) <= 3600, 'systemd timer: first run within the hour of boot';
my ($delay) = $timer =~ /^RandomizedDelaySec=(.+)$/m;
ok !defined $delay || secs($delay) < 3600, 'any randomised delay keeps adoption inside the hour';

my $svc = slurp("$Bin/../etc/systemd/ctrl-exec-agent-renew.service");
like $svc, qr/cert-staged\s+&&\s+systemctl try-restart ctrl-exec-agent\.service/,
    'service: restarts only when a certificate is staged';

my $nix = slurp("$Bin/../nix/module.nix");
my ($nt) = $nix =~ /systemd\.timers\.ctrl-exec-agent-renew\s*=\s*\{(.*?)\n    \};/s;
my ($nact) = ($nt // '') =~ /OnUnitActiveSec\s*=\s*"([^"]+)"/;
is secs($nact // ''), 3600, 'NixOS module: timer is hourly';
like $nix, qr/cert-staged\s*\\?\s*\n?\s*&&.*try-restart/s, 'NixOS module: restart conditional on staged';

# OpenWrt ships no adoption timer; the documented cron entry is hourly.
my $inst = slurp("$Bin/../docs/INSTALL.md");
my ($cron) = $inst =~ m{^> (\S+ \S+ \S+ \S+ \S+) (?:/usr/bin/)?ctrl-exec-agent cert-staged}m;
ok defined $cron, 'INSTALL documents a cron entry for non-systemd hosts';
like $cron // '', qr/^\d+ \* \* \* \*$/, 'the documented cron entry runs hourly';
unlike $inst, qr/check daily at/, 'no daily adoption advice remains';

done_testing;
