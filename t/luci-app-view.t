#!/usr/bin/perl
# t/luci-app-view.t
#
# T-140 (R-066): the LuCI view of luci-app-ctrl-exec. t/luci-view-check.js loads
# the view file the way LuCI does (parse, run, render with the backend's data
# through a stand-in element builder, press Show) and prints one ok / not ok
# line per check. Needs node; skipped without it. How LuCI and a browser draw
# the page is not checked here (that needs a router with LuCI).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);

my $root = "$Bin/..";
my $view = "$root/openwrt/luci-app-ctrl-exec/htdocs/luci-static/resources/view/ctrl-exec/status.js";
plan skip_all => 'needs a source checkout (openwrt/luci-app-ctrl-exec)' unless -f $view;
plan skip_all => 'node is not here' unless system('node --version >/dev/null 2>&1') == 0;

open(my $ph, '-|', 'node', "$root/t/luci-view-check.js", $view) or die "node: $!";
my @lines = <$ph>;
close $ph;
my $n = 0;
for my $l (@lines) {
    if    ($l =~ /^ok - (.*)/)     { ok(1, $1); $n++ }
    elsif ($l =~ /^not ok - (.*)/) { ok(0, $1); $n++ }
}
cmp_ok($n, '>=', 20, "the view checks ran ($n)");
my $parse = grep { /^ok - the view file parses/ } @lines;
ok($parse, 'the view file parses as a LuCI view');
done_testing;
