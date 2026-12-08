#!/usr/bin/perl
# t/openwrt-json-shim.t
#
# 0.14.18 (T-131 bench finding): the OpenWrt package's JSON shim
# (openwrt/JSON.pm, JSON -> JSON::PP) exported the functions but had no
# JSON->new, so `ctrl-exec-agent doctor --json` died on a router and
# self-upgrade's executor check ("doctor --json gave no report") failed before
# every install. Loads the shim ahead of any installed JSON.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);

plan skip_all => 'no JSON::PP' unless eval { require JSON::PP; 1 };

my $code = <<'PERL';
use strict; use warnings;
use JSON;
require Exec::Doctor;
my $o = JSON->new->canonical->encode({ b => JSON::true, a => JSON::false });
print "new=$o\n";
print "fn=", encode_json([1]), " ", decode_json('{"x":2}')->{x}, "\n";
my $d = Exec::Doctor::to_json('ctrl-exec-agent',
    [ { severity => 'problem', check => 'executor', what => 'w', fix => 'f' } ]);
print "doctor=", (decode_json($d)->{findings}[0]{check} // ''), "\n";
print "inc=$INC{'JSON.pm'}\n";
PERL
open(my $fh, '-|', $^X, "-I$Bin/../openwrt", "-I$Bin/../lib", '-e', $code) or die "run perl: $!";
my $out = do { local $/; <$fh> } // '';
close $fh;
is $?, 0, 'the agent code runs on the shim' or diag $out;
like $out, qr/^new=\{"a":false,"b":true\}$/m, 'JSON->new->canonical->encode (doctor --json, the schema check)';
like $out, qr/^fn=\[1\] 2$/m, 'encode_json and decode_json exported';
like $out, qr/^doctor=executor$/m, 'Exec::Doctor::to_json through the shim';
like $out, qr{^inc=\S*/openwrt/JSON\.pm$}m, 'it was the shim that loaded';

done_testing;
