use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);

# `ctrl-exec-agent cert-staged` exits 0 when a renewed cert is staged and 1
# otherwise, reading cert_staging_path from the config so the renew timer's
# restart decision honours an override. Black-box: run the binary and check its
# exit code.

my $agent = "$Bin/../bin/ctrl-exec-agent";
my $dir   = tempdir(CLEANUP => 1);
my $conf  = "$dir/agent.conf";
my $staged = "$dir/agent.crt.staged";

open my $c, '>', $conf or die $!;
print $c "port = 7443\ncert = /x\nkey = /y\nca = /z\n"
       . "cert_staging_path = $staged\n";
close $c;

my @cmd = ($^X, "-I$Bin/../lib", $agent, '--config', $conf, 'cert-staged');

is system(@cmd) >> 8, 1, 'cert-staged exits 1 when nothing is staged';

open my $s, '>', $staged or die $!;
print $s "-----BEGIN CERTIFICATE-----\n";
close $s;

is system(@cmd) >> 8, 0, 'cert-staged exits 0 when a cert is staged';

# `paired` exits 0 only when cert + key + CA all exist (the procd init gate).
my @paired = ($^X, "-I$Bin/../lib", $agent, '--config', $conf, 'paired');
is system(@paired) >> 8, 1, 'paired exits 1 when cert/key/CA are missing';

my $conf2 = "$dir/paired.conf";
for my $f (qw(c k a)) { open my $h, '>', "$dir/$f" or die $!; close $h }
my $map = "$dir/dispatchers";
open my $c2, '>', $conf2 or die $!;
print $c2 "port = 7443\ncert = $dir/c\nkey = $dir/k\nca = $dir/a\ntrusted_dispatchers_path = $map\n";
close $c2;
my @paired2 = ($^X, "-I$Bin/../lib", $agent, '--config', $conf2, 'paired');
my $err = "$dir/paired.err";
sub paired_rc { my $rc = system("@paired2 2> $err") >> 8; return $rc }
is paired_rc(), 2, 'paired exits 2 when cert/key/CA exist and the trusted map is absent';
like do { open my $e, '<', $err or die $!; local $/; <$e> }, qr/no trusted dispatcher.*paired again/s,
    'and says so on stderr';
open my $m, '>', $map or die $!; print $m "# no dispatcher\n"; close $m;
is paired_rc(), 2, 'paired exits 2 when the map holds no dispatcher';
open $m, '>', $map or die $!; print $m "3ea d1\n"; close $m;
is paired_rc(), 0, 'paired exits 0 when cert/key/CA exist and one dispatcher is trusted';
unlink "$dir/k";
is paired_rc(), 1, 'paired exits 1 when a key is missing, whatever the map holds';

done_testing;
