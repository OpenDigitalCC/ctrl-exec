#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);

# T-135: etc/tenant-approve.example approves a listed machine only through
# approve --expect-name/--expect-ip/--expect-code, leaves other requests alone,
# and reports one that does not match. A stub stands in for the dispatcher.

my $dir = tempdir(CLEANUP => 1);
my $ex  = "$Bin/../etc/tenant-approve.example";
ok -x $ex, 'example is executable';

open my $s, '>', "$dir/ced" or die;
print $s <<'SH';
#!/bin/sh
if [ "$1" = list-requests ]; then
cat <<'J'
{"requests":[
 {"id":"r1","name":"lab-1.example.com","seen_address":"192.0.2.10","code":"111111"},
 {"id":"r2","name":"lab-2.example.com","seen_address":"192.0.2.11","code":"222222"},
 {"id":"r3","name":"stranger.example.com","seen_address":"192.0.2.99","code":"333333"}
]}
J
exit 0
fi
echo "$@" >> "$STUB_LOG"
# the stub refuses lab-2 as the real approve would for a wrong code
case "$*" in *lab-2*) exit 4 ;; esac
exit 0
SH
close $s;
chmod 0755, "$dir/ced";
open my $l, '>', "$dir/list" or die;
print $l "# the project's machines\nlab-1.example.com 192.0.2.10 111111\n\nlab-2.example.com 192.0.2.11 999999\nlab-3.example.com 192.0.2.12 444444\n";
close $l;

$ENV{CED} = "$dir/ced";
$ENV{STUB_LOG} = "$dir/log";
my $out = `$^X $ex $dir/list 2>&1`;
my $rc  = $? >> 8;
my $log = do { local (@ARGV, $/) = "$dir/log"; <> } // '';

like $log, qr/^approve r1 --expect-name lab-1\.example\.com --expect-ip 192\.0\.2\.10 --expect-code 111111$/m,
    'a listed request is approved with all three expectations';
like $log, qr/^approve r2 --expect-name lab-2\.example\.com --expect-ip 192\.0\.2\.11 --expect-code 999999$/m,
    'approve is asked to check the listed code, not the one the request shows';
unlike $log, qr/r3|stranger/, 'a request for a name not on the list is never touched';
like $out, qr/approved lab-1\.example\.com/, 'says what was approved';
like $out, qr/NOT approved lab-2\.example\.com: request r2 does not match/, 'says what did not match';
is $rc, 1, 'exit 1 when a listed request did not match';

my $bad = `$^X $ex /nonexistent 2>&1`;
is $? >> 8, 2, 'a missing list is a setup error (2)';
done_testing;
