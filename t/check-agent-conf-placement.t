#!/usr/bin/perl
# t/check-agent-conf-placement.t  (T-161)
#
# tools/check-agent-conf-placement.sh, the read-only check to run before the
# upgrade to 0.14.27: it lists each key after a [profile] header that is not a
# profile key and each unknown section, with line numbers, as the new agent
# would refuse them. Run under sh, and under busybox sh where it is installed
# (OpenWrt). It must agree with Exec::Agent::Config on every file.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use lib "$Bin/../lib";
use Exec::Agent::Config qw();

my $script = "$Bin/../tools/check-agent-conf-placement.sh";
plan skip_all => 'tools/check-agent-conf-placement.sh not found' unless -f $script;
my $dir = tempdir(CLEANUP => 1);
my $n = 0;
sub conf { my ($body) = @_; my $p = "$dir/agent.conf." . ++$n; open my $f, '>', $p or die; print $f $body; close $f; $p }

my @shells = (['sh']);
my $bb = `command -v busybox 2>/dev/null`; chomp $bb;
push @shells, [$bb, 'sh'] if $bb && -x $bb && system($bb, 'sh', '-c', 'exit 0') == 0 && system($bb, 'awk', 'BEGIN{exit 0}') == 0;
diag @shells > 1 ? "busybox sh found: $bb" : 'busybox not available on this host: only sh is run';

sub run_check {
    my ($sh, @args) = @_;
    my $cmd = join ' ', map { quotemeta } @$sh, $script, @args;
    my $out = `$cmd 2>&1`;
    return ($? >> 8, $out);
}

my $REQ = "port = 7443\ncert = /x\nkey = /y\nca = /z\n";
my $bad = $REQ . "[tags]\nenv = prod\n[profile main]\nrun_as = nobody\ntls_require_pq = yes\n"
        . "[profile two]\ncaps = CAP_KILL\nbind = 127.0.0.1\n[extras]\nfoo = 1\n[ Other ]\n";
my $clean = $REQ . "tls_require_pq = yes\n# [bogus]\n[tags]\nport = 1\n[profile a]\nrun_as = nobody\n# bind = x\n[profile b]\nwritable = /x\nno_new_privileges = no\n";

for my $sh (@shells) {
    my $name = join ' ', @$sh;
    subtest "$name: misplaced key and unknown sections found, with line numbers" => sub {
        my $p = conf($bad);
        my ($code, $out) = run_check($sh, $p);
        is $code, 1, 'exit 1';
        like $out, qr/\Q$p\E line 9: 'tls_require_pq' is in \[profile main\] but is not a profile key/, 'top-level key, line 9';
        like $out, qr/\Q$p\E line 12: 'bind' is in \[profile two\]/, 'second profile, line 12';
        like $out, qr/\Q$p\E line 13: unknown section \[extras\]/, 'unknown section, line 13';
        like $out, qr/\Q$p\E line 15: unknown section \[Other\]/, 'unknown section with spaces, line 15';
        is scalar(() = $out =~ /\n/g), 4, 'four lines, nothing else';
        unlike $out, qr/no misplaced keys/, 'not the all-clear line';
    };
    subtest "$name: a clean file" => sub {
        my ($code, $out) = run_check($sh, conf($clean));
        is $code, 0, 'exit 0';
        is $out, "agent.conf: no misplaced keys\n", 'one line';
    };
    subtest "$name: an unreadable path" => sub {
        my ($code, $out) = run_check($sh, "$dir/none");
        is $code, 2, 'exit 2';
        like $out, qr/cannot read/, 'says so';
    };
    subtest "$name: CRLF and indented lines" => sub {
        my $p = conf("port = 1\r\n  [profile p]\r\n\trun_as = x\r\n\ttls_require_pq = yes\r\n");
        my ($code, $out) = run_check($sh, $p);
        is $code, 1, 'exit 1';
        like $out, qr/line 4: 'tls_require_pq'/, 'found';
    };
}

# The script and the agent give the same verdict on every file.
for my $f ([$bad, 'misplaced'], [$clean, 'clean'], [$REQ . "[profile p]\nrun_as = a\nfoo = 1\n", 'unknown profile key'],
           [$REQ . "[Tags]\na = b\n[PROFILE x]\nrun_as = a\n", 'case of the section names']) {
    my $p = conf($f->[0]);
    my ($code) = run_check($shells[0], $p);
    my $ok = eval { Exec::Agent::Config::load_config($p); 1 };
    is $code == 0 ? 1 : 0, $ok ? 1 : 0, "script and load_config agree: $f->[1]";
}

# The keys the script allows are the ones the agent allows.
open my $fh, '<', $script or die; my $src = do { local $/; <$fh> }; close $fh;
my ($line) = $src =~ /(if \(k == "run_as"[^\n]*)/;
my @in_script = sort $line =~ /k == "(\w+)"/g;
is join(',', @in_script), join(',', sort keys %{ Exec::Agent::Config::PROFILE_KEYS() }), 'profile keys as in Config.pm';
like $src, qr/sect != "tags" && sect != "profile"/, 'sections as in Config.pm' if join(',', sort keys %{ Exec::Agent::Config::SECTIONS() }) eq 'profile,tags';

done_testing;
