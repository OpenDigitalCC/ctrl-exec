#!/usr/bin/perl
# t/check-agent-conf-placement.t  (T-161)
#
# tools/check-agent-conf-placement.sh, the read-only check to run before the
# upgrade to 0.14.27: it lists each key after a [profile] header that is not a
# profile key and each unknown section, with line numbers, as the new agent
# would refuse them. Run under sh, and under busybox sh where it is installed
# (OpenWrt). It must agree with Exec::Agent::Config on every file.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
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
my $clean = $REQ . "tls_require_pq = yes\n# [bogus]\n[tags]\nsite = 1\n[profile a]\nrun_as = nobody\n# bind = x\n[profile b]\nwritable = /x\nno_new_privileges = no\n";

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
    subtest "$name: T-162 a tag named like a setting, in any case" => sub {
        my $p = conf($REQ . "[tags]\nenv = prod\nPort = 1\n[profile p]\nrun_as = nobody\n[tags]\nALLOWED_IPS = x\nportal = ok\n");
        my ($code, $out) = run_check($sh, $p);
        is $code, 1, 'exit 1';
        like $out, qr/\Q$p\E line 7: 'Port' is a top-level setting, not a \[tags\] name: move it above the first \[section\]/, 'Port, line 7';
        like $out, qr/\Q$p\E line 11: 'ALLOWED_IPS' is a top-level setting, not a \[tags\] name/, 'a second [tags], line 11';
        is scalar(() = $out =~ /\n/g), 2, 'two lines: portal is a tag';
    };
    subtest "$name: T-162 allowed_ips entries that would be refused" => sub {
        my $p = conf($REQ . "allowed_ips = 10.0.0.0/23, fd00::1, 0.0.0.0/0, 10.0.0/24, 10.0.0.1/33, 10.0.0.1/x, 999.1.1.1,  192.168.1.10\n[profile p]\nrun_as = nobody\n");
        my ($code, $out) = run_check($sh, $p);
        is $code, 1, 'exit 1';
        like $out, qr/\Q$p\E line 5: allowed_ips entry 'fd00::1': allowed_ips is IPv4 only; use bind and a host firewall to restrict an IPv6 source/, 'IPv6';
        like $out, qr/line 5: allowed_ips entry '0\.0\.0\.0\/0': a \/0 prefix allows every address; remove allowed_ips instead/, '/0';
        like $out, qr/line 5: allowed_ips entry '10\.0\.0\/24': not an IPv4 address \(a\.b\.c\.d\) or CIDR prefix \(a\.b\.c\.d\/N\)/, 'three octets';
        like $out, qr/line 5: allowed_ips entry '10\.0\.0\.1\/33': the prefix length must be a number from 1 to 32/, '/33';
        like $out, qr/line 5: allowed_ips entry '10\.0\.0\.1\/x': the prefix length must be a number from 1 to 32/, '/x';
        like $out, qr/line 5: allowed_ips entry '999\.1\.1\.1': not an IPv4 address/, 'octet 999';
        unlike $out, qr/10\.0\.0\.0\/23|192\.168\.1\.10/, 'the good entries (/23, a host) are not listed';
        is scalar(() = $out =~ /\n/g), 6, 'six lines';
    };
    subtest "$name: T-162 valid allowed_ips, empty value, last line wins" => sub {
        for my $v ('10.0.0.0/23, 172.16.0.5, 192.168.0.0/16, 10.1.1.1/31, 10.1.1.2/32, 1.1.1.1/1', '') {
            my ($code, $out) = run_check($sh, conf($REQ . "allowed_ips = $v\n"));
            is $code, 0, "exit 0 for '$v'";
        }
        my ($code, $out) = run_check($sh, conf($REQ . "allowed_ips = ::1\nallowed_ips = 10.0.0.1\n"));
        is $code, 0, 'an earlier bad line overridden by a later good one: as the agent reads it';
        ($code, $out) = run_check($sh, conf($REQ . "allowed_ips = 10.0.0.1\nallowed_ips = ::1\n"));
        is $code, 1, 'a later bad line is reported';
        ($code, $out) = run_check($sh, conf($REQ . "allowed_ips = , ,\n"));
        is $code, 1, 'only commas: refused';
        like $out, qr/line 5: allowed_ips is set but holds no entry; remove the line to allow every address/, 'says why';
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
           [$REQ . "[Tags]\na = b\n[PROFILE x]\nrun_as = a\n", 'case of the section names'],
           [$REQ . "[tags]\nport = 1\n", 'a tag named like a setting'],
           [$REQ . "[tags]\nBind = 1\n", 'a tag named like a setting in another case'],
           [$REQ . "[tags]\nportal = 1\n", 'a tag that only starts like a setting'],
           [$REQ . "allowed_ips = 10.0.0.0/23\n", 'allowed_ips /23'],
           [$REQ . "allowed_ips = 10.0.0.0/32, 10.0.0.0/1\n", 'allowed_ips /32 and /1'],
           [$REQ . "allowed_ips = 10.0.0.0/0\n", 'allowed_ips /0'],
           [$REQ . "allowed_ips = 10.0.0.0/33\n", 'allowed_ips /33'],
           [$REQ . "allowed_ips = ::1\n", 'allowed_ips IPv6'],
           [$REQ . "allowed_ips = 10.0.0\n", 'allowed_ips three octets'],
           [$REQ . "allowed_ips = 10.0.0.1.2\n", 'allowed_ips five octets'],
           [$REQ . "allowed_ips = 10.0.0.1/8/9\n", 'allowed_ips two slashes'],
           [$REQ . "allowed_ips = 10.0.0.1, ,\n", 'allowed_ips with a blank entry among good ones'],
           [$REQ . "allowed_ips = ,\n", 'allowed_ips only a comma'],
           [$REQ . "allowed_ips = 1.2.3.4/08\n", 'allowed_ips zero-padded prefix'],
           [$REQ . "allowed_ips = 01.002.3.4\n", 'allowed_ips zero-padded octets'],
           [$REQ . "allowed_ips = 256.1.1.1\n", 'allowed_ips octet 256']) {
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

# The top-level keys the script knows for [tags] are the ones the agent has.
my @kparts = $src =~ /keys = (?:keys )?"([^"]*)"/g;
my %in_keys = map { $_ => 1 } map { split ' ' } @kparts;
is_deeply [ sort keys %in_keys ], [ sort keys %{ Exec::Agent::Config::AGENT_CONF_KEYS() } ],
    'top-level keys as in AGENT_CONF_KEYS';

done_testing;
