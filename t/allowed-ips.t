#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempfile);
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::Agent::Config qw();

# Suppress syslog during tests - Log falls back to stderr; redirect to silence
open my $saved_stderr, '>&', \*STDERR;
open STDERR, '>', '/dev/null';

# Helper: write a minimal valid agent.conf with optional extra keys appended
sub write_conf {
    my ($extra) = @_;
    my ($fh, $path) = tempfile(UNLINK => 1, SUFFIX => '.conf');
    print $fh "port = 7443\n";
    print $fh "cert = /etc/ctrl-exec-agent/agent.crt\n";
    print $fh "key  = /etc/ctrl-exec-agent/agent.key\n";
    print $fh "ca   = /etc/ctrl-exec-agent/ca.crt\n";
    print $fh $extra if defined $extra;
    close $fh;
    return $path;
}

# ---------------------------------------------------------------------------
# load_config: allowed_ips parsing
# ---------------------------------------------------------------------------

subtest 'load_config: allowed_ips parsed as arrayref' => sub {
    my $path = write_conf("allowed_ips = 192.168.1.10\n");
    my $c = Exec::Agent::Config::load_config($path);
    is ref($c->{allowed_ips}), 'ARRAY', 'allowed_ips is arrayref';
    is scalar @{ $c->{allowed_ips} }, 1, 'one entry';
    is $c->{allowed_ips}[0], '192.168.1.10', 'entry value correct';
};

subtest 'load_config: multiple allowed_ips entries parsed' => sub {
    my $path = write_conf("allowed_ips = 192.168.1.10, 10.0.0.0/8\n");
    my $c = Exec::Agent::Config::load_config($path);
    is scalar @{ $c->{allowed_ips} }, 2, 'two entries parsed';
    is $c->{allowed_ips}[0], '192.168.1.10', 'first entry';
    is $c->{allowed_ips}[1], '10.0.0.0/8',   'second entry';
};

subtest 'load_config: whitespace trimmed from each entry' => sub {
    my $path = write_conf("allowed_ips =  192.168.1.10 ,  10.0.0.0/8 \n");
    my $c = Exec::Agent::Config::load_config($path);
    is $c->{allowed_ips}[0], '192.168.1.10', 'leading/trailing space stripped from first';
    is $c->{allowed_ips}[1], '10.0.0.0/8',   'leading/trailing space stripped from second';
};

subtest 'load_config: allowed_ips absent leaves key undefined' => sub {
    my $path = write_conf();
    my $c = Exec::Agent::Config::load_config($path);
    ok !exists $c->{allowed_ips}, 'allowed_ips key absent when not configured';
};

subtest 'load_config: empty allowed_ips leaves key undefined' => sub {
    my $path = write_conf("allowed_ips = \n");
    my $c = Exec::Agent::Config::load_config($path);
    ok !exists $c->{allowed_ips}, 'allowed_ips key absent for empty value';
};

subtest 'load_config: an allowed_ips of only commas and blanks is a config error, not "allow all" (T-162)' => sub {
    my $path = write_conf("allowed_ips =    ,   ,  \n");
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok !$c, 'refused';
    ok Exec::Agent::Config::is_conf_error($@), 'a ConfError';
    like "$@", qr/allowed_ips is set but holds no entry; remove the line to allow every address/, 'says why';
};

sub conf_err {
    my ($line) = @_;
    my $path = write_conf("allowed_ips = $line\n");
    my $c = eval { Exec::Agent::Config::load_config($path) };
    my $e = $@;
    return (($c ? undef : 1) && Exec::Agent::Config::is_conf_error($e) ? "$e" : undef, $path);
}

subtest 'load_config: an entry that does not parse is a ConfError naming it (T-162)' => sub {
    my @cases = (
        ['10.0.0.0/33',   qr/allowed_ips entry '10\.0\.0\.0\/33': the prefix length must be a number from 1 to 32/],
        ['10.0.0.0/abc',  qr/allowed_ips entry '10\.0\.0\.0\/abc': the prefix length must be a number from 1 to 32/],
        ['10.0.0.0/',     qr/allowed_ips entry '10\.0\.0\.0\/': the prefix length/],
        ['10.0.0.0/8/9',  qr/allowed_ips entry '10\.0\.0\.0\/8\/9': the prefix length/],
        ['10.0.0.0/-1',   qr/the prefix length must be a number from 1 to 32/],
        ['999.1.1.1',     qr/allowed_ips entry '999\.1\.1\.1': not an IPv4 address \(a\.b\.c\.d\) or CIDR prefix/],
        ['10.0/16',       qr/allowed_ips entry '10\.0\/16': not an IPv4 address/],
        ['a.b.c.d',       qr/allowed_ips entry 'a\.b\.c\.d': not an IPv4 address/],
        ['nonsense',      qr/allowed_ips entry 'nonsense': not an IPv4 address/],
        ['1.2.3.4.5',     qr/allowed_ips entry '1\.2\.3\.4\.5': not an IPv4 address/],
    );
    for my $c (@cases) {
        my ($e) = conf_err($c->[0]);
        ok defined $e, "'$c->[0]': refused with a ConfError";
        like $e // '', $c->[1], '... naming the entry and the reason';
    }
    # One bad entry among good ones refuses the whole list (never dropped).
    my ($e) = conf_err('192.168.1.10, 10.0.0.0/7x, 10.1.0.0/16');
    like $e // '', qr/allowed_ips entry '10\.0\.0\.0\/7x'/, 'a bad entry among valid ones is refused';
    like $e // '', qr/\A'[^']+': allowed_ips entry/, 'the message names the file';
};

subtest 'load_config: /0 is refused with the remove-the-setting message' => sub {
    for my $v ('0.0.0.0/0', '10.0.0.0/0', '10.0.0.0/00') {
        my ($e) = conf_err($v);
        like $e // '', qr/allowed_ips entry '$v': a \/0 prefix allows every address; remove allowed_ips instead/, "$v refused";
    }
};

subtest 'load_config: IPv6 entries are refused, saying IPv4 only (T-162)' => sub {
    for my $v ('::1', 'fd00::1', '2001:db8::/32', '10.0.0.1, fe80::1') {
        my ($e) = conf_err($v);
        like $e // '', qr/allowed_ips is IPv4 only; use bind and a host firewall to restrict an IPv6 source/, "'$v' refused";
    }
};

subtest 'load_config: a list with no valid entry is never "allow all" (T-162)' => sub {
    for my $v ('10.0.0.0/7, 10.0.0.0/33', ',', 'x') {
        my $path = write_conf("allowed_ips = $v\n");
        my $c = eval { Exec::Agent::Config::load_config($path) };
        ok !$c && Exec::Agent::Config::is_conf_error($@), "'$v': a ConfError, not an agent with allowed_ips deleted";
    }
};

subtest 'load_config: every prefix length 1-32 is accepted' => sub {
    my $path = write_conf("allowed_ips = 10.0.0.0/8, 192.168.1.0/16, 172.16.0.0/24\n");
    my $c = Exec::Agent::Config::load_config($path);
    is scalar @{ $c->{allowed_ips} }, 3, 'the /8 /16 /24 entries accepted as before';
    for my $n (1 .. 32) {
        my $p = write_conf("allowed_ips = 10.0.0.0/$n\n");
        my $cc = eval { Exec::Agent::Config::load_config($p) };
        is_deeply $cc ? $cc->{allowed_ips} : $@, ["10.0.0.0/$n"], "/$n accepted";
    }
};

# ---------------------------------------------------------------------------
# ip_allowed: exact IP matching
# ---------------------------------------------------------------------------

subtest 'ip_allowed: exact IP match returns 1' => sub {
    is Exec::Agent::Config::ip_allowed('192.168.1.10', ['192.168.1.10']),
       1, 'exact match returns 1';
};

subtest 'ip_allowed: exact IP non-match returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('192.168.1.11', ['192.168.1.10']),
       0, 'non-matching exact IP returns 0';
};

subtest 'ip_allowed: empty list returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('192.168.1.10', []),
       0, 'empty allowed list returns 0';
};

subtest 'ip_allowed: multiple entries - first matches' => sub {
    is Exec::Agent::Config::ip_allowed(
        '10.0.0.1', ['10.0.0.1', '192.168.1.10']),
       1, 'returns 1 when first of multiple entries matches';
};

subtest 'ip_allowed: multiple entries - last matches' => sub {
    is Exec::Agent::Config::ip_allowed(
        '192.168.1.10', ['10.0.0.1', '192.168.1.10']),
       1, 'returns 1 when last of multiple entries matches';
};

subtest 'ip_allowed: multiple entries - none match' => sub {
    is Exec::Agent::Config::ip_allowed(
        '1.2.3.4', ['10.0.0.1', '192.168.1.10']),
       0, 'returns 0 when no entry matches';
};

# ---------------------------------------------------------------------------
# ip_allowed: CIDR /8
# ---------------------------------------------------------------------------

subtest 'ip_allowed: /8 - IP within prefix returns 1' => sub {
    is Exec::Agent::Config::ip_allowed('10.99.1.1', ['10.0.0.0/8']),
       1, '/8 match on first octet returns 1';
};

subtest 'ip_allowed: /8 - IP outside prefix returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('11.0.0.1', ['10.0.0.0/8']),
       0, '/8 non-match on first octet returns 0';
};

subtest 'ip_allowed: /8 - boundary: last address in range matches' => sub {
    is Exec::Agent::Config::ip_allowed('10.255.255.255', ['10.0.0.0/8']),
       1, '/8 last address in range matches';
};

# ---------------------------------------------------------------------------
# ip_allowed: CIDR /16
# ---------------------------------------------------------------------------

subtest 'ip_allowed: /16 - IP within prefix returns 1' => sub {
    is Exec::Agent::Config::ip_allowed('192.168.5.1', ['192.168.0.0/16']),
       1, '/16 match on first two octets returns 1';
};

subtest 'ip_allowed: /16 - IP outside prefix returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('192.169.0.1', ['192.168.0.0/16']),
       0, '/16 non-match on second octet returns 0';
};

subtest 'ip_allowed: /16 - different first octet returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('193.168.0.1', ['192.168.0.0/16']),
       0, '/16 non-match on first octet returns 0';
};

# ---------------------------------------------------------------------------
# ip_allowed: CIDR /24
# ---------------------------------------------------------------------------

subtest 'ip_allowed: /24 - IP within prefix returns 1' => sub {
    is Exec::Agent::Config::ip_allowed('172.16.0.50', ['172.16.0.0/24']),
       1, '/24 match on first three octets returns 1';
};

subtest 'ip_allowed: /24 - IP outside prefix returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('172.16.1.1', ['172.16.0.0/24']),
       0, '/24 non-match on third octet returns 0';
};

subtest 'ip_allowed: /24 - boundary: .255 in range matches' => sub {
    is Exec::Agent::Config::ip_allowed('172.16.0.255', ['172.16.0.0/24']),
       1, '/24 last host address matches';
};

# ---------------------------------------------------------------------------
# ip_allowed: IPv6 and edge cases
# ---------------------------------------------------------------------------

subtest 'ip_allowed: IPv6 address returns 0 without warning' => sub {
    my $warned = 0;
    {
        no warnings 'redefine';
        local *Exec::Log::log_action = sub { $warned++ };
        my $r = Exec::Agent::Config::ip_allowed(
            '2001:db8::1', ['192.168.1.10', '10.0.0.0/8']);
        is $r, 0, 'IPv6 address returns 0';
    }
    is $warned, 0, 'no log_action call for IPv6';
};

subtest 'ip_allowed: unknown peer returns 0' => sub {
    is Exec::Agent::Config::ip_allowed('unknown', ['192.168.1.10']),
       0, "'unknown' peer does not match any entry";
};

# ---------------------------------------------------------------------------
# Octet validation + canonicalisation at load (CG-004): a zero-padded or
# malformed dotted-quad must not silently fail open by never matching.
# ---------------------------------------------------------------------------

subtest 'load_config: zero-padded octets are canonicalised, so they match' => sub {
    my $path = write_conf("allowed_ips = 10.00.0.0/16\n");
    my $c = Exec::Agent::Config::load_config($path);
    is $c->{allowed_ips}[0], '10.0.0.0/16',
        'leading zeros stripped to canonical form';
    is Exec::Agent::Config::ip_allowed('10.0.5.5', $c->{allowed_ips}), 1,
        'canonicalised entry matches a real peer (was a silent no-match)';
};

subtest 'load_config: zero-padded exact IP canonicalised and matches' => sub {
    my $path = write_conf("allowed_ips = 192.168.001.010\n");
    my $c = Exec::Agent::Config::load_config($path);
    is $c->{allowed_ips}[0], '192.168.1.10', 'exact IP canonicalised';
    is Exec::Agent::Config::ip_allowed('192.168.1.10', $c->{allowed_ips}), 1,
        'canonical entry matches the canonical peer';
};


# ---------------------------------------------------------------------------
# ip_allowed: CIDR matching on integers, any prefix length (T-162)
# ---------------------------------------------------------------------------

sub allowed { return Exec::Agent::Config::ip_allowed($_[0], [$_[1]]) }

subtest q{ip_allowed: /23 spans two /24 networks, and stops at the edge} => sub {
    is allowed('172.16.4.1',   '172.16.4.0/23'), 1, 'first /24 of the /23';
    is allowed('172.16.5.254', '172.16.4.0/23'), 1, 'second /24 of the /23';
    is allowed('172.16.5.255', '172.16.4.0/23'), 1, 'last address of the /23';
    is allowed('172.16.6.0',   '172.16.4.0/23'), 0, 'first address after the /23';
    is allowed('172.16.3.255', '172.16.4.0/23'), 0, 'last address before the /23';
    is allowed('172.16.5.1',   '172.16.5.77/23'), 1, 'an address with host bits set names its network';
};

subtest q{ip_allowed: /31 is two addresses} => sub {
    is allowed('10.0.0.4', '10.0.0.4/31'), 1, '.4';
    is allowed('10.0.0.5', '10.0.0.4/31'), 1, '.5';
    is allowed('10.0.0.6', '10.0.0.4/31'), 0, '.6 is outside';
    is allowed('10.0.0.3', '10.0.0.4/31'), 0, '.3 is outside';
};

subtest q{ip_allowed: /32 is the one address, /1 is half the space} => sub {
    is allowed('10.0.0.4', '10.0.0.4/32'), 1, '/32 matches itself';
    is allowed('10.0.0.5', '10.0.0.4/32'), 0, '/32 matches no neighbour';
    is allowed('127.255.255.255', '0.0.0.0/1'), 1, '/1: top of the lower half';
    is allowed('128.0.0.0',       '0.0.0.0/1'), 0, '/1: bottom of the upper half';
    is allowed('200.1.1.1', '128.0.0.0/1'), 1, '/1 upper half';
    is allowed('255.255.255.255', '255.255.255.255'), 1, 'the top address, exact';
};

subtest q{ip_allowed: odd prefixes between the old 8, 16 and 24} => sub {
    is allowed('10.127.255.255', '10.0.0.0/9'), 1, '/9 upper edge';
    is allowed('10.128.0.0',     '10.0.0.0/9'), 0, '/9 just outside';
    is allowed('192.168.15.9',   '192.168.0.0/20'), 1, '/20 inside';
    is allowed('192.168.16.9',   '192.168.0.0/20'), 0, '/20 just outside';
    is allowed('192.168.1.130',  '192.168.1.128/25'), 1, '/25 upper half';
    is allowed('192.168.1.127',  '192.168.1.128/25'), 0, '/25 just below';
};

subtest q{ip_allowed: a peer that is not a canonical IPv4 matches nothing} => sub {
    is allowed('::ffff:10.0.0.1', '10.0.0.0/8'), 0, 'IPv4-mapped IPv6';
    is allowed('', '10.0.0.0/8'), 0, 'empty';
    is allowed('10.0.0', '10.0.0.0/8'), 0, 'three octets';
};

# Restore stderr
open STDERR, '>&', $saved_stderr;

done_testing;
