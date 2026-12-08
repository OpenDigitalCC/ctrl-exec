#!/usr/bin/perl
# t/agent-cli-no-probe.t
#
# 0.14.18 (T-131 bench finding): doctor, self-check and self-ping asked
# whether the agent runs by connecting to its port and closing. Each such
# connection is a failed TLS handshake from 127.0.0.1 to the agent, and the
# probe limit (3 in 10 minutes) then blocked loopback for an hour: self-ping
# failed on a healthy host, so self-upgrade's baseline never guarded a
# rollback with it. The check now reads /proc/net/tcp and tcp6.
#
# Covers _listening_in_proc against a fake /proc (IPv4, IPv6, bind address,
# unreadable), and, against a running agent, that the CLI checks leave no
# tls-failure and no rate-block in its log.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use Socket qw(AF_INET AF_INET6 inet_pton);

my $agent = "$Bin/../bin/ctrl-exec-agent";
{ local $SIG{__WARN__} = sub {}; do $agent or die "load: " . ($@ || $!) }

# The kernel's form of an address: the hex of its 32-bit words in host order.
sub proc_addr {
    my ($fam, $ip) = @_;
    return join '', map { sprintf '%08X', $_ } unpack 'L*', inet_pton($fam, $ip);
}
sub proc_line {
    my ($fam, $ip, $port, $st) = @_;
    return sprintf "   0: %s:%04X %s:0000 %s 00000000:00000000 00:00000000 00000000     0        0 1\n",
        proc_addr($fam, $ip), $port, proc_addr($fam, $fam == AF_INET ? '0.0.0.0' : '::'), $st;
}

my $dir = tempdir(CLEANUP => 1);
sub fake_proc {
    my (%f) = @_;
    my $p = "$dir/proc" . int(rand 1e9);
    make_path("$p/net");
    for my $n (keys %f) {
        open my $fh, '>', "$p/net/$n" or die;
        print $fh "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", $f{$n};
        close $fh;
    }
    return $p;
}

{
    local $main::PROC_DIR = fake_proc(
        tcp  => proc_line(AF_INET, '0.0.0.0', 7443, '0A') . proc_line(AF_INET, '127.0.0.1', 7444, '01'),
        tcp6 => proc_line(AF_INET6, '::', 7445, '0A'),
    );
    is main::_listening_in_proc(7443), 1, 'IPv4 wildcard listener on the port';
    is main::_listening_in_proc(7443, '10.0.0.5'), 1, 'a wildcard listener serves any bind address';
    is main::_listening_in_proc(7444), 0, 'a connected (not LISTEN) socket on the port is not a listener';
    is main::_listening_in_proc(7445), 1, 'IPv6 wildcard listener';
    is main::_listening_in_proc(7446), 0, 'nothing on the port';
}
{
    local $main::PROC_DIR = fake_proc(
        tcp  => proc_line(AF_INET, '192.0.2.7', 7443, '0A'),
        tcp6 => proc_line(AF_INET6, '2001:db8::7', 7444, '0A'),
    );
    is main::_listening_in_proc(7443, '192.0.2.7'), 1, 'bound IPv4 address matches';
    is main::_listening_in_proc(7443, '192.0.2.8'), 0, 'another IPv4 address does not';
    is main::_listening_in_proc(7443), 1, 'no bind: any listener on the port';
    is main::_listening_in_proc(7444, '2001:DB8:0::7'), 1, 'bound IPv6 address matches (any spelling)';
    is main::_listening_in_proc(7444, '2001:db8::8'), 0, 'another IPv6 address does not';
}
{
    local $main::PROC_DIR = "$dir/no-such-proc";
    is main::_listening_in_proc(7443), undef, 'no /proc: undef (the caller connects instead)';
}

# --- the CLI against a running agent ---------------------------------------
require AgentRig;
SKIP: {
    skip 'openssl not available', 4 unless AgentRig::available();
    skip 'no /proc/net/tcp', 4 unless -r '/proc/net/tcp';
    my $rig = AgentRig->new(allowlist => "hello = /bin/true\n");
    ok $rig->start, 'agent started' or diag $rig->log_text;
    # the rig's own start-up check connected once: let its tls-failure land first
    $rig->wait_log(qr/ACTION=tls-failure/, 5);
    my $from = $rig->log_len;
    my @cli = ($^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog', $agent, '--config', $rig->{conf}, '--allowlist', $rig->{allow});
    my $out = '';
    for (1 .. 2) {
        for my $mode (['doctor', '--json'], ['self-check'], ['self-ping']) {
            my $cmd = join ' ', map { "'$_'" } @cli, @$mode;
            $out .= `$cmd 2>&1`;
        }
    }
    like $out, qr/Agent: running/, 'self-check sees the running agent';
    unlike $out, qr/is not running/, 'no command thinks the agent is down';
    # the agent writes its log asynchronously: give it a moment
    sleep 1;
    my $log = substr($rig->log_text, $from);
    unlike $log, qr/ACTION=(?:tls-failure|rate-block) PEER=127\.0\.0\.1/,
        'doctor, self-check and self-ping x2: no failed handshake and no block for 127.0.0.1'
        or diag $log;
    $rig->stop;
}

done_testing;
