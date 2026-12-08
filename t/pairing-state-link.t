#!/usr/bin/perl
# T-139: pairing before the agent's first start on OpenWrt. The state
# directory the agent uses (/var/lib/ctrl-exec-agent, in RAM) must be made as
# the link to the flash state directory when that exists, never as a plain
# directory, or the trusted-dispatcher map is lost at the next restart.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);

use FindBin qw($Bin);
use lib "$Bin/../lib";
use Exec::Agent::AgentPairing;

my $root = tempdir(CLEANUP => 1);
my $acct = getpwuid($>) // 'nobody';

sub setup {
    my ($name) = @_;
    my $d = "$root/$name";
    mkdir $d or die "mkdir $d: $!";
    $Exec::Agent::AgentPairing::VAR_STATE   = "$d/var/lib/ctrl-exec-agent";
    $Exec::Agent::AgentPairing::FLASH_STATE = "$d/etc/ctrl-exec-agent/state";
    return $d;
}

subtest 'flash state exists, var state missing: the link is made' => sub {
    setup('a');
    my $v = $Exec::Agent::AgentPairing::VAR_STATE;
    my $f = $Exec::Agent::AgentPairing::FLASH_STATE;
    File::Path::make_path($f);
    Exec::Agent::AgentPairing::_ensure_owned_dir($v, $acct);
    ok -l $v, 'var state is a link';
    is readlink($v), $f, 'to the flash state directory';
    open my $fh, '>', "$v/ctrl-exec-dispatchers" or die $!;
    print $fh "x\n";
    close $fh;
    ok -f "$f/ctrl-exec-dispatchers", 'a file written there lands on flash';
};

subtest 'no flash state (Debian, tarball): a plain directory as before' => sub {
    setup('b');
    my $v = $Exec::Agent::AgentPairing::VAR_STATE;
    Exec::Agent::AgentPairing::_ensure_owned_dir($v, $acct);
    ok -d $v && !-l $v, 'a plain directory';
};

subtest 'var state already a directory: left alone' => sub {
    setup('c');
    my $v = $Exec::Agent::AgentPairing::VAR_STATE;
    my $f = $Exec::Agent::AgentPairing::FLASH_STATE;
    File::Path::make_path($f, $v);
    Exec::Agent::AgentPairing::_ensure_owned_dir($v, $acct);
    ok -d $v && !-l $v, 'still a plain directory (the init script and setup routine move it)';
};

subtest 'another directory is never linked' => sub {
    my $d = setup('d');
    File::Path::make_path($Exec::Agent::AgentPairing::FLASH_STATE);
    Exec::Agent::AgentPairing::_ensure_owned_dir("$d/other", $acct);
    ok -d "$d/other" && !-l "$d/other", 'a plain directory';
};

subtest 'the pending request file before the first start lands on flash' => sub {
    setup('e');
    my $v = $Exec::Agent::AgentPairing::VAR_STATE;
    my $f = $Exec::Agent::AgentPairing::FLASH_STATE;
    File::Path::make_path($f);
    ok Exec::Agent::AgentPairing::write_pending_request(path => "$v/pairing-request",
        code => '123456', code_version => 2, reqid => 'r1', dispatcher => 'd', name => 'n'),
        'written although the state directory did not exist';
    ok -l $v, 'the state directory was made as the link';
    ok -f "$f/pairing-request", 'the file is on flash';
};

done_testing;
