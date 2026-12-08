#!/usr/bin/perl
# t/agent-conf-keys.t  (T-161)
#
# Exec::Agent::Config::AGENT_CONF_KEYS is the list of top-level agent.conf keys
# the agent reads, used to tell an operator "this is a top-level setting, move it
# above the first [section]". It is a list kept by hand beside code that reads
# the keys in many places, so this test fails when it drifts: a key the agent
# code reads, or the shipped example shows, that the list lacks.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use Exec::Agent::Config qw();

my $K = Exec::Agent::Config::AGENT_CONF_KEYS();
my $root = "$Bin/..";

sub slurp { my ($p) = @_; open my $fh, '<', $p or die "$p: $!"; local $/; return <$fh> }

# 1. Every key the example file documents above its [tags] section.
my $ex = slurp("$root/etc/agent.conf.example");
my ($top) = $ex =~ /\A(.*?)^#\s*\[tags\]/ms;
ok defined $top, 'the example file has a [tags] marker';
my %ex;
$ex{$1} = 1 while $top =~ /^#?\s*([a-z][a-z0-9_]*)\s+=\s/mg;
ok keys %ex > 15, 'the example documents the keys (' . scalar(keys %ex) . ')';
my @missing = sort grep { !$K->{$_} } keys %ex;
is_deeply \@missing, [], 'every key in etc/agent.conf.example is in AGENT_CONF_KEYS';

# 2. Every key the agent code reads from its config hash. The names that are not
# agent.conf settings (derived or internal tables) are listed here.
my %not_a_setting = map { $_ => 1 } qw(profiles tags rate_limit disabled
    volume_limit volume_window volume_block probe_limit probe_window probe_block values
    source api_forward_token api_auth_default auth_deny_generic);
my %read;
for my $f ("$root/bin/ctrl-exec-agent", glob("$root/lib/Exec/Agent/*.pm"),
           "$root/lib/Exec/TLS.pm", "$root/lib/Exec/Input.pm") {
    my $src = slurp($f);
    $src =~ s/^\s*#.*$//mg;
    $read{$1} = $f while $src =~ /\$(?:config|cfg)\s*->\s*\{([a-z_]+)\}/g;
}
ok keys %read > 15, 'the agent code reads keys (' . scalar(keys %read) . ')';
@missing = sort grep { !$K->{$_} && !$not_a_setting{$_} } keys %read;
is_deeply \@missing, [], 'every key the agent code reads is in AGENT_CONF_KEYS'
    or diag join "\n", map { "$_ ($read{$_})" } @missing;

# 3. The list has no name nothing reads and nothing documents.
my @stale = sort grep { !$ex{$_} && !$read{$_} && !/^rate_limit_/ } keys %$K;
is_deeply \@stale, [], 'every AGENT_CONF_KEYS entry is documented or read';

done_testing;
