#!/usr/bin/perl
# t/agent-ping-expiry.t
#
# T-166: /ping reports the expiry of the certificate the agent serves, the one
# agent.conf names (cert =), wherever it is. It used to read agent.crt in the
# default directory (/etc/ctrl-exec-agent): an agent whose certificate lives
# elsewhere reported 'unknown', or the expiry of another certificate on the host,
# and the dispatcher recorded that.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use JSON qw(decode_json);

use Exec::CertInfo ();
require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();

# Its own root, so the old code's lookup in the default directory finds
# nothing there whatever the host holds (on this test, a use of a default is
# not the failure under test: the reported expiry is).
NoHostPaths::own_root();

my $rig = AgentRig->new();
$rig->start or BAIL_OUT('rig agent did not start: ' . $rig->log_text);

my $want = Exec::CertInfo::expiry_from_path("$rig->{dir}/agent.crt");
ok $want, "the rig's agent certificate expires $want";

my ($status, $body) = $rig->call('POST', '/ping', '{}');
is $status, 200, 'ping answered';
my $r = eval { decode_json($body) } // {};
is $r->{expiry}, $want, "the expiry is the served certificate's, from agent.conf's cert";

$rig->stop;
done_testing;
