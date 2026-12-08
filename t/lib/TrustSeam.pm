package TrustSeam;

# Test seam for a child agent (loaded with -MTrustSeam by t/lib/AgentRig.pm): the
# ownership rule trusts CE_TEST_TRUSTED_UID like root and does not check the
# ancestors of CE_TEST_TRUSTED_TOP, as the executor's test build does with the
# same two variables (an unprivileged test cannot make a root-owned directory).
# Does nothing when they are not set.
use strict;
use warnings;
use NoHostPaths ();    # first, also in a child loaded with -MTrustSeam (T-166)
use Exec::Agent::Config ();

if (defined $ENV{CE_TEST_TRUSTED_UID} && $ENV{CE_TEST_TRUSTED_UID} =~ /\A\d+\z/) {
    @Exec::Agent::Config::TRUSTED_OWNERS = (0, $ENV{CE_TEST_TRUSTED_UID} + 0);
    $Exec::Agent::Config::TRUSTED_TOP    = $ENV{CE_TEST_TRUSTED_TOP};
}

1;
