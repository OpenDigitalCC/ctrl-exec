package NoMldsa;
# Loaded with -MNoMldsa into a test agent (or used by a test): this process
# answers "no" when asked whether it can make and check ML-DSA certificates, as
# a host with an OpenSSL older than 3.5 does (T-154).
use strict;
use warnings;
use NoHostPaths ();    # first, also in a child loaded with -MNoMldsa (T-166)
use Exec::CertAlg ();
$Exec::CertAlg::MLDSA_PROBE = sub { 0 };
1;
