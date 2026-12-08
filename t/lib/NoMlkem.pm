package NoMlkem;
# Loaded with -MNoMlkem into a test agent: this process's OpenSSL answers "no"
# to every ML-KEM group name, as an OpenSSL older than 3.5 does (T-153).
use strict;
use warnings;
use NoHostPaths ();    # first, also in a child loaded with -MNoMlkem (T-166)
use Exec::TLS ();
$Exec::TLS::GROUP_PROBE = sub { $_[0] !~ /MLKEM/i };
1;
