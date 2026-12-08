#!/usr/bin/perl
# t/agent-sidecar-pp.t  (T-056)
#
# The OpenWrt agent has JSON::PP only (openwrt/JSON.pm), a host with JSON::XS
# uses that: the sidecar table must come out the same with either. This runs
# t/agent-sidecar.t with the JSON backend forced to JSON::PP.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);

BEGIN { $ENV{PERL_JSON_BACKEND} = 'JSON::PP' }
plan skip_all => 'no JSON::PP' unless eval { require JSON::PP; 1 };

use JSON ();
is(JSON->backend, 'JSON::Backend::PP', 'the backend is JSON::PP') or BAIL_OUT('backend not forced');
do "$Bin/agent-sidecar.t";
die $@ if $@;
