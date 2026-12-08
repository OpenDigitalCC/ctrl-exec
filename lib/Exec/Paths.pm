package Exec::Paths;

# Where an installed ctrl-exec keeps its files: the directories every module and
# script falls back to when its config, options or arguments name no other
# place. Each default path in lib/ and bin/ is built from one of these, so they
# are all in one place: the test suite's guard (t/lib/NoHostPaths.pm) finds them
# here and fails any test that uses one, on any machine, whether or not
# ctrl-exec is installed there. Nothing here reads or writes a file.

use strict;
use warnings;

our $DISPATCHER_CONF_DIR   = '/etc/ctrl-exec-dispatcher';    # ctrl-exec.conf, the CA
our $DISPATCHER_LEGACY_DIR = '/etc/ctrl-exec';               # the same before 0.13
our $DISPATCHER_STATE_DIR  = '/var/lib/ctrl-exec';           # registry, runs, locks
our $AGENT_CONF_DIR        = '/etc/ctrl-exec-agent';         # agent.conf, certificates
our $AGENT_STATE_DIR       = '/var/lib/ctrl-exec-agent';     # trusted map, staged cert
our $AGENT_PIDFILE         = '/var/run/ctrl-exec-agent.pid';

1;
