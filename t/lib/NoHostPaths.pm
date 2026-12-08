package NoHostPaths;
# Every test loads this first (t/test-guard.t checks that each one does): no
# test reads or writes the host's installed ctrl-exec (T-166).
#
# The installed defaults - the config, CA, registry, state, run and pid paths
# every module and script falls back to when nothing names another place - are
# all built from the package variables of Exec::Paths. This module replaces
# each of them, whatever their names, with a tripwire: building a longer path
# from one still works, but the moment the path is used (opened, tested with
# -e, interpolated into a message, passed to a system call) the use is recorded
# and the process dies. The test then fails at its end, even when the code
# that used the path caught the die. So the guard depends on nothing on the
# host: a default path is caught whether it exists, holds a real fleet's config
# or is absent, as on a developer laptop or a CI runner.
#
# Child processes get the same guard: PERL5OPT and PERL5LIB carry this module
# into every perl the test starts (bin/ctrl-exec-agent, the dispatcher, the
# API), and a child records its use in the same place, so the test fails too.
# A child started with a cleared environment, and a non-Perl child (a shell
# script such as libexec/ctrl-exec-self-upgrade, which takes its root from
# its own arguments), are outside it.
#
# It also sends Exec::Log to /dev/null unless the test chose a destination
# (CTRL_EXEC_LOG), so a test's log lines never reach the host's syslog.
#
# A test gives each component its own paths: a temp ctrl-exec.conf or
# agent.conf (--config, --allowlist, load_config($path)), the options and keys
# that name a directory (registry_dir, ca_dir, cert_dir, trusted_dispatchers_path,
# revoked_serials, cert_staging_path, --pidfile, ...), or a module's own
# variable (local $Exec::DispatcherConfig::CONF_DIR = $dir). A test that
# exercises code which looks in the installed places on purpose (a dispatcher
# command with its default registry, a fresh host) moves them all into a temp
# directory of its own: NoHostPaths::own_root() (or root($dir)), before it
# starts anything; every default then resolves under it (/var/lib/ctrl-exec/agents
# as <root>/var/lib/ctrl-exec/agents), in its children too. A test that checks
# the text of a default (not its file) reads it with NoHostPaths::text($value).
use strict;
use warnings;
use Cwd            qw(abs_path);
use File::Basename qw(dirname);
use File::Path     qw(remove_tree);
use File::Temp     qw(tempdir);

my $HERE = dirname(abs_path(__FILE__));
my $LIB  = abs_path("$HERE/../../lib");

# Loaded after a module that already copied a default, the guard would miss it:
# every module that does loads Exec::Paths first. A test controls its own
# order, so there it is an error. A child whose command line loads an Exec::
# module with -M (before PERL5OPT's -MNoHostPaths: the installers' perl
# one-liners) is guarded for the defaults built after this point only.
die "NoHostPaths must be loaded before Exec::Paths and the modules that use it\n"
    if $INC{'Exec/Paths.pm'} && !defined $ENV{NOHOSTPATHS_DIR};
{ local @INC = ($LIB, @INC); require Exec::Paths; }

{
    no strict 'refs';
    for my $name (sort keys %Exec::Paths::) {
        my $ref = *{"Exec::Paths::$name"}{SCALAR} or next;
        next unless defined $$ref && !ref $$ref && $$ref =~ m{\A/};
        $$ref = NoHostPaths::Path->new($$ref);
    }
}

# Where the uses are recorded: one directory per test, made by the test process
# (the first to load this) and inherited by everything it starts.
my $TOP;
if (!defined $ENV{NOHOSTPATHS_DIR}) {
    $TOP = $$;
    $ENV{NOHOSTPATHS_DIR} = tempdir('nohostpaths-XXXXXX', TMPDIR => 1);
}
$ENV{PERL5LIB} = join ':', $HERE, grep { length && $_ ne $HERE } split /:/, $ENV{PERL5LIB} // '';
$ENV{PERL5OPT} = join ' ', grep { length } $ENV{PERL5OPT} // '', '-MNoHostPaths'
    unless ($ENV{PERL5OPT} // '') =~ /(?:^|\s)-MNoHostPaths\b/;
$ENV{CTRL_EXEC_LOG} //= 'file:/dev/null';

# The test's own root for the installed places (see above), or undef: a use
# of a default is then a use of the same path under it.
my $ROOT = $ENV{NOHOSTPATHS_ROOT};
sub root {
    my ($dir) = @_;
    die "NoHostPaths::root: an absolute directory is needed\n" unless defined $dir && $dir =~ m{\A/.};
    $ENV{NOHOSTPATHS_ROOT} = $ROOT = $dir;
    return $dir;
}

# root() on a new temp directory, removed when the test ends.
sub own_root { return root(tempdir('nohostroot-XXXXXX', TMPDIR => 1, CLEANUP => 1)) }

# The text of a default path, for a test that checks the text itself.
sub text { my ($v) = @_; return ref $v eq 'NoHostPaths::Path' ? $$v : $v }

# What a comparison sees: the path under the root when there is one, else the
# text (comparing is not a use).
sub _cmp { my ($v) = @_; return ref $v eq 'NoHostPaths::Path' && defined $ROOT ? "$ROOT$$v" : text($v) }

# The path a tripwire stands for: under the test's root, or a recorded use.
sub _path {
    my ($path) = @_;
    return "$ROOT$path" if defined $ROOT;
    my ($i, $file, $line) = (0);
    while (my @c = caller $i++) {
        ($file, $line) = @c[1, 2];
        last unless $c[0] =~ /\ANoHostPaths/ || $c[0] eq 'overload';
    }
    my $msg = "NoHostPaths: installed default path $path used by $0 (pid $$) at "
            . ($file // '?') . ' line ' . ($line // '?')
            . "; give the test its own path\n";
    if (open my $fh, '>>', "$ENV{NOHOSTPATHS_DIR}/violations") {
        print {$fh} $msg;
        close $fh;
    }
    die $msg;
}

END {
    if (defined $TOP && $$ == $TOP) {
        my $dir = $ENV{NOHOSTPATHS_DIR};
        my @used;
        if (open my $fh, '<', "$dir/violations") { @used = <$fh>; close $fh }
        remove_tree($dir);
        if (@used) {
            print STDERR "# $_" for @used;
            $? = 255 unless $?;
        }
    }
}

package NoHostPaths::Path;    ## no critic (Modules::ProhibitMultiplePackages)
use overload
    '""'   => sub { NoHostPaths::_path(${ $_[0] }) },
    '.'    => sub {
        my ($self, $other, $swap) = @_;
        $other = NoHostPaths::text($other);
        return NoHostPaths::Path->new($swap ? "$other$$self" : "$$self$other");
    },
    'eq'   => sub { NoHostPaths::_cmp($_[0]) eq NoHostPaths::_cmp($_[1]) },
    'ne'   => sub { NoHostPaths::_cmp($_[0]) ne NoHostPaths::_cmp($_[1]) },
    'bool' => sub { 1 };

sub new { my ($class, $path) = @_; return bless \$path, $class }

1;
