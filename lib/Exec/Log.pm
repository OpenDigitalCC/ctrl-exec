package Exec::Log;

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use Sys::Syslog qw(openlog syslog closelog);

# Define priority/facility constants numerically to avoid import issues
use constant { _LOG_INFO => 6, _LOG_WARNING => 4, _LOG_ERR => 3, _LOG_DAEMON => 24 };
use Carp qw(croak);


my $ident = 'ctrl-exec';
my $opened = 0;
my $dest   = 'syslog';    # syslog | stderr | file
my $file;                  # the path, when $dest is file

# Call once at startup: init('ctrl-exec-agent') or init('ctrl-exec-dispatcher')
#
# Where the lines go is syslog unless CTRL_EXEC_LOG says otherwise (a container
# has no syslog daemon; T-118): "stderr" (docker logs carries it) or
# "file:/absolute/path" (appended, one line per entry). Anything else is
# reported once on stderr and syslog is used.
sub init ($program_name) {
    croak "program name required" unless $program_name;
    $ident = $program_name;
    ($dest, $file) = ('syslog', undef);
    my $want = $ENV{CTRL_EXEC_LOG};
    if (defined $want && length $want && $want ne 'syslog') {
        if ($want eq 'stderr') { $dest = 'stderr' }
        elsif ($want =~ m{^file:(/.+)$}) { ($dest, $file) = ('file', $1) }
        else {
            warn "$ident: CTRL_EXEC_LOG '$want' is not syslog, stderr or"
               . " file:/absolute/path - using syslog\n";
        }
    }
    if ($dest eq 'syslog') {
        openlog($ident, 'pid,ndelay', _LOG_DAEMON);
    }
    $opened = 1;
}

# Write a structured syslog line from a hashref of key=value pairs
# log_action(INFO, { ACTION => 'run', SCRIPT => 'backup', EXIT => 0, ... })
sub log_action ($level, $fields) {

    croak "log_action: fields must be a hashref" unless ref $fields eq 'HASH';
    croak "log_action: ACTION field required"    unless exists $fields->{ACTION};

    my $priority = _level($level);

    # Build deterministic key order: ACTION first, then alphabetical
    my $msg = join ' ',
        _kv('ACTION', delete $fields->{ACTION}),
        map { _kv($_, $fields->{$_}) }
        sort keys %$fields;

    if ($opened && $dest eq 'syslog') {
        syslog($priority, '%s', $msg);
    }
    elsif ($opened) {
        _write_line($level, $msg);
    }
    else {
        # Fallback: write to stderr if syslog not initialised
        warn "$ident: $msg\n";
    }
}

# One line to stderr or the log file: time, ident[pid], level, then the message
# as syslog would carry it. A file that cannot be written falls back to stderr.
sub _write_line ($level, $msg) {
    my @t = gmtime;
    my $line = sprintf '%04d-%02d-%02dT%02d:%02d:%02dZ %s[%d]: %s %s' . "\n",
        $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0], $ident, $$, uc($level // 'INFO'), $msg;
    if ($dest eq 'file') {
        if (open my $fh, '>>', $file) {
            print {$fh} $line;
            close $fh;
            return;
        }
        $line = "$ident: cannot write log file $file: $!\n" . $line;
    }
    print STDERR $line;
}

sub _kv ($k, $v) {
    $v //= '';
    # Quote values containing spaces
    $v = qq{"$v"} if $v =~ /\s/;
    return "$k=$v";
}

sub _level ($level = undef) {
    my %levels = (
        INFO    => _LOG_INFO,
        WARNING => _LOG_WARNING,
        ERR     => _LOG_ERR,
    );
    return $levels{uc($level // 'INFO')} // _LOG_INFO;
}

1;
