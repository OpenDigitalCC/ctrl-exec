package SidecarCases;

# T-056: the table both the Perl front end and the C executor are held to.
# Each case is one script ("x.sh" in its own directory) with an optional schema
# sidecar and a scripts.conf annotation string, and the answer both must give:
# the effective input and output mode, where each came from, and the warnings
# about the sidecar (one text each; %F is the sidecar's path).
#
#   t/agent-sidecar.t, t/agent-sidecar-pp.t   the Perl side, JSON::XS and JSON::PP
#   t/sidecar-parity.t                        the Perl side against `ctrl-exec-executor resolve`

use strict;
use warnings;

my $FIELDS = '{"input":{"mode":"fields"}}';

# A document of exactly $n bytes carrying the given declarations.
sub _sized {
    my ($n, $head) = @_;
    my $tail = '}';
    my $pad  = $n - length($head) - length(',"pad":""') - length($tail);
    return $head . ',"pad":"' . ('a' x $pad) . '"' . $tail;
}

sub cases {
    my @c;
    my $add = sub { push @c, { @_ } };
    my %d = (in => 'context', out => 'stored', isrc => 'default', osrc => 'default', warn => []);

    $add->(id => 'no sidecar', %d);
    $add->(id => 'input fields', body => $FIELDS, %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'output confidential', body => '{"output":{"mode":"confidential"}}',
           %d, out => 'confidential', osrc => 'sidecar');
    $add->(id => 'both, with the other keys of a real sidecar',
           body => '{"version":"2","description":"x","read_only":false,"arguments":{"type":"object","properties":{"test":{"type":"boolean","default":false}}},'
                 . '"argv":[{"arg":"test","flag":"--test"}],'
                 . '"input":{"mode":"fields","required":["cert","key"],"fields":{"cert":{"description":"PEM"},"key":{"secret":true}}},'
                 . '"output":{"mode":"confidential"}}',
           in => 'fields', out => 'confidential', isrc => 'sidecar', osrc => 'sidecar', warn => []);
    $add->(id => 'input raw:name', body => '{"input":{"mode":"raw:token"}}', %d, in => 'raw:token', isrc => 'sidecar');
    $add->(id => 'input raw', body => '{"input":{"mode":"raw"}}', %d, in => 'raw', isrc => 'sidecar');
    $add->(id => 'input context declared', body => '{"input":{"mode":"context"}}', %d, isrc => 'sidecar');
    $add->(id => 'output stored declared', body => '{"output":{"mode":"stored"}}', %d, osrc => 'sidecar');

    # scripts.conf wins, key by key.
    $add->(id => 'conf input= beats the sidecar', conf => 'input=raw',
           body => '{"input":{"mode":"fields"},"output":{"mode":"confidential"}}',
           in => 'raw', out => 'confidential', isrc => 'scripts.conf', osrc => 'sidecar', warn => []);
    $add->(id => 'conf output=stored beats the sidecar', conf => 'output=stored',
           body => '{"input":{"mode":"fields"},"output":{"mode":"confidential"}}',
           in => 'fields', out => 'stored', isrc => 'sidecar', osrc => 'scripts.conf', warn => []);
    $add->(id => 'conf input=context is explicit', conf => 'input=context', body => $FIELDS,
           %d, isrc => 'scripts.conf');
    $add->(id => 'conf sets both: sidecar not read, even a bad one', conf => 'input=context output=stored',
           body => 'not json', %d, isrc => 'scripts.conf', osrc => 'scripts.conf');
    $add->(id => 'conf output set: a bad output in the sidecar is not reported', conf => 'output=confidential',
           body => '{"output":{"mode":"nonsense"}}',
           %d, out => 'confidential', osrc => 'scripts.conf');
    $add->(id => 'conf input set: a bad input in the sidecar is not reported', conf => 'input=fields',
           body => '{"input":{"mode":"nonsense"},"output":{"mode":"confidential"}}',
           in => 'fields', out => 'confidential', isrc => 'scripts.conf', osrc => 'sidecar', warn => []);
    $add->(id => 'conf input set: a bad output in the sidecar is reported', conf => 'input=fields',
           body => '{"input":{"mode":"context"},"output":{"mode":"nonsense"}}',
           in => 'fields', isrc => 'scripts.conf', out => 'stored', osrc => 'default',
           warn => ["schema sidecar '%F': output ignored: its output mode 'nonsense' is not one of stored, confidential"]);
    $add->(id => 'conf input only: sidecar supplies output', conf => 'input=fields',
           body => '{"output":{"mode":"confidential"}}',
           in => 'fields', out => 'confidential', isrc => 'scripts.conf', osrc => 'sidecar', warn => []);
    $add->(id => 'last of a repeated conf input= wins', conf => 'input=raw input=fields',
           body => '{"input":{"mode":"context"}}', %d, in => 'fields', isrc => 'scripts.conf');

    # A mode that is not usable: that mode alone is ignored.
    $add->(id => 'bad input mode', body => '{"input":{"mode":"nonsense"},"output":{"mode":"confidential"}}',
           %d, out => 'confidential', osrc => 'sidecar',
           warn => ["schema sidecar '%F': input ignored: its input mode 'nonsense' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'bad output mode', body => '{"input":{"mode":"fields"},"output":{"mode":"secret"}}',
           %d, in => 'fields', isrc => 'sidecar',
           warn => ["schema sidecar '%F': output ignored: its output mode 'secret' is not one of stored, confidential"]);
    $add->(id => 'both bad', body => '{"input":{"mode":"x"},"output":{"mode":"y"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'x' is not one of context, raw, raw:<name>, fields",
                    "schema sidecar '%F': output ignored: its output mode 'y' is not one of stored, confidential"]);
    $add->(id => 'input value of the output kind is bad', body => '{"input":{"mode":"confidential"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'confidential' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'output value of the input kind is bad', body => '{"output":{"mode":"fields"}}', %d,
           warn => ["schema sidecar '%F': output ignored: its output mode 'fields' is not one of stored, confidential"]);
    $add->(id => 'raw: name not valid', body => '{"input":{"mode":"raw:bad name"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input=raw:<name> field name is not valid (allowed: A-Z a-z 0-9 _ . -, 1-64 characters)"]);
    $add->(id => 'raw: empty name', body => '{"input":{"mode":"raw:"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input=raw:<name> field name is not valid (allowed: A-Z a-z 0-9 _ . -, 1-64 characters)"]);
    $add->(id => 'raw: 64-character name is valid', body => '{"input":{"mode":"raw:' . ('n' x 64) . '"}}',
           %d, in => 'raw:' . ('n' x 64), isrc => 'sidecar');
    $add->(id => 'raw: 65-character name is not', body => '{"input":{"mode":"raw:' . ('n' x 65) . '"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input=raw:<name> field name is not valid (allowed: A-Z a-z 0-9 _ . -, 1-64 characters)"]);
    $add->(id => 'raw:. is not a name', body => '{"input":{"mode":"raw:.."}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input=raw:<name> field name is not valid (allowed: A-Z a-z 0-9 _ . -, 1-64 characters)"]);
    $add->(id => 'long bad value is cut at 40 characters', body => '{"input":{"mode":"' . ('z' x 90) . '"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode '" . ('z' x 40) . "...' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => '40-character bad value is not cut', body => '{"output":{"mode":"' . ('z' x 40) . '"}}', %d,
           warn => ["schema sidecar '%F': output ignored: its output mode '" . ('z' x 40) . "' is not one of stored, confidential"]);
    $add->(id => 'case and spacing matter', body => '{"input":{"mode":"Fields"},"output":{"mode":"confidential "}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'Fields' is not one of context, raw, raw:<name>, fields",
                    "schema sidecar '%F': output ignored: its output mode 'confidential ' is not one of stored, confidential"]);
    $add->(id => 'empty mode', body => '{"input":{"mode":""}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode '' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'newline in a mode', body => '{"input":{"mode":"fields\n"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'fields?' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'NUL escape in a mode', body => '{"output":{"mode":"stored\u0000"}}', %d,
           warn => ["schema sidecar '%F': output ignored: its output mode 'stored?' is not one of stored, confidential"]);
    $add->(id => 'non-ASCII character (UTF-8) in a mode', body => "{\"input\":{\"mode\":\"fi\xc3\xa9lds\"}}", %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'fi?lds' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'non-ASCII character (escape) in a mode', body => '{"input":{"mode":"fiélds"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'fi?lds' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'surrogate pair in a mode', body => '{"input":{"mode":"a😀b"}}', %d,
           warn => ["schema sidecar '%F': input ignored: its input mode 'a?b' is not one of context, raw, raw:<name>, fields"]);
    $add->(id => 'escaped letters spell a valid mode', body => '{"input":{"mode":"fields"},"output":{"mode":"confidential"}}',
           in => 'fields', out => 'confidential', isrc => 'sidecar', osrc => 'sidecar', warn => []);
    $add->(id => 'escaped key', body => '{"input":{"mode":"fields"}}', %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'slash escape', body => '{"input":{"mode":"fields"},"description":"a\/b"}', %d, in => 'fields', isrc => 'sidecar');

    # The wrong shape.
    $add->(id => 'input is a string', body => '{"input":"fields"}', %d,
           warn => ["schema sidecar '%F': input ignored: input is not an object"]);
    $add->(id => 'output is a string', body => '{"output":"confidential"}', %d,
           warn => ["schema sidecar '%F': output ignored: output is not an object"]);
    $add->(id => 'input is an array', body => '{"input":["fields"]}', %d,
           warn => ["schema sidecar '%F': input ignored: input is not an object"]);
    $add->(id => 'input is null', body => '{"input":null}', %d,
           warn => ["schema sidecar '%F': input ignored: input is not an object"]);
    $add->(id => 'mode is a number', body => '{"input":{"mode":1}}', %d,
           warn => ["schema sidecar '%F': input ignored: input.mode is not a string"]);
    $add->(id => 'mode is null', body => '{"output":{"mode":null}}', %d,
           warn => ["schema sidecar '%F': output ignored: output.mode is not a string"]);
    $add->(id => 'mode is true', body => '{"input":{"mode":true}}', %d,
           warn => ["schema sidecar '%F': input ignored: input.mode is not a string"]);
    $add->(id => 'mode is an object', body => '{"input":{"mode":{"x":1}}}', %d,
           warn => ["schema sidecar '%F': input ignored: input.mode is not a string"]);
    $add->(id => 'mode is an array', body => '{"input":{"mode":["fields"]}}', %d,
           warn => ["schema sidecar '%F': input ignored: input.mode is not a string"]);
    # JSON::XS and JSON::PP hand an integer beyond 64 bits back as a string, so
    # the Perl side cannot tell it from one: the mode is ignored by both sides,
    # the text of the warning differs (loose_warn compares the count only).
    $add->(id => 'mode is an integer beyond 64 bits', body => '{"input":{"mode":12345678901234567890123}}', %d,
           loose_warn => 1, warn => ['x']);
    $add->(id => 'input without a mode is silent', body => '{"input":{"fields":{"cert":{}}},"output":{}}', %d);
    $add->(id => 'empty input object is silent', body => '{"input":{}}', %d);
    $add->(id => 'an input key deeper down does not count',
           body => '{"arguments":{"input":{"mode":"fields"}},"x":[{"output":{"mode":"confidential"}}]}', %d);
    $add->(id => 'a mode key beside input does not count', body => '{"mode":"fields","input":{"fields":{}}}', %d);
    $add->(id => 'unknown keys are left alone', body => '{"input":{"mode":"fields","extra":[1,2,{"a":null}]},"zzz":"y"}',
           %d, in => 'fields', isrc => 'sidecar');

    # Duplicate keys: the last one wins.
    $add->(id => 'duplicate input: last wins (set)', body => '{"input":{},"input":{"mode":"fields"}}',
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'duplicate input: last wins (unset)', body => '{"input":{"mode":"fields"},"input":{}}', %d);
    $add->(id => 'duplicate input: last wins (bad)', body => '{"input":{"mode":"fields"},"input":"x"}', %d,
           warn => ["schema sidecar '%F': input ignored: input is not an object"]);
    $add->(id => 'duplicate mode: last wins', body => '{"input":{"mode":"context","mode":"raw"}}',
           %d, in => 'raw', isrc => 'sidecar');
    $add->(id => 'duplicate mode: last wins (not a string)', body => '{"input":{"mode":"raw","mode":3}}', %d,
           warn => ["schema sidecar '%F': input ignored: input.mode is not a string"]);

    # The file is not used.
    $add->(id => 'invalid JSON', body => '{ "input": {"mode": "fields" ', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'empty file', body => '', %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'only whitespace', body => " \n\t ", %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'array, not an object', body => '[1,2,3]', %d, warn => ["schema sidecar '%F' ignored: it is not a JSON object"]);
    $add->(id => 'string, not an object', body => '"fields"', %d, warn => ["schema sidecar '%F' ignored: it is not a JSON object"]);
    $add->(id => 'number, not an object', body => '5', %d, warn => ["schema sidecar '%F' ignored: it is not a JSON object"]);
    $add->(id => 'null, not an object', body => 'null', %d, warn => ["schema sidecar '%F' ignored: it is not a JSON object"]);
    $add->(id => 'trailing comma', body => '{"input":{"mode":"fields"},}', %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'trailing garbage', body => '{"input":{"mode":"fields"}} x', %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'two documents', body => '{} {}', %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'a comment', body => "{\"input\":{\"mode\":\"fields\"} /* x */}", %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'single quotes', body => "{'input':{'mode':'fields'}}", %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'byte order mark', body => "\xef\xbb\xbf" . $FIELDS, %d, warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'bad value elsewhere voids the file', body => '{"input":{"mode":"fields"},"x":01}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'NaN elsewhere voids the file', body => '{"input":{"mode":"fields"},"x":NaN}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'bad escape elsewhere voids the file', body => '{"input":{"mode":"fields"},"x":"\q"}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'raw control character in a string', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"a\tb\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'lone high surrogate', body => '{"input":{"mode":"fields"},"x":"\ud800"}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'lone low surrogate', body => '{"input":{"mode":"fields"},"x":"\udc00"}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'high surrogate and a non-surrogate', body => '{"input":{"mode":"fields"},"x":"\ud800A"}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'short \\u escape', body => '{"input":{"mode":"fields"},"x":"\u00"}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'invalid UTF-8 byte', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xff\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'overlong UTF-8', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xc0\x80\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'UTF-8 encoded surrogate', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xed\xa0\x80\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'UTF-8 above U+10FFFF', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xf4\x90\x80\x80\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'truncated UTF-8', body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xe2\x82\"}", %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'valid UTF-8 elsewhere is fine',
           body => "{\"input\":{\"mode\":\"fields\"},\"x\":\"\xe2\x82\xac \xf0\x9f\x98\x80 \xc3\xa9\"}",
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'numbers of every form elsewhere',
           body => '{"input":{"mode":"fields"},"n":[0,-0,1,-1,1.5,-1.5e10,2E-3,1e+2,123456789012345678901234567890]}',
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'literals elsewhere', body => '{"input":{"mode":"fields"},"n":[true,false,null]}',
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'whitespace everywhere', body => " \n{ \"input\" :\t{ \"mode\" : \"fields\" }\r\n , \"x\" : [ 1 , 2 ] } \n",
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'nesting at the limit (512)', body => '{"input":{"mode":"fields"},"x":' . ('[' x 511) . (']' x 511) . '}',
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'nesting over the limit (513)', body => '{"input":{"mode":"fields"},"x":' . ('[' x 512) . (']' x 512) . '}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);
    $add->(id => 'nesting of objects over the limit', body => '{"input":{"mode":"fields"},"x":' . ('{"a":' x 512) . '1' . ('}' x 512) . '}', %d,
           warn => ["schema sidecar '%F' ignored: it is not valid JSON"]);

    # The size limit.
    $add->(id => 'exactly 64 KiB is read', body => sub { _sized(65536, '{"input":{"mode":"fields"}') },
           %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'one byte over 64 KiB is ignored', body => sub { _sized(65537, '{"input":{"mode":"fields"}') }, %d,
           warn => ["schema sidecar '%F' ignored: it is larger than 65536 bytes"]);
    $add->(id => 'far over 64 KiB is ignored', body => sub { _sized(300000, '{"input":{"mode":"fields"}') }, %d,
           warn => ["schema sidecar '%F' ignored: it is larger than 65536 bytes"]);

    # The ownership rule, and links.
    $add->(id => 'group-writable sidecar', body => $FIELDS, mode => 0664, %d,
           warn => ["schema sidecar '%F' ignored: '%F' is group-writable"]);
    $add->(id => 'world-writable sidecar', body => $FIELDS, mode => 0646, %d,
           warn => ["schema sidecar '%F' ignored: '%F' is world-writable"]);
    $add->(id => 'read-only sidecar is fine', body => $FIELDS, mode => 0444, %d, in => 'fields', isrc => 'sidecar');
    $add->(id => 'sidecar not owned by root', body => $FIELDS, trust => 'root', %d,
           warn => ["schema sidecar '%F' ignored: '%F' is owned by uid %U, not root"]);
    $add->(id => 'sidecar is a symbolic link', body => $FIELDS, link => 'real.json', %d,
           warn => ["schema sidecar '%F' ignored: it is a symbolic link"]);
    $add->(id => 'sidecar is a dangling symbolic link', link => 'nowhere.json', %d,
           warn => ["schema sidecar '%F' ignored: it is a symbolic link"]);
    $add->(id => 'sidecar is a symbolic link out of the directory', body => $FIELDS, link => '../outside.json', %d,
           warn => ["schema sidecar '%F' ignored: it is a symbolic link"]);
    $add->(id => 'sidecar is a directory', mkdir => 1, %d,
           warn => ["schema sidecar '%F' ignored: '%F' is not a regular file"]);
    $add->(id => 'sidecar is a fifo', fifo => 1, %d,
           warn => ["schema sidecar '%F' ignored: '%F' is not a regular file"]);
    $add->(id => 'the directory is group-writable', body => $FIELDS, dirmode => 0775, %d,
           warn => ["schema sidecar '%F' ignored: '%D' is group-writable"]);
    $add->(id => 'the directory is world-writable', body => $FIELDS, dirmode => 0777, %d,
           warn => ["schema sidecar '%F' ignored: '%D' is world-writable"]);
    $add->(id => 'sidecar of another script is not used', body => $FIELDS, name => 'other.sh.schema.json', %d);
    $add->(id => 'a sidecar without the .sh suffix is not used', body => $FIELDS, name => 'x.schema.json', %d);

    return @c;
}

use POSIX qw(mkfifo);
use NoHostPaths ();
use Exec::Agent::Config qw();

sub _write {
    my ($p, $c, $m) = @_;
    open my $f, '>', $p or die "$p: $!";
    binmode $f;
    print $f $c;
    close $f;
    chmod $m, $p if defined $m;
}

# Lay one case out under $base/c$n: returns { dir, script, file, conf, seam }.
sub build {
    my ($case, $base, $n) = @_;
    my $dir = "$base/c$n";
    mkdir $dir or die "$dir: $!";
    chmod 0755, $dir;
    my $script = "$dir/x.sh";
    _write($script, "#!/bin/sh\nexit 0\n", 0755);
    my $target = "$dir/" . ($case->{name} // 'x.sh.schema.json');
    my $body   = ref $case->{body} eq 'CODE' ? $case->{body}->() : $case->{body};
    if ($case->{mkdir})             { mkdir $target or die; chmod 0755, $target }
    elsif ($case->{fifo})           { mkfifo($target, 0644) or die "mkfifo: $!" }
    elsif (defined $case->{link})   {
        symlink($case->{link}, $target) or die "symlink: $!";
        if ($case->{link} eq 'real.json')       { _write("$dir/real.json", $body, 0644) }
        elsif ($case->{link} eq '../outside.json') { _write("$base/outside.json", $body, 0644) }
    }
    elsif (defined $body)           { _write($target, $body, $case->{mode} // 0644) }
    chmod $case->{dirmode}, $dir if defined $case->{dirmode};

    my $conf = "$dir/scripts.conf";
    _write($conf, "s = $script " . ($case->{conf} // '') . "\n", 0644);
    return { dir => $dir, script => $script, file => "$script.schema.json", conf => $conf };
}

# The warning texts a case expects, with %F, %D and %U filled in.
sub expected_warnings {
    my ($case, $b) = @_;
    return [ map { my $w = $_; $w =~ s/%F/$b->{file}/g; $w =~ s/%D/$b->{dir}/g; $w =~ s/%U/$>/g; $w } @{ $case->{warn} } ];
}

# A case that cannot be laid out by this user.
sub skip_reason {
    my ($case) = @_;
    return 'cannot make a file owned by someone else as root' if $case->{trust} && $> == 0;
    return;
}

# The trust the case needs, as the seam both sides read: the test user is
# trusted like root and the ancestors of $base are not checked, or (trust =>
# 'root') root alone is trusted and only the script's directory is exempt.
sub seam {
    my ($case, $base, $b) = @_;
    return ($case->{trust} // '') eq 'root'
        ? { uid => undef, top => $b->{script} }
        : { uid => $>,    top => $base };
}

# What the Perl front end decides for the case.
sub perl_result {
    my ($case, $base, $b) = @_;
    my $seam = seam($case, $base, $b);
    local @Exec::Agent::Config::TRUSTED_OWNERS = defined $seam->{uid} ? (0, $seam->{uid}) : (0);
    local $Exec::Agent::Config::TRUSTED_TOP    = $seam->{top};
    my @w;
    local $SIG{__WARN__} = sub { push @w, @_ };
    my ($al) = Exec::Agent::Config::load_allowlist_full($b->{conf});
    my $e = $al->{s} or return undef;
    return { in => $e->{input}, out => $e->{output}, isrc => $e->{input_source}, osrc => $e->{output_source},
             warn => [ @{ $e->{sidecar_warnings} // [] } ] };
}


# What the case expects, in the shape perl_result returns.
sub expected {
    my ($case, $b) = @_;
    return { in => $case->{in}, out => $case->{out}, isrc => $case->{isrc}, osrc => $case->{osrc},
             warn => expected_warnings($case, $b) };
}

# A result as it is compared: loose_warn cases compare how many warnings, not their text.
sub comparable {
    my ($case, $r) = @_;
    return $r unless $r && $case->{loose_warn};
    return { %$r, warn => scalar @{ $r->{warn} } };
}

1;
