use strict;
use warnings;
use File::Spec ();
use File::Temp qw(tempdir);
use Module::Load ();

die "module_load_version\n" unless $Module::Load::VERSION eq '0.40';
die "module_load_origin\n"
    unless $INC{'Module/Load.pm'} eq '/usr/local/share/perl/5.40.1/Module/Load.pm';

# CVE-2026-151128: untrusted package names must be rejected before string eval.
for my $call (\&Module::Load::load_remote, \&Module::Load::autoload_remote) {
    $main::INJECTED = 0;
    eval { $call->('main;$main::INJECTED=1;#', 'strict') };
    die "module_load_remote_injection\n"
        unless $@ =~ /\AModule::Load: invalid package name/ && !$main::INJECTED;
}

# CVE-2026-151129: repeated separators must not turn a module name into an
# absolute path outside @INC. The synthetic file is confined to this build.
my $directory = tempdir('pamolive_perl_XXXXXXXX', DIR => '/tmp', CLEANUP => 1);
my $file = File::Spec->catfile($directory, 'Escaped.pm');
open my $out, '>', $file or die "module_load_fixture: $!\n";
print {$out} '$main::ESCAPED = 1; 1;' or die "module_load_fixture_write: $!\n";
close $out or die "module_load_fixture_close: $!\n";
(my $name = $directory) =~ s{/}{::}g;
$name = '::' . $name . '::Escaped';
$main::ESCAPED = 0;
eval { Module::Load::load($name) };
die "module_load_inc_escape\n" unless $@ =~ /Can't locate / && !$main::ESCAPED;

print "module_load_0_40_oracles_passed\n";
