#!/usr/bin/env python3

"""
Sets up a GitHub Actions machine for a Botan build

(C) 2015,2017 Simon Warta
(C) 2016,2017,2018,2020,2026 Jack Lloyd
(C) 2022,2025 René Meusel, Rohde & Schwarz Cybersecurity
(C) 2023 René Fischer, Rohde & Schwarz Cybersecurity

Botan is released under the Simplified BSD License (see license.txt)

This runs in two phases. 'tools' installs the toolchain and reports where the
compiler cache is located. 'deps' installs whatever needs to be built from
source, or needs the Visual Studio environment, and runs once the compiler
cache has been restored.

Use --dry-run to see what would happen for some job without changing anything.
Combine with --os and --cpu to look at the setup of another kind of machine.
"""

import argparse
import glob
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

SCRIPT_LOCATION = os.path.dirname(os.path.realpath(__file__))
ROOT_DIR = os.path.realpath(os.path.join(SCRIPT_LOCATION, '..', '..', '..'))

WINDOWS_BOOST_VERSION = '1.79.0'

class Machine:
    """
    Everything which modifies the machine goes through here, so that a dry
    run is able to just print it
    """

    def __init__(self, dry_run):
        self.dry_run = dry_run

    def _log(self, what):
        print('%s%s' % ('[dry run] ' if self.dry_run else '', what), flush=True)

    def run(self, cmd, cwd=None, stdin=None):
        self._log('$ %s%s' % (shlex.join(cmd), ' (in %s)' % (cwd) if cwd else ''))
        if not self.dry_run:
            subprocess.run(self._resolve(cmd), cwd=cwd, input=stdin, text=True, check=True)

    def output_of(self, cmd):
        self._log('$ %s' % (shlex.join(cmd)))
        if self.dry_run:
            return '<output of %s>' % (shlex.join(cmd))
        return subprocess.run(self._resolve(cmd), stdout=subprocess.PIPE, text=True, check=True).stdout.strip()

    @staticmethod
    def _resolve(cmd):
        # On Windows subprocess by itself only finds programs that are an .exe
        exe = shutil.which(cmd[0])
        if exe is None:
            raise Exception("Could not find program '%s'" % (cmd[0]))
        return [exe] + cmd[1:]

    def run_ci_script(self, script, *args):
        self.run([sys.executable, os.path.join(SCRIPT_LOCATION, script)] + list(args))

    def repo_config(self, key):
        # These are set by the read-repo-config action
        return os.environ.get(key, '<%s>' % (key)) if self.dry_run else os.environ[key]

    def append_to_file(self, path, line):
        self._log('Appending to %s: %s' % (path, line))
        if not self.dry_run:
            with open(path, 'a', encoding='utf8', newline='\n') as f:
                f.write(line + '\n')

    def set_env(self, key, value):
        """Set an environment variable for all later steps of this job"""
        self._append_to_command_file('GITHUB_ENV', '%s=%s' % (key, value))

    def add_to_path(self, path):
        """Prepend to PATH for all later steps of this job"""
        self._append_to_command_file('GITHUB_PATH', path)

    def _append_to_command_file(self, command_file, line):
        self._log('%s: %s' % (command_file, line))
        if not self.dry_run:
            with open(os.environ[command_file], 'a', encoding='utf8', newline='\n') as f:
                f.write(line + '\n')

def git_clone(machine, url, rev, target_dir):
    machine.run(['git', 'clone', '--depth', '1', url, '--revision', rev, target_dir])

def setup_softhsm(machine):
    machine.run(['sudo', 'chgrp', '-R', str(os.getgid()), '/var/lib/softhsm/', '/etc/softhsm'])
    machine.run(['sudo', 'chmod', 'g+w', '/var/lib/softhsm/tokens'])
    machine.run(['softhsm2-util', '--init-token', '--free', '--label', 'test', '--pin', '123456', '--so-pin', '12345678'])
    machine.set_env('PKCS11_LIB', '/usr/lib/softhsm/libsofthsm2.so')

def install_linux_tools(machine, args):
    target = args.target

    machine.run(['sudo', 'rm', '-f', '/var/lib/man-db/auto-update'])

    # Keep package installs from starting services. Starting the tpm2-abrmd
    # service times out after 90 seconds, and CI runs its own instance anyway
    machine.run(['sudo', 'tee', '/usr/sbin/policy-rc.d'], stdin='#!/bin/sh\nexit 101\n')
    machine.run(['sudo', 'chmod', '+x', '/usr/sbin/policy-rc.d'])

    machine.run_ci_script('apt_get.py', 'update')
    machine.run_ci_script('apt_get.py', 'install', target, args.compiler)

    if target == 'sde':
        machine.run_ci_script('download_ci_dep.py', 'intel_sde', '--extract', 'tar -xf {file}')
        machine.add_to_path(os.path.abspath(machine.repo_config('INTEL_SDE_VERSION')))
        machine.set_env('CXX', 'g++-14')

    elif target in ['cross-android-arm32', 'cross-android-arm64', 'cross-android-arm64-amalgamation']:
        machine.run_ci_script('download_ci_dep.py', '--max-download-mb=800', 'android_ndk', '--extract', 'unzip -qq {file}')

    elif target == 'cross-arm32-baremetal':
        for main_file in ['src/tests/main.cpp', 'src/cli/main.cpp']:
            machine.append_to_file(os.path.join(ROOT_DIR, main_file), 'extern "C" void __sync_synchronize() {}')

    elif target == 'limbo':
        machine.run_ci_script('download_ci_dep.py', 'limbo', os.path.join(ROOT_DIR, 'limbo.json'))

    elif target == 'lint':
        machine.run(['pip', 'install', 'ruff~=0.16.0'])

    elif target == 'typos':
        machine.run(['cargo', 'install', 'typos-cli@1.48.0'])

    elif target == 'coverage':
        machine.run_ci_script('download_ci_dep.py', 'coveralls', '--extract', 'tar -xz -C /usr/local/bin -f {file}')

    elif target == 'wycheproof':
        git_clone(machine, machine.repo_config('WYCHEPROOF_GIT_URL'), machine.repo_config('WYCHEPROOF_GIT_REV'), 'wycheproof-git')
        machine.set_env('WYCHEPROOF_DIR', os.path.abspath('wycheproof-git'))

    elif target == 'acvp':
        git_clone(machine, machine.repo_config('ACVP_SERVER_GIT_URL'), machine.repo_config('ACVP_GIT_REV'), 'acvp-server-git')
        machine.set_env('ACVP_TESTDATA_DIR', os.path.abspath('acvp-server-git/gen-val/json-files'))

    elif target == 'plzn':
        # The plzn checkout was fetched by the workflow; build its test runner.
        # The shim in src/plzn_shim is built by the Botan build itself
        workspace = os.environ.get('GITHUB_WORKSPACE', os.getcwd())
        machine.run(['cargo', 'build', '--locked', '--release',
                     '--manifest-path', os.path.join(workspace, 'plzn', 'Cargo.toml')])

    if target in ['coverage', 'sanitizer']:
        machine.set_env('BOTAN_TPM2_ENABLED', 'test')

    if target in ['coverage', 'sanitizer', 'pkcs11']:
        setup_softhsm(machine)

def homebrew_has_binary_packages(args):
    # TODO(Botan4) remove this. On x86-64 Homebrew builds everything from source
    return args.cpu != 'x86_64'

def install_macos_tools(machine, args):
    if homebrew_has_binary_packages(args):
        os.environ['HOMEBREW_NO_AUTO_UPDATE'] = '1'
        os.environ['HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK'] = '1'
        machine.run(['brew', 'install', 'ccache'])

        if args.target in ['shared', 'amalgamation']:
            machine.run(['brew', 'install', 'boost'])

            # On Apple Silicon we need to specify the include directory
            # so that the build can find the boost headers.
            boost_prefix = machine.output_of(['brew', '--prefix', 'boost'])
            machine.set_env('BOOST_INCLUDEDIR', '%s/include' % (boost_prefix))
        elif args.target == 'emscripten':
            machine.run(['brew', 'install', 'emscripten'])

    for xcode in ['16.1', '15.2']:
        xcode_dir = '/Applications/Xcode_%s.app/Contents/Developer' % (xcode)
        if os.path.isdir(xcode_dir):
            machine.run(['sudo', 'xcrun', 'xcode-select', '--switch', xcode_dir])
            break

def report_ccache_location(machine, args):
    if machine.dry_run:
        have_ccache = args.os == 'linux' or homebrew_has_binary_packages(args)
    else:
        have_ccache = shutil.which('ccache') is not None

    if have_ccache:
        machine.set_env('COMPILER_CACHE_LOCATION', machine.output_of(['ccache', '--get-config', 'cache_dir']))

    machine.set_env('BOTAN_CLANG_TIDY_CACHE', os.path.join(os.path.expanduser('~'), 'botan_clang_tidy.db'))

def report_sccache_location(machine):
    stats = machine.output_of(['sccache', '--stats-format', 'json', '--show-stats'])
    if machine.dry_run:
        machine.set_env('COMPILER_CACHE_LOCATION', stats)
        return

    cache_location = json.loads(stats)['cache_location']
    if match := re.search('Local disk: "(.*)"', cache_location):
        machine.set_env('COMPILER_CACHE_LOCATION', match.group(1))
    else:
        print("Could not understand the sccache cache location '%s'" % (cache_location))

def visual_studio_arch(arch):
    # The 3rd-party action (egor-tensin/vs-shell) must be used with 'amd64' to
    # request a 64-bit build environment.
    vs_arch = {
        'x86_64': 'amd64',
        'x64': 'amd64',
        'amd64': 'amd64',
        'x86': 'x86',
        'arm64': 'arm64',
    }

    if arch not in vs_arch:
        raise Exception("Windows setup needs a valid arch (one of %s) but got '%s'" % (', '.join(vs_arch), arch))
    return vs_arch[arch]

def install_windows_tools(machine, args):
    machine.set_env('VSENV_ARCH', visual_studio_arch(args.arch))

    sccache_dir = os.path.join(os.environ.get('RUNNER_TEMP') or tempfile.gettempdir(), 'sccache')
    if not machine.dry_run:
        os.makedirs(sccache_dir, exist_ok=True)

    machine.run_ci_script('download_ci_dep.py', 'sccache_windows',
                          '--extract', 'tar -xzf {file} --strip-components=1 -C "%s"' % (sccache_dir))

    machine.add_to_path(sccache_dir)

    # Remove standalone LLVM (and clang-cl) from PATH - we want to use the one shipped with VS.
    # https://github.com/actions/runner-images/issues/10001#issuecomment-2150541007
    path = [sccache_dir] + [elem for elem in os.environ['PATH'].split(os.pathsep)
                            if elem.lower() != 'c:\\program files\\llvm\\bin']
    os.environ['PATH'] = os.pathsep.join(path)
    machine.set_env('PATH', os.environ['PATH'])

    report_sccache_location(machine)

def extracted_dir(machine, pattern):
    if machine.dry_run:
        return os.path.abspath(pattern)

    matches = glob.glob(pattern)
    if len(matches) != 1:
        raise Exception("Expected exactly one match for %s but got %s" % (pattern, matches))
    return os.path.abspath(matches[0])

def build_and_install_jitterentropy(machine):
    machine.run_ci_script('download_ci_dep.py', 'jitterentropy', '--extract', 'tar -xz -f {file}')
    src_dir = extracted_dir(machine, 'jitterentropy-library-*')
    build_dir = os.path.join(src_dir, 'build')

    # The -DCMAKE_POLICY_VERSION_MINIMUM=3.5 directive is a workaround because
    # recent versions of CMake refused to configure this project as it still
    # claims compatibility with 2.x releases of CMake which have now fallen out
    # of support.
    #
    #   See also: https://github.com/smuellerDD/jitterentropy-library/issues/147
    machine.run(['cmake', '-B', build_dir, '-S', src_dir, '-DCMAKE_BUILD_TYPE=Release',
                 '-DCMAKE_C_COMPILER_LAUNCHER=ccache', '-DCMAKE_POLICY_VERSION_MINIMUM=3.5'])
    machine.run(['cmake', '--build', build_dir])
    machine.run(['sudo', 'cmake', '--install', build_dir])
    machine.run(['rm', '-rf', src_dir])

def build_and_install_esdm(machine):
    # (build dependencies are installed via gha_linux_packages.py)
    machine.run_ci_script('download_ci_dep.py', 'esdm', '--extract', 'tar -xz -f {file}')
    src_dir = extracted_dir(machine, 'esdm-*')

    machine.run(['meson', 'setup', 'build', '-Dselinux=disabled', '-Dais2031=false', '-Dlinux-devfiles=disabled',
                 '-Des_jent=disabled', '--prefix=/usr', '--libdir=lib'], cwd=src_dir)
    machine.run(['meson', 'compile', '-C', 'build'], cwd=src_dir)
    machine.run(['sudo', 'meson', 'install', '-C', 'build'], cwd=src_dir)
    machine.set_env('BOTAN_BUILD_WITH_ESDM', '1')

def install_windows_boost(machine):
    deps_dir = os.path.abspath('dependencies')
    machine.run(['nuget', 'install', '-NonInteractive', '-OutputDirectory', deps_dir,
                 '-Version', WINDOWS_BOOST_VERSION, 'boost'])
    machine.set_env('BOOST_INCLUDEDIR', os.path.join(deps_dir, 'boost.%s' % (WINDOWS_BOOST_VERSION),
                                                     'lib', 'native', 'include'))

def setup_tools(machine, args):
    if args.os == 'windows':
        install_windows_tools(machine, args)
    else:
        if args.os == 'linux':
            install_linux_tools(machine, args)
        else:
            install_macos_tools(machine, args)
        report_ccache_location(machine, args)

def setup_deps(machine, args):
    if args.os == 'linux' and args.target in ['coverage', 'clang-tidy', 'optional-rngs']:
        build_and_install_jitterentropy(machine)
        build_and_install_esdm(machine)
    elif args.os == 'windows' and args.target in ['amalgamation']:
        install_windows_boost(machine)

def default_os():
    host_os = platform.system().lower()
    return 'macos' if host_os == 'darwin' else host_os

def main():
    parser = argparse.ArgumentParser(description='Set up a GitHub Actions machine for a Botan build')
    parser.add_argument('phase', choices=['tools', 'deps'])
    parser.add_argument('target', help='CI target name')
    parser.add_argument('--compiler', default='unknown', help='CI compiler name')
    parser.add_argument('--arch', default='unset', help='Target architecture (required on Windows)')
    parser.add_argument('--dry-run', action='store_true', help='Just print what would be done')
    parser.add_argument('--os', choices=['linux', 'macos', 'windows'], default=default_os(),
                        help='Only for --dry-run: pretend to run on this OS (default %(default)s)')
    parser.add_argument('--cpu', default=platform.machine(),
                        help='Only for --dry-run: pretend to run on this CPU (default %(default)s)')
    args = parser.parse_args()

    if not args.dry_run:
        if args.os != default_os() or args.cpu != platform.machine():
            parser.error('--os and --cpu can only be used with --dry-run')

        if os.environ.get('GITHUB_ACTIONS') != 'true':
            print('This script should only run in a Github Actions environment', file=sys.stderr)
            return 1

        if not os.environ.get('REPO_CONFIG_LOADED'):
            print('Repository configuration not loaded', file=sys.stderr)
            return 1

    machine = Machine(args.dry_run)

    if args.phase == 'tools':
        setup_tools(machine, args)
    else:
        setup_deps(machine, args)

    return 0

if __name__ == '__main__':
    sys.exit(main())
