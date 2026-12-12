#!/usr/bin/env python3

"""
(C) 2024 Amos Treiber, Rohde & Schwarz Cybersecurity
(C) 2026 Jack Lloyd

Botan is released under the Simplified BSD License (see license.txt)

Sets up a TPM2 simulator that is running behind a user-space TPM2 resource
manager. Applications can discover the resource manager via D-Bus and use
the resource manager's TCTI (aka. tabrmd).

The simulator is populated with persistent keys for testing.

If you need the simulated TPM 2.0 setup in your development environment, you
can run this script manually. If something goes wrong, you can re-initialize
the TPM 2.0 simulator by running:

  kill $(pgrep swtpm); kill $(pgrep tpm2-abrmd); python3 src/scripts/ci/start_tpm2_simulator.py
"""

import os
import shutil
import subprocess
import sys
import time

DBUS_NAME = 'net.randombit.botan.tabrmd'
TCTI_NAME = 'tabrmd'
TCTI_CONF = 'bus_name=%s,bus_type=session' % (DBUS_NAME)
TEST_PWD = 'password'
PERSISTENT_RSA_KEY_HANDLE = '0x81000008'
PERSISTENT_ECC_KEY_HANDLE = '0x81000010'

def run(*cmd):
    subprocess.run(cmd, check=True)

def tpm2(command, *args):
    run('tpm2_%s' % (command), '--tcti=%s:%s' % (TCTI_NAME, TCTI_CONF), *args)

def start_dbus():
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'dbus'], check=False).returncode != 0:
        print("DBus is not running. Starting it...", flush=True)
        run('sudo', 'systemctl', 'start', 'dbus')

def start_simulator(state_dir):
    print("Setting up TPM...", flush=True)
    run('swtpm_setup', '--create-config-files', 'overwrite')

    # "Endorsement Key"  - baked into the TPM (signed by the manufacturer)
    # "Platform Key"     - signed serial number of the EK (signed by the OEM; eg. the laptop manufacturer)
    # "Storage Root Key" - created by the user (signed by the EK)
    shutil.rmtree(state_dir, ignore_errors=True)
    os.mkdir(state_dir)
    run('swtpm_setup', '--tpmstate', state_dir, '--create-ek-cert', '--create-platform-cert',
        '--create-spk', '--overwrite', '--tpm2', '--display')

    print("Starting TPM2 simulator...", flush=True)
    run('swtpm', 'socket', '--tpmstate', 'dir=%s' % (state_dir),
        '--ctrl', 'type=tcp,port=2322', '--server', 'type=tcp,port=2321',
        '--flags', 'not-need-init', '--daemon', '--tpm2')

def dbus_names():
    return subprocess.run(['dbus-send', '--session', '--dest=org.freedesktop.DBus', '--type=method_call',
                           '--print-reply', '/org/freedesktop/DBus', 'org.freedesktop.DBus.ListNames'],
                          stdout=subprocess.PIPE, text=True, check=False).stdout

def start_resource_manager():
    print("Starting TPM2 resource manager...", flush=True)
    # This is left running when the script exits
    proc = subprocess.Popen(['tpm2-abrmd', '--tcti=swtpm', '--session', '--dbus-name=%s' % (DBUS_NAME)])
    print("Resource manager running as PID: %d" % (proc.pid), flush=True)

    print("Waiting for the dbus name to be available...", flush=True)
    for _ in range(6):
        if DBUS_NAME in dbus_names():
            return
        time.sleep(1)

    raise Exception("Failed to start the TPM2 resource manager")

def create_persistent_key(state_dir, algo, handle):
    primary_ctx = os.path.join(state_dir, 'primary.ctx')
    key_ctx = os.path.join(state_dir, '%s.ctx' % (algo))
    key_pub = os.path.join(state_dir, '%s.pub' % (algo))
    key_priv = os.path.join(state_dir, '%s.priv' % (algo))

    # Use default key template of tpm2_create
    # This means that the key will NOT be "restricted".
    tpm2('create', '--parent-context', primary_ctx, '--key-algorithm', algo,
         '--public', key_pub, '--private', key_priv, '--key-auth', TEST_PWD)
    tpm2('load', '--parent-context', primary_ctx, '--public', key_pub, '--private', key_priv,
         '--key-context', key_ctx)
    tpm2('evictcontrol', '--hierarchy', 'o', '--object-context', key_ctx, handle)

def create_keys(state_dir):
    print("Create a key to play with...", flush=True)
    tpm2('createprimary', '--hierarchy', 'e', '--hash-algorithm', 'sha256', '--key-algorithm', 'rsa',
         '--key-context', os.path.join(state_dir, 'primary.ctx'))

    create_persistent_key(state_dir, 'rsa', PERSISTENT_RSA_KEY_HANDLE)
    create_persistent_key(state_dir, 'ecc', PERSISTENT_ECC_KEY_HANDLE)

    print("Effectively disable dictionary attack lockout...", flush=True)
    tpm2('dictionarylockout', '--setup-parameters', '--max-tries=1000', '--recovery-time=1',
         '--lockout-recovery-time=1')

def export_github_env():
    # Propagate relevant information about the simulated TPM 2.0 setup to
    # the test scripts that are going to run, if we're running on GitHub Actions.
    print("Setting up GitHub Actions environment...", flush=True)
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf8') as env:
        env.write('BOTAN_TPM2_TCTI_NAME=%s\n' % (TCTI_NAME))
        env.write('BOTAN_TPM2_TCTI_CONF=%s\n' % (TCTI_CONF))
        env.write('BOTAN_TPM2_PERSISTENT_KEY_AUTH_VALUE=%s\n' % (TEST_PWD))
        env.write('BOTAN_TPM2_PERSISTENT_RSA_KEY_HANDLE=%s\n' % (PERSISTENT_RSA_KEY_HANDLE))
        env.write('BOTAN_TPM2_PERSISTENT_ECC_KEY_HANDLE=%s\n' % (PERSISTENT_ECC_KEY_HANDLE))

def main(args):
    if len(args) > 2:
        print("Usage: %s [state dir]" % (args[0]), file=sys.stderr)
        return 1

    state_dir = args[1] if len(args) == 2 else '/tmp/mytpm2'

    start_dbus()
    start_simulator(state_dir)
    start_resource_manager()
    create_keys(state_dir)

    if os.environ.get('GITHUB_ACTIONS'):
        export_github_env()

    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv))
