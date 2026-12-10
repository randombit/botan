#!/bin/bash

# GitHub Actions setup script for Botan build
#
# (C) 2015,2017 Simon Warta
# (C) 2016,2017,2018,2020 Jack Lloyd
#
# Botan is released under the Simplified BSD License (see license.txt)

command -v shellcheck > /dev/null && shellcheck "$0" # Run shellcheck on this if available

set -ex

TARGET="$1"
COMPILER="$2"

# shellcheck disable=SC2034
ARCH="$3"

SCRIPT_LOCATION=$(cd "$(dirname "$0")"; pwd)

if [ "$GITHUB_ACTIONS" != "true" ]; then
    echo "This script should only run in a Github Actions environment" >&2
    exit 1
fi

if [ -z "$REPO_CONFIG_LOADED" ]; then
    echo "Repository configuration not loaded" >&2
    exit 1
fi

if type -p "apt-get"; then

    sudo rm -f /var/lib/man-db/auto-update

    # Keep package installs from starting services. Starting the tpm2-abrmd
    # service times out after 90 seconds, and CI runs its own instance anyway
    printf '#!/bin/sh\nexit 101\n' | sudo tee /usr/sbin/policy-rc.d > /dev/null
    sudo chmod +x /usr/sbin/policy-rc.d

    "${SCRIPT_LOCATION}"/apt_get.py update
    "${SCRIPT_LOCATION}"/apt_get.py install "$TARGET" "$COMPILER"

    if [ "$TARGET" = "sde" ]; then
        "${SCRIPT_LOCATION}"/download_ci_dep.py intel_sde --extract 'tar -xf {file}'
        echo "${INTEL_SDE_VERSION}" >> "$GITHUB_PATH"

        echo "CXX=g++-14" >> "$GITHUB_ENV"

    elif [ "$TARGET" = "cross-android-arm32" ] || [ "$TARGET" = "cross-android-arm64" ] || [ "$TARGET" = "cross-android-arm64-amalgamation" ]; then
        "${SCRIPT_LOCATION}"/download_ci_dep.py --max-download-mb=800 android_ndk --extract 'unzip -qq {file}'

    elif [ "$TARGET" = "cross-arm32-baremetal" ]; then
        echo 'extern "C" void __sync_synchronize() {}' >> "${SCRIPT_LOCATION}/../../tests/main.cpp"
        echo 'extern "C" void __sync_synchronize() {}' >> "${SCRIPT_LOCATION}/../../cli/main.cpp"

    elif [ "$TARGET" = "limbo" ]; then
        "${SCRIPT_LOCATION}"/download_ci_dep.py limbo "${SCRIPT_LOCATION}/../../../limbo.json"

    elif [ "$TARGET" = "lint" ]; then
        pip install "ruff~=0.16.0"

    elif [ "$TARGET" = "typos" ]; then
        cargo install typos-cli@1.48.0

    elif [ "$TARGET" = "coverage" ]; then
        "${SCRIPT_LOCATION}"/download_ci_dep.py coveralls --extract 'tar -xz -C /usr/local/bin -f {file}'

    elif [ "$TARGET" = "wycheproof" ]; then
        git clone --depth 1 "${WYCHEPROOF_GIT_URL}" --revision "${WYCHEPROOF_GIT_REV}" wycheproof-git
        echo "WYCHEPROOF_DIR=$(pwd)/wycheproof-git" >> "$GITHUB_ENV"

    elif [ "$TARGET" = "acvp" ]; then
        git clone --depth 1 "${ACVP_SERVER_GIT_URL}" --revision "${ACVP_GIT_REV}" acvp-server-git
        echo "ACVP_TESTDATA_DIR=$(pwd)/acvp-server-git/gen-val/json-files" >> "$GITHUB_ENV"

    elif [ "$TARGET" = "plzn" ]; then
        # The plzn checkout was fetched by the workflow; build its test runner.
        # The shim in src/plzn_shim is built by the Botan build itself
        cargo build --locked --release --manifest-path "${GITHUB_WORKSPACE}/plzn/Cargo.toml"
    fi

    if [ "$TARGET" = "coverage" ] || [ "$TARGET" = "sanitizer" ]; then
        echo "BOTAN_TPM2_ENABLED=test" >> "$GITHUB_ENV"
    fi

    # SoftHSM setup
    if [ "$TARGET" = "coverage" ] || [ "$TARGET" = "sanitizer" ] || [ "$TARGET" = "pkcs11" ]; then
        sudo chgrp -R "$(id -g)" /var/lib/softhsm/ /etc/softhsm
        sudo chmod g+w /var/lib/softhsm/tokens

        softhsm2-util --init-token --free --label test --pin 123456 --so-pin 12345678
        echo "PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so" >> "$GITHUB_ENV"
    fi
else
    # TODO(Botan4) remove conditional
    if [ "$ARCH" != "x86_64" ]; then
       export HOMEBREW_NO_AUTO_UPDATE=1
       export HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
       brew install ccache

       if [ "$TARGET" = "shared" ]  || [ "$TARGET" = "amalgamation" ] ; then
           brew install boost

           # On Apple Silicon we need to specify the include directory
           # so that the build can find the boost headers.
           boostincdir=$(brew --prefix boost)/include
           echo "BOOST_INCLUDEDIR=$boostincdir" >> "$GITHUB_ENV"
       elif [ "$TARGET" = "emscripten" ]; then
           brew install emscripten
       fi
    fi

    if [ -d '/Applications/Xcode_16.1.app/Contents/Developer' ]; then
        sudo xcrun xcode-select --switch '/Applications/Xcode_16.1.app/Contents/Developer'
    elif [ -d '/Applications/Xcode_15.2.app/Contents/Developer' ]; then
        sudo xcrun xcode-select --switch '/Applications/Xcode_15.2.app/Contents/Developer'
    fi
fi

# find the ccache cache location and store it in the build job's environment
if type -p "ccache"; then
    cache_location="$( ccache --get-config cache_dir )"
    echo "COMPILER_CACHE_LOCATION=${cache_location}" >> "${GITHUB_ENV}"
fi

echo "BOTAN_CLANG_TIDY_CACHE=$HOME/botan_clang_tidy.db" >> "${GITHUB_ENV}"
