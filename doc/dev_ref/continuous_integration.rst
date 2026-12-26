Continuous Integration and Automated Testing
===============================================

CI Build Script
----------------

The Github Actions builds are orchestrated using a script
``src/scripts/ci_build.py``. This allows one to easily reproduce the CI process
on a local machine.

Repository Configuration
------------------------

Specific configuration for test dependencies and CI-related global settings
are centralized in ``src/configs/repo_config.env``. This file is pulled into
the CI environment using the python script ``src/scripts/repo_config.py``.

If one needs direct access to the configuration variables (without relying on
environment variables in CI), use ``src/scripts/repo_config.py`` in one of the
following ways:

1. From the command line:

   .. code-block:: bash

      # print all key-value pairs, like: VAR=VALUE\n...
      python3 src/scripts/repo_config.py all

      # print the value of a specific key
      python3 src/scripts/repo_config.py get VAR

      # list all available variables in repo_config.env
      python3 src/scripts/repo_config.py list

2. As a python module (assuming the script is in the PYTHONPATH):

   .. code-block:: python

      from repo_config import RepoConfig
      config = RepoConfig()
      print(config['VAR'])

TLS Conformance Tests
-----------------------

Two external TLS test suites are run against the library, both driven through
small "shim" programs that wrap Botan's TLS implementation:

* BoGo, the test runner from BoringSSL, using ``src/bogo_shim``. It runs in the
  ``sanitizer`` and ``coverage`` CI targets. The pinned fork and branch are
  ``BORINGSSL_REPO`` and ``BORINGSSL_BRANCH`` in the repository configuration.

* `plzn <https://github.com/randombit/plzn>`_, using ``src/plzn_shim``. It runs
  in the dedicated ``plzn`` CI target, a plain optimized build without
  sanitizers. The pinned revision is ``PLZN_GIT_REV``. The shim is built by
  the ``plzn_shim`` build target (which needs ``--with-plzn-dir``) and the
  suite is run by ``src/scripts/run_plzn_tests.py``, which reports a summary
  (tests run, passed, skipped, expected failures) and fails on any unexpected
  result.
  Tests of behavior particular to Botan, written in the same language, are
  in ``src/tests/data/plzn`` and run along with the suite.
  Botan-specific expectations, for example an ``xfail`` for a known bug that
  is not yet fixed, go in ``src/plzn_shim/expectations.json`` (the format is
  described in plzn's ``shims/DESIGN.md``). To run it locally:

  .. code-block:: bash

     git clone https://github.com/randombit/plzn ../plzn
     (cd ../plzn && cargo build --release --locked)
     ./configure.py --build-targets=shared,cli,tests,plzn_shim --with-plzn-dir=../plzn
     make -j8
     ./src/scripts/run_plzn_tests.py --plzn=../plzn/target/release/plzn ../plzn/suite src/tests/data/plzn

Github Actions
---------------

https://github.com/randombit/botan/actions/workflows/ci.yml

Github Actions is the primary CI, and tests the Linux, Windows, macOS, and iOS
builds. Among other things it runs tests using valgrind, cross-compilation
for various architectures (currently including ARM and PPC64), MinGW build,
and a build that produces the coverage report.

The Github Actions configuration is in ``.github/workflows/ci.yml`` which
executes the setup script ``src/scripts/ci/setup_gh_actions.py`` to install needed
packages and detect certain platform specifics like compiler cache locations. To
see what the setup for a particular job would do, without changing anything, run
it with ``--dry-run``, for example:

.. code-block:: bash

   python3 src/scripts/ci/setup_gh_actions.py tools shared --dry-run --os=macos --cpu=arm64

Then ``src/scripts/ci_build.py`` is invoked to steer the actual build and test
runs.

Github Actions (nightly)
-------------------------

https://github.com/randombit/botan/actions/workflows/nightly.yml

Some checks are just too slow to include in the main CI builds. These
are instead delegated to a scheduled job that runs every night against
master.

Currently these checks include a full run of ``valgrind`` (the valgrind build in
CI only runs a subset of the tests), and a run of ``clang-tidy`` with all
warnings (that we are currently clean for) enabled. Each of these jobs takes
about an hour to run. In the main CI, we aim to have no job take more than
half an hour.

OSS-Fuzz
----------

https://github.com/google/oss-fuzz/

OSS-Fuzz is a distributed fuzzer run by Google. Every night, the fuzzer harnesses
in ``src/fuzzer`` are built and run on many machines, with any findings reported
to the developers via email.
