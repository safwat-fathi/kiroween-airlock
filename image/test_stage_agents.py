"""Offline tests for the Agent_Stagers: image/stage-agent.sh and image/stage-opencode.sh.

Task 4.3 of .kiro/specs/guest-image/tasks.md (requirements 19.2 to 19.7, 21.16, 22.6, 22.8). Task 12.2 appends the
Bench_Script tests to this file, below the marker at the end.

Layout of this file:

  1. Harness: HermeticTestCase (Temp_Dir, hermetic environment, no-network patches, fake programs that record their
     calls, a runner for /bin/sh scripts) and a few module-level helpers. The harness is copied between test files
     and never imported (design decision DD-5), so this file imports only the standard library.
  2. Agent_Stager tests: one mixin holding every test, run once per stager through the STAGERS table.
  3. SECURITY_RULES: the Security_Rule_Register of this module (design decision DD-6).
  4. Bench_Script tests (task 12.2).

How the tests run a stager:

  * The script under test and image/pins/ are copied into a sandbox below the Temp_Dir, and the copy is run with
    /bin/sh in a subprocess. A defect in a stager therefore cannot write into the real image/pins/ of the
    repository, and the default Cache_Dir (the directory "cache" beside the script) lands in the sandbox too.
  * A fake `pnpm` is the only program on the child's PATH. It appends one record per call (its own path, working
    directory, PATH, arguments and the directory entries present at the time of the call) to a log, optionally
    leaves a marker tree behind like a real install, and exits with a fixed status. It is a /bin/sh script that
    uses only builtins and absolute-path programs, because the stagers lock PATH to the System_Path before they run it.
  * The tests never start a real pnpm, never use the network and never write outside their Temp_Dir. The stagers
    run in child processes, so the socket patches of the base class only guard the test process itself.

The file is run through unittest discovery. It has no `unittest.main()` block, so that the classes added by task
12.2 below the marker are always defined when the tests run.
"""

import dataclasses
import hashlib
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

IMAGE_DIR = os.path.dirname(os.path.abspath(__file__))

SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
RUN_TIMEOUT = 60  # seconds for one script run; a hung stager fails the test instead of the whole suite

# The three files of every pin directory, spelled out here so that a test cannot pass vacuously when one is missing.
PIN_FILES = ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml")
# Requirement 19.2: exactly these arguments, in this order, and no other install-changing option.
INSTALL_ARGS = ["install", "--frozen-lockfile", "--ignore-scripts"]
GO_MOD_TEXT = "module cache\n"  # requirement 14.7

# What the fake pnpm leaves in its working directory, the way a real install leaves node_modules.
FAKE_INSTALL_MARKER = "installed-by-fake-pnpm"
FAKE_PNPM_EFFECT = "/bin/mkdir node_modules\n: > node_modules/" + FAKE_INSTALL_MARKER + "\n"
# Everything a successful stager run leaves in the staged directory: the three pin files and the fake install.
STAGED_PATHS = set(PIN_FILES) | {"node_modules", "node_modules/" + FAKE_INSTALL_MARKER}


@dataclasses.dataclass(frozen=True)
class Stager:
    """One row of the table of Agent_Stagers."""

    script: str  # file name below image/; also the prefix of the stager's error lines
    name: str  # staged directory below Cache_Dir
    pins_dir: str  # directory of the pin files, relative to image/


STAGERS = (
    Stager(script="stage-agent.sh", name="agent", pins_dir="pins/agent"),
    Stager(script="stage-opencode.sh", name="opencode", pins_dir="pins/opencode"),
)


# ----------------------------------------------------------------------------------------------------------------
# 1. Harness
# ----------------------------------------------------------------------------------------------------------------

# Test double for a host program: records the call, runs an optional effect in the working directory, then exits
# with a fixed status. Only shell builtins and absolute-path programs are used, because the stagers set PATH to the
# System_Path before they run it.
RECORDER_TEXT = """#!/bin/sh
{
    printf 'call\\n'
    printf 'argv0=%s\\n' "$0"
    printf 'cwd=%s\\n' "$(pwd -P)"
    printf 'path=%s\\n' "$PATH"
    for arg in "$@"; do
        printf 'arg=%s\\n' "$arg"
    done
    /bin/ls -A | while IFS= read -r entry; do
        printf 'entry=%s\\n' "$entry"
    done
    printf 'end\\n'
} >> @LOG@
@EFFECT@
exit @STATUS@
"""


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def file_sha256(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()


def write_file(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def snapshot(root):
    """Describe everything below root without following symlinks.

    Returns {relative path: ("file", sha256, permission bits) | ("dir", permission bits) | ("link", target)}.
    Two snapshots are equal exactly when the trees hold the same paths, types, modes, link targets and file bytes.
    """
    result = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for entry in dirnames + filenames:
            full = os.path.join(dirpath, entry)
            relative = os.path.relpath(full, root)
            info = os.lstat(full)
            if stat.S_ISLNK(info.st_mode):
                result[relative] = ("link", os.readlink(full))
            elif stat.S_ISDIR(info.st_mode):
                result[relative] = ("dir", stat.S_IMODE(info.st_mode))
            else:
                result[relative] = ("file", file_sha256(full), stat.S_IMODE(info.st_mode))
    return result


def read_calls(log_path):
    """Parse a call log written by RECORDER_TEXT into one dict per call (empty list when the program never ran)."""
    if not os.path.exists(log_path):
        return []
    calls = []
    current = None
    with open(log_path, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line == "call":
                current = {"args": [], "entries": []}
            elif line == "end":
                calls.append(current)
                current = None
            else:
                key, _, value = line.partition("=")
                if key == "arg":
                    current["args"].append(value)
                elif key == "entry":
                    current["entries"].append(value)
                else:
                    current[key] = value
    return calls


class HermeticTestCase(unittest.TestCase):
    """Base class: a Temp_Dir, a hermetic environment, no network, fake programs and a runner for /bin/sh scripts.

    Attributes set up for every test: tmp (the real path of the Temp_Dir), cwd (an empty working directory for the
    child), fakebin (the only directory on the child's PATH) and calls_dir (where fake programs log their calls).
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="airlock-image-test-")
        self.addCleanup(temp.cleanup)
        self.tmp = os.path.realpath(temp.name)  # macOS: /var is a symlink to /private/var
        self.cwd = self._mkdir("cwd")
        self.fakebin = self._mkdir("fakebin")
        self.calls_dir = self._mkdir("calls")

        # Requirement 22.4: no test reads or writes the real home, state, asset or cache directories.
        home_env = {
            "HOME": self._mkdir("home"),
            "AIRLOCK_STATE": self._mkdir("airlock-state"),
            "AIRLOCK_HOME": self._mkdir("airlock-home"),
            "AIRLOCK_CACHE": self._mkdir("airlock-cache"),
        }
        patcher = mock.patch.dict(os.environ, home_env)
        patcher.start()
        self.addCleanup(patcher.stop)
        # The child gets this environment and nothing else. Its PATH holds only fakebin, so a program that is
        # not installed there is "not found".
        self.child_env = dict(home_env, PATH=self.fakebin, TMPDIR=self._mkdir("tmpdir"), LC_ALL="C")

        # Requirement 22.3: any connection attempt made by the test process itself is an error.
        def refuse(*args, **kwargs):
            raise AssertionError("a test attempted a network connection")

        for owner, attribute in ((socket.socket, "connect"), (socket.socket, "connect_ex"), (socket, "create_connection")):
            patcher = mock.patch.object(owner, attribute, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _mkdir(self, name):
        path = os.path.join(self.tmp, name)
        os.mkdir(path)
        return path

    def log_path(self, program):
        return os.path.join(self.calls_dir, program + ".log")

    def install_recorder(self, program, status=0, effect=""):
        """Install a fake `program` in fakebin and return its path. `effect` is shell text run in its working directory."""
        text = (
            RECORDER_TEXT.replace("@LOG@", shlex.quote(self.log_path(program)))
            .replace("@EFFECT@", effect)
            .replace("@STATUS@", str(int(status)))
        )
        path = os.path.join(self.fakebin, program)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(path, 0o755)
        return path

    def calls(self, program):
        return read_calls(self.log_path(program))

    def run_sh(self, script, args=(), cwd=None):
        """Run `/bin/sh script args...` with the hermetic environment and stdin from /dev/null."""
        return subprocess.run(
            ["/bin/sh", script, *args],
            cwd=cwd or self.cwd,
            env=self.child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            timeout=RUN_TIMEOUT,
            check=False,
        )

    def assertExitStatus(self, result, expected):
        self.assertEqual(
            result.returncode,
            expected,
            "exit status of the script; stdout=%r stderr=%r" % (result.stdout, result.stderr),
        )


# ----------------------------------------------------------------------------------------------------------------
# 2. Agent_Stager tests
# ----------------------------------------------------------------------------------------------------------------

# Argument lists that must end with Exit_Status 2 (requirement 19.7 and requirement 1.9). "@CACHE@" stands for the
# test's Cache_Dir path.
USAGE_ERROR_CASES = (
    ("unknown option", ["--bogus"]),
    ("positional argument", ["unexpected"]),
    ("--cache without a value", ["--cache"]),
    ("--cache with an empty value", ["--cache", ""]),
    ("--cache with an option-like value", ["--cache", "-x"]),
    ("unknown option after --cache", ["--cache", "@CACHE@", "--bogus"]),
)


class StagerTestsMixin:
    """Every Agent_Stager test. Concrete classes below mix this into HermeticTestCase and set `stager`."""

    stager = None

    def setUp(self):
        super().setUp()
        # Sandbox: this stager's script and a copy of image/pins/, laid out like image/.
        self.script_dir = self._mkdir("image")
        shutil.copy2(os.path.join(IMAGE_DIR, self.stager.script), self.script_dir)
        self.pins_root = os.path.join(self.script_dir, "pins")
        shutil.copytree(os.path.join(IMAGE_DIR, "pins"), self.pins_root)
        self.script = os.path.join(self.script_dir, self.stager.script)
        self.pins = os.path.join(self.script_dir, self.stager.pins_dir)
        for name in PIN_FILES:
            self.assertTrue(os.path.isfile(os.path.join(self.pins, name)), "missing pin file %s/%s" % (self.pins, name))
        self.pins_before = snapshot(self.pins_root)
        self.cache = os.path.join(self.tmp, "cache")  # Cache_Dir; not created until a script creates it
        self.staged = os.path.join(self.cache, self.stager.name)

    # -- helpers --

    def run_stager(self, *args, cwd=None):
        return self.run_sh(self.script, args, cwd=cwd)

    def install_pnpm(self, status=0):
        """Put a fake pnpm on PATH that behaves like an install (marker tree) and exits with `status`."""
        return self.install_recorder("pnpm", status=status, effect=FAKE_PNPM_EFFECT)

    def seed_dir(self, suffix, marker):
        """Create Cache_Dir/<name><suffix>/ holding a recognisable earlier install and return its path."""
        root = self.staged + suffix
        write_file(os.path.join(root, "package.json"), marker + "\n")
        write_file(os.path.join(root, "node_modules", marker + "-dep", "index.js"), marker + "\n")
        return root

    def cache_listing(self):
        return sorted(os.listdir(self.cache))

    def assertErrorLine(self, result):
        """Requirement 1.10: one line on stderr that begins with the script's file name and a colon."""
        lines = result.stderr.splitlines()
        self.assertEqual(len(lines), 1, "stderr should be one line, got %r" % result.stderr)
        self.assertTrue(
            lines[0].startswith(self.stager.script + ":"),
            "error line should begin with %r, got %r" % (self.stager.script + ":", lines[0]),
        )

    def assertPinsUntouched(self):
        """Requirement 19.3: image/pins/ is byte-identical to its state before the run and holds no node_modules."""
        for dirpath, dirnames, filenames in os.walk(self.pins_root):
            self.assertNotIn("node_modules", dirnames + filenames, "node_modules created in %s" % dirpath)
        self.assertEqual(snapshot(self.pins_root), self.pins_before, "image/pins/ changed")

    # -- positive control: a successful run --

    def test_runs_pnpm_install_with_exact_arguments_in_new_directory(self):
        """19.1, 19.2: one `pnpm install --frozen-lockfile --ignore-scripts` in a fresh <name>.new/ of the pin files."""
        pnpm = self.install_pnpm()
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 0)
        self.assertEqual(result.stderr, "")

        calls = self.calls("pnpm")
        self.assertEqual(len(calls), 1, "pnpm should run exactly once")
        call = calls[0]
        self.assertEqual(call["args"], INSTALL_ARGS)
        self.assertEqual(call["cwd"], os.path.join(self.cache, self.stager.name + ".new"))
        # The fresh directory held exactly the three copied pin files when pnpm started.
        self.assertEqual(sorted(call["entries"]), sorted(PIN_FILES))
        # Resolved once from PATH, run by absolute path, with PATH locked to the System_Path (requirements 2.5, 2.6).
        self.assertTrue(os.path.isabs(call["argv0"]), "pnpm run by %r" % call["argv0"])
        self.assertEqual(os.path.realpath(call["argv0"]), os.path.realpath(pnpm))
        self.assertEqual(call["path"], SYSTEM_PATH)

    def test_swaps_staged_tree_into_place(self):
        """19.1, 19.6, 14.7: the installed .new tree becomes <name>/; nothing else is left in Cache_Dir."""
        self.install_pnpm()
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 0)

        self.assertEqual(set(snapshot(self.staged)), STAGED_PATHS)
        for name in PIN_FILES:
            self.assertEqual(read_bytes(os.path.join(self.staged, name)), read_bytes(os.path.join(self.pins, name)))
        self.assertEqual(self.cache_listing(), sorted([self.stager.name, "dl", "go.mod"]))  # no .new, no .old
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "dl")))
        self.assertEqual(read_bytes(os.path.join(self.cache, "go.mod")), GO_MOD_TEXT.encode())

    def test_pins_directory_is_left_byte_identical(self):
        """19.3: a successful run leaves every file below image/pins/ unchanged and creates no node_modules there."""
        self.install_pnpm()
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 0)
        self.assertPinsUntouched()

    def test_replaces_existing_staged_directory(self):
        """19.6: an existing <name>/ is replaced by the new tree, not merged into it or nested below it."""
        self.seed_dir("", "previous")
        self.install_pnpm()
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 0)
        self.assertEqual(set(snapshot(self.staged)), STAGED_PATHS)
        self.assertEqual(self.cache_listing(), sorted([self.stager.name, "dl", "go.mod"]))

    def test_removes_stale_new_and_old_directories_at_start(self):
        """19.6: a .new and a .old left by an interrupted run are removed before staging starts."""
        self.seed_dir("", "previous")
        self.seed_dir(".new", "stale-new")
        self.seed_dir(".old", "stale-old")
        self.install_pnpm()
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 0)

        # The stale .new did not leak into the new install, and the stale .old did not capture the old <name>/.
        self.assertEqual(sorted(self.calls("pnpm")[0]["entries"]), sorted(PIN_FILES))
        self.assertEqual(set(snapshot(self.staged)), STAGED_PATHS)
        self.assertEqual(self.cache_listing(), sorted([self.stager.name, "dl", "go.mod"]))

    def test_default_cache_dir_is_beside_the_script(self):
        """1.7: without --cache the directory "cache" beside the script is used, not one below the working directory."""
        self.install_pnpm()
        result = self.run_stager(cwd=self.cwd)
        self.assertExitStatus(result, 0)
        self.assertEqual(set(snapshot(os.path.join(self.script_dir, "cache", self.stager.name))), STAGED_PATHS)
        self.assertEqual(os.listdir(self.cwd), [])

    def test_relative_cache_dir_is_resolved_against_the_working_directory(self):
        """1.6: a relative --cache DIR works, and pnpm still runs in <DIR>/<name>.new."""
        self.install_pnpm()
        result = self.run_stager("--cache", "relative-cache", cwd=self.cwd)
        self.assertExitStatus(result, 0)
        cache = os.path.join(self.cwd, "relative-cache")
        self.assertEqual(self.calls("pnpm")[0]["cwd"], os.path.join(cache, self.stager.name + ".new"))
        self.assertEqual(set(snapshot(os.path.join(cache, self.stager.name))), STAGED_PATHS)

    # -- rejections: pnpm fails --

    def test_failing_pnpm_leaves_existing_staged_directory_unchanged(self):
        """19.5, 21.16: pnpm exits non-zero -> exit 1, the earlier <name>/ is byte-identical, .new is removed."""
        existing = self.seed_dir("", "previous")
        before = snapshot(existing)
        self.install_pnpm(status=7)  # the stager must report 1, not pnpm's own status
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertErrorLine(result)

        self.assertEqual(len(self.calls("pnpm")), 1)
        self.assertEqual(snapshot(existing), before)
        self.assertEqual(self.cache_listing(), sorted([self.stager.name, "dl", "go.mod"]))  # no .new, no .old
        self.assertPinsUntouched()

    def test_failing_pnpm_creates_no_staged_directory(self):
        """19.5: pnpm fails and nothing was staged before -> no <name>/ appears and the half-installed .new is gone."""
        self.install_pnpm(status=7)
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertErrorLine(result)
        self.assertEqual(self.cache_listing(), ["dl", "go.mod"])

    # -- rejections: pnpm is missing --

    def test_missing_pnpm_exits_1_and_creates_nothing(self):
        """19.4: no pnpm on PATH -> exit 1, `brew install pnpm` in the message, Cache_Dir is not created."""
        result = self.run_stager("--cache", self.cache)  # nothing installed in fakebin
        self.assertExitStatus(result, 1)
        self.assertErrorLine(result)
        self.assertIn("brew install pnpm", result.stderr)
        self.assertFalse(os.path.exists(self.cache), "Cache_Dir was created")
        self.assertEqual(os.listdir(self.cwd), [])

    def test_missing_pnpm_leaves_existing_cache_unchanged(self):
        """19.4: no pnpm on PATH -> an existing Cache_Dir is byte-identical afterwards, stale directories included."""
        self.seed_dir("", "previous")
        self.seed_dir(".new", "stale-new")
        write_file(os.path.join(self.cache, "Image"), "kernel\n")
        os.mkdir(os.path.join(self.cache, "dl"))
        before = snapshot(self.cache)
        result = self.run_stager("--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertErrorLine(result)
        self.assertIn("brew install pnpm", result.stderr)
        self.assertEqual(snapshot(self.cache), before)

    # -- rejections and options --

    def test_unknown_arguments_exit_2_and_create_nothing(self):
        """19.7, 1.9, 1.11: every bad argument list ends with exit 2, no pnpm run and nothing created."""
        self.install_pnpm()
        default_cache = os.path.join(self.script_dir, "cache")
        for label, template in USAGE_ERROR_CASES:
            args = [arg.replace("@CACHE@", self.cache) for arg in template]
            with self.subTest(case=label, args=args):
                result = self.run_stager(*args)
                self.assertExitStatus(result, 2)
                self.assertErrorLine(result)
                self.assertEqual(self.calls("pnpm"), [])
                self.assertFalse(os.path.exists(self.cache), "Cache_Dir was created")
                self.assertFalse(os.path.exists(default_cache), "default Cache_Dir was created")
                self.assertEqual(os.listdir(self.cwd), [])

    def test_help_exits_0_without_pnpm_and_changes_nothing(self):
        """1.12: --help prints usage to stdout and exits 0, even when pnpm is missing, and changes nothing."""
        result = self.run_stager("--help")  # no pnpm installed
        self.assertExitStatus(result, 0)
        self.assertIn(self.stager.script, result.stdout)
        self.assertIn("--cache", result.stdout)
        self.assertEqual(result.stderr, "")
        self.assertFalse(os.path.exists(os.path.join(self.script_dir, "cache")), "default Cache_Dir was created")
        self.assertEqual(os.listdir(self.cwd), [])
        self.assertPinsUntouched()


class StageAgentTests(StagerTestsMixin, HermeticTestCase):
    stager = STAGERS[0]


class StageOpencodeTests(StagerTestsMixin, HermeticTestCase):
    stager = STAGERS[1]


# ----------------------------------------------------------------------------------------------------------------
# 3. SECURITY_RULES (design decision DD-6; consumed by image/test_mutations.py, task 13.3)
# ----------------------------------------------------------------------------------------------------------------

# Test methods that must fail when a rule below is removed. The names exist in both stager classes, so the mutation
# of either script is caught by that script's class.
_ARGS_TEST = "test_runs_pnpm_install_with_exact_arguments_in_new_directory"
_PINS_TEST = "test_pins_directory_is_left_byte_identical"


def _rules_for(stager):
    path = "image/" + stager.script
    return [
        # 19.2: package scripts stay disabled.
        {
            "criteria": "19.2",
            "tests": [_ARGS_TEST],
            "file": path,
            "old": "install --frozen-lockfile --ignore-scripts )",
            "new": "install --frozen-lockfile )",
        },
        # 19.2: the install must not be allowed to rewrite the lockfile.
        {
            "criteria": "19.2",
            "tests": [_ARGS_TEST],
            "file": path,
            "old": "install --frozen-lockfile --ignore-scripts )",
            "new": "install --ignore-scripts )",
        },
        # 19.3: pnpm runs in the staging copy, never in image/pins/ (node_modules would appear there).
        {
            "criteria": "19.3",
            "tests": [_PINS_TEST, _ARGS_TEST],
            "file": path,
            "old": '( cd "$NEW" && "$PNPM" install',
            "new": '( cd "$PINS_DIR" && "$PNPM" install',
        },
        # 19.3: the pin files are copied into the staging directory, not moved out of image/pins/.
        {
            "criteria": "19.3",
            "tests": [_PINS_TEST],
            "file": path,
            "old": '/bin/cp "$PINS_DIR/$f" "$NEW/$f"',
            "new": '/bin/mv "$PINS_DIR/$f" "$NEW/$f"',
        },
    ]


SECURITY_RULES = [rule for stager in STAGERS for rule in _rules_for(stager)]


class SecurityRuleRegisterTests(HermeticTestCase):
    """Keeps the register honest until the Mutation_Run exists: each entry must be well formed and applicable."""

    def test_every_rule_names_existing_tests_and_one_mutation_site(self):
        known_tests = {
            name
            for cls in (StageAgentTests, StageOpencodeTests, BenchScriptTests)
            for name in dir(cls)
            if name.startswith("test_")
        }
        for rule in SECURITY_RULES:
            with self.subTest(criteria=rule["criteria"], file=rule["file"], new=rule["new"]):
                self.assertEqual(set(rule), {"criteria", "tests", "file", "old", "new"})
                self.assertTrue(rule["file"].startswith("image/"), rule["file"])
                with open(os.path.join(IMAGE_DIR, rule["file"][len("image/"):]), encoding="utf-8") as handle:
                    text = handle.read()
                self.assertEqual(text.count(rule["old"]), 1, "old text must occur exactly once in %s" % rule["file"])
                self.assertNotEqual(rule["old"], rule["new"])
                self.assertTrue(rule["tests"])
                for test in rule["tests"]:
                    self.assertIn(test, known_tests)


# ----------------------------------------------------------------------------------------------------------------
# 4. Bench_Script tests (task 12.2)
#
# Task 12.2 appends its test classes below this line. They can reuse HermeticTestCase (Temp_Dir, hermetic environment,
# no-network patches, install_recorder() for fake pnpm and python3, calls(), run_sh()), snapshot() and read_calls().
# If they add rules to the Security_Rule_Register, they extend SECURITY_RULES above and keep the register test passing.
# ----------------------------------------------------------------------------------------------------------------


BENCH_FILES = ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml")
BENCH_INSTALL_ARGS = [
    "run", "pnpm", "install", "--frozen-lockfile", "--ignore-scripts", "--offline", "--store-dir", "/opt/pnpm-store",
]


class BenchScriptTests(HermeticTestCase):
    """image/bench.sh (requirement 20.5 to 20.10), run from a sandbox copy with fake pnpm, python3 and airlock."""

    def setUp(self):
        super().setUp()
        self.sandbox = self._mkdir("sandbox")
        os.makedirs(os.path.join(self.sandbox, "image"))
        self.script = os.path.join(self.sandbox, "image", "bench.sh")
        shutil.copyfile(os.path.join(IMAGE_DIR, "bench.sh"), self.script)
        write_file(os.path.join(self.sandbox, "image", "build-rootfs.py"), "# stands in for the builder\n")
        self.bench_dir = os.path.join(self.sandbox, "testdata", "bench")
        os.makedirs(self.bench_dir)
        for name in BENCH_FILES:
            write_file(os.path.join(self.bench_dir, name), "fixture bytes of %s\n" % name)
        self.cache = os.path.join(self.tmp, "cache")
        self.airlock = os.path.join(self.tmp, "airlock-binary")

    def install_programs(self, pnpm_status=0, python_status=0, airlock_status=0):
        """Fake pnpm, python3 and airlock. The fake python3 runs the real interpreter for `-c` (the clock calls)."""
        self.install_recorder("pnpm", status=pnpm_status)
        self.install_recorder(
            "python3",
            status=python_status,
            effect='if [ "$2" = "-c" ]; then exec %s "$@"; fi' % shlex.quote(sys.executable),
        )
        path = self.install_recorder("airlock", status=airlock_status)
        os.replace(path, self.airlock)

    def run_bench(self, *args):
        return self.run_sh(self.script, args)

    def airlock_calls(self):
        return self.calls("airlock")

    def build_calls(self):
        return [call for call in self.calls("python3") if call["args"][:1] == ["-B"] and "-c" not in call["args"]]

    def assert_nothing_ran_or_created(self, result, status):
        self.assertExitStatus(result, status)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.calls("pnpm"), [])
        self.assertEqual(self.calls("python3"), [])
        self.assertEqual(self.airlock_calls(), [])
        self.assertFalse(os.path.exists(self.cache), "Cache_Dir was created")
        self.assertFalse(os.path.exists(os.path.join(self.sandbox, "image", "cache")), "default Cache_Dir was created")
        self.assertEqual(os.listdir(self.cwd), [])

    # -- the airlock binary (20.8, 20.10) --

    def test_bench_with_a_missing_airlock_binary_ends_with_exit_1_before_any_fetch_or_build(self):
        self.install_programs()
        os.remove(self.airlock)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assert_nothing_ran_or_created(result, 1)
        self.assertIn("bench.sh: ", result.stderr)
        self.assertIn("missing", result.stderr)
        self.assertNotIn("not executable", result.stderr)
        self.assertIn(self.airlock, result.stderr)
        self.assertEqual(result.stderr.count("\n"), 1)

    def test_bench_with_a_non_executable_airlock_binary_ends_with_exit_1_before_any_fetch_or_build(self):
        self.install_programs()
        os.chmod(self.airlock, 0o644)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assert_nothing_ran_or_created(result, 1)
        self.assertIn("not executable", result.stderr)
        self.assertIn(self.airlock, result.stderr)

    def test_bench_with_a_directory_as_airlock_binary_ends_with_exit_1_before_any_fetch_or_build(self):
        self.install_programs()
        os.remove(self.airlock)
        os.mkdir(self.airlock)
        os.chmod(self.airlock, 0o755)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assert_nothing_ran_or_created(result, 1)

    def test_bench_without_an_airlock_path_or_with_a_relative_one_ends_with_exit_2(self):
        self.install_programs()
        for label, args in (
            ("no argument", ["--cache", self.cache]),
            ("relative path", ["airlock-binary", "--cache", self.cache]),
            ("two paths", [self.airlock, self.airlock, "--cache", self.cache]),
        ):
            with self.subTest(label):
                self.assert_nothing_ran_or_created(self.run_bench(*args), 2)

    # -- options (20.10, 1.9, 1.12) --

    def test_bench_help_exits_0_and_creates_nothing(self):
        result = self.run_bench("--help")  # no program installed, no binary given
        self.assertExitStatus(result, 0)
        self.assertIn("bench.sh", result.stdout)
        self.assertIn("--cache", result.stdout)
        self.assertEqual(result.stderr, "")
        self.assertFalse(os.path.exists(os.path.join(self.sandbox, "image", "cache")))
        self.assertEqual(os.listdir(self.cwd), [])

    def test_bench_unknown_options_exit_2_and_create_nothing(self):
        self.install_programs()
        for label, args in (
            ("unknown option", [self.airlock, "--bogus"]),
            ("--cache without a value", [self.airlock, "--cache"]),
            ("--cache with an empty value", [self.airlock, "--cache", ""]),
            ("--cache with an option-like value", [self.airlock, "--cache", "-x"]),
            ("unknown option after --cache", [self.airlock, "--cache", self.cache, "--bogus"]),
        ):
            with self.subTest(label):
                result = self.run_bench(*args)
                self.assert_nothing_ran_or_created(result, 2)
                self.assertIn("bench.sh: ", result.stderr)

    # -- the run (20.5, 20.6, 20.7, 20.9) --

    def test_bench_runs_fetch_build_and_timed_install_in_order_with_the_exact_arguments(self):
        self.install_programs()
        before = snapshot(self.sandbox)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assertExitStatus(result, 0)
        self.assertRegex(result.stdout, r"\Abench: install [0-9]+\.[0-9]s\n\Z")

        fetches = self.calls("pnpm")
        self.assertEqual(len(fetches), 1)
        self.assertEqual(fetches[0]["args"][0], "fetch")
        self.assertIn("--ignore-scripts", fetches[0]["args"])
        self.assertEqual(fetches[0]["args"][fetches[0]["args"].index("--store-dir") + 1], self.cache + "/bench-store")
        self.assertEqual(fetches[0]["cwd"], os.path.realpath(self.cache) + "/bench-work")
        self.assertEqual(sorted(fetches[0]["entries"]), sorted(BENCH_FILES))
        self.assertEqual(fetches[0]["path"], SYSTEM_PATH)

        builds = self.build_calls()
        self.assertEqual(len(builds), 1)
        self.assertEqual(
            builds[0]["args"],
            ["-B", self.sandbox + "/image/build-rootfs.py", "--cache", self.cache,
             "--store", self.cache + "/bench-store", "--out", self.cache + "/bench-rootfs.img"],
        )
        self.assertEqual(builds[0]["path"], SYSTEM_PATH)

        installs = self.airlock_calls()
        self.assertEqual(len(installs), 1)
        self.assertEqual(installs[0]["args"], BENCH_INSTALL_ARGS)
        self.assertEqual(installs[0]["cwd"], os.path.realpath(self.cache) + "/bench-work")
        self.assertNotIn("image", " ".join(installs[0]["args"]).replace("pnpm-store", ""))

        # Nothing outside Cache_Dir changed, and the fixture is byte-identical.
        self.assertEqual(snapshot(self.sandbox), before)
        self.assertEqual(os.listdir(self.cwd), [])
        for name in BENCH_FILES:
            self.assertEqual(read_bytes(os.path.join(self.cache, "bench-work", name)), read_bytes(os.path.join(self.bench_dir, name)))
        self.assertEqual(read_bytes(os.path.join(self.cache, "go.mod")), GO_MOD_TEXT.encode())

    def test_bench_with_a_failing_install_prints_the_line_and_ends_with_exit_1(self):
        self.install_programs(airlock_status=3)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertRegex(result.stdout, r"\Abench: install [0-9]+\.[0-9]s\n\Z")
        self.assertIn("status 3", result.stderr)
        self.assertEqual(len(self.airlock_calls()), 1)

    def test_bench_with_a_failing_fetch_ends_with_exit_1_and_builds_and_installs_nothing(self):
        self.install_programs(pnpm_status=7)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("status 7", result.stderr)
        self.assertEqual(self.build_calls(), [])
        self.assertEqual(self.airlock_calls(), [])

    def test_bench_with_a_failing_build_ends_with_exit_1_and_installs_nothing(self):
        self.install_programs(python_status=9)
        result = self.run_bench(self.airlock, "--cache", self.cache)
        self.assertExitStatus(result, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("status 9", result.stderr)
        self.assertEqual(len(self.build_calls()), 1)
        self.assertEqual(self.airlock_calls(), [])

    def test_bench_with_a_missing_pnpm_or_python3_ends_with_exit_1_before_anything_is_created(self):
        for missing in ("pnpm", "python3"):
            with self.subTest(missing=missing):
                self.install_programs()
                os.remove(os.path.join(self.fakebin, missing))
                result = self.run_bench(self.airlock, "--cache", self.cache)
                self.assertExitStatus(result, 1)
                self.assertIn(missing, result.stderr)
                self.assertEqual(self.airlock_calls(), [])
                self.assertFalse(os.path.exists(self.cache))

    def test_bench_source_runs_no_npm_or_npx_and_uses_frozen_lockfile_and_ignore_scripts_for_installs(self):
        source = read_bytes(self.script).decode("utf-8")
        for line in source.splitlines():
            code = line.split("#", 1)[0]
            self.assertNotRegex(code, r"\bnpx?\b", line)
            if "run pnpm install" in code or '"$PNPM" install' in code:
                self.assertIn("--frozen-lockfile", code)
                self.assertIn("--ignore-scripts", code)


BENCH_RULES = [
    # 20.8: a missing binary ends the run before anything is fetched or built.
    {
        "criteria": "20.8",
        "tests": ["test_bench_with_a_missing_airlock_binary_ends_with_exit_1_before_any_fetch_or_build"],
        "file": "image/bench.sh",
        "old": 'if [ ! -f "$AIRLOCK" ]; then',
        "new": "if false; then",
    },
    # 20.8: a file that is not executable ends the run before anything is fetched or built.
    {
        "criteria": "20.8",
        "tests": ["test_bench_with_a_non_executable_airlock_binary_ends_with_exit_1_before_any_fetch_or_build"],
        "file": "image/bench.sh",
        "old": 'if [ ! -x "$AIRLOCK" ]; then',
        "new": "if false; then",
    },
    # 20.9: the timed install keeps the lockfile frozen and package scripts disabled.
    {
        "criteria": "20.9",
        "tests": ["test_bench_runs_fetch_build_and_timed_install_in_order_with_the_exact_arguments"],
        "file": "image/bench.sh",
        "old": '"$AIRLOCK" run pnpm install --frozen-lockfile --ignore-scripts --offline',
        "new": '"$AIRLOCK" run pnpm install --frozen-lockfile --offline',
    },
    {
        "criteria": "20.9",
        "tests": ["test_bench_source_runs_no_npm_or_npx_and_uses_frozen_lockfile_and_ignore_scripts_for_installs"],
        "file": "image/bench.sh",
        "old": '"$AIRLOCK" run pnpm install --frozen-lockfile --ignore-scripts --offline',
        "new": '"$AIRLOCK" run pnpm install --ignore-scripts --offline',
    },
    # 20.7: a failed timed install ends the run with status 1.
    {
        "criteria": "20.7",
        "tests": ["test_bench_with_a_failing_install_prints_the_line_and_ends_with_exit_1"],
        "file": "image/bench.sh",
        "old": 'if [ "$STATUS" -ne 0 ]; then\n    printf \'%s: the guest install',
        "new": 'if false; then\n    printf \'%s: the guest install',
    },
    # 20.5: the fetch runs in the copy below Cache_Dir, never in the fixture.
    {
        "criteria": "20.6",
        "tests": ["test_bench_runs_fetch_build_and_timed_install_in_order_with_the_exact_arguments"],
        "file": "image/bench.sh",
        "old": '( cd "$WORK" && "$PNPM" fetch',
        "new": '( cd "$BENCH_DIR" && "$PNPM" fetch',
    },
    # 20.5: a failed fetch stops the run before the build.
    {
        "criteria": "20.5",
        "tests": ["test_bench_with_a_failing_fetch_ends_with_exit_1_and_builds_and_installs_nothing"],
        "file": "image/bench.sh",
        "old": 'if [ "$STATUS" -ne 0 ]; then\n    die "pnpm fetch failed',
        "new": 'if false; then\n    die "pnpm fetch failed',
    },
]
SECURITY_RULES += BENCH_RULES
