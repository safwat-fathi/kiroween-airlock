"""The Security_Rule_Register check and the Mutation_Run of the guest-image test suite.

Task 13.3 of .kiro/specs/guest-image/tasks.md (requirements 22.8 to 22.13).

Every other test module of this directory that tests a security rule defines SECURITY_RULES: a list of entries with the
keys `criteria`, `tests`, `file`, `old` and `new` (and, in most modules, `rule`, a one-line description). This module

  * discovers those modules and collects their entries,
  * checks that the combined register covers every criterion that requirement 22 criterion 9 lists, and
  * runs the mutation of each entry: it copies `image/` (without `cache/`) into a Temp_Dir, runs the named tests on the
    unmutated copy in a child process (they must pass), replaces the one occurrence of `old` by `new` in the copy,
    and runs the same tests in a new child process (at least one must fail).

A child process runs in its own process group with a limit of 120 seconds; the group is killed when the limit ends. A
problem is reported with a message that names the entry. The real files below `image/` are never written: the test
that runs the whole register compares a digest of them before and after.

The runner functions take the image directory and the time limit as arguments, so that the tests of the runner itself
can run them on a tiny synthetic image and show that each failure mode is reported.

The file imports only the standard library and is run by unittest discovery like every other test file.
"""

import concurrent.futures
import hashlib
import importlib.util
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

IMAGE_DIR = os.path.dirname(os.path.abspath(__file__))
THIS_FILE = os.path.basename(__file__)
CHILD_TIMEOUT = 120  # seconds, requirement 22.11
MAX_WORKERS = 8
ENTRY_KEYS = {"criteria", "tests", "file", "old", "new"}
OPTIONAL_ENTRY_KEYS = {"rule"}

# Requirement 22 criterion 9: the criteria that the combined register must cover.
REQUIRED_CRITERIA = (
    "3.8", "6.7", "7.1", "7.3", "7.4", "7.5", "7.7", "7.9", "8.2", "9.1", "9.3", "9.4", "9.5", "9.6", "10.1", "10.3",
    "10.5", "10.8", "10.9", "10.12", "11.3", "11.10", "12.3", "12.6", "13.2", "13.5", "13.9", "14.10", "15.4", "16.3",
    "16.5", "17.4", "18.3", "18.4", "18.6", "19.2", "19.3",
)


def _no_network(*args, **kwargs):
    raise AssertionError("a test attempted a network connection")


class HermeticTestCase(unittest.TestCase):
    """A Temp_Dir, a private environment and no sockets (requirements 22.3 and 22.4)."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="airlock-mutation-test-")
        self.addCleanup(holder.cleanup)
        self.tmp = os.path.realpath(holder.name)
        self.env = {
            "HOME": os.path.join(self.tmp, "home"),
            "AIRLOCK_STATE": os.path.join(self.tmp, "state"),
            "AIRLOCK_HOME": os.path.join(self.tmp, "airlock-home"),
            "AIRLOCK_CACHE": os.path.join(self.tmp, "airlock-cache"),
        }
        for path in self.env.values():
            os.makedirs(path)
        for patcher in (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(socket.socket, "connect", _no_network),
            mock.patch.object(socket.socket, "connect_ex", _no_network),
            mock.patch.object(socket, "create_connection", _no_network),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)


# ---------------------------------------------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------------------------------------------


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def discover_registers(image_dir):
    """Return (module file name, module, entries) for every test module that defines SECURITY_RULES."""
    if image_dir not in sys.path:
        sys.path.insert(0, image_dir)
    found = []
    for name in sorted(os.listdir(image_dir)):
        if not (name.startswith("test_") and name.endswith(".py")) or name == THIS_FILE:
            continue
        module = load_module(os.path.join(image_dir, name), "register_" + name[:-3])
        rules = getattr(module, "SECURITY_RULES", None)
        if rules is not None:
            found.append((name, module, list(rules)))
    return found


def test_method_names(module):
    """The test method of every TestCase class of the module, one item for each class that has the method.

    A mixin shared by two classes (the two Agent_Stagers) gives a name twice: each class runs it.
    """
    names = []
    for value in vars(module).values():
        if isinstance(value, type) and issubclass(value, unittest.TestCase) and value.__module__ == module.__name__:
            names.extend(name for name in dir(value) if name.startswith("test_"))
    return names


def expected_test_count(module, tests):
    """How many test cases `-k` runs for the named tests."""
    return sum(1 for name in test_method_names(module) if any(test in name for test in tests))


def describe(module_file, entry):
    """A short name for an entry, used in every failure message."""
    what = entry.get("rule") or repr(entry.get("old", ""))[:60]
    return "%s [%s] %s" % (module_file, entry.get("criteria"), what)


def entry_problems(module_file, module, entry, image_dir):
    """Static checks of one entry: keys, the file, the old text (exactly once) and the named tests."""
    label = describe(module_file, entry)
    keys = set(entry)
    if not ENTRY_KEYS <= keys or keys - ENTRY_KEYS - OPTIONAL_ENTRY_KEYS:
        return ["%s: the entry has the keys %s" % (label, sorted(keys))]
    problems = []
    relative = entry["file"]
    if not relative.startswith("image/") or ".." in relative.split("/"):
        return ["%s: the file %r is not below image/" % (label, relative)]
    path = os.path.join(image_dir, relative[len("image/"):])
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        return ["%s: cannot read %s: %s" % (label, relative, exc)]
    count = text.count(entry["old"])
    if not entry["old"] or count != 1:
        problems.append("%s: the old text occurs %d times in %s, expected exactly once" % (label, count, relative))
    if entry["old"] == entry["new"]:
        problems.append("%s: the new text equals the old text" % label)
    if not entry["tests"]:
        problems.append("%s: no test is named" % label)
    names = test_method_names(module)
    for test in entry["tests"]:
        holders = sorted({name for name in names if test in name})
        if holders != [test]:
            problems.append("%s: the named test %r matches %s in %s" % (label, test, holders or "no test", module_file))
    return problems


# ---------------------------------------------------------------------------------------------------------------
# The runner
# ---------------------------------------------------------------------------------------------------------------


def copy_image(image_dir, destination_root):
    """Copy image_dir to destination_root/image without cache/ and without bytecode."""
    shutil.copytree(
        image_dir, os.path.join(destination_root, "image"), ignore=shutil.ignore_patterns("cache", "__pycache__")
    )


def run_tests(copy_root, module_file, tests, timeout, env):
    """Run the named tests of `module_file` in the copy; return (returncode or None on timeout, output)."""
    argv = [
        sys.executable, "-B", "-W", "ignore::ResourceWarning", "-m", "unittest", "discover",
        "-s", os.path.join(copy_root, "image"), "-p", module_file,
    ]
    for test in tests:
        argv += ["-k", test]
    child = subprocess.Popen(
        argv, cwd=copy_root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True,  # its own process group
    )
    try:
        output, _ = child.communicate(timeout=timeout)
        return child.returncode, output.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        output, _ = child.communicate()
        return None, output.decode("utf-8", "replace")


def tail(output):
    return " | ".join(output.strip().splitlines()[-4:])


def mutation_run(register, image_dir, work, timeout=CHILD_TIMEOUT, workers=MAX_WORKERS, env=None):
    """Run every entry of `register` [(module file, module, entry)] and return the list of problems."""
    env = dict(os.environ if env is None else env, PYTHONDONTWRITEBYTECODE="1")
    problems = []
    runnable = []
    for module_file, module, entry in register:
        found = entry_problems(module_file, module, entry, image_dir)
        if found:
            problems.extend(found)
        else:
            runnable.append((module_file, entry, expected_test_count(module, entry["tests"])))
    base = os.path.join(work, "base")
    os.makedirs(base)
    copy_image(image_dir, base)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        # 1. The named tests must pass on the unmutated copy (once for every distinct set of tests).
        keys = sorted({(module_file, tuple(entry["tests"]), count) for module_file, entry, count in runnable})
        results = dict(zip(keys, pool.map(lambda key: run_tests(base, key[0], key[1], timeout, env), keys)))
        passing = []
        for module_file, entry, count in runnable:
            status, output = results[(module_file, tuple(entry["tests"]), count)]
            if status is None:
                problems.append("%s: the unmutated run timed out after %d seconds" % (describe(module_file, entry), timeout))
            elif status != 0 or "Ran %d test" % count not in output:
                problems.append(
                    "%s: the named tests do not pass on the unmutated copy: %s" % (describe(module_file, entry), tail(output))
                )
            else:
                passing.append((module_file, entry, count))

        # 2. With the one substitution applied, at least one named test must fail.
        def mutated(index_and_item):
            index, (module_file, entry, count) = index_and_item
            label = describe(module_file, entry)
            root = os.path.join(work, "mutant-%d" % index)
            os.makedirs(root)
            copy_image(image_dir, root)
            path = os.path.join(root, entry["file"])
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            new_text = text.replace(entry["old"], entry["new"])
            if path.endswith(".py"):
                try:
                    compile(new_text, entry["file"], "exec")
                except SyntaxError as exc:
                    return "%s: the mutated file does not compile: %s" % (label, exc)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(new_text)
            status, output = run_tests(root, module_file, entry["tests"], timeout, env)
            shutil.rmtree(root, ignore_errors=True)
            if status is None:
                return "%s: the mutated run timed out after %d seconds" % (label, timeout)
            if status == 0:
                return "%s: the mutation survived, all %d named tests pass" % (label, count)
            if "Ran %d test" % count not in output:
                return "%s: the mutated run did not run the named tests: %s" % (label, tail(output))
            return None

        for result in pool.map(mutated, enumerate(passing)):
            if result:
                problems.append(result)
    return problems


def tree_digest(image_dir):
    """A digest of every file below image_dir (names and bytes), leaving out cache/ and bytecode."""
    digest = hashlib.sha256()
    for directory, names, files in os.walk(image_dir):
        names[:] = sorted(name for name in names if name not in ("cache", "__pycache__"))
        for name in sorted(files):
            path = os.path.join(directory, name)
            digest.update(os.path.relpath(path, image_dir).encode("utf-8") + b"\0")
            with open(path, "rb") as handle:
                digest.update(handle.read())
            digest.update(b"\0")
    return digest.hexdigest()


# ---------------------------------------------------------------------------------------------------------------
# Tests of the register and of the real mutation run
# ---------------------------------------------------------------------------------------------------------------


class RegisterTests(HermeticTestCase):
    def test_register_covers_every_criterion_that_requirement_22_names(self):
        covered = {entry["criteria"] for _, _, entries in discover_registers(IMAGE_DIR) for entry in entries}
        self.assertEqual([criterion for criterion in REQUIRED_CRITERIA if criterion not in covered], [])

    def test_register_modules_are_found_and_every_entry_is_well_formed(self):
        register = discover_registers(IMAGE_DIR)
        self.assertGreaterEqual(len(register), 7, [name for name, _, _ in register])
        problems = []
        for module_file, module, entries in register:
            self.assertTrue(entries, module_file)
            for entry in entries:
                problems.extend(entry_problems(module_file, module, entry, IMAGE_DIR))
        self.assertEqual(problems, [])


class MutationRunTests(HermeticTestCase):
    def test_every_register_entry_passes_unmutated_and_fails_mutated(self):
        before = tree_digest(IMAGE_DIR)
        register = [(name, module, entry) for name, module, entries in discover_registers(IMAGE_DIR) for entry in entries]
        self.assertGreater(len(register), 100)
        problems = mutation_run(register, IMAGE_DIR, self.tmp)
        self.assertEqual(problems, [])
        self.assertEqual(tree_digest(IMAGE_DIR), before, "the Mutation_Run changed a file below image/")


DEMO_SOURCE = "def rule_holds(value):\n    return value > 0\n\n\ndef unused():\n    return 1\n"
DEMO_TESTS = '''import unittest

import demo

SECURITY_RULES = []


class DemoTests(unittest.TestCase):
    def test_demo_positive_value_is_accepted(self):
        self.assertTrue(demo.rule_holds(1))

    def test_demo_negative_value_is_refused(self):
        self.assertFalse(demo.rule_holds(-1))

    def test_demo_unused_is_one(self):
        self.assertEqual(demo.unused(), 1)

    def test_demo_always_fails(self):
        self.fail("this test fails on purpose")

    def test_demo_sleeps_too_long(self):
        import time
        time.sleep(60)
'''


class RunnerSelfTests(HermeticTestCase):
    """The runner reports each failure mode; checked on a tiny synthetic image."""

    def setUp(self):
        super().setUp()
        self.image = os.path.join(self.tmp, "synthetic", "image")
        os.makedirs(self.image)
        with open(os.path.join(self.image, "demo.py"), "w", encoding="utf-8") as handle:
            handle.write(DEMO_SOURCE)
        with open(os.path.join(self.image, "test_demo.py"), "w", encoding="utf-8") as handle:
            handle.write(DEMO_TESTS)
        os.makedirs(os.path.join(self.image, "cache"))
        with open(os.path.join(self.image, "cache", "big"), "w", encoding="utf-8") as handle:
            handle.write("generated")
        sys.path.insert(0, self.image)
        self.addCleanup(sys.path.remove, self.image)
        self.addCleanup(sys.modules.pop, "demo", None)
        self.module = load_module(os.path.join(self.image, "test_demo.py"), "synthetic_test_demo")
        self.workdir_count = 0

    def run_entry(self, **changes):
        entry = {
            "criteria": "0.0",
            "rule": "values above zero are accepted",
            "tests": ["test_demo_positive_value_is_accepted"],
            "file": "image/demo.py",
            "old": "return value > 0",
            "new": "return True",
        }
        timeout = changes.pop("timeout", 20)
        entry.update(changes)
        self.workdir_count += 1
        work = os.path.join(self.tmp, "work-%d" % self.workdir_count)
        os.makedirs(work)
        return mutation_run([("test_demo.py", self.module, entry)], self.image, work, timeout=timeout, workers=2), work

    def test_runner_accepts_a_mutation_that_a_named_test_catches(self):
        problems, work = self.run_entry(
            tests=["test_demo_negative_value_is_refused", "test_demo_positive_value_is_accepted"]
        )
        self.assertEqual(problems, [])
        self.assertEqual(sorted(os.listdir(work)), ["base"], "the mutant copies are removed")
        self.assertFalse(os.path.exists(os.path.join(work, "base", "image", "cache")), "cache/ is not copied")

    def test_runner_names_an_entry_whose_mutation_survives(self):
        problems, _ = self.run_entry(tests=["test_demo_positive_value_is_accepted"])
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("values above zero are accepted", problems[0])
        self.assertIn("survived", problems[0])

    def test_runner_names_an_entry_whose_old_text_does_not_occur_exactly_once(self):
        for old, count in (("not in the file", 0), ("return", 2)):
            with self.subTest(old):
                problems, _ = self.run_entry(old=old)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("values above zero are accepted", problems[0])
                self.assertIn("occurs %d times" % count, problems[0])

    def test_runner_names_an_entry_with_a_test_that_does_not_exist(self):
        problems, _ = self.run_entry(tests=["test_demo_does_not_exist"])
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("values above zero are accepted", problems[0])
        self.assertIn("test_demo_does_not_exist", problems[0])

    def test_runner_names_an_entry_with_an_ambiguous_test_name(self):
        problems, _ = self.run_entry(tests=["test_demo_un"])
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("test_demo_un", problems[0])

    def test_runner_names_an_entry_whose_tests_fail_before_the_mutation(self):
        problems, _ = self.run_entry(tests=["test_demo_always_fails"], old="return 1", new="return 2")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("do not pass on the unmutated copy", problems[0])

    def test_runner_names_an_entry_whose_mutated_file_does_not_compile(self):
        problems, _ = self.run_entry(new="return (")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("does not compile", problems[0])

    def test_runner_kills_a_child_that_runs_too_long_and_names_the_entry(self):
        problems, _ = self.run_entry(tests=["test_demo_sleeps_too_long"], timeout=2)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("timed out after 2 seconds", problems[0])
        self.assertIn("values above zero are accepted", problems[0])

    def test_runner_leaves_the_source_image_byte_identical(self):
        before = tree_digest(self.image)
        self.run_entry(tests=["test_demo_negative_value_is_refused"])
        self.assertEqual(tree_digest(self.image), before)
        self.assertEqual(os.listdir(self.image).count("__pycache__"), 0)

    def test_runner_reports_entries_with_bad_keys_and_files_outside_image(self):
        for changes, fragment in (
            ({"old": ""}, "expected exactly once"),
            ({"file": "go.mod"}, "not below image/"),
            ({"file": "image/../go.mod"}, "not below image/"),
            ({"file": "image/missing.py"}, "cannot read"),
            ({"tests": []}, "no test is named"),
            ({"new": "return value > 0"}, "equals the old text"),
        ):
            with self.subTest(changes):
                problems, _ = self.run_entry(**changes)
                self.assertTrue(any(fragment in problem for problem in problems), problems)
        entry = {"criteria": "0.0", "tests": ["x"], "file": "image/demo.py", "old": "a"}  # no "new"
        self.assertIn("keys", entry_problems("test_demo.py", self.module, entry, self.image)[0])
        entry = {"criteria": "0.0", "tests": ["x"], "file": "image/demo.py", "old": "a", "new": "b", "extra": 1}
        self.assertIn("keys", entry_problems("test_demo.py", self.module, entry, self.image)[0])


class DiscoveryTests(HermeticTestCase):
    def test_discovery_skips_this_file_and_modules_without_a_register(self):
        image = os.path.join(self.tmp, "image")
        os.makedirs(image)
        for name, text in (
            ("test_with.py", "SECURITY_RULES = []\n"),
            ("test_without.py", "X = 1\n"),
            (THIS_FILE, "SECURITY_RULES = [1]\n"),
            ("helper.py", "SECURITY_RULES = [2]\n"),
        ):
            with open(os.path.join(image, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        try:
            self.assertEqual([name for name, _, _ in discover_registers(image)], ["test_with.py"])
        finally:
            sys.path.remove(image)

    def test_discovery_finds_the_register_of_every_module_that_tests_a_security_rule(self):
        names = [name for name, _, _ in discover_registers(IMAGE_DIR)]
        for expected in (
            "test_alpine.py", "test_build_initramfs.py", "test_build_rootfs.py", "test_extract_member.py",
            "test_fetch_kernel.py", "test_fetch_pnpm.py", "test_stage_agents.py",
        ):
            self.assertIn(expected, names)
        self.assertNotIn("test_static.py", names)
        self.assertNotIn(THIS_FILE, names)
