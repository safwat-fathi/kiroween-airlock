#!/usr/bin/env python3
"""Mutation_Command: show that every security test in the Security_Rule_Register can fail.

Usage, from the repository root (stdlib only; Requirement 22, design D-48):

    python3 scripts/kiro-mutation-check.py [--root DIR] [--package REL_PATH ...]

--root DIR         repository root; default: the current directory. It must contain go.mod.
--package REL_PATH Go package directory below the root, repeatable; default: internal/policy and
                   internal/capfs. Each package must have a TestSecurityRuleRegisterExport test.
Both options exist so the script can be driven against a small temporary Go module.

Steps:
 1. Run `go test -race -count=1 ./internal/policy ./internal/capfs`. If anything fails, apply no
    mutation, report the failing tests and stop (criterion 9).
 2. Load each package's register with
    `go test -count=1 -run '^TestSecurityRuleRegisterExport$' ./<pkg> -register.out=<file>`.
 3. Back up every .go file of the packages, in memory and in the state directory (see below).
 4. For each entry, in register order: check that its file is a non-test .go file of a checked
    package and that its old text occurs exactly once; replace the text in place in the real
    file (some catching tests read source files at run time, so an overlay is not enough);
    run `go build` of all packages; run only the entry's tests with
    `go test -v -race -count=1 -run '^(TestA|TestB)$' ./<pkg> -rapid.checks=1000 -rapid.nofailfile`
    (names escaped with re.escape; fuzz targets run on their seed corpus only); restore the file
    and check it byte for byte. Each entry gets 300 seconds in all, and a go process group that
    runs out of time is killed whole.
 5. Report, then delete the state directory.

An entry is CAUGHT only if one of its named tests printed `--- FAIL`. Not caught:
  UNCAUGHT  the named tests passed, or go test failed with no named test failing (a crash or a
            panic outside a test).
  TIMEOUT   the entry used its 300 seconds.
  INVALID   the old text does not occur exactly once, the file is not a non-test .go file of a
            checked package, the mutated packages or their tests do not build, or the -run
            pattern matched none of the named tests (criterion 8).

Every go process runs with DEVELOPER_DIR (default /Library/Developer/CommandLineTools),
AIRLOCK_STATE, AIRLOCK_HOME and AIRLOCK_CACHE removed (the TestMain of both packages refuses to
start if one names an existing path), RAPID_NOFAILFILE=1 (no .fail files) and TMPDIR set to a
fresh scratch directory inside the state directory, so a mutant that makes a test leave files
behind leaves nothing in the real temporary directory.

Output (stdout): one progress line per entry, `[ n/total] STATUS id  seconds  reason`, then
`exit reason: <reason>`, the counts, and every UNCAUGHT, TIMEOUT and INVALID id with its reason.
An internal error also writes its traceback to stderr.

Exit reasons and statuses (criterion 11):
  completed              every entry ran: status 0 if all were CAUGHT, 1 otherwise
  baseline-suite-failed  step 1 failed or timed out, nothing was mutated: 1
  register-load-failed   a register could not be exported or is malformed: 1
  interrupted            SIGINT, SIGTERM or SIGHUP: 128 plus the signal number
  internal-error         this script failed, including a missing go.mod, a stale backup it must
                         not touch, or a file it could not restore: 2
The signal handler only sets a flag and kills the running go process group, so a signal never
interrupts a write. On every exit path every .go file of the checked packages is restored and
verified byte for byte (mtime is not compared), then the state directory is deleted. A restore
failure keeps the state directory and is reported as internal-error.

State directory and stale backup. The script keeps everything outside the repository in
<tmp>/airlock-mutation-backup-<hash of the root>: a manifest (pid, the hash of every original
file, the mutation being applied), a copy of every original .go file, and the scratch directory
that serves as TMPDIR. A SIGKILL, a crash or a power loss can leave it, and a mutated file,
behind. Right after the checks on go.mod and the packages, a start finds an old directory and:
refuses if its process is still running (another run); leaves a file equal to its original;
restores from the copy a file equal to the recorded mutation; refuses any other difference,
because it may be an edit made since, and keeps the directory for a manual comparison. Then it
deletes the directory. A directory without a manifest predates any mutation and is deleted.
"""
import argparse
import atexit
import hashlib
import json
import os
import posixpath
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback

DEFAULT_PACKAGES = ("internal/policy", "internal/capfs")
CHECK_TIMEOUT = 300  # seconds per entry, build and tests together (Requirement 22 criterion 4)
BASELINE_TIMEOUT = 1200  # seconds for the whole-suite run of step 1
EXPORT_TIMEOUT = 300  # seconds for one register export
RAPID_CHECKS = 1000
DEVELOPER_DIR = "/Library/Developer/CommandLineTools"
STRIPPED_ENV = ("AIRLOCK_STATE", "AIRLOCK_HOME", "AIRLOCK_CACHE")

COMPLETED = "completed"
BASELINE_FAILED = "baseline-suite-failed"
REGISTER_FAILED = "register-load-failed"
INTERRUPTED = "interrupted"
INTERNAL = "internal-error"

CAUGHT = "CAUGHT"
UNCAUGHT = "UNCAUGHT"
TIMEOUT = "TIMEOUT"
INVALID = "INVALID"

RUN_RE = re.compile(r"^=== RUN\s+(\S+)", re.M)
FAIL_RE = re.compile(r"^\s*--- FAIL: (\S+)", re.M)
TEST_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class Stop(Exception):
    """End the run with a classified exit reason."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


class Interrupted(Exception):
    """A SIGINT, SIGTERM or SIGHUP arrived."""


def say(text=""):
    print(text, flush=True)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def tail(text, count=20):
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines[-count:])


def build_summary(text):
    """The first compiler or vet complaints in go output, on one line."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith(("#", "FAIL"))]
    return " | ".join(lines[:3])[:240] or "no compiler output"


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)  # the child leads its own session, so pgid == pid
    except OSError:
        pass


def pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def force_rmtree(path):
    """Remove a tree that a mutated test may have left with unreadable directories."""

    def loosen(func, failed, *_):
        try:
            os.chmod(os.path.dirname(failed), 0o700)
            if stat.S_ISDIR(os.lstat(failed).st_mode):  # never chmod through a symlink
                os.chmod(failed, 0o700)
        except OSError:
            pass

    kwargs = {"onexc": loosen} if sys.version_info >= (3, 12) else {"onerror": loosen}
    shutil.rmtree(path, **kwargs)
    shutil.rmtree(path, ignore_errors=True)


def safe_rel(rel):
    """A normalized relative path to a .go file, with no .. and no leading slash."""
    return (
        isinstance(rel, str)
        and rel.endswith(".go")
        and posixpath.normpath(rel) == rel
        and not rel.startswith(("/", "../"))
    )


def parse_register(doc, package):
    """Validate one exported register and return its entries. Raises ValueError."""
    if not isinstance(doc, dict) or doc.get("package") != package:
        raise ValueError(f'"package" is not {package!r}')
    raw = doc.get("entries")
    if not isinstance(raw, list):
        raise ValueError('"entries" is not a list')
    entries = []
    for i, e in enumerate(raw):
        where = f"entry {i}"
        if not isinstance(e, dict):
            raise ValueError(f"{where} is not an object")
        for key in ("id", "file", "old", "new"):
            if not isinstance(e.get(key), str):
                raise ValueError(f'{where} has no string "{key}"')
        where = f"entry {e['id']!r}"
        tests = e.get("tests")
        if not e["id"] or not e["old"]:
            raise ValueError(f'{where} has an empty "id" or "old"')
        if not isinstance(tests, list) or not tests:
            raise ValueError(f'{where} has no "tests"')
        if not all(isinstance(t, str) and TEST_NAME_RE.match(t) for t in tests):
            raise ValueError(f'{where} has a "tests" name that is not a Go identifier')
        entries.append(
            {"id": e["id"], "pkg": package, "tests": tests, "file": e["file"], "old": e["old"], "new": e["new"]}
        )
    return entries


def run_pattern(tests):
    return "^(" + "|".join(re.escape(t) for t in tests) + ")$"


def classify(named, rc, text):
    """Outcome of one `go test -v` run of an entry's tests: (status, reason)."""

    def top(name):
        return name.split("/", 1)[0]

    if {top(n) for n in FAIL_RE.findall(text)} & named:
        return CAUGHT, ""
    if "[build failed]" in text or "[setup failed]" in text:
        return INVALID, "the tests of the mutated package do not build: " + build_summary(text)
    if not {top(n) for n in RUN_RE.findall(text)} & named:
        return INVALID, f"the -run pattern matched none of the named tests (go test exit status {rc})"
    if rc == 0:
        return UNCAUGHT, "the named tests passed on the mutant"
    return UNCAUGHT, (
        f"go test exited with status {rc} but no named test reported a failure "
        "(a crash, a panic outside a test, or a TestMain exit)"
    )


class Run:
    def __init__(self, root, packages):
        self.root = root
        self.packages = packages
        self.pkg_args = ["./" + p for p in packages]
        self.interrupted = 0  # number of the first signal received, or 0
        self.child = None  # the running go process, for the signal handler
        self.state_dir = None  # backup, manifest and scratch directory, set once this run created it
        self.tmp = None  # scratch directory inside state_dir; the TMPDIR of every go process lives in it
        self.env = None
        self.originals = {}  # repository-relative path -> original bytes, every .go file of the packages
        self.results = []  # (id, status, reason)
        self.total = 0
        self.cleaned = False

    # ---- plumbing

    def path(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def stale_dir(self):
        digest = hashlib.sha256(self.root.encode()).hexdigest()[:16]
        return os.path.join(tempfile.gettempdir(), "airlock-mutation-backup-" + digest)

    def on_signal(self, signum, _frame):
        if not self.interrupted:
            self.interrupted = signum
        if self.child is not None:
            kill_group(self.child)

    def go(self, args, timeout):
        """Run `go args` in its own process group. Returns (exit status or None on timeout, output)."""
        out_path = os.path.join(self.tmp, "go-output.txt")
        deadline = time.monotonic() + max(timeout, 0)
        rc = None
        with open(out_path, "wb") as out:
            proc = subprocess.Popen(
                ["go", *args],
                cwd=self.root,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            self.child = proc
            try:
                while not self.interrupted:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    try:
                        rc = proc.wait(timeout=min(0.2, left))
                        break
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                if rc is None:
                    kill_group(proc)
                proc.wait()
                self.child = None
        if self.interrupted:
            raise Interrupted()
        return rc, read_bytes(out_path).decode("utf-8", "replace")

    # ---- startup

    def check_preconditions(self):
        if not os.path.isfile(os.path.join(self.root, "go.mod")):
            raise Stop(INTERNAL, f"no go.mod in {self.root}: run this from the repository root or pass --root")
        for pkg in self.packages:
            if not os.path.isdir(os.path.join(self.root, *pkg.split("/"))):
                raise Stop(INTERNAL, f"package directory {pkg} does not exist under {self.root}")
        if shutil.which("go") is None:
            raise Stop(INTERNAL, "go is not on PATH")

    def recover_stale(self):
        """Deal with the backup of an earlier run that did not finish (see the module docstring)."""
        d = self.stale_dir()
        try:
            st = os.lstat(d)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise Stop(INTERNAL, f"{d} is not a directory owned by this user; remove it by hand")
        try:
            manifest = json.loads(read_bytes(os.path.join(d, "manifest.json")))
            files, pending, pid = manifest["files"], manifest.get("pending"), manifest.get("pid")
            if not isinstance(files, dict) or not all(safe_rel(r) for r in files):
                raise ValueError("bad file list")
        except FileNotFoundError:
            force_rmtree(d)  # killed while writing the backup: no mutation had been applied
            return
        except (OSError, ValueError, KeyError, TypeError) as err:
            raise Stop(INTERNAL, f"the stale backup {d} has an unusable manifest ({err}); inspect and remove it")
        if pid != os.getpid() and pid_alive(pid):
            raise Stop(INTERNAL, f"another mutation check (pid {pid}) is using {self.root}; backup {d}")
        restore = []
        for rel, want in files.items():
            try:
                got = sha256(read_bytes(self.path(rel)))
            except OSError:
                got = None
            if got == want:
                continue
            if isinstance(pending, dict) and pending.get("file") == rel and pending.get("sha256") == got:
                restore.append(rel)
                continue
            raise Stop(
                INTERNAL,
                f"{rel} differs from the backup of an earlier run and is not that run's mutation, "
                f"so it was left alone; compare it with {d}/files/{rel}, fix it, delete {d} and run again",
            )
        for rel in restore:
            data = read_bytes(os.path.join(d, "files", *rel.split("/")))
            if sha256(data) != files[rel]:
                raise Stop(INTERNAL, f"the backup copy of {rel} in {d} is damaged; restore it from version control")
            self.overwrite(rel, data)
        force_rmtree(d)  # also removes the scratch directory of the earlier run
        if restore:
            say(f"note: restored {len(restore)} file(s) mutated by an earlier run that did not finish")

    def begin(self):
        """Create the state directory (manifest, backup copies, scratch) before any go process runs."""
        d = self.stale_dir()
        try:
            os.makedirs(d, mode=0o700)
        except FileExistsError:
            raise Stop(INTERNAL, f"{d} appeared while this run started; another run may be active")
        self.state_dir = d
        self.tmp = os.path.join(d, "scratch")
        os.makedirs(os.path.join(self.tmp, "tmp"))
        self.write_manifest(None)

    # ---- steps

    def run_baseline(self):
        args = ["test", "-race", "-count=1", *self.pkg_args]
        say("baseline: go " + " ".join(args))
        start = time.monotonic()
        rc, text = self.go(args, BASELINE_TIMEOUT)
        if rc == 0:
            say(f"baseline: the suite passed in {time.monotonic() - start:.0f}s")
            return
        if rc is None:
            raise Stop(BASELINE_FAILED, f"the suite did not finish within {BASELINE_TIMEOUT} s; no mutation was applied")
        failing = sorted(set(FAIL_RE.findall(text)))
        shown = "failing tests: " + ", ".join(failing) if failing else tail(text)
        raise Stop(BASELINE_FAILED, f"go test exited with status {rc}; no mutation was applied\n{shown}")

    def load_registers(self):
        entries, seen = [], {}
        for n, pkg in enumerate(self.packages):
            out = os.path.join(self.tmp, f"register-{n}.json")
            args = ["test", "-count=1", "-run", "^TestSecurityRuleRegisterExport$", "./" + pkg, "-register.out=" + out]
            rc, text = self.go(args, EXPORT_TIMEOUT)
            if rc != 0:
                why = "timed out" if rc is None else f"failed (status {rc})"
                raise Stop(REGISTER_FAILED, f"{pkg}: the register export test {why}\n{tail(text)}")
            try:
                found = parse_register(json.loads(read_bytes(out)), pkg)
            except (OSError, ValueError) as err:
                raise Stop(REGISTER_FAILED, f"{pkg}: no usable register at the export path ({err})")
            for e in found:
                if e["id"] in seen:
                    raise Stop(REGISTER_FAILED, f"entry id {e['id']!r} is in both {seen[e['id']]} and {pkg}")
                seen[e["id"]] = pkg
            say(f"register: {pkg}: {len(found)} entries")
            entries += found
        if not entries:
            raise Stop(REGISTER_FAILED, "the registers hold no entries")
        self.total = len(entries)
        return entries

    def back_up(self):
        for pkg in self.packages:
            d = os.path.join(self.root, *pkg.split("/"))
            for name in sorted(os.listdir(d)):
                full = os.path.join(d, name)
                if name.endswith(".go") and stat.S_ISREG(os.lstat(full).st_mode):
                    self.originals[f"{pkg}/{name}"] = read_bytes(full)
        if not self.originals:
            raise Stop(INTERNAL, "no .go files to back up in " + ", ".join(self.packages))
        for rel, data in self.originals.items():
            target = os.path.join(self.state_dir, "files", *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(data)
        self.write_manifest(None)

    def write_manifest(self, pending):
        doc = {
            "pid": os.getpid(),
            "root": self.root,
            "files": {rel: sha256(data) for rel, data in self.originals.items()},
            "pending": pending,
        }
        target = os.path.join(self.state_dir, "manifest.json")
        with open(target + ".tmp", "w") as f:
            json.dump(doc, f)
        os.replace(target + ".tmp", target)

    def overwrite(self, rel, data):
        """Replace the content of a file in place, keeping its inode, mode and attributes."""
        with open(self.path(rel), "r+b") as f:
            f.write(data)
            f.truncate()

    def restore_file(self, rel):
        want = self.originals[rel]
        if read_bytes(self.path(rel)) != want:
            self.overwrite(rel, want)
            if read_bytes(self.path(rel)) != want:
                raise OSError(f"{rel} is not byte-identical to its original after a restore")

    def restore_all(self):
        problems = []
        for rel in self.originals:
            try:
                self.restore_file(rel)
            except OSError as err:
                problems.append(f"{rel}: {err}")
        return problems

    def cleanup(self):
        """Restore every file, then delete the backup and the scratch directory. Returns problems."""
        if self.cleaned:
            return []
        self.cleaned = True
        problems = self.restore_all()
        if self.tmp:
            force_rmtree(self.tmp)
        if self.state_dir and not problems:
            force_rmtree(self.state_dir)
        elif self.state_dir:
            problems.append(f"the backup of the original files is kept in {self.state_dir}")
        return problems

    def check_entry(self, entry):
        """Mutate, build, test and restore for one entry. Returns (status, reason)."""
        rel = entry["file"]
        pkg_dir = posixpath.dirname(rel)
        if not safe_rel(rel) or rel.endswith("_test.go") or pkg_dir not in self.packages or rel not in self.originals:
            return INVALID, f"{rel} is not a non-test .go file of a checked package"
        data = self.originals[rel]
        old = entry["old"].encode()
        at = data.find(old)
        if at < 0:
            return INVALID, f"the old text does not occur in {rel}"
        if data.find(old, at + 1) >= 0:
            return INVALID, f"the old text occurs more than once in {rel}"
        mutated = data[:at] + entry["new"].encode() + data[at + len(old):]
        start = time.monotonic()

        def left():
            return CHECK_TIMEOUT - (time.monotonic() - start)

        self.write_manifest({"file": rel, "sha256": sha256(mutated)})
        self.overwrite(rel, mutated)
        try:
            rc, text = self.go(["build", *self.pkg_args], left())
            if rc is None:
                return TIMEOUT, f"no result within {CHECK_TIMEOUT} s"
            if rc != 0:
                return INVALID, "the mutated packages do not build: " + build_summary(text)
            args = ["test", "-v", "-race", "-count=1", "-run", run_pattern(entry["tests"])]
            args += ["./" + entry["pkg"], f"-rapid.checks={RAPID_CHECKS}", "-rapid.nofailfile"]
            rc, text = self.go(args, left())
            if rc is None:
                return TIMEOUT, f"no result within {CHECK_TIMEOUT} s"
            return classify(set(entry["tests"]), rc, text)
        finally:
            self.restore_file(rel)
            self.write_manifest(None)

    def run_entries(self, entries):
        width = len(str(len(entries)))
        for n, entry in enumerate(entries, 1):
            start = time.monotonic()
            status, reason = self.check_entry(entry)
            self.results.append((entry["id"], status, reason))
            line = f"[{n:>{width}}/{len(entries)}] {status:<8} {entry['id']}  {time.monotonic() - start:.1f}s"
            say(line + (f"  {reason}" if reason else ""))

    # ---- report

    def report(self, reason, message, problems):
        say()
        say(f"exit reason: {reason}")
        for line in message.splitlines():
            say("  " + line)
        done = len(self.results)
        by = {s: [r for r in self.results if r[1] == s] for s in (CAUGHT, UNCAUGHT, TIMEOUT, INVALID)}
        if self.total:
            say(
                f"entries: {self.total} in the registers, {done} run, {len(by[CAUGHT])} caught, "
                f"{len(by[UNCAUGHT])} uncaught, {len(by[TIMEOUT])} timed out, {len(by[INVALID])} invalid, "
                f"{self.total - done} not run"
            )
        for status in (UNCAUGHT, TIMEOUT, INVALID):
            if by[status]:
                say(f"{status} ({len(by[status])}):")
                for ident, _, why in by[status]:
                    say(f"  {ident}: {why}")
        if problems:
            say("RESTORE PROBLEMS (source files may still be mutated):")
            for line in problems:
                say("  " + line)
        elif self.originals:
            say(f"source files: {len(self.originals)} .go files verified byte-identical to their content at start")
        return by

    def execute(self):
        previous = {}
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, self.on_signal)
        atexit.register(self.cleanup)
        reason, message = INTERNAL, ""
        try:
            self.check_preconditions()
            self.recover_stale()
            self.begin()
            self.env = {k: v for k, v in os.environ.items() if k not in STRIPPED_ENV}
            self.env.setdefault("DEVELOPER_DIR", DEVELOPER_DIR)
            self.env["TMPDIR"] = os.path.join(self.tmp, "tmp")
            self.env["RAPID_NOFAILFILE"] = "1"
            self.run_baseline()
            entries = self.load_registers()
            self.back_up()
            self.run_entries(entries)
            if self.interrupted:
                raise Interrupted()
            reason = COMPLETED
        except Stop as stop:
            reason, message = stop.reason, str(stop)
        except Interrupted:
            reason, message = INTERRUPTED, signal.Signals(self.interrupted).name
        except BaseException as err:  # an internal error must still restore and report
            traceback.print_exc(file=sys.stderr)
            reason, message = INTERNAL, f"{type(err).__name__}: {err}"
        finally:
            problems = self.cleanup()
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        by = self.report(reason, message, problems)
        if problems:
            return 2
        if reason == COMPLETED:
            return 0 if len(by[CAUGHT]) == self.total else 1
        if reason in (BASELINE_FAILED, REGISTER_FAILED):
            return 1
        if reason == INTERRUPTED:
            return 128 + self.interrupted
        return 2


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Apply each recorded mutation in turn and require a named test to fail.",
        epilog="Run it from the repository root. See the module docstring for the output and exit codes.",
    )
    parser.add_argument("--root", default=os.getcwd(), help="repository root (default: current directory)")
    parser.add_argument(
        "--package",
        action="append",
        metavar="REL_PATH",
        help="package directory below the root, repeatable (default: internal/policy and internal/capfs)",
    )
    args = parser.parse_args(argv)
    packages = []
    for p in args.package or DEFAULT_PACKAGES:
        norm = posixpath.normpath(p.replace(os.sep, "/"))
        if norm.startswith(("/", "..")) or norm == ".":
            parser.error(f"--package {p!r} must be a directory below the root")
        if norm not in packages:
            packages.append(norm)
    return Run(os.path.realpath(args.root), packages).execute()


if __name__ == "__main__":
    sys.exit(main())
