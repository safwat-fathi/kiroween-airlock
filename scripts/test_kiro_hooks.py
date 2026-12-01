"""Tests for the Kiro hook scripts in this directory.

Run:  python3 -m unittest discover -s scripts -p 'test_*.py'

Every fixture lives in a temporary directory, never in the repo. The scripts under test are
found through KIRO_SCRIPTS_DIR (default: this directory) so a mutation check can point the
suite at a copy with one rule removed.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.environ.get("KIRO_SCRIPTS_DIR") or HERE
MODULE = "example.test/m"
HOOK_EVENT = '{"hook_event_name": "PostFileSave", "cwd": "."}'


class HookTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="kiro-hook-test-")
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)

    def write(self, rel, content=""):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def go_module(self, files=None):
        self.write("go.mod", f"module {MODULE}\n\ngo 1.27\n")
        for rel, content in (files or {}).items():
            self.write(rel, content)

    def git(self, *args):
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.test",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.test",
        )
        subprocess.run(
            ["git", *args], cwd=self.root, env=env, check=True, capture_output=True
        )

    def git_repo(self, files=None):
        """Init a repo whose single commit holds `files`; later writes are changes since HEAD."""
        self.git("init", "-q")
        for rel, content in (files or {"README": "base\n"}).items():
            self.write(rel, content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")

    def run_script(self, name, stdin=HOOK_EVENT, env=None):
        path = os.path.join(SCRIPTS, name)
        cmd = ["sh", path] if name.endswith(".sh") else [sys.executable, path]
        full_env = dict(os.environ)
        full_env.update(env or {})
        return subprocess.run(
            cmd,
            cwd=self.root,
            input=stdin,
            capture_output=True,
            text=True,
            env=full_env,
            timeout=600,
        )

    def assertClean(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(proc.stdout + proc.stderr, "")


def pkg(name, *imports):
    """Go source for a package that blank-imports the given module-relative packages."""
    body = f"package {name}\n"
    if imports:
        body += "\nimport (\n"
        for imp in imports:
            body += f'\t_ "{MODULE}/{imp}"\n'
        body += ")\n"
    return body


def main_pkg(*imports):
    return pkg("main", *imports) + "\nfunc main() {}\n"


class LayeringTests(HookTestCase):
    SCRIPT = "kiro-layering-check.py"

    def test_no_go_mod_is_silent(self):
        self.assertClean(self.run_script(self.SCRIPT))

    def test_clean_layering_is_silent(self):
        self.go_module(
            {
                "internal/policy/p.go": pkg("policy"),
                "internal/capfs/c.go": pkg("capfs"),
                "internal/quota/q.go": pkg("quota"),
                "internal/journal/j.go": pkg(
                    "journal", "internal/capfs", "internal/quota", "internal/policy"
                ),
                "internal/p9fs/s.go": pkg("p9fs", "internal/policy", "internal/journal"),
                "internal/proto/p.go": pkg("proto"),
                "cmd/airlock/main.go": main_pkg("internal/p9fs", "internal/proto"),
                "cmd/airlock-init/main_linux.go": main_pkg("internal/proto"),
                "cmd/airlock-init/other.go": "//go:build !linux\n\npackage main\n\nfunc main() {}\n",
            }
        )
        self.assertClean(self.run_script(self.SCRIPT))

    def test_policy_importing_capfs_is_reported(self):
        self.go_module(
            {
                "internal/capfs/c.go": pkg("capfs"),
                "internal/policy/p.go": pkg("policy", "internal/capfs"),
            }
        )
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("internal/policy imports internal/capfs", proc.stderr)
        self.assertIn("may import no internal package", proc.stderr)

    def test_p9fs_importing_audit_is_reported(self):
        self.go_module(
            {
                "internal/audit/a.go": pkg("audit"),
                "internal/p9fs/s.go": pkg("p9fs", "internal/audit"),
            }
        )
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("internal/p9fs imports internal/audit", proc.stderr)

    def test_guest_only_file_importing_a_host_package_is_reported(self):
        # The linux-only file is invisible to a darwin `go list`; only the second pass sees it.
        self.go_module(
            {
                "internal/policy/p.go": pkg("policy"),
                "cmd/airlock-init/other.go": "//go:build !linux\n\npackage main\n\nfunc main() {}\n",
                "cmd/airlock-init/main_linux.go": main_pkg("internal/policy"),
            }
        )
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("cmd/airlock-init imports internal/policy", proc.stderr)

    def test_cmd_airlock_may_import_any_internal_package(self):
        self.go_module(
            {
                "internal/gate/g.go": pkg("gate"),
                "internal/vm/v.go": pkg("vm"),
                "cmd/airlock/main.go": main_pkg("internal/gate", "internal/vm"),
            }
        )
        self.assertClean(self.run_script(self.SCRIPT))

    def test_unknown_internal_package_is_reported(self):
        self.go_module({"internal/newthing/n.go": pkg("newthing")})
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("internal/newthing is not in the layering table", proc.stderr)

    def test_hook_event_on_stdin_is_ignored(self):
        self.go_module({"internal/policy/p.go": pkg("policy")})
        self.assertClean(self.run_script(self.SCRIPT, stdin="not json at all"))


def go_func(body):
    return f"package policy\n\nfunc f() {{\n\t{body}\n}}\n"


class ConfinementTests(HookTestCase):
    SCRIPT = "kiro-confinement-check.py"
    # internal/policy/ is scanned in full, whatever its git state.
    TARGET = "internal/policy/load.go"
    # The rest of internal/ and cmd/airlock/ is scanned only on lines added since HEAD.
    OTHER = "internal/audit/a.go"
    MARKER_RULE = "airlock:allow-host-fs is not allowed in internal/policy/"

    FLAGGED = [
        'os.Open("a")',
        'os.OpenFile("a", 0, 0)',
        'os.Stat("a")',
        'os.Lstat("a")',
        'os.ReadFile("a")',
        'os.ReadDir("a")',
        'os.WriteFile("a", nil, 0)',
        'os.Create("a")',
        'os.Mkdir("a", 0)',
        'os.MkdirAll("a", 0)',
        'os.Remove("a")',
        'os.RemoveAll("a")',
        'os.Rename("a", "b")',
        'os.Symlink("a", "b")',
        'os.Readlink("a")',
        'os.Chmod("a", 0)',
        "os.Chtimes(a, t, t)",
        'filepath.EvalSymlinks("a")',
        'filepath.Walk("a", nil)',
        'filepath.WalkDir("a", nil)',
        "_ = unix.O_NOFOLLOW",
    ]

    def test_outside_git_changed_lines_scope_is_silent(self):
        self.write(self.OTHER, go_func('os.ReadFile("a")'))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_outside_git_policy_violation_is_reported(self):
        self.write(self.TARGET, go_func('os.ReadFile("a")'))
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"{self.TARGET}:4:", proc.stderr)

    def test_committed_unchanged_policy_violation_is_reported(self):
        self.git_repo({self.TARGET: go_func('os.ReadFile("old")')})
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn(f"{self.TARGET}:4:", proc.stderr)

    def test_marker_in_policy_is_reported_on_its_own(self):
        self.git_repo()
        for body in (
            "_ = 1 // airlock:allow-host-fs reason",
            '_ = "airlock:allow-host-fs"',
            "// airlock:allow-host-fs reason",
        ):
            with self.subTest(body=body):
                self.write(self.TARGET, go_func(body))
                proc = self.run_script(self.SCRIPT)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"{self.TARGET}:4:", proc.stderr)
                self.assertIn(self.MARKER_RULE, proc.stderr)

    def test_marker_in_policy_does_not_silence_a_flagged_line(self):
        self.git_repo()
        for body in (
            'os.ReadFile("a") // airlock:allow-host-fs reason',
            '// airlock:allow-host-fs reason\n\tos.ReadFile("a")',
        ):
            with self.subTest(body=body):
                self.write(self.TARGET, go_func(body))
                proc = self.run_script(self.SCRIPT)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                lineno = 4 + body.count("\n")
                self.assertIn(f"{self.TARGET}:{lineno}:", proc.stderr)

    def test_clean_policy_tree_is_silent(self):
        clean = {
            self.TARGET: go_func("_ = 1"),
            "internal/policy/sub/s.go": go_func('_ = "os"'),
        }
        with self.subTest(git=False):
            for rel, content in clean.items():
                self.write(rel, content)
            self.assertClean(self.run_script(self.SCRIPT))
        with self.subTest(git=True):
            self.git_repo(clean)
            self.write("internal/policy/new.go", go_func("_ = 2"))  # untracked
            self.assertClean(self.run_script(self.SCRIPT))

    def test_policy_testdata_and_ignored_dirs_are_skipped(self):
        bad = go_func('os.ReadFile("a")')
        self.write("internal/policy/testdata/t.go", bad)
        self.write("internal/policy/_tmp/t.go", bad)
        self.write("internal/policy/.hidden/t.go", bad)
        self.assertClean(self.run_script(self.SCRIPT))

    def test_each_pattern_is_flagged_with_its_line_number(self):
        self.git_repo()
        for snippet in self.FLAGGED:
            with self.subTest(snippet=snippet):
                self.write(self.TARGET, go_func(snippet))
                proc = self.run_script(self.SCRIPT)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"{self.TARGET}:4:", proc.stderr)
                self.assertIn("airlock:allow-host-fs", proc.stderr)

    def test_marker_on_same_line_or_line_above_silences_outside_policy(self):
        self.git_repo()
        for body in (
            'os.ReadFile("a") // airlock:allow-host-fs reads the user config, not the project',
            '// airlock:allow-host-fs reads the user config, not the project\n\tos.ReadFile("a")',
        ):
            with self.subTest(body=body):
                self.write(self.OTHER, go_func(body))
                self.assertClean(self.run_script(self.SCRIPT))

    def test_marker_two_lines_above_does_not_count(self):
        self.git_repo()
        self.write(
            self.OTHER,
            go_func('// airlock:allow-host-fs reason\n\t_ = 1\n\tos.ReadFile("a")'),
        )
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"{self.OTHER}:6:", proc.stderr)

    def test_exempt_and_out_of_scope_paths_are_ignored(self):
        self.git_repo()
        bad = go_func('os.ReadFile("a")')
        self.write("internal/capfs/c.go", bad)
        self.write("internal/policy/load_test.go", bad)
        self.write("cmd/airlock-init/main.go", bad)
        self.write("internal/policy/notes.md", 'os.ReadFile("a")\n')
        self.write("scripts/tool.go", bad)
        self.assertClean(self.run_script(self.SCRIPT))

    def test_in_scope_neighbours_of_exempt_paths_are_flagged(self):
        self.git_repo()
        bad = go_func('os.ReadFile("a")')
        for rel in ("internal/capfs-extra/x.go", "cmd/airlock/main.go", "internal/audit/a.go"):
            with self.subTest(rel=rel):
                self.write(rel, bad)
                proc = self.run_script(self.SCRIPT)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(rel, proc.stderr)
                os.remove(os.path.join(self.root, rel))

    def test_o_nofollow_any_is_not_flagged(self):
        self.git_repo()
        self.write(self.TARGET, go_func("_ = unix.O_NOFOLLOW_ANY\n\t_ = oNofollowAny"))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_comments_are_not_flagged(self):
        self.git_repo()
        self.write(self.TARGET, go_func("// never call os.ReadFile( here\n\t_ = 1 // not os.Open( either"))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_only_added_lines_are_reported_outside_policy(self):
        self.git_repo({self.OTHER: go_func('os.ReadFile("old")')})
        with open(os.path.join(self.root, self.OTHER), "a", encoding="utf-8") as f:
            f.write("\nfunc g() {}\n")
        self.assertClean(self.run_script(self.SCRIPT))  # the old violation is not re-reported
        with open(os.path.join(self.root, self.OTHER), "a", encoding="utf-8") as f:
            f.write('\nfunc h() { os.Stat("new") }\n')
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        with open(os.path.join(self.root, self.OTHER), encoding="utf-8") as f:
            new_line = next(i for i, row in enumerate(f, 1) if 'os.Stat("new")' in row)
        self.assertEqual(new_line, 9)
        self.assertIn(f"{self.OTHER}:{new_line}:", proc.stderr)
        self.assertNotIn(f"{self.OTHER}:4:", proc.stderr)

    def test_deleted_file_is_ignored(self):
        bad = go_func('os.ReadFile("old")')
        self.git_repo({self.OTHER: bad, self.TARGET: bad})
        os.remove(os.path.join(self.root, self.OTHER))
        os.remove(os.path.join(self.root, self.TARGET))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_symlink_binary_and_huge_files_are_skipped(self):
        self.git_repo()
        target = self.write("elsewhere/real.go", go_func('os.ReadFile("a")'))
        os.makedirs(os.path.join(self.root, "internal/policy"), exist_ok=True)
        os.symlink(target, os.path.join(self.root, "internal/policy/link.go"))
        with open(os.path.join(self.root, "internal/policy/bin.go"), "wb") as f:
            f.write(b"\0" + go_func('os.ReadFile("a")').encode())
        self.write("internal/policy/huge.go", go_func('os.ReadFile("a")') + "// x\n" * 400000)
        self.assertClean(self.run_script(self.SCRIPT))

    def test_hook_event_on_stdin_is_ignored(self):
        self.git_repo()
        self.write(self.TARGET, go_func('os.ReadFile("a")'))
        proc = self.run_script(self.SCRIPT, stdin="not json at all")
        self.assertEqual(proc.returncode, 1, proc.stderr)


class SecretScanTests(HookTestCase):
    SCRIPT = "kiro-secret-scan.py"

    # Built at run time so this file never contains a literal key (the hook scans it too).
    SECRETS = {
        "Anthropic API key": "sk-" + "ant-" + "x" * 30,
        "OpenRouter API key": "sk-or-" + "v1-" + "0" * 40,
        "OpenAI-style API key": "sk-" + "a" * 32,
        "AWS access key id": "AK" + "IA" + "A" * 16,
        "Google API key": "AI" + "za" + "A" * 35,
        "GitHub token": "gh" + "p_" + "a" * 36,
        "GitHub fine-grained token": "github" + "_pat_" + "a" * 50,
        "Slack token": "xo" + "xb-" + "1" * 12,
        "private key block": "-----BEGIN " + "RSA PRIVATE KEY-----",
    }

    def test_outside_git_is_silent(self):
        self.write("a.txt", "key = " + self.SECRETS["GitHub token"] + "\n")
        self.assertClean(self.run_script(self.SCRIPT))

    def test_each_secret_kind_is_flagged_without_echoing_it(self):
        self.git_repo()
        for kind, secret in self.SECRETS.items():
            with self.subTest(kind=kind):
                self.write("notes/config.txt", f"first line\ntoken = {secret}\n")
                proc = self.run_script(self.SCRIPT)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("notes/config.txt:2:", proc.stderr)
                self.assertIn(kind, proc.stderr)
                self.assertNotIn(secret, proc.stdout + proc.stderr)

    def test_placeholder_is_not_flagged(self):
        self.git_repo()
        self.write(".env.example", "ANTHROPIC_API_KEY=airlock-placeholder-not-a-real-key\n")
        self.assertClean(self.run_script(self.SCRIPT))

    def test_marker_on_same_line_or_line_above_silences(self):
        self.git_repo()
        secret = self.SECRETS["GitHub token"]
        for content in (
            f"token = {secret}  # airlock:allow-secret fake fixture\n",
            f"# airlock:allow-secret fake fixture\ntoken = {secret}\n",
        ):
            with self.subTest(content=content):
                self.write("fixtures/f.txt", content)
                self.assertClean(self.run_script(self.SCRIPT))

    def test_marker_two_lines_above_does_not_count(self):
        self.git_repo()
        secret = self.SECRETS["GitHub token"]
        self.write("fixtures/f.txt", f"# airlock:allow-secret fake\nx = 1\ntoken = {secret}\n")
        self.assertEqual(self.run_script(self.SCRIPT).returncode, 1)

    def test_only_added_lines_are_scanned(self):
        secret = self.SECRETS["Slack token"]
        self.git_repo({"notes.md": f"old = {secret}\n"})
        with open(os.path.join(self.root, "notes.md"), "a", encoding="utf-8") as f:
            f.write("harmless line\n")
        self.assertClean(self.run_script(self.SCRIPT))  # the committed value is not re-reported
        with open(os.path.join(self.root, "notes.md"), "a", encoding="utf-8") as f:
            f.write(f"new = {secret}\n")
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("notes.md:3:", proc.stderr)
        self.assertNotIn("notes.md:1:", proc.stderr)

    def test_binary_and_symlinked_files_are_skipped(self):
        self.git_repo()
        secret = self.SECRETS["GitHub token"]
        with open(os.path.join(self.root, "blob.bin"), "wb") as f:
            f.write(b"\0" + secret.encode())
        outside = tempfile.TemporaryDirectory(prefix="kiro-hook-outside-")
        self.addCleanup(outside.cleanup)
        real = os.path.join(outside.name, "real.txt")  # outside the repo, so only the link can reach it
        with open(real, "w", encoding="utf-8") as f:
            f.write(secret + "\n")
        os.symlink(real, os.path.join(self.root, "link.txt"))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_tracked_file_changes_are_scanned(self):
        self.git_repo({"src/app.txt": "clean\n"})
        self.write("src/app.txt", "clean\nkey = " + self.SECRETS["AWS access key id"] + "\n")
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("src/app.txt:2:", proc.stderr)

    def test_hook_scripts_do_not_flag_themselves(self):
        self.git_repo()
        for name in sorted(os.listdir(SCRIPTS)):
            if name.endswith((".py", ".sh")):
                with open(os.path.join(SCRIPTS, name), encoding="utf-8") as f:
                    self.write(f"scripts/{name}", f.read())
        self.assertClean(self.run_script(self.SCRIPT))


class PnpmGuardTests(HookTestCase):
    SCRIPT = "kiro-pnpm-guard.py"

    def event(self, command, key="command"):
        return json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "execute_bash", "tool_input": {key: command}}
        )

    BLOCKED = [
        "npm install",
        "npx tsc",
        "cd x && npm i",
        "cd x; npx tsc",
        "sudo npm i",
        "sudo -E npm i",
        "FOO=1 npm i",
        "env -i FOO=1 npm i",
        "time npx foo",
        "/usr/local/bin/npm ci",
        "sh -c 'npm i'",
        'bash -lc "cd a && npm test"',
        "echo hi; npx y",
        "cd x\nnpm i",
        "true | npm i",
        "if true; then npm i; fi",
        "echo $(npm bin)",
        "echo `npm bin`",
        "(cd web && npm i)",
    ]
    ALLOWED = [
        "pnpm install",
        "pnpm dlx cowsay hi",
        "airlock run -- npm install",
        "airlock run --phase pkg:install -- npx tsc",
        "echo npm",
        'echo "run npm install"',
        'echo "a; npm i"',
        "echo 'a `npm i` b'",
        "grep -r npm .",
        'git commit -m "no npm; use pnpm"',
        "cat file | grep npm",
        "ls node_modules/.bin",
        "which pnpm",
        "command -v npm",
        'python3 -c "print(\'npm\')"',
        "cat <<'EOF' > notes.md\nuse npm install\nnpx foo\nEOF\nls",
        "cat <<-EOF\n\tnpm i\n\tEOF\npnpm i",
        "ls # npm i",
        "",
    ]

    def test_blocked_commands_exit_2_with_a_pnpm_hint(self):
        for command in self.BLOCKED:
            with self.subTest(command=command):
                proc = self.run_script(self.SCRIPT, stdin=self.event(command))
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("pnpm", proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_allowed_commands_pass_silently(self):
        for command in self.ALLOWED:
            with self.subTest(command=command):
                self.assertClean(self.run_script(self.SCRIPT, stdin=self.event(command)))

    def test_message_names_the_blocked_tool(self):
        self.assertIn("`npx`", self.run_script(self.SCRIPT, stdin=self.event("npx tsc")).stderr)
        self.assertIn("`npm`", self.run_script(self.SCRIPT, stdin=self.event("npm i")).stderr)

    def test_other_payload_shapes(self):
        cases = [
            (self.event("npm i", key="cmd"), 2),  # unknown key: every string in tool_input is checked
            (self.event(["npm", "i"]), 2),  # argv list
            (self.event(["echo", "a; npm i"]), 0),  # argv list keeps its quoting
            # only `command` is checked when present; other fields may mention npm freely
            (json.dumps({"tool_input": {"command": "pnpm i", "description": "npm i"}}), 0),
            ("npm i", 2),  # not JSON: stdin is the command
            ("pnpm i", 0),
            (json.dumps({"hook_event_name": "PreToolUse"}), 0),  # no tool_input
            (json.dumps({"tool_input": {"timeout": 5}}), 0),
            ("[1, 2]", 0),
        ]
        for stdin, want in cases:
            with self.subTest(stdin=stdin):
                self.assertEqual(self.run_script(self.SCRIPT, stdin=stdin).returncode, want)

    def test_unparseable_command_is_let_through_with_a_notice(self):
        proc = self.run_script(self.SCRIPT, stdin=self.event('echo "unterminated'))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("not checked", proc.stdout)

    def test_internal_error_fails_open_with_a_notice(self):
        proc = self.run_script(self.SCRIPT, stdin="[" * 200000)  # RecursionError inside json.loads
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("not checked", proc.stdout)


GOOD_TEST = 'package good\n\nimport "testing"\n\nfunc TestOK(t *testing.T) {}\n'
BAD_TEST = 'package bad\n\nimport "testing"\n\nfunc TestFails(t *testing.T) { t.Fatal("deliberate failure") }\n'
RACE_TEST = (
    "package race\n\nimport \"testing\"\n\n"
    "func TestRace(t *testing.T) {\n"
    "\tvar x int\n\tdone := make(chan bool)\n"
    "\tgo func() { for i := 0; i < 1000; i++ { x++ }; done <- true }()\n"
    "\tfor i := 0; i < 1000; i++ { x++ }\n\t<-done\n}\n"
)


class ScopedTestsTests(HookTestCase):
    SCRIPT = "kiro-scoped-tests.sh"

    def module_with_good_and_bad(self):
        """A committed module with a passing package and a failing one."""
        self.git_repo(
            {
                "go.mod": f"module {MODULE}\n\ngo 1.27\n",
                "internal/good/good.go": "package good\n",
                "internal/good/good_test.go": GOOD_TEST,
                "internal/bad/bad.go": "package bad\n",
                "internal/bad/bad_test.go": BAD_TEST,
            }
        )

    def append(self, rel, text):
        with open(os.path.join(self.root, rel), "a", encoding="utf-8") as f:
            f.write(text)

    def test_no_go_mod_is_silent(self):
        self.assertClean(self.run_script(self.SCRIPT))

    def test_git_repo_without_go_mod_is_silent(self):
        # a repo that has changed .go files but is not a Go module yet (this repo, today)
        self.git_repo({"tools/x.go": "package x\n"})
        self.append("tools/x.go", "\n// edited\n")
        self.assertClean(self.run_script(self.SCRIPT))

    def test_non_go_changes_do_not_trigger_tests(self):
        self.module_with_good_and_bad()
        self.write("internal/bad/NOTES.md", "changed\n")  # untracked, in the failing package's directory
        self.append("go.mod", "\n// edited\n")
        self.assertClean(self.run_script(self.SCRIPT))

    def test_go_mod_without_git_is_silent(self):
        self.go_module({"internal/bad/bad_test.go": BAD_TEST, "internal/bad/bad.go": "package bad\n"})
        self.assertClean(self.run_script(self.SCRIPT))

    def test_no_changes_runs_nothing(self):
        self.module_with_good_and_bad()  # the failing package is committed and untouched
        self.assertClean(self.run_script(self.SCRIPT))

    def test_only_changed_packages_are_tested(self):
        self.module_with_good_and_bad()
        self.append("internal/good/good.go", "\n// edited\n")
        self.assertClean(self.run_script(self.SCRIPT))  # the untouched failing package did not run

    def test_failure_in_a_changed_package_is_reported(self):
        self.module_with_good_and_bad()
        self.append("internal/bad/bad.go", "\n// edited\n")
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("go test -race failed", proc.stderr)
        self.assertIn("deliberate failure", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_untracked_package_is_tested(self):
        self.module_with_good_and_bad()
        self.write("internal/fresh/fresh.go", "package bad\n")
        self.write("internal/fresh/fresh_test.go", BAD_TEST)
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("internal/fresh", proc.stderr)

    def test_deleting_a_source_file_is_tested(self):
        self.module_with_good_and_bad()
        # commit a state where the test depends on good.go, then delete good.go
        self.write("internal/good/good.go", "package good\n\nfunc Helper() {}\n")
        self.write(
            "internal/good/good_test.go",
            GOOD_TEST.replace("TestOK(t *testing.T) {}", "TestOK(t *testing.T) { Helper() }"),
        )
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "second")
        os.remove(os.path.join(self.root, "internal/good/good.go"))
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("Helper", proc.stderr)

    def test_deleted_directory_is_skipped(self):
        self.module_with_good_and_bad()
        for name in ("bad.go", "bad_test.go"):
            os.remove(os.path.join(self.root, "internal/bad", name))
        os.rmdir(os.path.join(self.root, "internal/bad"))
        self.assertClean(self.run_script(self.SCRIPT))

    def test_race_detector_is_on(self):
        self.module_with_good_and_bad()
        self.write("internal/race/race.go", "package race\n")
        self.write("internal/race/race_test.go", RACE_TEST)
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("DATA RACE", proc.stderr)

    def test_testdata_directories_are_skipped(self):
        self.module_with_good_and_bad()
        self.write("internal/good/testdata/broken/x.go", "package broken\n\nfunc (\n")
        self.assertClean(self.run_script(self.SCRIPT))

    def test_long_failure_output_is_trimmed_to_the_tail(self):
        self.module_with_good_and_bad()
        noisy = (
            'package noisy\n\nimport "testing"\n\nfunc TestNoisy(t *testing.T) {\n'
            '\tfor i := 0; i < 300; i++ {\n\t\tt.Logf("line %d", i)\n\t}\n\tt.Fatal("done")\n}\n'
        )
        self.write("internal/noisy/noisy.go", "package noisy\n")
        self.write("internal/noisy/noisy_test.go", noisy)
        proc = self.run_script(self.SCRIPT)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertLessEqual(len(proc.stderr.splitlines()), 82)
        self.assertIn("line 299", proc.stderr)
        self.assertNotIn("line 0\n", proc.stderr)

    def test_hook_event_on_stdin_is_ignored(self):
        self.module_with_good_and_bad()
        self.append("internal/good/good.go", "\n// edited\n")
        self.assertClean(self.run_script(self.SCRIPT, stdin="not json at all"))


if __name__ == "__main__":
    unittest.main()
