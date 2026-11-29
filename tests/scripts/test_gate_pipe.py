"""Tests for .claude/hooks/gate_pipe.py (run: python3 -m unittest discover tests/scripts)."""

import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
HOOK = ROOT / ".claude" / "hooks" / "gate_pipe.py"
sys.path.insert(0, str(HOOK.parent))

import gate_pipe  # noqa: E402

ACCEPT = [
    'if just test-fast 2>&1 | grep -q "all tests passed" \\\n'
    "   && just ninja >/dev/null 2>&1 \\\n"
    '   && just ccn; then\n    git commit -m "x"\nfi',
    'just test 2>&1 | grep -q "all tests passed" && git commit -m x',
    "nix develop -c just test 2>&1 | grep -qF passed && git commit -m x",
    "just ninja && just ccn && git commit -m x",
    "just test-fast 2>&1 | tail -5",
    "just ccn; git status",
    "git log | head -3 && git commit -m x",
    "just fmt | tail -2 && git commit -m x",
    'git commit -m "just test | tail && git commit"',
    "echo 'unterminated",
    "cat > f <<EOF\njust ccn | tail\ngit commit -m x\nEOF\ngit status",
    "python3 - <<'PY'\nprint('just ccn'); import os\nPY\njust ccn && git commit -m x",
    "cat <<-EOF\n\tjust ccn; git commit -m x\n\tEOF",
    'echo "git commit" | tail',
]

REJECT = [
    "just check 2>&1 | tail && git commit -m x",
    "just test-fast 2>&1 | tail -3 && git commit -m x",
    "just ninja | head && git merge --ff-only topic",
    'just test | grep "all tests passed" && git push',
    "nix develop -c just lint 2>&1 | tail -1 && git commit -m x",
    "just ccn | tail; git commit -m x",
    "just ccn; git commit -m x",
    "just check; echo done; git commit -m x",
    "just test | tail -1 && echo ok && git commit -m x",
    "(just ccn | tail); git commit -m x",
    "just ccn | tail && git -C /repo commit -m x",
    "just ccn; git -c user.name=x --no-pager commit -m x",
    "cat <<EOF\nbody\nEOF\njust ccn | tail && git commit -m x",
]


class GatePipeTest(unittest.TestCase):
    def test_accept(self):
        for cmd in ACCEPT:
            with self.subTest(cmd=cmd):
                self.assertFalse(gate_pipe.blocked(cmd))

    def test_reject(self):
        for cmd in REJECT:
            with self.subTest(cmd=cmd):
                self.assertTrue(gate_pipe.blocked(cmd))

    def run_hook(self, cmd):
        stdin = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
        return subprocess.run(
            [sys.executable, str(HOOK)], input=stdin, capture_output=True, text=True
        )

    def test_protocol_blocks_with_exit_2(self):
        res = self.run_hook("just ccn | tail && git commit -m x")
        self.assertEqual(res.returncode, 2)
        self.assertIn("build-and-verify.md", res.stderr)

    def test_protocol_allows_with_exit_0(self):
        res = self.run_hook("just ccn && git commit -m x")
        self.assertEqual((res.returncode, res.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
