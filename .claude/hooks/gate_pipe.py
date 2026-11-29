#!/usr/bin/env python3
"""PreToolUse(Bash) hook: block a git commit/merge/push chained on a gate
whose exit status is lost.

`just check | tail && git commit` commits on a red gate (the pipe's exit is
tail's); `just ccn; git commit` ignores the gate. Exit 2 blocks the call and
shows stderr to the agent (Claude Code hook protocol).
"""

import json
import re
import shlex
import sys

GATE = re.compile(r"test[\w-]*|ninja|ccn|check|lint")
# git, its global options (-C/-c take a value), then the subcommand, as \0-joined words
GIT = re.compile(
    r"(?:^|\0)git(?:\0-[Cc]\0[^\0]*|\0-[^\0]*)*\0(?:commit|merge|push)(?:\0|$)"
)
SEPS = {";", "&&", "||", "&"}
# the body (after the opener line) through its terminator line; "<<-" allows tabs
HEREDOC = re.compile(
    r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n(?:.*?\n)??\t*\2[ \t]*(?=\n|$)", re.S
)
QUIET = re.compile(r"--quiet|--silent|-[a-zA-Z]*q[a-zA-Z]*")
MESSAGE = (
    "blocked: git commit/merge/push chained on a gate whose exit status is "
    "lost (piped into tail/head/grep without -q, or joined with `;`). Use the "
    'guarded `if just test-fast 2>&1 | grep -q "all tests passed" && ...; '
    "then git commit ...; fi` form in .claude/rules/build-and-verify.md."
)


def tokens(cmd):
    cmd = HEREDOC.sub(r"\3", cmd).replace("\n", " ; ")
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(filter(None, (t.strip("()") for t in lex)))  # ");" -> ";"


def stages(words):
    out = [[]]
    for w in words:
        if w == "|":
            out.append([])
        else:
            out[-1].append(w)
    return out


def statements(toks):
    """[(separator before, [stage words, ...], starts with then), ...]"""
    out, sep, cur = [], ";", []
    for t in toks + [";"]:
        if t in SEPS:
            out.append((sep, stages(cur), cur[:1] == ["then"]))
            sep, cur = t, []
        else:
            cur.append(t)
    return out


def follows(words, prog, pred):
    return any(words[i] == prog and pred(words[i + 1]) for i in range(len(words) - 1))


def is_gate(words):
    return follows(words, "just", GATE.fullmatch)


def is_git(words):
    return bool(GIT.search("\0".join(words)))


def masks(stage):
    """A trailing tail/head, or grep without -q, owns the pipeline's exit."""
    name = next(iter(stage), "")
    return name in ("tail", "head") or (name == "grep" and not quiet(stage))


def quiet(stage):
    return any(map(QUIET.fullmatch, stage))


def piped_gate(stgs):
    return any(map(is_gate, stgs[:-1])) and masks(stgs[-1])


def chained(gate, sep):
    return gate and sep == ";"


def flags(stmts):
    """Yield (git, piped, semi) per statement; `then` re-guards a `;`."""
    piped = semi = gate = False
    for sep, stgs, then in stmts:
        semi = (semi | chained(gate, sep)) and not then
        yield any(map(is_git, stgs)), piped, semi
        piped |= piped_gate(stgs)
        gate = any(map(is_gate, stgs))


def hit(git, piped, semi):
    return git and (piped or semi)


def blocked(cmd):
    try:
        return any(hit(*f) for f in flags(statements(tokens(cmd))))
    except ValueError:  # unbalanced quotes: let the shell report it
        return False


def main():
    if blocked(json.load(sys.stdin)["tool_input"]["command"]):
        print(MESSAGE, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
