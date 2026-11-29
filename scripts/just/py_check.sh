#!/bin/sh
# Python under scripts/ and .claude/hooks/: ruff lint and format, the
# stdlib-unittest suite in tests/scripts/, CCN <= 3 (lizard; its nesting
# depth is not reliable for Python, so not checked), the vuln-ledger check
# (row rules plus reach.py) and the stored-view check
# (scripts/viewcheck.py). Halstead is part of `just halstead-check`.
. scripts/just/lib.sh
nix_reexec "$0" "$@"
set -eu
ruff check scripts tests/scripts .claude/hooks
ruff format --check scripts tests/scripts .claude/hooks
python3 -m unittest discover tests/scripts
lizard scripts .claude/hooks --CCN 3 -w
python3 scripts/vulnaudit/ledger_check.py docs/security/vuln-ledger.md
python3 scripts/viewcheck.py
