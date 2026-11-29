"""Dead-pointer check for every vuln-ledger row (#324/#339): each file an
`Our code` cell cites exists, and each `path:symbol` names a symbol that file
defines (a reach.Tree supplies the files and per-file definitions).
"""

import re

PATH = re.compile(r"[\w./-]+\.[ch]\b")
# `path:sym`, `path:a/b`, `path:a, b`; an item followed by `/` or `.` is the
# next path, not a symbol, and `path: prose` (a space after ':') is no pointer
_ITEM = r"[A-Za-z_]\w*(?![\w./])"
_POINTER = re.compile(rf"([\w./-]+\.[ch]):({_ITEM}(?:\s*[,/]\s*{_ITEM})*)")


def _same(f, path):
    """A cited path may be repo-relative or a unique-enough tail
    (`srvloop/dispatch_max.c`, `srvrun_dcid.c`)."""
    return f == path or f.endswith("/" + path)


def _exists(tree, path):
    return any(_same(f, path) for f in tree.files)


def _pointers(text):
    """(path, symbol) for each `path:symbol` in an `Our code` cell."""
    return [
        (m.group(1), s)
        for m in _POINTER.finditer(text)
        for s in re.split(r"[\s,/]+", m.group(2))
    ]


def _defines(tree, path, sym):
    return any(sym in tree.defined[f] for f in tree.defined if _same(f, path))


def _missing(tree, text):
    return [
        f"cited file missing: {p}" for p in PATH.findall(text) if not _exists(tree, p)
    ]


def _dangling(tree, path, sym):
    # a missing file is reported once, by _missing
    return _exists(tree, path) and not _defines(tree, path, sym)


def _undefined(tree, text):
    return [
        f"{p} does not define {s}" for p, s in _pointers(text) if _dangling(tree, p, s)
    ]


def pointer_errors(tree, text):
    """Dead pointers on any row: a missing file, or a `path:symbol` whose
    file does not define the symbol (#324/#339)."""
    return _missing(tree, text) + _undefined(tree, text)
