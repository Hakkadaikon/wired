---
description: Never commit unless the three-point gate (test + freestanding build + CCN) all pass AND object count equals source count. Before pushing, also check every job in .github/workflows/ that your diff's file types can affect.
appliesTo: before every commit, after editing any C source under src/, before reporting a domain "done", before every push to main
alwaysApply: true
---

# Build & verification gate

This repo has been corrupted by partial green judgements: a passing `just test`
that was stale, a `| tail` that swallowed a CCN failure, a `just check` that
omitted the freestanding build. Every shortcut below is a real failure that
shipped to `main`. Do not repeat them.

## The three-point gate is NOT the whole CI — check the workflow list too

The three-point gate below catches most logic/build regressions, but it is a
LOCAL SUBSET of `.github/workflows/`. A fully green three-point gate has still
shipped a red CI run to `main` (2026-07-05): `ci.yml` also runs `fmt-check`
(`clang-format --dry-run --Werror`) and `lint` (clang-tidy), neither of which
`just test`/`just ninja`/`lizard` exercises; `docs.yml` runs `just docs`
(doxygen, `WARN_AS_ERROR`) on every push to `main` and is a SEPARATE workflow
the three-point gate never touches at all.

Before pushing (not just before committing), run this once per session (or
whenever `.github/workflows/*.yml` might have changed) and match your diff's
file types against it:

```sh
find .github/workflows -type f
```

As of writing, the jobs are:

| Workflow  | Job(s)                          | Triggers on                       | Local equivalent |
|-----------|----------------------------------|------------------------------------|-------------------|
| `ci.yml`  | `fmt-check`                      | any `.c`/`.h` touched              | `just fmt-check` (needs the pinned clang-format — see caveat below) |
| `ci.yml`  | compile (`just ninja`)           | any `src/**/*.c`                   | part of the three-point gate |
| `ci.yml`  | wire-check (`just wire-check`)   | any `src/**/*.c`, `tests/run.c`    | `just wire-check` (after `just ninja`; the count check below plus run.c include coverage) |
| `ci.yml`  | test (`just test`)               | any `src/**/*.c`, `tests/**/*.c`   | part of the three-point gate |
| `ci.yml`  | ccn (`just ccn`)                 | any `src/**/*.c`                   | part of the three-point gate |
| `ci.yml`  | lint (`just lint`, clang-tidy)   | any `src/**/*.c`                   | `just lint` (needs the pinned clang-tidy — same caveat) |
| `ci.yml`  | sanitize (job): `just test-san`, `just ninja san` + guide runner | every push | `just test-san` (ASan+UBSan unity test, several times slower than `test`), `just san-check` (needs go + node 22); CI only, not part of the local gate |
| `ci.yml`  | fuzz smoke (`just fuzz-smoke`)   | any `src/**/*.c`, `fuzz/**`        | `just fuzz-smoke` (clang + libFuzzer/ASan; a `src/` API signature change can break a `fuzz/*.c` harness the three-point gate never compiles — this shipped red to `main` on 2026-08-21) |
| `ci.yml`  | halstead-check, py-check, sh-check | `src/**`, `examples/**`, `scripts/**`, `*.sh`, `justfile` | `just halstead-check`, `just py-check` (also runs `just view-check`, below), `just sh-check` (pinned ruff/shellcheck/just in the devShell; the host's `just` formats the justfile differently -- use `nix develop -c just --fmt --unstable`) |
| `ci.yml`  | chat-layers (`just chat-layers`)  | any `examples/moqt_chat/server/**`    | `just chat-layers` (`scripts/chat_layers.sh`: moqt_chat server layering — includes point downward only, `_impl.h` stays in its layer, argv/env in main.c+cli/, hub/run-opt in srv/+main.c) |
| `ci.yml`  | js (job) | `examples/moqt_chat/frontend/**`, `examples/moqt_chat/e2e/**` | `just js-check` (needs both node_modules installed) |
| `docs.yml`| build+deploy (`just docs` + guide `pnpm build`) | any push to `main` (struct/enum/fn doc comments in `src/**/*.h`, anything under `guide/`) | `just docs` (doxygen; pure-hosted, usually runnable without nix — see below); `cd guide && pnpm build` |
| `guide.yml`| site (`pnpm lint/check/test/build/test:dist`) | any `guide/**` | `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build && pnpm test:dist` |
| `guide.yml`| snippets (runner vs `golden.txt`) | any `src/**`, `guide/**`, `scripts/gen_ninja.sh` | `just guide-verify` (an SDK log/behavior change that alters a page's output fails here; update the golden with `node runner/run.ts --update <id>` and review the diff) |

(`examples.yml`, `interop-image.yml`, `fuzz.yml`, `coverage.yml`,
`comparison.yml`, and `xdp.yml` (AF_XDP over a veth pair, `sudo sh
scripts/xdp_smoke.sh`; root only, not runnable in a sandbox) also exist —
run `find .github/workflows -type f` and match your diff rather than
trusting this table to stay complete.)

If your diff touches `src/**/*.h` (adding/renaming a struct or union member,
a public function, an enum) or any `.c`/`.h` formatting, do not stop at the
three-point gate — also run `just docs` locally (doxygen has no libc-free
constraint and commonly runs outside `nix develop`) and, when possible,
`just fmt-check`/`just lint` through the pinned toolchain before pushing.

### When the sandbox blocks `nix develop`

`nix develop` needs to write `~/.cache/nix/fetcher-locks/*.lock`; some sandboxed
execution environments deny that write even though the file itself is
writable, so `nix develop -c <recipe>` fails with a "Read-only file system"
error that has nothing to do with the repo. When this happens:

- Do NOT trust a host-installed `clang-format`/`clang-tidy` to match the pinned
  version in `flake.lock` — a version skew silently reformats or reflows
  differently (2026-07-05: local 18.1.3 vs. CI's newer pin disagreed on a
  doc-comment's line-wrap). If you must format by hand, copy the EXACT
  layout (spacing, wrap column, line breaks) of the nearest existing sibling
  declaration instead of composing your own — do not trust your own comment
  formatting to survive `fmt-check` unverified.
  - Concretely: prefer a plain preceding `/** ... */` block over `/**< ... */`
    inline trailing form when adding one new struct member near existing
    ones — the trailing form's column alignment is what disagreed across
    clang-format versions last time.
  - When joining a doc comment onto one line, avoid landing on exactly 80
    columns — that boundary case re-broke fmt-check across versions. Keep the
    joined line at 79 columns or less.
- Before committing any diff produced by `just fmt` / `clang-format -i`, run
  `clang-format --version` and compare it against the flake pin. A host 18.x
  once "formatted" the tree by UNDOING the pinned layout and CI rejected every
  file; the fastest recovery from that state is reverting to the last CI-green
  commit, not hand-fixing forward.
- Batch-format ONLY `*.c`/`*.h`: filter the file list by extension before
  passing it to `xargs clang-format -i`. A batch run once caught
  `run_endpoint.sh` and rewrote it as C — and the three-point gate never
  inspects `.sh`, so 4 commits shipped before anyone noticed. Any time a shell
  script was touched in a formatting pass, run `sh -n <file>` immediately.
- `just docs` (doxygen) has no `-ffreestanding`/libc constraint, so it is far
  more likely to run with a bare host `doxygen` than the clang-format/clang-tidy
  jobs are. Try it directly before assuming it needs `nix develop`.
- If neither can be verified locally, say so explicitly, push, and watch the
  actual workflow run (`gh run list` / `gh run view --log-failed`) rather than
  declaring the change done on the three-point gate alone.

## The three-point gate (all must pass, every commit)

A commit is allowed only when ALL THREE are green in the SAME working tree:

1. `just test-fast` — hosted sharded parallel build (run.c's include list
   split into shard TUs by `scripts/gen_shards.py`), all tests pass
   (assertions on). Same tests and same "all tests passed" output as
   `just test`, ~3x faster.
2. `just ninja` — every `src/**/*.c` compiles `-ffreestanding -nostdlib
   -Werror` to a path-qualified `build/<path>.o`. (This is the raw compile
   step. `just build` = `fmt` + `ninja` + `lint`; the gate uses `ninja`
   directly so formatting side effects and the lint run (~2 minutes
   from clean, parallel and incremental) stay out of the per-commit gate. `just lint` is fatal on any warning
   (`--warnings-as-errors='*'`) and CI runs it, so run it before pushing
   when the diff touches `src/**/*.c` or `.h`.)
3. `just ccn` — exits 0 (every function CCN ≤ 3).

Plus the count check (see below). Run them as a single guarded command so a
red result physically cannot reach `git commit`:

```sh
if just test-fast 2>&1 | grep -q "all tests passed" \
   && just ninja >/dev/null 2>&1 \
   && just ccn; then
    git commit -m "..."
fi
```

### test-fast vs test: the collision blind spot

The single-TU `just test` is what CI runs, and it is the ONLY build that
sees a `static`/`typedef`/macro collision between any two files in the repo
(naming-and-unity-build.md) — `test-fast`'s shard TUs can keep the colliding
pair in different shards, so a locally green `test-fast` can still turn CI
red on a name collision. Public-symbol duplicates ARE still caught (they
collide at link). When a diff introduces any new symbol name, grep first as
naming-and-unity-build.md requires, or run the full `just test` once before
pushing. `just test` remains correct anywhere `test-fast` is named here —
it is the stronger, slower form of the same leg.

## Why each rung exists (each is a logged failure)

- **`just test` alone is not enough** (#7b/#12): hosted test build and the
  freestanding build enable different warnings. `!peer_spin & 1` passed the
  test build but `just build` rejected it under `-Wlogical-not-parentheses`.
  A freestanding-only error reached `main` because the gate lacked `just build`.
- **CCN on a subset lies** (#12/#16): gating with `just ccn src/<file>.c`
  (MYFILES-only) marks code "green" that the unity build never even compiled.
  The gate is a bare `just ccn` over the whole tree.
- **Stale `just test`** (#12): when wiring silently fails, `just test` keeps
  reporting the OLD green. 138 tests / 48 sources were committed un-built.

## Never do this

- Running `lizard`, `ninja`, `clang`, `clang-format` or `clang-tidy`
  directly on the repo. Every repo build and check goes through a just
  recipe, which pins the flags, regenerates `build.ninja`, and reroutes
  through the nix devShell where the tool version matters:
  `just ccn [files]`, `just ninja [targets]` (e.g. one object
  `build/src/<path>.o`, `examples/<name>/wired_server`, `guide`),
  `just fmt` / `just fmt-check`, `just lint`. A bare tool call drifts from
  what CI runs (other flags, a stale `build.ninja`, a host tool version).
  A throwaway harness in `$TMPDIR` that is not part of the repo is not a
  repo build.
- `just check 2>&1 | tail && git commit` — the pipe's exit is `tail`'s, so a
  CCN-red `just check` still commits (#7, recurred 3×). NEVER pipe a gate into
  `tail`/`head`/`grep` and then `&&` a commit on the pipe's exit. Use `grep -q`
  for the truthy text AND the tool's own exit, as shown above.
- Chaining gate and commit with `;` (`just check; git commit`) — `;` ignores
  the failure of the gate (#7). Use `&&` / `if`, never `;`.
- The same trap applies to git operations, not just the gate:
  `git merge --ff-only | tail -2 && <next step>` continues on a FAILED merge
  because the pipe's exit is `tail`'s (this exact line bit us on 2026-07-03).
  Never pipe any command whose failure must stop the flow into
  `tail`/`head`/`grep` before `&&`.
- Running the whole `just ccn` while parallel coders have half-written files in
  `src/` — lizard walks all of `src/` and a coder's in-progress `retry.c` (CCN 6)
  fails YOUR green diff (#5). During parallel work, measure only your own file
  with `just ccn src/<dir>/<file>.c`; run the full `just ccn` gate
  only after all coders report done.

## Count check: objects must equal sources

After any wiring change, verify nothing was dropped from the build:

```sh
[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]
```

- These counts MUST be equal (#12/#15). A mismatch means a source is not being
  compiled — wiring is broken.
- Count `build/src` specifically, not all of `build`: `build/shards/` holds
  the test-fast shard objects, which are not freestanding objects and would
  skew the count.
- The count is only trustworthy because `build` emits `build/<full/path>.o`
  preserving directory structure. Do NOT change the build recipe to drop bare
  `<basename>.o` into one dir: `control.c`/`frame.c`/`grease.c`/`vneg.c` share
  basenames and would overwrite each other, silently breaking the count and
  hiding wiring gaps (#15). If you make a count a gate, first guarantee the
  counting method cannot collapse on collisions.

## Uninitialized memory: check it before it hangs you

Freestanding code gets no implicit zeroing, and 7 fixes (including a
non-deterministic `just test` hang from an uninitialized accumulator, #35) were
made only AFTER the symptom hit. Don't wait for the symptom: after wiring a new
domain, run the test binary once under valgrind `--track-origins=yes`. Any
non-deterministic hang or "sometimes passes" is treated as uninitialized/UB
first, concurrency second.

### Size the valgrind run to the machine

Whether that run is possible depends on the machine. On a 4-core / 3.9 GB
box, `valgrind --track-origins=yes` on a whole test binary (`quic_test_room`)
neither finished in 900 s nor stayed in memory: RAM and the 2 GB of swap
filled, the load went past 100 with every task blocked on I/O, ssh stopped
answering, and the machine had to be rebooted (2026-12-11). No OOM kill
fired, so nothing stopped it.

- Look first: `nproc`, `free -m`, and the size of the binary's static data
  (the chat fixtures alone are tens of MiB of BSS; memcheck's shadow memory
  multiplies what the program touches).
- Run it inside a memory cap, never bare, so a runaway is killed instead of
  taking the machine down:
  ```sh
  systemd-run --user --scope -p MemoryMax=<about half of RAM> \
    -p MemorySwapMax=200M -- timeout 900 valgrind --track-origins=yes <binary>
  ```
  The same cap is what the e2e browser runs use on that box. A valgrind run
  that dies under the cap did not pass: say "not run", not "clean".
- When the whole binary does not fit, do not retry it. Check a small harness
  in `$TMPDIR` that holds only the new domain, or read every new local
  struct and buffer for full initialization and let CI's `sanitize` job
  (`just test-san`, ASan + UBSan) be the run-time check. Record which of the
  three was done.
- The same goes for `just test-san` / `just san-check` and for anything that
  starts several headless browsers: on a small machine run one of them at a
  time, with no build alongside, and under the cap.
- Tell a subagent the limit in its brief. A brief that only says "run
  valgrind" is how the run above started.

## libc independence is proven by the freestanding build

`just ninja` compiling every `.c` under `-ffreestanding -nostdlib` IS the
proof that `src/` depends on no libc (`just build` runs this plus `fmt` and
`lint`). Do not add standard headers to make a file compile; fix the code. See
naming-and-unity-build.md for what `src/` may use.

## freestanding runtime gotchas (examples/, self-`_start`)

When code provides its own `_start` (no crt):

- Add `__attribute__((force_align_arg_pointer))` to the entry. `_start` is
  entered with RSP%16==0 but the C ABI assumes %8 after a `call`; SSE
  instructions (e.g. in x25519) segfault on the misalignment (#24a).
- A buffer passed to a view-based (non-copying) API — e.g. a cert DER handed to
  `sdrv_init` which holds it as a view — must outlive the call. Define it in the
  CALLER's scope, not a helper's local, or it dangles the moment the helper
  returns (#24b).

## Stored views are checked, not reviewed

`just view-check` (`scripts/viewcheck.py`, run by `just py-check` in CI)
fails when a struct reachable from the SDK's long-lived state (the env, the
run's cfg and opt, the MoQT hub, a connection's server and TLS driver)
stores a view — `wired_span`, `wired_mspan`, `u8*`, `char*` — whose member
is not named with a storage class in the `views:` part of the comment above
it (`views: certs=own|env, raw_alpns=caller`; classes static, env, slot,
own, caller), or when a function assigns a local array into such a member.
A new view member on those structs therefore needs its own entry; a
deliberate exception ends its line with `view-ok: <reason>`. Under the
pinned clang, `wired_span_of` / `wired_mspan_of` carry `lifetimebound`, so
returning a view of a local array is a compile error
(`-Wreturn-stack-address`, on by default, fatal under `-Werror`).
