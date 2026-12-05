# Frontier Architecture Synthesis: Beyond Regex & Per-Function CC (`2026-12`)

Synthesized from three independent `claude --model fable` red-team/invention sessions and a 2024–2026 program-analysis literature survey.

---

## 1. Verified False Positives Fixed Immediately (`b912ac6`)

Fable #1 ran every Loki Python/deadcode rule against live test cases and caught 7 real false positives — all fixed with regression tests in [src/py_audit_rules.rs](file:///home/bryan/Projects/personal/loki/src/py_audit_rules.rs), [src/py_pr_rules.rs](file:///home/bryan/Projects/personal/loki/src/py_pr_rules.rs), [src/deadcode.rs](file:///home/bryan/Projects/personal/loki/src/deadcode.rs), and [src/testgate.rs](file:///home/bryan/Projects/personal/loki/src/testgate.rs):

1. `wide-tuple-return` firing on `return "SELECT a, b, c, d FROM t"` (commas inside string literals).
2. `py-lambda-dispatch-table` firing on `opener = '{'` followed by `sorted(key=lambda ...)` (braces inside strings).
3. `py-bug-exception-masked` firing on `except (TypeError, ValueError):` and `isinstance(exc, (TypeError, ValueError))`.
4. `py-count-is-not-none` firing on `max_count: int | None` optional parameters.
5. `py-float-nonfinite` / `py-kwarg-flag-bypass` matching substrings (`rate` in `generate_config`, `api` in `capital/`).
6. `unwired-function` cutting Python floor division `n // _per_page(cfg)` at `//` and flagging Go cross-file package funcs.
7. `is_test_path` matching `app/testimonials/views.py` via `/test`.

---

## 2. Five Genuinely Novel Non-Regex Architectures for Loki

### A. Gauge-Invariant Complexity (`src/cc_gauge.rs`, `<2 ms` write-time)
- **Root flaw solved:** Per-function `CC <= 10` is additive across call boundaries, so extracting single-caller helpers with wide parameter lists "fixes" CC without removing a single branch — producing 84 single-use helpers and `+660` prod SLOC on Opus 5.5.
- **Mechanism:** Compute `cut(g) = params + tuple_return_arity + 2 * flag_params`. Any unexported single-caller callee (`in_degree == 1`) with `cut > 3` (or micro-shave body `<= 6` SLOC) is *transparent* and folds back into `cc*(f) = cc(f) + Σ(cc*(g) - 1)` via cycle-safe memoized DFS. Flat `match` / `if kind == ...` dispatches on one subject score `1 + max(arm)` so clean AST evaluators stay legal.
- **Result:** The only moves that lower `cc*` are a narrow seam (`cut <= 3`), genuine reuse (`in_degree >= 2`), or actually simplifying logic.

### B. Witness Probes (`loki/probe-accepts`, `<5 ms` write-time + `sandbox.rs` pre-PR confirm)
- **Root flaw solved:** Regex rules (`py-traversal-missing-abs`, `py-nonascii-isdigit`, `py-float-nonfinite`) match the *absence* of one specific token.
- **Mechanism:** A tiny 2k-fuel pure-Rust mini-interpreter evaluates newly written Python validator predicates (`<= 40` AST nodes) on ~30 hostile boundary inputs (`"/tmp/other"`, `"²"`, `"NaN"`, `"\0"`, `"..\\.."`) and reports the **exact concrete counterexample witness** (`has_traversal("/tmp/other") == False yet root / "/tmp/other" -> "/tmp/other"`) plus a paste-ready test.

### C. Crash-Prefix Worlds (`loki/torn-commit`, pre-PR)
- **Root flaw solved:** `sith`'s non-atomic `project.json` write + `datagate`'s unguarded startup `json.loads` brick the app on mid-write crash.
- **Mechanism:** Linearize effect sequences (`Mem`, `Durable`, `Fallible`, `Acquire`, `Release`), hash-cons path expressions (`self.root / name`) to join writers with readers, and flag: (a) truncating write to `T` without atomic rename when a reader parses `T` without a decode handler, (b) commit inversion (`Mem` flag set before `Durable` write), and (c) coupled fields torn by a `Fallible` call.

### D. Session-Blame Cohort Survival (`loki/residue`, stop gate)
- **Root flaw solved:** Abandoned scaffolding from earlier turns stays reachable so dead-code analysis calls it live.
- **Mechanism:** Track per-line edit cohorts (`LineTag { hash, edit_id }`). Cohorts with `born >= 12` and survival `< 0.35` that are orphan-closed are verified by deleting them in `mutate.rs`'s `ShadowWorkspace` and running tests once.

### E. Witness-Carrying Blocks & Rule Livelock Detection (`loki selfcheck`)
- **Root flaw solved:** Rule cycles (`CC -> extract -> micro-helper/self-passthrough -> inline -> CC`) burn agent turns (Opus 5.5 spent `+$4.05` and `2×` steps under strict Loki).
- **Mechanism:** Build an `R × R` matrix in CI: for each firing rule `r`, apply `repair_r` and record newly firing rules `s`, then run Tarjan SCC to catch and break every livelock cycle in Loki's own rule set. Online, attach a verified repair patch as the witness on hard blocks.

---

## 3. Fable #2's High-Precision Behavioral Rules (Backlog)
- `splitlines()` mixed with `ast`/`tokenize` line numbers or `split("\n")` (`sith` silent mis-edit on `\x0c`/`\u2028`).
- `json.loads`/`pickle.load` inside a directory-scan loop in `__init__` without `try` (`datagate` startup brick).
- `dict(zip(external_keys, ...))` without uniqueness check (`datagate` duplicate CSV column overwrite).
- No-arg `.read()` followed later by a `len(...) > MAX` check (`datagate` post-read cap).
- Oracle-strength ratchet for tests: score assertion strength (`== literal` > `isinstance` > truthiness > `x == x` = 0, `ast.parse`-only warn) and block drops in strength or collected test count.
