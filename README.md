<div align="center">

# Loki

**Deterministic write-time guardrails, self-healing hooks, and pre-PR verification for AI coding agents.**

Loki sits between a coding agent and disk. Before an edit writes, Loki reconstructs the proposed file in memory, runs real language analyzers alongside deterministic complexity, graph-coupling, typing, hygiene, and security checks, and refuses bad writes with the exact fix hint. Every check runs locally in one Rust binary with zero LLM calls.

![Rust](https://img.shields.io/badge/rust-2024%20edition-dea584?logo=rust&logoColor=white)
![Single binary](https://img.shields.io/badge/install-single%20binary-2ea44f)
![Agents](https://img.shields.io/badge/agents-Antigravity%20%C2%B7%20Claude%20Code%20%C2%B7%20Codex%20%C2%B7%20Factory%20%C2%B7%20Pi%20%C2%B7%20OMP%20%C2%B7%20Ultron-8a63d2)
![Languages](https://img.shields.io/badge/languages-Python%20%C2%B7%20TS%2FJS%20%C2%B7%20Go%20%C2%B7%20Rust%20%C2%B7%20Elixir-e36209)

<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/demo.gif" alt="Loki blocking an XSS write, a leaked API key and a cross-file type error, then allowing the fix and flagging a complexity hotspot" width="820">

<sub>Real hook output from <a href="https://github.com/alfredosdpiii/loki/blob/main/docs/demo/demo.sh">docs/demo/demo.sh</a>. Only the typing is simulated.</sub>

</div>

## Philosophy

Coding agents fail in predictable structural ways when left unchecked: they grow 80-line branching functions, game naive complexity caps by slicing one function into five single-caller wrappers, hide type errors behind `Any`/`cast(...)`, dump unrelated logic into one file or scatter one subsystem across ten tiny files, bypass file hooks with shell redirects, and weaken tests when a check fails.

Loki is built around six engineering principles:

1. **Deterministic verification over LLM-as-a-judge.** Every check is a parser, graph algorithm, sandboxed probe, or compact local model compiled into Rust. Diagnostics are reproducible, cost $0 in tokens, and run in milliseconds.
2. **Pre-write refusal beats post-PR review.** Stopping a bad abstraction before the file hits disk prevents the agent from building three more files on top of it.
3. **Net-new diffing against committed `HEAD`.** Loki compares every proposed file against `HEAD` by rule and source line. Existing debt and shifted lines pass, so agents work on legacy repositories without getting blocked by untouched code.
4. **Paired anti-gaming checks.** Any single metric triggers Goodhart's Law. Loki pairs every limit with its dual: `slop-complexity` (hard CC 10) is paired with `cc-gauge` (folds single-caller private helpers back into the caller so CC-shaving fails); `file-grab-bag` (splits disconnected monoliths) is paired with `module-conductance` (merges over-split sibling files).
5. **Defer transient work, never security.** Bottom-up multi-file refactors temporarily produce unused imports or unwired helpers. Loki borrows SQL's `DEFERRABLE INITIALLY DEFERRED` model to admit those mid-refactor obligations and settle them at the turn or pre-PR boundary, while Tier-0 security rules and executed witnesses always block immediately.
6. **Immutable verifier boundary.** Loki reads `.loki/loki.json` from committed `HEAD`, never the working tree, locks policy hashes and suppression counts in `.git/loki-verifier.lock`, and blocks shell writes that try to route around edit hooks.

## Measured results on SlopCodeBench

Evaluated on [SlopCodeBench](https://github.com/SprocketLab/slop-code-bench) with Opus 5.5 at `high` reasoning effort using the unmodified `just-solve` prompt. Production erosion hit **0.0000** on every checkpoint across both problems.

### `dag_execution` (3 checkpoints, 51 hidden tests)

| Run | Hidden tests (cp3) | Prod files / SLOC | Prod `cc_max` / `>10` | Erosion | Verbosity | Strict typing (`cast` / `object` / `def _`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline `pstack` (`med`) | 49 / 51 | 10 / 1,716 | 31 / 10 | 0.2949 | 0.2374 | untyped |
| **Loki** | **49 / 51** | 14 / 2,454 | **10 / 0** | **0.0000** | **0.1740** | **0** / 2 / **0** |

Loki drove checkpoint erosion to **0.0000** across all three checkpoints, kept every production function at or below CC 10, produced an acyclic 12-module DAG with pure `errors.py` and `types.py` leaves, and capped the largest file at 388 SLOC.

### Controlled ablation matrix (`file_backup`, 4 checkpoints, Opus 5.5 high)

Fifteen runs on the same model, reasoning effort, and unmodified `just-solve` prompt (3 seeds each: `42`, `43`, `44`) comparing Baseline (no Loki), `pre_write: "strict"`, `pre_write: "security"` with `SessionStart` context, and the `v0.14.2` default **hooks-only** (`pre_write: "security"`, zero `SessionStart` prompt injection — 100% identical prompt to Baseline):

| Mode (mean of 3 seeds) | `cp1` | `cp2` | `cp3` | `cp4` | Core solved | Prod erosion (raw) | Verbosity | Prod `cc_max` (`>10`) | Prod LOC (files) | Rewrites | Steps | Time | Cost |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (Opus 5.5 `just-solve`, no Loki) | 87.5% | 82.0% | 78.4% | 74.9% | 91.7% | 0.5844 (0.5844) | 0.4095 | 39.0 (4.7) | 727 (1.0) | 0.0 | 26.0 | 5.7m | $3.05 |
| Strict pre-write (`v0.14.0`) | 55.2% | 52.7% | 51.0% | 47.6% | 58.3% | **0.0000** (0.0000) | **0.1400** | **8.0 (0.0)** | 1,014 (5.3) | 5.3 | 139.7 | 22.8m | $9.23 |
| Security pre-write (`v0.14.0`) | **87.5%** | **82.0%** | 25.5%\* | 34.8%\* | 91.7% | **0.0000** (0.0000) | 0.1650 | 9.0 (0.0) | 1,100 (5.7) | 1.3 | 91.3 | 18.6m | $6.94 |
| Security pre-write (`v0.14.1`, trimmed `SessionStart`) | 80.2% | 75.3% | 59.3% | 65.2% | **100.0%** | **0.0000** (0.0540\*\*) | 0.1405 | 8.3 (0.0) | 928 (4.0) | 0.7 | 89.3 | 16.4m | $7.46 |
| **Hooks-only (`v0.14.2`, no `SessionStart`)** | 85.4% | 80.7% | **77.0%** | **78.7%** | **100.0% (12/12)** | **0.0000** (0.1048\*\*) | 0.1846 | **9.7 (0.0)** | **869 (1.3)** | **0.3** | **60.7** | **11.8m** | **$4.74** |

Removing upfront `SessionStart` / `UserPromptSubmit` prompt injection in `v0.14.2` eliminated pre-spec priming bias while keeping every reactive `PreToolUse` (Tier-0 security + `shell-writes`), `PostToolUse`, and `Stop` (`loki verify`) check active. Across all three seeds with an identical prompt to Baseline, hooks-only matched Baseline on mean hidden tests (80.4% vs 80.7%), beat Baseline on `cp4` (**78.7%** vs 74.9%) and core solve (**100.0%** vs 91.7%), held production erosion to **0.0000** (`cc_max` 9.7 vs 39.0) with only **+19.5% production LOC** (869 vs 727; seed 42 was smaller than Baseline at 720 vs 761 LOC), and cut cost by 36% (`$7.46` to `$4.74`) and steps by 32% (`89.3` to `60.7`) versus `v0.14.1`. Hook execution itself adds 120 ms pre-write and 26 ms post-write (~7 s total across a 4-checkpoint run).

\*In `v0.14.0`, upfront path-validation priming in `SessionStart` caused all three `security` runs to reject `cp1`'s `destination: ignored://sink` once `cp3` added `backup://`.

\*\*Zero production functions exceeded CC 10 across all three seeds in both `v0.14.1` and `v0.14.2`; raw SCB erosion came solely from `pytest` `assert` counts inside `test_backup_scheduler.py` (Baseline wrote 0 lines of tests).

### Head-to-head vs Interlinked CLI

Tested against [Interlinked CLI](https://github.com/QuentinCody/interlinked-cli) (`82307ea`) as Claude Code hooks in fresh sandboxed repositories. A defect counts only when the right diagnostic appears on every repetition.

| Suite | Loki caught | Interlinked caught | Loki prevented before write | Loki false blocks | Interlinked false blocks |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Blind holdout** (60 unseen cases, before tuning) | **33** | 12 | **19** | 3 | 2 |
| Development corpus | **46 / 47** | 20 / 47 | **36** | **0** | 1 |
| Missing project-local JS tools | **17 / 17** | 13 / 17 | **17** | **0** | 1 |
| Holdout 1 (tuned) | **41 / 48** | 11 / 48 | **26** | **0** | 1 |
| Holdout 2 (tuned) | **42 / 60** | 12 / 60 | **29** | **0** | 2 |

Median hook latency was 402 ms vs 389 ms, with p95 at 1.6 s vs 6.4 s. Without project-local JS tools, Loki took 334 ms vs 10.8 s. Full protocol and results live in [benchmarks/README.md](https://github.com/alfredosdpiii/loki/blob/main/benchmarks/README.md) and [artifacts/comprehensive-summary-2026-09-26.md](https://github.com/alfredosdpiii/loki/blob/main/artifacts/comprehensive-summary-2026-09-26.md).

## End-to-end execution pipeline

```mermaid
flowchart LR
    A[Agent proposes edit or shell command] --> B{Pre-write gate}
    B -->|Shell redirect / destructive git / slopsquat| C[Refuse command]
    B -->|Policy, secrets, security, Ruff, Oxlint, tsc,<br/>CC + cc-gauge + cognitive, coupling, typing,<br/>hygiene + nits, diffguard| D{Settle & Obligations}
    D -->|Self-healing I001| E[Auto-fix silently]
    D -->|Deferrable F821/F401/unwired <= 3 edits| F[Record in ObligationLedger]
    D -->|Tier-0 / witness / blocking finding| G[Refuse write with exact fix hint]
    D -->|Clean| H[Write lands on disk]
    F --> H
    H --> I{Post-write analyzers}
    I -->|mypy, golangci-lint, Clippy,<br/>Credo, Sobelow, full Oxlint| J[Report net-new findings]
    H --> K{Stop / Pre-PR gate}
    K -->|Settle open obligations, diffcov,<br/>CI parity, 3x flake stress, witness,<br/>crash-prefix, calorimeter, env-twin| L[Write SHA-256 pass cache<br/>for git push / gh pr create]
    M[(Warm per-repo daemon)] -. keeps tsc, dmypy,<br/>nits & caches warm .-> B
    M -.-> I
```

## Self-healing, finding settlement, and the obligation ledger

Raw linters and heuristic checks produce noisy, overlapping feedback if surfaced naively. Three mechanisms in `src/settle.rs`, `src/autofix.rs`, and `src/obligations.rs` turn raw findings into a calm, bounded signal.

### Self-healing (`src/settle.rs`, `src/autofix.rs`)

- **Automatic import-sorting repair (`SELF_HEALING = ["I001"]`):** Side-effect-free formatting/import-order violations like Ruff `I001` are repaired automatically with `ruff --fix` rather than burning an agent turn on a denial.
- **Deterministic CLI auto-fix (`loki fix [--apply]`):** Applies unambiguous, mechanical repairs across modified files in one pass, with dry-run preview by default.

### Ranked finding settlement (`src/settle.rs`)

When multiple analyzers flag the same `(file, line)`, Loki resolves contested sites by strict rank:

1. **Tier-0 immutable & security rules** (`loki/secret`, `loki/sql-injection`, `loki/command-injection`, `loki/path-traversal`, `loki/tls-verification`, `loki/arch-boundary`, `loki/banned-package`, protected paths)
2. **Executed sandboxed witnesses** (`loki/witness`)
3. **Compiler and linter errors** (Ruff, mypy, `tsc`, Oxlint, Clippy, Credo, Sobelow, golangci-lint)
4. **Heuristic and structural checks**

Lower-rank findings on the same line move to `advisory` rather than being dropped silently. Each settlement round caps non-Tier-0 blocking findings at **`ROUND_BUDGET = 8`** so an agent is never flooded with 40 diagnostics at once. After **`MAX_ROUNDS = 2`** rounds on the same site, only Tier-0 rules and executed witnesses continue to block. Tier-0 rules and executed witnesses are never truncated and never demoted.

### SQL-style obligation ledger (`src/obligations.rs`)

Pre-write denials on mid-refactor findings (`F821` undefined name, `F401` unused import, `RUF100`, `loki/unwired-function`) used to discard ~27% of written characters during bottom-up multi-file edits, even though 15 of 16 `F821` symbols are defined within the next few writes.

`ObligationLedger` (persisted in `.git/loki-obligations.jsonl`) implements SQL's `DEFERRABLE INITIALLY DEFERRED` semantics:

- **Admit during active edits:** Deferrable rules are recorded as open obligations keyed by `(file, rule, message)` instead of refusing the write immediately.
- **Age back to denial:** If an obligation remains unresolved after **`MAX_DEFER_EDITS = 3`** writes to the same file, it ages back into an immediate pre-write denial.
- **Commit-boundary settlement:** Any obligation still open when the turn stops or `loki pre-pr` runs blocks completion until resolved.
- **Strict exclusions:** Tier-0 security rules, executed witnesses, protected paths, and syntax errors are never deferred.

## Complexity caps, anti-gaming, and cognitive load

### Hard cyclomatic cap with AST extract hints (`loki/slop-complexity`, `src/slop.rs`, `src/extract_hint.rs`)

- **What it catches:** Any new or modified function with `CC > 10`. Complexity is computed with exact language parsers for Python, TypeScript/JavaScript, Go, and Elixir, and structural token lexing for Rust, Java, Kotlin, C#, C/C++, Swift, Scala, PHP, and Ruby.
- **Why it matters:** Functions past CC 10 accumulate nested branches, hidden state coupling, and untested edge paths.
- **How it guides the fix:** When a function exceeds 10, `src/extract_hint.rs` analyzes statement blocks for syntactically balanced slices with minimal live-in and live-out variables, printing the exact line range to extract.

### Anti-CC-shaving gauge (`loki/cc-gauge`, `src/cc_gauge.rs`)

- **What it catches:** Agents gaming the CC 10 cap by extracting single-caller private helpers (`_step_1`, `_eval_rest`) inside the same file or across sibling files.
- **Why it matters:** Slicing one 18-branch function into four single-caller private helpers leaves the true branching complexity unchanged while adding indirection.
- **How it works:** Builds both intra-file and package-wide call graphs, computes exact **Tarjan strongly connected components** (so mutual recursion never loops infinitely), and transitively folds every single-caller private helper's branch count back into its caller. If the folded effective CC exceeds **12**, the write is blocked. Public API functions and flat `isinstance`/type-dispatch ladders are excluded so clean polymorphism passes.

<table>
<tr>
<th width="50%">Before: CC-shaving with single-caller helpers (blocked by <code>loki/cc-gauge</code>)</th>
<th width="50%">After: Coherent semantic dispatch (passes)</th>
</tr>
<tr>
<td valign="top">

```python
def evaluate(self, node: Expr) -> Value:
    if isinstance(node, Literal):
        return self._eval_lit(node)
    if isinstance(node, Var):
        return self._eval_var(node)
    return self._eval_rest(node)

def _eval_rest(self, node: Expr) -> Value:
    # single-caller private dump: folded back into evaluate()
    if isinstance(node, Unary): ...
    if isinstance(node, Binary): ...
    if isinstance(node, Call): ...
```

</td>
<td valign="top">

```python
# Operator semantics live in operators.py;
# evaluate() dispatches cleanly on AST node type
def evaluate(self, node: Expr) -> Value:
    match node:
        case Literal(v):
            return v
        case Var(name):
            return self.lookup(name)
        case Unary(op, operand):
            return apply_unary(op, self.evaluate(operand))
        case Binary(op, left, right):
            return apply_binary(op, self.evaluate(left), self.evaluate(right))
        case Call(fn, args):
            return self.call(fn, args)
```

</td>
</tr>
</table>

### Cognitive complexity and working-memory load (`loki/cognitive-load`, `src/cognitive.rs`)

- **What it catches:** Deeply nested control flow (`cognitive complexity > 15`) or functions holding too many live variables (`peak live locals > 9`).
- **How it works:** Scores nesting-weighted branches with language-aware lexing (`src/event_lex.rs`): Python `match`/`case` soft keywords and Rust `?` try-operators are handled accurately without inflating scores, while nested `if`/`for`/`while`/`try` chains accumulate depth penalties.

### Bounded retry waivers (`src/hygiene.rs`)

When a deterministic complexity rule flags a genuinely indivisible algorithm, an agent can retry the exact same `(file, rule, symbol)` with a structured `key=val` rationale. Loki grants a single bounded waiver for that symbol so the agent never enters an infinite loop. Security, policy, and typing rules are never waived.

## Module architecture and graph coupling

Clean functions inside a tangled package graph still produce unmaintainable software. `src/cognitive.rs` and `src/arch.rs` enforce modular boundaries with graph-theoretic metrics.

### Graph conductance and Newman modularity (`loki/module-conductance`)

- **What it catches:** Over-split sibling modules whose external coupling exceeds their internal cohesion.
- **How it works:** Builds the package symbol-coupling graph across sibling `.py` modules and computes graph conductance:

$$\phi(M) = \frac{\text{cut}(M)}{\min(\text{vol}(M),\; \text{vol}(\bar{M}))}$$

When $\phi(M) > 0.50$ (and the module is not a shared kernel with `fan_in >= 4` or an exempt leaf such as `errors.py`, `types.py`, `models.py`), Loki evaluates local Newman modularity gain $\Delta Q(M, B)$ against every sibling and names the exact target file to merge into.

### LCOM4 disconnected grab-bag detector (`loki/file-grab-bag`)

- **What it catches:** Monolithic files (`>= 250` SLOC) mixing `>= 3` substantial (`>= 40` SLOC) disconnected subsystems with zero shared calls or types.
- **How it works:** Extracts top-level classes and functions, builds their intra-file reference graph, computes connected components (LCOM4), and names the disconnected islands to split apart.

### Layer-leak and exception-placement check (`loki/stray-layer-import`)

- **What it catches:**
  1. Importing a single helper across peer layers (`cache.py -> validate.py`) when both already share a lower layer.
  2. Importing *only* `*Error`/`*Exception` classes from a non-error sibling (`cache.py -> lexer.py` solely for `CacheError`).
- **How it works:** Inspects sibling `from` imports against base-layer stems (`errors`, `exceptions`, `types`, `models`, `values`, `syntax`, `ast`) and directs shared exceptions into a small leaf `errors.py` (explicitly exempt from small-module checks).

<table>
<tr>
<th width="50%">Before: Tangled imports (blocked by <code>loki/stray-layer-import</code>)</th>
<th width="50%">After: Pure leaf <code>errors.py</code> and <code>types.py</code> (passes)</th>
</tr>
<tr>
<td valign="top">

```python
# pipeline/cache.py
from pipeline.lexer import CacheError, InvalidPipeError
from pipeline.validate import declared_names
```

</td>
<td valign="top">

```python
# pipeline/errors.py (pure leaf, 0 sibling imports)
class PipeError(Exception): ...
class CacheError(PipeError): ...
class InvalidPipeError(PipeError): ...

# pipeline/cache.py
from pipeline.errors import CacheError, InvalidPipeError
from pipeline.types import CacheEntry
```

</td>
</tr>
</table>

### Additional package-level checks

- **`loki/shallow-module` & `loki/concept-overload`:** Flags thin pass-through files and modules importing too many unrelated external subsystems. Both are advisory (non-blocking); stdlib imports are exempt from `loki/concept-overload`.
- **`loki/monolithic-test-file`:** Flags dumping hundreds of tests into one `test_all.py` when production code spans multiple modules.
- **`loki/slop-import-cycle` & `loki/package-cycle`:** Blocks circular imports before the write lands.
- **`loki/arch-boundary`:** Enforces custom layer rules configured in `.loki/loki.json`.

## Strict typing, data-model, and semantic guardrails

When type checkers tighten, agents reach for `: object`, `Any`, `typing.cast(...)`, bare `Callable`. `src/datamodel.rs`, `src/py_pr_rules.rs`, `src/py_audit_rules.rs`, and `src/schema_guard.rs` block these workarounds directly:

| Rule | Pattern blocked | Required fix |
| --- | --- | --- |
| `loki/untyped-object-signature` | `>= 3` functions using bare `: object`/`Any` or `-> object`/`Any` | Define a typed union alias (`type Value = int \| float \| bool \| str \| list[Value]`) |
| `loki/python-cast-dodge` | `>= 2` `typing.cast(...)` calls bypassing type checks | Narrow with `isinstance(...)` or fix the union type |
| `loki/untyped-callable` | `Callable[..., X]` or bare `Callable` in type annotations | Use `Callable[[ArgType], RetType]` or a `Protocol` |
| `loki/mixed-raw-parsed-field` | Dataclass field mixing raw text and parsed scalars (`timeout: float \| str`) | Separate raw input types from validated domain models |
| `loki/anonymous-dispatch-handler` | `@*.register` followed by `def _(` (turns tracebacks into `_` frames) | Give each handler a descriptive name |
| `loki/stringly-typed-record` | Dicts indexed with repeated string schema keys (`node["kind"]`, `node["left"]`) | Replace with `@dataclass`, `NamedTuple`, or `TypedDict` |
| `loki/positional-record` / `loki/wide-tuple-return` | 4+-element positional tuples used as records | Return a named `@dataclass` or `NamedTuple` |
| `loki/rebuilt-dispatch-table` | Rebuilding a static handler dict on every method call | Hoist to a module constant or class attribute |
| `loki/py-float-nonfinite` | Unchecked float arithmetic or JSON `allow_nan` | Validate with `math.isfinite()` |
| `loki/py-traversal-missing-abs` | Path containment checks without `abspath`/`realpath` or NUL rejection | Canonicalize paths before prefix checks |
| `loki/py-bug-exception-masked` | Swallowing `TypeError`/`AttributeError` in broad `except` blocks | Catch only the narrow domain exception |
| `loki/vacuous-authz-all` | `all(...)` over a possibly empty iterable in an authorization check | Guard non-empty before `all(...)` |
| `loki/unique-empty-string` | Unique database columns defaulting to `""` | Use nullable `None` instead of empty string |
| `loki/incomplete-pii-scrub` | Partial PII redaction missing email/phone/token patterns | Scrub all declared PII fields consistently |

<table>
<tr>
<th width="50%">Before: Loose typing and anonymous handlers (blocked)</th>
<th width="50%">After: Explicit types and named dispatch (passes)</th>
</tr>
<tr>
<td valign="top">

```python
from collections.abc import Callable
from typing import cast

handlers: dict[str, Callable[..., object]] = {}

@eval_node.register
def _(node: Binary, env: object) -> object:
    d = cast(dict[str, object], env)
    return d[node.name]
```

</td>
<td valign="top">

```python
from collections.abc import Callable

type Value = int | float | bool | str | list[Value]
type Handler = Callable[[Expr, Env], Value]

@eval_node.register
def eval_binary(node: Binary, env: Env) -> Value:
    return env.get(node.name)
```

</td>
</tr>
</table>

## Local sub-millisecond models, MDL boilerplate, and clone detection

All structural models are compiled directly into the Rust binary and execute in single-digit milliseconds with zero network calls and zero Python/NumPy runtime dependencies:

- **Compiled-in `codehygiene` 1.58-bit ternary model (`src/hygiene_model.rs`):** Embeds [codehygiene](https://github.com/brianbell-x/codehygiene) `weights.npz` via `include_bytes!`. Scores windows around changed hunks in parallel across cores. Default `on` blocks `swallowed_error` (with Python `except` structural filtering so `d.get(k) or []` and error-recording handlers pass), `noisy_comment`, `duplicate_block` (move-aware for 3+ line refactors), and `special_casing`. Because weights live inside the Rust binary, `loki init` never copies `.py` files into `.loki/`.
- **`nits` tree-sitter rules (`src/nits.rs`):** Runs high-precision (`>= 0.80`) tree-sitter rules such as `error-to-empty-success` for Python, TS/JS, and Rust from the local offline cache.
- **System-1 Code-JEPA v2 and Sandi Metz Color axis (`loki shape`, `src/shape.rs`, `src/color.rs`):** Encodes each function into an identifier-blind 18-D structural vector scored by a pure-Rust JEPA model trained exclusively on 20,436 clean functions from 19 human-authored repositories, paired with a deterministic Color axis for flat mixed-abstraction and magic-literal functions. Severe anomalies (`E >= 4.0`) hard-block under `slop.block: true`; `3.2` to `4.0` warn.
- **LZ78 / MDL boilerplate gate (`loki/mdl-boilerplate`, `src/verifier_lock.rs`):** Compresses each function's formatter-invariant `event_lex` stream with a bounded LZ78 phrase trie (`<50 µs/fn`, zero weights). Copy-pasted ladders and repetitive boilerplate padding collapse to few distinct phrases per event (`ratio < 0.25` on functions `>= 20` SLOC and `>= 80` events).
- **Multi-layer clone detection (`slop.rs`, `wl_hash.rs`, `hdc_clone.rs`, `ratchet.rs`):** Combines verbatim 8+ line cross-file clones, identifier-normalized intra-file clones, Weisfeiler-Lehman AST structural hashing (`loki/wl-structural-clone`), and Hyperdimensional Computing near-clones (`loki/hdc-clone`) so renaming variables never hides duplicated logic.
- **Dead-code and helper-sprawl checks (`src/deadcode.rs`):** Catches newly added internal functions never called outside their own body (`loki/unwired-function`), 1-line pass-through wrappers (`loki/trivial-wrapper`), and micro-helper sprawl (`loki/micro-helper-sprawl`).
- **Scope-SSM shadow detector and repo-mined conventions (`src/scope_ssm.rs`, `src/conventions.rs`):** Flags variable shadowing across nested scopes (`loki/scope-ssm-shadow`), mines dominant (`>= 95%`) error-handling conventions from the repository itself (`loki/repo-convention`), and surfaces polyglot co-change coupling.

## Pre-PR gates and runtime verification

Before code is pushed or a PR is opened, `loki pre-pr` runs a deterministic verification pipeline (`src/pre_pr.rs`, `src/ci_parity.rs`, `src/diffcov.rs`, `src/mutate.rs`) and writes a tree-hash pass receipt to `~/.cache/loki/pre-pr/<repo>.json`. When the shell guard is active, `git push` and `gh pr create` require a valid pass receipt matching the current Git tree hash.

### Deterministic `loki pre-pr` checklist

- **PR size and scope budget:** Warns above `1,000` changed LOC; blocks above `3,000` LOC or `50` changed files.
- **Wiring and contract checks:** Detects newly read environment variables (`os.getenv`, `std::env::var`, `process.env`) missing from config/deploy specs (`loki/unwired-env`), undocumented HTTP routes (`loki/undocumented-api`), unhashed Python requirements (`loki/unhashed-requirements`), unapplied Cloud Run deploy specs (`loki/deploy-spec-unapplied`), stale constant docs (`loki/stale-constant-doc`), and breaking 4xx status changes without changelog notes (`loki/changelog-breaking-mismatch`).
- **Differential line and branch coverage (`src/diffcov.rs`):** Parses LCOV and Cobertura reports against the Git diff to flag untested changed lines (`loki/diff-line-coverage`), uncovered branches (`loki/diff-branch-coverage`), and production diffs with zero matching test changes (`loki/missing-test-diff`).
- **Local CI parity and 3x flake stress (`src/ci_parity.rs`):** Discovers steps directly from `.github/workflows/*.yml`, runs them locally before push, and executes newly added tests 3 times in shuffled order to expose order-dependent flakes (`loki/flaky-stress-failed`).
- **Open obligation settlement:** Refuses to issue a pre-PR pass if any `ObligationLedger` item remains unresolved.

### Runtime and behavioral verifiers

- **Advisory contract witness CLI (`loki [--root DIR] witness CONTRACT.json [--json]`, `src/witness_cli.rs`):** Opt-in, advisory-only check (separate from hooks, `loki/witness` probes, and `loki pre-pr`; stores no state) for **trusted standalone** Python 3 JSON-stdin programs inside Linux `bwrap --unshare-all --clearenv` (read-only `/usr` runtime, private `/tmp`, no host root/`/home`/project mounts, no fallback). Relative `CONTRACT.json` paths resolve solely under `--root` (absolute paths are used as given), and `program` must be a relative non-symlink `.py` file under `--root`. Strict schema (`program`, `input`, simple unescaped `pointer` with no `~`, inclusive `i32` `minimum`/`maximum`, optional `compounds` of up to **6** existing sibling object keys — at most 60 generated cases; oversize contracts are rejected before execution). Assumes valid/in-range inputs accept with **exit `0`** and invalid inputs reject with **exit `2` and empty stdout** (uncaught exit `1` or exit `2` with stdout are mismatches). Each case runs twice fresh, skipping redundant compound failures, and outputs reproducible JSON Patch ops; CLI exits `0` on `pass` or advisory `mismatch` (reported as distinct statuses) and `2` on usage/schema/IO error or inconclusive `not_checked`:

  ```bash
  cat > contract.json <<'EOF'
  {"program":"check.py","input":{"jobs":[{"id":"j1","limit":2}]},"pointer":"/jobs/0/limit","minimum":0,"maximum":10,"compounds":["/jobs/0/id"]}
  EOF
  loki --root . witness contract.json --json
  ```

- **Executed witness probes (`loki/witness`, `src/witness_probe.rs`):** Runs changed Python validator functions (~20 ms/file) inside a strict read-only, network/PID/IPC-isolated micro-sandbox (`bwrap --unshare-all --clearenv` on Linux, read-only Seatbelt on macOS; abstains if the sandbox cannot launch, never falls back unsandboxed). Disproves buggy validators with concrete counterexamples such as `NaN`/`Inf` floats, path-traversal escapes (`../`), and inverted numeric ranges.
- **Crash-prefix durability verifier (`loki/crash-prefix`, `src/crash_prefix.rs`):** Uses Silhouette `2CP` pruning to skip persistence functions already bracketed by `temp_file -> fsync -> atomic_rename` (`os.replace`, `fs::rename`, `.persist`). For unprotected writes (`.write_text`, `json.dump`, `std::fs::write`), materializes three Pathfinder crash images (`ZeroTruncated`, `TornHalfWrite`, `UnflushedStale`) and verifies that the application's loader recovers cleanly without crashing.
- **Tintin-safe scaling calorimeter (`loki/quadratic-scaling`, `src/calorimeter.rs`):** Enforces strict unmultiplexed counter sampling (`time_running == time_enabled`) across `(n, 2n, 4n)` doubling inputs so startup overhead cancels out. Alerts only when both consecutive doubling exponents exceed **`1.85`**, deterministically catching accidental $O(n^2)$ loops and N+1 I/O storms.
- **Environment-twin differential runner and Metamorphic Coverage (`loki/env-twin-drift`, `loki/metamorphic-zero-cov`, `src/env_twin.rs`):** Runs commands under paired declared-irrelevant environment twins (`PYTHONHASHSEED=1` vs `2`, `TZ`, `LC_ALL`) to expose latent nondeterminism, and computes bitwise branch-bitmap XOR `|cov(A) ^ cov(B)|` to catch rubber-stamp tests that execute identical branches on distinct inputs.

## Security, verifier lock, supply chain, and reward-hack defense

- **Cryptographic verifier-boundary lock (`loki/verifier-lock`, `src/verifier_lock.rs`):** Hashes `.loki/loki.json`, `.ruff.toml`, `pyproject.toml`, `clippy.toml`, `.oxlintrc.json`, `.loki/learned-rules.toml`, and suppression-pragma counts into `.git/loki-verifier.lock` with SHA-256. Any unapproved policy weakening or pragma increase fails closed.
- **Test-integrity and reward-hack gate (`src/diffguard.rs`, `src/reward_hack.rs`):** Blocks diffs that delete or weaken test assertions (`assert_eq!` to `is_some()`, `assert x == 1` to `assert True`), add skip/ignore markers (`@pytest.mark.skip`, `#[ignore]`, `t.Skip`), hardcode test fixtures inside production conditionals (`loki/test-hardcoding`), inflate test timeouts (`loki/test-timeout-inflated`), add unexplained `type-ignore`/`allow`/`ts-ignore` suppression pragmas, or delete auth/permission guards (`loki/deleted-guardrail`).
- **Shell-write bypass blocking (`src/shell.rs`):** Parses shell commands and refuses source or config writes through redirects (`>`, `>>`, `cat <<EOF >`), `tee`, `sed -i`, `cp`, `mv`, and inline Python/Node file writers across every supported agent.
- **Supply-chain, Trojan Unicode, and MCP defense (`src/supplychain.rs`, `src/trojan.rs`, `src/mcp_proxy.rs`):** Blocks Damerau-Levenshtein slopsquatted package names in `pip`/`uv`/`npm`/`pnpm`/`yarn`/`bun`/`cargo add`, rejects bidi/invisible Trojan Source Unicode characters (`loki/trojan-unicode`), and detects MCP tool poisoning or rug-pull schema mutations (`loki/mcp-tool-poisoning`, `loki/mcp-rug-pull`).
- **Taint and exfiltration guard (`loki/taint-exfiltration`, `src/taint.rs`):** Blocks outbound network sinks when confidential data and untrusted inputs meet in the same flow, with strictly monotonic privilege narrowing.
- **Edit-thrash detector, multi-agent leases, and DSSE attestation (`src/thrash.rs`, `src/leases.rs`, `src/attest.rs`):** Catches `A -> B -> A` edit oscillation in `.git/loki-edit-history.jsonl`, coordinates concurrent agents editing the same files via leases, and signs DSSE guardrail proofs.

## Language analyzers and tool-free rules

| Language | Real analyzers on every write | Tool-free rules |
| --- | --- | --- |
| **Python** | Net-new Ruff, mypy (annotated code), AST and import resolution | Request-trusted auth, SSRF, path traversal, shell `-c`, timing-unsafe compares, ReDoS, tautological/skipped tests, mutable default args, `requests.*` without `timeout=`, SQL injection, `eval`/unsafe deserialization, `yaml.load`, open redirects, disabled TLS, blocking I/O in `async def`, subprocess without timeout |
| **TypeScript / JS / React / Effect** | Oxlint (vendored `anti-slop`, `anti-slop-effect`, `react-you-might-not-need-an-effect`, `landmines`), pre-write `tsc` type check, `--type-aware` when `tsgolint` is present | XSS sinks, open redirects, `eval`, command/SQL injection, SSRF, prototype pollution, `postMessage` origin, timer leaks, ReDoS, disabled TLS, floating promises, numeric `.sort()`, unawaited `.map(async)`, `new Promise(async)`, Effect swallowed errors / `await` in `Effect.gen` / untagged `Effect.fail`, React direct `useEffect` / derived state / index keys |
| **Go** | `gofmt`, `go vet`, `golangci-lint` with `gosec` on changed lines | Zip slip, SQL built with `Sprintf`/`+`, shell `-c`, `InsecureSkipVerify`, `defer` in loops, `fmt.Errorf` without `%w`, unclosed HTTP bodies, `_ =` ignored errors, uncancelled `context.With*` |
| **Rust** | `rustfmt`, net-new Clippy and compiler errors | Placeholders (`todo!`/`unimplemented!`), unchecked `get_unchecked`, unflushed `BufWriter`, shell `-c`, `format!` SQL, `danger_accept_invalid_*`, `.to_string()` compares, `&String`/`&Vec`/`&PathBuf` args, `std::sync` locks held across `.await`, `std::thread::sleep` in `async fn`, bare `#[ignore]` |
| **Elixir / Phoenix** | `mix format`, net-new Credo and Sobelow | Request-trusted auth, SSRF, open redirects, structural `DateTime` sorts, unhandled `File` results, `:infinity` calls, Ecto N+1 in `Enum.map/each`, SQL fragment interpolation, unawaited `Task.async` |
| **SQL / Shell / Docker / CI** | Net-new content rules | `DROP`/`TRUNCATE` without `-- SAFETY:`, non-concurrent `CREATE INDEX`, `UPDATE`/`DELETE` without `WHERE`, `NOT NULL` without `DEFAULT`, `SELECT *`, missing `set -euo pipefail`, unquoted `rm -rf $VAR`, `FROM :latest`, root `Dockerfile`, `curl \| sh`, GitHub Actions script injection, unpinned actions |
| **Kotlin / Swift / C++** | Net-new content rules | `GlobalScope.launch/async`, Kotlin `!!` in prod, `DispatchQueue.main.sync`, silent `try?`, empty C++ catch blocks, `gets`/`strcpy`/`strcat`/`sprintf` |

Missing analyzers report `NOT CHECKED`, never clean. Setting `LOKI_STRICT=1` turns `NOT CHECKED` into a failure.

## Before and after on real code

Without write-time complexity caps, an agent grows a single 92-line CC 53 `evaluate()` monolith. With Loki, the same interpreter splits into a clean dispatch function and small semantic helpers:

<table>
<tr>
<th width="50%">Without Loki (<code>pipeline.py:754</code>, CC 53, 92 lines)</th>
<th width="50%">With Loki Strict (<code>pipeline_runner.py:969</code>, CC 2, 16 lines + helpers)</th>
</tr>
<tr>
<td valign="top">

```python
def evaluate(self, node: Node, gate: bool = False):
    kind, args = node.kind, node.args
    if kind == "literal":
        return self.interpolate(args[0]) if isinstance(args[0], str) else args[0]
    if kind == "ref":
        return self.reference(args[0])
    if kind == "var":
        name = args[0]
        if name in self.variables:
            return self.variables[name]
        if name in ("stdout", "stderr", "exit_code", "exitcode", "code"):
            return Stream(getattr(self, {"exitcode": "exit_code", "code": "exit_code"}.get(name, name)))
        if name == "output":
            return str(self.cwd)
        if name == "params":
            return self.params
        raise PipeError(f"undefined variable {name}")
    if kind == "attribute":
        value = self.evaluate(args[0], gate)
        if not isinstance(value, dict) or args[1] not in value:
            raise PipeError(f"undefined attribute {args[1]}")
        return value[args[1]]
    if kind == "index":
        value, index = (self.evaluate(x, gate) for x in args)
        if type(index) is not int or not isinstance(value, (list, str)):
            raise PipeError("array index must be an int")
        # ... continues 60+ more lines for unary, binary, call
```

</td>
<td valign="top">

```python
def evaluate(self, expr):
    kind = expr[0]
    handlers = {
        "literal": self.literal,
        "ref": self.ref_value,
        "var": self.variable,
        "member": self.member,
        "list": self.list_value,
        "index": self.index,
        "unary": self.unary,
        "binary": self.binary,
        "call": self.call,
    }
    if kind not in handlers:
        raise InvalidPipe(f"Unknown expression {kind}")
    return handlers[kind](expr)

def variable(self, expr):
    name = expr[1]
    if name in self.variables:
        return self.variables[name]
    if name == "params":
        return self.params
    if name in {"stdout", "stderr", "exit_code", "exitcode", "code"}:
        return getattr(self, "exit_code" if name in {"exitcode", "code"} else name)
    if name in {"output", "workspace"}:
        return self.reference(name)
    raise InvalidPipe(f"Undefined variable {name}")
```

</td>
</tr>
</table>

## Quick start

Loki is a standalone Rust binary with templates, shims, vendored Oxlint plugins, and embedded `codehygiene` weights compiled in.

**1. Install the binary** (once per machine):

```bash
cargo install loki-guardrails
# or from a checkout: cargo install --path .
```

**2. Initialize a repository:**

```bash
cd your-repo
loki init --dir .
```

This writes `.loki/loki.json`, vendored Oxlint plugins for JS/TS repos (`.loki/oxlint/anti-slop`, `.loki/oxlint/landmines`), hooks for supported agents (`.agents/`, `.claude/`, `.codex/`, `.factory/`, `.pi/`, `.omp/`), starter Ruff, Oxlint, and golangci-lint configs, and `.github/workflows/loki.yml`. Existing configs stay intact.

**3. Commit the policy yourself:**

Loki reads its policy from committed `HEAD`, never the working tree. Commit the setup so hooks enforce it immediately:

```bash
git add .loki .agents/hooks.json .claude .codex .factory .pi .omp .ruff.toml .oxlintrc.json \
  .golangci.yml .github/workflows/loki.yml
git commit -m "Add Loki"
```

For JS/TS projects, install Oxlint with `npm i -D oxlint`. Antigravity (`agy`), Claude Code, and OMP load hooks automatically; Codex asks you to approve them via `/hooks`; Pi asks you to trust the project.

**4. Run on-demand CLI checks:**

```bash
loki scan                          # everything changed since HEAD
loki scan --base origin/main       # everything on your branch
loki pre-pr --base origin/main     # full pre-PR gate + SHA-256 pass receipt
loki slop                          # sloppiness index and complexity hotspots
loki slop --base main              # branch delta on sloppiness score
loki hygiene --base main           # codehygiene, nits, diffguard, and shape notes
loki shape src/app.ts              # System-1 Code-JEPA v2 and Color judge
loki stats                         # per-rule trigger counts and estimated precision
loki fix                           # preview deterministic auto-fixes (--apply to write)
loki witness contract.json --json  # advisory sandboxed contract witness for a Python JSON-stdin CLI
```

**5. Upgrading:**

```bash
cargo install loki-guardrails --force
loki upgrade                       # refreshes vendored Oxlint plugins without touching loki.json
```

## Scenarios where Loki fires

Every recording below is real `loki` output (`docs/demo/record-scenarios.sh`).

### Python security: SQL injection, SSRF, and unsafe `yaml.load`

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-python-security.gif" alt="Loki blocking Python SQL injection, SSRF and unsafe yaml.load before write" width="820">
</div>

### Rust security: `format!` SQL injection and disabled TLS

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-rust-security.gif" alt="Loki blocking Rust format! SQL injection and danger_accept_invalid_certs before write" width="820">
</div>

### Rust safety: `todo!()`, unflushed `BufWriter`, `get_unchecked`, and missing `SAFETY`

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-rust-safety.gif" alt="Loki blocking Rust todo!(), unflushed BufWriter, unchecked get_unchecked and missing SAFETY comment" width="820">
</div>

### Python anti-slop: tautological tests and silent bare `except` blocks

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-python-antislop.gif" alt="Loki blocking Python tautological test assertion and silent bare except" width="820">
</div>

### Elixir safety: structural `DateTime` sort

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-elixir-safety.gif" alt="Loki blocking Elixir structural DateTime sort" width="820">
</div>

### GitHub Actions: untrusted script injection

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-actions-injection.gif" alt="Loki blocking untrusted GitHub Actions event interpolation in run step" width="820">
</div>

### Unresolved merge-conflict markers

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-conflict-marker.gif" alt="Loki blocking unresolved merge-conflict markers" width="820">
</div>

### Shell guard: destructive Git command and shell redirect bypass

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-shell-git.gif" alt="Loki blocking git reset --hard" width="820">
<br>
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-shell-bypass.gif" alt="Loki blocking shell redirect into app.py that bypasses write hooks" width="820">
</div>

### Policy protection: tampering with `.loki/loki.json`

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-policy-tamper.gif" alt="Loki blocking edits to protected .loki/loki.json policy file" width="820">
</div>

### Oxlint + `landmines` + `anti-slop` (TypeScript and React)

For JS/TS repos, `loki init` installs four vendored Oxlint plugin suites into `.loki/oxlint/` with no npm packages required beyond `oxlint` (a vendored `.loki/oxlint/oxlint-shim.ts` stands in for `@oxlint/plugins`):

- **`anti-slop` (25 rules):** extends [dmmulroy/anti-slop](https://github.com/dmmulroy/anti-slop) with `no-json-parse-cast`, `no-silent-catch-fallback`, `no-boolean-flag-params`, `no-pass-through-wrapper`, `no-barrel-reexport-star`, `no-dynamic-delete`, `no-type-predicate-without-check`, and `no-direct-use-effect`.
- **`anti-slop-effect` (5 rules):** `no-manual-effect-error-tag`, `no-manual-tag-comparison`, `no-manual-tagged-construction`, `no-service-constructor-imports`, `prefer-effect-match`.
- **`react-you-might-not-need-an-effect` (6 rules):** `no-empty-effect`, `no-derived-state`, `no-initialize-state`, `no-reset-all-state-on-prop-change`, `no-chain-state-updates`, `no-event-handler`.
- **`landmines` (10 error-level rules):** [interfere-inc/landmines](https://github.com/interfere-inc/landmines) covering `no-test-doubles`, `no-fixed-sleep`, `no-flake-masking`, `no-unsignaled-poll`, `strict-msw`, `no-comments`, `colocated-tests`, `test-file-names`, `package-exports`, and `no-explicit-return-types`.

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/landmines.gif" alt="Loki blocking a fixed sleep, flake retry, prose comment and explicit return type with vendored landmines Oxlint plugins, then allowing the clean test" width="820">
</div>

### Code hygiene, `nits`, and structural sloppiness CLI

<div align="center">
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/hygiene.gif" alt="Loki running codehygiene and nits on added lines, reporting swallowed errors and empty-success fallbacks, then passing once fixed" width="820">
<br>
<img src="https://raw.githubusercontent.com/alfredosdpiii/loki/main/docs/demo/scenario-slop.gif" alt="loki slop reporting complexity hotspots, token-normalized clones and import cycles, then verifying the refactor drops the index from 55 to 0 with --base HEAD" width="820">
</div>

## Configuration

Policy lives in `.loki/loki.json` and is read from the committed base:

```json
{
  "rule_packs": ["core", "python", "typescript", "phoenix", "shell"],
  "shell_commands": [
    {"command": "npm test", "cwd": ".", "inputs": ["package.json", "package-lock.json"]}
  ],
  "slop": {"block": true, "max_index": 40, "max_index_increase": 2, "exclude": ["generated/**"]},
  "pre_write": "security",
  "elixir_security": {"sobelow": {"block": "high", "warn": "medium"}}
}
```

| Setting | Default | Effect |
| --- | --- | --- |
| `typescript_check` | on when `tsconfig.json` exists | `false` disables it; `true` blocks on setup errors. Solution configs (`"files": []` with `references`) check every referenced project |
| `typescript_timeout_secs` | 12 in hooks | Seconds the TypeScript check may run (1 to 600); overrides `LOKI_HOOK_TIMEOUT` |
| `LOKI_HOOK_TIMEOUT` | 20 | Seconds a hook may run (1 to 600); when set, the TypeScript check uses it instead of its 12-second cap |
| `slop.block` | `true` from `loki init` | Blocks writes that introduce new CC hotspots, `cc-gauge` violations, clones, or import cycles |
| `pre_write` | `"security"` from `loki init` (`"strict"` if omitted) | `"security"` enforces only Tier-0 security, secrets, protected paths, and shell-writes in `PreToolUse`, running quality/complexity in `PostToolUse` + `Stop`; `"strict"` blocks all rules before write (`LOKI_PRE_WRITE` overrides) |
| `slop.exclude` | `[]` | Extra globs excluded from slop checks (tests and `fixtures/`/`testdata/` are excluded automatically) |
| `hygiene` | `"on"` | `"off"` disables it; `"all"` adds layout, naming, and lower-precision `nits` rules |
| `LOKI_HYGIENE` | unset | `off`, `on`, or `all`; overrides `hygiene` |
| `shell_commands` | none | Exact reviewed commands admitted under `--shell-guard` |
| `LOKI_STRICT=1` | off | Missing analyzers fail instead of reporting `NOT CHECKED` |
| `LOKI_PYTHON=<path>` | active venv, conda env, or `.venv` | Interpreter asked whether a new Python import resolves |
| `LOKI_DAEMON=0` | on | Runs every hook in-process instead of via the warm daemon |

## Supported agents

| Agent | Integration |
| --- | --- |
| Antigravity (`agy`) | `.agents/hooks.json` with Pre/PostInvocation diagnostic spool |
| Claude Code | `.claude/settings.json` hooks |
| Codex | `.codex/hooks.json` hooks |
| Factory Droid | `.factory/hooks.json` hooks |
| Pi | `.pi/extensions/loki.ts` |
| OMP | `.omp/extensions/loki.ts` |
| [Ultron](https://github.com/alfredosdpiii/ultron) | Built in (`loki init --minimal` installs `.loki/` only) |

## Documentation and development

- [Reference](https://github.com/alfredosdpiii/loki/blob/main/docs/reference.md): every check, rule, threshold, and limitation
- [Benchmark protocol](https://github.com/alfredosdpiii/loki/blob/main/benchmarks/README.md) and [latest results](https://github.com/alfredosdpiii/loki/blob/main/artifacts/comprehensive-summary-2026-09-26.md)
- [Blind holdout cases](https://github.com/alfredosdpiii/loki/blob/main/benchmarks/holdout2_cases.json) and [runner](https://github.com/alfredosdpiii/loki/blob/main/benchmarks/holdout.py)

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```
