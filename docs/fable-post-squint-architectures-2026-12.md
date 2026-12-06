# Fable 5.2 xhigh Research Synthesis: Post-Squint Non-LLM Architectures & Deterministic Mechanisms (2026-12-06)

Synthesizes three independent **Fable 5.2 (`--effort xhigh`)** empirical research & red-team sprints run against real SlopCodeBench rollouts, `click`, `requests`, `zod`, and `loki`. Zero LLM-as-a-judge; every candidate was piloted on real corpora before reporting.

---

## 1. Sub-100KB, `<1 ms` CPU Non-LLM Model Architectures (`task-1853`)

### Critical Finding on Shipped Squint-JEPA
- On `eval_code_shape_suite` (human `click` + `requests` vs. late agent checkpoints), shipped Squint-JEPA scores **AUROC 0.745**, but after `ruff format` on both sides it collapses to **0.549** `[0.514, 0.591]` (MaskedRidge drops `0.648 → 0.544`). Most of its separation was formatting, not code structure.
- **Lexer event-stream models stay formatter-invariant** (`0.70–0.72` AUROC before and after `ruff format`).
- A **parser-supplied scope stack** cuts next-event surprisal at block exits by **24%** and at `else/except/finally` by **46%**.

### Pilot Comparison (single-thread Ryzen 9 8945HS, release build)

| Architecture | Weights | Latency / fn | Collapse Risk | Formatter-Invariant | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Shipped Squint-JEPA | 5,192 f32 | 57.6 µs | Yes | No (`0.549` after fmt) | Needs formatter-normalized re-eval |
| **1. Scope-Stack SSM** | **75,320 int8 (~78 KB)** | **21.8 µs** | **None** | **Yes (`0.70–0.72`)** | **Ship as shadow signal (2-sided conformal)** |
| **3. HDC Sign Sketch** | **0 learned (128 B/fn)** | **16.6 µs** | **None** | **Yes** | **Ship as near-clone index** |
| **4. Def-Use Pointer / MPNN** | **4,096 / 4,545** | **36.5 µs** | **None** | **Yes (AUROC `0.827`)** | **Promising floor; train MPNN on real fix commits** |
| 2. Arrow-of-Time Edit Energy | 8,704 int8 | 15.4 µs | None | Yes | **Killed** (loses to size-delta `0.621` vs `0.659`) |
| 5. Probe Skip-Gate Router | 8,208 f32 | 108 µs/file | None | Yes | **Killed** (recall doesn't transfer across groups) |

### Key Pilot Numbers
- **HDC Sign Sketch (1024-bit SimHash over bound AST-in-scope features):**
  - Agent pool near-clone retrieval (3 lines deleted): **89.3% Recall@1**, **74.0% TPR @ 0.1% FPR** (vs. shipped 1-WL: `75.4%` Recall@1, `55.4%` TPR @ 0.1% FPR).
  - Tracks SCB `cloned_pct` (`ρ = +0.095, p = .005`) where shipped 1-WL does not (`+0.01`).
  - Exact incremental updates per statement edit (`~1 µs`), `9.9 ns` per comparison.
- **Def-Use Pointer (Variable-Misuse Detection):**
  - Swapping two same-length variables changed Squint's residual in only `16/319` functions (blind by construction).
  - 4,096-weight hashed pointer floor hits **51.0% top-1** (vs. 22.2% MRU) and **0.827 AUROC** on synthetic misuse.

---

## 2. Novel Deterministic Mechanisms & Rollout Forensics (`task-1844`, `task-1840`)

### Empirical Rollout Findings (392 SlopCodeBench checkpoints)
- **49% of all writes** (`1,577 / 3,209`) were blocked by the post-write hook.
- **8.6% of all writes** (`275`) were blocked **solely on import order (`I001`)**.
- **85%** of same-function CC re-blocks (`223`) had CC unchanged or higher on the next write; **24%** of later-checkpoint CC blocks hit functions already sitting at `CC >= 8`.
- On `Opus 5.5 + pstack + Loki`, **23 pre-write denials** discarded **36–37% of all Write/Edit characters** (~44K chars/cp), and **9 of 23** were mid-refactor `F821`/`F401`.

### Shipped in `v0.10.0` Deterministic Core
1. **Executed Sandboxed Witness Probes** (`src/witness_probe.rs` + `src/witness_driver.py`): replaces toy Rust AST simulation with real Python execution inside `sandbox.rs` (`bwrap`/Seatbelt, `--unshare-net`, 1s alarm), inferring polarity from `(benign, known-bad control, hostile)`. Scored **9/9 true witnesses, 0 FPs** at ~21 ms/file on the 26-case adversarial suite.
2. **Gauge-Invariant Complexity Hardening** (`src/cc_gauge.rs`): strips strings/docstrings before CC/callee counting, fixes `in` regex word boundary, accounts for `match`/`case` arms before discounting, handles one-line `def` + trailing comments, removes `= None` flag double-count, and anchors mutual-recursion cycles.
3. **Finding Settlement, Self-Healing & CC Hysteresis** (`src/settle.rs`, `src/hook.rs`, `src/run.rs`):
   - Silent `ruff check --fix --select I001,F401,RUF100` before post-write checks; `I001` filtered from pre-write preview.
   - One verdict per `(file, line)` site (`loki/witness` > external lint > `loki/*`), capped at 8/round (max 2 rounds).
   - `C901` hysteresis message targeting `CC <= 8` (headroom below 10).
   - Enriched `SessionStart` Python policy summary.

### Next Deterministic & Non-LLM Candidates (Post-`v0.10.0`)
1. **Port HDC Sign Sketch (`src/hdc_clone.rs`)** from Fable's pilot as Loki's primary low-FPR near-clone index.
2. **Port Scope-Stack SSM (`~78 KB int8`)** as a formatter-invariant shadow signal with two-sided conformal bands.
3. **Calorimeter (`perf_event_open` + `/proc/self/io` at 1×/2×/4×)** for pre-PR `O(n²)` I/O/CPU storm detection.
4. **Symmetry Ratchet with Environment Twins** (`PYTHONHASHSEED`, TZ, locale, reversed tmpfs dir order, CRLF/BOM) & **Behavior Write-Ahead Log** at Stop/pre-PR.
