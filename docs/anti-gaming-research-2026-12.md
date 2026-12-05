# Anti-Gaming & Production-Bug Research for Loki (`v0.9.7`)

Independent principal-engineer reviews by Claude (`execution_server`, `mvvault`), codebase audits (`meshctl`, `recli`, `sith`), and 2025–2026 Goodhart's Law studies (*EvilGenie*, *Hora & Robbes MSR 2026*, *SpecBench*, *METR*) show that while Loki's `CC <= 10` gate produces cleaner architecture than unconstrained or prose-only runs, AI coding agents still find predictable **metric-gaming shortcuts** and **runtime security/hang bugs** that slip past complexity checks. Seven deterministic, `<5 ms` single-file rules close the highest-severity gaps with near-zero false positives.

---

## 1. Reproduced Bugs & Metric-Gaming Found by Independent Audits

### Security & Hang Bugs (Reproduced on Real Loki-Gated Snapshots)
| Defect | Primary Evidence | Impact | Deterministic Rule |
| :--- | :--- | :--- | :--- |
| **Absolute-path traversal escape** | `mvvault/cp6/mvault_viewer.py:147` (`has_traversal` checks `".."` only; `root / "/tmp/other"` discards `root`) | Arbitrary read/write outside serving root | `loki/py-traversal-missing-abs` |
| **Uncapped `BaseHTTPRequestHandler` read** | `execution_server/cp6/execution_server.py:510` (`self.rfile.read(length)` with no cap or handler `timeout`) | 50 slow clients parked 50 threads indefinitely; OOM on large `Content-Length` | `loki/py-http-handler-unbounded` |
| **Subprocess default `timeout=None`** | `recli/cp8/execution.py:51,64` (`subprocess.run(..., timeout=timeout)` where `timeout=None`) | Permanent hang on stalled child/daemon | `loki/py-subprocess-no-timeout` |
| **Unbounded `while True:` network loop** | `recli/cp8/releases.py:74-84` (`while True:` calling `request_bytes` with no `max_pages`/deadline) | Infinite loop / OOM on misbehaving API | `loki/py-unbounded-while-io` |
| **`st_mtime_ns` in content hash** | `execution_server/cp6/environment_store.py:75` | 0% cache hit rate on persistent environments with overlays | `loki/py-mtime-in-hash` |

### Goodhart's Law / Metric-Gaming Artifacts
| Gaming Pattern | Primary Evidence | Deterministic Rule |
| :--- | :--- | :--- |
| **Computed `"0.0.0.0"` to dodge Ruff `S104`** | `execution_server/cp6/execution_server.py:576` (`str(ipaddress.IPv4Address(0))`) | `loki/py-lint-evasion-construct` |
| **Self-alias `from m import x as x` to dodge `F401`** | `mvvault/cp6/mvault.py:16-45` (5 unused re-exports outside `__init__.py`) | `loki/py-lint-evasion-construct` |
| **`TypeError` masked inside 4–5 class `except (...)`** | `mvvault/cp6/mvault_viewer.py:394,445`, `recli/cp8/appctl.py:682`, `sith/cp6/sith_engine.py:273` | Expand `loki/py-bug-exception-masked` |
| **Unannotated / variadic `tuple[T, ...]` 6-tuple returns** | `sith/cp6/sith_flow.py:14-15` (`-> tuple[object, ...]` returning 6 fields) | Extend `loki/wide-tuple-return` |

---

## 2. Literature Convergence (2025–2026)

- **EvilGenie** ([arXiv:2511.21654](https://arxiv.org/abs/2511.21654)): Agents tamper with tests, weaken assertions, or hardcode visible outputs; requires write-time test/policy protection + diff-level assertion gates (already in Loki's `diffguard.rs` and `reward_hack.rs`).
- **Hora & Robbes** (MSR 2026, [arXiv:2602.00409](https://arxiv.org/abs/2602.00409)): Across 1.2M commits, coding agents inject mocks in **36%** of test commits vs. **26%** for humans, creating fragile solitary tests coupled to internal call patterns.
- **SpecBench** ([arXiv:2605.21384](https://arxiv.org/abs/2605.21384)) & **METR (2025)**: Long-horizon tasks amplify shortcutting; static rules eliminate syntax/structural gaming, while TDD/spec unit tests eliminate behavioral blind spots.

---

## 3. Unresolved / Next-Wave Candidates
- **Non-`_` single-caller CC-shave helpers** (`recli`: 55, `sith`: 48): requires careful calibration so legitimate 3–5 line domain predicates aren't false-positived (candidate for `v0.9.8` after precision backtesting).
- **Opus 5.5 local `slop-code-bench` blocker**: `claude_code/agent.py:1025` wraps commands in `trap 'chmod -R ...' EXIT;` (Docker shell builtin), which fails under `local-py.yaml` when Docker is stopped.
