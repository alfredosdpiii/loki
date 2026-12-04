# Loki Frontier Deep Research (`v1.0` → `v2.0`): Formal/DB Verification, Self-Evolving Guardrails & Kernel Micro-Sandboxing

**Top-line summary:** With write-time slop/reward-hacking rules, `loki mcp-proxy`, `loki attest`, `loki conventions`, and `loki pre-pr` already shipped, Loki's next leap targets the **three remaining hard ceilings**: (1) the ~26.5% DB/schema/state-machine bug slice via embedded SQL/Schema-Graph static checks and auto-triggered Quint/DST runners, (2) preventing rule bloat via a `shadow` tier with Beta-Binomial credible intervals and `git revert`-to-rule backtesting, and (3) closing bash-parser bypasses and multi-turn retry waste via a `<10 ms` kernel `loki sandbox` and proactive pre-edit `loki mcp-serve`. Every recommendation keeps Loki's hot path 100% deterministic and LLM-free.

```mermaid
flowchart LR
    A["Agent Pre-Edit"] --> B["loki mcp-serve (<1ms)"]
    B --> B1["get_file_constraints & validate_patch_dry_run"]
    A --> C["loki sandbox (~2-10ms)"]
    C --> C1["Mount-NS RO overlay (.git/hooks, .loki) + Landlock/Seccomp + CLONE_NEWNET on taint"]
    A --> D["Write / Stop / Pre-PR"]
    D --> D1["Schema Graph: ''-vs-UNIQUE, PII Scrub, squawk_syntax (<50ms)"]
    D --> D2["Auto-Trigger: quint run / shuttle PCT / turmoil / eugene (2-60s)"]
    D --> E["Self-Evolving Loop (telemetry.rs)"]
    E --> E1["shadow -> warn -> block (Beta-Binomial CI)"]
    E --> E2["loki mine-candidates + loki rule-backtest (0% HEAD FPR)"]
```

---

## 1. Pillar 1 — Attacking the 26.5% DB, Schema & State-Machine Bug Slice

Our 598-PR audit (`aqua` + `ai-parser-studio` + 16 `~/attic` repos) showed ~26.5% of PRs hit schema/ordering/transaction/PII/lock-eviction bugs that syntax linters miss.

### A. Universal Write-Time Wins (`<50 ms`, Zero User Specs Required)
- **Lightweight Schema Graph + `squawk_syntax` / `pg_query.rs`:**
  - [`squawk_syntax`](https://github.com/sbdchd/squawk) (pure-Rust Postgres CST parser, `<10–50 ms`, zero DB) catches `ACCESS EXCLUSIVE` lock traps, missing `CONCURRENTLY`, missing `SET LOCAL lock_timeout`, and unindexed FKs.
  - [`pg_query.rs`](https://github.com/pganalyze/pg_query.rs) (embedded `libpg_query`) enables two high-ROI checks directly from our PR audit:
    1. **Unique-Index Empty-String (`''`) Collision Detector:** Builds a table/index map from migrations and flags `SET col = ''` / `VALUES ('')` on columns covered by a `UNIQUE` index without `WHERE col <> ''` (catches `aqua#420` in `<50 ms`).
    2. **Schema-Aware PII Scrub Completeness:** Verifies that modified anonymize/delete queries (`UPDATE ... SET`, `DELETE`) cover every PII-tagged column on the table (catches `aqua#420`'s missed `id_number_key`).
- **Vacuous-Truth Authz Rule (`<5 ms`, pure Rust):** Flag `.all()` / `.every()` / `all(...)` inside auth/permission functions when no non-empty guard exists (`[]` evaluates to `true`, catching `zpd-readerbee#1222`-class bypasses).

### B. Opt-In Auto-Triggered Formal & DST Accelerators (`2–60 s`)
Because Loki is zero-LLM, it cannot invent formal specs—but it **can auto-detect checked-in specs/harnesses** when touched diffs hit high-risk paths (`Mutex`, `RwLock`, `tokio::spawn`, migrations, outbox/DLQ, auth):
- **Stop-time (`<5–8 s`, respecting the ~3 s warm agent feedback ceiling):**
  - [`quint run`](https://quint.sh) (shallow randomized simulation, `<2 s`), [`awslabs/shuttle`](https://github.com/awslabs/shuttle) PCT (`depth=2, iterations=100`, emits exact replay seed), [`tokio-rs/turmoil`](https://github.com/tokio-rs/turmoil) (3–5 fixed seeds), [`stateright`](https://github.com/stateright/stateright), and `sqlx` offline checks.
- **`loki pre-pr` (`15–60 s`):**
  - [`eugene trace`](https://github.com/kaaveland/eugene) (ephemeral Postgres `pg_locks` lock-escalation tracing), [`quint verify`](https://apalache-mc.org/) + [`quint-connect`](https://github.com/informalsystems/quint-connect) (replaying ITF traces against Rust impls), [`kani`](https://github.com/model-checking/kani) (`--harness <name>`), and `loom` on touched lock primitives.
- *Context:* Kleppmann (Dec 2025) and *Vericoding* ([`arXiv:2509.22908`](https://arxiv.org/abs/2509.22908), 82% Dafny / 44% Verus pass rates across 12.5k specs) show proof checkers are the one oracle LLMs cannot spoof.

---

## 2. Pillar 2 — Self-Evolving Guardrails & Zero-Bloat Rule Lifecycle

As Loki grows past 50+ rules, **rule bloat and false-positive fatigue** become the #1 threat to agent solve rate.

### A. Bidirectional Rule Lifecycle (`shadow` → `warn` → `block`) in [telemetry.rs](file:///home/bryan/Projects/personal/loki/src/telemetry.rs)
- Replace fixed demotion thresholds (`blocks >= 10 && thrash >= 0.25`) with **Beta-Binomial credible intervals**:
  - **Auto-demote (`block` → `warn`):** Lower 90% credible bound of `thrash_rate + bypass_rate > 0.20` or upper bound of `conversion_rate < 0.50`.
  - **Auto-promote (`shadow` → `warn` → `block`):** Add a `shadow` (log-only) tier; promote only when $n \ge 15$, lower credible bound of precision/conversion $\ge 0.85$, and upper bound of thrash $\le 0.05$.
- **Low-Cost ROI Proxies (No SWE-bench required):**
  - **SDLI-lite (mid-trajectory debt, [`arXiv:2609.35199`](https://arxiv.org/abs/2609.35199)):** Detect "whack-a-mole" rules where fixing rule $R$ causes the agent to introduce *other* violations in the next edit.
  - **Thrash Delta:** Compare edits-per-file-session when rule $R$ fires vs. unblocked baseline edits.
  - **Rule Subsumption Audit:** Flag rules that always co-fire with a cheaper/faster rule.

### B. Deterministic Half of Bug/Revert-to-Rule Synthesis (`KNighter` / `Semgrep Mandoline` Pattern)
- Research ([KNighter `arXiv:2509.03295`](https://arxiv.org/abs/2509.03295), [QLCoder `arXiv:2511.08462`](https://arxiv.org/abs/2511.08462), [AgentGuard `arXiv:2609.16287`](https://arxiv.org/abs/2609.16287), [Guardrails Beat Guidance `arXiv:2604.11088`](https://arxiv.org/abs/2604.11088)) shows that **negative constraints beat prose guidance**, and reliable rule synthesis requires a **compile/backtest loop** against real buggy vs. fixed commits.
- **Two offline Rust commands for Loki:**
  1. `loki mine-candidates --since 90d`: mines `git log --grep="Revert\|fix:"` into `{buggy_blob, fixed_blob, diff, msg}` JSON bundles.
  2. `loki rule-backtest <rule>`: tests any candidate regex/AST rule against `(commit~1, commit)` target pairs + current `HEAD` tree in milliseconds, requiring **100% target-pair separation and ~0% `HEAD` FPR** before opening a Meta-PR into `.loki/`.
- **Offline Pareto Harness Optimization:** Add `loki export-traces` so external optimizers ([GEPA `arXiv:2507.19457`](https://arxiv.org/abs/2507.19457), [Meta-Harness `arXiv:2603.28052`](https://arxiv.org/abs/2603.28052)) can tune `.loki/loki.json` profiles (`strict`/`balanced`/`fast`) on real repo traces.

---

## 3. Pillar 3 — Kernel `loki sandbox`, Proactive `loki mcp-serve` & Swarm Coordination

### A. Kernel-Level Micro-Sandbox (`loki sandbox`, `~2–10 ms`, +0.5–1.5 MB)
- **Why shell string parsing isn't enough:** A subtle `python3 -c`, `node -e`, or symlink trick can bypass text-based shell guards. Both **OpenAI Codex CLI (`codex-rs`)** and **Anthropic Sandbox Runtime (`srt`)** moved to OS-level sandboxes.
- **Critical kernel detail:** Linux **Landlock is strictly additive**—it *cannot* carve out a read-only `.git/hooks` or `.loki/` inside a writable `/repo`, and its network rules (ABI v4+) are TCP-port-only.
- **Exact architecture for `loki sandbox`:**
  - **Linux:** Mount namespace ([`hakoniwa`](https://crates.io/crates/hakoniwa) or `rustix` `clone3`/`unshare`, with `bwrap` fallback for Ubuntu 24.04 AppArmor userns restrictions): bind `/` RO, bind `<repo>` RW, **overlay RO/tmpfs on `<repo>/.git/hooks` and `<repo>/.loki`**, layer Landlock + [`seccompiler`](https://docs.rs/seccompiler), and unshare `CLONE_NEWNET` (~0 ms) whenever [taint.rs](file:///home/bryan/Projects/personal/loki/src/taint.rs) marks the session `CONFIDENTIAL && UNTRUSTED`.
  - **macOS:** Dynamic Seatbelt profile (`sandbox-exec`) allowing `(subpath "<repo>")`, denying `.git/hooks` & `.loki`, and `(deny network-outbound)` when tainted.

### B. Proactive Pre-Edit MCP Server (`loki mcp-serve`, `<200 KB`, `<1 ms`)
- Post-write rejection (`write → block → re-read → retry`) burns 5–10 turns. Reusing [mcp_proxy.rs](file:///home/bryan/Projects/personal/loki/src/mcp_proxy.rs)'s JSON-RPC stdio framing (no heavy `rmcp` dependency), expose 3 proactive tools:
  1. `get_file_constraints(path)` — active rules, protected status, active multi-agent leases, and taint state *before* drafting.
  2. `validate_patch_dry_run(path, content)` — runs Loki's deterministic checks in-memory and returns compact delta diagnostics (30%–80% token reduction).
  3. `check_invariants(paths[])` — pre-handoff invariant verification.

### C. Lock-Free Multi-Agent Swarm Coordination (`<100 KB`, `<1 ms`)
- **Advisory File Leases (`loki claim` / `loki release`):** `flock`-backed TTL ledger (`.git/loki-leases.json` via `rustix`) enforced inside `PreToolUse` so parallel worktree agents don't collide on the same file.
- **Delegate Structural Merge & Modern VCS:** Configure external [`mergiraf`](https://mergiraf.org/) (Rust Tree-sitter + GumTree merge driver) via `loki init --multi-agent` rather than embedding 30+ grammars (+15–30 MB), and recognize `.jj/` ([Jujutsu](https://jj-vcs.dev/)) workspaces alongside `.git/`.

---

## 4. Ranked Build Order (`v1.0` → `v2.0`)

| Rank | Initiative | Latency | Binary Impact | Primary Unlock |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **`loki mcp-serve`** (`get_file_constraints`, `validate_patch_dry_run`, `check_invariants`) | `<1 ms` | `<200 KB` | Cuts multi-turn rejection retries before the agent writes |
| **2** | **`shadow` tier + Beta-Binomial `audit-rules` + `loki rule-backtest` + `loki mine-candidates`** | `<5 ms` | `<100 KB` | Prevents rule bloat; turns every `git revert`/`fix:` into a verified 0%-FPR rule |
| **3** | **Schema-Graph static checks (`''`-vs-UNIQUE, PII scrub completeness, vacuous-truth `.all()` authz)** | `<50 ms` | Pure Rust (or +`squawk_syntax`) | Attacks the 26.5% DB/schema/authz slice universally with zero user specs |
| **4** | **`loki sandbox`** (Linux mount-ns + Landlock/Seccomp + `CLONE_NEWNET` on taint; macOS Seatbelt) | `2–10 ms` | `+0.5–1.5 MB` | Kernel-enforced `.loki/`/`.git/hooks` & taint exfiltration protection |
| **5** | **Multi-agent `flock` leases (`loki claim`) + `.jj/` + `mergiraf` init + auto-triggered `quint`/`shuttle`/`eugene`** | `<1 ms` / `2–60 s` | `<100 KB` | Safe parallel agent swarms + opt-in formal/DST acceleration |

---

## 5. Unresolved Gaps & Honest Limits
1. **Ubuntu 24.04+ AppArmor userns restrictions:** `kernel.apparmor_restrict_unprivileged_userns=1` can block pure-Rust `clone3` namespaces without a system AppArmor profile; `loki sandbox` needs graceful fallback (`hakoniwa` → `bwrap` → Landlock-only + warning).
2. **Cross-boundary effect ordering without specs:** Catching "S3 delete before DB commit" universally without Quint/DST harnesses requires interprocedural effect-order / typestate analysis.
3. **Cross-language DST gap:** `shuttle`/`loom`/`turmoil` are Rust-only; Python/TS/Elixir lack a zero-setup single-binary deterministic concurrency simulator.
4. **Small-sample local telemetry:** Single-developer repos yield sparse per-rule counts ($n < 10$/month), so Beta-Binomial promotion requires conservative priors or cross-repo pooling.
