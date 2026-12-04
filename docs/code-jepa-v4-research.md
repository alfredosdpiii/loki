# Code-JEPA v4 Research: Compact Code-Shape Modeling Under `<100 KB` and `<1 ms`

Loki's v2 and v3 JEPA experiments stalled because 16–18D hand-engineered function scalars suffer from the Tabular SSL Paradox (low-dimensional bottlenecks collapse and rarely beat zero-collapse tabular models) and mean-pooled neighbor graphs destroy structural mutual information. The highest-leverage path for Code-JEPA v4 is to establish zero-collapse baselines with Mondrian conformal calibration first, then move JEPA from scalar vectors onto a 1D "Squint-Test" line-profile `conv1d` Patch-JEPA paired with hashed 1-WL AST histograms and PNA-lite neighborhood aggregation.

---

## 1. Why Code-JEPA v2 and Graph-JEPA v3 Stalled

Loki's own falsification harness in [research.md](file:///home/bryan/Projects/personal/loki/research.md) (§2 and §6) and [examples/falsify_graph_jepa.rs](file:///home/bryan/Projects/personal/loki/examples/falsify_graph_jepa.rs) already surfaced four concrete failure modes in [src/jepa.rs](file:///home/bryan/Projects/personal/loki/src/jepa.rs) and [src/graph_jepa.rs](file:///home/bryan/Projects/personal/loki/src/graph_jepa.rs):

| Failure Mode | Observed Evidence in Loki | Root Cause |
| :--- | :--- | :--- |
| **Dimensional collapse** | `effective_rank = 4.78 / 12.0`, `mean \|off-diag corr\| = 0.390` | Soft variance/covariance regularization on a 12-D bottleneck let correlated channels collapse into ~5 active directions. |
| **Low-MI neighbor context** | Held-out `zod` real vs. within-bucket shuffled L2: `5.402` vs. `5.568` | Mean-pooling `[mean(N_out), mean(N_in), mean(Siblings)]` is provably non-injective in continuous spaces (GIN, Xu et al. ICLR 2019; PNA, Corso et al. NeurIPS 2020) and erases cardinality, spread, and role heterogeneity. |
| **Unimodal centroid assumption** | Single `clean_centroid` + global `prior_mean` / `prior_std` in [src/jepa.rs](file:///home/bryan/Projects/personal/loki/src/jepa.rs) | Clean code is multimodal (a tiny getter, a parser loop, and a CLI dispatcher are all clean, yet sit far apart in feature space). Global `prior_z` delivered zero decision leverage. |
| **Tabular SSL Paradox** | 18-D scalar shape vector in [src/shape.rs](file:///home/bryan/Projects/personal/loki/src/shape.rs) compressed into a 12-D MLP | Benchmarks (ADBench, [arXiv:2206.09426](https://arxiv.org/abs/2206.09426); ODDS; LATTE; ReTabAD) show that on 16–32D engineered tabular vectors, deep SSL bottlenecks routinely lose to raw-feature density and tree models. |

**Core lesson:** Do not add more MLP parameters on top of the same 18 scalars and mean-pooled neighbors. Fix the baseline bar, fix the input representation, and fix the scoring geometry.

---

## 2. Zero-Collapse Tabular Baselines First

Before training any new neural JEPA on 18-D scalar shapes, every candidate model must beat three zero-collapse baselines that fit Loki's `<100 KB` weight budget and `<1 ms` pure-Rust CPU constraint:

1. **Cluster-Conditional GMM Mahalanobis ($K = 8\text{--}16$):**
   - Models multimodal clean-code archetypes directly instead of collapsing them to one `clean_centroid`.
   - Footprint: `<15 KB` (means + diagonal or low-rank/full $18 \times 18$ precisions); inference `<20 µs`.
2. **Tiny Isolation Forest (64–128 trees, max depth 8):**
   - Captures axis-aligned structural outliers (e.g., high nesting + zero error handling + high line count) with zero training instability.
   - Footprint: `<40 KB`; inference `<50 µs`.
3. **Input-Space Masked-Feature Predictor (T-JEPA-lite without collapse):**
   - Inspired by **T-JEPA** (Tabular JEPA, ICLR 2025, [arXiv:2410.05016](https://arxiv.org/abs/2410.05016)), which predicts masked *internal* feature subsets of a single entity (`x_ctx -> x_tgt`) rather than relying on noisy neighbor graphs.
   - Instead of predicting a learned latent $z_{\text{tgt}}$ (which can collapse), predict the standardized raw feature subset directly with a tiny Ridge or 1-hidden-layer MLP taking `[x ⊙ m, m]` (input dim `2D = 36`).
   - Because targets live in fixed input space, representation collapse is mathematically impossible. Anomaly score = masked reconstruction residual across $M$ deterministic feature masks.

### Replace Global `prior_z` with Mondrian Conformal $p$-Values

A single `prior_mean` / `prior_std` cannot calibrate across languages or function archetypes. **Mondrian conformal prediction** stratifies calibration scores by coarse structural role (e.g., 8–16 strata by language family × LOC bucket or cluster ID):

- Store 8–16 sorted arrays of 256 `f32` calibration residuals (`8–16 KB` total).
- At inference, compute $p = \frac{1 + |\{s_i \ge s_{\text{new}}\}|}{1 + N_{\text{stratum}}}$ via binary search (`<5 µs`).
- Gives finite-sample false-positive control per archetype and principled **abstention** when a stratum has low calibration support.

---

## 3. Upgrade Inputs Before Parameters: `<1 ms` Code-Shape Representations

Recent empirical studies show what AI-generated structural erosion actually looks like, and why static 18-D counts miss much of it:

- **SlopCodeBench** ([arXiv:2603.24755](https://arxiv.org/abs/2603.24755), 2026): Structural erosion worsens in **~77%** of agentic trajectories and verbosity in **~75.5%**; agent code finishes **2.3× more verbose** and **2.0× more eroded** than human OSS (pass-through wrappers, single-use helpers, dead indirection).
- **GitClear 2025** (200M+ LOC): Within-commit cloned blocks rose **+81%**, moved/refactored lines fell ~40%, and cross-file function calls dropped (insular single-file blocks).
- **LLM Readability Anti-Patterns** ([arXiv:2605.13280](https://arxiv.org/abs/2605.13280), 2026): "Overblanking" (erratic vertical whitespace), narrator comments, generic catch/swallow boilerplate, assign-then-return locals, and arrow nesting.
- **CodeGuardX (2026):** A 33-D non-transformer AST + behavioral + stylometry vector with XGBoost reaches **~89.4% F1** under formatting and obfuscation because AST invariants survive formatters. **Framing warning:** Binary AI-vs-human classifiers drop from `>0.95` to `~0.65` F1 on co-authored code—Loki should frame Code-JEPA as continuous **structural erosion / shape surprise**, never binary AI detection.

Three pure-Rust representations capture these patterns under `<1 ms` with zero transformer overhead:

### 3.1 1D "Squint-Test" Line-Profile Patch-JEPA (`conv1d`)
Human reviewers spot bad code shape by squinting at a function's silhouette—arrow nesting, copy-pasted stanzas, overblanking periodicity, and boilerplate walls. A scalar summary averages those patterns away.

- Encode each function as an $L \times C$ matrix ($C = 12\text{--}16$ per-line channels):
  `[indent_depth, indent_delta, line_len, blank_flag, comment_flag, branch_flag, loop_flag, return_flag, error_guard_flag, call_count, assign_flag, token_class_entropy]`
- Run a tiny 2-layer `conv1d` encoder (~20K FLOPs, `<0.02 ms`/function). Loki already has an in-process 1.58-bit ternary `conv1d` implementation in [src/hygiene_model.rs](file:///home/bryan/Projects/personal/loki/src/hygiene_model.rs).
- **JEPA pretext task:** Mask a contiguous 25–40% span of lines (Patch-JEPA) and predict the masked span's latent representation from the surrounding visible lines.
- **Why JEPA actually shines here:** Unlike 18 scalars, a variable-length line sequence has genuine spatial structure and high mutual information between adjacent spans. A clean function's middle block is structurally predictable from its signature, setup, and tail; bolted-on slop, duplicated catch walls, and erratic overblanking spike the span-prediction residual.

### 3.2 Hashed 1-WL AST Subtree Histograms (`<0.1 ms`/fn)
- Run 2 iterations ($h = 2$) of Weisfeiler–Lehman subtree hashing over normalized AST node kinds (stripping identifier names and literal values) into a $B = 64\text{--}128$ CountSketch vector with `log1p` scaling.
- Invariant to formatting and variable renaming.
- Cosine similarity between sibling functions' 1-WL vectors gives near-free intra-file clone detection (directly targeting GitClear's +81% within-commit clone spike).

### 3.3 PNA-Lite Neighborhoods + Directed RWSE (`<0.2 ms`/repo)
If cross-function graph context is kept at all, replace mean-pooling with:
- **PNA-lite aggregation:** `[mean, std, max, log1p(|N|)]` plus edge features `[same_file, log1p(call_freq), rel_line_dist]` (`<0.05 ms`). This preserves cardinality and outlier neighbors.
- **Directed Random-Walk Structural Encoding (RWSE):** $K = 4\text{--}8$ step return/reachability probabilities (`<0.2 ms`/repo). Strictly local, sign-invariant, and valid on disconnected directed call graphs (strictly better than Laplacian eigenvectors for Loki).
- **SlopCodeBench / GitClear ratios:** Add wrapper-indirection ratio (1-call pass-throughs), intra-file clone max-cosine, cross-file call ratio, and blank-line periodicity to the scalar feature set.

---

## 4. Collapse-Free Loss & Scoring Geometry

Recent JEPA loss research simplifies training and removes EMA/stop-grad tuning headaches, with two important caveats for small dimensions:

- **LeJEPA** (Balestriero & LeCun, Nov 2025, [arXiv:2511.08544](https://arxiv.org/abs/2511.08544)) & **Weak-SIGReg** (Mar 2026, [arXiv:2603.05924](https://arxiv.org/abs/2603.05924)):
  $$\mathcal{L}_{\text{LeJEPA}} = (1 - \lambda)\,\mathcal{L}_{\text{pred}} + \lambda\,\text{SIGReg}(Z)$$
  SIGReg enforces isotropic Gaussian embeddings via the Epps–Pulley characteristic-function test across $M$ random unit projections, removing asymmetric predictor / EMA hacks at zero inference cost.
- **Caveat 1 (Dimension $D \le 32$):** At $D \le 32$, exact $D \times D$ covariance regularization (proper VICReg variance hinge + off-diagonal squared-covariance penalty, or Weak-SIGReg) has zero sketching variance and trivial cost. Epps–Pulley ECF estimates become noisy when batch size `< 128`. Use exact $D \times D$ covariance for $D \le 32$, and SIGReg only if latent dim grows to $D \ge 64$.
- **Caveat 2 (Never score by origin/centroid distance under SIGReg):** Pushing embeddings toward $\mathcal{N}(0, I)$ merges distinct clean-code archetypes into one ball. Always score anomalies via **predictor residual** $\|\hat{z}_{\text{tgt}} - z_{\text{tgt}}\|_2$, never $\|z - \mu_{\text{clean}}\|_2$.
- **Graph-JEPA** (Skenderi et al., TMLR 2025, [arXiv:2309.16014](https://arxiv.org/abs/2309.16014)) & **HP-JEPA** (Xu et al., Aug 2026, [arXiv:2608.00491](https://arxiv.org/abs/2608.00491)): Predicting hyperbolic coordinates or multi-resolution partitions does not fix a low-MI neighbor graph and violates Loki's `<1 ms` budget. Skip hyperbolic GNNs.

```mermaid
flowchart LR
    Fn["Function AST + Lines"] --> Scalar["Scalar + 1-WL + Slop Ratios"]
    Fn --> Lines["L x 14 Line-Profile Matrix"]

    Scalar --> Base["Zero-Collapse Baselines (GMM / IForest / Masked Ridge)"]
    Lines --> Conv["2-Layer conv1d Patch-JEPA (Span Masking + Exact Cov Loss)"]

    Base --> Res["Residual / Density Scores"]
    Conv --> PredRes["Span Predictor Residual"]

    Res --> Mondrian["Mondrian Conformal Calibration (8-16 Archetype Strata)"]
    PredRes --> Mondrian

    Mondrian --> Gate["Continuous Shape-Surprise p-Value or Abstain"]
```

---

## 5. Honest Verdict on Action-Conditioned Code-JEPA & Code World Models

No published 2025–2026 paper demonstrates a lightweight, zero-LLM JEPA over ASTs or git edit trajectories:

- **LLM-scale code world models:** **LLM-JEPA** ([arXiv:2509.14252](https://arxiv.org/abs/2509.14252)), **Meta CWM** ([arXiv:2510.02387](https://arxiv.org/abs/2510.02387), 32B), and **SWE-World** ([arXiv:2602.03419](https://arxiv.org/abs/2602.03419)) rely on multi-billion-parameter LLMs to simulate execution or NL↔code alignment.
- **Architectural analogies (not code-proven):** **V-JEPA 2-AC** ([arXiv:2506.09985](https://arxiv.org/abs/2506.09985)), **BeliefGraph-JEPA** ([arXiv:2610.05409](https://arxiv.org/abs/2610.05409), action-conditioned graph time-series), and **JEPA-Loc** ([arXiv:2612.04116](https://arxiv.org/abs/2612.04116), temporal error localization via predictive inconsistency) offer useful templates, not validated code-shape results.
- **Warning from PreVision** ([arXiv:2612.04946](https://arxiv.org/abs/2612.04946)): Observation-level world models fail on code because superficially similar edits produce wildly different outcomes; models must predict **downstream outcomes** (test failures, cross-file impact, reverts).
- **CPU git-history models:** **KG-Commit (2026)** builds dynamic git knowledge graphs on CPU for JIT defect prediction (~1.33 s/commit—far too slow for `<5 ms` hooks), and **ReDef (2025)** showed commit models easily overfit superficial formatting artifacts.

### The Tautology Trap
Never train same-file `(shape_before, diff) -> shape_after`. That collapses into trivial arithmetic (`x + Δx`) and looks good on validation loss while learning zero semantics. Only two non-tautological targets are worth testing for an action-conditioned Code-JEPA:
1. **Cross-file co-change / affected-test ranking** (`Recall@3` on unseen repos).
2. **Downstream revert or fix-up commit risk** (`PR-AUC` on chronological splits).

### Five Mandatory Falsification Gates for Code-JEPA v4
Extend [examples/falsify_graph_jepa.rs](file:///home/bryan/Projects/personal/loki/examples/falsify_graph_jepa.rs) so no v4 model ships unless it passes all five gates:

1. **Non-tautological target:** Masked span prediction, cross-file impact, or downstream revert risk—never `x + Δx`.
2. **Beat cheap baselines:** Outperform GMM Mahalanobis, Isolation Forest, Input-Space Masked Ridge, and (for cross-file impact) reverse-imports + git co-change on **chronological** and **unseen-repo** splits.
3. **Permutation controls:** Real pairs must beat within-bucket shuffled context, action-shuffled diffs, and time-reversed trajectories by a clear margin (not `5.402` vs. `5.568`).
4. **Collapse-free representation:** `effective_rank / dim >= 0.6` and `mean |off-diag corr| <= 0.15`.
5. **Runtime + abstention:** `<2 ms` pure-Rust CPU latency, `<100 KB` weights, and calibrated Mondrian abstention on low-support strata or shallow git histories.

---

## 6. Prioritized Experiment Ladder

Run these in order; stop and keep the winner if a downstream step fails its falsification gate:

| Step | Experiment | Budget | Success Criterion |
| :--- | :--- | :--- | :--- |
| **1. Baselines + Calibration** | Implement GMM ($K=12$), Isolation Forest, Input-Space Masked Ridge (T-JEPA-lite), and Mondrian conformal $p$-values on current 18-D [src/shape.rs](file:///home/bryan/Projects/personal/loki/src/shape.rs) + SlopCodeBench/GitClear ratios. | `<60 KB`, `<0.1 ms` | Establishes the honest floor and replaces zero-leverage `prior_z`. |
| **2. Squint-Test Patch-JEPA** | Build the $L \times 14$ line-profile extractor + 2-layer `conv1d` span-masked Patch-JEPA (reusing [src/hygiene_model.rs](file:///home/bryan/Projects/personal/loki/src/hygiene_model.rs)) with exact $D \times D$ covariance regularization + predictor-residual scoring. | `<50 KB`, `<0.05 ms`/fn | Beats Step 1 on real slop/erosion benchmarks and passes `effective_rank / dim >= 0.6` + span-shuffle control. |
| **3. 1-WL + PNA-Lite Graph** | Add $h=2, B=64$ hashed 1-WL AST subtree histograms, PNA-lite `[mean, std, max, log1p(\|N\|)]`, and directed RWSE ($K=6$). | `<30 KB`, `<0.3 ms` | Beats within-bucket shuffled `zod` control decisively (fixing v3's `5.402` vs. `5.568` tie). |
| **4. Optional Action-Conditioned JEPA** | Prototype cross-file impact / fix-up risk predictor only if Steps 1–3 leave clear headroom and historical git labels exist. | `<100 KB`, `<2 ms` | Beats reverse-imports + co-change frequency on unseen-repo `Recall@3` and action-shuffle control. |

---

## 7. Unresolved Gaps & Open Questions

- **Ground-truth erosion dataset:** Loki needs a clean, version-controlled evaluation split combining real human OSS functions, SlopCodeBench-style eroded trajectories, and co-authored edits so binary AI-detection artifacts do not confound structural-erosion metrics.
- **Cross-language line-profile normalization:** Indentation semantics differ between Python/YAML (syntactic) and Rust/TypeScript/Go (formatter-enforced); Step 2 must verify whether language-stratified Mondrian calibration is sufficient or if `indent_depth` needs per-language normalization.
- **Exact quantization impact:** Loki's `conv1d` in [src/hygiene_model.rs](file:///home/bryan/Projects/personal/loki/src/hygiene_model.rs) uses 1.58-bit ternary weights; whether continuous JEPA predictor residuals stay well-calibrated under ternary quantization vs. `int8` needs an empirical ablation in Step 2.
