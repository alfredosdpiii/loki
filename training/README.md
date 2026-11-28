# Training `codehygiene` (1.58-bit QAT)

This directory contains the offline dataset mining, PyTorch 1.58-bit QAT fine-tuning, and `weights.npz` export pipeline for Loki's embedded `codehygiene` model.

## Files

- `taxonomy.py` — Existing 8 upstream squiggle kinds + 4 new AI-slop kinds (`defensive_bloat`, `stub_placeholder`, `dead_compat_shim`, `wrapper_ceremony`) and labeling rubrics.
- `archive.py` — Bit-exact packer/unpacker for `vendor/codehygiene/weights.npz` (5 trits/byte + float32 scales/biases + UTF-32-LE metadata).
- `model.py` — PyTorch port of `codehygiene` (`CodeHygieneNet`) with BitNet 1.58-bit STE QAT and direct `.to_npz()` export.
- `mine_data.py` — Hard-negative miner, Gemini-assisted auditor, paired slop injector, real-code labeler, and repo-level train/val/test splitter.
- `train_qat.py` — Two-stage QAT training loop with asymmetric focal BCE loss and per-kind precision calibration.
- `colab_train.ipynb` — Ready-to-run Google Colab notebook (L4/A100).
- `test_parity.py` — Verifies exact archive round-trip and `< 1e-5` PyTorch-vs-NumPy forward-pass parity.

## Quickstart

### 1. Verify parity
```bash
PYTHONPATH=. uv run --with numpy --with torch python training/test_parity.py
```

### 2. Build a dataset
```bash
export GEMINI_API_KEY=...

# Mine false positives from clean repos
PYTHONPATH=. python training/mine_data.py mine-hard-negatives \
  --repos /path/to/repo1 /path/to/repo2 \
  --out data/hard_negatives.jsonl \
  --audit-with-gemini

# Inject paired AI slop with exact line-level diff labels
PYTHONPATH=. python training/mine_data.py inject-slop \
  --repos /path/to/repo1 /path/to/repo2 \
  --out data/synthetic_slop.jsonl \
  --count 400

# Optionally label real agent outputs (e.g. SlopCodeBench)
PYTHONPATH=. python training/mine_data.py label-real \
  --inputs /path/to/agent_runs \
  --out data/real_labeled.jsonl

# Split strictly by repository (no repo leakage)
PYTHONPATH=. python training/mine_data.py split \
  --inputs data/hard_negatives.jsonl data/synthetic_slop.jsonl \
  --out-dir data/splits
```

### 3. Train & export `weights.npz`
```bash
PYTHONPATH=. python training/train_qat.py \
  --train data/splits/train.jsonl \
  --val data/splits/val.jsonl \
  --test data/splits/test.jsonl \
  --out-dir out_qat \
  --num-kinds 12 \
  --target-precision 0.85
```

- Use `--num-kinds 8` for a zero-code drop-in replacement of `vendor/codehygiene/weights.npz`.
- Use `--num-kinds 12` to add the 4 new AI-slop kinds (then add the 4 entries to `SPEC` in `src/hygiene_model.rs` and wire `thresholds.json` per-kind thresholds).
