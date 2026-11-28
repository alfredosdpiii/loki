"""Two-stage 1.58-bit QAT fine-tuning and threshold calibration for codehygiene."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
from typing import Any
import numpy as np
import torch
import torch.nn.functional as F

from training.archive import fold_archive, unpack_raw_archive
from training.model import CodeHygieneNet, encode_byte_grid
from training.taxonomy import kinds_for_count

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INIT_WEIGHTS = REPO_ROOT / "vendor" / "codehygiene" / "weights.npz"


@dataclass
class Sample:
    grid: torch.Tensor
    targets: torch.Tensor
    weights: torch.Tensor
    lang: str


def _record_to_sample(
    rec: dict[str, Any],
    kind_to_idx: dict[str, int],
    pos_weight: float,
    hard_neg_weight: float,
) -> Sample:
    grid_np, lines = encode_byte_grid(rec["code"])
    num_lines = len(lines)
    num_kinds = len(kind_to_idx)
    targets = np.zeros((num_lines, num_kinds), dtype=np.float32)
    weights = np.ones((num_lines, num_kinds), dtype=np.float32)

    for line_str, line_kinds in rec.get("labels", {}).items():
        row = int(line_str) - 1
        if row < 0 or row >= num_lines:
            continue
        for kind in line_kinds:
            idx = kind_to_idx.get(kind)
            if idx is None:
                continue
            targets[row, idx] = 1.0
            weights[row, idx] = pos_weight

    swallowed_idx = kind_to_idx.get("swallowed_error")
    is_unaudited_mine = rec.get("source") == "hard_negative_mine"
    for neg_line in rec.get("hard_negative_lines", []):
        row = int(neg_line) - 1
        if 0 <= row < num_lines:
            neg_mask = targets[row] == 0.0
            if is_unaudited_mine and swallowed_idx is not None:
                neg_mask[swallowed_idx] = False
            weights[row, neg_mask] = hard_neg_weight

    return Sample(
        grid=torch.from_numpy(grid_np),
        targets=torch.from_numpy(targets),
        weights=torch.from_numpy(weights),
        lang=str(rec.get("lang", "unknown")),
    )


def _load_samples(
    path: Path,
    kinds: tuple[str, ...],
    pos_weight: float,
    hard_neg_weight: float,
) -> list[Sample]:
    kind_to_idx = {kind: idx for idx, kind in enumerate(kinds)}
    samples: list[Sample] = []

    with path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            stripped = raw_line.strip()
            if not stripped:
                continue
            rec = json.loads(stripped)
            samples.append(_record_to_sample(rec, kind_to_idx, pos_weight, hard_neg_weight))
    return samples


def asymmetric_focal_bce(
    logits: torch.Tensor,
    targets: torch.Tensor,
    weights: torch.Tensor,
    fp_penalty: float = 2.0,
    gamma: float = 1.5,
) -> torch.Tensor:
    """Focal BCE that penalizes confident false positives harder than false negatives."""
    probs = torch.sigmoid(logits)
    bce = F.binary_cross_entropy_with_logits(logits, targets, reduction="none")
    pt = torch.where(targets > 0.5, probs, 1.0 - probs)
    focal = (1.0 - pt).clamp(min=1e-4) ** gamma
    fp_scale = torch.where((targets < 0.5) & (probs > 0.30), fp_penalty, 1.0)
    return (bce * focal * weights * fp_scale).mean()


@torch.no_grad()
def collect_predictions(
    model: CodeHygieneNet,
    samples: list[Sample],
    device: torch.device,
) -> tuple[np.ndarray, np.ndarray]:
    model.eval()
    all_probs: list[np.ndarray] = []
    all_targets: list[np.ndarray] = []
    for sample in samples:
        probs = model(sample.grid.to(device)).cpu().numpy()
        all_probs.append(probs)
        all_targets.append(sample.targets.numpy())
    if not all_probs:
        empty = np.zeros((0, model.num_kinds), dtype=np.float32)
        return empty, empty.copy()
    return np.concatenate(all_probs, axis=0), np.concatenate(all_targets, axis=0)


def calibrate_thresholds(
    probs: np.ndarray,
    targets: np.ndarray,
    kinds: tuple[str, ...],
    target_precision: float = 0.85,
) -> dict[str, dict[str, float]]:
    """Pick the lowest threshold per kind meeting target_precision on validation data."""
    report: dict[str, dict[str, float]] = {}
    grid = np.array([
        0.35, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70,
        0.75, 0.80, 0.85, 0.90, 0.92, 0.95, 0.97, 0.98,
    ])

    for idx, kind in enumerate(kinds):
        col_p = probs[:, idx]
        col_y = targets[:, idx] > 0.5
        positives = int(col_y.sum())

        best_thresh = 0.55
        best_f1 = -1.0
        best_prec = 0.0
        best_rec = 0.0
        met_target = False

        for thresh in grid:
            pred = col_p >= thresh
            tp = int((pred & col_y).sum())
            fp = int((pred & ~col_y).sum())
            prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
            rec = tp / positives if positives > 0 else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0

            if prec >= target_precision and (not met_target or rec > best_rec):
                met_target = True
                best_thresh = float(thresh)
                best_prec = prec
                best_rec = rec
                best_f1 = f1
            elif not met_target and f1 > best_f1:
                best_thresh = float(thresh)
                best_prec = prec
                best_rec = rec
                best_f1 = f1

        report[kind] = {
            "threshold": round(best_thresh, 3),
            "precision": round(best_prec, 4),
            "recall": round(best_rec, 4),
            "f1": round(best_f1, 4),
            "support": float(positives),
        }
    return report


def _macro_f1_at_target(
    probs: np.ndarray,
    targets: np.ndarray,
    kinds: tuple[str, ...],
    target_precision: float,
) -> float:
    metrics = calibrate_thresholds(probs, targets, kinds, target_precision=target_precision)
    supported = [row["f1"] for row in metrics.values() if row["support"] > 0]
    return float(np.mean(supported)) if supported else 0.0


def _run_stage(
    model: CodeHygieneNet,
    train_samples: list[Sample],
    val_samples: list[Sample],
    kinds: tuple[str, ...],
    stage: str,
    epochs: int,
    lr: float,
    grad_accum: int,
    fp_penalty: float,
    target_precision: float,
    device: torch.device,
    rng: random.Random,
    best_state: dict[str, torch.Tensor],
    best_f1: float,
) -> tuple[dict[str, torch.Tensor], float]:
    if epochs <= 0:
        return best_state, best_f1
    model.set_stage(stage)
    trainable = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, epochs))

    for epoch in range(1, epochs + 1):
        model.train()
        order = list(range(len(train_samples)))
        rng.shuffle(order)
        optimizer.zero_grad(set_to_none=True)
        total_loss = 0.0

        for step, idx in enumerate(order, start=1):
            sample = train_samples[idx]
            logits = model.forward_logits(sample.grid.to(device))
            loss = asymmetric_focal_bce(
                logits,
                sample.targets.to(device),
                sample.weights.to(device),
                fp_penalty=fp_penalty,
            )
            (loss / grad_accum).backward()
            total_loss += float(loss.item())

            if step % grad_accum == 0 or step == len(order):
                torch.nn.utils.clip_grad_norm_(trainable, 1.0)
                optimizer.step()
                optimizer.zero_grad(set_to_none=True)

        scheduler.step()
        avg_train = total_loss / max(1, len(order))
        val_probs, val_targets = collect_predictions(model, val_samples, device)
        val_f1 = _macro_f1_at_target(val_probs, val_targets, kinds, target_precision)
        marker = ""
        if val_f1 > best_f1:
            best_f1 = val_f1
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            marker = " *best*"
        msg = f"[{stage}] epoch {epoch}/{epochs}  train_loss={avg_train:.5f}"
        print(f"{msg}  val_macro_f1={val_f1:.4f}{marker}", flush=True)
    return best_state, best_f1


def _evaluate_with_thresholds(
    probs: np.ndarray,
    targets: np.ndarray,
    kinds: tuple[str, ...],
    val_metrics: dict[str, dict[str, float]],
) -> dict[str, dict[str, float]]:
    results: dict[str, dict[str, float]] = {}
    for idx, kind in enumerate(kinds):
        thresh = val_metrics[kind]["threshold"]
        pred = probs[:, idx] >= thresh
        col_y = targets[:, idx] > 0.5
        tp = int((pred & col_y).sum())
        fp = int((pred & ~col_y).sum())
        pos = int(col_y.sum())

        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / pos if pos > 0 else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
        results[kind] = {
            "threshold": thresh,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": float(pos),
        }
    return results


def _print_report(title: str, metrics: dict[str, dict[str, float]]) -> None:
    print(f"\n=== {title} ===")
    print(f"{'kind':20s} {'thresh':>7s} {'prec':>7s} {'rec':>7s} {'f1':>7s} {'support':>8s}")
    for kind, row in metrics.items():
        print(
            f"{kind:20s} {row['threshold']:7.2f} {row['precision']:7.3f} "
            f"{row['recall']:7.3f} {row['f1']:7.3f} {int(row['support']):8d}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Two-stage QAT training for codehygiene.")
    parser.add_argument("--train", required=True, help="Path to train.jsonl")
    parser.add_argument("--val", required=True, help="Path to val.jsonl")
    parser.add_argument("--test", default="", help="Optional path to test.jsonl")
    parser.add_argument("--init-weights", default=str(DEFAULT_INIT_WEIGHTS), help="Base npz")
    parser.add_argument("--out-dir", required=True, help="Output dir for npz & thresholds")
    parser.add_argument("--num-kinds", type=int, default=12, choices=(8, 12))

    numeric_flags: tuple[tuple[str, type, int | float], ...] = (
        ("--stage1-epochs", int, 8),
        ("--stage2-epochs", int, 6),
        ("--stage1-lr", float, 3e-3),
        ("--stage2-lr", float, 1e-4),
        ("--grad-accum", int, 8),
        ("--pos-weight", float, 20.0),
        ("--hard-neg-weight", float, 6.0),
        ("--fp-penalty", float, 2.5),
        ("--target-precision", float, 0.85),
        ("--seed", int, 42),
    )
    for flag, typ, default in numeric_flags:
        parser.add_argument(flag, type=typ, default=default)
    return parser


def _export_and_calibrate(
    model: CodeHygieneNet,
    val_samples: list[Sample],
    kinds: tuple[str, ...],
    args: argparse.Namespace,
    device: torch.device,
) -> None:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exported_path = out_dir / "weights.npz"
    model.to_npz(exported_path, changed_only=True)
    print(f"\nExported quantized weights to {exported_path} ({exported_path.stat().st_size:,} bytes)")

    raw = unpack_raw_archive(exported_path)
    deployed = CodeHygieneNet(fold_archive(raw), raw=raw).to(device)
    val_probs, val_targets = collect_predictions(deployed, val_samples, device)
    val_metrics = calibrate_thresholds(
        val_probs, val_targets, kinds, target_precision=args.target_precision
    )
    _print_report("Quantized Validation Metrics", val_metrics)

    payload: dict[str, Any] = {
        "num_kinds": args.num_kinds,
        "kinds": list(kinds),
        "target_precision": args.target_precision,
        "validation": val_metrics,
    }
    if args.test:
        test_samples = _load_samples(Path(args.test), kinds, args.pos_weight, args.hard_neg_weight)
        test_probs, test_targets = collect_predictions(deployed, test_samples, device)
        test_metrics = _evaluate_with_thresholds(test_probs, test_targets, kinds, val_metrics)
        _print_report("Quantized Test Metrics (Using Val Thresholds)", test_metrics)
        payload["test"] = test_metrics

    thresholds_path = out_dir / "thresholds.json"
    thresholds_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote calibrated thresholds to {thresholds_path}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rng = random.Random(args.seed)
    torch.manual_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Training codehygiene QAT ({args.num_kinds} kinds) on {device}")

    kinds = kinds_for_count(args.num_kinds)
    train_samples = _load_samples(Path(args.train), kinds, args.pos_weight, args.hard_neg_weight)
    val_samples = _load_samples(Path(args.val), kinds, args.pos_weight, args.hard_neg_weight)
    if not train_samples:
        raise RuntimeError(f"No training samples loaded from {args.train}")

    model = CodeHygieneNet.from_npz(args.init_weights, num_kinds=args.num_kinds).to(device)
    best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    best_f1 = -1.0

    best_state, best_f1 = _run_stage(
        model, train_samples, val_samples, kinds,
        stage="stage1", epochs=args.stage1_epochs, lr=args.stage1_lr,
        grad_accum=args.grad_accum, fp_penalty=args.fp_penalty,
        target_precision=args.target_precision, device=device, rng=rng,
        best_state=best_state, best_f1=best_f1,
    )
    best_state, best_f1 = _run_stage(
        model, train_samples, val_samples, kinds,
        stage="stage2", epochs=args.stage2_epochs, lr=args.stage2_lr,
        grad_accum=args.grad_accum, fp_penalty=args.fp_penalty,
        target_precision=args.target_precision, device=device, rng=rng,
        best_state=best_state, best_f1=best_f1,
    )
    model.load_state_dict({k: v.to(device) for k, v in best_state.items()})
    print(f"Loaded best checkpoint (val_macro_f1={best_f1:.4f})", flush=True)

    _export_and_calibrate(model, val_samples, kinds, args, device)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
