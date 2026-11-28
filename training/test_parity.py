"""Round-trip archive and PyTorch-vs-NumPy numerical parity checks."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import numpy as np

from training.archive import fold_archive, save_raw_archive, unpack_raw_archive

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_WEIGHTS = REPO_ROOT / "vendor" / "codehygiene" / "weights.npz"
VENDOR_MODULE = REPO_ROOT / "vendor" / "codehygiene" / "__init__.py"

SAMPLES = [
    (
        "def load(path):\n"
        "    try:\n"
        "        return open(path).read()\n"
        "    except Exception:\n"
        "        pass\n"
    ),
    (
        "// Step 1: get user\n"
        "const user = getUser(id);\n"
        "if (x === 'a') return 1;\n"
        "if (x === 'b') return 2;\n"
        "if (x === 'c') return 3;\n"
        "if (x === 'd') return 4;\n"
    ),
    (
        "fn sum_slice(items: &[i32]) -> i32 {\n"
        "    items.iter().copied().sum()\n"
        "}\n"
    ),
]


def _load_vendor_codehygiene():
    spec = importlib.util.spec_from_file_location("vendor_codehygiene", VENDOR_MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {VENDOR_MODULE}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_archive_roundtrip() -> None:
    """Repacking vendor/codehygiene/weights.npz must reproduce every tensor identically."""
    vendor = _load_vendor_codehygiene()
    orig_params = vendor.load_weights(VENDOR_WEIGHTS)
    raw = unpack_raw_archive(VENDOR_WEIGHTS)
    folded = fold_archive(raw)

    assert set(orig_params.keys()) == set(folded.keys())
    for key in orig_params:
        np.testing.assert_allclose(folded[key], orig_params[key], atol=0.0, rtol=0.0)

    with tempfile.TemporaryDirectory() as tmp:
        repacked = Path(tmp) / "repacked.npz"
        save_raw_archive(raw, repacked)
        reloaded = vendor.load_weights(repacked)
        for key in orig_params:
            np.testing.assert_allclose(reloaded[key], orig_params[key], atol=0.0, rtol=0.0)


def test_pytorch_forward_parity() -> None:
    """PyTorch forward pass must match vendor/codehygiene line probabilities to < 1e-5."""
    try:
        import torch
        from training.model import CodeHygieneNet, encode_byte_grid
    except ImportError:
        print("SKIP test_pytorch_forward_parity: torch is not installed in this environment")
        return

    vendor = _load_vendor_codehygiene()
    model = CodeHygieneNet.from_npz(VENDOR_WEIGHTS)
    model.eval()

    with torch.no_grad():
        for snippet in SAMPLES:
            ref = vendor.score(snippet)
            grid, _ = encode_byte_grid(snippet)
            probs = model(torch.from_numpy(grid)).numpy()
            max_diff = float(np.max(np.abs(probs - ref.line_probs)))
            assert max_diff < 1e-5, f"max_diff={max_diff} exceeds 1e-5"

    with tempfile.TemporaryDirectory() as tmp:
        exported = Path(tmp) / "exported.npz"
        model.to_npz(exported, changed_only=True)
        reloaded = vendor.load_weights(exported)
        for snippet in SAMPLES:
            ref = vendor.score(snippet)
            got = vendor.score(snippet, weights=reloaded)
            max_diff = float(np.max(np.abs(got.line_probs - ref.line_probs)))
            assert max_diff < 1e-5, f"re-exported max_diff={max_diff} exceeds 1e-5"

        expanded = CodeHygieneNet.from_npz(VENDOR_WEIGHTS, num_kinds=12)
        assert expanded.num_kinds == 12
        expanded_path = Path(tmp) / "expanded.npz"
        expanded.to_npz(expanded_path, changed_only=True)
        exp_raw = unpack_raw_archive(expanded_path)
        assert exp_raw.trits["sq_w"].shape == (226, 12)
        assert exp_raw.vecs["sq_b"].shape == (12,)


def main() -> int:
    test_archive_roundtrip()
    print("PASS test_archive_roundtrip")
    test_pytorch_forward_parity()
    print("PASS test_pytorch_forward_parity")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
