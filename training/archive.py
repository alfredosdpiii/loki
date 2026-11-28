"""Pack and unpack codehygiene 1.58-bit ternary weights.npz archives."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import numpy as np

POW3 = (3 ** np.arange(5, dtype=np.uint8)).astype(np.uint8)

TRIT_ORDER: tuple[str, ...] = (
    "tok_emb", "col_emb", "pre_conv3_w", "pref1_proj", "W_causal1", "W_causal2",
    "gate1_w", "pref2_proj", "col_fuse_w", "col_sum_proj", "conv3_w", "conv7_w",
    "conv13_w", "sketch_w", "lmlp1_w", "lmlp2_w", "attn1_wq", "attn1_wk",
    "attn1_wv", "attn1_wo", "cmlp1_w", "cmlp1_2_w", "attn2_wq", "attn2_wk",
    "attn2_wv", "attn2_wo", "cmlp2_w", "cmlp2_2_w", "sq_w", "pool_gate_w",
    "doc1_w", "doc2_w",
)


@dataclass
class RawArchive:
    """Unfolded ternary {-1, 0, +1} matrices and float32 scale/bias vectors."""

    trits: dict[str, np.ndarray]
    vecs: dict[str, np.ndarray]
    trit_order: list[str]
    vec_order: list[str]


def scale_key_for(name: str) -> str:
    if name == "col_sum_proj":
        return "col_sum_s"
    if name.endswith("_w"):
        return f"{name[:-2]}_s"
    return f"{name}_s"


def unpack_raw_archive(path: str | Path) -> RawArchive:
    """Load raw {-1, 0, +1} int8 matrices and float32 vecs without folding scales."""
    with np.load(path) as archive:
        trit_buf = archive["trits"]
        vec_buf = archive["vecs"]
        meta_str = str(archive["meta"].item())

    trit_part, vec_part = meta_str.split("|")
    vecs: dict[str, np.ndarray] = {}
    vec_order: list[str] = []
    vec_offset = 0
    for entry in vec_part.split(" ; "):
        name, dims, count_str = entry.split(":")
        count = int(count_str)
        shape = tuple(int(dim) for dim in dims.split(","))
        vecs[name] = vec_buf[vec_offset : vec_offset + count].reshape(shape).astype(np.float32)
        vec_order.append(name)
        vec_offset += count

    digits = (((trit_buf[:, None] // POW3) % 3 + 1) % 3).astype(np.int8) - 1
    flat_trits = digits.ravel()
    trits: dict[str, np.ndarray] = {}
    trit_order: list[str] = []
    byte_offset = 0
    for entry in trit_part.split(" ; "):
        name, dims, packed_len_str = entry.split(":")
        packed_len = int(packed_len_str)
        shape = tuple(int(dim) for dim in dims.split(","))
        num_elems = math.prod(shape)
        start = byte_offset * 5
        trits[name] = flat_trits[start : start + num_elems].reshape(shape).copy()
        trit_order.append(name)
        byte_offset += packed_len

    return RawArchive(trits=trits, vecs=vecs, trit_order=trit_order, vec_order=vec_order)


def fold_archive(raw: RawArchive) -> dict[str, np.ndarray]:
    """Fold per-channel scales into ternary matrices to match runtime float32 weights."""
    params: dict[str, np.ndarray] = {}
    for name in raw.trit_order:
        mat = raw.trits[name].astype(np.float32)
        skey = scale_key_for(name)
        if skey in raw.vecs:
            mat = mat * raw.vecs[skey]
        params[name] = mat
    for name in raw.vec_order:
        if not name.endswith("_s"):
            params[name] = raw.vecs[name].astype(np.float32)
    return params


def pack_trits_array(trit_mat: np.ndarray) -> np.ndarray:
    """Pack a {-1, 0, +1} array at 5 trits per uint8 byte matching upstream unpack."""
    flat = np.asarray(trit_mat, dtype=np.int8).ravel()
    if np.any((flat < -1) | (flat > 1)):
        raise ValueError("Ternary matrix contains values outside {-1, 0, +1}")
    digits = (flat % 3).astype(np.uint8)
    rem = len(digits) % 5
    if rem:
        digits = np.pad(digits, (0, 5 - rem), constant_values=0)
    grouped = digits.reshape(-1, 5)
    return (grouped * POW3[None, :]).sum(axis=1, dtype=np.uint8)


def save_raw_archive(raw: RawArchive, path: str | Path) -> None:
    """Write a compressed weights.npz readable by both vendor/codehygiene and Rust."""
    trit_chunks: list[np.ndarray] = []
    trit_meta: list[str] = []
    for name in raw.trit_order:
        mat = raw.trits[name]
        packed = pack_trits_array(mat)
        dims = ",".join(str(d) for d in mat.shape)
        trit_meta.append(f"{name}:{dims}:{len(packed)}")
        trit_chunks.append(packed)

    vec_chunks: list[np.ndarray] = []
    vec_meta: list[str] = []
    for name in raw.vec_order:
        vec = np.asarray(raw.vecs[name], dtype=np.float32)
        dims = ",".join(str(d) for d in vec.shape)
        vec_meta.append(f"{name}:{dims}:{vec.size}")
        vec_chunks.append(vec.ravel())

    trit_buf = np.concatenate(trit_chunks) if trit_chunks else np.empty(0, dtype=np.uint8)
    vec_buf = np.concatenate(vec_chunks) if vec_chunks else np.empty(0, dtype=np.float32)
    meta_str = " ; ".join(trit_meta) + "|" + " ; ".join(vec_meta)

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        target,
        trits=trit_buf,
        vecs=vec_buf,
        meta=np.array(meta_str),
    )


def quantize_to_ternary(weight: np.ndarray, per_channel: bool = True) -> tuple[np.ndarray, np.ndarray]:
    """Quantize float32 weights to {-1, 0, +1} using active-weight absmean scale."""
    arr = np.asarray(weight, dtype=np.float32)
    abs_arr = np.abs(arr)
    if per_channel and arr.ndim >= 2:
        axes = tuple(range(arr.ndim - 1))
        max_abs = np.max(abs_arr, axis=axes, keepdims=True)
        active = abs_arr > (0.25 * max_abs)
        active_sum = np.sum(abs_arr * active, axis=axes)
        active_cnt = np.maximum(np.sum(active, axis=axes), 1).astype(np.float32)
        scale = (active_sum / active_cnt).astype(np.float32)
        safe = np.where(scale > 1e-8, scale, 1.0).astype(np.float32)
        trits = np.clip(np.round(arr / safe), -1, 1).astype(np.int8)
        scale = np.where(scale > 1e-8, scale, 0.0).astype(np.float32)
        return trits, scale

    max_val = float(np.max(abs_arr)) if abs_arr.size else 0.0
    if max_val <= 1e-8:
        return np.zeros_like(arr, dtype=np.int8), np.array([0.0], dtype=np.float32)
    active = abs_arr > (0.25 * max_val)
    scale_val = float(np.mean(abs_arr[active])) if np.any(active) else max_val
    trits = np.clip(np.round(arr / scale_val), -1, 1).astype(np.int8)
    return trits, np.array([scale_val], dtype=np.float32)
