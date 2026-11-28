"""PyTorch port of codehygiene with BitNet 1.58-bit QAT and weights.npz export."""

from __future__ import annotations

import math
from pathlib import Path
import numpy as np
import torch
from torch import nn
import torch.nn.functional as F

from training.archive import (
    RawArchive,
    fold_archive,
    quantize_to_ternary,
    save_raw_archive,
    scale_key_for,
    unpack_raw_archive,
)

MAX_COLS = 128
MAX_LINES = 2048
MAX_REL_DIST = 32
SKETCH_DIM = 40
L2_EPS = 2.5

# Matrices whose hand-compiled circuits stay frozen during Stage 1/2 QAT.
FROZEN_BLOCK0_KEYS = frozenset({
    "tok_emb", "col_emb", "pre_conv3_w", "pref1_proj", "W_causal1", "W_causal2",
    "gate1_w", "pref2_proj", "col_fuse_w", "col_sum_proj", "sketch_w",
})

# Matrices that should use per-channel scales when exported.
SCALED_EXPORT_KEYS = frozenset({
    "pre_conv3_w", "gate1_w", "col_fuse_w", "col_sum_proj",
    "conv3_w", "conv7_w", "conv13_w", "sketch_w",
    "lmlp1_w", "lmlp2_w",
    "attn1_wq", "attn1_wk", "attn1_wv", "attn1_wo", "cmlp1_w", "cmlp1_2_w",
    "attn2_wq", "attn2_wk", "attn2_wv", "attn2_wo", "cmlp2_w", "cmlp2_2_w",
    "sq_w", "pool_gate_w", "doc1_w", "doc2_w",
})


def encode_byte_grid(code: str, max_lines: int = MAX_LINES) -> tuple[np.ndarray, list[str]]:
    """Convert raw source text into a (L, 128) uint8 grid matching vendor/codehygiene."""
    lines = (code.expandtabs(2).splitlines() or [""])[:max_lines]
    grid = np.zeros((len(lines), MAX_COLS), dtype=np.uint8)
    for row, text in enumerate(lines):
        if not text:
            continue
        clipped = text[:MAX_COLS]
        if clipped.isascii():
            codes = np.frombuffer(clipped.encode("ascii"), dtype=np.uint8)
        else:
            codepoints = np.frombuffer(clipped.encode("utf-32-le"), dtype=np.uint32)
            codes = np.minimum(codepoints, 127).astype(np.uint8)
        grid[row, : len(codes)] = np.where(codes == 0, 32, codes)
    return grid, lines


def ternary_ste(weight: torch.Tensor) -> torch.Tensor:
    """Sparse-safe 1.58-bit STE using per-channel active-weight absmean scale."""
    reduce_dims = tuple(range(weight.ndim - 1))
    abs_w = weight.detach().abs()
    max_abs = abs_w.amax(dim=reduce_dims, keepdim=True)
    active = abs_w > (0.25 * max_abs)
    active_sum = (abs_w * active).sum(dim=reduce_dims, keepdim=True)
    active_cnt = active.sum(dim=reduce_dims, keepdim=True).clamp(min=1)
    scale = active_sum / active_cnt
    safe_scale = torch.where(scale > 1e-8, scale, torch.ones_like(scale))
    trits = torch.clamp(torch.round(weight / safe_scale), -1.0, 1.0)
    quantized = trits * scale
    return weight + (quantized - weight).detach()


def _conv1d_cells(cells: torch.Tensor, kernel: torch.Tensor, bias: torch.Tensor) -> torch.Tensor:
    """1D conv along columns: cells (L, W, C_in), kernel (K, C_in, C_out) -> (L, W, C_out)."""
    k_size = kernel.shape[0]
    pad_left = (k_size - 1) // 2
    pad_right = k_size - 1 - pad_left
    x_ncl = cells.permute(0, 2, 1)
    if k_size > 1:
        x_ncl = F.pad(x_ncl, (pad_left, pad_right))
    w_oik = kernel.permute(2, 1, 0).contiguous()
    out = F.conv1d(x_ncl, w_oik, bias)
    return out.permute(0, 2, 1)


def _l2_norm(arr: torch.Tensor, eps: float = L2_EPS) -> torch.Tensor:
    return arr / torch.sqrt(torch.sum(arr * arr, dim=-1, keepdim=True) + eps)


class CodeHygieneNet(nn.Module):
    """Differentiable PyTorch port of codehygiene with optional QAT on trainable matrices."""

    def __init__(self, params: dict[str, np.ndarray], raw: RawArchive, num_kinds: int | None = None):
        super().__init__()
        self._raw_template = raw
        self._init_params = {k: np.asarray(v, dtype=np.float32).copy() for k, v in params.items()}
        self.qat_enabled = False
        self.weights = nn.ParameterDict()
        for name, arr in params.items():
            tensor = torch.from_numpy(np.asarray(arr, dtype=np.float32).copy())
            self.weights[name] = nn.Parameter(tensor)

        cur_kinds = self.weights["sq_w"].shape[1]
        if num_kinds is not None and num_kinds != cur_kinds:
            self._expand_squiggle_head(num_kinds)

    def _expand_squiggle_head(self, num_kinds: int) -> None:
        old_w = self.weights["sq_w"].detach()
        old_b = self.weights["sq_b"].detach()
        d_model, old_k = old_w.shape
        if num_kinds < old_k:
            raise ValueError(f"Cannot shrink sq_w from {old_k} to {num_kinds}")
        new_w = torch.empty((d_model, num_kinds), dtype=torch.float32)
        nn.init.normal_(new_w, mean=0.0, std=1.0 / math.sqrt(d_model))
        new_w[:, :old_k] = old_w

        # Initialize new bias negatively so new classes start quiet until trained.
        new_b = torch.full((num_kinds,), -3.0, dtype=torch.float32)
        new_b[:old_k] = old_b

        self.weights["sq_w"] = nn.Parameter(new_w)
        self.weights["sq_b"] = nn.Parameter(new_b)

    @property
    def num_kinds(self) -> int:
        return int(self.weights["sq_w"].shape[1])

    def _w(self, name: str) -> torch.Tensor:
        param = self.weights[name]
        if self.qat_enabled and param.requires_grad and name in self._raw_template.trits:
            return ternary_ste(param)
        return param

    def set_stage(self, stage: str) -> None:
        """Configure trainable parameters and QAT mode for 'stage1' or 'stage2'."""
        stage1_prefixes = ("attn1_", "cmlp1_", "attn2_", "cmlp2_", "sq_")
        stage2_prefixes = stage1_prefixes + ("lmlp1_", "lmlp2_")
        prefixes = stage1_prefixes if stage == "stage1" else stage2_prefixes
        if stage not in ("stage1", "stage2"):
            raise ValueError(f"Unknown stage {stage!r}; expected 'stage1' or 'stage2'")

        for name, param in self.weights.items():
            param.requires_grad = name.startswith(prefixes) and name not in FROZEN_BLOCK0_KEYS
        self.qat_enabled = True

    def _sink_attn(self, state: torch.Tensor, layer: str) -> torch.Tensor:
        w_query = self._w(f"attn{layer}_wq")
        w_key = self._w(f"attn{layer}_wk")
        w_val = self._w(f"attn{layer}_wv")
        w_out = self._w(f"attn{layer}_wo")
        b_rel = self.weights[f"attn{layer}_brel"]
        b_sink = self.weights[f"attn{layer}_bsink"]

        num_lines = state.shape[0]
        num_heads = b_sink.shape[0]
        head_dim = w_query.shape[1] // num_heads

        q_proj = (state @ w_query).view(num_lines, num_heads, -1).transpose(0, 1)
        k_proj = (state @ w_key).view(num_lines, num_heads, -1).transpose(0, 1)
        v_proj = (state @ w_val).view(num_lines, num_heads, -1).transpose(0, 1)

        idx = torch.arange(num_lines, device=state.device)
        rel_dist = torch.clamp(idx[None, :] - idx[:, None], -MAX_REL_DIST, MAX_REL_DIST)
        rel_idx = rel_dist + MAX_REL_DIST
        scale = math.sqrt(float(head_dim))

        attn_logits = torch.matmul(q_proj, k_proj.transpose(-2, -1)) / scale + b_rel[:, rel_idx]
        sink_col = b_sink[:, None, None].expand(num_heads, num_lines, 1)
        attn_weights = torch.softmax(torch.cat([attn_logits, sink_col], dim=-1), dim=-1)
        merged = torch.matmul(attn_weights[:, :, :num_lines], v_proj)
        return merged.transpose(0, 1).reshape(num_lines, -1) @ w_out

    def forward_logits(self, grid: torch.Tensor) -> torch.Tensor:
        """Forward pass returning per-line squiggle logits of shape (L, num_kinds)."""
        width = grid.shape[1]
        emb = self._w("tok_emb")[grid.long()] + self._w("col_emb")[None, :width, :]
        lex = F.relu(_conv1d_cells(emb, self._w("pre_conv3_w"), self.weights["pre_conv3_b"]))

        lex_cat = torch.cat([emb, lex], dim=-1)
        w_c1 = self._w("W_causal1")[:width, :width]
        prefix1 = torch.matmul(w_c1, lex_cat @ self._w("pref1_proj"))
        gate_in = torch.cat([emb, lex, prefix1], dim=-1)
        gates = F.relu(gate_in @ self._w("gate1_w") + self.weights["gate1_b"])

        w_c2 = self._w("W_causal2")[:width, :width]
        prefix2 = torch.matmul(w_c2, gates @ self._w("pref2_proj"))
        fuse_in = torch.cat([emb, lex, gates, prefix2], dim=-1)
        cells = F.relu(fuse_in @ self._w("col_fuse_w") + self.weights["col_fuse_b"])

        conv3 = F.relu(_conv1d_cells(cells, self._w("conv3_w"), self.weights["conv3_b"])).sum(dim=1)
        conv7 = F.relu(_conv1d_cells(cells, self._w("conv7_w"), self.weights["conv7_b"])).sum(dim=1)
        conv13 = F.relu(
            _conv1d_cells(cells, self._w("conv13_w"), self.weights["conv13_b"])
        ).sum(dim=1)
        col_sums = cells.sum(dim=1) @ self._w("col_sum_proj")

        sketch_conv = _conv1d_cells(cells, self._w("sketch_w"), self.weights["sketch_b"])
        sketch = torch.clamp(F.relu(sketch_conv).sum(dim=1), 0.0, 1.0)
        line_feats = torch.cat([col_sums, conv3, conv7, conv13], dim=-1)
        line_hidden = F.relu(line_feats @ self._w("lmlp1_w") + self.weights["lmlp1_b"])
        line_stats = line_hidden @ self._w("lmlp2_w") + self.weights["lmlp2_b"]
        state = torch.cat(
            [line_stats, _l2_norm(sketch[:, :SKETCH_DIM]), _l2_norm(sketch[:, SKETCH_DIM:])],
            dim=-1,
        )

        for layer in ("1", "2"):
            state = state + self._sink_attn(state, layer)
            ctx_hidden = F.relu(state @ self._w(f"cmlp{layer}_w") + self.weights[f"cmlp{layer}_b"])
            state = state + ctx_hidden @ self._w(f"cmlp{layer}_2_w") + self.weights[f"cmlp{layer}_2_b"]

        return state @ self._w("sq_w") + self.weights["sq_b"]

    def forward(self, grid: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.forward_logits(grid))

    @classmethod
    def from_npz(cls, path: str | Path, num_kinds: int | None = None) -> CodeHygieneNet:
        raw = unpack_raw_archive(path)
        params = fold_archive(raw)
        return cls(params=params, raw=raw, num_kinds=num_kinds)

    def _is_unchanged(self, name: str, param: np.ndarray) -> bool:
        orig = self._init_params.get(name)
        if orig is None or orig.shape != param.shape:
            return False
        return bool(np.allclose(param, orig, atol=1e-6, rtol=0.0))

    def _export_trit_entry(
        self,
        name: str,
        changed_only: bool,
    ) -> tuple[np.ndarray, tuple[str, np.ndarray] | None]:
        param = self.weights[name].detach().cpu().numpy()
        skey = scale_key_for(name)
        keep_raw = self._is_unchanged(name, param) or (
            changed_only and not self.weights[name].requires_grad
        )
        if keep_raw and name in self._raw_template.trits:
            scale_item = (
                (skey, self._raw_template.vecs[skey].copy())
                if skey in self._raw_template.vecs
                else None
            )
            return self._raw_template.trits[name].copy(), scale_item

        if name in SCALED_EXPORT_KEYS:
            q_trits, q_scale = quantize_to_ternary(param, per_channel=True)
            return q_trits, (skey, q_scale)
        return np.clip(np.round(param), -1, 1).astype(np.int8), None

    def to_npz(self, path: str | Path, changed_only: bool = False) -> None:
        """Export current parameters to a ternary weights.npz archive."""
        trits: dict[str, np.ndarray] = {}
        vecs: dict[str, np.ndarray] = {}
        vec_order: list[str] = []

        for name in self._raw_template.trit_order:
            q_trits, scale_item = self._export_trit_entry(name, changed_only)
            trits[name] = q_trits
            if scale_item is not None:
                skey, scale_vec = scale_item
                vecs[skey] = scale_vec
                vec_order.append(skey)

        for name in self._raw_template.vec_order:
            if name.endswith("_s"):
                continue
            vecs[name] = self.weights[name].detach().cpu().numpy().astype(np.float32)
            vec_order.append(name)

        raw = RawArchive(
            trits=trits,
            vecs=vecs,
            trit_order=list(self._raw_template.trit_order),
            vec_order=vec_order,
        )
        save_raw_archive(raw, path)
