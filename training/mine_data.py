"""Mine hard negatives, inject paired AI slop, label real diffs, and split by repo."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import sys
import time
from typing import Any
from urllib import error as url_error
from urllib import request as url_request

from training.synth_slop import (
    inject_deterministic_slop,
    inject_hard_negative_idiom,
)
from training.taxonomy import EXTENDED_KINDS, SLOP_RUBRIC

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_MODULE = REPO_ROOT / "vendor" / "codehygiene" / "__init__.py"

CODE_EXTS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".rs", ".go", ".ex", ".exs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".zig", ".java", ".cs", ".lua",
})
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", "node_modules", "target", "build",
    "dist", "venv", ".venv", "vendor", "mutants", "artifacts", ".pytest_cache",
})
DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"
MAX_FILE_LINES = 400
MIN_FILE_LINES = 15


def _load_vendor():
    spec = importlib.util.spec_from_file_location("vendor_codehygiene", VENDOR_MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load vendored codehygiene at {VENDOR_MODULE}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _iter_source_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for cur_dir, subdirs, filenames in os.walk(root):
        subdirs[:] = sorted(
            name for name in subdirs
            if not name.startswith(".") and name not in SKIP_DIRS
        )
        base = Path(cur_dir)
        for fname in sorted(filenames):
            path = base / fname
            if path.suffix.lower() in CODE_EXTS:
                found.append(path)
    return found


def _call_openai_compat_json(prompt: str, model: str, api_base: str) -> dict[str, Any]:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        api_key = os.environ.get("CLIPROXY_API_KEY", "").strip()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    url = f"{api_base.rstrip('/')}/chat/completions"
    payload = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "user", "content": prompt}],
    }
    req = url_request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    for attempt in range(4):
        try:
            with url_request.urlopen(req, timeout=90) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            text = body["choices"][0]["message"]["content"]
            return json.loads(text)
        except url_error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise RuntimeError(f"OpenAI-compat API HTTP {exc.code}: {detail}") from exc
        except (KeyError, IndexError, json.JSONDecodeError, url_error.URLError) as exc:
            if attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise RuntimeError(f"OpenAI-compat API failed: {exc}") from exc
    raise RuntimeError("OpenAI-compat API exhausted retries")


def _call_gemini_json(prompt: str, model: str, api_base: str = "") -> dict[str, Any]:
    base = api_base.strip() or os.environ.get("OPENAI_BASE_URL", "").strip()
    if base:
        return _call_openai_compat_json(prompt, model, base)
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Set GEMINI_API_KEY or OPENAI_BASE_URL (e.g. cliproxyapi)")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }
    req = url_request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    for attempt in range(4):
        try:
            with url_request.urlopen(req, timeout=90) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(text)
        except url_error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise RuntimeError(f"Gemini API HTTP {exc.code}: {detail}") from exc
        except (KeyError, IndexError, json.JSONDecodeError, url_error.URLError) as exc:
            if attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise RuntimeError(f"Gemini API failed: {exc}") from exc
    raise RuntimeError("Gemini API exhausted retries")


def _numbered_code(code: str) -> str:
    return "\n".join(f"{idx + 1:4d} | {line}" for idx, line in enumerate(code.splitlines()))


def _audit_hits_with_gemini(
    code: str,
    hits: list[dict[str, Any]],
    model: str,
) -> tuple[dict[str, list[str]], list[int]]:
    rubric_lines = "\n".join(f"- {k}: {v}" for k, v in SLOP_RUBRIC.items())
    hit_summary = json.dumps(hits)
    prompt = (
        "You are auditing static-analyzer squiggles on clean production code.\n"
        "For each flagged line, decide if it is a TRUE readability issue or FALSE POSITIVE.\n"
        f"Valid kinds:\n{rubric_lines}\n\n"
        f"Flagged lines: {hit_summary}\n\n"
        f"Source:\n{_numbered_code(code)}\n\n"
        'Return JSON: {"true_positives": [{"line": int, "kind": str}], "false_positive_lines": [int]}'
    )
    parsed = _call_gemini_json(prompt, model)
    labels: dict[str, list[str]] = {}
    for item in parsed.get("true_positives", []):
        line_key = str(int(item["line"]))
        kind = str(item["kind"])
        if kind in SLOP_RUBRIC:
            labels.setdefault(line_key, []).append(kind)
    fp_lines = [int(line) for line in parsed.get("false_positive_lines", [])]
    return labels, fp_lines


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if line:
                records.append(json.loads(line))
    return records


def _mine_single_file(
    item: tuple[str, Path, Path, str, list[dict[str, Any]]],
    audit: bool,
    model: str,
) -> dict[str, Any]:
    repo_name, repo_path, path, text, hits = item
    labels: dict[str, list[str]] = {}
    hard_neg_lines = [h["line"] for h in hits]
    if hits and audit:
        labels, hard_neg_lines = _audit_hits_with_gemini(text, hits, model)
    return {
        "repo": repo_name,
        "path": path.relative_to(repo_path).as_posix(),
        "lang": path.suffix.lstrip(".").lower(),
        "source": "hard_negative_mine",
        "code": text,
        "labels": labels,
        "hard_negative_lines": sorted(set(hard_neg_lines)),
    }


def cmd_mine_hard_negatives(args: argparse.Namespace) -> int:
    vendor = _load_vendor()
    rng = random.Random(args.seed)
    pending: list[tuple[str, Path, Path, str, list[dict[str, Any]]]] = []

    for repo_str in args.repos:
        repo_path = Path(repo_str).resolve()
        repo_name = repo_path.name
        files = _iter_source_files(repo_path)
        rng.shuffle(files)

        kept = 0
        for path in files:
            if kept >= args.max_files_per_repo:
                break
            text = path.read_text("utf-8", errors="replace")
            line_count = len(text.splitlines())
            if line_count < MIN_FILE_LINES or line_count > MAX_FILE_LINES:
                continue

            res = vendor.score(text, threshold=args.threshold)
            hits = [
                {"line": sq.line, "kind": sq.kind, "prob": round(sq.probability, 3)}
                for sq in res.squiggles
            ]
            if not hits and rng.random() > args.clean_keep_rate:
                continue
            pending.append((repo_name, repo_path, path, text, hits))
            kept += 1

    workers = max(1, args.workers if args.audit_with_gemini else 1)
    print(f"Mining {len(pending)} candidate files with {workers} worker(s)...", flush=True)
    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for idx, rec in enumerate(
            pool.map(
                lambda item: _mine_single_file(item, args.audit_with_gemini, args.model),
                pending,
            ),
            start=1,
        ):
            records.append(rec)
            if idx % 50 == 0 or idx == len(pending):
                print(f"  mined {idx}/{len(pending)} files", flush=True)

    _write_jsonl(Path(args.out), records)
    print(f"Wrote {len(records)} hard-negative records to {args.out}", flush=True)
    return 0


def _changed_lines(before: str, after: str) -> list[int]:
    old_lines = before.splitlines()
    new_lines = after.splitlines()
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    changed: list[int] = []
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            changed.extend(range(j1 + 1, j2 + 1))
    return changed


def _inject_one_slop(
    item: tuple[str, Path, str, str],
    model: str,
) -> dict[str, Any] | None:
    repo_name, rel_path, clean_code, target_kind = item
    desc = SLOP_RUBRIC[target_kind]
    prompt = (
        "Rewrite the code below to inject ONE realistic AI-coding-agent slop defect of kind "
        f"`{target_kind}` ({desc}).\n"
        "Keep the rest of the file untouched and syntactically valid.\n"
        "Do not add explanations outside the JSON.\n\n"
        f"Original ({rel_path.suffix}):\n{clean_code}\n\n"
        'Return JSON: {"modified_code": str, "target_lines": [int]}'
    )
    try:
        parsed = _call_gemini_json(prompt, model)
    except RuntimeError as exc:
        print(f"  skip {rel_path}: {exc}", file=sys.stderr, flush=True)
        return None
    modified = str(parsed.get("modified_code", ""))
    if not modified or modified.strip() == clean_code.strip():
        return None

    diff_lines = set(_changed_lines(clean_code, modified))
    claimed = [int(ln) for ln in parsed.get("target_lines", []) if int(ln) in diff_lines]
    labeled_lines = claimed or sorted(diff_lines)
    if not labeled_lines:
        return None

    return {
        "repo": repo_name,
        "path": rel_path.as_posix(),
        "lang": rel_path.suffix.lstrip(".").lower(),
        "source": "synthetic_slop",
        "code": modified,
        "labels": {str(ln): [target_kind] for ln in labeled_lines},
        "hard_negative_lines": [],
    }


def cmd_inject_slop(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)
    pool: list[tuple[str, Path, str]] = []
    for repo_str in args.repos:
        repo_path = Path(repo_str).resolve()
        for path in _iter_source_files(repo_path):
            text = path.read_text("utf-8", errors="replace")
            lines = text.splitlines()
            if 25 <= len(lines) <= 160:
                pool.append((repo_path.name, path.relative_to(repo_path), text))

    rng.shuffle(pool)
    jobs = [(repo, rel, code, rng.choice(EXTENDED_KINDS)) for repo, rel, code in pool[: args.count]]
    print(f"Injecting slop into {len(jobs)} files with {max(1, args.workers)} worker(s)...", flush=True)
    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        for idx, rec in enumerate(
            executor.map(lambda job: _inject_one_slop(job, args.model), jobs),
            start=1,
        ):
            if rec is not None:
                records.append(rec)
            if idx % 50 == 0 or idx == len(jobs):
                print(f"  injected {idx}/{len(jobs)} ({len(records)} kept)", flush=True)

    _write_jsonl(Path(args.out), records)
    print(f"Wrote {len(records)} synthetic slop records to {args.out}", flush=True)
    return 0


def _label_file_with_gemini(
    text: str,
    rubric_lines: str,
    model: str,
    min_confidence: float,
) -> dict[str, list[str]]:
    prompt = (
        "Label every line that exhibits a clear code-hygiene or AI-slop defect.\n"
        "Be conservative: only label high-confidence defects (>= 0.8). Clean code gets [].\n"
        f"Allowed kinds:\n{rubric_lines}\n\n"
        f"Source:\n{_numbered_code(text)}\n\n"
        'Return JSON: {"findings": [{"line": int, "kind": str, "confidence": float}]}'
    )
    parsed = _call_gemini_json(prompt, model)
    labels: dict[str, list[str]] = {}
    for item in parsed.get("findings", []):
        conf = float(item.get("confidence", 0.0))
        kind = str(item.get("kind", ""))
        if conf < min_confidence or kind not in SLOP_RUBRIC:
            continue
        labels.setdefault(str(int(item["line"])), []).append(kind)
    return labels


def cmd_label_real(args: argparse.Namespace) -> int:
    rubric_lines = "\n".join(f"- {k}: {v}" for k, v in SLOP_RUBRIC.items())
    records: list[dict[str, Any]] = []

    for root_str in args.inputs:
        root = Path(root_str).resolve()
        files = [root] if root.is_file() else _iter_source_files(root)
        repo_name = root.parent.name if root.is_file() else root.name
        for path in files[: args.max_files]:
            text = path.read_text("utf-8", errors="replace")
            line_count = len(text.splitlines())
            if line_count < MIN_FILE_LINES or line_count > MAX_FILE_LINES:
                continue

            labels = _label_file_with_gemini(text, rubric_lines, args.model, args.min_confidence)
            rel = path.name if root.is_file() else path.relative_to(root).as_posix()
            records.append({
                "repo": repo_name,
                "path": rel,
                "lang": path.suffix.lstrip(".").lower(),
                "source": "real_labeled",
                "code": text,
                "labels": labels,
                "hard_negative_lines": [],
            })

    _write_jsonl(Path(args.out), records)
    print(f"Wrote {len(records)} real labeled records to {args.out}")
    return 0


def _iter_scbench_snapshot_dirs(run_dirs: list[str]) -> list[tuple[str, str, Path]]:
    dirs: list[tuple[str, str, Path]] = []
    for run_str in run_dirs:
        run_root = Path(run_str).resolve()
        if not run_root.is_dir():
            continue
        for snap_dir in sorted(run_root.glob("*/checkpoint_*/snapshot")):
            if snap_dir.is_dir():
                ckpt_dir = snap_dir.parent
                dirs.append((ckpt_dir.parent.name, ckpt_dir.name, snap_dir))
    return dirs


def _collect_scbench_snapshots(
    run_dirs: list[str],
    skip_tests: bool,
    max_files: int,
) -> list[tuple[str, str, Path, str]]:
    seen_hashes: set[str] = set()
    collected: list[tuple[str, str, Path, str]] = []

    for problem_id, ckpt_name, snap_dir in _iter_scbench_snapshot_dirs(run_dirs):
        for src in _iter_source_files(snap_dir):
            rel = src.relative_to(snap_dir)
            if skip_tests and ("tests" in rel.parts or rel.name.startswith("test_")):
                continue
            text = src.read_text("utf-8", errors="replace")
            line_count = len(text.splitlines())
            if line_count < MIN_FILE_LINES or line_count > MAX_FILE_LINES:
                continue
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)
            collected.append((problem_id, f"{ckpt_name}/{rel.as_posix()}", src, text))
            if len(collected) >= max_files:
                return collected
    return collected


def cmd_extract_scbench(args: argparse.Namespace) -> int:
    rubric_lines = "\n".join(f"- {k}: {v}" for k, v in SLOP_RUBRIC.items())
    items = _collect_scbench_snapshots(args.runs, args.skip_tests, args.max_files)
    records: list[dict[str, Any]] = []

    for problem_id, rel_label, path, text in items:
        labels: dict[str, list[str]] = {}
        if args.label_with_gemini:
            labels = _label_file_with_gemini(text, rubric_lines, args.model, args.min_confidence)
        records.append({
            "repo": f"scbench:{problem_id}",
            "path": rel_label,
            "lang": path.suffix.lstrip(".").lower(),
            "source": "scbench_snapshot",
            "code": text,
            "labels": labels,
            "hard_negative_lines": [],
        })

    _write_jsonl(Path(args.out), records)
    print(f"Extracted {len(records)} deduplicated SlopCodeBench snapshots to {args.out}")
    return 0


def _repo_bucket(repo_name: str, seed: int) -> float:
    digest = hashlib.sha256(f"{seed}:{repo_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") / float(2**32)


def cmd_generate_synth(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)
    pool: list[tuple[str, Path, str]] = []
    for repo_str in args.repos:
        repo_path = Path(repo_str).resolve()
        for path in _iter_source_files(repo_path):
            text = path.read_text("utf-8", errors="replace")
            lines = text.splitlines()
            if 20 <= len(lines) <= 220:
                pool.append((repo_path.name, path.relative_to(repo_path), text))

    if not pool:
        raise RuntimeError("No eligible source files found in --repos")

    records: list[dict[str, Any]] = []
    base_per_kind = max(1, args.count // len(EXTENDED_KINDS))
    kind_boost = {
        "swallowed_error": 2.5,
        "defensive_bloat": 1.5,
        "stub_placeholder": 1.3,
        "dead_compat_shim": 1.3,
    }
    for kind in EXTENDED_KINDS:
        n_kind = int(round(base_per_kind * kind_boost.get(kind, 1.0)))
        for idx in range(n_kind):
            repo_name, rel_path, clean_code = rng.choice(pool)
            # Mix in 20% short snippets (4-16 lines) so small diffs score reliably.
            if idx % 5 == 0:
                lines = clean_code.splitlines()
                cut = rng.randint(4, min(16, len(lines)))
                clean_code = "\n".join(lines[:cut]) + "\n"
            modified, labeled_lines = inject_deterministic_slop(
                clean_code, rel_path.suffix, kind, rng
            )
            records.append({
                "repo": repo_name,
                "path": rel_path.as_posix(),
                "lang": rel_path.suffix.lstrip(".").lower(),
                "source": "synth_deterministic",
                "code": modified,
                "labels": {str(ln): [kind] for ln in labeled_lines},
                "hard_negative_lines": [],
            })

    for idx in range(args.hard_neg_count):
        repo_name, rel_path, clean_code = rng.choice(pool)
        if idx % 5 == 0:
            lines = clean_code.splitlines()
            cut = rng.randint(4, min(16, len(lines)))
            clean_code = "\n".join(lines[:cut]) + "\n"
        modified, neg_lines = inject_hard_negative_idiom(clean_code, rel_path.suffix, rng)
        records.append({
            "repo": repo_name,
            "path": rel_path.as_posix(),
            "lang": rel_path.suffix.lstrip(".").lower(),
            "source": "synth_hard_negative",
            "code": modified,
            "labels": {},
            "hard_negative_lines": neg_lines,
        })

    _write_jsonl(Path(args.out), records)
    print(f"Wrote {len(records)} deterministic synthetic records to {args.out}", flush=True)
    return 0


def cmd_split(args: argparse.Namespace) -> int:
    merged: list[dict[str, Any]] = []
    for src in args.inputs:
        merged.extend(_read_jsonl(Path(src)))

    repos = sorted({str(rec.get("repo", "unknown")) for rec in merged})
    repos.sort(key=lambda name: _repo_bucket(name, args.seed))
    n_repos = len(repos)
    n_test = max(1, round(n_repos * args.test_ratio)) if n_repos >= 3 and args.test_ratio > 0 else 0
    n_val = max(1, round(n_repos * args.val_ratio)) if n_repos >= 2 and args.val_ratio > 0 else 0
    test_repos = set(repos[:n_test])
    val_repos = set(repos[n_test : n_test + n_val])

    train_recs: list[dict[str, Any]] = []
    val_recs: list[dict[str, Any]] = []
    test_recs: list[dict[str, Any]] = []
    for rec in merged:
        repo = str(rec.get("repo", "unknown"))
        if repo in test_repos:
            test_recs.append(rec)
        elif repo in val_repos:
            val_recs.append(rec)
        else:
            train_recs.append(rec)

    out_dir = Path(args.out_dir)
    _write_jsonl(out_dir / "train.jsonl", train_recs)
    _write_jsonl(out_dir / "val.jsonl", val_recs)
    _write_jsonl(out_dir / "test.jsonl", test_recs)
    counts = f"train={len(train_recs)}, val={len(val_recs)}, test={len(test_recs)}"
    print(f"Split {len(merged)} records ({n_repos} repos) -> {counts}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build and split datasets for codehygiene QAT training.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_mine = sub.add_parser("mine-hard-negatives", help="Mine false-positive candidates from clean repos.")
    p_mine.add_argument("--repos", nargs="+", required=True, help="Directories of clean reference repos")
    p_mine.add_argument("--out", required=True, help="Output JSONL path")
    p_mine.add_argument("--max-files-per-repo", type=int, default=300)
    p_mine.add_argument("--clean-keep-rate", type=float, default=0.15)
    p_mine.add_argument("--threshold", type=float, default=0.55)
    p_mine.add_argument("--audit-with-gemini", action="store_true")
    p_mine.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    p_mine.add_argument("--workers", type=int, default=8)
    p_mine.add_argument("--seed", type=int, default=42)
    p_mine.set_defaults(func=cmd_mine_hard_negatives)

    p_inj = sub.add_parser("inject-slop", help="Inject paired AI-slop defects using Gemini.")
    p_inj.add_argument("--repos", nargs="+", required=True)
    p_inj.add_argument("--out", required=True)
    p_inj.add_argument("--count", type=int, default=200)
    p_inj.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    p_inj.add_argument("--workers", type=int, default=8)
    p_inj.add_argument("--seed", type=int, default=42)
    p_inj.set_defaults(func=cmd_inject_slop)

    p_lbl = sub.add_parser("label-real", help="Label real agent-generated code with Gemini.")
    p_lbl.add_argument("--inputs", nargs="+", required=True)
    p_lbl.add_argument("--out", required=True)
    p_lbl.add_argument("--max-files", type=int, default=200)
    p_lbl.add_argument("--min-confidence", type=float, default=0.8)
    p_lbl.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    p_lbl.set_defaults(func=cmd_label_real)

    p_scb = sub.add_parser(
        "extract-scbench",
        help="Extract deduplicated SlopCodeBench checkpoint snapshots grouped by problem_id.",
    )
    p_scb.add_argument("--runs", nargs="+", required=True, help="SlopCodeBench run directories")
    p_scb.add_argument("--out", required=True, help="Output JSONL path")
    p_scb.add_argument("--max-files", type=int, default=300)
    p_scb.add_argument("--include-tests", dest="skip_tests", action="store_false")
    p_scb.add_argument("--label-with-gemini", action="store_true")
    p_scb.add_argument("--min-confidence", type=float, default=0.8)
    p_scb.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    p_scb.set_defaults(func=cmd_extract_scbench, skip_tests=True)

    p_syn = sub.add_parser(
        "generate-synth",
        help="Generate offline deterministic multi-language slop + hard-negative samples.",
    )
    p_syn.add_argument("--repos", nargs="+", required=True)
    p_syn.add_argument("--out", required=True)
    p_syn.add_argument("--count", type=int, default=2400)
    p_syn.add_argument("--hard-neg-count", type=int, default=400)
    p_syn.add_argument("--seed", type=int, default=42)
    p_syn.set_defaults(func=cmd_generate_synth)

    p_split = sub.add_parser("split", help="Merge JSONL files and split by repository.")
    p_split.add_argument("--inputs", nargs="+", required=True)
    p_split.add_argument("--out-dir", required=True)
    p_split.add_argument("--val-ratio", type=float, default=0.15)
    p_split.add_argument("--test-ratio", type=float, default=0.15)
    p_split.add_argument("--seed", type=int, default=42)
    p_split.set_defaults(func=cmd_split)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
