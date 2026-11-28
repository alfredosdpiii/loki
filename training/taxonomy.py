"""Squiggle taxonomy shared across data mining, QAT training, and export."""

from __future__ import annotations

BASE_SQUIGGLE_SPECS: tuple[tuple[str, str], ...] = (
    ("deep_nesting", "Deep nesting; flatten with guard clauses"),
    ("poor_naming", "Over-abstracted (*Factory), cryptic short name, or magic index"),
    ("noisy_comment", "Comment restates code or leaves TODO/lint noise"),
    ("swallowed_error", "Ignored error or silent fallback value"),
    ("dense_line", "Long line, chained calls, or nested ternary"),
    ("special_casing", "Stacked hardcoded special-case branches"),
    ("duplicate_block", "Duplicated logic block"),
    ("cramped_layout", "Unbroken statement wall or inconsistent indent"),
)

NEW_SLOP_SPECS: tuple[tuple[str, str], ...] = (
    ("defensive_bloat", "Redundant runtime type/null guard or silent default"),
    ("stub_placeholder", "Unfinished stub, TODO placeholder, or mock fallback"),
    ("dead_compat_shim", "Dead legacy suffix (*_old/_legacy) or unused compat shim"),
    ("wrapper_ceremony", "Trivial pass-through wrapper or unnecessary ceremony"),
)

EXTENDED_SQUIGGLE_SPECS: tuple[tuple[str, str], ...] = BASE_SQUIGGLE_SPECS + NEW_SLOP_SPECS

BASE_KINDS: tuple[str, ...] = tuple(kind for kind, _ in BASE_SQUIGGLE_SPECS)
EXTENDED_KINDS: tuple[str, ...] = tuple(kind for kind, _ in EXTENDED_SQUIGGLE_SPECS)

SLOP_RUBRIC: dict[str, str] = {
    "deep_nesting": (
        "4+ indentation levels of nested control flow that should use guard clauses."
    ),
    "poor_naming": (
        "Enterprise ceremony (*Factory/*Manager/*Impl), 1-2 char names, or magic index."
    ),
    "noisy_comment": (
        "Comment restating the next line, '# Step 1' narration, or commented-out code."
    ),
    "swallowed_error": (
        "Broad except/catch that silently passes or returns neutral value without logging."
    ),
    "dense_line": (
        "Overly dense chained calls or nested ternaries crammed onto a single line."
    ),
    "special_casing": (
        "Repeated hardcoded literal if/elif ladders that should be a lookup table."
    ),
    "duplicate_block": (
        "Copy-pasted imperative block repeated nearby instead of a helper or loop."
    ),
    "cramped_layout": (
        "Long unbroken wall of distinct statement phases with zero blank-line separation."
    ),
    "defensive_bloat": (
        "Redundant isinstance/typeof/null guards or silent defaults on internal typed data."
    ),
    "stub_placeholder": (
        "Placeholder elisions, NotImplementedError stubs, or hardcoded mock fallbacks."
    ),
    "dead_compat_shim": (
        "Dead _old/_bak/_legacy copies or backwards-compatibility shims left after refactor."
    ),
    "wrapper_ceremony": (
        "Trivial one-line pass-through wrapper functions or classes adding no abstraction."
    ),
}


def kinds_for_count(num_kinds: int) -> tuple[str, ...]:
    if num_kinds == len(BASE_KINDS):
        return BASE_KINDS
    if num_kinds == len(EXTENDED_KINDS):
        return EXTENDED_KINDS
    expected = f"{len(BASE_KINDS)} or {len(EXTENDED_KINDS)}"
    raise ValueError(f"Unsupported num_kinds={num_kinds}; expected {expected}")
