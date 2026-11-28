"""Deterministic multi-language AI-slop and hard-negative injector for QAT training."""

from __future__ import annotations

import random

from training.taxonomy import EXTENDED_KINDS

_LANG_FAMILY = {
    "py": "py",
    "ts": "js", "tsx": "js", "js": "js", "jsx": "js", "mjs": "js", "cjs": "js",
    "rs": "rs",
    "go": "go",
    "ex": "ex", "exs": "ex",
    "c": "c", "h": "c", "cc": "c", "cpp": "c", "hpp": "c",
}

_NOUNS = ("record", "payload", "session", "invoice", "packet", "metric", "account", "request")
_FIELDS = ("status", "region", "format", "source", "target", "schema", "cursor", "budget")


def lang_family(ext: str) -> str:
    return _LANG_FAMILY.get(ext.lstrip(".").lower(), "py")


def _indent_block(lines: list[str], indent: str) -> list[str]:
    return [f"{indent}{line}" if line else "" for line in lines]


def _make_deep_nesting(fam: str, rng: random.Random) -> list[str]:
    obj, fld = rng.choice(_NOUNS), rng.choice(_FIELDS)
    if fam == "py":
        return [
            f"if {obj} is not None:",
            f"    if {obj}.active:",
            f"        if {obj}.{fld}:",
            f"            if len({obj}.{fld}) > 0:",
            f"                return {obj}.{fld}[0]",
        ]
    if fam == "rs":
        return [
            f"if let Some(item) = {obj} {{",
            f"    if item.active {{",
            f"        if !item.{fld}.is_empty() {{",
            f"            if item.priority > 1 {{",
            f"                return Some(item.{fld}.clone());",
            "            }",
            "        }",
            "    }",
            "}",
        ]
    if fam == "go":
        return [
            f"if {obj} != nil {{",
            f"    if {obj}.Active {{",
            f"        if len({obj}.{fld.title()}) > 0 {{",
            f"            if {obj}.RetryCount < 3 {{",
            f"                return {obj}.{fld.title()}",
            "            }",
            "        }",
            "    }",
            "}",
        ]
    if fam == "ex":
        return [
            f"if {obj} != nil do",
            f"  if {obj}.active do",
            f"    if {obj}.{fld} != nil do",
            f"      if length({obj}.{fld}) > 0 do",
            f"        hd({obj}.{fld})",
            "      end",
            "    end",
            "  end",
            "end",
        ]
    return [
        f"if ({obj}) {{",
        f"    if ({obj}.active) {{",
        f"        if ({obj}.{fld}) {{",
        f"            if ({obj}.{fld}.length > 0) {{",
        f"                return {obj}.{fld}[0];",
        "            }",
        "        }",
        "    }",
        "}",
    ]


def _make_poor_naming(fam: str, rng: random.Random) -> list[str]:
    idx = rng.randint(17, 63)
    if fam == "py":
        return [
            "class AbstractOrderManagerFactoryImpl:",
            "    def run(self, xx, yy):",
            f"        zz = xx[{idx}] + yy[{idx + 1}]",
            "        return zz",
        ]
    if fam == "rs":
        return [
            "struct AbstractDataManagerFactory;",
            f"let xx = items[{idx}];",
            f"let yy = items[{idx + 1}];",
            "let zz = xx + yy;",
        ]
    if fam == "go":
        return [
            "type AbstractOrderManagerFactory struct{}",
            f"xx := items[{idx}]",
            f"yy := items[{idx + 1}]",
            "zz := xx + yy",
        ]
    if fam == "ex":
        return [
            "defmodule AbstractOrderManagerFactoryImpl do",
            f"  def run(xx, yy), do: Enum.at(xx, {idx}) + Enum.at(yy, {idx + 1})",
            "end",
        ]
    return [
        "class AbstractRequestManagerFactoryImpl {",
        f"    run(xx, yy) {{ const zz = xx[{idx}] + yy[{idx + 1}]; return zz; }}",
        "}",
    ]


def _make_noisy_comment(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    pfx = "#" if fam in ("py", "ex") else "//"
    return [
        f"{pfx} Step 1: initialize the {obj} counter to zero",
        f"{pfx} old_{obj} = fetch_{obj}(cfg)",
        f"{pfx} if old_{obj} is not None:",
        f"{pfx}     process(old_{obj})",
        f"{pfx} Return the final {obj} value",
    ]


def _make_swallowed_error(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam == "py":
        return rng.choice([
            ["try:", f"    parse_{obj}(raw)", "except Exception:", "    pass"],
            ["try:", f"    load_{obj}(raw)", "except Exception:", "    return None"],
            ["try:", f"    sync_{obj}(raw)", "except:", "    return []"],
        ])
    if fam == "rs":
        return rng.choice([
            [f"let _ = parse_{obj}(raw).unwrap_or_default();"],
            [f"if let Err(_) = save_{obj}(raw) {{}}"],
        ])
    if fam == "go":
        return rng.choice([
            [f"_, _ = parse{obj.title()}(raw)"],
            [f"if err := save{obj.title()}(raw); err != nil {{ _ = err }}"],
        ])
    if fam == "ex":
        return rng.choice([
            ["try do", f"  parse_{obj}(raw)", "rescue", "  _ -> nil", "end"],
            ["try do", f"  load_{obj}(raw)", "rescue", "  _ -> :ok", "end"],
        ])
    return rng.choice([
        ["try {", f"    parse_{obj}(raw);", "} catch (e) {}"],
        ["try {", f"    load_{obj}(raw);", "} catch (_) { return null; }"],
    ])


def _make_dense_line(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam == "py":
        return [
            f"res = [x.strip().lower().replace('-', '_') for x in {obj}.items() if x and len(x) > 2] if {obj} else (default_vals if fallback else [])",
        ]
    if fam == "rs":
        return [
            f"let res: Vec<String> = {obj}.iter().filter(|x| !x.is_empty()).map(|x| x.trim().to_lowercase().replace('-', \"_\")).collect();",
        ]
    if fam == "go":
        return [
            f"res := strings.ReplaceAll(strings.ToLower(strings.TrimSpace({obj}.Name + \":\" + {obj}.Region + \":\" + {obj}.Source + \":\" + {obj}.Target)), \" \", \"_\")",
        ]
    if fam == "ex":
        return [
            f'res = {obj} |> Enum.filter(&(&1 != "")) |> Enum.map(&String.trim/1) |> Enum.map(&String.downcase/1) |> Enum.map(&String.replace(&1, "-", "_")) |> Enum.join(",")',
        ]
    return [
        f"const res = ({obj} ? {obj}.items.filter(x => x && x.active).map(x => x.name.trim().toLowerCase()).reduce((a, b) => a + ',' + b, '') : (fallback ? backup : ''));",
    ]


def _make_special_casing(fam: str, rng: random.Random) -> list[str]:
    fld = rng.choice(_FIELDS)
    if fam == "py":
        return [
            f'if {fld} == "alpha": return 1',
            f'elif {fld} == "beta": return 2',
            f'elif {fld} == "gamma": return 3',
            f'elif {fld} == "delta": return 4',
            f'elif {fld} == "omega": return 5',
        ]
    if fam == "go":
        return [
            f'if {fld} == "alpha" {{ return 1 }}',
            f'if {fld} == "beta" {{ return 2 }}',
            f'if {fld} == "gamma" {{ return 3 }}',
            f'if {fld} == "delta" {{ return 4 }}',
            f'if {fld} == "omega" {{ return 5 }}',
        ]
    if fam == "rs":
        return [
            f'if {fld} == "alpha" {{ return 1; }}',
            f'if {fld} == "beta" {{ return 2; }}',
            f'if {fld} == "gamma" {{ return 3; }}',
            f'if {fld} == "delta" {{ return 4; }}',
            f'if {fld} == "omega" {{ return 5; }}',
        ]
    if fam == "ex":
        return [
            f'if {fld} == "alpha", do: 1',
            f'if {fld} == "beta", do: 2',
            f'if {fld} == "gamma", do: 3',
            f'if {fld} == "delta", do: 4',
            f'if {fld} == "omega", do: 5',
        ]
    return [
        f'if ({fld} === "alpha") return 1;',
        f'if ({fld} === "beta") return 2;',
        f'if ({fld} === "gamma") return 3;',
        f'if ({fld} === "delta") return 4;',
        f'if ({fld} === "omega") return 5;',
    ]


def _make_duplicate_block(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam in ("py", "ex"):
        blk = [
            f"val_a = normalize_{obj}(primary)",
            "val_b = validate_schema(val_a)",
            "val_c = enrich_metadata(val_b)",
            "emit_audit_event(val_c)",
        ]
    else:
        blk = [
            f"const valA = normalize_{obj}(primary);",
            "const valB = validateSchema(valA);",
            "const valC = enrichMetadata(valB);",
            "emitAuditEvent(valC);",
        ]
    pad = ["", "", "", "", "", "", "", ""]
    return blk + pad + blk


def _make_cramped_layout(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    end = "" if fam in ("py", "go", "ex") else ";"
    return [
        f"a_{obj} = load_alpha(){end}",
        f"b_{obj} = load_beta(){end}",
        f"c_{obj} = load_gamma(){end}",
        f"d_{obj} = merge_pair(a_{obj}, b_{obj}){end}",
        f"e_{obj} = merge_pair(c_{obj}, d_{obj}){end}",
        f"f_{obj} = filter_items(e_{obj}){end}",
        f"g_{obj} = sort_items(f_{obj}){end}",
        f"h_{obj} = format_output(g_{obj}){end}",
        f"i_{obj} = checksum(h_{obj}){end}",
        f"j_{obj} = persist(h_{obj}, i_{obj}){end}",
    ]


def _make_defensive_bloat(fam: str, rng: random.Random) -> list[str]:
    obj, fld = rng.choice(_NOUNS), rng.choice(_FIELDS)
    if fam == "py":
        return [
            f"if {obj} is None or not isinstance({obj}, dict):",
            "    return {}",
            f'val = getattr({obj}, "{fld}", None) or {obj}.get("{fld}") or []',
        ]
    if fam == "rs":
        return [
            f"let val = {obj}.as_ref().and_then(|x| x.{fld}.as_deref()).unwrap_or(\"\");",
            "if val.is_empty() { return Default::default(); }",
        ]
    if fam == "go":
        return [
            f"if {obj} == nil || len({obj}.{fld.title()}) == 0 {{ return nil }}",
            f"val := {obj}.{fld.title()}",
        ]
    if fam == "ex":
        return [
            f"if is_nil({obj}) or not is_map({obj}), do: %{{}}",
            f'val = Map.get({obj}, :{fld}) || Map.get({obj}, "{fld}") || []',
        ]
    return [
        f"if (!{obj} || typeof {obj} !== 'object' || Array.isArray({obj})) return {{}};",
        f"const val = ({obj} as any)?.{fld} || [] as unknown as any;",
    ]


def _make_stub_placeholder(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam == "py":
        return [
            f'# TODO: implement full {obj} validation',
            'api_url = os.getenv("API_URL", "http://localhost:8080")',
            'secret = os.getenv("JWT_SECRET", "dev-secret-key")',
            f'raise NotImplementedError("TODO: finish {obj} handler")',
        ]
    if fam == "rs":
        return [
            f"// TODO: implement {obj} verification",
            'let url = std::env::var("API_URL").unwrap_or_else(|_| "http://localhost:8080".into());',
            f'todo!("finish {obj} pipeline")',
        ]
    if fam == "go":
        return [
            f"// TODO: implement {obj} verification",
            'const fallbackSecret = "dev-secret-key"',
            'return errors.New("not implemented yet")',
        ]
    if fam == "ex":
        return [
            f"# TODO: implement full {obj} validation",
            'api_url = System.get_env("API_URL") || "http://localhost:4000"',
            'secret = System.get_env("SECRET_KEY_BASE") || "dev-secret-key"',
            f'raise "TODO: finish {obj} handler"',
        ]
    return [
        f"// ... rest of {obj} implementation",
        'const apiUrl = process.env.API_URL || "http://localhost:8080";',
        'const secret = process.env.JWT_SECRET || "dev-secret-key";',
        f'throw new Error("TODO: implement {obj}");',
    ]


def _make_dead_compat_shim(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam == "py":
        return [
            "# kept for backwards compatibility with v1 callers",
            f"def handle_{obj}_legacy_old(data):",
            f"    return handle_{obj}_v2_backup(data)",
        ]
    if fam == "rs":
        return [
            "// kept for backwards compatibility",
            f"fn handle_{obj}_legacy_old(data: &str) -> String {{ handle_{obj}_v2(data) }}",
        ]
    if fam == "go":
        return [
            "// kept for backwards compatibility",
            f"func Handle{obj.title()}LegacyOld(data string) string {{ return Handle{obj.title()}V2(data) }}",
        ]
    if fam == "ex":
        return [
            "# kept for backwards compatibility with v1 callers",
            f"def handle_{obj}_legacy_old(data), do: handle_{obj}_v2_backup(data)",
        ]
    return [
        "// kept for backwards compatibility with legacy callers",
        f"function handle_{obj}_old_deprecated(data) {{ return handle_{obj}_v2(data); }}",
    ]


def _make_wrapper_ceremony(fam: str, rng: random.Random) -> list[str]:
    obj = rng.choice(_NOUNS)
    if fam == "py":
        return [
            f"class {obj.title()}ServiceProxyWrapper:",
            f"    def execute_{obj}_delegate(self, item):",
            f"        return process_{obj}(item)",
        ]
    if fam == "rs":
        return [
            f"struct {obj.title()}ServiceProxyWrapper;",
            f"impl {obj.title()}ServiceProxyWrapper {{",
            f"    fn execute_{obj}_delegate(&self, item: &str) -> String {{ process_{obj}(item) }}",
            "}",
        ]
    if fam == "go":
        return [
            f"type {obj.title()}ServiceProxyWrapper struct{{}}",
            f"func (w *{obj.title()}ServiceProxyWrapper) ExecuteDelegate(item string) string {{",
            f"    return Process{obj.title()}(item)",
            "}",
        ]
    if fam == "ex":
        return [
            f"defmodule {obj.title()}ServiceProxyWrapper do",
            f"  def execute_{obj}_delegate(item), do: process_{obj}(item)",
            "end",
        ]
    return [
        f"class {obj.title()}ServiceProxyWrapper {{",
        f"    executeDelegate(item) {{ return process_{obj}(item); }}",
        "}",
    ]


_GENERATORS = {
    "deep_nesting": _make_deep_nesting,
    "poor_naming": _make_poor_naming,
    "noisy_comment": _make_noisy_comment,
    "swallowed_error": _make_swallowed_error,
    "dense_line": _make_dense_line,
    "special_casing": _make_special_casing,
    "duplicate_block": _make_duplicate_block,
    "cramped_layout": _make_cramped_layout,
    "defensive_bloat": _make_defensive_bloat,
    "stub_placeholder": _make_stub_placeholder,
    "dead_compat_shim": _make_dead_compat_shim,
    "wrapper_ceremony": _make_wrapper_ceremony,
}


def _make_effect_slop(kind: str, rng: random.Random) -> list[str] | None:
    """Effect-TS specific slop variants for .ts/.tsx files."""
    obj, fld = rng.choice(_NOUNS), rng.choice(_FIELDS)
    if kind == "swallowed_error":
        return [
            f"const result = yield* load{obj.title()}(id).pipe(",
            "  Effect.catchAll(() => Effect.void)",
            ");",
        ]
    if kind == "defensive_bloat":
        return [
            f"if (!{obj} || typeof {obj} !== 'object') return Effect.succeed({{}} as any);",
            f"const val = ({obj} as unknown as Record<string, any>)?.{fld} ?? [];",
        ]
    if kind == "stub_placeholder":
        return [
            f"// TODO: implement Effect layer for {obj}",
            'const secret = Config.string("API_SECRET").pipe(Config.withDefault("dev-secret"));',
            f'return yield* Effect.fail(new Error("TODO: {obj} not implemented"));',
        ]
    if kind == "wrapper_ceremony":
        return [
            f"const run{obj.title()}Wrapper = (input: {obj.title()}) =>",
            "  Effect.gen(function* () {",
            f"    return yield* process{obj.title()}(input);",
            "  });",
        ]
    if kind == "dense_line":
        return [
            f"const out = pipe(load{obj.title()}(id), Effect.flatMap((x) => validate(x)), Effect.map((x) => x.{fld}.trim().toLowerCase()), Effect.orElseSucceed(() => ''));",
        ]
    if kind == "dead_compat_shim":
        return [
            "// kept for backwards compatibility with legacy Effect v2 callers",
            f"export const handle{obj.title()}LegacyOld = (x: {obj.title()}) => handle{obj.title()}V2(x);",
        ]
    return None


def _make_clean_effect_negative(rng: random.Random) -> list[str]:
    obj, fld = rng.choice(_NOUNS), rng.choice(_FIELDS)
    return rng.choice([
        [
            f"const program = Effect.gen(function* () {{",
            f"  const svc = yield* {obj.title()}Service;",
            f"  return yield* svc.fetch(id).pipe(",
            f'    Effect.catchTag("NotFound", (err) => Effect.logWarning(`missing {obj}: ${{err.id}}`))',
            "  );",
            "});",
        ],
        [
            f"const {fld}Layer = Layer.scoped(",
            f"  {obj.title()}Service,",
            f"  Effect.acquireRelease(open{obj.title()}(), (res) => Effect.sync(() => res.close()))",
            ");",
        ],
    ])


def make_clean_hard_negative(ext: str, rng: random.Random) -> list[str]:
    """Generate idiomatic patterns that upstream codehygiene often false-positives on."""
    fam = lang_family(ext)
    obj, fld = rng.choice(_NOUNS), rng.choice(_FIELDS)
    if ext.lstrip(".").lower() in ("ts", "tsx") and rng.random() < 0.5:
        return _make_clean_effect_negative(rng)
    if fam == "py":
        return rng.choice([
            [
                "try:",
                f"    load_{obj}(path)",
                "except OSError as exc:",
                f'    logger.warning("failed to load {obj}: %s", exc)',
            ],
            [
                f'items = spec.get("{fld}Models") or []',
                f"def test_handles_{obj}_{fld}_roundtrip_without_truncation():",
                "    assert isinstance(items, list)",
            ],
        ])
    if fam == "rs":
        return rng.choice([
            [
                f"fn test_{obj}_{fld}_roundtrip_preserves_order() {{",
                f'    let items = cfg.get("{fld}").unwrap_or(&[]);',
                "    assert!(!items.is_empty());",
                "}",
            ],
            [
                f"if let Some(val) = {obj}.strip_prefix('-') {{",
                f"    let parsed = parse_{obj}(val)?;",
                "    let _ = child.kill();",
                "    return Ok(parsed);",
                "}",
            ],
        ])
    if fam == "go":
        return [
            f"if err := load{obj.title()}(path); err != nil {{",
            f'    return fmt.Errorf("load {obj}: %w", err)',
            "}",
        ]
    if fam == "ex":
        return [
            "try do",
            f"  load_{obj}(path)",
            "rescue",
            "  err ->",
            f'    Logger.warning("load {obj} failed: #{{inspect(err)}}")',
            "    {:error, err}",
            "end",
        ]
    return [
        "try {",
        f"    load_{obj}(path);",
        "} catch (err) {",
        f'    console.error("load {obj} failed", err);',
        "    throw err;",
        "}",
    ]


def inject_deterministic_slop(
    clean_code: str,
    ext: str,
    kind: str,
    rng: random.Random,
) -> tuple[str, list[int]]:
    """Insert a realistic slop block of `kind` into `clean_code`; return (code, 1-based lines)."""
    if kind not in _GENERATORS:
        raise ValueError(f"Unknown slop kind {kind!r}; expected one of {EXTENDED_KINDS}")
    lines = clean_code.splitlines()
    insert_at = rng.randint(max(1, len(lines) // 4), max(1, (3 * len(lines)) // 4))
    ref_line = lines[min(insert_at, len(lines) - 1)] if lines else ""
    lead = len(ref_line) - len(ref_line.lstrip(" "))
    indent = " " * min(lead, 8)

    fam = lang_family(ext)
    effect_blk = (
        _make_effect_slop(kind, rng)
        if ext.lstrip(".").lower() in ("ts", "tsx") and rng.random() < 0.5
        else None
    )
    raw_block = effect_blk if effect_blk is not None else _GENERATORS[kind](fam, rng)
    block = _indent_block(raw_block, indent)
    new_lines = lines[:insert_at] + block + lines[insert_at:]
    labeled = [
        insert_at + offset + 1
        for offset, text in enumerate(block)
        if text.strip()
    ]
    return "\n".join(new_lines) + "\n", labeled


def inject_hard_negative_idiom(
    clean_code: str,
    ext: str,
    rng: random.Random,
) -> tuple[str, list[int]]:
    """Insert a clean idiomatic block that should NOT trigger any squiggle."""
    lines = clean_code.splitlines()
    insert_at = rng.randint(max(1, len(lines) // 4), max(1, (3 * len(lines)) // 4))
    block = make_clean_hard_negative(ext, rng)
    new_lines = lines[:insert_at] + block + lines[insert_at:]
    neg_lines = [
        insert_at + offset + 1
        for offset, text in enumerate(block)
        if text.strip()
    ]
    return "\n".join(new_lines) + "\n", neg_lines
