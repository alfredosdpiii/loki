# Loki Multi-Language Benchmark Suite

Reproducible A/B benchmark comparing **vanilla coding agents** vs. **coding agents with Loki write-time guardrails** across Python, TypeScript, Rust, and Elixir.

## Tasks (`tasks.json`)

| Task | Language | What it stresses |
|---|---|---|
| `py-dag-executor` | Python | Data modeling (`@dataclass` vs positional tuples/dicts), `ty` typecheck, `pytest --cov` stop-gate |
| `ts-webhook-dispatcher` | TypeScript | `tsc` strict types, `oxlint`, layer boundaries, HTTP timeouts, `vitest` stop-gate |
| `rs-rate-limiter` | Rust | `clippy` (`unwrap_used`/`panic`), complexity ratchet, async blocking |
| `ex-job-queue` | Elixir | `mix compile --warnings-as-errors` gradual types, `credo --strict`, `defstruct` vs raw maps, `mix test` |

## Running a comparison

1. Create two clean directories (`vanilla/` and `guarded/`).
2. In `guarded/`, run `loki init . --strict`.
3. Run the same agent prompt from `tasks.json` in each directory.
4. Score both outputs with:
   ```bash
   loki scan --format sarif > results.sarif
   loki slop --json > slop.json
   loki stats --json > stats.json
   ```
