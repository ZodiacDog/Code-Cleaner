# Code Cleaner v2.0 architecture

**Code Cleaner v2.0 is built to actively hunt bugs in addition to reviewing and cleaning code.**
It is free, open source (Apache-2.0) and offline-first, for every company and individual. Nothing
leaves your machine unless you pass `--ai-review`.

Author: Michael L. McKnight (ML) / ML Innovations Research Lab (ml.innovations.research.lab@gmail.com).
Co-author: Korg (AI assistant, Grok Bot).

v2.0 ships the same bug hunter three times:

| Implementation | Where | What it is |
|---|---|---|
| Python | `code_cleaner/` (`code-cleaner hunt`) | The reference engine: the standard library only, Python 3.10+ |
| Rust | `rust/` (`code-cleaner-rs hunt`) | A standalone binary with **zero crate dependencies** (std only). Its output is byte-for-byte the same as Python's, except the `implementation` and `timing_ms` fields |
| SCRAWL | `scrawl/*.scrawl` | Five decision programs (the verification gate, the engine filter, the AI policy, the triage bucket and the SARIF level), executed on the rosetta 1.4.0 VM |

The v1.x `code-cleaner analyze` and `fix` commands (12 languages, quality score and security grade) still work
and are unchanged. `hunt` is the v2.0 pipeline described here. It covers Python, Rust and SCRAWL.

## Pipeline

~~~
collect files ──► analyze (per language) ──► suppressions / --changed-only filter ──► Prove-or-Drop gate
                                                                                         │
      report (text | json | SARIF 2.1.0 | scrawl-audit) ◄── triage + slices ◄── optional verification / AI review
~~~

1. **Collect.** `.py`, `.rs` and `.scrawl`/`.rosetta` files are collected. Build, VCS and venv directories and `--exclude` globs are skipped.
2. **Analyze.**
   - *Python* (`dataflow/python_cfg.py` ↔ `rust/src/pyast.rs` + `pyflow.rs`): AST, then a per-function CFG, then forward taint
     propagation. Sources are request data, `input()`, `sys.argv`, the environment, sockets and files. Sinks are SQL, shell, eval/exec,
     deserialization, paths and SSRF. Sanitizers (`shlex.quote`, `int()`, parameterized queries, …) cut the path.
     The analysis also flags None-dereference, resource leaks, swallowed exceptions, mutable defaults and unchecked returns.
     The Rust port includes its own Python 3 parser, so it needs no Python to run.
   - *Rust* (`dataflow/rust_cfg.py` ↔ `rust/src/rsflow.rs`): a lexer plus token-level taint flow inside each function.
     Sources are args, env, stdin and network reads, plus `pub fn` parse/handle parameters. Sinks are indexing, unwrap/expect panics,
     `Command`, fs paths and SQL. It also flags unsafe blocks without a SAFETY comment, raw pointer dereferences and integer overflow.
     Bracket balance is computed on the token stream, so strings, chars, lifetimes and raw strings are not counted. That is why there are 0 false
     "unbalanced braces" findings on CadenceGate.
   - *SCRAWL* (`dataflow/scrawl_graph.py` ↔ `rust/src/scrawlflow.rs`): the program is executed on a model of the
     v1.4 VM for **every** input combination. The analysis reports conflicting verdict writes, shadowed branches, unreachable code,
     fail-open defaults, privilege escalation (allowed without the auth input), traps, missing verdicts and nontermination, each with a witness input.
3. **Prove-or-Drop gate** (`verify/gate.py` ↔ `rust/src/verify.rs` ↔ `scrawl/verify_gate.scrawl`):
   - reproduced → **Proven Bug**;
   - AI-originated and not reproduced → **Dropped**;
   - a complete static source→sink taint path (or an exhaustive SCRAWL witness) → **Proven Bug**;
   - otherwise → **Static Warning**.

   `--scrawl-gate` makes the decision by running the SCRAWL program on rosetta instead of the native function.
4. **Verification** (`--verify`, optional):
   - replays SCRAWL witnesses on the real rosetta VM and checks the lossless compile → decompile → compile round trip;
   - runs `cargo test`, `cargo clippy`, Miri and cargo-fuzz targets when present;
   - runs reproducers (`--reproducer FILE`, whose first line is `# code-cleaner-reproduces: FILE:LINE`) in a scrubbed environment with a timeout.
5. **Triage.** Each function gets a risk score of `10·proven + 4·warnings + complexity + 3·exposed + 3·unsafe + 2·sinks`.
   Buckets: high ≥ 20, medium ≥ 10, otherwise low. The top-K functions come with a context slice (callers, callees, types and source text).
6. **AI review** (`--ai-review`, opt-in only): the top-K slices go to an OpenAI-compatible chat endpoint
   (`CODE_CLEANER_AI_BASE_URL`, `CODE_CLEANER_AI_MODEL`, `CODE_CLEANER_AI_API_KEY`). A proposal is kept only if it names
   a sink line in the slice that the deterministic engine confirms. Anything the engine cannot confirm is **dropped** (`scrawl/ai_review_policy.scrawl`).
   The AI can never add a finding the engine cannot back.
7. **Report.**
   - text;
   - JSON;
   - SARIF 2.1.0 with rules, CWE tags and codeFlows for taint paths;
   - `scrawl-audit`: one runnable ROSETTA frame per finding, yielding [rule code, line, status, severity].

   Exit code 1 when findings at the `--fail-on` level exist (default `proven`), 2 on error.

## Module map (Python ↔ Rust)

| Python | Rust |
|---|---|
| `dataflow/findings.py` (32 rules, MISSION) | `findings.rs` |
| `dataflow/python_cfg.py` | `pyast.rs`, `pyflow.rs` |
| `dataflow/rust_cfg.py` | `rsflow.rs` |
| `dataflow/scrawl_graph.py` | `scrawlflow.rs` |
| `dataflow/clean_rules.py`, `triage/` | `triage.rs` |
| `verify/` | `verify.rs` |
| `review/` | `review.rs` (HTTP/1.1 client over `std::net::TcpStream`) |
| `hunt.py` | `hunt.rs` |
| `report_v2.py` | `report.rs` (+ `json.rs`, a small JSON value type) |
| `cli.py` (`hunt`) | `main.rs` |

## How the three are kept in agreement

- `tests/test_parity_v2.py` runs the Python CLI and the Rust binary on the corpus, `scrawl/`, `examples/` and `rust/src/`.
  It requires identical findings (with every trace step), triage scores, rankings and slices, SARIF documents,
  scrawl-audit text, rule tables, exit codes, `--scrawl-gate` results and `--verify` replay results.
- `tests/test_scrawl_v2.py` covers each SCRAWL program:
  - rosetta 1.4.0 check, deterministic compile and lossless round trip;
  - the documented value each shipped copy yields;
  - every input combination against the Python functions;
  - the analyzer's VM model against the real VM on every run.
- `rust/tests/scrawl_tables.rs` runs the same exhaustive tables for the Rust functions.

## Benchmarks

Measured with `benchmarks/run_benchmarks.py --repeat 5`. The raw data is in `benchmarks/results.json`. See README.md for the table.
Ground truth comes from `# BUG: RULE` markers (a true bug on that line) and `# SAFE` markers (a safe look-alike) in
`benchmarks/corpus/`. The corpus was written for v2.0 together with the engine, so treat its numbers as a regression
baseline, not an independent benchmark.

## Known limitations

- The Rust AI-review client speaks **http:// only**, because std has no TLS. Use a local endpoint or a TLS-terminating proxy.
  The Python client supports https.
- Rust taint is token-level and path-insensitive. Dogfooding found 4 false "proven" `RS-TAINT-INDEX`/`RS-TAINT-PATH` findings in our own
  `rust/src`: indices derived from `position()`/`find()` on the same buffer, and a `$HOME` cache path.
- Taint is intra-procedural. Taint returned from helper functions, calls through aliased imports (`import os as o`) and taint
  through struct fields are missed (see the `*_hard_misses` corpus files).
- Miri and cargo-fuzz checks run only when those tools are installed. They were not installed in the environment used for these measurements.
- "Proven" means a complete static source→sink path or a reproduction. It does not mean the bug is exploitable in your deployment.
  CadenceGate's 13 proven `RS-TAINT-PANIC` findings, for example, are `unwrap()` calls on network reads in its *test* server.
