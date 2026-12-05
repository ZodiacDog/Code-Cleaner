# How Code Cleaner works

Code Cleaner is a pure-Python static analyzer. It never runs, imports or compiles the code it checks.
The one exception is that `ai-hallucinated-attribute` imports *standard-library* modules by name to
check that an attribute exists.

## Pipeline

```
source text
  │
  ├─ 1. language: --language, or the file extension (EXTENSION_MAP in core/base.py)
  ├─ 2. parse: language parser (languages/*_parser.py)
  │        Python: ast · HTML: html.parser · JS: esprima if installed · Java: javalang if installed
  │        SCRAWL: built-in ROSETTA v1.4 compiler (languages/scrawl_rosetta.py, a port of SCRAWL src/rosetta.rs);
  │                optional `rosetta check` cross-check (languages/scrawl_toolchain.py)
  │        everything else: stripped text (comments/strings removed) + brace/`end` matching
  ├─ 3. optional tree-sitter parse (core/treesitter.py) for C#, C++, Go, Ruby, Rust, SQL, TypeScript, and JS / Java (taint)
  ├─ 4. five tiers (languages/*_analyzer.py): syntax, logic, performance, security, architecture
  ├─ 5. v1.2 post-processing (core/postprocess.py)
  │        a. tree-sitter rule ports (core/ts_rules.py): syntax errors, call-based security rules,
  │           SQL statement rules, replacing the pattern-based findings they supersede
  │        b. taint tracking: Python → core/py_taint.py; tree-sitter → core/ts_engine.py + core/ts_specs.py;
  │           otherwise core/taint_fallback.py (line-based)
  │        c. AI-mistake checks (core/ai_checks.py)
  │        d. keep the most severe copy of identical findings
  ├─ 6. finalize: normalize lines, drop duplicates, sort, apply disabled_rules and inline
  │                 `code-cleaner: ignore[...]` comments (core/suppress.py)
  └─ 7. metrics + quality score + security grade (core/base.py)
        │
        └─ AnalysisResult → output.py (text / JSON / SARIF) or fixloop.py
```

Every tier and stage runs inside a guard: an exception in one rule becomes an INFO
`internal-error` finding instead of aborting the whole analysis.

## Modules

| Module | Role |
|---|---|
| `code_cleaner/__init__.py` | Public API: `CodeCleaner`, `Language`, `Issue`, `AnalysisResult`, `ATTRIBUTION`, ... |
| `code_cleaner/code_cleaner.py` | `CodeCleaner` facade, analyzer registry, `detect_language()` |
| `code_cleaner/cli.py` | `code-cleaner analyze | fix | version`, file walking, CI exit codes |
| `code_cleaner/output.py` | JSON, SARIF 2.1.0, text; SARIF structure validator |
| `code_cleaner/fixloop.py` | Feedback, prompt builder, providers, `run_fix_loop` |
| `core/base.py` | `Issue`, `AnalysisResult`, `AnalyzerConfig`, rule-id derivation, scoring, the `analyze()` template |
| `core/textutils.py`, `core/cfamily.py` | Comment/string stripping, brace matching, shared C-family rules |
| `core/treesitter.py` | Optional tree-sitter loader (one grammar wheel per language) |
| `core/ts_engine.py` | AST function spans, complexity, the generic per-function taint engine |
| `core/ts_specs.py` | Per-language sources, sinks, sanitizers and rule ports for the engine |
| `core/ts_rules.py` | Syntax / security / SQL refinement on the AST |
| `core/py_taint.py` | Python taint tracking on `ast` |
| `core/taint_fallback.py` | Line-based taint tracking when tree-sitter is missing |
| `core/ai_checks.py` | AI-mistake checks |
| `core/postprocess.py` | Runs the v1.2 stages after the five tiers |
| `languages/` | One parser and one analyzer per language (20 modules) |

## Two paths per language

When a real parser is available, rules run on syntax-tree nodes. Otherwise the pattern-based analyzers
from v1.1 run. Both paths are tested (the unit tests run with and without the optional dependencies,
and with `CODE_CLEANER_NO_TREESITTER=1`). The tree-sitter path is more precise: a declaration such as
`int system(const char*);` or a hash key `{eval: 1}` is not flagged, and calls split across lines are found.
For files with more than 20% error nodes, function spans fall back to the heuristic.

Line-oriented rules such as naming, magic numbers and documentation stay pattern-based on both paths.

## Findings

An `Issue` has `severity` (CRITICAL, HIGH, MEDIUM, LOW, INFO), `category` (syntax, logic, performance,
security, architecture), `line`, `column`, `message`, `suggestion`, `cwe_id`, `code`, `rule_id` and,
for taint findings, `trace`. `effective_rule_id` is `rule_id` when set; for the older rules it derives a
stable `<category>/<slug>` from the message (see `derive_rule_id` in `core/base.py`). All ids are listed in
[rules.md](rules.md).

## Design rules

- The core has no third-party dependencies; every parser is optional and has a fallback.
- Analysis time must stay linear in file size (the stress suite and `test_v12.py` check edge inputs).
- Pattern-only matches stay below CRITICAL unless they are anchored to a dangerous call.
- Opinion/style rules are off by default and always INFO.
