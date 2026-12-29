# CHANGELOG

**ML Innovations - M. L. McKnight**  

Finding numbers (C1-C6, I1-I14, M1-M12) refer to the v1.0 review, [`docs/history/v1.0-review-findings.md`](docs/history/v1.0-review-findings.md).

---

## v2.0.2: SARIF rule help and PyPI page links (December 29, 2026)

Michael L. McKnight (ML) / ML Innovations Research Lab; co-author Korg (AI assistant, Grok Bot).

- Every rule in SARIF output now has `help.text` with plain-language fix guidance. `analyze` uses the finding's own suggestion when it has one (the first suggestion, if the first occurrence had none), otherwise guidance for that rule or the rule's short description. `hunt` uses a help text for each of its rules, the same in the Python and Rust editions.
- The README shown on the PyPI project page links to the documentation, examples and license on GitHub, and shows the demo GIF from GitHub, so those links and the image work on pypi.org. The README in the GitHub repository keeps its relative links.

## v2.0.1: fixes from the release review (December 28, 2026)

Michael L. McKnight (ML) / ML Innovations Research Lab; co-author Korg (AI assistant, Grok Bot).

- `hunt` on a file it does not analyse (.js, .ts, .go, .html and others) no longer crashes in Python; both editions skip the file with a note on stderr and exit 0 when there are no findings.
- `analyze` and `hunt` exit 2 with "no such file or directory" whenever any given path does not exist, whether the other given paths are clean or contain findings. The valid paths are still scanned and reported. This applies to Python (`analyze` and `hunt`) and Rust (`hunt`).
- The five SCRAWL decision programs ship inside the Python package (`code_cleaner/scrawl/`), so `hunt --scrawl-gate` works from a pip install.
- `hunt` follows untrusted input one call deep: a call that passes tainted data into a same-file function parameter that reaches a SQL, command, path, eval, deserialization or SSRF sink is a Proven Bug, reported at the call site (for example `examples/before_after/messy.py` lines 30 and 31). Python and Rust agree.
- `hunt` analyses `.sql` files and reports SQL string concatenation (a string literal joined to a variable or column with `+`, `||` or `CONCAT`) as a new rule, `SQL-STRING-CONCAT` (high, CWE-89).
- SARIF from `analyze` names the tool "Code Cleaner", the same as `hunt`.
- `fix` reports a clean message when the LLM endpoint rejects the request (for example HTTP 401 with no API key) instead of the raw JSON body.
- The source distribution includes `rust/`, `scrawl/`, `docs/`, `examples/` and `benchmarks/`, so the README's links and Rust/SCRAWL steps work from the unpacked sdist.
- Contact details removed from source headers, tests, docs and examples; the README keeps the single contact line.
- The package summary now begins with "Code Cleaner".

## v2.0.0: bug hunting with proof (December 12, 2026)

**Code Cleaner v2.0 is built to actively hunt bugs in addition to reviewing and cleaning code.** It is free,
open source (Apache-2.0) and offline-first, for every company and individual.
Michael L. McKnight (ML) / ML Innovations Research Lab; co-author Korg (AI assistant, Grok Bot).

- **Three Rust parser fixes** (found scanning CadenceGate): a word ending in `r` no longer opens a false raw string and `'"'` char literals no longer unbalance brackets (no false "unbalanced braces"); Rust 2021 inline format args (`println!("{x}")`) count as uses; `#[test]` functions, trait methods and `#[cfg(test)]` modules are not dead code.
- **New `code-cleaner hunt` command** for Python, Rust and SCRAWL:
  - Python CFG + taint;
  - Rust token-flow taint, with string-, char-, lifetime- and raw-string-aware bracket balance (no false "unbalanced braces");
  - exhaustive SCRAWL rule-graph execution;
  - 32 rules with CWE ids (`code-cleaner rules`).
- **Prove-or-Drop:** findings are either Proven Bugs (a complete source→sink path, an exhaustive witness or a reproduction) or
  Static Warnings. AI-originated claims that cannot be reproduced are dropped.
- **Risk triage** with context slices. Options: `--changed-only` (git diff), inline suppressions, `--exclude` and `--fail-on`.
- **Verification** (`--verify`): rosetta replay and lossless round trip, cargo test, clippy, Miri and fuzz when installed, and
  `--reproducer` files.
- **Opt-in AI review** (`--ai-review`) against any OpenAI-compatible endpoint. A proposal is kept only if the engine confirms it.
- **Output:** text, JSON, SARIF 2.1.0 (with codeFlows) and `scrawl-audit` (runnable ROSETTA frames).
- **Standalone Rust implementation** in `rust/` (`code-cleaner-rs`). It has zero crate dependencies, 0 compiler and clippy
  warnings, and 55 cargo tests. Its output is identical to Python's (verified by `tests/test_parity_v2.py`), and it runs 9-34× faster.
- **SCRAWL decision programs** in `scrawl/`: verify_gate, bug_hunt_engine, ai_review_policy, triage_slicer and sarif_audit,
  checked on rosetta 1.4.0 by `tests/test_scrawl_v2.py` and `rust/tests/scrawl_tables.rs`.
- **Benchmarks:** `benchmarks/run_benchmarks.py` and `benchmarks/results.json`. On the corpus: precision 1.000, recall 0.937, F1 0.967,
  0 of 42 safe look-alikes flagged. The corpus was written with the engine, so treat these as a regression baseline.
- **Known limitations:**
  - the Rust AI client is http-only;
  - Rust taint is path-insensitive (4 known false positives in our own `rust/src`);
  - taint returned from helper functions and calls through aliased imports are missed.
- v1.x `analyze`/`fix` behaviour is unchanged.
- Docs: [docs/V2_ARCHITECTURE.md](docs/V2_ARCHITECTURE.md).

## Unreleased (v1.x line)

- **TypeScript support** (`.ts`, `.tsx`, `.mts`, `.cts`; #4). TypeScript runs every JavaScript rule plus
  `typescript-ts-ignore` (`@ts-ignore` / `@ts-nocheck`, LOW) and the style rule `typescript-explicit-any`.
  With the `[treesitter]` extra (now including `tree-sitter-typescript`; the `tsx` grammar is used for
  `.tsx`) it gets exact syntax errors, AST functions and complexity, unreachable-code checks and the
  JavaScript taint sources and sinks on the tree-sitter engine; without it, a TypeScript-aware regex
  fallback and the line-based taint fallback. `ai-hallucinated-import` (JavaScript and TypeScript) now
  treats tsconfig/jsconfig `paths` aliases and `baseUrl` folders as project modules.
- Fix: `ai-unused-function` no longer reports exported JavaScript/TypeScript functions, class methods or
  constructors (they are used from outside the file).
- **Inline suppression comments** (#2). `# code-cleaner: ignore[rule-id]` at the end of a line drops that
  rule's finding on that line; `ignore[rule-a, rule-b]` takes several ids (with `*` wildcards) and a bare
  `ignore` drops every finding on the line. Each language uses its own comment marker (`#`, `//`, `/* */`,
  `--`, `<!-- -->`). The number of dropped findings is reported as `metrics['suppressed']`;
  `--no-inline-suppressions` / `inline_suppressions: False` (or `inline-suppressions = false` in
  `[tool.code-cleaner]`) turns the comments off.
- **Docs:** 30-second terminal demo of inter-procedural Python taint (an agent's HTTP tool call
  through a helper into `subprocess` and SQL), a clean re-scan, and a SCRAWL consensus frame vs
  the equivalent JSON. GIF and MP4 in `docs/assets/demo/`; VHS tape and sources in `examples/demo/`.
- **Project defaults from `[tool.code-cleaner]` in `pyproject.toml`** (#3): `exclude`, `disable-rule`,
  `enable-rule`, `known-modules`, `fail-on`, `min-score`, `style-rules`, `taint`, `ai-checks` and
  `tree-sitter`, for `analyze` and `fix`. Command-line flags win (scalars replace, `--exclude` /
  `--disable-rule` / `--known-module` add to the file's lists). Read with `tomllib` on Python 3.11+; on 3.10
  with `tomli` from the new optional `[toml]` extra, otherwise skipped with a note. New flags `--no-config`
  and `--known-module NAME`.
- **Taint tracking for Java** (#6): servlet request data (`getParameter*`, `getHeader`, `getCookies`, ...) and
  Spring / JAX-RS handler parameters (`@RequestParam`, `@PathVariable`, `@RequestBody`, `@QueryParam`, ...)
  are followed to JDBC / `JdbcTemplate` SQL, `Runtime.exec` / `ProcessBuilder`, `ScriptEngine.eval`,
  `ObjectInputStream`, file paths, the servlet response writer, `sendRedirect`, `new URL` / `RestTemplate` and
  `Class.forName`, with a source-to-sink trace. Uses the tree-sitter engine with the new `tree-sitter-java`
  grammar in `[treesitter]`, or the line-based fallback. Parameterized queries (`?` placeholders) and numeric
  parsing (`Integer.parseInt`) count as sanitizers. The line-based fallback also picks up every handler
  parameter on a line and, for Java, ignores names inside string literals.
- **Python taint tracking now follows calls one level deep within a file** (#1, #8; thanks @Rahul-pamula).
  A helper that builds and runs a SQL query or shell command from a parameter is summarized once, and a call
  that passes untrusted data into it is reported with a source, call-site and sink trace. Deeper call chains,
  cross-file calls and the other languages remain intra-procedural (see `docs/taint-tracking.md`).
- Docs: `SECURITY.md` now lists 1.4.x as the supported line; the README before/after output is labelled as
  current `main` (the two cross-function taint findings from #8 are not in 1.4.0), and the roadmap names the
  remaining taint gap (deeper call chains, cross-file flows).
- Packaging: removed the dead `python_version < '3.10'` pins and `python_version >= '3.10'` markers from the
  `[treesitter]` extra (Python 3.10+ is already required) and the leftover Python 3.9 notes (#5, #7; thanks @Rahul-pamula).

## v1.4.0 (December 4, 2026)

SCRAWL users can now write, check, compile and run SCRAWL with Code Cleaner. The core still has no
third-party dependencies.

- **Built-in ROSETTA v1.4 compiler.** `code_cleaner/languages/scrawl_rosetta.py` is a pure-Python port
  of the SCRAWL v1.4.0 compiler (`src/rosetta.rs`): the same 93 statement forms, the raw
  `MNEMONIC(operands)` form, macros, the named `consensus.vote` and `lex.call` forms, labels, and the
  SYNAPSE frame encoder with CRC-32C. It produces the same bytes and the same error messages as the
  Rust compiler; a differential test checks this against the real `rosetta` binary in CI.
- **The SCRAWL analyzer follows SCRAWL v1.4** instead of ROSETTA v1.1 and the v1.2 VM
  (`docs/languages/scrawl/DECISIONS.md`, decision 9). When v1.1 and the VM disagree on operand order,
  the VM wins, and legacy v1.1 forms are flagged (`scrawl-vote-operand-order`, `scrawl-legacy-form`).
  `X_LOOP` (`loop R1: goto top`), `S_WATCH` and the raw form compile; `X_BRANCH` else targets are
  honored. Every line the compiler rejects is reported with the compiler's own message.
  - New rules: `scrawl-label-undefined`, `scrawl-label-duplicate`, `scrawl-label-name`,
    `scrawl-label-unused`, `scrawl-legacy-form`, `scrawl-compile-error`, and the style rules
    `scrawl-numeric-target` and `scrawl-raw-form`. `scrawl-unreachable` now follows jumps, so it also
    finds code that every branch skips, not only code after `halt`.
  - Removed rules, which no longer apply: `scrawl-comment-spacing` (any `#` starts a comment),
    `scrawl-macro-truncated` (macros expand in full), `scrawl-branch-else` (the VM honors else),
    `scrawl-call-args` (call arguments compile), `scrawl-agent-list-item` and `scrawl-register-range`
    (now compile errors: `scrawl-bad-operand`, `scrawl-register-bounds`).
  - New metrics: `scrawl_instructions`, `scrawl_frame_bytes`, `scrawl_labels`, `scrawl_compiles`,
    `scrawl_compiler`.
- **Optional `rosetta` integration** (`code_cleaner/languages/scrawl_toolchain.py`). If SCRAWL's
  `rosetta` tool 1.4.0 or later is on `PATH`, `analyze` also runs
  `rosetta check` on each SCRAWL file and reports any line it rejects (`scrawl-compile-error`). If it
  is not installed, the analysis is unchanged, nothing is scored, and the CLI prints one note.
  `--no-scrawl-compiler` / `scrawl_compiler: off` turns it off.
- **`code-cleaner scrawl` commands:** `check FILE...` (exit 1 on a compile error), `compile FILE
  [-o OUT]` (SYNAPSE bytes as hex, or a binary file), `run FILE` (runs on the SCRAWL VM through
  `rosetta run`; exit 2 with install instructions if `rosetta` is missing) and `toolchain`.
  `code-cleaner version` shows the rosetta status.
- **Docs:** a new user guide, [Using SCRAWL with Code Cleaner](docs/languages/scrawl/USING_SCRAWL.md)
  (install, first program, analyze, compile, run, the Rosetta Stone, Darmok idioms); `scrawl.md`,
  the Rosetta Stone (new section: labels and the raw form), `DECISIONS.md` (decisions 8 and 9), the
  README and `docs/rules.md` updated.
- **Examples:** a starter program, `examples/scrawl/hello.scrawl`; `countdown.rosetta` (labels and a
  loop) and the canonical-vote `consensus_round.rosetta` from SCRAWL v1.4.0.
- **CI:** a new `scrawl-rosetta` job installs `rosetta` two ways (the SCRAWL v1.4.0 prebuilt release
  binary, checked against `SHA256SUMS`, and `cargo install` from the tag) and runs the differential
  test, the examples on the VM and the `scrawl` commands.
- Version 1.4.0 in `pyproject.toml`, `code_cleaner/__init__.py` and `CITATION.cff`; the install and
  GitHub Action examples pin `v1.4.0`.

Earlier, unreleased: the SCRAWL docs were updated for SCRAWL v1.3.0, which added a ROSETTA compiler to
the SCRAWL repository.

## v1.3.0 (December 4, 2026)

New language: SCRAWL. The core still has no third-party dependencies.

- **SCRAWL readable forms** (ML Innovations decision, December 4, 2026; `docs/languages/scrawl/DECISIONS.md`).
  Code Cleaner now reads two canonical text forms: the all-named vote
  `consensus.vote(proposal=1, agent=0, vote=APPROVE)` (maps to the v1.2 VM layout `(proposal, agent, vote)`;
  the ROSETTA v1.1 positional form is legacy and flagged) and the Darmok line `lex.call("Heartbeat at Cafe")`
  / `lex.call(id=1)` (maps to `LEX_CALL`; ids 1-3 accepted, id 4 and unknown phrases flagged). The ROSETTA
  compiler in the SCRAWL repository does not read these forms yet. New rules: `scrawl-vote-fields`,
  `scrawl-vote-evidence-dropped`, `scrawl-idiom-unknown`, `scrawl-idiom-host-level`, `scrawl-idiom-param`,
  `scrawl-idiom-form`, `scrawl-idiom-spelling`. `.scrawl` is now recognised as SCRAWL (same language as
  `.rosetta`). The Rosetta Stone gains a "How to read this" section, the canonical vote and `lex.call` forms
  with byte strings, and a corrected "The Round at Two" table. New examples: `examples/scrawl/readable_round.scrawl`
  and `examples/scrawl/darmok.scrawl`.

- **New language: SCRAWL** (Structured Compressed Runtime for Agent-to-Agent Workload Language), ML Innovations
  Research Lab's binary instruction set for agent-to-agent communication, created to combat latency. Code Cleaner
  reads its ROSETTA text form (`.rosetta`, `--language scrawl`) the way the ROSETTA v1.1 compiler does and checks
  it against the SCRAWL v1.2 VM: 38 `scrawl-*` rules (31 at first, 7 added with the readable forms below) across the five tiers (dropped or rejected lines, register
  banks and bounds, opcodes that trap, the `C_VOTE` operand order, branch targets, wire-byte waste, identity
  verification before consensus, Idioms 1.0 phrases or `LEX_CALL` written as ROSETTA lines). New docs: `docs/languages/scrawl.md` (the language, its purpose, measured wire
  sizes) and `docs/languages/scrawl/ROSETTA_STONE.md` (all 84 opcodes as ROSETTA text, mnemonic and SYNAPSE
  bytes, plus the Darmok form: each SCRAWL Idioms 1.0 phrase lined up with its measured `LEX_CALL` bytes and its
  expanded instructions). SCRAWL's three self-hosted ROSETTA programs are in `examples/scrawl/`. SCRAWL created by M. L.
  McKnight / ML Innovations Research Lab; Code Cleaner support by Korg (AI assistant, Grok Bot).

## v1.2.1 (November 28, 2026)

No analyzer changes: findings, rule ids and scores are the same as v1.2.0.

- **Python 3.10+ is now required** (`requires-python = ">=3.10"`).
- CI: dropped Python 3.9 (GitHub's Ubuntu 26.04 runners no longer provide it; Python 3.9 reached end of life in Oct 2025). Minimum supported version is now Python 3.10. Updated actions/checkout to v5 and actions/setup-python to v6 (Node 24).
- Contact email corrected.
- Repository links: replaced the `YOUR-GITHUB-USER` placeholders with `ZodiacDog/Code-Cleaner` in the
  README, `pyproject.toml` project URLs, CONTRIBUTING and the integration docs; examples now pin `v1.2.1`.
- README: a before/after demo (`examples/before_after/`, real output) with a terminal recording
  (`docs/assets/demo.gif`), install from GitHub, roadmap and contributing sections.
- Added `docs/test-results.md` (it was linked but missing).
- Community: SECURITY.md now asks for reports by email; a "False positive or missed finding" issue form;
  links to Discussions; a social preview image (`.github/social-preview.png`).
- Packaging: more PyPI keywords, a `Repository` URL, and `.github/workflows/publish.yml` (PyPI trusted
  publishing on release, inactive until set up; see the comments in the file).

## v1.2.0: open-source repository release (November 2026)

Same analyzer as the v1.2.0 feature release below, packaged as a public GitHub repository.

- **License:** Apache License 2.0, Copyright Michael L. McKnight / ML Innovations Research Lab, with a
  `NOTICE` file that redistributions must keep. Replaces the earlier proprietary ("all rights reserved") notice.
- **Authorship:** Michael L. McKnight stays the primary author. Korg (AI assistant, Grok Bot) is credited as
  co-author (code review, bug fixes, v1.1/v1.2 engineering) in `pyproject.toml`, `AUTHORS.md`,
  `CITATION.cff`, the README and the source file headers.
- `code-cleaner version` prints the attribution and license lines; `code_cleaner.ATTRIBUTION` holds the same text.
- **Repository layout:** flat `code_cleaner/` package, `tests/`, `examples/`, `docs/`, `scripts/`;
  v1.0 progress logs moved to `docs/history/`.
- **New docs:** architecture, rules reference (generated from the code by `scripts/gen_rules_doc.py`),
  scoring, fix loop and LLM providers, taint tracking, adding a language, CI integrations, test results.
- **GitHub integration:** CI workflow (Python 3.9-3.13, bare and `[all]` installs), a SARIF code-scanning
  example workflow, a reusable composite action (`action.yml`), `.pre-commit-hooks.yaml`, issue and PR templates.
- **Fix (found by the Python 3.9 test run):** on Python 3.9 only tree-sitter 0.23 (grammar ABI 14) is
  available, and the newest Rust/SQL grammars (ABI 15) and the Python 3.9 C# wheel could not be loaded:
  with `pip install ".[all]"`, 171 of 182 unit tests errored, `test_all_languages.py` passed 8/10 and the
  stress suite 216/240. An unusable grammar is now skipped (pattern-based fallback) and
  listed by `code-cleaner version`; the `[treesitter]` extra pins compatible grammar versions on
  Python 3.9 (`tree-sitter-c-sharp<=0.23.1`, `tree-sitter-rust<=0.23.2`, `tree-sitter-sql<0.3.8`).
  New test: `TestTreeSitterIncompatibleGrammar`.
- **Fix (found by self-analysis on Python 3.9):** `ai-hallucinated-attribute` no longer reports attributes
  behind a feature check (`hasattr(mod, 'x')`, `getattr(mod, 'x', default)`) or imports/attributes inside a
  `try` that catches `ImportError`/`AttributeError` (for example `ast.match_case`, which only exists on 3.10+).
- **Fix:** `--exclude 'tests/*'` now matches `./tests/x.py` and nested paths, not only exact relative paths.
- **Change:** derived rule IDs (for older rules without an explicit `rule_id`) drop runtime details such as
  quoted names, numbers and parser messages, so the same rule always gets the same ID. A few derived IDs
  differ from the first v1.2.0 build; explicit IDs are unchanged. All IDs are listed in `docs/rules.md`.
- **New tests:** `tests/test_repo.py` checks that `docs/rules.md` is current, that the metadata and
  attribution are consistent, and that contact details are not copied into new files.

---

## v1.2.0 (feature release, November 2026)

All numbers below come from real runs on Python 3.13.5. See [`docs/test-results.md`](docs/test-results.md).

### 1. tree-sitter (optional) for C#, C++, Go, Ruby, Rust, SQL
- New `core/treesitter.py` loads the per-language grammar wheels (`tree-sitter-c-sharp`,
  `-cpp`, `-go`, `-ruby`, `-rust`, `-sql`, plus `-javascript` for JS taint). It caches one parser per
  thread, walks iteratively (no recursion limits) and maps byte offsets to characters.
  It is used automatically when installed. Turn it off with `tree_sitter=False`,
  `--no-tree-sitter` or `CODE_CLEANER_NO_TREESITTER=1`.
- Ported to the AST (`core/ts_rules.py`, `core/ts_specs.py`, `core/ts_engine.py`):
  - call-based security rules, with the v1.1 messages and severities kept;
  - the syntax check (`ts-syntax-error` HIGH replaces the brace/`end` heuristic only when the
    heuristic fired; otherwise at most one `ts-parse-warning` LOW);
  - function spans and cyclomatic complexity (the regex result is kept for badly broken files);
  - SQL statement rules (DELETE/UPDATE without their own WHERE, `= NULL`, comma joins, `SELECT *`).
- False positives removed on this path: `int system(const char*);` declarations, `{eval: 1}`
  hash keys and similar. False negatives fixed: calls split across lines, SQL built in a
  variable and executed later (Go, C#, Rust), UPDATE whose only WHERE is in a subquery, and
  DELETE with a table alias.
- Without tree-sitter the v1.1 analyzers run unchanged. Both paths are tested.

### 2. Taint / data-flow tracking
- Python (`core/py_taint.py`, stdlib `ast`):
  - sources: request data, handler parameters, stdin, sockets, env, argv, files;
  - flow through assignments, f-strings, concatenation, containers and closures;
  - sanitizers (numeric casts, `shlex.quote`, escaping, parameterized queries);
  - sinks for shell, eval/exec, SQL, pickle/yaml/marshal, templates, files, SSRF, redirects and
    `getattr`. Argument lists without a shell are only flagged when the program itself is tainted.
- JavaScript and C#, C++, Go, Ruby, Rust: an AST engine with per-function scopes, out-arguments
  (`fgets`, `scanf`, `read_line`, `cin >>`), and handler parameters (Express callbacks, `*http.Request`,
  `[Http*]` actions, Rails `params`). Without tree-sitter, a line-based fallback
  (`core/taint_fallback.py`) is used and its traces say so.
- Severity: remote → CRITICAL/HIGH by sink class. Local sources are one level lower. SSRF, XSS,
  redirect and path sinks ignore local sources. Literal-only calls keep their lower v1.1 rating.
  A taint finding merges into the existing finding on the same line and CWE (upgrade, message
  suffix, `taint-*` rule id, `trace`).

### 3. AI fix loop
- `code_cleaner/fixloop.py`:
  - `feedback()` returns JSON with rule_id, severity, line, message, suggested_fix, cwe and code;
  - `build_prompt()` is the prompt template; `extract_code()` takes the code out of the reply;
  - `LLMProvider` is the interface, with `OpenAICompatibleProvider` (stdlib urllib, key read from
    an environment variable at call time, base URL and model configurable) and `MockProvider`
    (deterministic, offline);
  - `run_fix_loop()` stops on threshold, max iterations, no change or a provider error, returns the
    best version, and reports `score_history`.
- CLI: `code-cleaner fix FILE --provider openai|mock ...` with `--report` (JSON) and `-o` / `--in-place`.

### 4. AI-mistake checks (`core/ai_checks.py`)
- `ai-hallucinated-import` (checks the stdlib, installed packages, local modules and
  requirements*.txt, pyproject.toml, Pipfile, setup.py and package.json), `ai-undeclared-dependency`,
  `ai-hallucinated-attribute` (stdlib introspection, Node core exports).
- `ai-placeholder-text`, `ai-stub-function`, `ai-not-implemented`, `ai-todo-comment`.
- `ai-secret-token` (15 provider/key patterns), `ai-private-key`, `ai-high-entropy-secret`.
- `ai-unused-function`, `ai-unreachable-code`, `ai-debugger`, `ai-debug-print`.
- These don't repeat what a v1.1 rule already reports on the same line.

### 5. Packaging, CLI and output
- `pyproject.toml` with extras `[js]`, `[java]`, `[treesitter]`, `[llm]` (stdlib, so no extra
  packages) and `[all]`. `pip install -e .` and `pip install -e ".[all]"` both work.
- `code-cleaner` console script (also `python -m code_cleaner`):
  - `analyze` (recursive, `--format text|json|sarif`, `-o`, `--style-rules`, `--enable-rule`,
    `--disable-rule`, `--no-tree-sitter`, `--no-taint`, `--no-ai-checks`, `--min-score`, `--fail-on`);
  - `fix`;
  - `version`.
  - Exit codes: 0 OK, 1 gate failed, 2 usage/input error.
- `code_cleaner/output.py`:
  - JSON output;
  - SARIF 2.1.0 (rules with CWE help links and `security-severity`, relative URIs with
    `SRCROOT`, taint traces as `codeFlows`);
  - `validate_sarif_structure()`.
  - Validated against the official OASIS schema with 0 errors.

### API (backward compatible)
- Unchanged: `CodeCleaner`, `analyze`, `analyze_file`, `detect_language`, `quality_score`,
  `security_grade`/`security_score`, `Issue` fields, the `style_rules` / `enabled_rules` /
  `disabled_rules` config, and the optional esprima/javalang.
- `Issue.rule_id` stays `None` for the older rules. The new `Issue.effective_rule_id` gives every
  finding an id, and the new `Issue.trace` holds taint paths. `disabled_rules` now also accepts v1.2
  rule ids and derived ids.
- New config keys: `tree_sitter`, `taint`, `ai_checks`, `project_root`, `known_modules`.
- `__version__ = '1.2.0'`. There is a new helper, `treesitter_available()`.

### Tests
- The v1.1 suites are unchanged and pass: 104 unit tests, test_all_languages 10/10, stress 240/240,
  with and without the optional dependencies (and with tree-sitter forced off).
- New `tests/test_v12.py` (71 tests) covers:
  - the tree-sitter path vs the fallback, per language;
  - taint for Python, JS and the others;
  - every AI check;
  - rule ids;
  - JSON/SARIF;
  - the fix loop with the mock provider and a fake HTTP opener (no network);
  - the CLI's exit codes and formats.
- New `tests/benchmark.py`.

### Not done / limitations
- Taint is intra-file and intra-procedural (per function, with closures inheriting the
  enclosing scope). Flows through function calls, return values across functions, class
  fields or other files are not tracked.
- Java, HTML and SQL have no taint tracking. The line-based fallback for the other languages
  is weaker than the AST engine: one assignment per line, no multi-line calls, and C# handler
  parameters only with tree-sitter.
- `ai-unreachable-code` outside Python needs tree-sitter. Hallucinated-attribute checks cover
  only the Python stdlib and Node core modules, not third-party packages.
- v1.2 is about 1.5-3× slower than v1.1 (still linear). See [`docs/test-results.md`](docs/test-results.md).
- The OpenAI-compatible provider was tested only with a fake HTTP opener. No real LLM endpoint
  was called during development.
- Tested on Python 3.13.5 only. `requires-python >= 3.9` is based on the syntax used, but older
  interpreters were not run.

---

## v1.1.0 (correctness release)

### Summary
- **No more crashes.** v1.0 crashed on ordinary JavaScript when esprima was installed, on C#
  LINQ on the first line, on a stray `<` in HTML, and on deeply nested Python. All of these now
  work. Every analyzer tier also runs inside a safety net, so an unexpected bug becomes an
  `internal-error` note instead of an exception, and the test suite asserts there are none.
- **Far fewer false alarms.** Comments and string literals are no longer scanned as code. Rules use
  word-boundary, anchored patterns instead of substring tests. Style opinions are off by default
  and configurable.
- **Meaningful scores.** There is a size-adjusted quality score (0-100) plus a separate security
  grade (A-F).
- **Real tests.** A 104-test unittest/pytest suite with assertions. The stress suite is fixed and
  reports honestly. Both suites pass with and without the optional parsers.
- **Faster.** No quadratic or backtracking paths remain. The stress suite takes 15 s instead of
  4 min 28 s, and the 8,000-space C# line takes milliseconds instead of 12.7 s.

### Public API (backward compatible)
- Unchanged: `CodeCleaner().analyze(code, Language.X)`, `result.quality_score`, `result.issues`,
  and `issue.line / severity / message / category / suggestion / cwe_id`.
- New: `CodeCleaner(config=...)`, `result.security_grade`, `result.security_score`,
  `issue.rule_id`, `detect_language(path)`, `analyze_file(path)` with the language optional, and
  `analyze(code, "python")`, which accepts a language name.
- New exports from the `code_cleaner` package: `AnalyzerConfig`, `Issue`, `IssueSeverity`,
  `IssueCategory`, `AnalysisResult`, `detect_language`, `__version__ = "1.1.0"`.
- Non-string input now raises `TypeError` (v1.0 raised assorted errors).

### Changes by finding

| # | Finding | v1.1 change | Status |
|---|---|---|---|
| **C1** | JS crashes with esprima; complexity always 1; ES modules rejected; error line wrong | Iterative AST walk that reads esprima nodes through `vars(node)`. Names come from the id, variable declarator, method/property key, or assignment target. Complexity is per function and the file total is real. The parser tries `parseScript`, then `parseModule`, with JSX enabled. A parse error is CRITICAL only when braces are unbalanced; otherwise it is a LOW "unsupported syntax (esprima supports ES2017)" note and the fallback analysis runs. The error line comes from the exception. | Fixed. esprima itself still cannot parse ES2018+ syntax, so those files use the regex fallback. |
| **C2** | C# `slice step cannot be zero` crash | The LINQ-in-loop check uses brace-matched loop line ranges instead of slicing. | Fixed |
| **C3** | HTML depth counts every tag; `IndexError` on `<` | Rewritten on stdlib `html.parser` with a tag stack. Void elements are excluded and optional-close tags (`p`, `li`, `td`, …) are tolerated. Depth and line numbers are real. New checks: unclosed tags and stray closing tags. | Fixed |
| **C4** | Python `RecursionError`; syntax-error line `None` | `RecursionError`, `MemoryError` and `ValueError` (null bytes) are caught. The error always has a line (default 1). Unparsable files fall back to a stripped-text scan that never reports CRITICAL. | Fixed |
| **C5** | Python security is substring matching | AST-based. The rules match call nodes by dotted name (`eval`, `exec`, `os.system`, `subprocess.*(shell=True)`, `pickle.loads`, `yaml.load` without a safe Loader, …). Severity depends on whether the argument is constant or dynamic. SQL injection requires `.execute()` with a dynamically built SQL string. Secrets come from assignments, keywords and dict literals with real-looking values. | Fixed |
| **C6** | JSDoc / Javadoc never satisfied | A shared `has_doc_above()` looks above a definition, skipping blank and annotation lines, and accepts a `/** … */` block. C# accepts `///`, Rust `///` / `//!`, and Ruby `#`. JSDoc is required only for named, multi-line functions, and Javadoc for public methods. | Fixed |
| **I1** | Packaging and `/home/claude` paths | The archive ships the real folder layout with `core/__init__.py` and a new `languages/__init__.py`. Both test scripts compute `sys.path` from `Path(__file__).resolve().parents[2]`. The stress suite writes `tests/STRESS_TEST_RESULTS.txt` next to itself. A test guards against `/home/claude` creeping back in. | Fixed. No `pyproject.toml` was added (see "Not done"). |
| **I2** | Tests have no assertions | New `tests/test_code_cleaner.py` with 104 tests, seeded from the review probes. Per language: a clean sample must score ≥ 90 with grade A and no CRITICAL/HIGH, and a known-bad sample must produce specific (message, line, severity) findings. It also covers a regression test per finding, fuzz and edge inputs across all 10 languages (no crash, no internal error, lines in range), scoring and grade properties, config on/off, API compatibility, timing limits, and both optional-parser paths. `test_all_languages.py` now checks expected findings. The stress suite's verdict is honest and it exits 1 on any failure. | Fixed |
| **I3** | Score not meaningful | `quality_score = 100·exp(−P / (600·max(KLOC, 0.1)))`, computed after de-duplication, and always within 0-100. There is a separate security score and grade with caps (any CRITICAL caps it at D, any HIGH at B). See README "Scoring". | Fixed |
| **I4** | Go unused-import check dead; `:=` rule on every line | Real import parser for single-line and grouped imports, aliases, `_` and `.` imports, and `/vN` and `.vN` suffixes. Each import is checked with `\bname\.`. The `:=` rule is removed. | Fixed |
| **I5** | Go error logic inverted; struct-by-value rule; `unsafe` import | Only `v, _ :=` and `_ = f()` count as an ignored error. Bare calls to error-returning methods (`.Run()`, `.Close()`, `.Write(…)`, …) are flagged, but not after `defer`, `go` or `return`. `err :=` must be followed by a use of `err` within the next 3 lines, and `err ==` is no longer mistaken for an assignment. The struct-by-value and nil-interface rules are removed. `unsafe` is detected through the import parser. | Fixed |
| **I6** | C#/C++ functions matched twice, wrong names | One line-anchored function regex with a named group. Control keywords are excluded. Bodies are found by brace matching, so each function gets exactly one entry. | Fixed |
| **I7** | C++: precedence, `fgets`, header guard, arrays, `->`, `const` on free functions | Anchored `gets(`. The header guard is required for `.h/.hpp/.hh/.hxx` only, and is the opt-in `cpp-header-guard` rule when the type is unknown. Array-bounds, `->` null-deref, `size()`-in-loop, prefix `++`, raw memory and const-method are opt-in style rules (the const rule applies to `Class::method` only). Assignment in a condition is MEDIUM. | Fixed |
| **I8** | Java: SecureRandom, first `+`, `for` substring, SQL in identifiers, dead `Statement.execute` | `(?<!Secure)Random`. Loops are found by brace matching, and string `+=` requires a `String` declaration. Pattern.compile counts only inside real loops. SQL needs an SQL-shaped string literal that is concatenated or formatted, and is CRITICAL only at an `execute`/`query`/`prepare` sink. | Fixed |
| **I9** | SQL rules fire on almost any query | Analysis is statement by statement on comment/string-stripped text. Keyword case is token-based. Reserved words are flagged only as table names and column definitions. The cartesian check looks for a comma join with no WHERE. Concatenation is flagged only for dynamic `EXEC`/`sp_executesql`. `UPDATE x SET` and `DELETE` without WHERE are checked per statement. `SET col = NULL` is not flagged. Opinions such as UNION ALL, aliases and ORDER BY are style rules. | Fixed |
| **I10** | Python: unused-variable line, unreachable code, int `+=`, last function, prefix names, docstring by name, whole-file complexity | Assignment line numbers are recorded per variable. Unreachable code is detected recursively after return, raise, break and continue. `+=` is flagged only with string evidence. Length uses `end_lineno`, docstrings are checked per node, and complexity is computed per function. | Fixed |
| **I11** | Ruby: rescue inverted; parens; `system` without parens | A bare `rescue` is LOW and `rescue Exception` is HIGH, while specific classes are fine. Empty rescue blocks and `rescue nil` are flagged. `def x()` (empty parentheses only) is a style rule. `system "…"`, `exec`, `spawn`, backticks and `%x` are detected. Interpolation makes these CRITICAL; otherwise they are MEDIUM. | Fixed |
| **I12** | JS: `!==`, `Function(`, setTimeout, one-line catch, fallback complexity | `(?<![=!])==(?!=)`, with `== null` exempt. Only `new Function(` / `Function(` count. Timers are flagged only with a string argument. Empty catch uses brace matching. Complexity counts word-bounded keywords on stripped code. | Fixed |
| **I13** | Rust `let mut` captured `mut`; substring use; O(n²) | `let (mut)? name` with an identifier→offsets index (linear) and exact-token usage. A conservative "doesn't need mut" check. Char literals and raw strings are blanked before stripping. `unwrap()` is ignored inside `#[cfg(test)]` and `#[test]`. | Fixed |
| **I14** | O(n²) paths and ReDoS | Python is linear (end_lineno and per-node docstrings). The C-family function regex is line-anchored, and multi-line `^\s*` patterns became `^[ \t]*`. Per-line `split()` calls were hoisted. Measured: 8,000-line Python 0.26 s (4.7 s in v1.0). A 20,000-space line, an 8,000-space line and 20,000 blank lines each take ≤ 0.14 s in every language (C# with 8,000 spaces took 12.7 s in v1.0). | Fixed |
| **M1** | Substring complexity | Word-bounded decision regexes on comment/string-stripped code, computed per function. | Fixed |
| **M2** | Comments and strings scanned | `textutils.strip_code()` gives three views: stripped, strings kept, and comments kept. Positions are preserved. | Fixed |
| **M3** | HTML `onload` in text | Event handlers come from parsed attributes, so text is never matched. | Fixed |
| **M4** | No extension detection; `file_path` unused | `EXTENSION_MAP` and `detect_language()`. `analyze_file(path)` detects the language. The C++ header-guard rule uses `file_path`. | Fixed |
| **M5** | Inconsistent metrics; fake avg_function_length | Every language reports `total_lines`, `code_lines`, `comment_lines`, `blank_lines`, `functions`, `classes` and `complexity`. The old keys (`methods`, `procedures`, `structs`, …) are kept as aliases. Python `avg_function_length` is a real mean. | Fixed |
| **M6** | Unsorted, duplicated issues | The shared template de-duplicates on (line, message, category) and sorts by line, then severity. | Fixed |
| **M7** | `analyze()` copy-pasted 10× | A single `LanguageAnalyzer.analyze()` template in `core/base.py`. | Fixed |
| **M8** | Yoda advice | Now the opt-in `java-yoda` style rule (INFO). | Fixed (kept as opt-in) |
| **M9** | javalang snippet: empty CRITICAL message | The message includes the exception class and position. It is LOW when braces balance (a class-less snippet), and the analysis falls back to regex mode. | Fixed |
| **M10** | Ruby `def self.x`, `!?` names, private | `def (self.)?name[!?=]?`, endless and one-line defs, real `end` matching, and `private`/`protected` sections. Only public methods need docs. | Fixed |
| **M11** | Go `unsafe` in grouped imports | Covered by the import parser (I4). | Fixed |
| **M12** | Docs don't match reality | README, FINAL_STATUS and STRESS_TEST_RESULTS were regenerated from real runs. | Fixed. PROGRESS.md, COMPLETION_LOG.md and SESSION_SUMMARY.md are left unchanged as v1.0 history; their figures describe v1.0. |

### Other changes
- New shared modules `core/textutils.py` (stripping, brace matching, doc lookup, secrets) and
  `core/cfamily.py` (C-family function finder, SQL-concat detection, secret detection, shared
  architecture checks).
- SQL-injection detection in all languages requires an SQL-*shaped* literal (`SELECT … FROM`,
  `INSERT INTO`, `UPDATE x SET`, `DELETE FROM`, `WHERE col =`, …). Text like `"Please select one" + x`
  no longer matches. A literal that contains quotes, such as `"… id = '" + id + "'"`, is now detected.
- Secret detection ignores placeholders (`changeme`, `<…>`, `${…}`, `xxx`, …) and names that are
  clearly labels, fields or URLs.
- New checks found while fixing: HTML unclosed and stray tags, `javascript:` URLs, plain-HTTP
  scripts; Go `InsecureSkipVerify`, defer in loops; Rust infinite `loop` without break; Ruby
  `Marshal.load`, `html_safe` and `raw`, dynamic `send(params…)`; C# `TypeNameHandling`,
  `ValidateInput(false)`.
- The stress suite gained per-language edge cases, 7 more large-file cases, and two deep-nesting
  cases. It uses language-appropriate concurrent samples, counts slow runs as failures, and records
  real per-suite timings.

### Not done / limitations
- **`pyproject.toml`** (suggested under I1) was not added. It has to sit *beside* `code_cleaner/`,
  which would change the requested folder layout of the archive. Usage is unchanged: put the folder
  that contains `code_cleaner/` on `PYTHONPATH`.
- **esprima supports only ES2017.** Newer JavaScript syntax is analyzed by the regex fallback and
  noted once at LOW severity. Replacing esprima (e.g. with a maintained parser) was out of scope,
  since the parsers stay optional.
- **C#, C++, Go, Ruby, Rust and SQL are still heuristic.** They use stripped text, brace or `end`
  matching and anchored regexes, not real parsers. Heavy macros or templates (C++), heredocs and
  `%w[]`-style literals (Ruby), and multi-line expressions can still cause misses or a rare false
  positive. The severity policy keeps text-only matches below CRITICAL unless they are anchored to
  a dangerous call.
- Contact details in file headers were left exactly as they were, per ML's instruction.
