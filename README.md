# Code Cleaner

Website: [ML Innovations Research Lab](https://mlinnovationsllc.com) | [This project on the lab website](https://mlinnovationsllc.com/tools/code-cleaner/)

**ML Innovations - M. L. McKnight**  
ml.innovations.research.lab@gmail.com  
v1.0 January 16, 2026 · v1.1 fix release · v1.2 November 2026 · v2.0 December 2026

[![CI](https://github.com/ZodiacDog/Code-Cleaner/actions/workflows/ci.yml/badge.svg)](https://github.com/ZodiacDog/Code-Cleaner/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ZodiacDog/Code-Cleaner?sort=semver)](https://github.com/ZodiacDog/Code-Cleaner/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10--3.13-blue.svg)
![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF_2.1.0-green.svg)
![Core dependencies: 0](https://img.shields.io/badge/core_dependencies-0-brightgreen.svg)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

### Catch the bugs AI-written code leaves behind, in 12 languages, with one command.

Hallucinated imports, hardcoded API keys, `eval()` on user input, shell commands built from strings,
bare `except:` blocks, leftover debug prints. Code Cleaner finds them in Python, JavaScript, TypeScript,
Java, C#, C++, SQL, Go, Ruby, Rust, HTML and SCRAWL, gives every file a quality score and a security grade, writes SARIF
for GitHub code scanning, and can fail your CI build before the bad code ships. The core is pure Python
standard library: no third-party dependencies, no account, no server, works offline.

> Code Cleaner was developed and created by ML Innovations Research Lab with the intention of eliminating the woes associated with garbage code.

![Code Cleaner flags a hardcoded API key and traces an LLM agent's HTTP tool call through helper functions into subprocess and SQL, then a clean re-scan, then compiles a SCRAWL consensus message to 72 bytes versus 471 bytes of JSON](docs/assets/demo/demo.gif)

A real, reproducible ~30-second terminal recording ([MP4](docs/assets/demo/demo.mp4); sources and VHS tape in [`examples/demo/`](examples/demo/)).

## What's New in v2.0: Code Cleaner now hunts bugs

**Code Cleaner v2.0 is built to actively hunt bugs in addition to reviewing and cleaning code.** Until now it told you
when code looked messy or risky. Now it can also show you *where a real bug is and how an attacker would reach it*, and it
only calls something a bug when it can prove it. It is free, open source (Apache-2.0) and offline-first, for every company and
individual. One command runs it: `code-cleaner hunt`.

| New in v2.0 | What it does, in plain English |
|---|---|
| **Bug hunting** (CFG + taint tracking) | Follows untrusted input (a web form, a command-line argument, an environment variable, a network read) through your code to the dangerous places it can end up (a shell command, a database query, a file path, a panic). Python gets a full control-flow graph; Rust gets token-level data flow; SCRAWL programs are executed exhaustively on every input combination. |
| **Proven Bugs vs. Static Warnings** | A **Proven Bug** has a complete source-to-sink path, an exhaustive witness, or a reproduction that actually ran. Everything else is a **Static Warning**. You can block merges on proven bugs only, so the tool does not cry wolf (`--fail-on proven`, `warning` or `none`). |
| **Risk triage and context slices** | Ranks every function by risk (proven bugs, warnings, complexity, exposure to input, unsafe code, dangerous calls) and cuts out a small slice of code around the worst ones, so you or a reviewer start where it matters. |
| **Dynamic verification** (`--verify`) | Turns suspicion into evidence: replays SCRAWL findings on the rosetta VM, runs `cargo test`, `clippy` (and Miri/fuzzing when installed) on Rust crates, and runs your own reproducer file (`--reproducer`). A confirmed reproducer upgrades a finding to Proven. |
| **Opt-in, proof-gated AI review** (`--ai-review`) | Off by default; nothing leaves your machine unless you ask. If you point it at a model (local Ollama/llama.cpp or any OpenAI-compatible API), the model may only *propose* bugs, and a proposal is kept only if Code Cleaner's own engine confirms it. Unprovable claims are dropped, so hallucinated findings never reach your report. |
| **SARIF 2.1.0 and `--changed-only`** | Findings (with their full source-to-sink path) show up directly in GitHub code scanning and pull-request annotations. `--changed-only --base main` reports only the lines a pull request changed, so old issues do not block new work. `--format scrawl-audit` writes runnable SCRAWL audit frames. |
| **Standalone Rust CLI** (`rust/`) | The whole program again as one fast Rust binary, `code-cleaner-rs`, with zero crate dependencies. Output is identical to Python's (enforced by parity tests) and it runs about 9 to 34 times faster. |
| **Complete SCRAWL v1.4.0 implementation** (`scrawl/`) | Five SCRAWL programs (verdict gate, hunt engine, AI-review policy, triage slicer, SARIF audit) that run on the rosetta 1.4.0 VM, so the decision logic can itself be audited and executed in SCRAWL. |
| **Three Rust parser fixes** | (1) A word that merely ends in `r` (such as `"stutter"` or `"x-forwarded-for"`) can no longer be mistaken for the start of a raw string, and a `'"'` character literal no longer unbalances the bracket counter, so there are no more false "unbalanced braces" errors. (2) Rust 2021 inline format arguments (`println!("{x}")`) now count as uses, so those variables are not reported as unused. (3) `#[test]` functions, trait methods and `#[cfg(test)]` modules are no longer reported as dead code. Found by scanning [CadenceGate](https://github.com/ZodiacDog/CadenceGate). |

The same hunter ships three times: in **Python**, as the standalone **Rust** binary, and as **SCRAWL** decision programs. Parity
tests require the Python and Rust outputs to be identical. The v1.x `analyze` and `fix` commands are unchanged. Full details:
[CHANGELOG](CHANGELOG.md) and [docs/V2_ARCHITECTURE.md](docs/V2_ARCHITECTURE.md).

### Install and run

```bash
# Python (3.10+, standard library only)
pip install code-cleaner-ml
code-cleaner hunt src/                          # text report; exit 1 if a Proven Bug exists
code-cleaner hunt . --format sarif -o cc.sarif  # SARIF 2.1.0 for code scanning
code-cleaner hunt . --changed-only --base main  # only lines changed vs main

# Rust (standalone binary, no dependencies)
cd rust && cargo build --release
./target/release/code-cleaner-rs hunt ../src --format json
./target/release/code-cleaner-rs --help

# SCRAWL (needs rosetta 1.4.0 on PATH)
rosetta run scrawl/verify_gate.scrawl           # yielded: [1]
code-cleaner hunt . --scrawl-gate               # Proven/Warning/Dropped decided by the SCRAWL program
code-cleaner hunt . --verify                    # replay SCRAWL findings on the VM, run cargo test/clippy, ...
```

Opt-in AI review: `--ai-review` with `CODE_CLEANER_AI_BASE_URL`, `CODE_CLEANER_AI_MODEL` and `CODE_CLEANER_AI_API_KEY`
(any OpenAI-compatible endpoint). The Rust client accepts only `http://`, so use a local model or a TLS proxy.

### Measured results (`benchmarks/run_benchmarks.py --repeat 5`, raw data in [benchmarks/results.json](benchmarks/results.json))

On the v2.0 corpus (`benchmarks/corpus/`: 63 marked bugs and 42 marked safe look-alikes in Python, Rust and SCRAWL),
Python and Rust report identical findings:

| Scope | Precision | Recall | F1 | Safe look-alikes flagged |
|---|---|---|---|---|
| All findings | 1.000 | 0.937 (59/63) | 0.967 | 0 / 42 |
| Proven Bugs only | 1.000 | 0.381 (24/63) | 0.552 | 0 / 42 |
| Python files | 1.000 | 0.925 (37/40) | 0.961 | 0 / 32 |
| Rust files | 1.000 | 0.929 (13/14) | 0.963 | 0 / 10 |
| SCRAWL files | 1.000 | 1.000 (9/9) | 1.000 | — |

The 4 misses: taint returned from a helper function into SQL, `os.system` called through an aliased import
(`import os as o`), `os.environ.get(...).rstrip()` (possible None), and a Rust `Command` whose input comes from an env var
through a struct returned by a helper. The corpus was written together with the engine, so read these numbers as a
regression baseline, not an independent benchmark.

Median wall-clock time per run, including process start:

| Target | Python | Rust | Speed-up |
|---|---|---|---|
| benchmarks/corpus | 121.1 ms | 5.8 ms | ×20.8 |
| [CadenceGate](https://github.com/ZodiacDog/CadenceGate) | 436.9 ms | 35.9 ms | ×12.2 |
| code_cleaner/ (self) | 1830.7 ms | 197.4 ms | ×9.3 |
| rust/src/ (self) | 394.6 ms | 32.6 ms | ×12.1 |
| scrawl/ (self) | 80.8 ms | 2.4 ms | ×33.7 |

On CadenceGate: 0 false "unbalanced braces" findings on its Rust code. It has 13 proven `RS-TAINT-PANIC` findings, all `unwrap()`
calls on network reads in its test server, and 19 warnings. Run on its own code, Code Cleaner finds 0 proven bugs in
`code_cleaner/` (171 warnings, mostly complexity) and 0 findings in `scrawl/`. In `rust/src/` it reports 4 "proven" index/path findings.
Manual review shows all 4 are false positives: indices derived from `position()`/`find()` on the same buffer, and a `$HOME` cache path.
They are left unsuppressed as a known limitation.

## Try it in 30 seconds

```bash
pip install code-cleaner-ml       # core, standard library only
code-cleaner analyze your_project/
```

Want full parsers for every language (tree-sitter, esprima, javalang)?

```bash
pip install "code-cleaner-ml[all]"
```

Code Cleaner is on [PyPI](https://pypi.org/project/code-cleaner-ml/) as `code-cleaner-ml`, because
the name `code-cleaner` belongs to an unrelated project. The installed command is still `code-cleaner`.
You can also use the free [Code Cleaner skill on Agensi](https://agensi.io/skills/code-cleaner) with your AI agent.

## Before and after

[`examples/before_after/messy.py`](examples/before_after/messy.py) is a short file with the kind of
mistakes that show up in rushed or AI-generated code. This is the real, unedited output
(current `main`, after Code Cleaner 1.4.0, Python 3.13):

```
$ code-cleaner analyze examples/before_after/messy.py --fail-on high
examples/before_after/messy.py [python] quality 14.2/100, security F (0), 13 issue(s)
      4  HIGH     ai-hallucinated-import             Import 'requests_helper_utils' is not in the standard library, not installed, not a local module and not declared in the project's dependencies (possible hallucinated package)
      6  HIGH     security/hardcoded-api-key         Hardcoded API key
      9  LOW      architecture/function-missing-docstring Function 'get_user' missing docstring
     14  LOW      architecture/function-missing-docstring Function 'backup' missing docstring
     15  LOW      ai-todo-comment                    TODO comment left in code
     16  CRITICAL security/os-command-execution      OS command execution (os.system)
     19  LOW      architecture/function-missing-docstring Function 'calc' missing docstring
     21  CRITICAL security/dangerous-use-of-eval     Dangerous use of eval()
     22  MEDIUM   logic/bare-clause-catches-all-exceptions Bare 'except' clause catches all exceptions
     26  LOW      architecture/function-missing-docstring Function 'handler' missing docstring
     28  LOW      ai-debug-print                     Leftover debug print
     30  CRITICAL taint-sql-injection                Tainted data reaches conn.execute() in get_user() (sql injection): from input() on line 27
     31  CRITICAL taint-command-injection            Tainted data reaches os.system() in backup() (command injection): from input() on line 31
code-cleaner: gate failed: examples/before_after/messy.py: 6 finding(s) at or above high
$ echo $?
1
```

[`examples/before_after/clean.py`](examples/before_after/clean.py) is the same code with those findings
fixed by hand (environment variable instead of the key, `subprocess.run` with an argument list,
`ast.literal_eval`, specific exceptions, docstrings, a parameterized SQL query):

```
$ code-cleaner analyze examples/before_after/clean.py --fail-on high
examples/before_after/clean.py [python] quality 100.0/100, security A (100), 0 issue(s)
$ echo $?
0
```

Python taint tracking follows calls one level deep in the same file, so the string-built SQL
query in `messy.py` is reported as CRITICAL `taint-sql-injection`, and the `os.system` call as
`taint-command-injection`, each with a source → call site → sink trace (merged in [#8](https://github.com/ZodiacDog/Code-Cleaner/pull/8)
after the 1.4.0 release; Code Cleaner 1.4.0 itself does not report lines 30 and 31).
Deeper call chains and cross-file flows are still out of reach (see [Limitations](#limitations) and
[docs/taint-tracking.md](docs/taint-tracking.md)). The recording at the top of this README walks through
the same kind of trace on a small agent tool-server ([`examples/demo/`](examples/demo/)).

## Features

- **5-tier analysis** for every language: syntax, logic, performance, security, architecture.
- **Taint tracking**: follows untrusted input (request data, stdin, handler parameters, environment,
  argv, files) through assignments to dangerous sinks (shell, eval, SQL, deserialization, templates,
  file paths, HTML, outgoing URLs, redirects). Tainted flows are CRITICAL/HIGH and come with a
  source→sink trace. See [docs/taint-tracking.md](docs/taint-tracking.md).
- **AI-mistake checks**: hallucinated imports and APIs, placeholders and stubs, TODOs, hardcoded secrets
  and tokens, unused functions, unreachable code, leftover debug output.
- **tree-sitter** (optional) for C#, C++, Go, Ruby, Rust, SQL and TypeScript, with pattern-based analyzers as
  fallback; JavaScript and Java use it for taint tracking.
- **AI fix loop**: `code-cleaner fix` sends findings to any OpenAI-compatible LLM (or an offline mock),
  re-analyzes the answer and repeats until a score threshold is met. See [docs/fix-loop.md](docs/fix-loop.md).
- **Output**: text, JSON and SARIF 2.1.0 (validated against the OASIS schema). Exit codes for CI gates.
- **Integrations**: GitHub Action, pre-commit hook, code-scanning workflow. See [docs/integrations.md](docs/integrations.md).
- **Stable rule ids** for every finding; all of them are listed in [docs/rules.md](docs/rules.md).

## Why

Linters check style, and big SAST suites are heavy to set up for small projects. A lot of code is now
written or pasted from LLMs, and it fails in its own ways: imports of packages that don't exist,
`# your code here` placeholders, leaked API keys, user input passed straight to `os.system`.
Code Cleaner targets that gap. It installs with `pip`, runs offline, covers 12 languages with one
command, and gives LLMs machine-readable feedback so they can fix their own output.

## Install

Python 3.10 or newer.

```bash
# from PyPI
pip install code-cleaner-ml==2.0.2        # core, standard library only
pip install "code-cleaner-ml[all]==2.0.2"  # full parsers for every language

# straight from GitHub
pip install "git+https://github.com/ZodiacDog/Code-Cleaner@17bfea63d0c23502b770269dc44a63330bfc56d7"
pip install "code-cleaner[all] @ git+https://github.com/ZodiacDog/Code-Cleaner@17bfea63d0c23502b770269dc44a63330bfc56d7"

# or from a clone
git clone https://github.com/ZodiacDog/Code-Cleaner.git
cd Code-Cleaner
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install .                  # core only, standard library
pip install ".[all]"           # + tree-sitter grammars, esprima, javalang
pip install -e ".[all]"        # editable install for development
code-cleaner version           # shows which optional components were found
```

Extras: `[treesitter]` tree-sitter + 9 grammar packages · `[js]` esprima · `[java]` javalang ·
`[llm]` (no dependencies; the LLM client uses the standard library) · `[toml]` tomli on Python 3.10, to
read `[tool.code-cleaner]` from pyproject.toml (3.11+ needs nothing) · `[all]` everything.
`code-cleaner version` lists any installed grammar it cannot use.

Without installing: run `python -m code_cleaner ...` from the repository root.

## Quickstart

```bash
code-cleaner analyze app.py src/                     # text report; folders are walked recursively
code-cleaner analyze src/ --format json -o report.json
code-cleaner analyze src/ --format sarif -o results.sarif
code-cleaner analyze . --exclude 'tests/*' --exclude 'vendor/*'
code-cleaner fix examples/fixdemo/app.py --provider mock -o fixed.py    # offline demo of the fix loop
code-cleaner scrawl check|compile|run FILE          # SCRAWL: compile check, SYNAPSE bytes, run on the VM
```

Example (a real run on `examples/fixdemo/app.py`, a deliberately vulnerable Flask app, abbreviated):

```
$ code-cleaner analyze examples/fixdemo/app.py
```

```
examples/fixdemo/app.py [python] quality 21.2/100, security F (0), 10 issue(s)
      8  HIGH     security/hardcoded-token           Hardcoded token
     17  CRITICAL taint-sql-injection                Potential SQL injection - query built from dynamic string [tainted input: HTTP request data on line 14]
     26  CRITICAL taint-code-injection               Dangerous use of eval() [tainted input: HTTP request data on line 24]
     33  CRITICAL taint-command-injection            OS command execution (os.system) [tainted input: HTTP request data on line 32]
     41  HIGH     taint-deserialization              Unsafe YAML loading [tainted input: file contents on line 39]
     42  MEDIUM   logic/bare-clause-catches-all-exceptions Bare 'except' clause catches all exceptions
     ...  (plus 4 LOW: a debug print, a TODO, and flask/yaml not declared as dependencies)
```

### Fix loop

```
$ code-cleaner fix examples/fixdemo/app.py --provider mock --mock-fixes-per-call 2 --max-iterations 5 -o fixed.py
iteration 0: quality 21.2, security F (0), 10 issue(s), 5 blocking
iteration 1: quality 41.3, security F (40), 8 issue(s), 3 blocking
iteration 2: quality 68.2, security B (85), 6 issue(s), 1 blocking
iteration 3: quality 87.5, security A (100), 4 issue(s), 0 blocking
iteration 4: quality 93.6, security A (100), 2 issue(s), 0 blocking - PASS
stopped: passed; score history [21.2, 41.3, 68.2, 87.5, 93.6]; best iteration 4
```

The mock provider is offline and deterministic (it is what the tests use). For a real model:

```bash
export CODE_CLEANER_LLM_API_KEY=...            # or OPENAI_API_KEY; never stored anywhere
code-cleaner fix app.py --model gpt-4o-mini --max-iterations 3 --min-score 90 -o app_fixed.py --report fix.json
code-cleaner fix app.py --base-url http://localhost:11434/v1 --model qwen2.5-coder   # local Ollama
```

Any OpenAI-compatible `/chat/completions` endpoint works (OpenAI, xAI, Groq, Ollama, LM Studio, vLLM).
`fix` sends the whole file to that endpoint, so use a local model for code you may not share.
The input file is only overwritten with `--in-place`. Details: [docs/fix-loop.md](docs/fix-loop.md).

## JSON and SARIF

`--format json` writes `{"tool", "version", "files": [{"file", "language", "quality_score",
"security_grade", "security_score", "issue_counts", "metrics", "issues": [...]}], ...}`. Each issue has
`rule_id`, `severity`, `category`, `line`, `column`, `message`, `cwe`, `suggestion`, `code` and, for taint
findings, a `trace` of source→sink steps.

`--format sarif` writes SARIF 2.1.0: one run with rule metadata (`security-severity` for GitHub),
results with relative paths, and `codeFlows` for taint traces. Upload it to GitHub code scanning
(see [`.github/workflows/code-cleaner-example.yml`](.github/workflows/code-cleaner-example.yml)) or open
it in VS Code with the SARIF Viewer.

## CI gate

| Exit code | Meaning |
|---|---|
| 0 | OK (`fix`: the result passes) |
| 1 | Gate failed: a file scored below `--min-score`, or has a finding at or above `--fail-on` (`fix`: still failing after the last iteration) |
| 2 | Usage or input error (any given path is missing, bad option); `analyze` and `hunt` still scan and report the valid paths |

```bash
code-cleaner analyze src/ --fail-on high --min-score 80
```

`analyze` defaults to `--fail-on none` (report only). `fix` defaults to `--min-score 90 --fail-on high`.

GitHub Action (from this repository):

```yaml
- uses: actions/checkout@v5
- uses: ZodiacDog/Code-Cleaner@17bfea63d0c23502b770269dc44a63330bfc56d7 # 2.0.2
  with:
    paths: src
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: code-cleaner.sarif
```

pre-commit (`.pre-commit-config.yaml` in your project):

```yaml
repos:
  - repo: https://github.com/ZodiacDog/Code-Cleaner
    rev: 17bfea63d0c23502b770269dc44a63330bfc56d7 # 2.0.2
    hooks:
      - id: code-cleaner          # fails on HIGH or worse; use code-cleaner-strict for MEDIUM
```

More in [docs/integrations.md](docs/integrations.md).

## Python API

```python
from code_cleaner import CodeCleaner, Language

cleaner = CodeCleaner()

code = '''
def example():
    password = "hardcoded123"
    result = eval("1+1")
    return result
'''

result = cleaner.analyze(code, Language.PYTHON)

print(f"Quality Score:  {result.quality_score}/100")
print(f"Security Grade: {result.security_grade} ({result.security_score}/100)")
for issue in result.issues:            # sorted by line, de-duplicated
    print(f"Line {issue.line}: {issue.severity.value} - {issue.message}")

result = cleaner.analyze_file("app/models/user.rb")    # language from the extension
```

Output:

```
Quality Score:  67.0/100
Security Grade: C (70.0/100)
Line 2: low - Function 'example' missing docstring
Line 3: high - Hardcoded password
Line 3: low - Variable 'password' assigned but never used
Line 4: high - Dangerous use of eval()
```

More of the API:

```python
issue.effective_rule_id   # explicit rule_id, or a stable '<category>/<slug>' id for older rules
issue.trace               # taint findings: [{'line': 3, 'note': 'untrusted source: ...'}, ...]

from code_cleaner import output
output.to_json([result]); output.to_sarif([result], base_dir='.')

from code_cleaner.fixloop import run_fix_loop, MockProvider, OpenAICompatibleProvider
res = run_fix_loop(code, Language.PYTHON, OpenAICompatibleProvider(), max_iterations=3, min_score=90)
res.score_history, res.passed, res.final_code
```

The v1.0/v1.1 API (`CodeCleaner`, `analyze`, `analyze_file`, `detect_language`, `security_grade`,
`security_score`, `rule_id`) is unchanged. `issue.rule_id` is `None` for the older rules; use
`effective_rule_id` when you need an id for every finding.

## Configuration

```python
CodeCleaner(config={
    'tree_sitter': True,        # False = pattern-based analyzers only (env: CODE_CLEANER_NO_TREESITTER=1)
    'taint': True,              # data-flow tracking
    'ai_checks': True,          # AI-mistake checks
    'style_rules': False,       # opinion rules (Yoda conditions, ++i, UNION ALL, ...), always INFO
    'enabled_rules': [],        # run only these style rules
    'disabled_rules': ['ai-todo-comment', 'taint-ssrf'],   # any rule id from docs/rules.md
    'known_modules': ['my_internal_pkg'],                  # never reported as hallucinated
    'project_root': '.',        # where requirements.txt / pyproject.toml / package.json live
    'inline_suppressions': True,  # honour `code-cleaner: ignore[rule-id]` comments (see below)
})
```

The CLI has the same switches: `--no-tree-sitter`, `--no-taint`, `--no-ai-checks`, `--style-rules`,
`--enable-rule ID`, `--disable-rule ID`, `--project-root DIR`, `--language LANG`, `--known-module NAME`,
`--no-inline-suppressions`. `analyze` skips `.git`, `node_modules`, virtualenvs, `__pycache__`, `build`,
`dist` and `target`.

### pyproject.toml

The CLI (`analyze` and `fix`) reads default options from a `[tool.code-cleaner]` table, so CI,
pre-commit and local runs share one setting:

```toml
[tool.code-cleaner]
exclude = ["tests/*", "vendor/*"]
disable-rule = ["ai-todo-comment"]
fail-on = "high"
min-score = 80
```

| Key | Value | Same as |
|---|---|---|
| `exclude` | list of globs | `--exclude` |
| `disable-rule` | list of rule ids | `--disable-rule` |
| `enable-rule` | list of style rule ids | `--enable-rule` |
| `known-modules` | list of module names | `--known-module` |
| `fail-on` | `critical` `high` `medium` `low` `info` `none` | `--fail-on` |
| `min-score` | number 0-100 | `--min-score` |
| `style-rules` | `true` / `false` | `--style-rules` |
| `taint`, `ai-checks`, `tree-sitter`, `inline-suppressions` | `true` / `false` (`false` = `--no-taint`, ...) | `--no-taint`, `--no-ai-checks`, `--no-tree-sitter`, `--no-inline-suppressions` |

Keys may use `-` or `_`. The file is `pyproject.toml` in `--project-root` when that is given, otherwise
the nearest `pyproject.toml` from the current folder upwards. **Command-line flags win:** `--fail-on`,
`--min-score` and `--enable-rule` replace the file's value, and `--exclude`, `--disable-rule` and
`--known-module` are added to the file's lists. An on/off option set in the file can only be turned off
again by editing the file or with `--no-config`, which ignores the table. An invalid value stops with
exit code 2 and names the key; an unknown key is ignored with a note.

The table is read with the standard library's `tomllib` (Python 3.11+). On Python 3.10, install
`code-cleaner[toml]` (it adds `tomli`); without it the table is skipped with a note on stderr and only
command-line options apply. The core still has no required dependencies.

### Inline suppressions

To accept one finding on one line, add a comment on that line with its rule id (the id `analyze`
prints, JSON `rule_id`, SARIF `ruleId`; all ids are listed in [docs/rules.md](docs/rules.md)):

```python
result = eval(expr)  # code-cleaner: ignore[security/dangerous-use-of-eval]
token = load()       # code-cleaner: ignore[ai-secret-token, taint-*]   (several ids; * wildcards)
debug(value)         # code-cleaner: ignore                             (every finding on this line)
```

Use the language's own comment marker: `#` in Python, Ruby and SCRAWL; `//` or `/* ... */` in
JavaScript, TypeScript, Java, C#, C/C++, Go and Rust; `--` or `/* ... */` in SQL; `<!-- ... -->` in
HTML. A comment with a different rule id suppresses nothing, and only the line that carries the comment
is affected (for a finding on a multi-line statement, put it on the line the finding is reported on).
Suppressed findings do not count towards the score or the CI gate; the number dropped is in
`metrics['suppressed']`. `--no-inline-suppressions` (or `'inline_suppressions': False`) ignores the
comments and reports everything, for example for an audit. `--disable-rule ID` still turns a rule off
everywhere.

## Supported languages

| Language | Extensions | Parser (if installed) | Without it | Taint tracking |
|---|---|---|---|---|
| Python | `.py` `.pyw` | stdlib `ast` (always) | - | `ast` engine, one-level intra-file calls |
| JavaScript | `.js` `.jsx` `.mjs` `.cjs` | esprima (`[js]`, ES2017 syntax) | pattern-based | tree-sitter engine (`[treesitter]`) or line-based |
| TypeScript | `.ts` `.tsx` `.mts` `.cts` | tree-sitter (`[treesitter]`; `tsx` grammar for `.tsx`) | pattern-based | tree-sitter engine or line-based |
| Java | `.java` | javalang (`[java]`) | pattern-based | tree-sitter engine (`[treesitter]`) or line-based |
| C# | `.cs` | tree-sitter (`[treesitter]`) | pattern-based | tree-sitter engine or line-based |
| C++ (and C) | `.cpp` `.cc` `.cxx` `.c` `.h` `.hpp` `.hh` `.hxx` | tree-sitter | pattern-based | tree-sitter engine or line-based |
| Go | `.go` | tree-sitter | pattern-based | tree-sitter engine or line-based |
| Ruby | `.rb` | tree-sitter | pattern-based | tree-sitter engine or line-based |
| Rust | `.rs` | tree-sitter | pattern-based | tree-sitter engine or line-based |
| SQL | `.sql` | tree-sitter | statement splitter | n/a |
| HTML | `.html` `.htm` | stdlib `html.parser` (always) | - | - |
| SCRAWL (ROSETTA text) | `.rosetta`, `.scrawl` | built-in ROSETTA v1.4 compiler (always) | - | `rosetta` 1.4.0+ (cross-check, run) |

"Pattern-based" means stripped text (comments and strings removed), brace/`end` matching and anchored
regexes. It is what v1.1 used and still works with no dependencies, but it is less precise. See
[docs/architecture.md](docs/architecture.md) and [docs/adding-a-language.md](docs/adding-a-language.md).

**SCRAWL** (Structured Compressed Runtime for Agent-to-Agent Workload Language) is ML Innovations
Research Lab's binary instruction set for agent-to-agent communication, created to combat latency:
agents exchange compact SYNAPSE frames (75-85% smaller than the equivalent JSON in SCRAWL's own
measurements) and execute them instead of parsing text. Code Cleaner checks SCRAWL source in its
readable ROSETTA form against the ROSETTA v1.4 compiler and the SCRAWL v1.4 VM, using its own
pure-Python copy of that compiler, and it can compile and run SCRAWL too:

```bash
code-cleaner analyze examples/scrawl/hello.scrawl          # find problems
code-cleaner scrawl compile examples/scrawl/hello.scrawl   # SYNAPSE bytes (built in, no extra install)
code-cleaner scrawl run examples/scrawl/hello.scrawl       # run on the SCRAWL VM (needs the rosetta tool)
```

**Start here: [Using SCRAWL with Code Cleaner](docs/languages/scrawl/USING_SCRAWL.md)** (install,
first program, analyze, compile, run, the Rosetta Stone, Darmok idioms). Running needs SCRAWL's
`rosetta` tool: a prebuilt binary from the [SCRAWL releases](https://github.com/ZodiacDog/SCRAWL-v1.1/releases)
or `cargo install --git https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta`. When it is
installed, `analyze` also double-checks each SCRAWL file with it; when it is not, nothing else changes. See
[docs/languages/scrawl.md](docs/languages/scrawl.md), the
[SCRAWL Rosetta Stone](docs/languages/scrawl/ROSETTA_STONE.md) (full SCRAWL and its Darmok idiom form) and [examples/scrawl/](examples/scrawl/).
The readable text forms Code Cleaner treats as canonical (`consensus.vote(proposal=1, agent=0, vote=APPROVE)`
and `lex.call("Heartbeat at Cafe")`) are explained in [docs/languages/scrawl/DECISIONS.md](docs/languages/scrawl/DECISIONS.md);
the ROSETTA compiler in the SCRAWL repository compiles them, along with labels (`name:` and `goto name`,
new in SCRAWL v1.4.0; [docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md)).

**SCRAWL-first Code Cleaner:** [Code-Cleaner-SCRAWL](https://github.com/ZodiacDog/Code-Cleaner-SCRAWL) is the
design-stage home of a version of Code Cleaner whose source is written in SCRAWL itself (translated out to
Rust and Python, not the other way around). It has plans only: nothing in it runs yet.

## Scoring

```
quality_score  = 100 × exp( −P / (600 × max(KLOC, 0.1)) )
  P    = sum of issue weights: CRITICAL 20, HIGH 10, MEDIUM 5, LOW 2, INFO 0.5
  KLOC = code lines (non-blank, non-comment) / 1000, with a floor of 100 lines

security_score = max(0, 100 − (30×CRITICAL + 15×HIGH + 5×MEDIUM + 1×LOW))   # security findings only
security_grade = A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, else F;  any CRITICAL → at best D, any HIGH → at best B
```

Worked examples in [docs/scoring.md](docs/scoring.md).

## Limitations

- Static, per-file analysis. Python taint tracking follows calls one level deep within the same file
  (using function summaries); deeper call chains, cross-file calls, and taint tracking for other
  languages stay inside one function of one file.
- No taint tracking for HTML or SQL. Without tree-sitter, taint for JS/TS/Java/C#/C++/Go/Ruby/Rust is
  line-based and can miss flows that span several statements in unusual ways.
- The pattern-based analyzers (used when a parser is missing) can miss problems hidden by macros,
  templates, heredocs or unusual formatting, and rarely report a false positive.
- esprima only understands JavaScript up to ES2017; newer syntax falls back to patterns (one LOW note).
- TypeScript runs the JavaScript rules plus `@ts-ignore` and (style) explicit-`any` checks; it does not
  type-check. Without tree-sitter there are no exact syntax errors (only the brace-balance heuristic), and
  function detection is regex-based, so unusual signatures (for example nested parentheses in a parameter
  type) can be missed. Imports resolved through tsconfig `paths`/`baseUrl` are recognized; other resolver
  setups may need `known_modules`.
- `ai-hallucinated-import` decides from installed packages and the project's dependency files; run it in
  the project's environment or pass `--project-root` / `known_modules` to avoid false reports.
- The OpenAI-compatible provider is tested offline only: unit tests with a stubbed HTTP layer, and an
  end-to-end CLI run against a local fake OpenAI-compatible server. It was not run against a hosted LLM.
  LLM output quality depends on the model; always review fixes.
- SCRAWL support checks ROSETTA text only (not SYNAPSE binary frames or host-API instruction lists),
  and follows the ROSETTA v1.4 compiler and the SCRAWL v1.4 VM; other SCRAWL versions may differ.
  Running SCRAWL programs needs the separate `rosetta` tool.
- Not a replacement for a full SAST suite, a type checker or code review.

## Roadmap

Ideas and known gaps, roughly in priority order. None of these exist yet; help is welcome on all of them.

- **Deeper taint tracking**: call chains of two or more levels and calls across files (Python already
  follows one level within a file).

Have another idea? Start a thread in [Discussions](https://github.com/ZodiacDog/Code-Cleaner/discussions).

## Contributing

New contributors are very welcome. Good places to start:

- issues labeled [`good first issue`](https://github.com/ZodiacDog/Code-Cleaner/labels/good%20first%20issue)
  and [`help wanted`](https://github.com/ZodiacDog/Code-Cleaner/labels/help%20wanted);
- a **false positive or missed finding**: open an issue with the smallest input that shows it, which is
  one of the most useful reports for a static analyzer;
- questions and ideas in [Discussions](https://github.com/ZodiacDog/Code-Cleaner/discussions).

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, tests and rule policy, and the
[Code of Conduct](CODE_OF_CONDUCT.md). If Code Cleaner caught something real for you, a ⭐ helps other
people find it.

## Documentation

| | |
|---|---|
| [docs/architecture.md](docs/architecture.md) | How the analysis pipeline works |
| [examples/demo/](examples/demo/) | 30-second terminal demo: tape, sources, and how to regenerate the GIF/MP4 |
| [docs/rules.md](docs/rules.md) | Every rule id with severity and description (generated from the code) |
| [docs/scoring.md](docs/scoring.md) | Quality score and security grade |
| [docs/taint-tracking.md](docs/taint-tracking.md) | Sources, sinks, sanitizers, severities |
| [docs/fix-loop.md](docs/fix-loop.md) | Fix loop and LLM provider configuration |
| [docs/integrations.md](docs/integrations.md) | CI, GitHub code scanning, GitHub Action, pre-commit |
| [docs/adding-a-language.md](docs/adding-a-language.md) | How to add a language |
| [docs/languages/scrawl/USING_SCRAWL.md](docs/languages/scrawl/USING_SCRAWL.md) | Using SCRAWL with Code Cleaner: install, first program, analyze, compile, run |
| [docs/languages/scrawl.md](docs/languages/scrawl.md) | SCRAWL: the language, its purpose, and its Rosetta Stone |
| [docs/test-results.md](docs/test-results.md) | Test results and benchmarks from real runs |
| [examples/](examples/) | The before/after demo, the fix-loop demo app and the SCRAWL example programs |
| [docs/history/](docs/history/) | v1.0 project logs and the v1.0 review |

## Development

```bash
pip install -e ".[all]"
python -m unittest discover -s tests -t . -v      # unit + repository tests
python tests/test_all_languages.py                # smoke test, all 12 languages
python tests/stress_test_suite.py                 # 240 robustness checks
python tests/benchmark.py                         # timings
python scripts/gen_rules_doc.py                   # regenerate docs/rules.md after changing rules

# v2.0
pytest -q                                         # full suite incl. tests/test_scrawl_v2.py, tests/test_parity_v2.py
cd rust && cargo test && cargo clippy --all-targets && cd ..
python benchmarks/run_benchmarks.py --repeat 5    # writes benchmarks/results.json
```

The SCRAWL and parity tests are skipped when rosetta 1.4.0 is not on PATH or the Rust binary is not built.

Security reports: [SECURITY.md](SECURITY.md) (email, not public issues).

## Credits

- **Michael L. McKnight / ML Innovations Research Lab**: creator and primary author.
- **Korg** (AI assistant, Grok Bot): co-author of v2.0 (bug-hunting engine, Rust port, SCRAWL decision programs,
  benchmarks) and contributor to earlier releases (code review, bug fixes, v1.1/v1.2 engineering, repository and launch
  work, SCRAWL language support).
- **SCRAWL** was created by Michael L. McKnight / ML Innovations Research Lab.

See [AUTHORS.md](AUTHORS.md). To cite Code Cleaner, use [CITATION.cff](CITATION.cff)
(GitHub shows a "Cite this repository" button for it).

## License

Copyright 2026 Michael L. McKnight / ML Innovations Research Lab.

Licensed under the [Apache License, Version 2.0](LICENSE): anyone may use, modify and redistribute
Code Cleaner, including commercially. Redistributions must keep the copyright and license notices
and the [NOTICE](NOTICE) file, which carries the attribution to ML Innovations Research Lab.
