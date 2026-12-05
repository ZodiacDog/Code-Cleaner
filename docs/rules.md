# Rules reference

Generated from the source code by `python scripts/gen_rules_doc.py`. Do not edit by hand.

Every finding carries a rule id (`Issue.effective_rule_id`; JSON `rule_id`; SARIF `ruleId`). Use it with
`disabled_rules` / `--disable-rule` (every file), or in a `code-cleaner: ignore[rule-id]` comment on the
finding's own line (see the README). Rules whose id contains `/` are the v1.0/v1.1 rules: their id is
derived from the category and message (`derive_rule_id`), and runtime parts of the message are shown
as `{...}`; where such a part ends up in the id it is shown as `*` (for example
`security/hardcoded-*` covers `security/hardcoded-password`, `security/hardcoded-token`, ...).
Severity is the severity at the report site. Taint tracking can *raise* the severity
of a security finding on the same line; context such as literal-only arguments can lower it.
**322 rule ids** in total.


## v1.2 rules (explicit ids) (64)

| Rule id | Severity | Category | Language(s) | Message / description | Source |
|---|---|---|---|---|---|
| `ai-debug-print` | LOW | logic | all | Leftover debug print | `code_cleaner/core/ai_checks.py:758 (+1)` |
| `ai-debugger` | MEDIUM | logic | all | Debugger call left in code: {name}() · Debugger module imported: {a.name} · Debugger left in code: {dbg[1]} | `code_cleaner/core/ai_checks.py:737 (+2)` |
| `ai-hallucinated-attribute` | HIGH | logic | all | '{a.name}' does not exist in module '{node.module}' (ImportError at runtime; possible hallucinated API) · '{cur.id}.{miss}' does not exist in module '{alias[cur.id]}' (AttributeError at runtime; possible hallucinated API) · '{var}.{attr}' does not exist in Node's '{mod}' module (possible hallucinated API) | `code_cleaner/core/ai_checks.py:1031 (+2)` |
| `ai-hallucinated-import` | HIGH / MEDIUM | logic | all | Import '{mod}' is not in the standard library, not installed, not a local module and not declared in the project's dependencies (possible hallucinated package) · Import '{mod}' is not in the standard library or installed packages (possible hallucinated package) · Package '{pkg}' is not a Node built-in and not declared in package.json (possible hallucinated package) | `code_cleaner/core/ai_checks.py:1013 (+2)` |
| `ai-high-entropy-secret` | MEDIUM | security | all | Possible hardcoded secret in '{name.split('.')[-1]}' (high-entropy string) | `code_cleaner/core/ai_checks.py:179` |
| `ai-not-implemented` | MEDIUM | logic | all | Function '{fn.name}' is not implemented (raises NotImplementedError) · Not-implemented stub left in code | `code_cleaner/core/ai_checks.py:648 (+1)` |
| `ai-placeholder-text` | MEDIUM | logic | all | Placeholder left in code: '{m.group(0)[:40]}' | `code_cleaner/core/ai_checks.py:108 (+1)` |
| `ai-private-key` | CRITICAL | security | all | Hardcoded secret: private key | `code_cleaner/core/ai_checks.py (TOKEN_PATTERNS)` |
| `ai-secret-token` | CRITICAL / HIGH / MEDIUM | security | all | Hardcoded secret: AWS access key id · Hardcoded secret: AWS secret access key · Hardcoded secret: GitHub token (+11 variants) | `code_cleaner/core/ai_checks.py (TOKEN_PATTERNS)` |
| `ai-stub-function` | MEDIUM | logic | all | Function '{fn.name}' has an empty placeholder body | `code_cleaner/core/ai_checks.py:644` |
| `ai-todo-comment` | LOW | architecture | all | {m.group(1)} comment left in code | `code_cleaner/core/ai_checks.py:89` |
| `ai-undeclared-dependency` | LOW | logic | all | Import '{mod}' is a known package but is neither installed nor declared in the project's dependencies | `code_cleaner/core/ai_checks.py:456` |
| `ai-unreachable-code` | MEDIUM | logic | all | Unreachable code after {_dotted(st.value.func)}() · Unreachable code after endless 'while True' loop (no break) · Condition is always false - this block never runs (+1 variants) | `code_cleaner/core/ai_checks.py:701 (+3)` |
| `ai-unused-function` | LOW | architecture | all | Function '{name}' is defined but never called in this file | `code_cleaner/core/ai_checks.py:683 (+1)` |
| `internal-error` | INFO | syntax | all | Internal analyzer error in {name} tier: {type(e).__name__}: {e} · Internal analyzer error in v1.2 checks: {type(e).__name__}: {e} | `code_cleaner/core/base.py:349 (+1)` |
| `scrawl-bad-operand` | HIGH | syntax | SCRAWL | Does not compile: an operand that does not fit the form, or a bad raw/macro operand | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-branch-target` | MEDIUM | logic | SCRAWL | {mn} target {t} is past the end of the program ({count} instructions) | `code_cleaner/languages/scrawl_analyzer.py:278` |
| `scrawl-compile-error` | HIGH | syntax | SCRAWL | The rosetta {tc.version} compiler rejects this line: {message} | `code_cleaner/languages/scrawl_analyzer.py:180` |
| `scrawl-idiom-form` | HIGH | syntax | SCRAWL | Does not compile: a lex.call that is not lex.call("<phrase>") or lex.call(id=N) | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-idiom-host-level` | HIGH | syntax | SCRAWL | Does not compile: lex.call of a host-level idiom (Silent Retransmit, id 4) | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-idiom-param` | HIGH | syntax | SCRAWL | Does not compile: lex.call with an unknown, repeated or bad parameter | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-idiom-spelling` | LOW | syntax | SCRAWL | Phrase differs from the lexicon spelling '{isa.LEXICON[ident]}' in case or spacing | `code_cleaner/languages/scrawl_analyzer.py:204` |
| `scrawl-idiom-text` | HIGH | syntax | SCRAWL | Does not compile: an idiom phrase or LEX_CALL written as bare text | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-idiom-unknown` | HIGH | syntax | SCRAWL | Does not compile: lex.call of a phrase or id that is not in the Idioms 1.0 lexicon | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-label-duplicate` | HIGH | syntax | SCRAWL | Does not compile: a label is defined twice | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-label-name` | HIGH | syntax | SCRAWL | Does not compile: a label name is a keyword, a register name or not an identifier | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-label-undefined` | HIGH | syntax | SCRAWL | Does not compile: goto/loop/call names a label that is not defined | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-label-unused` | LOW | logic | SCRAWL | Label '{st['name']}' is defined but nothing jumps to it | `code_cleaner/languages/scrawl_analyzer.py:208` |
| `scrawl-legacy-form` | HIGH | logic | SCRAWL | Legacy ROSETTA v1.1 form: it compiles, but the VM traps on its operand layout | `code_cleaner/languages/scrawl_analyzer.py:196` |
| `scrawl-macro-arity` | HIGH | syntax | SCRAWL | Does not compile: a built-in macro called with the wrong number of arguments | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-no-compile-form` | HIGH | syntax | SCRAWL | Does not compile: tensor.einsum or the v1.1 'for i in range(' text, which have no compile form | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-nop` | LOW | performance | SCRAWL | nop adds bytes to every frame and does nothing | `code_cleaner/languages/scrawl_analyzer.py:325` |
| `scrawl-quorum-range` | MEDIUM | logic | SCRAWL | Quorum threshold above 1.0 can never be met by the listed agents | `code_cleaner/languages/scrawl_analyzer.py:287` |
| `scrawl-raw-mnemonic` | HIGH | syntax | SCRAWL | Does not compile: a bare mnemonic without the raw form's parentheses | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-redundant-derive` | LOW | performance | SCRAWL | Identity baseline re-derived with the same seed and depth | `code_cleaner/languages/scrawl_analyzer.py:330` |
| `scrawl-register-bank` | MEDIUM | logic | SCRAWL | {mn} uses a {kind} register here, not {raw} | `code_cleaner/languages/scrawl_analyzer.py:225` |
| `scrawl-register-bounds` | HIGH | security | SCRAWL | Does not compile: a register is outside its bank (R0-R255, TR0-TR63, CR0-CR15) | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-trailing-text` | HIGH | syntax | SCRAWL | Does not compile: text after the closing ')' | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-unauthenticated-commit` | MEDIUM | security | SCRAWL | Consensus commit without an identity.verify earlier in the program | `code_cleaner/languages/scrawl_analyzer.py:361` |
| `scrawl-unknown-proposal` | LOW | logic | SCRAWL | {mn} refers to a proposal that is not proposed earlier in this program | `code_cleaner/languages/scrawl_analyzer.py:284` |
| `scrawl-unknown-statement` | HIGH | syntax | SCRAWL | Does not compile: a line no ROSETTA form matches | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-unreachable` | LOW | logic | SCRAWL | Instructions from here never run (no jump reaches them); they still cost wire bytes | `code_cleaner/languages/scrawl_analyzer.py:255` |
| `scrawl-verify-no-baseline` | LOW | logic | SCRAWL | identity.verify reads a context register with no identity.derive earlier in this program | `code_cleaner/languages/scrawl_analyzer.py:292` |
| `scrawl-verify-unchecked` | LOW | security | SCRAWL | Result of identity.verify is never checked | `code_cleaner/languages/scrawl_analyzer.py:357` |
| `scrawl-vm-trap` | MEDIUM | logic | SCRAWL | {mn} compiles but traps when it runs: {VM_NOTE} | `code_cleaner/languages/scrawl_analyzer.py:272` |
| `scrawl-vote-evidence-dropped` | INFO | logic | SCRAWL | evidence= has no slot in the C_VOTE layout (proposal, agent, vote), so it is not carried | `code_cleaner/languages/scrawl_analyzer.py:199` |
| `scrawl-vote-fields` | HIGH | syntax | SCRAWL | Does not compile: a named consensus.vote with a missing, repeated, unknown or bad field | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-vote-form` | HIGH | syntax | SCRAWL | Does not compile: a consensus.vote form that does not compile | `code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)` |
| `scrawl-vote-operand-order` | HIGH | logic | SCRAWL | Legacy ROSETTA v1.1 vote form: it compiles to (proposal, vote, evidence), but the VM reads (proposal, agent, vote) | `code_cleaner/languages/scrawl_analyzer.py:191` |
| `scrawl-weak-quorum` | MEDIUM | security | SCRAWL | Quorum threshold of 0 or less lets a single approval commit | `code_cleaner/languages/scrawl_analyzer.py:365` |
| `taint-code-injection` | CRITICAL | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: code injection (CWE-95). Fix: Never evaluate untrusted input; parse it instead | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-command-injection` | CRITICAL | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: command injection (CWE-78). Fix: Pass an argument list without a shell and validate input | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-deserialization` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: deserialization (CWE-502). Fix: Never deserialize untrusted data with this API | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-dynamic-dispatch` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: dynamic dispatch (CWE-470). Fix: Map input to an allow-list of methods/classes | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-format-string` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: format string (CWE-134). Fix: Use a constant format string, e.g. printf("%s", value) | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-open-redirect` | MEDIUM | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: open redirect (CWE-601). Fix: Only redirect to relative paths or allow-listed hosts | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-path-traversal` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: path traversal (CWE-22). Fix: Normalise the path and check it stays inside an allowed folder | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-sql-injection` | CRITICAL | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: sql injection (CWE-89). Fix: Use parameterized queries / bind variables | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-ssrf` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: server-side request forgery (CWE-918). Fix: Validate the URL against an allow-list of hosts | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-template-injection` | CRITICAL | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: template injection (CWE-1336). Fix: Render a fixed template and pass data as context | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `taint-xss` | HIGH | security | Python, JS, TS, Java, C#, C++, Go, Ruby, Rust | Untrusted input reaches a dangerous sink: cross-site scripting (CWE-79). Fix: Escape/encode output or use textContent | `code_cleaner/core/ts_engine.py (TAINT_KINDS)` |
| `ts-parse-warning` | LOW | syntax | tree-sitter langs | Parser could not understand the code here ({desc}) - possible syntax error or unsupported macro/dialect | `code_cleaner/core/ts_rules.py:49` |
| `ts-syntax-error` | HIGH | syntax | tree-sitter langs | Syntax error: {desc} (tree-sitter) | `code_cleaner/core/ts_rules.py:43` |
| `typescript-ts-ignore` | LOW | logic | TypeScript | TypeScript errors suppressed with @ts-{m.group(1)} | `code_cleaner/languages/typescript_analyzer.py:51` |

## Opt-in style rules (always INFO) (73)

| Rule id | Severity | Category | Language(s) | Message / description | Source |
|---|---|---|---|---|---|
| `cpp-array-bounds` | INFO | security | C++ | Array access with variable index - ensure bounds are checked | `code_cleaner/languages/cpp_analyzer.py:131` |
| `cpp-const-method` | INFO | architecture | C++ | Method '{f['name']}' could be const | `code_cleaner/languages/cpp_analyzer.py:172` |
| `cpp-header-guard` | INFO | syntax | C++ | Missing header guard or #pragma once (if this is a header) | `code_cleaner/languages/cpp_analyzer.py:63` |
| `cpp-null-deref-heuristic` | INFO | logic | C++ | Pointer dereference - ensure the pointer cannot be null | `code_cleaner/languages/cpp_analyzer.py:86` |
| `cpp-prefix-increment` | INFO | performance | C++ | Postfix increment in loop - prefer ++i | `code_cleaner/languages/cpp_analyzer.py:102` |
| `cpp-raw-memory` | INFO | security | C++ | Manual memory management - consider RAII/smart pointers | `code_cleaner/languages/cpp_analyzer.py:128` |
| `cpp-size-in-loop` | INFO | performance | C++ | Function call in loop condition - consider caching | `code_cleaner/languages/cpp_analyzer.py:105` |
| `cs-linq-in-loop` | INFO | performance | C# | LINQ in loop - consider hoisting or a for-loop | `code_cleaner/languages/csharp_analyzer.py:111` |
| `cs-pascal-case` | INFO | syntax | C# | Method name should be PascalCase | `code_cleaner/languages/csharp_analyzer.py:62` |
| `cs-private-underscore` | INFO | syntax | C# | Private field should start with underscore | `code_cleaner/languages/csharp_analyzer.py:67` |
| `go-context` | INFO | architecture | Go | Long-running function '{f['name']}' without context | `code_cleaner/languages/go_analyzer.py:231` |
| `go-json-in-loop` | INFO | performance | Go | JSON marshaling in loop can be expensive | `code_cleaner/languages/go_analyzer.py:148` |
| `go-package-comment` | INFO | syntax | Go | Package should have a comment | `code_cleaner/languages/go_analyzer.py:81` |
| `go-prealloc` | INFO | performance | Go | append in loop - consider preallocating with make() | `code_cleaner/languages/go_analyzer.py:145` |
| `go-range-index` | INFO | performance | Go | Range value copy - consider indexing for large elements | `code_cleaner/languages/go_analyzer.py:154` |
| `go-sleep` | INFO | logic | Go | time.Sleep found - consider proper synchronization | `code_cleaner/languages/go_analyzer.py:109` |
| `go-small-interface` | INFO | architecture | Go | Interface has many methods - consider splitting | `code_cleaner/languages/go_analyzer.py:220` |
| `go-snake-case` | INFO | syntax | Go | Use camelCase instead of snake_case: {m.group(1)} | `code_cleaner/languages/go_analyzer.py:75` |
| `html-div-count` | INFO | performance | HTML | Many divs ({len(divs)}) - consider semantic HTML5 tags | `code_cleaner/languages/html_analyzer.py:115` |
| `html-inline-style` | INFO | performance | HTML | Inline style - use external CSS | `code_cleaner/languages/html_analyzer.py:119` |
| `html-meta-description` | INFO | logic | HTML | Missing meta description (SEO) | `code_cleaner/languages/html_analyzer.py:101` |
| `html-semantic` | INFO | architecture | HTML | Lack of semantic HTML5 structure | `code_cleaner/languages/html_analyzer.py:191` |
| `html-stylesheets` | INFO | performance | HTML | Multiple stylesheets ({len(sheets)}) - consider bundling | `code_cleaner/languages/html_analyzer.py:123` |
| `java-arraylist-capacity` | INFO | performance | Java | ArrayList without initial capacity | `code_cleaner/languages/java_analyzer.py:129` |
| `java-import-order` | INFO | syntax | Java | Imports should be at the top of file | `code_cleaner/languages/java_analyzer.py:73` |
| `java-yoda` | INFO | logic | Java | Consider 'null == variable' (Yoda condition) | `code_cleaner/languages/java_analyzer.py:101` |
| `js-semicolon` | INFO | syntax | JavaScript, TypeScript | Missing semicolon | `code_cleaner/languages/javascript_analyzer.py:86` |
| `py-assert` | INFO | security | Python | Assert in production code (removed with -O) | `code_cleaner/languages/python_analyzer.py:323` |
| `py-line-length` | INFO | syntax | Python | Line exceeds 120 characters | `code_cleaner/languages/python_analyzer.py:117` |
| `py-list-comprehension` | INFO | performance | Python | Consider using list comprehension | `code_cleaner/languages/python_analyzer.py:235` |
| `rb-and-or` | INFO | syntax | Ruby | Use && and \|\| instead of 'and' and 'or' | `code_cleaner/languages/ruby_analyzer.py:70` |
| `rb-callbacks` | INFO | architecture | Ruby | Callback {cb.group(0).strip()} - ensure it's simple | `code_cleaner/languages/ruby_analyzer.py:248` |
| `rb-count-size` | INFO | performance | Ruby | Use size or length instead of count | `code_cleaner/languages/ruby_analyzer.py:155` |
| `rb-def-parens` | INFO | syntax | Ruby | Avoid parentheses in method definition without arguments | `code_cleaner/languages/ruby_analyzer.py:56` |
| `rb-double-negation` | INFO | logic | Ruby | Double negation (!!) - use explicit truthiness check | `code_cleaner/languages/ruby_analyzer.py:110` |
| `rb-explicit-return` | INFO | syntax | Ruby | Unnecessary return at end of method | `code_cleaner/languages/ruby_analyzer.py:78` |
| `rb-filter-map` | INFO | performance | Ruby | Consider using filter_map (Ruby 2.7+) | `code_cleaner/languages/ruby_analyzer.py:137` |
| `rb-for-in` | INFO | logic | Ruby | Use .each instead of for...in | `code_cleaner/languages/ruby_analyzer.py:107` |
| `rb-gsub` | INFO | performance | Ruby | Use sub/tr instead of gsub for simple replacement | `code_cleaner/languages/ruby_analyzer.py:140` |
| `rb-hash-syntax` | INFO | syntax | Ruby | Use new hash syntax: key: value | `code_cleaner/languages/ruby_analyzer.py:63` |
| `rb-interpolation` | INFO | syntax | Ruby | Use string interpolation instead of concatenation | `code_cleaner/languages/ruby_analyzer.py:66` |
| `rb-n-plus-one` | INFO | performance | Ruby | Potential N+1 query | `code_cleaner/languages/ruby_analyzer.py:149` |
| `rb-semicolon` | INFO | syntax | Ruby | Avoid semicolons in Ruby | `code_cleaner/languages/ruby_analyzer.py:61` |
| `rb-unless-else` | INFO | logic | Ruby | unless with else is confusing - use if | `code_cleaner/languages/ruby_analyzer.py:122` |
| `rs-derive-debug` | INFO | architecture | Rust | Struct '{s['name']}' without derives | `code_cleaner/languages/rust_analyzer.py:207` |
| `rs-env-var` | INFO | security | Rust | Environment variable access - validate value | `code_cleaner/languages/rust_analyzer.py:184` |
| `rs-expect` | INFO | logic | Rust | expect() panics on error - consider alternatives | `code_cleaner/languages/rust_analyzer.py:108` |
| `rs-filter-collect` | INFO | performance | Rust | filter().map() - consider filter_map | `code_cleaner/languages/rust_analyzer.py:147` |
| `rs-impl-generics` | INFO | architecture | Rust | Multiple generic parameters - consider trait bounds | `code_cleaner/languages/rust_analyzer.py:221` |
| `rs-lifetime` | INFO | architecture | Rust | Function returning a reference - verify lifetime elision | `code_cleaner/languages/rust_analyzer.py:218` |
| `rs-string-ops` | INFO | performance | Rust | String operations in loop - consider capacity | `code_cleaner/languages/rust_analyzer.py:144` |
| `rs-tuple` | INFO | architecture | Rust | Large tuple type - consider struct instead | `code_cleaner/languages/rust_analyzer.py:212` |
| `rs-with-capacity` | INFO | performance | Rust | Vec::new() followed by pushes - consider with_capacity() | `code_cleaner/languages/rust_analyzer.py:141` |
| `scrawl-idiom-available` | INFO | performance | SCRAWL | Sequence matches the SCRAWL Idioms 1.0 '{name}' ({full} B frame, {packed} B as LEX_CALL) | `code_cleaner/languages/scrawl_analyzer.py:310` |
| `scrawl-missing-halt` | INFO | architecture | SCRAWL | Program does not end with halt | `code_cleaner/languages/scrawl_analyzer.py:390` |
| `scrawl-missing-header` | INFO | architecture | SCRAWL | Program has no header comment | `code_cleaner/languages/scrawl_analyzer.py:394` |
| `scrawl-numeric-target` | INFO | architecture | SCRAWL | Jump target is an instruction number | `code_cleaner/languages/scrawl_analyzer.py:401` |
| `scrawl-raw-form` | INFO | architecture | SCRAWL | {mn} is written in the raw form | `code_cleaner/languages/scrawl_analyzer.py:405` |
| `sql-alias-as` | INFO | syntax | SQL | Use AS keyword for column aliases | `code_cleaner/languages/sql_analyzer.py:75` |
| `sql-count-column` | INFO | logic | SQL | COUNT(column) excludes NULLs - use COUNT(*) to count rows | `code_cleaner/languages/sql_analyzer.py:157` |
| `sql-cursor` | INFO | architecture | SQL | Cursor usage - consider a set-based approach | `code_cleaner/languages/sql_analyzer.py:316` |
| `sql-distinct-many` | INFO | performance | SQL | DISTINCT on many columns is expensive | `code_cleaner/languages/sql_analyzer.py:196` |
| `sql-distinct-order` | INFO | logic | SQL | DISTINCT without ORDER BY has unpredictable ordering | `code_cleaner/languages/sql_analyzer.py:148` |
| `sql-foreign-keys` | INFO | architecture | SQL | Tables missing FOREIGN KEY constraints | `code_cleaner/languages/sql_analyzer.py:302` |
| `sql-in-subquery` | INFO | logic | SQL | Subquery in IN - consider JOIN/EXISTS | `code_cleaner/languages/sql_analyzer.py:154` |
| `sql-keyword-case` | INFO | syntax | SQL | Inconsistent keyword capitalization | `code_cleaner/languages/sql_analyzer.py:63` |
| `sql-many-or` | INFO | performance | SQL | Multiple OR conditions may prevent index usage | `code_cleaner/languages/sql_analyzer.py:193` |
| `sql-quoted-number` | INFO | performance | SQL | Quoted number - implicit conversion if the column is numeric | `code_cleaner/languages/sql_analyzer.py:203` |
| `sql-select-order` | INFO | architecture | SQL | SELECT without ORDER BY has unpredictable ordering | `code_cleaner/languages/sql_analyzer.py:299` |
| `sql-semicolon` | INFO | syntax | SQL | Missing semicolon at end of statement | `code_cleaner/languages/sql_analyzer.py:54` |
| `sql-temp-table-drop` | INFO | architecture | SQL | Temp table without explicit DROP | `code_cleaner/languages/sql_analyzer.py:331` |
| `sql-union-all` | INFO | logic | SQL | Consider UNION ALL if duplicates don't need removal | `code_cleaner/languages/sql_analyzer.py:151` |
| `typescript-explicit-any` | INFO | logic | TypeScript | Explicit 'any' turns off type checking | `code_cleaner/languages/typescript_analyzer.py:58` |

## Rules with derived ids (185)

| Rule id | Severity | Category | Language(s) | Message / description | Source |
|---|---|---|---|---|---|
| `architecture/*-is-too-long` | MEDIUM | architecture | C-family | {kind} '{f['name']}' is too long ({length} lines) | `code_cleaner/core/cfamily.py:175` |
| `architecture/*-missing-*` | LOW | architecture | C-family | {kind} '{f['name']}' missing {doc_word} | `code_cleaner/core/cfamily.py:181` |
| `architecture/class-has-a-destructor-but-no-copy-constructor-assignment` | MEDIUM | architecture | C++ | Class '{name}' has a destructor but no copy constructor/assignment | `code_cleaner/languages/cpp_analyzer.py:160` |
| `architecture/class-has-too-many-methods` | HIGH / MEDIUM | architecture | C#, Java, Python, Ruby | Class '{cls['name']}' has too many methods ({len(cls['methods'])}) · Class '{cls['name']}' has too many methods ({len(inner)}) | `code_cleaner/languages/csharp_analyzer.py:159 (+3)` |
| `architecture/class-has-virtual-methods-but-no-virtual-destructor` | MEDIUM | architecture | C++ | Class '{name}' has virtual methods but no virtual destructor | `code_cleaner/languages/cpp_analyzer.py:153` |
| `architecture/context-context-should-be-first-parameter` | LOW | architecture | Go | context.Context should be first parameter | `code_cleaner/languages/go_analyzer.py:227` |
| `architecture/deep-nesting-detected` | MEDIUM | architecture | HTML, JavaScript, TypeScript | Deep nesting detected ({tree['max_depth']} levels) · Deep nesting detected (level {depth}) | `code_cleaner/languages/html_analyzer.py:186 (+1)` |
| `architecture/function-is-too-long` | MEDIUM | architecture | JavaScript, TypeScript, Python | Function '{func['name']}' is too long ({length} lines) | `code_cleaner/languages/javascript_analyzer.py:217 (+1)` |
| `architecture/function-missing-docstring` | LOW | architecture | Python | Function '{func['name']}' missing docstring | `code_cleaner/languages/python_analyzer.py:384` |
| `architecture/function-missing-jsdoc` | LOW | architecture | JavaScript, TypeScript | Function '{func['name']}' missing JSDoc | `code_cleaner/languages/javascript_analyzer.py:228` |
| `architecture/high-cyclomatic-complexity-in` | HIGH / MEDIUM | architecture | C-family, JavaScript, TypeScript, Python, Ruby | High cyclomatic complexity in '{f['name']}': {cx} · High cyclomatic complexity in '{func['name']}': {cx} · High cyclomatic complexity in '{m['name']}': {m['complexity']} | `code_cleaner/core/cfamily.py:168 (+3)` |
| `architecture/high-query-complexity` | MEDIUM | architecture | SQL | High query complexity: {cx} | `code_cleaner/languages/sql_analyzer.py:288` |
| `architecture/method-is-too-long` | MEDIUM | architecture | Ruby | Method '{m['name']}' is too long ({length} lines) | `code_cleaner/languages/ruby_analyzer.py:226` |
| `architecture/naked-return-with-named-return-values-in-a-long-function` | LOW | architecture | Go | Naked return with named return values in a long function | `code_cleaner/languages/go_analyzer.py:235` |
| `architecture/procedure-modifies-data-without-error-handling` | LOW | architecture | SQL | Procedure modifies data without error handling | `code_cleaner/languages/sql_analyzer.py:312` |
| `architecture/public-method-missing-documentation` | LOW | architecture | Ruby | Public method '{m['name']}' missing documentation | `code_cleaner/languages/ruby_analyzer.py:242` |
| `architecture/result-with-error-type-use-specific-error` | MEDIUM | architecture | Rust | Result with () error type - use specific error | `code_cleaner/languages/rust_analyzer.py:215` |
| `architecture/struct-has-many-fields` | MEDIUM | architecture | Go | Struct '{s['name']}' has many fields ({s['fields']}) | `code_cleaner/languages/go_analyzer.py:214` |
| `architecture/table-missing-primary-key-constraint` | MEDIUM | architecture | SQL | Table missing PRIMARY KEY constraint | `code_cleaner/languages/sql_analyzer.py:295` |
| `architecture/transaction-started-but-no-commit-found` | HIGH | architecture | SQL | Transaction started but no COMMIT found | `code_cleaner/languages/sql_analyzer.py:321` |
| `architecture/transaction-without-error-rollback-handling` | MEDIUM | architecture | SQL | Transaction without error rollback handling | `code_cleaner/languages/sql_analyzer.py:326` |
| `logic/assignment-inside-condition-did-you-mean` | MEDIUM | logic | C++ | Assignment inside condition - did you mean ==? | `code_cleaner/languages/cpp_analyzer.py:83` |
| `logic/avoid-async-void-use-async-task` | HIGH | logic | C# | Avoid async void - use async Task | `code_cleaner/languages/csharp_analyzer.py:92` |
| `logic/avoid-unwrap-use-proper-error-handling` | MEDIUM | logic | Rust | Avoid unwrap() - use proper error handling | `code_cleaner/languages/rust_analyzer.py:104` |
| `logic/bare-clause-catches-all-exceptions` | MEDIUM | logic | Python | Bare 'except' clause catches all exceptions | `code_cleaner/languages/python_analyzer.py:143` |
| `logic/catching-all-exceptions-be-more-specific` | MEDIUM | logic | C++ | Catching all exceptions - be more specific | `code_cleaner/languages/cpp_analyzer.py:78` |
| `logic/catching-generic-exception-be-more-specific` | MEDIUM | logic | C#, Java | Catching generic Exception - be more specific | `code_cleaner/languages/csharp_analyzer.py:84 (+1)` |
| `logic/console-log-should-be-removed-for-production` | LOW | logic | JavaScript, TypeScript | console.log() should be removed for production | `code_cleaner/languages/javascript_analyzer.py:116` |
| `logic/console-writeline-use-logging-framework` | LOW | logic | C# | Console.WriteLine - use logging framework | `code_cleaner/languages/csharp_analyzer.py:87` |
| `logic/defer-in-loop-defers-execute-after-function-exits` | HIGH | logic | Go | defer in loop - defers execute after function exits | `code_cleaner/languages/go_analyzer.py:118` |
| `logic/delete-update-without-where-affects-all-rows` | HIGH | logic | SQL, tree-sitter langs | DELETE/UPDATE without WHERE affects all rows | `code_cleaner/core/ts_rules.py:237 (+1)` |
| `logic/empty-catch-block-swallows-errors` | HIGH | logic | JavaScript, TypeScript | Empty catch block swallows errors | `code_cleaner/languages/javascript_analyzer.py:124` |
| `logic/empty-catch-block-swallows-exceptions` | HIGH | logic | C#, C++, Java | Empty catch block swallows exceptions | `code_cleaner/languages/cpp_analyzer.py:74 (+2)` |
| `logic/empty-rescue-block-swallows-errors-silently` | HIGH | logic | Ruby | Empty rescue block swallows errors silently | `code_cleaner/languages/ruby_analyzer.py:103` |
| `logic/error-explicitly-ignored-with` | MEDIUM | logic | Go | Error explicitly ignored with _ | `code_cleaner/languages/go_analyzer.py:105` |
| `logic/error-not-checked` | HIGH | logic | Go | Error not checked | `code_cleaner/languages/go_analyzer.py:95` |
| `logic/error-return-value-not-checked` | MEDIUM | logic | Go | Error return value not checked | `code_cleaner/languages/go_analyzer.py:100` |
| `logic/global-variable-usage-avoid-if-possible` | MEDIUM | logic | Ruby | Global variable usage - avoid if possible | `code_cleaner/languages/ruby_analyzer.py:114` |
| `logic/goroutine-without-synchronization` | MEDIUM | logic | Go | Goroutine without synchronization | `code_cleaner/languages/go_analyzer.py:125` |
| `logic/image-missing-alt-attribute` | MEDIUM | logic | HTML | Image missing alt attribute (accessibility) | `code_cleaner/languages/html_analyzer.py:68` |
| `logic/infinite-loop-without-break-or-return` | MEDIUM | logic | Rust | Infinite loop without break or return | `code_cleaner/languages/rust_analyzer.py:118` |
| `logic/input-without-associated-label` | LOW | logic | HTML | Input without associated label (accessibility) | `code_cleaner/languages/html_analyzer.py:80` |
| `logic/missing-character-encoding-declaration` | LOW | logic | HTML | Missing character encoding declaration | `code_cleaner/languages/html_analyzer.py:94` |
| `logic/missing-in` | LOW | logic | HTML | Missing <title> in <head> | `code_cleaner/languages/html_analyzer.py:90` |
| `logic/missing-lang-attribute-on` | MEDIUM | logic | HTML | Missing lang attribute on <html> | `code_cleaner/languages/html_analyzer.py:86` |
| `logic/missing-viewport-meta-tag` | LOW | logic | HTML | Missing viewport meta tag (mobile responsiveness) | `code_cleaner/languages/html_analyzer.py:98` |
| `logic/modifier-silently-swallows-errors` | MEDIUM | logic | Ruby | 'rescue nil' modifier silently swallows errors | `code_cleaner/languages/ruby_analyzer.py:98` |
| `logic/multiple-tags-should-be-one-per-page` | LOW | logic | HTML | Multiple <h1> tags ({len(h1)}) - should be one per page | `code_cleaner/languages/html_analyzer.py:105` |
| `logic/not-in-returns-no-rows-if-the-subquery-yields-a-null` | MEDIUM | logic | SQL | NOT IN (subquery) returns no rows if the subquery yields a NULL | `code_cleaner/languages/sql_analyzer.py:142` |
| `logic/panic-in-library-code-return-result-instead` | LOW | logic | Rust | panic!() in library code - return Result instead | `code_cleaner/languages/rust_analyzer.py:111` |
| `logic/panic-should-be-avoided-in-library-code` | LOW | logic | Go | panic() should be avoided in library code | `code_cleaner/languages/go_analyzer.py:112` |
| `logic/rescue-exception-catches-system-exits-and-interrupts` | HIGH | logic | Ruby | rescue Exception catches system exits and interrupts | `code_cleaner/languages/ruby_analyzer.py:94` |
| `logic/rescue-without-exception-class-is-too-broad` | LOW | logic | Ruby | rescue without exception class is too broad | `code_cleaner/languages/ruby_analyzer.py:90` |
| `logic/string-compared-with-use-equals` | MEDIUM | logic | Java | String compared with ==/!= - use .equals() | `code_cleaner/languages/java_analyzer.py:105` |
| `logic/system-out-err-printing-use-a-logging-framework` | LOW | logic | Java | System.out/err printing - use a logging framework | `code_cleaner/languages/java_analyzer.py:97` |
| `logic/unimplemented-todo-should-be-replaced-before-release` | MEDIUM | logic | Rust | unimplemented!/todo! should be replaced before release | `code_cleaner/languages/rust_analyzer.py:114` |
| `logic/unreachable-code-after-*-statement` | HIGH | logic | Python | Unreachable code after {kind} statement | `code_cleaner/languages/python_analyzer.py:158` |
| `logic/use-is-null-is-not-null-instead-of-null` | HIGH | logic | SQL, tree-sitter langs | Use IS NULL / IS NOT NULL instead of = NULL | `code_cleaner/core/ts_rules.py:257 (+1)` |
| `logic/use-strict-equality-instead-of` | MEDIUM | logic | JavaScript, TypeScript | Use strict equality (===/!==) instead of ==/!= | `code_cleaner/languages/javascript_analyzer.py:108` |
| `logic/variable-assigned-but-never-used` | LOW | logic | Python | Variable '{var}' assigned but never used | `code_cleaner/languages/python_analyzer.py:193` |
| `performance/boxing-detected-avoid-object-for-value-types` | LOW | performance | C# | Boxing detected - avoid object for value types | `code_cleaner/languages/csharp_analyzer.py:114` |
| `performance/clone-in-loop-expensive-operation` | LOW | performance | Rust | clone() in loop - expensive operation | `code_cleaner/languages/rust_analyzer.py:130` |
| `performance/deep-nesting-of-subqueries` | MEDIUM | performance | SQL | Deep nesting of subqueries (depth {best}) | `code_cleaner/languages/sql_analyzer.py:218` |
| `performance/dom-query-in-loop-cache-the-element` | MEDIUM | performance | JavaScript, TypeScript | DOM query in loop - cache the element | `code_cleaner/languages/javascript_analyzer.py:140` |
| `performance/function-*-on-a-column-in-where-prevents-index-usage` | MEDIUM | performance | SQL | Function {fm.group(1)}() on a column in WHERE prevents index usage | `code_cleaner/languages/sql_analyzer.py:189` |
| `performance/like-with-leading-prevents-index-usage` | MEDIUM | performance | SQL | LIKE with leading % prevents index usage | `code_cleaner/languages/sql_analyzer.py:199` |
| `performance/pass-by-value-of-consider-const-reference` | LOW | performance | C++ | Pass by value of '{p}' - consider const reference | `code_cleaner/languages/cpp_analyzer.py:97` |
| `performance/pattern-compilation-in-loop` | MEDIUM | performance | Java | Pattern compilation in loop | `code_cleaner/languages/java_analyzer.py:125` |
| `performance/potential-cartesian-join-comma-joined-tables-without-where` | HIGH | performance | SQL, tree-sitter langs | Potential cartesian join - comma-joined tables without WHERE | `code_cleaner/core/ts_rules.py:247 (+1)` |
| `performance/redundant-to-string-calls` | LOW | performance | Rust | Redundant to_string() calls | `code_cleaner/languages/rust_analyzer.py:134` |
| `performance/redundant-type-conversion` | LOW | performance | Go | Redundant type conversion | `code_cleaner/languages/go_analyzer.py:151` |
| `performance/statement-function-mutates-module-state` | LOW | performance | Python | 'global' statement - function mutates module state | `code_cleaner/languages/python_analyzer.py:244` |
| `performance/string-concatenation-in-loop-use-instead-of` | MEDIUM | performance | Ruby | String concatenation in loop - use << instead of += | `code_cleaner/languages/ruby_analyzer.py:145` |
| `performance/string-concatenation-in-loop-use-list-and-join` | MEDIUM | performance | Python | String concatenation in loop - use list and join() | `code_cleaner/languages/python_analyzer.py:223` |
| `performance/string-concatenation-in-loop-use-stringbuilder` | MEDIUM | performance | C#, Java | String concatenation in loop - use StringBuilder | `code_cleaner/languages/csharp_analyzer.py:107 (+1)` |
| `performance/string-concatenation-in-loop-use-strings-builder` | MEDIUM | performance | Go | String concatenation in loop - use strings.Builder | `code_cleaner/languages/go_analyzer.py:141` |
| `performance/synchronous-operation-blocks-event-loop` | MEDIUM | performance | JavaScript, TypeScript | Synchronous operation blocks event loop | `code_cleaner/languages/javascript_analyzer.py:149` |
| `performance/synchronous-script-in-blocks-rendering` | LOW | performance | HTML | Synchronous script in <head> blocks rendering | `code_cleaner/languages/html_analyzer.py:129` |
| `performance/use-flat-map-instead-of-map-flatten` | LOW | performance | Ruby | Use flat_map instead of map.flatten | `code_cleaner/languages/ruby_analyzer.py:134` |
| `performance/use-reverse-each-instead-of-reverse-each` | LOW | performance | Ruby | Use reverse_each instead of reverse.each | `code_cleaner/languages/ruby_analyzer.py:152` |
| `performance/wrapping-in-some-then-immediately-unwrapping` | LOW | performance | Rust | Wrapping in Some() then immediately unwrapping | `code_cleaner/languages/rust_analyzer.py:150` |
| `security/buffer-overflow-risk` | HIGH | security | C++ | Buffer overflow risk: strcpy() - use strncpy/strlcpy or std::string · Buffer overflow risk: strcat() - use strncat/strlcat or std::string | `code_cleaner/languages/cpp_analyzer.py:26 (+1)` |
| `security/command-execution-detected` | CRITICAL / HIGH / MEDIUM | security | Go | Command execution detected | `code_cleaner/languages/go_analyzer.py:171` |
| `security/command-execution-validate-inputs` | HIGH / MEDIUM | security | Rust | Command execution - validate inputs | `code_cleaner/languages/rust_analyzer.py:175` |
| `security/command-execution-via-*` | CRITICAL / HIGH / MEDIUM | security | Java | Command execution via {name} | `code_cleaner/languages/java_analyzer.py:155` |
| `security/command-execution-with-*` | CRITICAL / MEDIUM | security | Ruby | Command execution with {call} | `code_cleaner/languages/ruby_analyzer.py:178` |
| `security/command-execution-with-*-injection-risk` | CRITICAL / MEDIUM | security | Ruby | Command execution with {call} - injection risk | `code_cleaner/languages/ruby_analyzer.py:178` |
| `security/command-injection-risk` | CRITICAL / HIGH / MEDIUM | security | C#, C++, Go, Java | Command injection risk ({m.group(1)} with non-literal arguments) · Command injection risk (Process.Start with non-literal arguments) · Command injection risk (+1 variants) | `code_cleaner/languages/cpp_analyzer.py:136 (+3)` |
| `security/command-injection-risk-subprocess-with-shell-true` | CRITICAL / HIGH | security | Python | Command injection risk - subprocess with shell=True | `code_cleaner/languages/python_analyzer.py:296` |
| `security/dangerous-procedure-*-allows-os-command-execution` | varies | security | SQL | Dangerous procedure {proc.lower()} allows OS command execution | `code_cleaner/languages/sql_analyzer.py:273` |
| `security/dangerous-use-of-eval` | CRITICAL | security | JavaScript, TypeScript, Python | Dangerous use of eval() | `code_cleaner/languages/javascript_analyzer.py:23 (+1)` |
| `security/dangerous-use-of-exec` | CRITICAL | security | Python | Dangerous use of exec() | `code_cleaner/languages/python_analyzer.py:24` |
| `security/dynamic-code-execution` | HIGH | security | JavaScript, TypeScript | Dynamic code execution (Function constructor) | `code_cleaner/languages/javascript_analyzer.py:24` |
| `security/dynamic-dispatch-on-user-input` | HIGH | security | Ruby | Dynamic dispatch on user input | `code_cleaner/languages/ruby_analyzer.py:204` |
| `security/dynamic-import-detected` | HIGH | security | Python | Dynamic import detected | `code_cleaner/languages/python_analyzer.py:25` |
| `security/dynamic-sql-built-by-concatenation-and-executed-sql-injectio` | CRITICAL | security | SQL | Dynamic SQL built by concatenation and executed - SQL injection risk | `code_cleaner/languages/sql_analyzer.py:238` |
| `security/eval-is-extremely-dangerous` | CRITICAL / HIGH | security | Ruby | eval() is extremely dangerous | `code_cleaner/languages/ruby_analyzer.py:169` |
| `security/ffi-boundary-ensure-safety-invariants` | LOW | security | Rust | FFI boundary - ensure safety invariants | `code_cleaner/languages/rust_analyzer.py:181` |
| `security/file-operation-with-unwrap-handle-errors-properly` | LOW | security | Rust | File operation with unwrap() - handle errors properly | `code_cleaner/languages/rust_analyzer.py:187` |
| `security/file-path-built-by-concatenation-path-traversal-risk` | MEDIUM | security | Java | File path built by concatenation - path traversal risk | `code_cleaner/languages/java_analyzer.py:27` |
| `security/format-string-vulnerability-non-literal-format-string` | HIGH | security | C++ | Format string vulnerability - non-literal format string | `code_cleaner/languages/cpp_analyzer.py:124` |
| `security/gets-cannot-be-used-safely-use-fgets` | CRITICAL | security | C++ | gets() cannot be used safely - use fgets() | `code_cleaner/languages/cpp_analyzer.py:25` |
| `security/grant-all-gives-excessive-permissions` | HIGH | security | SQL | GRANT ALL gives excessive permissions | `code_cleaner/languages/sql_analyzer.py:259` |
| `security/granting-to-public-exposes-to-all-users` | HIGH | security | SQL | Granting to PUBLIC exposes to all users | `code_cleaner/languages/sql_analyzer.py:263` |
| `security/hardcoded-*` | HIGH | security | C-family, JavaScript, TypeScript, Python | Hardcoded {kind} | `code_cleaner/core/cfamily.py:207 (+2)` |
| `security/hardcoded-connection-string-password` | HIGH | security | C# | Hardcoded connection string password | `code_cleaner/languages/csharp_analyzer.py:132` |
| `security/html-raw-bypasses-output-encoding` | MEDIUM | security | C# | Html.Raw bypasses output encoding | `code_cleaner/languages/csharp_analyzer.py:33` |
| `security/html-safe-raw-disables-output-escaping-xss-risk` | MEDIUM | security | Ruby | html_safe/raw disables output escaping - XSS risk | `code_cleaner/languages/ruby_analyzer.py:207` |
| `security/http-without-tls-unencrypted-connection` | LOW | security | Go | HTTP without TLS - unencrypted connection | `code_cleaner/languages/go_analyzer.py:202` |
| `security/iframe-without-sandbox-attribute` | LOW | security | HTML | iframe without sandbox attribute | `code_cleaner/languages/html_analyzer.py:156` |
| `security/information-exposure-via-printstacktrace` | LOW | security | Java | Information exposure via printStackTrace() | `code_cleaner/languages/java_analyzer.py:26` |
| `security/inline-*-event-handler-xss-risk-blocks-strict-csp` | LOW | security | HTML | Inline {attr} event handler - XSS risk / blocks strict CSP | `code_cleaner/languages/html_analyzer.py:141` |
| `security/input-validation-disabled` | HIGH | security | C# | Input validation disabled | `code_cleaner/languages/csharp_analyzer.py:31` |
| `security/java-util-random-is-not-cryptographically-secure-use-securer` | LOW | security | Java | java.util.Random is not cryptographically secure - use SecureRandom for security | `code_cleaner/languages/java_analyzer.py:25` |
| `security/javascript-url-in-*` | MEDIUM | security | HTML | javascript: URL in {attr} | `code_cleaner/languages/html_analyzer.py:147` |
| `security/marshal-load-on-untrusted-data-allows-code-execution` | HIGH | security | Ruby | Marshal.load on untrusted data allows code execution | `code_cleaner/languages/ruby_analyzer.py:196` |
| `security/mass-assignment-vulnerability` | HIGH | security | Ruby | Mass assignment vulnerability | `code_cleaner/languages/ruby_analyzer.py:188` |
| `security/math-rand-is-not-cryptographically-secure` | LOW | security | Go | math/rand is not cryptographically secure | `code_cleaner/languages/go_analyzer.py:194` |
| `security/os-command-execution` | HIGH | security | Python | OS command execution (os.system) · OS command execution (os.popen) | `code_cleaner/languages/python_analyzer.py:31 (+1)` |
| `security/post-form-without-visible-csrf-token` | MEDIUM | security | HTML | POST form without visible CSRF token | `code_cleaner/languages/html_analyzer.py:177` |
| `security/potential-path-traversal-file-path-built-from-input` | MEDIUM | security | Go | Potential path traversal - file path built from input | `code_cleaner/languages/go_analyzer.py:179` |
| `security/potential-sql-injection-query-built-by-string-concatenation` | CRITICAL / HIGH | security | JavaScript, TypeScript | Potential SQL injection - query built by string concatenation | `code_cleaner/languages/javascript_analyzer.py:186` |
| `security/potential-sql-injection-query-built-from-dynamic-string` | CRITICAL / HIGH | security | Python | Potential SQL injection - query built from dynamic string | `code_cleaner/languages/python_analyzer.py:316` |
| `security/potential-xss` | HIGH | security | JavaScript, TypeScript | Potential XSS (dangerouslySetInnerHTML) | `code_cleaner/languages/javascript_analyzer.py:28` |
| `security/process-execution` | CRITICAL / HIGH | security | C# | Process execution (Process.Start) | `code_cleaner/languages/csharp_analyzer.py:137` |
| `security/raw-pointer-usage-requires-unsafe` | MEDIUM | security | Rust | Raw pointer usage - requires unsafe | `code_cleaner/languages/rust_analyzer.py:168` |
| `security/rendering-user-input-xss-path-traversal-risk` | HIGH | security | Ruby | Rendering user input - XSS/path traversal risk | `code_cleaner/languages/ruby_analyzer.py:200` |
| `security/scanf-without-width-buffer-overflow-risk` | MEDIUM | security | C++ | scanf("%s") without width - buffer overflow risk | `code_cleaner/languages/cpp_analyzer.py:29` |
| `security/script-loaded-over-plain-http` | MEDIUM | security | HTML | Script loaded over plain HTTP | `code_cleaner/languages/html_analyzer.py:159` |
| `security/sensitive-data-in-web-storage` | MEDIUM | security | JavaScript, TypeScript | Sensitive data in Web Storage (unencrypted, readable by any script) | `code_cleaner/languages/javascript_analyzer.py:179` |
| `security/shell-command-execution` | CRITICAL / HIGH | security | C++, JavaScript, TypeScript | Shell command execution ({m.group(1)}) · Shell command execution | `code_cleaner/languages/cpp_analyzer.py:136 (+1)` |
| `security/shell-command-execution-injection-risk` | HIGH / MEDIUM | security | Rust | Shell command execution - injection risk | `code_cleaner/languages/rust_analyzer.py:175` |
| `security/shelve-uses-pickle-unsafe-for-untrusted-data` | MEDIUM | security | Python | shelve uses pickle - unsafe for untrusted data | `code_cleaner/languages/python_analyzer.py:30` |
| `security/sp-executesql-on-a-concatenated-string-without-parameters` | HIGH | security | SQL | sp_executesql on a concatenated string without parameters | `code_cleaner/languages/sql_analyzer.py:244` |
| `security/sql-injection-risk-in-query` | CRITICAL | security | Ruby | SQL injection risk in query | `code_cleaner/languages/ruby_analyzer.py:184` |
| `security/sql-injection-risk-query-built-with-concatenation-sprintf` | CRITICAL / HIGH | security | Go | SQL injection risk - query built with concatenation/Sprintf | `code_cleaner/languages/go_analyzer.py:188` |
| `security/sql-injection-risk-query-built-with-format` | CRITICAL / HIGH | security | Rust | SQL injection risk - query built with format! | `code_cleaner/languages/rust_analyzer.py:192` |
| `security/sql-injection-risk-use-parameters` | CRITICAL / HIGH | security | C#, tree-sitter langs | SQL injection risk - use parameters | `code_cleaner/core/ts_rules.py:199 (+1)` |
| `security/sql-injection-risk-use-preparedstatement-with-parameters` | CRITICAL / HIGH | security | Java | SQL injection risk - use PreparedStatement with parameters | `code_cleaner/languages/java_analyzer.py:164` |
| `security/string-passed-to-*-is-evaluated-as-code` | MEDIUM | security | JavaScript, TypeScript | String passed to {STRING_TIMER.search(line).group(1)}() is evaluated as code | `code_cleaner/languages/javascript_analyzer.py:175` |
| `security/system-random-is-not-cryptographically-secure-use-randomnumb` | LOW | security | C# | System.Random is not cryptographically secure - use RandomNumberGenerator for security | `code_cleaner/languages/csharp_analyzer.py:28` |
| `security/target-without-rel` | LOW | security | HTML | target='_blank' without rel='noopener' (security risk) | `code_cleaner/languages/html_analyzer.py:152` |
| `security/tls-certificate-verification-disabled` | HIGH | security | Go | TLS certificate verification disabled | `code_cleaner/languages/go_analyzer.py:175` |
| `security/transmute-is-extremely-dangerous-type-safety-bypassed` | HIGH | security | Rust | transmute is extremely dangerous - type safety bypassed | `code_cleaner/languages/rust_analyzer.py:165` |
| `security/unbounded-sprintf-use-snprintf` | MEDIUM | security | C++ | Unbounded sprintf - use snprintf | `code_cleaner/languages/cpp_analyzer.py:28` |
| `security/unencrypted-database-connection` | HIGH | security | SQL | Unencrypted database connection | `code_cleaner/languages/sql_analyzer.py:267` |
| `security/unsafe-block-detected-bypasses-rust-s-safety-guarantees` | HIGH | security | Rust | unsafe block detected - bypasses Rust's safety guarantees | `code_cleaner/languages/rust_analyzer.py:161` |
| `security/unsafe-deserialization` | HIGH | security | C#, Java, Python | Unsafe deserialization (insecure formatter) · Unsafe deserialization · Unsafe deserialization (pickle) (+1 variants) | `code_cleaner/languages/csharp_analyzer.py:24 (+5)` |
| `security/unsafe-document-write` | HIGH | security | JavaScript, TypeScript | Unsafe document.write() | `code_cleaner/languages/javascript_analyzer.py:27` |
| `security/unsafe-json-deserialization` | HIGH | security | C# | Unsafe JSON deserialization (TypeNameHandling) | `code_cleaner/languages/csharp_analyzer.py:26` |
| `security/unsafe-package-used-breaks-type-safety` | MEDIUM | security | Go | unsafe package used - breaks type safety | `code_cleaner/languages/go_analyzer.py:198` |
| `security/unsafe-yaml-loading` | HIGH | security | Python | Unsafe YAML loading | `code_cleaner/languages/python_analyzer.py:309` |
| `security/weak-hash-algorithm` | MEDIUM | security | Java | Weak hash algorithm (MD5/SHA-1) | `code_cleaner/languages/java_analyzer.py:149` |
| `security/xss-risk` | HIGH | security | C# | XSS risk (InnerHtml assignment) | `code_cleaner/languages/csharp_analyzer.py:30` |
| `security/xss-risk-with-allowhtml` | MEDIUM | security | C# | XSS risk with AllowHtml | `code_cleaner/languages/csharp_analyzer.py:32` |
| `security/xss-risk-with-innerhtml` | HIGH | security | JavaScript, TypeScript | XSS risk with innerHTML | `code_cleaner/languages/javascript_analyzer.py:25` |
| `security/xss-risk-with-insertadjacenthtml` | HIGH | security | JavaScript, TypeScript | XSS risk with insertAdjacentHTML() | `code_cleaner/languages/javascript_analyzer.py:26` |
| `security/yaml-load-is-unsafe-allows-code-execution` | HIGH | security | Ruby | YAML.load is unsafe - allows code execution | `code_cleaner/languages/ruby_analyzer.py:192` |
| `syntax/*-block-missing` | HIGH | syntax | Ruby | {tree['unclosed']} block(s) missing 'end' (likely syntax error) | `code_cleaner/languages/ruby_analyzer.py:51` |
| `syntax/avoid-select-specify-columns-explicitly` | MEDIUM | syntax | SQL, tree-sitter langs | Avoid SELECT * - specify columns explicitly | `code_cleaner/core/ts_rules.py:270 (+1)` |
| `syntax/closing-without-matching-opening-tag` | LOW | syntax | HTML | Closing </{el['tag']}> without matching opening tag | `code_cleaner/languages/html_analyzer.py:52` |
| `syntax/constant-should-be-screaming-snake-case` | LOW | syntax | Rust | Constant should be SCREAMING_SNAKE_CASE | `code_cleaner/languages/rust_analyzer.py:84` |
| `syntax/deprecated-tag` | LOW | syntax | HTML | Deprecated <{el['tag']}> tag | `code_cleaner/languages/html_analyzer.py:58` |
| `syntax/esprima-could-not-parse-this-file` | CRITICAL / LOW | syntax | JavaScript, TypeScript | esprima could not parse this file (it supports up to ES2017): {tree['parse_error']} | `code_cleaner/languages/javascript_analyzer.py:66` |
| `syntax/exported-*-should-have-comment` | LOW | syntax | Go | Exported {m.group(1)} '{m.group(2)}' should have comment | `code_cleaner/languages/go_analyzer.py:69` |
| `syntax/header-file-missing-include-guard-or-pragma-once` | MEDIUM | syntax | C++ | Header file missing include guard or #pragma once | `code_cleaner/languages/cpp_analyzer.py:59` |
| `syntax/javalang-could-not-parse-this-file` | CRITICAL / LOW | syntax | Java | javalang could not parse this file (snippet or syntax newer than Java 8): {tree['parse_error']} | `code_cleaner/languages/java_analyzer.py:53` |
| `syntax/missing-curly-braces-after-control-statement` | LOW | syntax | C-family | Missing curly braces after control statement | `code_cleaner/core/cfamily.py:153` |
| `syntax/missing-doctype-declaration` | LOW | syntax | HTML | Missing DOCTYPE declaration | `code_cleaner/languages/html_analyzer.py:40` |
| `syntax/missing-root-element` | LOW | syntax | HTML | Missing <html> root element | `code_cleaner/languages/html_analyzer.py:45` |
| `syntax/missing-section` | LOW | syntax | HTML | Missing <head> section · Missing <body> section | `code_cleaner/languages/html_analyzer.py:45` |
| `syntax/mixed-tabs-and-spaces-in-indentation` | MEDIUM | syntax | Python | Mixed tabs and spaces in indentation | `code_cleaner/languages/python_analyzer.py:126` |
| `syntax/public-item-missing-documentation` | LOW | syntax | Rust | Public item missing documentation | `code_cleaner/languages/rust_analyzer.py:89` |
| `syntax/reserved-word-used-as-column-name` | MEDIUM | syntax | SQL | Reserved word '{first.group(1)}' used as column name | `code_cleaner/languages/sql_analyzer.py:100` |
| `syntax/reserved-word-used-as-identifier` | MEDIUM | syntax | SQL | Reserved word '{m.group(1)}' used as identifier | `code_cleaner/languages/sql_analyzer.py:83` |
| `syntax/struct-name-should-be-pascalcase` | LOW | syntax | Rust | Struct name should be PascalCase | `code_cleaner/languages/rust_analyzer.py:80` |
| `syntax/syntax-error` | CRITICAL / HIGH / LOW | syntax | Java, JavaScript, TypeScript, Python | Syntax error: {tree['parse_error']} · Syntax error: {tree['error']} | `code_cleaner/languages/java_analyzer.py:53 (+2)` |
| `syntax/unbalanced-braces` | HIGH | syntax | Rust | Unbalanced braces (likely syntax error) | `code_cleaner/languages/rust_analyzer.py:47` |
| `syntax/unbalanced-braces-brackets-parentheses` | HIGH | syntax | C#, C++, Java, JavaScript, TypeScript | Unbalanced braces/brackets/parentheses (likely syntax error) | `code_cleaner/languages/cpp_analyzer.py:51 (+3)` |
| `syntax/unbalanced-braces-parentheses` | HIGH | syntax | Go | Unbalanced braces/parentheses (likely syntax error) | `code_cleaner/languages/go_analyzer.py:48` |
| `syntax/unclosed-tag` | MEDIUM | syntax | HTML | Unclosed <{el['tag']}> tag | `code_cleaner/languages/html_analyzer.py:48` |
| `syntax/unused-import` | MEDIUM | syntax | Go | Unused import: {imp['path']} | `code_cleaner/languages/go_analyzer.py:59` |
| `syntax/unused-variable-prefix-with-if-intentional` | MEDIUM | syntax | Rust | Unused variable '{name}' - prefix with _ if intentional | `code_cleaner/languages/rust_analyzer.py:61` |
| `syntax/use-or-instead-of` | LOW | syntax | JavaScript, TypeScript | Use 'let' or 'const' instead of 'var' | `code_cleaner/languages/javascript_analyzer.py:90` |
| `syntax/variable-doesn-t-need-to-be-mutable` | LOW | syntax | Rust | Variable '{name}' doesn't need to be mutable | `code_cleaner/languages/rust_analyzer.py:74` |

