"""
Code Cleaner - tests for TypeScript (.ts / .tsx) support
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - TypeScript support

    python -m unittest tests.test_typescript -v

Tree-sitter tests are skipped when the TypeScript grammar is not installed; the pattern-based
tests always run (they force tree_sitter=False).
"""

import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import CodeCleaner, Language, IssueSeverity, cli, detect_language   # noqa: E402
from code_cleaner.core import treesitter                                              # noqa: E402

TS = Language.TYPESCRIPT
FB = CodeCleaner(config={'tree_sitter': False})
CRIT = IssueSeverity.CRITICAL


def ts_ok():
    return treesitter.available('typescript') and treesitter.available('tsx') and \
        CodeCleaner().config.use_tree_sitter()


def src(s):
    return textwrap.dedent(s).lstrip('\n')


def rules(r):
    return [(i.line, i.effective_rule_id) for i in r.issues]


HANDLER = src('''
    import express, { Request, Response } from "express";
    import { exec } from "child_process";

    const app = express();

    app.get("/run", (req: Request, res: Response): void => {
      const cmd: string = req.query.cmd as string;
      exec(cmd);
      res.send("ok");
    });
''')

SAFE = src('''
    import { Pool } from "pg";

    /** Load a user by id with a parameterized query. */
    export async function load(pool: Pool, id: string): Promise<unknown> {
      return pool.query("SELECT name FROM users WHERE id = $1", [id]);
    }
''')


class TestDetection(unittest.TestCase):

    def test_extensions(self):
        for ext in ('.ts', '.tsx', '.mts', '.cts', '.TS'):
            self.assertEqual(detect_language('a/b' + ext), TS, ext)
        self.assertEqual(detect_language('x.js'), Language.JAVASCRIPT)

    def test_cli_analyzes_ts_and_tsx(self):
        with tempfile.TemporaryDirectory() as d:
            for name, body in (('t3.ts', HANDLER), ('view.tsx', 'export const V = () => <div>hi</div>;\n')):
                with open(os.path.join(d, name), 'w', encoding='utf-8') as fh:
                    fh.write(body)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(['analyze', d, '--format', 'json'])
            self.assertNotIn('unknown file type', err.getvalue())
            data = json.loads(out.getvalue())
            self.assertEqual(sorted(os.path.basename(f['file']) for f in data['files']), ['t3.ts', 'view.tsx'])
            self.assertEqual({f['language'] for f in data['files']}, {'typescript'})
            self.assertEqual(code, 0)

    def test_pyproject_extra_has_the_grammar(self):
        text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('"tree-sitter-typescript>=0.23"', text)


class Shared:
    """Runs on the tree-sitter path (TestTreeSitter) and the pattern-based path (TestFallback)."""

    cc = None

    def run_ts(self, code, path=''):
        return self.cc.analyze(src(code) if code.startswith('\n') else code, TS, path)

    def test_javascript_rules_apply(self):
        r = self.run_ts('''
            function render(userInput: string): void {
                eval(userInput);
                if (userInput == "1") { console.log(userInput); }
            }
        ''')
        found = rules(r)
        self.assertIn((2, 'security/dangerous-use-of-eval'), found)
        self.assertIn((3, 'logic/use-strict-equality-instead-of'), found)

    def test_express_handler_taint_with_types(self):
        r = self.cc.analyze(HANDLER, TS, 'app.ts')
        hits = [i for i in r.issues if i.effective_rule_id == 'taint-command-injection']
        self.assertEqual([i.line for i in hits], [8], rules(r))
        self.assertEqual(hits[0].severity, CRIT)
        self.assertEqual(hits[0].trace[0]['line'], 7)

    def test_parameterized_query_is_clean(self):
        r = self.cc.analyze(SAFE, TS, 'db.ts')
        self.assertFalse([i for i in r.issues if i.severity in (CRIT, IssueSeverity.HIGH)], rules(r))
        self.assertGreaterEqual(r.quality_score, 90)

    def test_type_annotations_do_not_trip_rules(self):
        r = self.run_ts('''
            type Handler = (input: string) => Promise<void>;
            interface Opts { retries?: number; readonly name: string; }
            export abstract class Base<T extends object> implements Opts {
              public readonly name: string = "x";
              protected constructor(private readonly items: Map<string, T[]>) { super(); }
              abstract run(): void;
            }
            export enum Color { Red, Green }
            export const pick = <K extends keyof Opts>(o: Opts, k: K): Opts[K] => o[k];
        ''')
        self.assertFalse([i for i in r.issues if i.severity in (CRIT, IssueSeverity.HIGH)], rules(r))

    def test_functions_found(self):
        tree = self.cc.analyzers[TS].parser.parse(src('''
            export function first<T>(xs: T[]): T | undefined {
              return xs[0];
            }
            const typed = async (a: number, b?: string): Promise<number> => {
              return a;
            };
            class Box {
              public static async load<T>(id: string): Promise<T> {
                return fetchIt(id);
              }
            }
        '''))
        names = {f['name'] for f in self.cc.analyzers[TS].parser.get_functions(tree)}
        self.assertTrue({'first', 'typed', 'load'} <= names, names)

    def test_ts_ignore_rule(self):
        r = self.run_ts('// @ts-ignore\nconst a: number = "x" as unknown as number;\n/* @ts-nocheck */\n')
        self.assertEqual([i.line for i in r.issues if i.effective_rule_id == 'typescript-ts-ignore'], [1, 3])
        self.assertEqual(r.issues[0].severity, IssueSeverity.LOW)

    def test_explicit_any_is_a_style_rule(self):
        code = 'export function f(a: any): string {\n  return (a as any).name;\n}\n'
        self.assertFalse([i for i in self.run_ts(code).issues if i.effective_rule_id == 'typescript-explicit-any'])
        styled = CodeCleaner(config={'style_rules': True, 'tree_sitter': self.cc.config.tree_sitter})
        hits = [i for i in styled.analyze(code, TS).issues if i.effective_rule_id == 'typescript-explicit-any']
        self.assertEqual([i.line for i in hits], [1, 2])
        self.assertTrue(all(i.severity == IssueSeverity.INFO for i in hits))

    def test_unused_function_ignores_exports_and_methods(self):
        r = self.run_ts('''
            export function used(): number { return 1; }
            function dead(): number { return 2; }
            export class C {
              constructor(private n: number) {}
              public get(): number { return this.n; }
            }
        ''')
        self.assertEqual([i.line for i in r.issues if i.effective_rule_id == 'ai-unused-function'], [2], rules(r))

    def test_ai_checks_run(self):
        r = self.run_ts('export function f(): void {\n  debugger;\n  throw new Error("not implemented");\n}\n')
        ids = {i.effective_rule_id for i in r.issues}
        self.assertTrue({'ai-debugger', 'ai-not-implemented'} <= ids, ids)


class TestFallback(Shared, unittest.TestCase):
    cc = FB

    def test_no_tree_sitter_syntax_heuristic(self):
        r = self.run_ts('function f(a: number) {\n  return (a;\n')
        self.assertTrue([i for i in r.issues if i.category.value == 'syntax' and 'Unbalanced' in i.message])


@unittest.skipUnless(ts_ok(), 'tree-sitter TypeScript grammar not installed')
class TestTreeSitter(Shared, unittest.TestCase):
    cc = CodeCleaner()

    def test_grammar_per_extension(self):
        an = self.cc.analyzers[TS]
        self.assertEqual(an.tree_sitter_grammar('', 'a.ts'), 'typescript')
        self.assertEqual(an.tree_sitter_grammar('', 'a.tsx'), 'tsx')
        self.assertEqual(an.tree_sitter_grammar('const v = <b>x</b>;', ''), 'tsx')
        self.assertEqual(an.tree_sitter_grammar('const v = <string>x;', ''), 'typescript')

    def test_tsx_and_type_assertions_parse_cleanly(self):
        tsx = 'type P = { name: string };\nexport const Hi = ({ name }: P) => <div className="x">{name}</div>;\n'
        r = self.cc.analyze(tsx, TS, 'hi.tsx')
        self.assertFalse([i for i in r.issues if i.category.value == 'syntax'], rules(r))
        r = self.cc.analyze('export const n = <number>JSON.parse("1");\n', TS, 'n.ts')
        self.assertFalse([i for i in r.issues if i.category.value == 'syntax'], rules(r))

    def test_real_syntax_error(self):
        r = self.cc.analyze('function f(a: number) {\n  return (a;\n}\n', TS, 'bad.ts')
        errs = [i for i in r.issues if i.effective_rule_id == 'ts-syntax-error']
        self.assertTrue(errs, rules(r))

    def test_unreachable_code(self):
        r = self.cc.analyze('export function f(): number {\n  return 1;\n  console.info("x");\n}\n', TS, 'u.ts')
        self.assertIn((3, 'ai-unreachable-code'), rules(r))

    def test_xss_taint_in_tsx_handler(self):
        code = src('''
            import express, { Request, Response } from "express";
            const app = express();
            app.get("/hi", (req: Request, res: Response) => {
              const name = req.query.name as string;
              res.send("<h1>" + name + "</h1>");
            });
        ''')
        r = self.cc.analyze(code, TS, 'srv.tsx')
        self.assertIn((5, 'taint-xss'), rules(r))


class TestInlineSuppression(unittest.TestCase):
    """`// code-cleaner: ignore[...]` (#2) works in TypeScript on both paths."""

    CODE = ('const a = eval(input);  // code-cleaner: ignore[security/dangerous-use-of-eval]\n'
            'const b = eval(input);\n')

    def check(self, cc):
        r = cc.analyze(self.CODE, TS)
        evals = [i.line for i in r.issues if i.effective_rule_id == 'security/dangerous-use-of-eval']
        self.assertEqual(evals, [2])
        self.assertEqual(r.metrics.get('suppressed'), 1)

    def test_fallback(self):
        self.check(FB)

    @unittest.skipUnless(ts_ok(), 'tree-sitter-typescript not installed')
    def test_tree_sitter(self):
        self.check(CodeCleaner())


class TestModuleAliases(unittest.TestCase):
    """tsconfig.json / jsconfig.json `paths` and `baseUrl` entries are project modules, not packages."""

    def analyze(self, tsconfig):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, 'src', 'lib'))
            with open(os.path.join(d, 'package.json'), 'w') as fh:
                fh.write('{"dependencies": {"express": "4"}}')
            if tsconfig is not None:
                with open(os.path.join(d, 'tsconfig.json'), 'w') as fh:
                    fh.write(tsconfig)
            p = os.path.join(d, 'src', 'app.ts')
            with open(p, 'w') as fh:
                fh.write('import express from "express";\nimport { a } from "@/lib/a";\n'
                         'import b from "lib/b";\nimport c from "left-pad-xyz";\nexport const x = [express, a, b, c];\n')
            r = CodeCleaner().analyze_file(p)
            return [i.line for i in r.issues if i.effective_rule_id == 'ai-hallucinated-import']

    def test_without_tsconfig_everything_undeclared_is_reported(self):
        self.assertEqual(self.analyze(None), [2, 3, 4])

    def test_paths_and_base_url_with_comments_and_trailing_commas(self):
        cfg = '{\n  // JSONC\n  "compilerOptions": {"baseUrl": "src", "paths": {"@/*": ["src/*"],},},\n}\n'
        self.assertEqual(self.analyze(cfg), [4])

    def test_unreadable_tsconfig_skips_the_check(self):
        self.assertEqual(self.analyze('{ not json'), [])


if __name__ == '__main__':
    unittest.main()
