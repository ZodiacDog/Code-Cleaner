"""
Code Cleaner - command line interface (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

    code-cleaner analyze PATH [PATH ...] [--format text|json|sarif] [--output FILE]
                         [--style-rules] [--enable-rule ID] [--disable-rule ID]
                         [--no-tree-sitter] [--no-taint] [--no-ai-checks] [--no-inline-suppressions]
                         [--min-score N] [--fail-on critical|high|medium|low|info|none]
                         [--known-module NAME] [--no-config]
    code-cleaner fix FILE [--provider mock|openai] [--model M] [--base-url URL]
                     [--api-key-env VAR] [--max-iterations N] [--min-score N] [--fail-on SEV]
                     [--output FILE | --in-place] [--report FILE]
    code-cleaner scrawl check FILE [FILE ...]      compile with the built-in ROSETTA v1.4 port (and rosetta)
    code-cleaner scrawl compile FILE [-o OUT]      SYNAPSE frame: hex on stdout, or binary to OUT
    code-cleaner scrawl run FILE                   run on the SCRAWL VM (needs the `rosetta` tool)
    code-cleaner scrawl toolchain                  where `rosetta` is, and how to install it
    code-cleaner version

Defaults for these options can live in [tool.code-cleaner] in pyproject.toml (see config.py);
command-line flags win over the file.

Exit codes: 0 = OK, 1 = CI gate failed (score below --min-score or a finding at/above
--fail-on; for `fix`: the code still does not pass), 2 = usage / input error.
"""

import argparse
import fnmatch
import json
import os
import sys
from typing import List, Optional, Tuple

from . import __version__, ATTRIBUTION
from .code_cleaner import CodeCleaner, detect_language
from .core.base import AnalysisResult, IssueSeverity, Language, SEVERITY_ORDER, EXTENSION_MAP
from . import output

SKIP_DIRS = {'.git', '.hg', '.svn', 'node_modules', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache',
             '.pytest_cache', 'dist', 'build', 'target', '.idea', '.vscode'}
FAIL_ON = {'critical', 'high', 'medium', 'low', 'info', 'none'}


def collect_files(paths: List[str], exclude: List[str]) -> Tuple[List[str], List[str]]:
    files, missing = [], []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith('.venv'))
                for n in sorted(names):
                    fp = os.path.join(root, n)
                    if os.path.splitext(n)[1].lower() in EXTENSION_MAP and not _excluded(fp, exclude):
                        files.append(fp)
        elif os.path.isfile(p):
            if not _excluded(p, exclude):
                files.append(p)
        else:
            missing.append(p)
    return files, missing


def _excluded(path: str, patterns: List[str]) -> bool:
    """GLOB matches the path (with or without a leading ./ or folders in front) or the file name:
    'tests/*', '*_test.go' and 'vendor/*' all work."""
    norm = os.path.normpath(path).replace(os.sep, '/')
    name = os.path.basename(norm)
    return any(fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, '*/' + pat) or fnmatch.fnmatch(name, pat)
               for pat in patterns)


def _config(args) -> dict:
    cfg = {'style_rules': args.style_rules, 'disabled_rules': args.disable_rule or [],
           'taint': not args.no_taint, 'ai_checks': not args.no_ai_checks}
    if args.enable_rule:
        cfg['enabled_rules'] = args.enable_rule
    if args.no_tree_sitter:
        cfg['tree_sitter'] = False
    if getattr(args, 'project_root', None):
        cfg['project_root'] = args.project_root
    if getattr(args, 'known_modules', None):
        cfg['known_modules'] = args.known_modules
    if getattr(args, 'no_scrawl_compiler', False):
        cfg['scrawl_compiler'] = 'off'
    if getattr(args, 'no_inline_suppressions', False):
        cfg['inline_suppressions'] = False
    return cfg


def gate(results: List[AnalysisResult], min_score: Optional[float], fail_on: str) -> List[str]:
    """Return the reasons the CI gate fails (empty = pass)."""
    reasons = []
    if min_score is not None:
        for r in results:
            if r.quality_score < min_score:
                reasons.append(f"{r.file_path}: quality {r.quality_score} < {min_score}")
    if fail_on and fail_on != 'none':
        lim = SEVERITY_ORDER[IssueSeverity(fail_on)]
        for r in results:
            n = sum(1 for i in r.issues if SEVERITY_ORDER.get(i.severity, 9) <= lim)
            if n:
                reasons.append(f"{r.file_path}: {n} finding(s) at or above {fail_on}")
    return reasons


def cmd_analyze(args) -> int:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    files, missing = collect_files(args.paths, args.exclude or [])
    for m in missing:
        print(f"code-cleaner: no such file or directory: {m}", file=sys.stderr)
    if missing and not files:
        return 2
    cleaner = CodeCleaner(config=_config(args))
    forced = Language(args.language) if args.language else None
    results, errors = [], []
    for f in files:
        lang = forced or detect_language(f)
        if lang is None:
            errors.append({'file': f, 'error': 'unknown file type'})
            continue
        try:
            results.append(cleaner.analyze_file(f, lang))
        except OSError as e:
            errors.append({'file': f, 'error': str(e)})
    for e in errors:
        print(f"code-cleaner: {e['file']}: {e['error']}", file=sys.stderr)
    skipped = {r.metrics.get('scrawl_compiler') for r in results if r.language == Language.SCRAWL}
    skipped = sorted(x for x in skipped if isinstance(x, str) and x.startswith('skipped'))
    if skipped:
        from .languages.scrawl_toolchain import INSTALL_HINT
        print(f"code-cleaner: note: SCRAWL files were checked with the built-in ROSETTA v1.4 compiler only "
              f"({skipped[0][len('skipped: '):]}); to also check them with the real compiler and run them, "
              f"{INSTALL_HINT}", file=sys.stderr)

    if args.format == 'json':
        text = output.to_json(results, errors=errors or None)
    elif args.format == 'sarif':
        text = json.dumps(output.to_sarif(results, base_dir=os.getcwd() if not args.absolute_paths else None), indent=2)
    else:
        text = output.to_text(results)
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as fh:
            fh.write(text + '\n')
    else:
        print(text)

    reasons = gate(results, args.min_score, args.fail_on)
    for r in reasons:
        print(f"code-cleaner: gate failed: {r}", file=sys.stderr)
    if missing:
        return 2
    if reasons:
        return 1
    return 2 if (errors and not results) else 0


def _provider(args):
    from .fixloop import MockProvider, OpenAICompatibleProvider
    if args.provider == 'mock':
        return MockProvider(max_fixes_per_call=args.mock_fixes_per_call)
    return OpenAICompatibleProvider(model=args.model, base_url=args.base_url, api_key_env=args.api_key_env,
                                    timeout=args.timeout)


def cmd_fix(args) -> int:
    from .fixloop import run_fix_loop
    path = args.file
    if not os.path.isfile(path):
        print(f"code-cleaner: no such file: {path}", file=sys.stderr)
        return 2
    lang = Language(args.language) if args.language else detect_language(path)
    if lang is None:
        print(f"code-cleaner: cannot detect language of {path}; use --language", file=sys.stderr)
        return 2
    with open(path, encoding='utf-8', errors='replace') as fh:
        code = fh.read()
    cleaner = CodeCleaner(config=_config(args))

    def show(it):
        print(f"iteration {it.iteration}: quality {it.quality_score}, security {it.security_grade} "
              f"({it.security_score:.0f}), {it.issues} issue(s), {it.blocking} blocking"
              f"{' - PASS' if it.passed else ''}", file=sys.stderr)

    res = run_fix_loop(code, lang, _provider(args), cleaner=cleaner, max_iterations=args.max_iterations,
                       min_score=args.min_score, fail_on=args.fail_on, file_path=path, on_iteration=show)
    print(f"stopped: {res.stopped_reason}; score history {res.score_history}; best iteration {res.best_iteration}",
          file=sys.stderr)
    if args.report:
        with open(args.report, 'w', encoding='utf-8') as fh:
            json.dump(res.to_dict(), fh, indent=2)
    if res.final_code != code:
        if args.in_place:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(res.final_code)
        elif args.output:
            with open(args.output, 'w', encoding='utf-8') as fh:
                fh.write(res.final_code)
        else:
            sys.stdout.write(res.final_code)
    return 0 if res.passed else 1


def _common(p):
    p.add_argument('--style-rules', action='store_true', help='enable opinion/style rules (always INFO)')
    p.add_argument('--enable-rule', action='append', metavar='ID', help='run only these style rules (repeatable)')
    p.add_argument('--disable-rule', action='append', metavar='ID', help='suppress findings with this rule id (repeatable)')
    p.add_argument('--no-tree-sitter', action='store_true', help='use the pattern-based analyzers only')
    p.add_argument('--no-taint', action='store_true', help='disable taint/data-flow tracking')
    p.add_argument('--no-ai-checks', action='store_true', help='disable AI-mistake checks')
    p.add_argument('--no-inline-suppressions', action='store_true',
                   help='ignore `code-cleaner: ignore[...]` comments and report every finding')
    p.add_argument('--project-root', metavar='DIR', help='folder with requirements.txt/pyproject.toml/package.json')
    p.add_argument('--known-module', dest='known_modules', action='append', metavar='NAME',
                   help='module/package name never reported as hallucinated (repeatable)')
    p.add_argument('--no-config', action='store_true',
                   help='do not read defaults from [tool.code-cleaner] in pyproject.toml')
    p.add_argument('--language', choices=[l.value for l in Language], help='force the language')
    p.add_argument('--no-scrawl-compiler', action='store_true',
                   help='SCRAWL: do not also check files with the `rosetta` compiler when it is installed')
    p.add_argument('--min-score', type=float, default=None, metavar='N', help='quality score threshold (0-100)')
    p.add_argument('--fail-on', choices=sorted(FAIL_ON), default=None,
                   help='fail when a finding is at or above this severity')


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog='code-cleaner', description='Multi-language static analyzer with taint '
                                 'tracking, AI-mistake checks and an LLM fix loop.')
    ap.add_argument('--version', action='version', version=f'code-cleaner {__version__}')
    sub = ap.add_subparsers(dest='command')

    a = sub.add_parser('analyze', help='analyze files or folders')
    a.add_argument('paths', nargs='+')
    a.add_argument('--format', choices=['text', 'json', 'sarif'], default='text')
    a.add_argument('-o', '--output', metavar='FILE')
    a.add_argument('--exclude', action='append', metavar='GLOB')
    a.add_argument('--absolute-paths', action='store_true', help='SARIF: keep absolute file paths')
    _common(a)
    a.set_defaults(func=cmd_analyze)

    f = sub.add_parser('fix', help='iteratively fix a file with an LLM (or the offline mock provider)')
    f.add_argument('file')
    f.add_argument('--provider', choices=['openai', 'mock'], default='openai',
                   help="'openai' = any OpenAI-compatible endpoint; 'mock' = offline deterministic demo")
    f.add_argument('--model', help='model name (default $CODE_CLEANER_LLM_MODEL or gpt-4o-mini)')
    f.add_argument('--base-url', help='API base URL (default $CODE_CLEANER_LLM_BASE_URL or https://api.openai.com/v1)')
    f.add_argument('--api-key-env', metavar='VAR',
                   help='env var holding the API key (default CODE_CLEANER_LLM_API_KEY, then OPENAI_API_KEY)')
    f.add_argument('--timeout', type=float, default=120.0)
    f.add_argument('--mock-fixes-per-call', type=int, default=None, metavar='N',
                   help='mock provider only: fix at most N findings per iteration')
    f.add_argument('--max-iterations', type=int, default=3)
    g = f.add_mutually_exclusive_group()
    g.add_argument('-o', '--output', metavar='FILE', help='write the fixed code here (default: stdout)')
    g.add_argument('--in-place', action='store_true', help='overwrite the input file')
    f.add_argument('--report', metavar='FILE', help='write the JSON iteration report here')
    _common(f)
    f.set_defaults(func=cmd_fix)

    sc = sub.add_parser('scrawl', help='compile, check and run SCRAWL (ROSETTA) programs')
    scs = sc.add_subparsers(dest='scrawl_command')
    c = scs.add_parser('check', help='compile with the built-in ROSETTA v1.4 compiler (and rosetta, when installed)')
    c.add_argument('files', nargs='+')
    c.add_argument('--no-scrawl-compiler', action='store_true', help='do not also run `rosetta check`')
    c = scs.add_parser('compile', help='compile to one SYNAPSE frame (same bytes as `rosetta compile`)')
    c.add_argument('file')
    c.add_argument('-o', '--output', metavar='OUT', help='write the binary frame here (default: hex on stdout)')
    c = scs.add_parser('run', help='compile and run on the SCRAWL VM (needs the rosetta tool)')
    c.add_argument('file')
    scs.add_parser('toolchain', help='show whether the rosetta tool is installed, and how to install it')
    sc.set_defaults(func=cmd_scrawl)

    from .cli_v2 import add_parsers as _add_v2
    _add_v2(sub)
    v = sub.add_parser('version', help='print the version and optional components')
    v.set_defaults(func=cmd_version)
    return ap


def _read(path):
    with open(path, encoding='utf-8', errors='replace') as fh:
        return fh.read()


def cmd_scrawl(args) -> int:
    from .languages import scrawl_rosetta as rosetta, scrawl_toolchain as toolchain
    cmd = getattr(args, 'scrawl_command', None)
    if cmd is None:
        print("usage: code-cleaner scrawl {check,compile,run,toolchain} ...", file=sys.stderr)
        return 2
    if cmd == 'toolchain':
        tc = toolchain.find_rosetta()
        print(f"built-in: ROSETTA {rosetta.ROSETTA_VERSION} compiler (pure Python port of SCRAWL "
              f"{rosetta.SCRAWL_VERSION} src/rosetta.rs): check and compile")
        print(f"rosetta:  {tc.describe()}")
        return 0 if tc.available else 1
    files = args.files if cmd == 'check' else [args.file]
    for f in files:
        if not os.path.isfile(f):
            print(f"code-cleaner: no such file: {f}", file=sys.stderr)
            return 2
    if cmd == 'run':
        tc = toolchain.find_rosetta()
        if not tc.available:
            print(f"code-cleaner: running SCRAWL needs the SCRAWL VM: {tc.describe()}", file=sys.stderr)
            return 2
        out = toolchain.run_file(args.file, tc)
        sys.stdout.write(out.stdout)
        sys.stderr.write(out.stderr)
        return out.returncode
    status = 0
    tc = toolchain.find_rosetta() if cmd == 'check' and not args.no_scrawl_compiler else None
    for f in files:
        program = rosetta.compile_program(_read(f))
        for line, message in program['notes']:
            print(f"{f}: line {line}: note: {message}", file=sys.stderr)
        for line, text, message in program['errors']:
            print(f"{f}: line {line}: cannot compile '{text}': {message}", file=sys.stderr)
        if program['errors']:
            status = 1
            continue
        frame = rosetta.program_frame(program)
        if cmd == 'compile':
            if args.output:
                with open(args.output, 'wb') as fh:
                    fh.write(frame)
                print(f"{len(program['instructions'])} instructions, {len(frame)} byte frame -> {args.output}",
                      file=sys.stderr)
            else:
                print(' '.join(f'{b:02x}' for b in frame))
            continue
        print(f"{f}: ok, {len(program['instructions'])} instructions, {len(frame)} byte frame")
        if tc is not None and tc.available:
            res = toolchain.check_file(f, tc)
            if not res.ok:
                status = 1
                for line, text, message in res.errors:
                    print(f"{f}: line {line}: rosetta {tc.version} rejects '{text}': {message}", file=sys.stderr)
            else:
                print(f"{f}: ok with rosetta {tc.version}")
    if tc is not None and not tc.available:
        print(f"code-cleaner: note: checked with the built-in compiler only; {tc.describe()}", file=sys.stderr)
    return status


def cmd_version(args) -> int:
    from . import treesitter_available
    import importlib.util
    opt = [mod for mod in ('esprima', 'javalang') if importlib.util.find_spec(mod) is not None]
    ts = treesitter_available()
    print(f"code-cleaner {__version__}")
    print(ATTRIBUTION)
    print(f"optional parsers: {', '.join(opt) or 'none'}")
    print(f"tree-sitter grammars: {', '.join(ts) or 'none (pattern-based analyzers in use)'}")
    from .core import treesitter
    for name, why in sorted(treesitter.grammar_problems().items()):
        print(f"tree-sitter grammar '{name}' installed but unusable (pattern-based fallback used): {why[:160]}")
    from .languages import scrawl_toolchain
    tc = scrawl_toolchain.find_rosetta()
    print(f"SCRAWL compiler: built-in ROSETTA 1.4; rosetta tool: "
          f"{'rosetta ' + tc.version + ' at ' + tc.path if tc.available else 'not installed (' + tc.problem + ')'}")
    return 0


def _project_config(args) -> bool:
    """Merge [tool.code-cleaner] from pyproject.toml into args (flags win); False = unusable table."""
    from .config import ConfigError, load_into_args
    try:
        _, notes = load_into_args(args)
    except (ConfigError, OSError) as e:
        print(f"code-cleaner: {e}", file=sys.stderr)
        return False
    for n in notes:
        print(f"code-cleaner: note: {n}", file=sys.stderr)
    return True


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, 'func', None):
        ap.print_help()
        return 2
    if args.command in ('analyze', 'fix') and not args.no_config and not _project_config(args):
        return 2
    if args.command == 'fix':
        if args.min_score is None:
            args.min_score = 90.0
        if args.fail_on is None:
            args.fail_on = 'high'
    elif args.command == 'analyze' and args.fail_on is None:
        args.fail_on = 'none'
    if args.command in ('analyze', 'fix') and args.min_score is not None and not 0 <= args.min_score <= 100:
        ap.error('--min-score must be between 0 and 100')
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main())
