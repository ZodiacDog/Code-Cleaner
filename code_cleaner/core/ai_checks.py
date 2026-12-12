"""
Code Cleaner - checks for typical AI-generated-code mistakes (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

rule_id                     severity  what it finds
ai-hallucinated-import      HIGH/MED  import of a module that is not stdlib, not installed, not a local
                                      file and (when a manifest exists) not declared in it
ai-hallucinated-attribute   HIGH      call/attribute that does not exist on a known stdlib / Node core module
ai-placeholder-text         MEDIUM    "your code here", "implement this", "add logic here", ...
ai-stub-function            MEDIUM    function whose body is only pass / ... (not abstract/protocol)
ai-not-implemented          MEDIUM    NotImplementedError / NotImplementedException / todo!() style stubs
ai-todo-comment             LOW       TODO / FIXME / XXX / HACK comments
ai-secret-token             HIGH      provider key formats (AWS, GitHub, Slack, Stripe, Google, OpenAI, ...)
ai-private-key              CRITICAL  PEM private key blocks
ai-high-entropy-secret      MEDIUM    long random-looking string literal assigned to a name
ai-unused-function          LOW       function that is defined but never referenced
ai-unreachable-code         MEDIUM    code after exit()/panic, under always-false conditions, after
                                      return/throw (tree-sitter languages) or after an endless loop
ai-debugger                 MEDIUM    breakpoint(), pdb.set_trace(), debugger;, binding.pry, Debugger.Break()
ai-debug-print              LOW       leftover debug output (print("DEBUG ..."), print(f"{x=}"), dbg!, ...)
"""

import ast
import functools
import importlib
import importlib.util
import math
import os
import re
import sys
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .base import Issue, IssueSeverity, IssueCategory, Language
from .textutils import strip_code

S = IssueSeverity
CAT_L = IssueCategory.LOGIC
CAT_S = IssueCategory.SECURITY
CAT_A = IssueCategory.ARCHITECTURE

STYLE_OF = {Language.PYTHON: 'python', Language.JAVASCRIPT: 'js', Language.TYPESCRIPT: 'js', Language.JAVA: 'c', Language.CSHARP: 'c',
            Language.CPP: 'c', Language.SQL: 'sql', Language.GO: 'go', Language.RUBY: 'ruby',
            Language.RUST: 'rust', Language.HTML: 'html', Language.SCRAWL: 'scrawl'}


def _issue(sev, cat, msg, line, rule, sugg=None, cwe=None, code=''):
    return Issue(severity=sev, category=cat, message=msg, line=max(1, int(line or 1)), rule_id=rule,
                 suggestion=sugg, cwe_id=cwe, code=code)


# --------------------------------------------------------------------------
# Comments, placeholders, TODOs (all languages)
# --------------------------------------------------------------------------
TODO_RE = re.compile(r'\b(TODO|FIXME|XXX|HACK)\b')
PLACEHOLDER_RE = re.compile(
    r"(your (?:own )?(?:code|logic|implementation)(?: goes)? here|(?:insert|add|put|write|place) (?:your |the )?"
    r"(?:\w+ ){0,3}(?:code|logic|implementation)(?: \w+){0,2} here|implement (?:this|me|the \w+ (?:logic|here))\b|"
    r"\bplaceholder (?:implementation|logic|code|value)\b|replace (?:this|with your (?:own )?\w+)|"
    r"\b(?:rest|remainder) of (?:the )?(?:code|implementation)\b|\.\.\. ?(?:existing|more|rest of) code|"
    r"your[_-]?api[_-]?key[_-]?here|<your[ _-][a-z _-]+>)", re.I)


def _comment_parts(code: str, style: str) -> List[Tuple[int, str]]:
    """(line, comment text) using strip_code: characters blanked by comment stripping."""
    try:
        no_comments = strip_code(code, style, keep_strings=True)
    except Exception:
        return []
    out = []
    for no, (a, b) in enumerate(zip(code.split('\n'), no_comments.split('\n')), 1):
        if a != b:
            diff = ''.join(ca if ca != cb else ' ' for ca, cb in zip(a, b))
            if diff.strip():
                out.append((no, diff))
    return out


def comment_checks(code: str, style: str) -> List[Issue]:
    issues = []
    for no, text in _comment_parts(code, style):
        m = PLACEHOLDER_RE.search(text)
        if m:
            issues.append(_issue(S.MEDIUM, CAT_L, f"Placeholder left in code: '{m.group(0)[:40]}'", no,
                                 'ai-placeholder-text', "Write the real implementation or remove the placeholder"))
            continue
        m = TODO_RE.search(text)
        if m:
            issues.append(_issue(S.LOW, CAT_A, f"{m.group(1)} comment left in code", no, 'ai-todo-comment',
                                 "Finish the work or track it in an issue"))
    return issues


def string_placeholder_checks(code: str, style: str) -> List[Issue]:
    """Placeholder phrases inside string literals (e.g. raise ValueError('your code here'))."""
    try:
        no_comments = strip_code(code, style, keep_strings=True)
        no_strings = strip_code(code, style)
    except Exception:
        return []
    issues = []
    for no, (a, b) in enumerate(zip(no_comments.split('\n'), no_strings.split('\n')), 1):
        if a == b:
            continue
        lit = ''.join(ca if ca != cb else ' ' for ca, cb in zip(a, b))
        m = PLACEHOLDER_RE.search(lit)
        if m:
            issues.append(_issue(S.MEDIUM, CAT_L, f"Placeholder left in code: '{m.group(0)[:40]}'", no,
                                 'ai-placeholder-text', "Write the real implementation or remove the placeholder"))
    return issues


# --------------------------------------------------------------------------
# Secrets (all languages; comments removed, strings kept)
# --------------------------------------------------------------------------
TOKEN_PATTERNS = [
    (re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----'),
     'private key', S.CRITICAL, 'ai-private-key'),
    (re.compile(r'\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b'), 'AWS access key id', S.HIGH, 'ai-secret-token'),
    (re.compile(r'(?i)aws.{0,20}?(?:secret|private).{0,20}?["\'][0-9a-zA-Z/+]{40}["\']'), 'AWS secret access key', S.CRITICAL, 'ai-secret-token'),
    (re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b'), 'GitHub token', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bxox[abprs]-[A-Za-z0-9-]{10,}\b'), 'Slack token', S.HIGH, 'ai-secret-token'),
    (re.compile(r'https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+'), 'Slack webhook URL', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b'), 'Stripe live key', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'), 'Google API key', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bsk-(?:proj-|ant-(?:api\d\d-)?)?[A-Za-z0-9_\-]{20,}\b'), 'OpenAI/Anthropic-style API key', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bxai-[A-Za-z0-9]{20,}\b'), 'xAI API key', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bglpat-[A-Za-z0-9_\-]{20}\b'), 'GitLab token', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bnpm_[A-Za-z0-9]{36}\b'), 'npm token', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b'), 'SendGrid key', S.HIGH, 'ai-secret-token'),
    (re.compile(r'\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b'), 'JSON Web Token', S.MEDIUM, 'ai-secret-token'),
    (re.compile(r'(?<![\w+.\-])[a-z][a-z0-9+.\-]{0,15}://[^\s:/@"\']{1,100}:[^\s@/"\'$<{]{3,100}@[\w.\-]+'), 'credentials in URL', S.HIGH, 'ai-secret-token'),
]
ASSIGNED_STR = re.compile(r'(?<![\w$.])(?P<name>[A-Za-z_$][\w$.]{0,80})["\']?\s*(?::=|=>|=|:)\s*[rbuf]?(?P<q>["\'`])(?P<val>[^"\'`\s]{20,200})(?P=q)')
NOT_SECRET_NAME = re.compile(r'(?i)(hash|sha\d*|md5|checksum|digest|uuid|guid|regex|pattern|url|uri|path|dir|file|'
                             r'css|class|format|template|example|sample|test|mock|fake|dummy|placeholder|version|'
                             r'alphabet|charset|chars|letters|symbols|encoding|nonce_?len|selector|query|sql|html|xml)')
SECRETISH_NAME = re.compile(r'(?i)(secret|token|key|passw|pwd|auth|credential|cred|private|signature|salt|bearer|session)')


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def secret_checks(code: str, style: str, existing: List[Issue]) -> List[Issue]:
    try:
        text = strip_code(code, style, keep_strings=True) if style != 'html' else code
    except Exception:
        return []
    taken = {i.line for i in existing if i.cwe_id == 'CWE-798'}
    issues = []
    for no, line in enumerate(text.split('\n'), 1):
        if len(line) > 5000:
            line = line[:5000]
        hit = False
        for pat, kind, sev, rule in TOKEN_PATTERNS:
            if pat.search(line):
                issues.append(_issue(sev, CAT_S, f"Hardcoded secret: {kind}", no, rule,
                                     "Remove it, rotate the credential and load it from the environment / a secrets manager",
                                     'CWE-798'))
                hit = True
                break
        if hit or no in taken:
            continue
        for m in ASSIGNED_STR.finditer(line):
            name, val = m.group('name'), m.group('val')
            if NOT_SECRET_NAME.search(name) or '/' in val[:8] or '.' in val[:1] or val.count('.') > 2:
                continue
            ent = shannon(val)
            hexish = re.fullmatch(r'[0-9a-fA-F]{32,}', val) is not None
            mixed = sum(bool(re.search(p, val)) for p in (r'[a-z]', r'[A-Z]', r'\d')) >= 3
            if (SECRETISH_NAME.search(name) and ent >= 3.5 and (mixed or hexish)) or (ent >= 4.5 and mixed):
                issues.append(_issue(S.MEDIUM, CAT_S, f"Possible hardcoded secret in '{name.split('.')[-1]}' (high-entropy string)",
                                     no, 'ai-high-entropy-secret',
                                     "Load secrets from the environment or a secrets manager", 'CWE-798'))
                break
    return issues


# --------------------------------------------------------------------------
# Project manifests (requirements.txt, pyproject.toml, Pipfile, setup.py, package.json)
# --------------------------------------------------------------------------
DIST_TO_MODULE = {
    'pyyaml': 'yaml', 'beautifulsoup4': 'bs4', 'scikit-learn': 'sklearn', 'pillow': 'PIL', 'opencv-python': 'cv2',
    'opencv-python-headless': 'cv2', 'python-dateutil': 'dateutil', 'protobuf': 'google', 'pymysql': 'pymysql',
    'mysqlclient': 'MySQLdb', 'psycopg2-binary': 'psycopg2', 'python-dotenv': 'dotenv', 'attrs': 'attr',
    'tree-sitter': 'tree_sitter', 'google-cloud-storage': 'google', 'pyjwt': 'jwt', 'python-jose': 'jose',
    'msgpack-python': 'msgpack', 'pycryptodome': 'Crypto', 'pyserial': 'serial', 'pyzmq': 'zmq',
    'discord.py': 'discord', 'python-telegram-bot': 'telegram', 'ruamel.yaml': 'ruamel', 'faiss-cpu': 'faiss',
}


def find_project_root(file_path: str, project_root: Optional[str]) -> Optional[str]:
    if project_root:
        return project_root
    if not file_path:
        return None
    d = os.path.dirname(os.path.abspath(file_path))
    for _ in range(6):
        for marker in ('pyproject.toml', 'requirements.txt', 'setup.py', 'setup.cfg', 'Pipfile', 'package.json', '.git'):
            if os.path.exists(os.path.join(d, marker)):
                return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.path.dirname(os.path.abspath(file_path))


def _norm(name: str) -> str:
    return re.sub(r'[-_.]+', '_', name.strip().lower())


@functools.lru_cache(maxsize=64)
def _nodes(tree: ast.AST) -> list:
    """ast.walk(tree) as a list, computed once per tree (the checks walk it several times)."""
    cached = getattr(tree, '_cc_nodes', None)
    if cached is None:
        cached = list(ast.walk(tree))
        try:
            tree._cc_nodes = cached
        except AttributeError:
            pass
    return cached


def _read(path: str) -> str:
    with open(path, encoding='utf-8', errors='replace') as fh:
        return fh.read()


def python_manifest(root: str) -> Optional[frozenset]:
    """Declared dependency import names for a project root (None if no manifest found)."""
    names: Set[str] = set()
    found = False
    try:
        entries = os.listdir(root)
    except OSError:
        return None
    for fn in entries:
        p = os.path.join(root, fn)
        try:
            if re.fullmatch(r'requirements[\w.-]*\.(txt|in)', fn):
                found = True
                with open(p, encoding='utf-8', errors='replace') as fh:
                    req_lines = fh.read().split('\n')
                for line in req_lines:
                    line = line.split('#')[0].strip()
                    if line and not line.startswith('-'):
                        names.add(re.split(r'[\s\[<>=!~;@]', line, maxsplit=1)[0])
            elif fn == 'pyproject.toml':
                found = True
                txt = _read(p)
                for m in re.finditer(r'^\s*["\']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*[<>=!~;"\']', txt, re.M):
                    names.add(m.group(1))
                sec = re.search(r'^\[tool\.poetry\.(?:dev-)?dependencies\](.*?)(?=^\[|\Z)', txt, re.M | re.S)
                if sec:
                    names.update(re.findall(r'^\s*([A-Za-z0-9][\w.-]*)\s*=', sec.group(1), re.M))
            elif fn in ('Pipfile',):
                found = True
                txt = _read(p)
                names.update(re.findall(r'^\s*"?([A-Za-z0-9][\w.-]*)"?\s*=', txt, re.M))
            elif fn == 'setup.py':
                found = True
                txt = _read(p)
                m = re.search(r'install_requires\s*=\s*\[(.*?)\]', txt, re.S)
                if m:
                    names.update(re.findall(r'["\']([A-Za-z0-9][\w.-]*)', m.group(1)))
        except OSError:
            continue
    if not found:
        return None
    out = set()
    for n in names:
        out.add(_norm(n))
        if n.lower() in DIST_TO_MODULE:
            out.add(_norm(DIST_TO_MODULE[n.lower()]))
    return frozenset(out)


@functools.lru_cache(maxsize=64)
def node_manifest(root: str) -> Optional[frozenset]:
    import json
    d = root
    for _ in range(4):
        p = os.path.join(d, 'package.json')
        if os.path.exists(p):
            try:
                data = json.loads(_read(p))
            except Exception:
                return None
            names = set()
            for k in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
                if isinstance(data.get(k), dict):
                    names.update(data[k].keys())
            if isinstance(data.get('name'), str):
                names.add(data['name'])
            return frozenset(names)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return None


@functools.lru_cache(maxsize=4096)
def _installed(top: str) -> bool:
    try:
        return importlib.util.find_spec(top) is not None
    except Exception:
        return False


@functools.lru_cache(maxsize=1)
def _dist_modules() -> frozenset:
    try:
        from importlib.metadata import packages_distributions
        return frozenset(_norm(k) for k in packages_distributions())
    except Exception:
        return frozenset()


# Well-known real PyPI import names: not reported as hallucinated when merely not installed
# (they are still reported when a manifest exists and does not declare them).
POPULAR_PY = frozenset('''numpy pandas scipy matplotlib seaborn requests flask django fastapi starlette pydantic sqlalchemy
alembic celery redis pymongo psycopg2 pymysql MySQLdb boto3 botocore yaml bs4 lxml PIL cv2 sklearn torch torchvision
tensorflow keras jax transformers datasets tokenizers openai anthropic langchain tiktoken pytest hypothesis click typer
rich tqdm jinja2 markupsafe werkzeug itsdangerous gunicorn uvicorn httpx aiohttp websockets grpc google attr attrs
dateutil pytz arrow pendulum dotenv jwt cryptography nacl paramiko fabric invoke docker kubernetes selenium playwright
scrapy nltk spacy gensim networkx sympy statsmodels plotly dash bokeh streamlit gradio numba cython pyarrow polars
dask xarray h5py tables openpyxl xlrd docx pptx reportlab fitz pypdf PyPDF2 markdown mistune pygments tabulate
colorama termcolor loguru structlog sentry_sdk prometheus_client psutil watchdog schedule apscheduler toml tomli
tomlkit ujson orjson msgpack simplejson marshmallow cerberus jsonschema six packaging setuptools pkg_resources wheel
pip virtualenv tree_sitter esprima javalang pexpect sh serial usb bleach mock responses freezegun factory faker
boto s3fs gcsfs azure firebase_admin stripe twilio sendgrid slack_sdk discord telegram tweepy praw pygame pyglet
kivy tkinter wx PyQt5 PyQt6 PySide2 PySide6 gi Crypto zmq tornado twisted gevent eventlet trio anyio sanic falcon
bottle pyramid quart graphene strawberry ariadne peewee pony tortoise motor asyncpg aiomysql aiosqlite elasticsearch
kafka confluent_kafka pika nats ray mlflow wandb optuna lightgbm xgboost catboost shap onnx onnxruntime'''.split())

STDLIB = frozenset(getattr(sys, 'stdlib_module_names', ())) | {'__future__', '__main__', 'builtins'}

# Stdlib modules safe to import for attribute checking (no side effects on import)
SAFE_STDLIB = {'os', 'os.path', 'sys', 'json', 're', 'math', 'cmath', 'random', 'time', 'datetime', 'subprocess',
               'shutil', 'pathlib', 'itertools', 'functools', 'collections', 'string', 'hashlib', 'base64',
               'logging', 'typing', 'statistics', 'glob', 'tempfile', 'csv', 'uuid', 'copy', 'heapq', 'bisect',
               'operator', 'textwrap', 'struct', 'zlib', 'gzip', 'pickle', 'sqlite3', 'threading', 'asyncio', 'io',
               'enum', 'dataclasses', 'decimal', 'fractions', 'secrets', 'hmac', 'platform', 'inspect', 'traceback',
               'argparse', 'contextlib', 'abc', 'queue', 'html', 'unicodedata', 'calendar', 'pprint', 'shlex',
               'urllib', 'urllib.parse', 'urllib.request', 'socket', 'select', 'signal', 'stat', 'fnmatch', 'zipfile',
               'tarfile', 'configparser', 'getpass', 'difflib', 'array', 'weakref', 'types', 'numbers', 'codecs',
               'locale', 'gettext', 'binascii', 'errno', 'warnings', 'concurrent.futures', 'multiprocessing',
               'email', 'http', 'http.client', 'xml.etree.ElementTree', 'timeit', 'ast', 'dis', 'importlib'}

NODE_BUILTINS = {'assert', 'async_hooks', 'buffer', 'child_process', 'cluster', 'console', 'constants', 'crypto',
                 'dgram', 'diagnostics_channel', 'dns', 'domain', 'events', 'fs', 'fs/promises', 'http', 'http2',
                 'https', 'inspector', 'module', 'net', 'os', 'path', 'path/posix', 'path/win32', 'perf_hooks',
                 'process', 'punycode', 'querystring', 'readline', 'repl', 'stream', 'stream/promises',
                 'string_decoder', 'sys', 'timers', 'timers/promises', 'tls', 'trace_events', 'tty', 'url', 'util',
                 'util/types', 'v8', 'vm', 'wasi', 'worker_threads', 'zlib', 'test', 'sqlite'}
NODE_EXPORTS = {
    'fs': set('access accessSync appendFile appendFileSync chmod chmodSync chown chownSync close closeSync constants '
              'copyFile copyFileSync cp cpSync createReadStream createWriteStream exists existsSync fchmod fchown '
              'fdatasync fstat fstatSync fsync ftruncate futimes lchown link linkSync lstat lstatSync mkdir mkdirSync '
              'mkdtemp mkdtempSync open openSync opendir opendirSync promises read readSync readdir readdirSync '
              'readFile readFileSync readlink readlinkSync readv realpath realpathSync rename renameSync rm rmSync '
              'rmdir rmdirSync stat statSync statfs statfsSync symlink symlinkSync truncate truncateSync unlink '
              'unlinkSync unwatchFile utimes utimesSync watch watchFile write writeSync writeFile writeFileSync writev '
              'Dirent Stats ReadStream WriteStream FileHandle glob globSync lutimes openAsBlob'.split()),
    'path': set('basename delimiter dirname extname format isAbsolute join normalize parse posix relative resolve '
                'sep toNamespacedPath win32 matchesGlob'.split()),
    'os': set('EOL arch availableParallelism constants cpus devNull endianness freemem getPriority homedir hostname '
              'loadavg machine networkInterfaces platform release setPriority tmpdir totalmem type uptime userInfo '
              'version'.split()),
    'child_process': set('ChildProcess exec execFile execFileSync execSync fork spawn spawnSync'.split()),
}


# --------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------

def _guarded(node: ast.AST, parents: Dict[int, ast.AST]) -> bool:
    """Import inside try/except ImportError, or under `if TYPE_CHECKING:` / version checks."""
    p = parents.get(id(node))
    while p is not None:
        if isinstance(p, ast.Try):
            for h in p.handlers:
                names = {getattr(h.type, 'id', None), getattr(h.type, 'attr', None)} if h.type is not None else {None}
                if isinstance(h.type, ast.Tuple):
                    names = {getattr(e, 'id', getattr(e, 'attr', None)) for e in h.type.elts}
                if names & {'ImportError', 'ModuleNotFoundError', 'Exception', 'BaseException', None}:
                    return True
        if isinstance(p, ast.If):
            src = ast.dump(p.test)
            if 'TYPE_CHECKING' in src or 'version_info' in src or 'platform' in src:
                return True
        p = parents.get(id(p))
    return False


def _local_module(top: str, file_path: str, root: Optional[str]) -> bool:
    dirs = []
    if file_path:
        d = os.path.dirname(os.path.abspath(file_path))
        for _ in range(4):
            dirs.append(d)
            if root and os.path.abspath(d) == os.path.abspath(root):
                break
            nd = os.path.dirname(d)
            if nd == d:
                break
            d = nd
    if root:
        dirs += [root, os.path.join(root, 'src')]
    for d in dirs:
        if os.path.exists(os.path.join(d, top + '.py')) or os.path.isdir(os.path.join(d, top)) or \
                os.path.exists(os.path.join(d, top + '.pyi')):
            return True
    return False


def python_import_checks(tree: ast.AST, file_path: str, config, parents) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    issues = []
    root = find_project_root(file_path, getattr(config, 'project_root', None))
    manifest = python_manifest(root) if root else None
    known = {_norm(k) for k in (getattr(config, 'known_modules', None) or ())}
    own_pkg = None
    if file_path:
        # the package the file itself lives in
        d = os.path.dirname(os.path.abspath(file_path))
        while os.path.exists(os.path.join(d, '__init__.py')):
            own_pkg = os.path.basename(d)
            d = os.path.dirname(d)
    for node in _nodes(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods = [node.module]
        for mod in mods:
            top = mod.split('.')[0]
            n = _norm(top)
            if manifest is None and top in POPULAR_PY:
                continue
            if (top in STDLIB or n in known or top == own_pkg or n in (manifest or ()) or _installed(top)
                    or n in _dist_modules() or _local_module(top, file_path, root) or _guarded(node, parents)):
                continue
            if manifest is not None and top in POPULAR_PY:
                # a well-known real package: the problem is the missing declaration, not a hallucination
                issues.append(_issue(S.LOW, CAT_L,
                                     f"Import '{mod}' is a known package but is neither installed nor declared in the "
                                     f"project's dependencies", node.lineno, 'ai-undeclared-dependency',
                                     "Add it to requirements.txt / pyproject.toml"))
            elif manifest is not None:
                issues.append(_issue(S.HIGH, CAT_L,
                                     f"Import '{mod}' is not in the standard library, not installed, not a local module "
                                     f"and not declared in the project's dependencies (possible hallucinated package)",
                                     node.lineno, 'ai-hallucinated-import',
                                     "Check the package name; add it to requirements/pyproject if it is real"))
            else:
                issues.append(_issue(S.MEDIUM, CAT_L,
                                     f"Import '{mod}' is not in the standard library or installed packages "
                                     f"(possible hallucinated package)", node.lineno, 'ai-hallucinated-import',
                                     "Check the package name and install it / declare it as a dependency"))
    return issues


def _resolve_missing(module: str, chain: List[str]) -> Optional[str]:
    """Return the first attribute in `chain` that does not exist on `module` (None if all exist
    or the module/attribute cannot be checked reliably)."""
    if module not in SAFE_STDLIB:
        return None
    try:
        obj = importlib.import_module(module)
    except Exception:
        return None
    for i, attr in enumerate(chain):
        if attr.startswith('__'):
            return None
        if hasattr(obj, attr):
            obj = getattr(obj, attr)
            if not (isinstance(obj, type) or type(obj).__name__ == 'module'):
                return None
            continue
        if type(obj).__name__ == 'module' and hasattr(obj, '__getattr__'):
            return None
        if isinstance(obj, type) or type(obj).__name__ == 'module':
            # submodule not imported yet? (e.g. os.path is fine; xml.etree needs import)
            if type(obj).__name__ == 'module':
                try:
                    importlib.import_module(f"{obj.__name__}.{attr}")
                    return None
                except Exception:
                    pass
            return '.'.join(chain[:i + 1])
        return None
    return None


GUARD_EXC = {'ImportError', 'ModuleNotFoundError', 'AttributeError', 'Exception', 'BaseException'}


def _feature_guards(tree: ast.AST):
    """Version/feature checks that make a missing attribute harmless:
    hasattr(mod, 'x') / getattr(mod, 'x', default) pairs, and the line ranges of try bodies whose
    handlers catch ImportError / AttributeError (or anything)."""
    pairs: Set[Tuple[str, str]] = set()
    ranges: List[Tuple[int, int]] = []
    for node in _nodes(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('hasattr', 'getattr') \
                and len(node.args) >= 2 and isinstance(node.args[0], ast.Name) \
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            pairs.add((node.args[0].id, node.args[1].value))
        elif isinstance(node, ast.Try) and node.body:
            names = set()
            for h in node.handlers:
                if h.type is None:
                    names.add('Exception')
                for t in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]) if h.type is not None else []:
                    if isinstance(t, ast.Name):
                        names.add(t.id)
                    elif isinstance(t, ast.Attribute):
                        names.add(t.attr)
            if names & GUARD_EXC:
                end = getattr(node.body[-1], 'end_lineno', None) or node.body[-1].lineno
                ranges.append((node.body[0].lineno, end))
    return pairs, ranges


def python_attribute_checks(tree: ast.AST) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    issues = []
    alias: Dict[str, str] = {}
    assigned: Set[str] = set()
    guarded_pairs, guarded_ranges = _feature_guards(tree)

    def guarded(line: int) -> bool:
        return any(a <= line <= b for a, b in guarded_ranges)

    for node in _nodes(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    alias[a.asname] = a.name
                else:
                    alias[a.name.split('.')[0]] = a.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in SAFE_STDLIB \
                and not guarded(node.lineno):
            for a in node.names:
                if a.name == '*':
                    continue
                miss = _resolve_missing(node.module, [a.name])
                if miss:
                    issues.append(_issue(S.HIGH, CAT_L, f"'{a.name}' does not exist in module '{node.module}' "
                                                        f"(ImportError at runtime; possible hallucinated API)",
                                         node.lineno, 'ai-hallucinated-attribute'))
        elif isinstance(node, (ast.Name,)) and isinstance(node.ctx, ast.Store):
            assigned.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assigned.add(node.name)
        elif isinstance(node, ast.arg):
            assigned.add(node.arg)
    inner = set()
    for node in _nodes(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute):
            inner.add(id(node.value))
    reported = set()
    for node in _nodes(tree):
        if not isinstance(node, ast.Attribute) or id(node) in inner:
            continue
        chain = []
        cur = node
        while isinstance(cur, ast.Attribute):
            chain.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name) or cur.id not in alias or cur.id in assigned:
            continue
        if not isinstance(node.ctx, ast.Load):
            continue
        chain.reverse()
        if (cur.id, chain[0]) in guarded_pairs or guarded(node.lineno):
            continue
        miss = _resolve_missing(alias[cur.id], chain)
        if miss and (node.lineno, miss) not in reported:
            reported.add((node.lineno, miss))
            issues.append(_issue(S.HIGH, CAT_L, f"'{cur.id}.{miss}' does not exist in module '{alias[cur.id]}' "
                                                f"(AttributeError at runtime; possible hallucinated API)",
                                 node.lineno, 'ai-hallucinated-attribute'))
    return issues


ABSTRACT_DECOS = {'abstractmethod', 'abc.abstractmethod', 'overload', 'typing.overload', 'abstractproperty',
                  'abstractclassmethod', 'abstractstaticmethod'}
ABSTRACT_BASES = re.compile(r'(Protocol|ABC|ABCMeta|Interface|Base|Mixin|TypedDict|NamedTuple)$')


def _body_wo_doc(fn) -> List[ast.stmt]:
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], 'value', None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return body


def _dotted(n) -> str:
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
        return '.'.join(reversed(parts))
    return ''


def python_stub_checks(tree: ast.AST, file_path: str, parents) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    if file_path.endswith('.pyi'):
        return []
    issues = []
    for fn in _nodes(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decos = {_dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list}
        if decos & ABSTRACT_DECOS:
            continue
        cls = parents.get(id(fn))
        if isinstance(cls, ast.ClassDef):
            bases = [_dotted(b) for b in cls.bases] + [_dotted(k.value) for k in cls.keywords]
            if ABSTRACT_BASES.search(cls.name) or any(ABSTRACT_BASES.search(b or '') for b in bases):
                continue
        body = _body_wo_doc(fn)
        if not body:
            continue
        if len(body) == 1 and isinstance(body[0], ast.Pass) or (
                len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                and body[0].value.value is Ellipsis):
            if fn.name.startswith('__') and fn.name.endswith('__'):
                continue
            issues.append(_issue(S.MEDIUM, CAT_L, f"Function '{fn.name}' has an empty placeholder body", fn.lineno,
                                 'ai-stub-function', "Implement it, or mark it @abstractmethod if it is meant to be overridden"))
        elif len(body) == 1 and isinstance(body[0], ast.Raise) and body[0].exc is not None and \
                'NotImplementedError' in ast.dump(body[0].exc):
            issues.append(_issue(S.MEDIUM, CAT_L, f"Function '{fn.name}' is not implemented (raises NotImplementedError)",
                                 fn.lineno, 'ai-not-implemented',
                                 "Implement it, or use @abstractmethod in an ABC if subclasses must provide it"))
    return issues


def python_unused_functions(tree: ast.AST, code: str, parents) -> List[Issue]:
    issues = []
    used: Set[str] = set()
    strings: List[str] = []
    for n in _nodes(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Load, ast.Del)):
            used.add(n.id)
        elif isinstance(n, ast.Attribute):
            used.add(n.attr)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 200:
            strings.append(n.value)
    joined = ' '.join(strings)
    script = bool(re.search(r'^if\s+__name__\s*==\s*["\']__main__["\']\s*:', code, re.M))
    for fn in _nodes(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        name = fn.name
        if fn.decorator_list or (name.startswith('__') and name.endswith('__')) or name in used:
            continue
        if re.search(r'\b' + re.escape(name) + r'\b', joined):
            continue
        parent = parents.get(id(fn))
        nested = isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
        in_class = isinstance(parent, ast.ClassDef)
        module_level = isinstance(parent, ast.Module)
        if name.startswith(('test', 'main', 'setUp', 'tearDown', 'visit_', 'do_', 'handle', 'on_')):
            continue
        private = name.startswith('_')
        if nested or (private and (module_level or in_class)) or (script and module_level):
            issues.append(_issue(S.LOW, CAT_A, f"Function '{name}' is defined but never called in this file", fn.lineno,
                                 'ai-unused-function', "Remove dead code or wire it up"))
    return issues


EXIT_CALLS = {'sys.exit', 'exit', 'quit', 'os._exit', 'os.abort'}


def python_unreachable(tree: ast.AST) -> List[Issue]:
    issues = []
    for node in _nodes(tree):
        for fld in ('body', 'orelse', 'finalbody'):
            stmts = getattr(node, fld, None)
            if not isinstance(stmts, list):
                continue
            for i, st in enumerate(stmts[:-1]):
                nxt = stmts[i + 1]
                if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _dotted(st.value.func) in EXIT_CALLS:
                    issues.append(_issue(S.MEDIUM, CAT_L, f"Unreachable code after {_dotted(st.value.func)}()",
                                         nxt.lineno, 'ai-unreachable-code'))
                    break
                if isinstance(st, ast.While) and isinstance(st.test, ast.Constant) and st.test.value is True:
                    has_break = False
                    stack = list(st.body)
                    while stack:
                        x = stack.pop()
                        if isinstance(x, ast.Break):
                            has_break = True
                            break
                        if isinstance(x, (ast.For, ast.While, ast.AsyncFor, ast.FunctionDef, ast.AsyncFunctionDef,
                                          ast.ClassDef, ast.Lambda)):
                            continue
                        stack.extend(ast.iter_child_nodes(x))
                    if not has_break and not st.orelse:
                        issues.append(_issue(S.MEDIUM, CAT_L, "Unreachable code after endless 'while True' loop "
                                                              "(no break)", nxt.lineno, 'ai-unreachable-code'))
                        break
        if isinstance(node, (ast.If, ast.While)) and isinstance(node.test, ast.Constant) and \
                not node.test.value and node.test.value is not None and node.body:
            issues.append(_issue(S.MEDIUM, CAT_L, "Condition is always false - this block never runs",
                                 node.body[0].lineno, 'ai-unreachable-code'))
    return issues


DEBUG_TEXT = re.compile(r'^\s*(debug\b|DEBUG|here\b|HERE|>>>|\*\*\*|---+|XXX|got here|reached|test\b|checkpoint|dbg)', re.I)


def python_debug_checks(tree: ast.AST) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    issues = []
    for node in _nodes(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in ('breakpoint', 'pdb.set_trace', 'ipdb.set_trace', 'pudb.set_trace', 'pdb.post_mortem',
                        'code.interact', 'IPython.embed', 'embed'):
                issues.append(_issue(S.MEDIUM, CAT_L, f"Debugger call left in code: {name}()", node.lineno,
                                     'ai-debugger', "Remove before committing"))
            elif name == 'print' and node.args:
                a = node.args[0]
                debug = False
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and DEBUG_TEXT.match(a.value):
                    debug = True
                elif isinstance(a, ast.JoinedStr):
                    first = a.values[0] if a.values else None
                    if isinstance(first, ast.Constant) and isinstance(first.value, str) and DEBUG_TEXT.match(first.value):
                        debug = True
                    vals = a.values
                    for k in range(len(vals) - 1):
                        c, fv = vals[k], vals[k + 1]
                        if isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value.endswith('=') \
                                and isinstance(fv, ast.FormattedValue) and hasattr(ast, 'unparse') \
                                and c.value[:-1].strip().endswith(ast.unparse(fv.value)):
                            debug = True          # f"{x=}" self-documenting debug expression
                elif isinstance(a, ast.Call) and _dotted(a.func) in ('locals', 'vars', 'type', 'dir', 'id', 'repr'):
                    debug = True
                if debug:
                    issues.append(_issue(S.LOW, CAT_L, "Leftover debug print", node.lineno, 'ai-debug-print',
                                         "Remove it or use the logging module"))
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name in ('pdb', 'ipdb', 'pudb'):
                    issues.append(_issue(S.MEDIUM, CAT_L, f"Debugger module imported: {a.name}", node.lineno,
                                         'ai-debugger', "Remove before committing"))
    return issues


def python_checks(tree: ast.AST, code: str, file_path: str, config) -> List[Issue]:
    parents: Dict[int, ast.AST] = {}
    for p in _nodes(tree):
        for c in ast.iter_child_nodes(p):
            parents[id(c)] = p
    issues: List[Issue] = []
    issues += python_import_checks(tree, file_path, config, parents)
    issues += python_attribute_checks(tree)
    issues += python_stub_checks(tree, file_path, parents)
    issues += python_unused_functions(tree, code, parents)
    issues += python_unreachable(tree)
    issues += python_debug_checks(tree)
    return issues


# --------------------------------------------------------------------------
# Other languages (text + optional tree-sitter)
# --------------------------------------------------------------------------
STUB_PATTERNS = {
    Language.JAVASCRIPT: re.compile(r'throw\s+new\s+Error\s*\(\s*["\'`](?:not\s+(?:yet\s+)?implemented|todo|unimplemented)', re.I),
    Language.JAVA: re.compile(r'throw\s+new\s+UnsupportedOperationException\s*\(\s*(?:"[^"]*(?:not\s+(?:yet\s+)?implemented|todo)[^"]*")?\s*\)', re.I),
    Language.CSHARP: re.compile(r'throw\s+new\s+NotImplementedException\s*\('),
    Language.GO: re.compile(r'\bpanic\s*\(\s*"(?:not\s+(?:yet\s+)?implemented|todo|unimplemented)', re.I),
    Language.RUBY: re.compile(r'\braise\s+NotImplementedError\b'),
    Language.CPP: re.compile(r'throw\s+std::(?:logic_error|runtime_error)\s*\(\s*"(?:not\s+(?:yet\s+)?implemented|todo)', re.I),
}
DEBUGGER_PATTERNS = {
    Language.JAVASCRIPT: (re.compile(r'(?<![\w.$])debugger\s*;?\s*$'), 'debugger statement'),
    Language.RUBY: (re.compile(r'\bbinding\.(?:pry|irb)\b|(?<![\w.])(?:byebug|debugger)\b'), 'debugger call'),
    Language.CSHARP: (re.compile(r'\bDebugger\.(?:Break|Launch)\s*\('), 'Debugger.Break()'),
    Language.GO: (re.compile(r'\bruntime\.Breakpoint\s*\('), 'runtime.Breakpoint()'),
    Language.CPP: (re.compile(r'\b(?:__debugbreak|DebugBreak|raise\s*\(\s*SIGTRAP|__builtin_trap)\s*\('), 'debug break'),
}
DEBUG_PRINT_PATTERNS = {
    Language.RUST: re.compile(r'(?<![\w:])dbg!\s*\('),
    Language.GO: re.compile(r'\bfmt\.Print(?:ln|f)?\s*\(\s*"(?:debug|DEBUG|here|HERE|>>>|\*\*\*|XXX)'),
    Language.JAVASCRIPT: re.compile(r'\bconsole\.(?:debug|trace)\s*\('),
    Language.CSHARP: re.compile(r'\bConsole\.Write(?:Line)?\s*\(\s*\$?"(?:debug|DEBUG|here|>>>|\*\*\*)'),
    Language.CPP: re.compile(r'(?:\bstd::cerr\s*<<\s*"|\bprintf\s*\(\s*")(?:debug|DEBUG|here|HERE|>>>|\*\*\*)'),
    Language.RUBY: re.compile(r'^\s*(?:p|pp)\s+(?!\s*=)\S|^\s*puts\s+["\'](?:debug|DEBUG|here|>>>)'),
    Language.JAVA: re.compile(r'\.printStackTrace\s*\(\s*\)'),
}
# TypeScript is JavaScript with types: same stubs, debugger statements and debug prints
for _table in (STUB_PATTERNS, DEBUGGER_PATTERNS, DEBUG_PRINT_PATTERNS):
    _table[Language.TYPESCRIPT] = _table[Language.JAVASCRIPT]


def text_checks(lang: Language, code: str, existing: List[Issue]) -> List[Issue]:
    style = STYLE_OF.get(lang, 'c')
    issues: List[Issue] = []
    issues += comment_checks(code, style)
    issues += string_placeholder_checks(code, style)
    issues += secret_checks(code, style, existing)
    if lang in (Language.HTML, Language.SQL, Language.SCRAWL):
        return issues
    try:
        stripped = strip_code(code, style, keep_strings=True)
    except Exception:
        return issues
    existing_lines = {(i.line, i.category) for i in existing}
    for no, line in enumerate(stripped.split('\n'), 1):
        if len(line) > 3000:
            continue
        pat = STUB_PATTERNS.get(lang)
        if pat is not None and pat.search(line):
            issues.append(_issue(S.MEDIUM, CAT_L, "Not-implemented stub left in code", no, 'ai-not-implemented',
                                 "Implement it before shipping"))
        dbg = DEBUGGER_PATTERNS.get(lang)
        if dbg is not None and dbg[0].search(line):
            issues.append(_issue(S.MEDIUM, CAT_L, f"Debugger left in code: {dbg[1]}", no, 'ai-debugger',
                                 "Remove before committing"))
        dp = DEBUG_PRINT_PATTERNS.get(lang)
        if dp is not None and dp.search(line) and (no, CAT_L) not in existing_lines:
            issues.append(_issue(S.LOW, CAT_L, "Leftover debug print", no, 'ai-debug-print',
                                 "Remove it or use a logger"))
    return issues


def _strip_style_text(code: str, lang: Language) -> str:
    try:
        return strip_code(code, STYLE_OF.get(lang, 'c'))
    except Exception:
        return code


JS_MODIFIERS = r'(?:(?:public|private|protected|static|readonly|abstract|override|async|get|set)\s+)*'


def _js_exported_or_method(lines: List[str], line_no: int, name: str) -> bool:
    """An `export`ed function or a class method/constructor: used from outside, not dead code."""
    line = lines[line_no - 1] if 0 < line_no <= len(lines) else ''
    if name == 'constructor' or re.match(r'\s*export\b', line):
        return True
    # a method header: `name(...)` / `public async name<T>(...)` (no `function` keyword, no `=`)
    return bool(re.match(r'\s*' + JS_MODIFIERS + re.escape(name) + r'\s*(?:<[^()]*>)?\s*\(', line))


def unused_function_checks(lang: Language, code: str, functions: List[Dict]) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """Functions never referenced elsewhere in the file. Only where 'unused' is meaningful:
    Go unexported, Rust non-pub (not tests/main), C/C++ static, JavaScript module files with
    non-exported functions."""
    if not functions or len(functions) > 3000:
        return []
    rust_skip = set()
    if lang == Language.RUST:
        # v2.0: lexer-normalised text ('"' char literals and raw strings can no longer hide calls), and
        # #[test] functions, trait impl / trait methods and #[cfg(test)] modules are never dead code.
        from .textutils import strip_code
        from ..dataflow.rust_cfg import normalize_for_v1, lex, functions as rust_functions
        try:
            text = strip_code(normalize_for_v1(code), 'rust')
            for rf in rust_functions(lex(code)[0]):
                kinds = {k for k, _ in rf.context}
                if any(a == 'test' or a.endswith('::test') or a.startswith('test(') for a in rf.attrs) \
                        or kinds & {'trait_impl', 'trait', 'test_mod'}:
                    rust_skip.add(rf.line)
        except Exception:
            text = _strip_style_text(code, lang)
    else:
        text = _strip_style_text(code, lang)
    counts: Dict[str, int] = {}
    for m in re.finditer(r'[A-Za-z_$][\w$]*', text):
        counts[m.group(0)] = counts.get(m.group(0), 0) + 1
    lines = text.split('\n')
    module_js = lang in (Language.JAVASCRIPT, Language.TYPESCRIPT) and re.search(r'\bexport\b|\bmodule\.exports\b|\brequire\s*\(|\bimport\s', text)
    issues = []
    for f in functions:
        name = (f.get('name') or '').split('::')[-1].split('.')[-1]
        if not name or not re.match(r'^[A-Za-z_$][\w$]*$', name) or 'anonymous' in name or counts.get(name, 0) > 1:
            continue
        header = f.get('header', '') or ''
        if lang == Language.GO:
            ok = name[:1].islower() and name not in ('main', 'init') and not f.get('receiver')
        elif lang == Language.RUST:
            ok = not f.get('public') and name != 'main' and 'pub' not in header.split('fn')[0] and \
                not name.startswith('test') and f['line'] not in rust_skip
        elif lang == Language.CPP:
            ok = 'static' in (f.get('mods') or '') or bool(re.search(r'\bstatic\b', header.split('(')[0]))
            ok = ok and '::' not in (f.get('name') or '')
        elif lang in (Language.JAVASCRIPT, Language.TYPESCRIPT):
            ok = bool(module_js) and not name.startswith(('test', 'on')) and \
                not _js_exported_or_method(lines, f['line'], name)
        else:
            ok = False
        if ok:
            issues.append(_issue(S.LOW, CAT_A, f"Function '{name}' is defined but never called in this file", f['line'],
                                 'ai-unused-function', "Remove dead code or wire it up"))
    return issues


# tree-sitter unreachable-code detection
TS_BLOCKS = {'javascript': {'statement_block'}, 'typescript': {'statement_block'}, 'tsx': {'statement_block'},
             'go': {'block', 'statement_list'}, 'csharp': {'block'}, 'cpp': {'compound_statement'}, 'rust': {'block'}}
TS_TERMINATORS = {'return_statement', 'throw_statement', 'break_statement', 'continue_statement',
                  'goto_statement'}


def _ts_terminates(t, node, lang) -> Optional[str]:
    if node.type in TS_TERMINATORS:
        return node.type.replace('_statement', '')
    if lang == 'rust' and node.type == 'expression_statement' and node.named_child_count:
        c = node.named_children[0]
        if c.type in ('return_expression', 'break_expression', 'continue_expression'):
            return c.type.replace('_expression', '')
        if c.type == 'macro_invocation':
            m = c.child_by_field_name('macro')
            if m is not None and t.text(m) in ('panic', 'unreachable', 'todo', 'unimplemented'):
                return t.text(m) + '!'
    if lang == 'go' and node.type == 'expression_statement' and node.named_child_count:
        c = node.named_children[0]
        if c.type == 'call_expression':
            fn = c.child_by_field_name('function')
            if fn is not None and t.text(fn) in ('panic', 'os.Exit', 'log.Fatal', 'log.Fatalf', 'log.Fatalln'):
                return t.text(fn)
    if lang in ('cpp',) and node.type == 'expression_statement' and node.named_child_count:
        c = node.named_children[0]
        if c.type == 'call_expression':
            fn = c.child_by_field_name('function')
            if fn is not None and t.text(fn) in ('exit', 'std::exit', 'abort', 'std::abort', '_exit'):
                return t.text(fn)
    return None


def ts_unreachable(t, lang: str) -> List[Issue]:
    from .treesitter import walk
    blocks = TS_BLOCKS.get(lang)
    if not blocks:
        return []
    issues = []
    for b in walk(t.root):
        if b.type not in blocks:
            continue
        kids = [c for c in b.named_children if c.type not in ('comment', 'line_comment', 'block_comment')]
        for i, st in enumerate(kids[:-1]):
            kind = _ts_terminates(t, st, lang)
            if kind:
                nxt = kids[i + 1]
                if nxt.type in ('labeled_statement', 'case_statement', 'switch_label', 'label') or \
                        t.text(nxt).startswith(('case ', 'default')):
                    break
                issues.append(_issue(S.MEDIUM, CAT_L, f"Unreachable code after {kind}", t.line(nxt),
                                     'ai-unreachable-code'))
                break
    return issues


JS_REQUIRE = re.compile(r'''(?:\brequire\s*\(\s*|\bimport\s+(?:[\w*{}\s,$]+\s+from\s+)?|\bfrom\s+)["']([^"'\s]+)["']''')
JS_BIND = re.compile(r'''\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["'](?:node:)?([\w/]+)["']\s*\)|'''
                     r'''\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+["'](?:node:)?([\w/]+)["']''')


def module_aliases(root: str) -> Optional[Tuple[Tuple[str, ...], frozenset]]:
    """Import specifiers that are project modules, not packages, per tsconfig.json / jsconfig.json:
    (`paths` alias prefixes such as '@/' or '@app/', names of entries under `baseUrl`).
    ((), {}) when there is no config; None when one exists but cannot be read (then imports are
    not judged at all, to avoid false 'hallucinated package' reports)."""
    import json
    for name in ('tsconfig.json', 'jsconfig.json'):
        p = os.path.join(root, name)
        if not os.path.isfile(p):
            continue
        try:
            text = re.sub(r',(\s*[}\]])', r'\1', strip_code(_read(p), 'js', keep_strings=True))   # JSONC
            opts = json.loads(text).get('compilerOptions') or {}
        except Exception:
            return None
        prefixes = tuple(k.rstrip('*') for k in (opts.get('paths') or {}) if isinstance(k, str) and k.rstrip('*'))
        entries = set()
        base = opts.get('baseUrl')
        if isinstance(base, str):
            try:
                entries = {os.path.splitext(e)[0] for e in os.listdir(os.path.join(root, base))}
            except OSError:
                pass
        return prefixes, frozenset(entries)
    return (), frozenset()


def js_import_checks(code: str, file_path: str, config) -> List[Issue]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    issues = []
    try:
        text = strip_code(code, 'js', keep_strings=True)
    except Exception:
        return issues
    root = find_project_root(file_path, getattr(config, 'project_root', None))
    manifest = node_manifest(root) if root else None
    known = set(getattr(config, 'known_modules', None) or ())
    lines = text.split('\n')
    aliases = module_aliases(root) if root else ((), frozenset())
    if manifest is not None and aliases is not None:
        prefixes, entries = aliases
        for no, line in enumerate(lines, 1):
            for m in JS_REQUIRE.finditer(line):
                spec = m.group(1)
                if spec.startswith(('.', '/', '~', '#', 'http:', 'https:', 'data:')) or spec.startswith('node:'):
                    continue
                if (prefixes and spec.startswith(prefixes)) or spec.split('/')[0] in entries:
                    continue
                pkg = '/'.join(spec.split('/')[:2]) if spec.startswith('@') else spec.split('/')[0]
                if spec in NODE_BUILTINS or pkg in NODE_BUILTINS or pkg in manifest or pkg in known:
                    continue
                issues.append(_issue(S.HIGH, CAT_L, f"Package '{pkg}' is not a Node built-in and not declared in "
                                                    f"package.json (possible hallucinated package)", no,
                                     'ai-hallucinated-import', "Check the name; npm install it if it is real"))
    # hallucinated members of Node core modules
    binds = {}
    for m in JS_BIND.finditer(text):
        var, mod = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if mod in NODE_EXPORTS:
            binds[var] = mod
    if binds:
        reassigned = {v for v in binds if len(re.findall(r'(?<![\w$.])' + re.escape(v) + r'\s*=(?!=)', text)) > 1}
        for no, line in enumerate(strip_code(code, 'js').split('\n'), 1):
            for var, mod in binds.items():
                if var in reassigned:
                    continue
                for mm in re.finditer(r'(?<![\w$.])' + re.escape(var) + r'\.([A-Za-z_$][\w$]*)', line):
                    attr = mm.group(1)
                    if attr not in NODE_EXPORTS[mod] and attr not in ('default', 'prototype', 'constructor'):
                        issues.append(_issue(S.HIGH, CAT_L, f"'{var}.{attr}' does not exist in Node's '{mod}' module "
                                                            f"(possible hallucinated API)", no,
                                             'ai-hallucinated-attribute'))
    return issues
