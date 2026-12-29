"""
Code Cleaner - project defaults from [tool.code-cleaner] in pyproject.toml
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, engineering

    [tool.code-cleaner]
    exclude = ["tests/*", "vendor/*"]
    disable-rule = ["ai-todo-comment"]
    fail-on = "high"
    min-score = 80

The file is pyproject.toml in --project-root when given, otherwise the nearest one found from the
current folder upwards. Command-line flags win over the file: a scalar option given on the command
line replaces the file's value, and list options (exclude, disable-rule, known-modules) are added to
the file's list; enable-rule on the command line replaces the file's list.

Reading TOML uses the standard library's `tomllib` (Python 3.11+). On Python 3.10 the `tomli`
package is used when it is installed (`pip install "code-cleaner-ml[toml]"`); otherwise the table is
skipped with a note on stderr. The core keeps zero required third-party dependencies.
"""

import os
from typing import Any, Dict, List, Optional, Tuple

TABLE = 'code-cleaner'
FAIL_ON = ('critical', 'high', 'medium', 'low', 'info', 'none')

# option name in the file (dashes; underscores are accepted too) -> (args attribute, kind)
OPTIONS = {
    'exclude': ('exclude', 'list'),
    'disable-rule': ('disable_rule', 'list'),
    'enable-rule': ('enable_rule', 'list'),
    'known-modules': ('known_modules', 'list'),
    'fail-on': ('fail_on', 'fail_on'),
    'min-score': ('min_score', 'score'),
    'style-rules': ('style_rules', 'bool'),
    'taint': ('no_taint', 'not_bool'),
    'ai-checks': ('no_ai_checks', 'not_bool'),
    'tree-sitter': ('no_tree_sitter', 'not_bool'),
    'inline-suppressions': ('no_inline_suppressions', 'not_bool'),
}
ALIASES = {'disable-rules': 'disable-rule', 'disabled-rules': 'disable-rule', 'enable-rules': 'enable-rule',
           'enabled-rules': 'enable-rule', 'excludes': 'exclude'}
# list options whose command-line values are added to the file's (enable-rule replaces: "only these")
MERGE_LISTS = {'exclude', 'disable_rule', 'known_modules'}


class ConfigError(ValueError):
    """pyproject.toml exists but [tool.code-cleaner] cannot be used as written."""


def toml_loader():
    """tomllib (3.11+), else tomli when installed, else None."""
    try:
        import tomllib
        return tomllib
    except ImportError:   # Python 3.10
        pass
    try:
        import tomli
        return tomli
    except ImportError:
        return None


def find_pyproject(start: Optional[str] = None, project_root: Optional[str] = None) -> Optional[str]:
    """pyproject.toml in project_root (only there), else the nearest one from `start` (cwd) upwards."""
    if project_root:
        p = os.path.join(project_root, 'pyproject.toml')
        return p if os.path.isfile(p) else None
    d = os.path.abspath(start or os.getcwd())
    while True:
        p = os.path.join(d, 'pyproject.toml')
        if os.path.isfile(p):
            return p
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def read_table(path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Return ([tool.code-cleaner] table or None, note). The note explains a skipped table."""
    with open(path, 'rb') as fh:
        raw = fh.read()
    if TABLE.encode() not in raw:
        return None, None
    loader = toml_loader()
    if loader is None:
        return None, (f"{path}: [tool.{TABLE}] skipped: reading it needs Python 3.11+ (tomllib) or the "
                      f"tomli package (pip install \"code-cleaner-ml[toml]\"); using command-line options only")
    try:
        data = loader.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as e:   # tomllib.TOMLDecodeError is a ValueError
        raise ConfigError(f"{path}: invalid TOML: {e}") from e
    table = data.get('tool', {}).get(TABLE) if isinstance(data.get('tool'), dict) else None
    if table is None:
        return None, None
    if not isinstance(table, dict):
        raise ConfigError(f"{path}: [tool.{TABLE}] must be a table")
    return table, None


def _value(path: str, key: str, kind: str, v: Any) -> Any:
    where = f"{path}: [tool.{TABLE}] {key}"
    if kind == 'list':
        if isinstance(v, str):
            v = [v]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ConfigError(f"{where} must be a string or a list of strings")
        return list(v)
    if kind in ('bool', 'not_bool'):
        if not isinstance(v, bool):
            raise ConfigError(f"{where} must be true or false")
        return v if kind == 'bool' else not v
    if kind == 'fail_on':
        if not isinstance(v, str) or v.lower() not in FAIL_ON:
            raise ConfigError(f"{where} must be one of {', '.join(FAIL_ON)}")
        return v.lower()
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 100:
        raise ConfigError(f"{where} must be a number between 0 and 100")
    return float(v)


def parse_table(path: str, table: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Validate the table; return ({args attribute: value}, warnings about unknown keys)."""
    values, warnings = {}, []
    for raw_key, v in table.items():
        key = raw_key.replace('_', '-').lower()
        key = ALIASES.get(key, key)
        if key not in OPTIONS:
            warnings.append(f"{path}: unknown option '{raw_key}' in [tool.{TABLE}] ignored "
                            f"(known: {', '.join(sorted(OPTIONS))})")
            continue
        attr, kind = OPTIONS[key]
        values[attr] = _value(path, raw_key, kind, v)
    return values, warnings


def apply_to_args(args, values: Dict[str, Any]) -> None:
    """Merge file values into parsed CLI args. Command-line flags win (see the module docstring)."""
    for attr, v in values.items():
        if not hasattr(args, attr):        # e.g. `exclude` for the fix command
            continue
        cur = getattr(args, attr)
        if isinstance(v, list):
            if attr in MERGE_LISTS:
                setattr(args, attr, v + [x for x in (cur or []) if x not in v])
            elif not cur:
                setattr(args, attr, v)
        elif isinstance(v, bool):
            if not cur:                   # store_true flags: the file can turn them on, the CLI too
                setattr(args, attr, v)
        elif cur is None:
            setattr(args, attr, v)


def load_into_args(args, start: Optional[str] = None) -> Tuple[Optional[str], List[str]]:
    """Find, read and apply [tool.code-cleaner]. Returns (path used or None, notes for stderr).
    Raises ConfigError for an unusable table."""
    path = find_pyproject(start, getattr(args, 'project_root', None))
    if path is None:
        return None, []
    table, note = read_table(path)
    if table is None:
        return None, [note] if note else []
    values, warnings = parse_table(path, table)
    apply_to_args(args, values)
    return path, warnings
