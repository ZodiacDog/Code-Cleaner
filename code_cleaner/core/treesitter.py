"""
Code Cleaner - optional tree-sitter support (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Loads tree-sitter grammars when they are installed (pip install "code-cleaner-ml[treesitter]")
and offers small, iterative (recursion-free) helpers over the syntax tree. Every caller must
handle parse() returning None: tree-sitter is OPTIONAL and the pattern-based analyzers remain
the fallback, exactly like esprima (JavaScript) and javalang (Java).

Grammar packages (one per language, wheels bundle the compiled grammar, no network needed):
    tree-sitter-c-sharp, tree-sitter-cpp, tree-sitter-go, tree-sitter-ruby,
    tree-sitter-rust, tree-sitter-sql, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-java
"""

import importlib
import threading
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

try:  # the binding itself
    import tree_sitter as _ts
except Exception:  # pragma: no cover - exercised by the no-optional-deps test run
    _ts = None

# grammar name -> python module providing language() ('module:function' when it is named differently)
GRAMMAR_MODULES = {
    'csharp': 'tree_sitter_c_sharp',
    'cpp': 'tree_sitter_cpp',
    'go': 'tree_sitter_go',
    'ruby': 'tree_sitter_ruby',
    'rust': 'tree_sitter_rust',
    'sql': 'tree_sitter_sql',
    'javascript': 'tree_sitter_javascript',
    'typescript': 'tree_sitter_typescript:language_typescript',
    'tsx': 'tree_sitter_typescript:language_tsx',
    'java': 'tree_sitter_java',
}

_languages: Dict[str, object] = {}
_missing: set = set()
_problems: Dict[str, str] = {}
_lock = threading.Lock()
_local = threading.local()


def _make_parser(lang):
    try:
        return _ts.Parser(lang)
    except TypeError:                # tree-sitter < 0.22
        p = _ts.Parser()
        p.set_language(lang)
        return p


def _load_language(name: str):
    if _ts is None or name in _missing:
        return None
    lang = _languages.get(name)
    if lang is not None:
        return lang
    with _lock:
        if name in _languages:
            return _languages[name]
        try:
            mod_name, _, func = GRAMMAR_MODULES[name].partition(':')
            ptr = getattr(importlib.import_module(mod_name), func or 'language')()
            try:
                lang = _ts.Language(ptr)
            except TypeError:           # very old bindings: Language(ptr, name)
                lang = _ts.Language(ptr, name)
            # A grammar built for a newer ABI than the installed binding (e.g. a version-15
            # grammar with tree-sitter 0.23) raises here; treat it as missing so
            # the pattern-based analyzer is used instead of crashing.
            _make_parser(lang)
        except Exception as e:
            _missing.add(name)
            if not isinstance(e, ModuleNotFoundError):     # installed but broken or incompatible
                _problems[name] = f"{type(e).__name__}: {e}"
            return None
        _languages[name] = lang
        return lang


def grammar_problems() -> Dict[str, str]:
    """Grammars that are installed but cannot be used, with the reason (for `code-cleaner version`)."""
    for n in GRAMMAR_MODULES:
        available(n)
    return dict(_problems)


def available(name: Optional[str] = None) -> bool:
    """True if the tree-sitter binding (and, if given, that grammar) can be loaded."""
    if _ts is None:
        return False
    return True if name is None else _load_language(name) is not None


def available_grammars() -> List[str]:
    return [n for n in GRAMMAR_MODULES if available(n)]


def _parser(name: str):
    cache = getattr(_local, 'parsers', None)
    if cache is None:
        cache = _local.parsers = {}
    p = cache.get(name)
    if p is None:
        lang = _load_language(name)
        if lang is None:
            return None
        try:
            p = _make_parser(lang)
        except Exception:
            return None
        cache[name] = p
    return p


class TSTree:
    """A parsed file: the tree-sitter tree plus the source bytes and offset helpers."""

    def __init__(self, lang: str, code: str, tree):
        self.lang = lang
        self.code = code
        self.src = code.encode('utf-8', errors='surrogatepass')
        self.tree = tree
        self.root = tree.root_node
        self._ascii = len(self.src) == len(code)
        self._b2c = None

    # ---- text / positions ----
    def text(self, node) -> str:
        if node is None:
            return ''
        return self.src[node.start_byte:node.end_byte].decode('utf-8', errors='replace')

    @staticmethod
    def line(node) -> int:
        return node.start_point[0] + 1

    @staticmethod
    def end_line(node) -> int:
        return node.end_point[0] + 1

    def char_offset(self, byte_offset: int) -> int:
        """Byte offset -> str index (identity for ASCII sources)."""
        if self._ascii:
            return byte_offset
        if self._b2c is None:
            import bisect
            starts = []
            pos = 0
            for ch in self.code:
                starts.append(pos)
                pos += len(ch.encode('utf-8', errors='surrogatepass'))
            self._b2c = (starts, bisect)
        starts, bisect = self._b2c
        return max(0, bisect.bisect_right(starts, byte_offset) - 1) if byte_offset < len(self.src) else len(self.code)

    @property
    def has_error(self) -> bool:
        return self.root.has_error


def parse(lang: str, code: str) -> Optional[TSTree]:
    """Parse `code` with the grammar `lang`; None if tree-sitter/grammar is unavailable."""
    p = _parser(lang)
    if p is None:
        return None
    try:
        t = p.parse(code.encode('utf-8', errors='surrogatepass'))
    except Exception:
        return None
    return TSTree(lang, code, t)


# --------------------------------------------------------------------------
# Iterative traversal helpers (deep inputs such as 2,000 nested brackets must not recurse)
# --------------------------------------------------------------------------

def walk(node, skip_types: Sequence[str] = (), max_nodes: int = 2_000_000) -> Iterator:
    """Pre-order walk. Children of nodes whose type is in skip_types are not visited
    (the node itself is yielded)."""
    stack = [node]
    n = 0
    while stack:
        cur = stack.pop()
        yield cur
        n += 1
        if n >= max_nodes:
            return
        if cur.type in skip_types and cur is not node:
            continue
        kids = cur.children
        if kids:
            stack.extend(reversed(kids))


def descendants_of_type(node, types, skip_types: Sequence[str] = ()) -> Iterator:
    for n in walk(node, skip_types):
        if n.type in types:
            yield n


def error_nodes(t: TSTree, limit: int = 3) -> List[Tuple[int, str]]:
    """(line, description) of the first `limit` ERROR / MISSING nodes."""
    out = []
    if not t.root.has_error:
        return out
    stack = [t.root]
    while stack and len(out) < limit:
        cur = stack.pop()
        if cur.is_missing:
            out.append((t.line(cur), f"missing '{cur.type}'"))
            continue
        if cur.type == 'ERROR':
            snippet = t.text(cur).strip().split('\n')[0][:30]
            out.append((t.line(cur), f"unexpected '{snippet}'" if snippet else 'unexpected input'))
            continue
        if cur.has_error:
            stack.extend(reversed(cur.children))
    out.sort()
    return out


def error_ratio(t: TSTree) -> float:
    """Fraction of source bytes covered by ERROR nodes (0 for a clean parse)."""
    if not t.root.has_error or not t.src:
        return 0.0
    covered = 0
    stack = [t.root]
    while stack:
        cur = stack.pop()
        if cur.type == 'ERROR':
            covered += cur.end_byte - cur.start_byte
            continue
        if cur.has_error:
            stack.extend(cur.children)
    return covered / max(1, len(t.src))
