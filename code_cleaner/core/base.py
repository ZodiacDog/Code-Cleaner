"""
Code Cleaner Base Classes
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import math
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Iterable, Union
from abc import ABC, abstractmethod


class Language(Enum):
    """Supported programming languages"""
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JAVA = "java"
    CSHARP = "csharp"
    CPP = "cpp"
    SQL = "sql"
    GO = "go"
    RUBY = "ruby"
    RUST = "rust"
    HTML = "html"
    SCRAWL = "scrawl"


# File extension -> Language (used by CodeCleaner.detect_language / analyze_file)
EXTENSION_MAP = {
    '.py': Language.PYTHON, '.pyw': Language.PYTHON,
    '.js': Language.JAVASCRIPT, '.mjs': Language.JAVASCRIPT, '.cjs': Language.JAVASCRIPT,
    '.jsx': Language.JAVASCRIPT,
    '.ts': Language.TYPESCRIPT, '.tsx': Language.TYPESCRIPT, '.mts': Language.TYPESCRIPT,
    '.cts': Language.TYPESCRIPT,
    '.java': Language.JAVA,
    '.cs': Language.CSHARP,
    '.cpp': Language.CPP, '.cc': Language.CPP, '.cxx': Language.CPP, '.c': Language.CPP,
    '.h': Language.CPP, '.hpp': Language.CPP, '.hh': Language.CPP, '.hxx': Language.CPP,
    '.sql': Language.SQL,
    '.go': Language.GO,
    '.rb': Language.RUBY,
    '.rs': Language.RUST,
    '.html': Language.HTML, '.htm': Language.HTML,
    '.rosetta': Language.SCRAWL,
    '.scrawl': Language.SCRAWL,
}


class IssueSeverity(Enum):
    """Issue severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {
    IssueSeverity.CRITICAL: 0, IssueSeverity.HIGH: 1, IssueSeverity.MEDIUM: 2,
    IssueSeverity.LOW: 3, IssueSeverity.INFO: 4,
}


class IssueCategory(Enum):
    """Issue category classification"""
    SYNTAX = "syntax"
    LOGIC = "logic"
    PERFORMANCE = "performance"
    SECURITY = "security"
    ARCHITECTURE = "architecture"


@dataclass
class Issue:
    """Code issue representation"""
    severity: IssueSeverity
    category: IssueCategory
    message: str
    line: int
    column: int = 0
    code: str = ""
    cwe_id: Optional[str] = None
    suggestion: Optional[str] = None
    rule_id: Optional[str] = None   # v1.1: set for configurable style rules / internal notes
    # v1.2: source -> sink steps for taint findings: [{'line': int, 'note': str}, ...]
    trace: Optional[List[Dict[str, Any]]] = None

    @property
    def effective_rule_id(self) -> str:
        """v1.2: rule_id if set, else a stable id derived from the message (for JSON/SARIF)."""
        return self.rule_id or derive_rule_id(self)


@dataclass
class AnalysisResult:
    """Complete analysis result for a code file"""
    language: Language
    file_path: str
    issues: List[Issue] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    quality_score: float = 0.0
    security_grade: str = "A"        # v1.1: A-F grade from security-tier findings only
    security_score: float = 100.0    # v1.1: 0-100 number behind security_grade

    def get_issues_by_severity(self, severity: IssueSeverity) -> List[Issue]:
        """Get all issues of specific severity"""
        return [i for i in self.issues if i.severity == severity]

    def get_issues_by_category(self, category: IssueCategory) -> List[Issue]:
        """Get all issues of specific category"""
        return [i for i in self.issues if i.category == category]


# --------------------------------------------------------------------------
# Configuration (v1.1)
# --------------------------------------------------------------------------

@dataclass
class AnalyzerConfig:
    """
    Analyzer configuration.

    style_rules:   master switch for opinion/style rules (default False).
                   When enabled, style findings are always INFO severity.
    enabled_rules: optional set of style rule ids. If given, ONLY these style
                   rules run (and style_rules is treated as True).
    disabled_rules: rule ids to suppress (style rules, and from v1.2 any finding that
                   carries that rule_id, e.g. 'ai-debug-print' or 'taint-sql-injection').

    v1.2 options:
    tree_sitter:   None = use tree-sitter when installed (default), False = never
                   (pattern-based fallback), True = same as None (it is optional).
                   The environment variable CODE_CLEANER_NO_TREESITTER=1 also turns it off.
    taint:         data-flow tracking from untrusted sources to dangerous sinks (default True).
    ai_checks:     checks for typical AI-generated-code mistakes (default True).
    project_root:  folder used to find requirements.txt / pyproject.toml / package.json
                   (default: searched upward from the analyzed file's folder).
    known_modules: extra module/package names to treat as installed.
    scrawl_compiler: 'auto' (default) also checks SCRAWL files with the real `rosetta` compiler
                   when it is installed; 'off' never runs it (v1.4).
    inline_suppressions: honour `code-cleaner: ignore[rule-id]` comments on a finding's line
                   (default True; False reports every finding, e.g. for an audit).
    """
    style_rules: bool = False
    enabled_rules: Optional[set] = None
    disabled_rules: set = field(default_factory=set)
    tree_sitter: Optional[bool] = None
    taint: bool = True
    ai_checks: bool = True
    project_root: Optional[str] = None
    known_modules: set = field(default_factory=set)
    scrawl_compiler: str = 'auto'     # v1.4: 'auto' = also run `rosetta check` when installed, 'off' = never
    inline_suppressions: bool = True  # `# code-cleaner: ignore[rule-id]` comments (see core/suppress.py)

    @classmethod
    def from_any(cls, config: Union[None, dict, "AnalyzerConfig"]) -> "AnalyzerConfig":
        if config is None:
            return cls()
        if isinstance(config, cls):
            return config
        if isinstance(config, dict):
            enabled = config.get('enabled_rules')
            return cls(
                style_rules=bool(config.get('style_rules', False)),
                enabled_rules=set(enabled) if enabled is not None else None,
                disabled_rules=set(config.get('disabled_rules', ()) or ()),
                tree_sitter=config.get('tree_sitter', None),
                taint=bool(config.get('taint', True)),
                ai_checks=bool(config.get('ai_checks', True)),
                project_root=config.get('project_root'),
                known_modules=set(config.get('known_modules', ()) or ()),
                scrawl_compiler=str(config.get('scrawl_compiler', 'auto')),
                inline_suppressions=bool(config.get('inline_suppressions', True)),
            )
        raise TypeError("config must be None, a dict, or AnalyzerConfig")

    def style_enabled(self, rule_id: str) -> bool:
        if rule_id in self.disabled_rules:
            return False
        if self.enabled_rules is not None:
            return rule_id in self.enabled_rules
        return self.style_rules

    def use_tree_sitter(self) -> bool:
        import os
        if os.environ.get('CODE_CLEANER_NO_TREESITTER', '').strip() not in ('', '0', 'false', 'no'):
            return False
        return self.tree_sitter is not False


def derive_rule_id(issue: "Issue") -> str:
    """Stable id for findings that have no explicit rule_id (v1.0/v1.1 rules):
    '<category>/<slug of the message>'. Quoted names, numbers, parenthesised details, <tags> and
    the runtime detail after a 'Some words: ...' prefix are removed, so the id does not change
    with the analyzed code."""
    import re as _re
    msg = issue.message or ''
    # runtime detail after "Prefix words: ..." (parser error text, import names, ...)
    head, sep, _ = msg.partition(': ')
    if sep and len(head.split()) >= 2:
        msg = head
    msg = _re.sub(r"'[^']*'|\"[^\"]*\"|`[^`]*`|\([^)]*\)|</?[^<>\s]*>", ' ', msg)
    msg = _re.sub(r'\d+', ' ', msg)
    slug = _re.sub(r'[^a-z0-9]+', '-', msg.lower()).strip('-')[:60].strip('-') or 'finding'
    return f"{issue.category.value}/{slug}"


# --------------------------------------------------------------------------
# Scoring (v1.1)
# --------------------------------------------------------------------------

SEVERITY_WEIGHTS = {
    IssueSeverity.CRITICAL: 20,
    IssueSeverity.HIGH: 10,
    IssueSeverity.MEDIUM: 5,
    IssueSeverity.LOW: 2,
    IssueSeverity.INFO: 0.5,
}

# Size normalisation: penalty is divided by the file size in KLOC, with a floor
# of MIN_KLOC (100 lines) so tiny files are not over-punished or over-rewarded.
MIN_KLOC = 0.1
# Decay constant: a penalty density of SCORE_DECAY points per KLOC gives ~37/100.
SCORE_DECAY = 600.0


def quality_score_formula(issues: Iterable[Issue], code_lines: Optional[int] = None) -> float:
    """
    quality = 100 * exp(-P / (SCORE_DECAY * max(KLOC, MIN_KLOC)))
      P    = sum of severity weights (CRITICAL 20, HIGH 10, MEDIUM 5, LOW 2, INFO 0.5)
      KLOC = non-blank, non-comment code lines / 1000 (unknown -> floor)
    Always within 0..100; no issues -> 100.
    """
    issues = list(issues)
    if not issues:
        return 100.0
    penalty = sum(SEVERITY_WEIGHTS.get(i.severity, 1) for i in issues)
    kloc = max((code_lines or 0) / 1000.0, MIN_KLOC)
    score = 100.0 * math.exp(-penalty / (SCORE_DECAY * kloc))
    return round(max(0.0, min(100.0, score)), 1)


def security_grade_formula(issues: Iterable[Issue]):
    """
    security_score = max(0, 100 - S),  S = 30*CRITICAL + 15*HIGH + 5*MEDIUM + 1*LOW
    (security-category issues only; INFO ignored; NOT size-normalised, because one
    injection flaw is equally serious in a 10-line or a 10,000-line file).
    Grade: A >= 90, B >= 80, C >= 70, D >= 60, else F.
    Caps: any CRITICAL -> at best D; any HIGH -> at best B.
    """
    sec = [i for i in issues if i.category == IssueCategory.SECURITY]
    w = {IssueSeverity.CRITICAL: 30, IssueSeverity.HIGH: 15, IssueSeverity.MEDIUM: 5,
         IssueSeverity.LOW: 1, IssueSeverity.INFO: 0}
    s = sum(w.get(i.severity, 0) for i in sec)
    score = max(0.0, 100.0 - s)
    if score >= 90:
        grade = 'A'
    elif score >= 80:
        grade = 'B'
    elif score >= 70:
        grade = 'C'
    elif score >= 60:
        grade = 'D'
    else:
        grade = 'F'
    order = 'ABCDF'
    if any(i.severity == IssueSeverity.CRITICAL for i in sec):
        grade = order[max(order.index(grade), order.index('D'))]
    elif any(i.severity == IssueSeverity.HIGH for i in sec):
        grade = order[max(order.index(grade), order.index('B'))]
    return grade, float(score)


# --------------------------------------------------------------------------
# Parser / Analyzer base classes
# --------------------------------------------------------------------------

class LanguageParser(ABC):
    """Abstract base class for language parsers"""

    def __init__(self, language: Language):
        self.language = language

    @abstractmethod
    def parse(self, code: str) -> Any:
        """Parse code and return AST or equivalent structure"""
        pass

    @abstractmethod
    def get_functions(self, ast: Any) -> List[Dict[str, Any]]:
        """Extract function definitions from AST"""
        pass

    @abstractmethod
    def get_classes(self, ast: Any) -> List[Dict[str, Any]]:
        """Extract class definitions from AST"""
        pass


class LanguageAnalyzer(ABC):
    """Abstract base class for language analyzers"""

    # Comment prefixes used for metrics (override per language)
    LINE_COMMENT_PREFIXES = ('//',)
    # Extra metric aliases kept for backward compatibility, e.g. {'methods': 'functions'}
    METRIC_ALIASES: Dict[str, str] = {}
    # v1.2: tree-sitter grammar name (None = not used) and whether the parse result is
    # attached to the parser's tree dict as tree['ts'] for AST-based rules.
    TS_LANG: Optional[str] = None
    TS_ATTACH: bool = False

    def __init__(self, language: Language, parser: LanguageParser, config=None):
        self.language = language
        self.parser = parser
        self.config = AnalyzerConfig.from_any(config)
        self._file_path = ""

    # ---- template method (v1.1: shared by all languages) ----
    def analyze(self, code: str, file_path: str = "") -> AnalysisResult:
        """Perform complete 5-tier analysis"""
        if not isinstance(code, str):
            raise TypeError(f"code must be str, not {type(code).__name__}")
        self._file_path = file_path or ""
        tree = self.parser.parse(code)
        # v1.2: optional tree-sitter parse (C#, C++, Go, Ruby, Rust, SQL, TypeScript; JavaScript and Java for taint)
        ts_tree = None
        grammar = self.tree_sitter_grammar(code, self._file_path)
        if grammar and self.config.use_tree_sitter():
            from .treesitter import parse as ts_parse
            ts_tree = ts_parse(grammar, code)
            if ts_tree is not None and self.TS_ATTACH and isinstance(tree, dict):
                tree['ts'] = ts_tree

        issues: List[Issue] = []
        tiers = [
            ('syntax', self.analyze_syntax), ('logic', self.analyze_logic),
            ('performance', self.analyze_performance), ('security', self.analyze_security),
            ('architecture', self.analyze_architecture),
        ]
        for name, tier in tiers:
            try:
                issues.extend(tier(code, tree) or [])
            except Exception as e:  # never let one rule take the whole analysis down
                issues.append(Issue(
                    severity=IssueSeverity.INFO, category=IssueCategory.SYNTAX,
                    message=f"Internal analyzer error in {name} tier: {type(e).__name__}: {e}",
                    line=1, rule_id='internal-error'))

        # v1.2: tree-sitter rule ports, taint tracking and AI-mistake checks
        try:
            from .postprocess import post_process
            issues = post_process(self, code, tree, ts_tree, issues)
        except Exception as e:  # same guarantee as the tiers
            issues.append(Issue(
                severity=IssueSeverity.INFO, category=IssueCategory.SYNTAX,
                message=f"Internal analyzer error in v1.2 checks: {type(e).__name__}: {e}",
                line=1, rule_id='internal-error'))

        issues, suppressed = self.filter_issues(code, self.finalize_issues(issues))
        metrics = self.compute_metrics(code, tree)
        if suppressed:
            metrics['suppressed'] = suppressed
        quality = self.calculate_quality_score(issues, metrics.get('code_lines'))
        grade, sec_score = self.calculate_security_grade(issues)
        return AnalysisResult(
            language=self.language, file_path=file_path, issues=issues, metrics=metrics,
            quality_score=quality, security_grade=grade, security_score=sec_score)

    @staticmethod
    def finalize_issues(issues: List[Issue]) -> List[Issue]:
        """Normalise line numbers, drop exact duplicates, sort by line then severity."""
        seen = set()
        out = []
        for i in issues:
            if not isinstance(i.line, int) or i.line < 1:
                i.line = 1
            key = (i.line, i.message, i.category)
            if key in seen:
                continue
            seen.add(key)
            out.append(i)
        out.sort(key=lambda i: (i.line, SEVERITY_ORDER.get(i.severity, 9)))
        return out

    def filter_issues(self, code: str, issues: List[Issue]):
        """Apply disabled_rules and inline `code-cleaner: ignore[...]` comments; return (issues, suppressed)."""
        if self.config.disabled_rules:
            issues = [i for i in issues if i.effective_rule_id not in self.config.disabled_rules]
        if not self.config.inline_suppressions:
            return issues, 0
        from .suppress import apply as apply_suppressions
        return apply_suppressions(code, self.LINE_COMMENT_PREFIXES, issues)

    def compute_metrics(self, code: str, tree: Any) -> Dict[str, Any]:
        lines = code.split('\n')
        prefixes = self.LINE_COMMENT_PREFIXES
        comment = [l for l in lines if l.strip() and l.strip().startswith(prefixes)]
        blank = [l for l in lines if not l.strip()]
        try:
            functions = self.parser.get_functions(tree)
        except Exception:
            functions = []
        try:
            classes = self.parser.get_classes(tree)
        except Exception:
            classes = []
        try:
            complexity = self.parser.count_complexity(tree)
        except Exception:
            complexity = 0
        metrics = {
            'total_lines': len(lines),
            'code_lines': len(lines) - len(comment) - len(blank),
            'comment_lines': len(comment),
            'blank_lines': len(blank),
            'functions': len(functions),
            'classes': len(classes),
            'complexity': complexity,
        }
        for alias, src in self.METRIC_ALIASES.items():
            metrics[alias] = metrics[src]
        return metrics

    def tree_sitter_grammar(self, code: str, file_path: str) -> Optional[str]:
        """Grammar used for this file (TS_LANG; TypeScript picks 'tsx' for .tsx files)."""
        return self.TS_LANG

    # ---- style-rule helper ----
    def style(self, rule_id: str, category: IssueCategory, message: str, line: int, **kw) -> List[Issue]:
        """Return [INFO issue] if style rule `rule_id` is enabled, else []."""
        if not self.config.style_enabled(rule_id):
            return []
        kw.pop('severity', None)
        return [Issue(severity=IssueSeverity.INFO, category=category, message=message,
                      line=line, rule_id=rule_id, **kw)]

    @abstractmethod
    def analyze_syntax(self, code: str, ast: Any) -> List[Issue]:
        """Tier 1: Syntax analysis"""
        pass

    @abstractmethod
    def analyze_logic(self, code: str, ast: Any) -> List[Issue]:
        """Tier 2: Logic analysis"""
        pass

    @abstractmethod
    def analyze_performance(self, code: str, ast: Any) -> List[Issue]:
        """Tier 3: Performance analysis"""
        pass

    @abstractmethod
    def analyze_security(self, code: str, ast: Any) -> List[Issue]:
        """Tier 4: Security analysis"""
        pass

    @abstractmethod
    def analyze_architecture(self, code: str, ast: Any) -> List[Issue]:
        """Tier 5: Architecture analysis"""
        pass

    def calculate_quality_score(self, issues: List[Issue], code_lines: Optional[int] = None) -> float:
        """Calculate overall quality score (0-100), size-adjusted (see quality_score_formula)."""
        return quality_score_formula(issues, code_lines)

    def calculate_security_grade(self, issues: List[Issue]):
        """Return (grade 'A'-'F', security_score 0-100)."""
        return security_grade_formula(issues)
