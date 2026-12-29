"""
SQL Language Analyzer
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import List, Any
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from .sql_parser import SQLParser, SQL_DECISIONS

KEYWORDS = ['SELECT', 'FROM', 'WHERE', 'INSERT', 'INTO', 'UPDATE', 'DELETE', 'JOIN', 'ON', 'AND', 'OR',
            'ORDER', 'GROUP', 'BY', 'HAVING', 'VALUES', 'SET', 'CREATE', 'TABLE', 'AS', 'NOT', 'NULL', 'IS', 'IN']
KEYWORD_RE = re.compile(r'\b(' + '|'.join(KEYWORDS) + r')\b', re.I)
RESERVED = ['USER', 'ORDER', 'GROUP', 'TABLE', 'INDEX', 'KEY', 'DATE', 'TIME', 'TIMESTAMP', 'SELECT',
            'FROM', 'WHERE', 'DESC', 'ASC', 'COLUMN', 'CHECK', 'DEFAULT', 'LEVEL', 'RANGE', 'ROWS']
CLAUSE_END = r'(?=\bWHERE\b|\bGROUP\s+BY\b|\bORDER\s+BY\b|\bHAVING\b|\bLIMIT\b|\bUNION\b|\bJOIN\b|\bINNER\b|\bLEFT\b|\bRIGHT\b|\bFULL\b|\bCROSS\b|\bON\b|;|\)|$)'


class SQLAnalyzer(LanguageAnalyzer):
    """Complete 5-tier SQL code analyzer"""

    LINE_COMMENT_PREFIXES = ('--', '/*', '*')
    TS_LANG = 'sql'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True
    METRIC_ALIASES = {'procedures': 'functions', 'tables': 'classes'}

    def __init__(self, config=None):
        super().__init__(Language.SQL, SQLParser(), config)

    def _line(self, tree, offset):
        return tree['index'].line(offset)

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: SQL syntax and style issues"""
        issues = []
        upper = tree['upper']
        stripped = tree['stripped']

        for m in re.finditer(r'\bSELECT\s+(?:DISTINCT\s+|TOP\s+\d+\s+)?(?:\w+\.)?\*', upper):
            if not re.match(r'\s*\)', upper[m.end():]) and not re.search(r'EXISTS\s*\(\s*$', upper[max(0, m.start() - 20):m.start()]):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                    message="Avoid SELECT * - specify columns explicitly",
                                    line=self._line(tree, m.start()), suggestion="List specific columns needed"))

        stmts = tree['statements']
        if stmts and not stmts[-1]['terminated']:
            issues += self.style('sql-semicolon', IssueCategory.SYNTAX,
                                 "Missing semicolon at end of statement", stmts[-1]['line'])

        # keyword case consistency (style): compare the case of real keyword tokens only
        cases = set()
        for m in KEYWORD_RE.finditer(stripped):
            w = m.group(1)
            cases.add('upper' if w.isupper() else 'lower' if w.islower() else 'mixed')
        if len(cases) > 1:
            issues += self.style('sql-keyword-case', IssueCategory.SYNTAX,
                                 "Inconsistent keyword capitalization", 1,
                                 suggestion="Use consistent UPPER or lower case for SQL keywords")

        # column aliases without AS (style): items "expr alias" in a select list
        for st in stmts:
            m = re.match(r'SELECT\s+(?:DISTINCT\s+)?(.*?)\bFROM\b', st['upper'], re.S)
            if not m:
                continue
            for item in self._split_top(m.group(1)):
                if re.fullmatch(r'\s*[\w.]+(?:\([^()]*\))?\s+([A-Z_]\w*)\s*', item) and \
                        re.fullmatch(r'\s*[\w.]+(?:\([^()]*\))?\s+([A-Z_]\w*)\s*', item).group(1) not in KEYWORDS:
                    issues += self.style('sql-alias-as', IssueCategory.SYNTAX,
                                         "Use AS keyword for column aliases", st['line'],
                                         suggestion="SELECT column AS alias")
                    break

        # reserved words used as identifiers: table names and column definitions
        rw = '|'.join(RESERVED)
        for m in re.finditer(rf'\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+({rw})\b(?!\s*\()', upper):
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                message=f"Reserved word '{m.group(1)}' used as identifier",
                                line=self._line(tree, m.start(1)), suggestion="Quote it or choose a different name"))
        for st in stmts:
            if not st['upper'].startswith('CREATE') or not re.match(r'CREATE\s+(?:\w+\s+)*TABLE\b', st['upper']):
                continue
            open_p = st['upper'].find('(')
            if open_p == -1:
                continue
            body = st['upper'][open_p + 1:]
            offset = st['start'] + open_p + 1
            pos = 0
            for item in self._split_top(body, keep_pos=True):
                text, rel = item
                first = re.match(r'\s*([A-Z_]\w*)\s+[A-Z]', text)
                if first and first.group(1) in RESERVED and not re.match(
                        r'\s*(?:PRIMARY|FOREIGN|UNIQUE|CONSTRAINT|CHECK|INDEX|KEY)\b\s*(?:KEY\b|\(|\w+\s*\()', text):
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                        message=f"Reserved word '{first.group(1)}' used as column name",
                                        line=self._line(tree, offset + rel + first.start(1)),
                                        suggestion="Quote it or choose a different name"))
        return issues

    @staticmethod
    def _split_top(text: str, keep_pos: bool = False):
        """Split on commas at parenthesis depth 0."""
        parts, depth, start = [], 0, 0
        for k, ch in enumerate(text):
            if ch == '(':
                depth += 1
            elif ch == ')':
                if depth == 0:
                    parts.append((text[start:k], start))
                    return parts if keep_pos else [p for p, _ in parts]
                depth -= 1
            elif ch == ',' and depth == 0:
                parts.append((text[start:k], start))
                start = k + 1
        parts.append((text[start:], start))
        return parts if keep_pos else [p for p, _ in parts]

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: SQL logical errors and anti-patterns"""
        issues = []
        upper = tree['upper']
        # = NULL comparisons (not SET col = NULL / VALUES)
        for m in re.finditer(r'(?:=|<>|!=)\s*NULL\b|\bNULL\s*(?:=|<>|!=)', upper):
            before = upper[:m.start()]
            stmt_start = before.rfind(';') + 1
            ctx = before[stmt_start:]
            last = None
            for km in re.finditer(r'\b(SET|WHERE|ON|HAVING|WHEN|VALUES|AND|OR|DEFAULT)\b', ctx):
                last = km.group(1)
            if last in ('SET', 'VALUES', 'DEFAULT') or (last is None):
                continue
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                message="Use IS NULL / IS NOT NULL instead of = NULL",
                                line=self._line(tree, m.start()), suggestion="WHERE column IS NULL"))
        for m in re.finditer(r'\bNOT\s+IN\s*\(\s*SELECT\b', upper):
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                message="NOT IN (subquery) returns no rows if the subquery yields a NULL",
                                line=self._line(tree, m.start()), suggestion="Use NOT EXISTS"))
        for st in tree['statements']:
            u = st['upper']
            if re.match(r'SELECT\s+DISTINCT\b', u) and 'ORDER BY' not in u:
                issues += self.style('sql-distinct-order', IssueCategory.LOGIC,
                                     "DISTINCT without ORDER BY has unpredictable ordering", st['line'])
        for m in re.finditer(r'\bUNION\b(?!\s+ALL)', upper):
            issues += self.style('sql-union-all', IssueCategory.LOGIC,
                                 "Consider UNION ALL if duplicates don't need removal", self._line(tree, m.start()))
        for m in re.finditer(r'\bIN\s*\(\s*SELECT\b', upper):
            issues += self.style('sql-in-subquery', IssueCategory.LOGIC,
                                 "Subquery in IN - consider JOIN/EXISTS", self._line(tree, m.start()))
        for m in re.finditer(r'\bCOUNT\s*\(\s*(?!\*|DISTINCT\b|1\s*\))[\w.]+\s*\)', upper):
            issues += self.style('sql-count-column', IssueCategory.LOGIC,
                                 "COUNT(column) excludes NULLs - use COUNT(*) to count rows", self._line(tree, m.start()))
        # DELETE / UPDATE without WHERE
        for st in tree['statements']:
            u = st['upper']
            if (re.match(r'DELETE\s+(?:FROM\s+)?[\w.#\[\]"`]+\s*;?$', u) or
                    (re.match(r'UPDATE\s+[\w.#\[\]"`]+\s+SET\b', u) and not re.search(r'\bWHERE\b', u))):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                    message="DELETE/UPDATE without WHERE affects all rows",
                                    line=st['line'], suggestion="Add a WHERE clause (or use TRUNCATE intentionally)"))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: SQL performance issues"""
        issues = []
        upper = tree['upper']
        ws_upper = tree['with_strings'].upper()
        for st in tree['statements']:
            u = st['upper']
            # cartesian product: FROM a, b without WHERE / JOIN ... ON
            for m in re.finditer(r'\bFROM\b(.*?)' + CLAUSE_END, u, re.S):
                tables = self._split_top(m.group(1))
                if len(tables) > 1 and not re.search(r'\bWHERE\b', u[m.end():]):
                    issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.PERFORMANCE,
                                        message="Potential cartesian join - comma-joined tables without WHERE",
                                        line=st['line'], suggestion="Use explicit JOIN with ON clause"))
                    break
            # functions applied to a column in WHERE
            wm = re.search(r'\bWHERE\b(.*)', u, re.S)
            if wm:
                where = wm.group(1)
                for fm in re.finditer(r'\b(UPPER|LOWER|SUBSTRING|SUBSTR|LEFT|RIGHT|YEAR|MONTH|DAY|DATE|TRIM|CAST|CONVERT)\s*\(\s*[A-Z_][\w.]*\s*[,)]\s*\)?\s*(?:=|<|>|LIKE|IN|BETWEEN)', where):
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                        message=f"Function {fm.group(1)}() on a column in WHERE prevents index usage",
                                        line=st['line'], suggestion="Rewrite so the bare column is compared"))
                if len(re.findall(r'\bOR\b', where)) > 2:
                    issues += self.style('sql-many-or', IssueCategory.PERFORMANCE,
                                         "Multiple OR conditions may prevent index usage", st['line'])
            if re.match(r'SELECT\s+DISTINCT\b', u) and u.split('FROM')[0].count(',') > 5:
                issues += self.style('sql-distinct-many', IssueCategory.PERFORMANCE,
                                     "DISTINCT on many columns is expensive", st['line'])
        for m in re.finditer(r"\bLIKE\s+N?'%", ws_upper):
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                message="LIKE with leading % prevents index usage",
                                line=self._line(tree, m.start()), suggestion="Avoid leading wildcards when possible"))
        for m in re.finditer(r"(?:=|<>)\s*'\d+'", ws_upper):
            issues += self.style('sql-quoted-number', IssueCategory.PERFORMANCE,
                                 "Quoted number - implicit conversion if the column is numeric",
                                 self._line(tree, m.start()))
        # nested subqueries: depth of parentheses that start with SELECT
        stack, best, where = [], 0, 0
        for k, ch in enumerate(upper):
            if ch == '(':
                is_sel = bool(re.match(r'\(\s*SELECT\b', upper[k:k + 20]))
                stack.append(is_sel)
                d = sum(stack)
                if d > best:
                    best, where = d, k
            elif ch == ')' and stack:
                stack.pop()
        if best > 3:
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                message=f"Deep nesting of subqueries (depth {best})",
                                line=self._line(tree, where), suggestion="Break into CTEs or temp tables"))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: SQL security vulnerabilities"""
        issues = []
        upper = tree['upper']
        ws = tree['with_strings']
        ws_upper = ws.upper()
        # dynamic SQL: variables built by concatenation and executed
        built = set()
        for m in re.finditer(r'\b(?:SET|SELECT)\s+(@\w+)\s*=\s*([^;]*)', ws_upper):
            rhs = m.group(2)
            if ('+' in rhs or '||' in rhs or 'CONCAT' in rhs) and re.search(r"'[^']*\b(SELECT|INSERT|UPDATE|DELETE|EXEC|DROP)\b", rhs):
                built.add(m.group(1))
        for m in re.finditer(r"\bEXEC(?:UTE)?\s*(?:\(\s*)?(?:(@\w+)|'[^']*'\s*(?:\+|\|\|))", ws_upper):
            var = m.group(1)
            if var is None or var in built:
                issues.append(Issue(severity=IssueSeverity.CRITICAL, category=IssueCategory.SECURITY,
                                    message="Dynamic SQL built by concatenation and executed - SQL injection risk",
                                    line=self._line(tree, m.start()), cwe_id='CWE-89',
                                    suggestion="Use sp_executesql with parameters"))
        for m in re.finditer(r'\bSP_EXECUTESQL\s+(@\w+)\s*;?\s*$', ws_upper, re.M):
            if m.group(1) in built:
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="sp_executesql on a concatenated string without parameters",
                                    line=self._line(tree, m.start()), cwe_id='CWE-89'))
        cred = [
            (r"\b(?:PASSWORD|PWD)\s*=\s*'[^']+'", "Hardcoded password"),
            (r"\bIDENTIFIED\s+BY\s+'[^']+'", "Hardcoded password"),
            (r"\bWITH\s+PASSWORD\s*=\s*N?'[^']+'", "Hardcoded password"),
            (r"\bUSER\s*=\s*'SA'", "Hardcoded admin user"),
        ]
        for pat, msg in cred:
            for m in re.finditer(pat, ws_upper):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY, message=msg,
                                    line=self._line(tree, m.start()), cwe_id='CWE-798',
                                    suggestion="Use environment variables or secure config"))
        for m in re.finditer(r'\bGRANT\s+ALL\b', upper):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                message="GRANT ALL gives excessive permissions", line=self._line(tree, m.start()),
                                cwe_id='CWE-250', suggestion="Grant minimum required permissions"))
        for m in re.finditer(r'\bTO\s+PUBLIC\b', upper):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                message="Granting to PUBLIC exposes to all users", line=self._line(tree, m.start()),
                                suggestion="Grant to specific roles"))
        for m in re.finditer(r'\bENCRYPT\s*=\s*(?:FALSE|NO|OFF)\b', ws_upper):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                message="Unencrypted database connection", line=self._line(tree, m.start()),
                                cwe_id='CWE-319', suggestion="Enable encryption"))
        for proc, sev in (('XP_CMDSHELL', IssueSeverity.CRITICAL), ('SP_OACREATE', IssueSeverity.HIGH),
                          ('SP_OAMETHOD', IssueSeverity.HIGH)):
            for m in re.finditer(rf'\b{proc}\b', upper):
                issues.append(Issue(severity=sev, category=IssueCategory.SECURITY,
                                    message=f"Dangerous procedure {proc.lower()} allows OS command execution",
                                    line=self._line(tree, m.start()), cwe_id='CWE-78',
                                    suggestion="Avoid or restrict access to system procedures"))
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: SQL architecture and design"""
        issues = []
        upper = tree['upper']
        stmts = tree['statements']
        for st in stmts:
            u = st['upper']
            cx = 1 + len(SQL_DECISIONS.findall(u)) + len(re.findall(r'\(\s*SELECT\b', u))
            if cx > 20 and not u.startswith('CREATE PROC') and not re.match(r'CREATE\s+(?:OR\s+\w+\s+)?(?:PROCEDURE|FUNCTION)', u):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"High query complexity: {cx}", line=st['line'],
                                    suggestion="Break into CTEs, views, or multiple queries"))
            if re.match(r'CREATE\s+(?:TEMPORARY\s+|TEMP\s+)?TABLE\b', u) and '#' not in u.split('(')[0]:
                name = re.match(r'CREATE\s+(?:TEMPORARY\s+|TEMP\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w.\[\]"`]+)', u)
                tname = name.group(1) if name else ''
                if 'PRIMARY KEY' not in u and not re.search(rf'ALTER\s+TABLE\s+{re.escape(tname)}\s+ADD\s+(?:CONSTRAINT\s+\w+\s+)?PRIMARY\s+KEY', upper):
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                        message="Table missing PRIMARY KEY constraint", line=st['line'],
                                        suggestion="Add PRIMARY KEY for data integrity and performance"))
            if u.startswith('SELECT') and not re.search(r'\bORDER\s+BY\b|\bTOP\b|\bLIMIT\b|\bCOUNT\s*\(|\bINTO\b', u):
                issues += self.style('sql-select-order', IssueCategory.ARCHITECTURE,
                                     "SELECT without ORDER BY has unpredictable ordering", st['line'])
        if len(self.parser.get_classes(tree)) > 1 and 'FOREIGN KEY' not in upper and 'REFERENCES' not in upper:
            issues += self.style('sql-foreign-keys', IssueCategory.ARCHITECTURE,
                                 "Tables missing FOREIGN KEY constraints", 1)
        for proc in self.parser.get_functions(tree):
            if proc['type'] == 'trigger':
                continue
            start = tree['index'].starts[proc['line'] - 1]
            nxt = re.search(r'\bCREATE\s+(?:OR\s+\w+\s+)?(?:PROCEDURE|PROC|FUNCTION|TRIGGER)\b', upper[start + 10:])
            body = upper[start:start + 10 + nxt.start()] if nxt else upper[start:]
            if re.search(r'\b(?:INSERT|UPDATE|DELETE|MERGE)\b', body) and not re.search(
                    r'\bBEGIN\s+TRY\b|@@ERROR|\bEXCEPTION\s+WHEN\b|\bDECLARE\s+(?:EXIT|CONTINUE)\s+HANDLER\b|\bEXCEPTION\b', body):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.ARCHITECTURE,
                                    message="Procedure modifies data without error handling", line=proc['line'],
                                    suggestion="Add TRY...CATCH / EXCEPTION handling"))
        for m in re.finditer(r'\bDECLARE\s+\w+\s+(?:\w+\s+)*CURSOR\b', upper):
            issues += self.style('sql-cursor', IssueCategory.ARCHITECTURE,
                                 "Cursor usage - consider a set-based approach", self._line(tree, m.start()))
        begin = re.search(r'\bBEGIN\s+(?:TRAN|TRANSACTION)\b|\bSTART\s+TRANSACTION\b', upper)
        if begin:
            if not re.search(r'\bCOMMIT\b', upper):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.ARCHITECTURE,
                                    message="Transaction started but no COMMIT found",
                                    line=self._line(tree, begin.start()),
                                    suggestion="Ensure all transactions are committed or rolled back"))
            if not re.search(r'\bROLLBACK\b', upper):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message="Transaction without error rollback handling",
                                    line=self._line(tree, begin.start()), suggestion="Add ROLLBACK in error handling"))
        for m in re.finditer(r'\bCREATE\s+TABLE\s+(#\w+)', upper):
            if not re.search(rf'\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?{re.escape(m.group(1))}\b', upper):
                issues += self.style('sql-temp-table-drop', IssueCategory.ARCHITECTURE,
                                     "Temp table without explicit DROP", self._line(tree, m.start()))
        return issues
