"""
HTML Language Analyzer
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
from .html_parser import HTMLParser

DEPRECATED = ['font', 'center', 'marquee', 'blink', 'big', 'strike', 'tt', 'frame', 'frameset', 'acronym', 'applet', 'basefont', 'dir']
LABEL_EXEMPT_TYPES = {'hidden', 'submit', 'button', 'reset', 'image'}


class HTMLAnalyzer(LanguageAnalyzer):
    """Complete 5-tier HTML code analyzer (parser-based, v1.1)"""

    LINE_COMMENT_PREFIXES = ('<!--',)
    METRIC_ALIASES = {'elements': 'classes', 'scripts': 'functions'}

    def __init__(self, config=None):
        super().__init__(Language.HTML, HTMLParser(), config)

    @staticmethod
    def _els(tree, tag):
        return [e for e in tree['elements'] if e['tag'] == tag]

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: HTML syntax and structure issues"""
        issues = []
        if tree['is_document']:
            if not tree['doctype']:
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                    message="Missing DOCTYPE declaration", line=1, suggestion="Add <!DOCTYPE html>"))
            for tag, msg in (('html', "Missing <html> root element"), ('head', "Missing <head> section"),
                             ('body', "Missing <body> section")):
                if not self._els(tree, tag):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                        message=msg, line=1))
        for el in tree['unclosed']:
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                message=f"Unclosed <{el['tag']}> tag", line=el['line'],
                                suggestion=f"Add </{el['tag']}>"))
        for el in tree['stray']:
            issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                message=f"Closing </{el['tag']}> without matching opening tag", line=el['line']))
        seen = set()
        for el in tree['elements']:
            if el['tag'] in DEPRECATED and (el['tag'], el['line']) not in seen:
                seen.add((el['tag'], el['line']))
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                    message=f"Deprecated <{el['tag']}> tag", line=el['line'],
                                    suggestion="Use CSS or modern HTML5 elements"))
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: HTML accessibility and document logic"""
        issues = []
        for el in self._els(tree, 'img'):
            if 'alt' not in el['attrs']:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Image missing alt attribute (accessibility)", line=el['line'],
                                    suggestion='Add alt="" (decorative) or a description'))
        label_for = {e['attrs'].get('for') for e in self._els(tree, 'label')}
        for el in tree['elements']:
            if el['tag'] not in ('input', 'select', 'textarea'):
                continue
            a = el['attrs']
            if el['tag'] == 'input' and a.get('type', 'text').lower() in LABEL_EXEMPT_TYPES:
                continue
            if 'label' in el['parents'] or a.get('id') in label_for or 'aria-label' in a or 'aria-labelledby' in a or 'title' in a:
                continue
            issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                message="Input without associated label (accessibility)", line=el['line'],
                                suggestion="Add <label for=...> or aria-label"))
        if tree['is_document']:
            html = self._els(tree, 'html')
            if html and not html[0]['attrs'].get('lang'):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Missing lang attribute on <html>", line=html[0]['line'],
                                    suggestion='<html lang="en">'))
            if not self._els(tree, 'title'):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="Missing <title> in <head>", line=1))
            metas = self._els(tree, 'meta')
            if not any('charset' in m['attrs'] or m['attrs'].get('http-equiv', '').lower() == 'content-type' for m in metas):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="Missing character encoding declaration", line=1,
                                    suggestion='<meta charset="UTF-8">'))
            if not any(m['attrs'].get('name', '').lower() == 'viewport' for m in metas):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="Missing viewport meta tag (mobile responsiveness)", line=1))
            if not any(m['attrs'].get('name', '').lower() == 'description' for m in metas):
                issues += self.style('html-meta-description', IssueCategory.LOGIC,
                                     "Missing meta description (SEO)", 1)
        h1 = self._els(tree, 'h1')
        if len(h1) > 1:
            issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                message=f"Multiple <h1> tags ({len(h1)}) - should be one per page",
                                line=h1[1]['line']))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: HTML performance issues"""
        issues = []
        divs = self._els(tree, 'div')
        if len(divs) > 50:
            issues += self.style('html-div-count', IssueCategory.PERFORMANCE,
                                 f"Many divs ({len(divs)}) - consider semantic HTML5 tags", divs[0]['line'])
        for el in tree['elements']:
            if 'style' in el['attrs']:
                issues += self.style('html-inline-style', IssueCategory.PERFORMANCE,
                                     "Inline style - use external CSS", el['line'])
        sheets = [e for e in self._els(tree, 'link') if e['attrs'].get('rel', '').lower() == 'stylesheet']
        if len(sheets) > 3:
            issues += self.style('html-stylesheets', IssueCategory.PERFORMANCE,
                                 f"Multiple stylesheets ({len(sheets)}) - consider bundling", sheets[0]['line'])
        for el in self._els(tree, 'script'):
            a = el['attrs']
            if 'head' in el['parents'] and 'src' in a and not ({'async', 'defer'} & set(a)) \
                    and a.get('type', '').lower() != 'module':
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Synchronous script in <head> blocks rendering", line=el['line'],
                                    suggestion="Add async or defer"))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: HTML security issues"""
        issues = []
        for el in tree['elements']:
            a = el['attrs']
            for attr in a:
                if re.fullmatch(r'on[a-z]+', attr):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                        message=f"Inline {attr} event handler - XSS risk / blocks strict CSP",
                                        line=el['line'], suggestion="Use addEventListener in external JS"))
                    break
            for attr in ('href', 'src', 'action', 'formaction'):
                if re.match(r'\s*javascript:', a.get(attr, ''), re.I):
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                        message=f"javascript: URL in {attr}", line=el['line'], cwe_id='CWE-79'))
            if a.get('target', '').lower() == '_blank' and el['tag'] in ('a', 'area', 'form'):
                rel = a.get('rel', '').lower().split()
                if 'noopener' not in rel and 'noreferrer' not in rel:
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                        message="target='_blank' without rel='noopener' (security risk)",
                                        line=el['line'], cwe_id='CWE-1022'))
            if el['tag'] == 'iframe' and 'sandbox' not in a:
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                    message="iframe without sandbox attribute", line=el['line']))
            if el['tag'] == 'script' and re.match(r'\s*http://', a.get('src', ''), re.I):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="Script loaded over plain HTTP", line=el['line'], cwe_id='CWE-319'))
        # POST forms without a CSRF-looking hidden field
        forms = self._els(tree, 'form')
        elements = tree['elements']
        for k, form in enumerate(forms):
            if form['attrs'].get('method', 'get').lower() != 'post':
                continue
            start = elements.index(form)
            has_token = False
            for el in elements[start + 1:]:
                if el['depth'] <= form['depth']:
                    break
                name = (el['attrs'].get('name', '') + el['attrs'].get('id', '')).lower()
                if el['tag'] == 'input' and re.search(r'csrf|xsrf|token|authenticity', name):
                    has_token = True
                    break
            if not has_token:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="POST form without visible CSRF token", line=form['line'],
                                    cwe_id='CWE-352', suggestion="Add a CSRF token hidden input"))
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: HTML structure and semantics"""
        issues = []
        if tree['max_depth'] > 15:
            issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                message=f"Deep nesting detected ({tree['max_depth']} levels)",
                                line=tree['max_depth_line'], suggestion="Flatten the structure"))
        tags = {e['tag'] for e in tree['elements']}
        if tree['is_document'] and not (tags & {'header', 'nav', 'main', 'article', 'section', 'footer', 'aside'}):
            issues += self.style('html-semantic', IssueCategory.ARCHITECTURE,
                                 "Lack of semantic HTML5 structure", 1)
        return issues
