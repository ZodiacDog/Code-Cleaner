"""
HTML Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from html.parser import HTMLParser as _StdHTMLParser
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser

VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param',
        'source', 'track', 'wbr', 'keygen', 'command', 'basefont', 'frame', 'isindex'}
OPTIONAL_CLOSE = {'p', 'li', 'dt', 'dd', 'tr', 'td', 'th', 'thead', 'tbody', 'tfoot', 'option',
                  'optgroup', 'colgroup', 'caption', 'rb', 'rt', 'rp', 'html', 'head', 'body'}
SIBLING_CLOSES = {'li': {'li'}, 'dt': {'dt', 'dd'}, 'dd': {'dt', 'dd'}, 'tr': {'tr', 'td', 'th'},
                  'td': {'td', 'th'}, 'th': {'td', 'th'}, 'option': {'option'}, 'p': {'p'},
                  'thead': {'tbody', 'tr', 'td', 'th'}, 'tbody': {'thead', 'tbody', 'tr', 'td', 'th'},
                  'tfoot': {'tbody', 'tr', 'td', 'th'}}
BLOCK_CLOSES_P = {'address', 'article', 'aside', 'blockquote', 'div', 'dl', 'fieldset', 'footer', 'form',
                  'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'main', 'nav', 'ol', 'p', 'pre',
                  'section', 'table', 'ul', 'figure', 'details'}


class _TreeBuilder(_StdHTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements: List[Dict[str, Any]] = []
        self.stack: List[Dict[str, Any]] = []
        self.unclosed: List[Dict[str, Any]] = []
        self.stray: List[Dict[str, Any]] = []
        self.max_depth = 0
        self.max_depth_line = 1
        self.doctype = None
        self.text_by_tag: Dict[int, List[str]] = {}

    def _pop_implicit(self, tag):
        closes = SIBLING_CLOSES.get(tag, set())
        if tag in BLOCK_CLOSES_P and self.stack and self.stack[-1]['tag'] == 'p':
            self.stack.pop()
        while closes and self.stack and self.stack[-1]['tag'] in closes:
            self.stack.pop()

    def handle_starttag(self, tag, attrs):
        line = self.getpos()[0]
        self._pop_implicit(tag)
        el = {'tag': tag, 'attrs': {k.lower(): (v if v is not None else '') for k, v in attrs},
              'line': line, 'depth': len(self.stack) + 1, 'parents': [e['tag'] for e in self.stack],
              'text': []}
        self.elements.append(el)
        if tag not in VOID:
            self.stack.append(el)
            if len(self.stack) > self.max_depth:
                self.max_depth = len(self.stack)
                self.max_depth_line = line

    def handle_startendtag(self, tag, attrs):
        line = self.getpos()[0]
        self._pop_implicit(tag)
        self.elements.append({'tag': tag, 'attrs': {k.lower(): (v if v is not None else '') for k, v in attrs},
                              'line': line, 'depth': len(self.stack) + 1,
                              'parents': [e['tag'] for e in self.stack], 'text': []})

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        for k in range(len(self.stack) - 1, -1, -1):
            if self.stack[k]['tag'] == tag:
                for el in self.stack[k + 1:]:
                    if el['tag'] not in OPTIONAL_CLOSE:
                        self.unclosed.append(el)
                del self.stack[k:]
                return
        self.stray.append({'tag': tag, 'line': self.getpos()[0]})

    def handle_data(self, data):
        if self.stack:
            self.stack[-1]['text'].append(data)

    def handle_decl(self, decl):
        if decl.lower().startswith('doctype'):
            self.doctype = decl


class HTMLParser(LanguageParser):
    """HTML parser built on the standard library's tolerant html.parser (v1.1)"""

    def __init__(self):
        super().__init__(Language.HTML)

    def parse(self, code: str) -> Any:
        b = _TreeBuilder()
        error = None
        try:
            b.feed(code)
            b.close()
        except Exception as e:  # html.parser is very tolerant; be defensive anyway
            error = str(e)
        for el in b.stack:
            if el['tag'] not in OPTIONAL_CLOSE:
                b.unclosed.append(el)
        tags = {e['tag'] for e in b.elements}
        is_document = bool(b.doctype) or bool(tags & {'html', 'head', 'body'})
        return {'code': code, 'lines': code.split('\n'), 'elements': b.elements,
                'unclosed': b.unclosed, 'stray': b.stray, 'max_depth': b.max_depth,
                'max_depth_line': b.max_depth_line, 'doctype': b.doctype,
                'is_document': is_document, 'error': error}

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        functions = []
        for el in tree['elements']:
            if el['tag'] == 'script':
                text = ''.join(el['text'])
                for m in re.finditer(r'\bfunction\s+(\w+)\s*\(', text):
                    functions.append({'name': m.group(1), 'line': el['line'] + text[:m.start()].count('\n')})
        return functions

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        return [{'name': el['tag'], 'line': el['line']} for el in tree['elements']
                if el['tag'] in ('div', 'section', 'article', 'main', 'header', 'footer')]

    def count_complexity(self, tree: Any) -> int:
        return tree['max_depth']
