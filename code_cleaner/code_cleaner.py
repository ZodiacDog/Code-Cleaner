"""
Code Cleaner - Main System
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import os
from typing import Optional, Union

from .core.base import Language, AnalysisResult, AnalyzerConfig, EXTENSION_MAP
from .languages.python_analyzer import PythonAnalyzer
from .languages.javascript_analyzer import JavaScriptAnalyzer
from .languages.typescript_analyzer import TypeScriptAnalyzer
from .languages.java_analyzer import JavaAnalyzer
from .languages.csharp_analyzer import CSharpAnalyzer
from .languages.cpp_analyzer import CppAnalyzer
from .languages.sql_analyzer import SQLAnalyzer
from .languages.go_analyzer import GoAnalyzer
from .languages.ruby_analyzer import RubyAnalyzer
from .languages.rust_analyzer import RustAnalyzer
from .languages.html_analyzer import HTMLAnalyzer
from .languages.scrawl_analyzer import SCRAWLAnalyzer


_ANALYZERS = {
    Language.PYTHON: PythonAnalyzer,
    Language.JAVASCRIPT: JavaScriptAnalyzer,
    Language.TYPESCRIPT: TypeScriptAnalyzer,
    Language.JAVA: JavaAnalyzer,
    Language.CSHARP: CSharpAnalyzer,
    Language.CPP: CppAnalyzer,
    Language.SQL: SQLAnalyzer,
    Language.GO: GoAnalyzer,
    Language.RUBY: RubyAnalyzer,
    Language.RUST: RustAnalyzer,
    Language.HTML: HTMLAnalyzer,
    Language.SCRAWL: SCRAWLAnalyzer,
}


def detect_language(file_path: str) -> Optional[Language]:
    """Guess the language from a file extension (None if unknown)."""
    ext = os.path.splitext(file_path or '')[1].lower()
    return EXTENSION_MAP.get(ext)


class CodeCleaner:
    """Main Code Cleaner system supporting 12 languages

    config: None, a dict, or an AnalyzerConfig. Example:
        CodeCleaner(config={'style_rules': True})
        CodeCleaner(config={'enabled_rules': ['sql-union-all']})
    """

    def __init__(self, config: Union[None, dict, AnalyzerConfig] = None):
        self.config = AnalyzerConfig.from_any(config)
        self.analyzers = {lang: cls(config=self.config) for lang, cls in _ANALYZERS.items()}

    def analyze(self, code: str, language: Language, file_path: str = "") -> AnalysisResult:
        """Analyze code in specified language"""
        if isinstance(language, str):
            try:
                language = Language(language.lower())
            except ValueError:
                raise ValueError(f"Unsupported language: {language}")
        analyzer = self.analyzers.get(language)
        if not analyzer:
            raise ValueError(f"Unsupported language: {language}")
        return analyzer.analyze(code, file_path)

    def analyze_file(self, file_path: str, language: Optional[Language] = None) -> AnalysisResult:
        """Analyze a code file; the language is detected from the extension if not given"""
        if language is None:
            language = detect_language(file_path)
            if language is None:
                raise ValueError(f"Cannot detect language from extension: {file_path}")
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            code = f.read()
        return self.analyze(code, language, file_path)

    detect_language = staticmethod(detect_language)

    def get_supported_languages(self):
        """Get list of supported languages"""
        return list(self.analyzers.keys())
