"""
Code Cleaner Package
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

from .code_cleaner import CodeCleaner, detect_language
from .core.base import (
    Language, AnalysisResult, AnalyzerConfig, Issue, IssueSeverity, IssueCategory,
)

__version__ = '2.0.0'

ATTRIBUTION = ("Code Cleaner was developed and created by ML Innovations Research Lab with the intention "
               "of eliminating the woes associated with garbage code.\n"
               "Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering.\n"
               "Licensed under the Apache License 2.0; see LICENSE and NOTICE.")

__all__ = ['CodeCleaner', 'detect_language', 'Language', 'AnalysisResult', 'AnalyzerConfig',
           'Issue', 'IssueSeverity', 'IssueCategory', '__version__', 'ATTRIBUTION',
           # v1.2 (imported lazily: code_cleaner.output, code_cleaner.fixloop, code_cleaner.cli)
           'treesitter_available']


def treesitter_available():
    """Names of the tree-sitter grammars usable in this environment (empty if none)."""
    from .core import treesitter
    return treesitter.available_grammars() if treesitter.available() else []
