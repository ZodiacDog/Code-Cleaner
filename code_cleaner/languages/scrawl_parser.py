"""
SCRAWL Language Parser (ROSETTA text, *.rosetta and *.scrawl)
ML Innovations - M. L. McKnight
December 2026
SCRAWL created by M. L. McKnight / ML Innovations Research Lab
Contributor: Korg (AI assistant, Grok Bot) - SCRAWL language support

Since Code Cleaner 1.4 this reads ROSETTA text the way the ROSETTA v1.4 compiler in SCRAWL v1.4.0
does (src/rosetta.rs). The work is done by scrawl_rosetta, a dependency-free Python port of that
compiler:
  * a '#' outside a string starts a comment, wherever it is;
  * a line `name:` defines a label; goto / loop / call targets may be labels;
  * every line must match a form (strict: nothing is dropped), and macros expand in full;
  * the canonical consensus.vote(proposal=, agent=, vote=) and lex.call("<phrase>") forms and the
    raw form MNEMONIC(operands) are part of the language.
"""

from typing import Any, Dict, List

from ..core.base import Language, LanguageParser
from . import scrawl_rosetta as rosetta


class SCRAWLParser(LanguageParser):
    """ROSETTA (SCRAWL readable form) parser: one statement per line, compiler-accurate."""

    def __init__(self):
        super().__init__(Language.SCRAWL)

    def parse(self, code: str) -> Any:
        """Lines, every statement (label or statement, with its compile result or error), the
        instructions the compiler emits, labels, notes and the SYNAPSE frame size."""
        program = rosetta.compile_program(code)
        frame = rosetta.program_frame(program) if not program['errors'] else None
        return {'lines': code.split('\n'), 'statements': program['statements'],
                'instructions': program['instructions'], 'labels': program['labels'],
                'errors': program['errors'], 'notes': program['notes'],
                'frame_bytes': len(frame) if frame is not None else None, 'source': code}

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Labels that are X_CALL targets act as routines."""
        called = {i['operands'][0] for i in tree['instructions'] if i['mnemonic'] == 'X_CALL'
                  and i['operands'] and isinstance(i['operands'][0], int)}
        return [{'name': st['name'], 'line': st['line']} for st in tree['statements']
                if st['kind'] == 'label' and not st['error'] and st['index'] in called]

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """ROSETTA has no classes."""
        return []

    def count_complexity(self, tree: Any) -> int:
        """1 + conditional branches and loops."""
        return 1 + sum(1 for i in tree['instructions'] if i['mnemonic'] in ('X_BRANCH', 'X_LOOP'))
