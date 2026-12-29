"""
SCRAWL Language Analyzer (ROSETTA text, *.rosetta and *.scrawl)
ML Innovations - M. L. McKnight
December 2026
SCRAWL created by M. L. McKnight / ML Innovations Research Lab
Contributor: Korg (AI assistant, Grok Bot) - SCRAWL language support

SCRAWL (Structured Compressed Runtime for Agent-to-Agent Workload Language) is a binary
instruction set for agent-to-agent messages, built to cut latency: agents send compact
SYNAPSE frames instead of JSON and the receiver executes them on a register VM. ROSETTA is
its readable form.

Since Code Cleaner 1.4 the rules check ROSETTA text against the ROSETTA v1.4 compiler and the
VM in SCRAWL v1.4.0 (https://github.com/ZodiacDog/SCRAWL-v1.1): the compiler's own errors and
notes (through the pure-Python port in scrawl_rosetta), operand order as the VM reads it,
labels, and, when the `rosetta` tool is installed, a check by the real compiler. See
docs/languages/scrawl.md and docs/languages/scrawl/USING_SCRAWL.md.
"""

from typing import Any, Dict, List, Optional

from ..core.base import Language, LanguageAnalyzer, Issue, IssueSeverity as S, IssueCategory
from . import scrawl_isa as isa
from . import scrawl_rosetta as rosetta
from .scrawl_parser import SCRAWLParser

CAT_X, CAT_L, CAT_P, CAT_S, CAT_A = (IssueCategory.SYNTAX, IssueCategory.LOGIC, IssueCategory.PERFORMANCE,
                                     IssueCategory.SECURITY, IssueCategory.ARCHITECTURE)
STRICT = "ROSETTA is strict: the whole file does not compile until this line is fixed"
SEE = "See docs/languages/scrawl/USING_SCRAWL.md and the Rosetta Stone for the forms"
VM_NOTE = "the SCRAWL VM (v1.4) runs 39 of the 84 base opcodes plus LEX_CALL"


def _issue(sev, cat, msg, line, rule, sugg=None, cwe=None):
    return Issue(severity=sev, category=cat, message=msg, line=line, rule_id=rule, suggestion=sugg, cwe_id=cwe)


# Register operands each opcode reads and writes, by wire index (first form of each opcode in the
# compiler's table, which is the VM layout). Used for raw-form and macro instructions too.
def _register_roles():
    reads, writes = {}, {}
    for mn, template, why, segs in rosetta._FORMS:
        if why or mn in reads:
            continue
        dst = set(rosetta.destinations(template))
        kinds = {i: k for kind, v in segs if kind == 'ph' for i, k in [v]}
        reads[mn] = {i for i, k in kinds.items() if k in ('R', 'ARGS') and i not in dst}
        writes[mn] = {i for i, k in kinds.items() if k == 'R' and i in dst}
    return reads, writes


READS_R, WRITES_R = _register_roles()
READS_R['C_VOTE'] = set()


def _int(ops, i) -> Optional[int]:
    v = ops[i] if i < len(ops) else None
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# --------------------------------------------------------------------------- syntax (compiler errors)
_PHRASE_IDS = {rosetta.normalize_phrase(p): i for i, p in isa.LEXICON.items()}


# Rules for lines the ROSETTA v1.4 compiler rejects (HIGH; syntax, except register-bounds: security). The message is always
# "Does not compile: <the compiler's message>"; scripts/gen_rules_doc.py lists this table.
SYNTAX_RULES = {
    'scrawl-label-duplicate': "a label is defined twice",
    'scrawl-label-name': "a label name is a keyword, a register name or not an identifier",
    'scrawl-label-undefined': "goto/loop/call names a label that is not defined",
    'scrawl-register-bounds': "a register is outside its bank (R0-R255, TR0-TR63, CR0-CR15)",
    'scrawl-trailing-text': "text after the closing ')'",
    'scrawl-vote-form': "a consensus.vote form that does not compile",
    'scrawl-vote-fields': "a named consensus.vote with a missing, repeated, unknown or bad field",
    'scrawl-idiom-host-level': "lex.call of a host-level idiom (Silent Retransmit, id 4)",
    'scrawl-idiom-unknown': "lex.call of a phrase or id that is not in the Idioms 1.0 lexicon",
    'scrawl-idiom-param': "lex.call with an unknown, repeated or bad parameter",
    'scrawl-idiom-form': "a lex.call that is not lex.call(\"<phrase>\") or lex.call(id=N)",
    'scrawl-macro-arity': "a built-in macro called with the wrong number of arguments",
    'scrawl-bad-operand': "an operand that does not fit the form, or a bad raw/macro operand",
    'scrawl-no-compile-form': "tensor.einsum or the v1.1 'for i in range(' text, which have no compile form",
    'scrawl-idiom-text': "an idiom phrase or LEX_CALL written as bare text",
    'scrawl-raw-mnemonic': "a bare mnemonic without the raw form's parentheses",
    'scrawl-unknown-statement': "a line no ROSETTA form matches",
}


def _classify_vote(msg, shown):
    if msg.startswith('this vote form does not compile'):
        return 'scrawl-vote-form', shown, "Name every field: consensus.vote(proposal=1, agent=0, vote=APPROVE)"
    return 'scrawl-vote-fields', shown, SEE


def _classify_lex(msg, shown):
    if 'host-level' in msg:
        return 'scrawl-idiom-host-level', shown, "Use the host DeltaCompressor, or one of ids 1-3"
    if 'unknown phrase' in msg or 'unknown idiom id' in msg or 'out of range' in msg:
        return 'scrawl-idiom-unknown', shown, "Idioms 1.0 phrases: Heartbeat at Cafe, Named Heartbeat, The Round at Two"
    if 'parameter' in msg or msg.startswith('bad value for'):
        return 'scrawl-idiom-param', shown, SEE
    return 'scrawl-idiom-form', shown, 'Write lex.call("<phrase>") or lex.call(id=N)'


def _classify_unmatched(text, shown):
    """A line no ROSETTA form matches."""
    first = (text.split('(')[0].split() or [''])[0]
    if rosetta.normalize_phrase(text) in _PHRASE_IDS or first == 'LEX_CALL':
        ident = _PHRASE_IDS.get(rosetta.normalize_phrase(text))
        return ('scrawl-idiom-text', shown, f'Write lex.call("{isa.LEXICON[ident]}")' if ident
                else 'Write lex.call(id=N) or the raw form LEX_CALL(N, ...)')
    if text.startswith('for i in range('):
        return ('scrawl-no-compile-form', shown + " (this is ROSETTA v1.1 decompiler output for X_LOOP)",
                "Write 'loop R1: goto <label>'")
    if rosetta._is_mnemonic_head(first) and first in rosetta.OPCODE_BYTES:
        return ('scrawl-raw-mnemonic', shown, f"The raw form needs parentheses: {first}(operand, ...), "
                "or use the readable form from the Rosetta Stone")
    return 'scrawl-unknown-statement', shown, STRICT


def classify_error(st: Dict[str, Any]):
    """(rule id, message, suggestion) for a line the ROSETTA v1.4 compiler rejects."""
    msg, text = st['error'], st['text']
    shown = f"Does not compile: {msg}"
    if st['kind'] == 'label':
        if 'already defined' in msg:
            return 'scrawl-label-duplicate', shown, "Give each label one definition"
        return 'scrawl-label-name', shown, "Label names use letters, digits and _, and are not keywords or registers"
    if msg.startswith('undefined label'):
        return 'scrawl-label-undefined', shown, "Define it on its own line as 'name:' before the instruction it names"
    if 'register bank' in msg:
        return 'scrawl-register-bounds', shown, "Banks are R0-R255, TR0-TR63, CR0-CR15"
    if msg.startswith("unexpected text after ')'"):
        return 'scrawl-trailing-text', shown, "Remove it or make it a comment ('# ...')"
    if text.startswith('consensus.vote'):
        return _classify_vote(msg, shown)
    if text.startswith('lex.call'):
        return _classify_lex(msg, shown)
    if msg.startswith('macro '):
        return 'scrawl-macro-arity', shown, STRICT
    if msg.startswith('bad macro argument') or msg.startswith('bad raw operand'):
        return 'scrawl-bad-operand', shown, STRICT
    if 'tensor.einsum' in msg:
        return 'scrawl-no-compile-form', shown, "Write T_EINSUM(...) with integer operands"
    if msg.startswith('no ROSETTA form matches; expected'):
        return 'scrawl-bad-operand', shown, "An operand does not fit the form, or there is extra text. " + STRICT
    if msg == 'no ROSETTA form matches this line':
        return _classify_unmatched(text, shown)
    return 'scrawl-unknown-statement', shown, STRICT


def syntax_issues(tree) -> List[Issue]:
    """Lines the ROSETTA v1.4 compiler rejects. An out-of-bank register stays a security finding
    (CWE-129), as in Code Cleaner 1.3: older ROSETTA compilers drop the bank prefix and silently
    address a different register."""
    return [_issue(S.HIGH, CAT_S if rule == 'scrawl-register-bounds' else CAT_X, message, st['line'], rule, sugg,
                   'CWE-129' if rule == 'scrawl-register-bounds' else None)
            for st in tree['statements'] if st['error']
            for rule, message, sugg in [classify_error(st)]]


def compiler_check_issues(tree, config) -> List[Issue]:
    """Lines the real `rosetta` compiler rejects that the built-in port accepted (normally none)."""
    tree['compiler'] = 'off'
    if getattr(config, 'scrawl_compiler', 'auto') == 'off':
        return []
    from . import scrawl_toolchain
    tc = scrawl_toolchain.find_rosetta()
    if not tc.available:
        tree['compiler'] = 'skipped: ' + tc.problem
        return []
    try:
        res = scrawl_toolchain.check_source(tree['source'], tc)
    except Exception as e:   # a broken tool must not break the analysis
        tree['compiler'] = f'error running rosetta: {type(e).__name__}: {e}'
        return []
    tree['compiler'] = f"checked with rosetta {tc.version}"
    known = {st['line'] for st in tree['statements'] if st['error']}
    return [_issue(S.HIGH, CAT_X, f"The rosetta {tc.version} compiler rejects this line: {message}", line,
                   'scrawl-compile-error', STRICT) for line, _, message in res.errors if line not in known]


# --------------------------------------------------------------------------- compiler notes, registers
def note_issues(tree) -> List[Issue]:
    issues = []
    for st in tree['statements']:
        for note in st.get('notes', ()):
            line = st['line']
            if note == rosetta.LEGACY_VOTE_NOTE:
                issues.append(_issue(S.HIGH, CAT_L, "Legacy ROSETTA v1.1 vote form: it compiles to (proposal, vote, "
                                     "evidence), but the VM reads (proposal, agent, vote)", line,
                                     'scrawl-vote-operand-order', "The vote value becomes the agent id. Write "
                                     "consensus.vote(proposal=1, agent=0, vote=APPROVE)"))
            elif st.get('form') == 'legacy':
                issues.append(_issue(S.HIGH, CAT_L, "Legacy ROSETTA v1.1 form: it compiles, but the VM traps on "
                                     "its operand layout", line, 'scrawl-legacy-form', note))
            elif note.startswith('evidence='):
                issues.append(_issue(S.INFO, CAT_L, "evidence= has no slot in the C_VOTE layout (proposal, agent, "
                                     "vote), so it is not carried", line, 'scrawl-vote-evidence-dropped',
                                     "Drop evidence= or keep it only as documentation"))
            elif note.startswith('phrase '):
                ident = st.get('lex_id')
                issues.append(_issue(S.LOW, CAT_X, f"Phrase differs from the lexicon spelling '{isa.LEXICON[ident]}' "
                                     "in case or spacing", line, 'scrawl-idiom-spelling',
                                     f'Write lex.call("{isa.LEXICON[ident]}") so every reader and tool agrees'))
            elif 'never used' in note:
                issues.append(_issue(S.LOW, CAT_L, f"Label '{st['name']}' is defined but nothing jumps to it", line,
                                     'scrawl-label-unused', "Remove it, or keep it as a comment"))
    return issues


def register_issues(tree) -> List[Issue]:
    """A register written with a different bank prefix than the operand uses (ROSETTA does not
    encode the prefix, so `TR0` where a context register is read means CR0)."""
    issues = []
    for st in tree['statements']:
        for i, (kind, raw) in sorted(st.get('raws', {}).items()):
            if kind not in ('R', 'TR', 'CR'):
                continue
            prefix = rosetta.register_prefix(raw)
            if prefix and prefix != kind:
                idx = rosetta.parse_reg_token(raw)
                mn = st['instructions'][0][0]
                issues.append(_issue(S.MEDIUM, CAT_L, f"{mn} uses a {kind} register here, not {raw}", st['line'],
                                     'scrawl-register-bank', f"ROSETTA drops the prefix, so this addresses {kind}{idx}"))
    return issues


# --------------------------------------------------------------------------- logic
def _successors(ins, i) -> List[int]:
    mn, ops = ins[i]['mnemonic'], ins[i]['operands']
    if mn in ('X_HALT', 'X_ABORT', 'X_TRAP', 'X_RETURN'):
        return []
    if mn == 'LEX_CALL' and _int(ops, 0) in (1, 2, 3):
        return []                                   # idioms 1-3 expand to programs that end in halt
    targets = [t for j in rosetta.JUMP_OPERANDS.get(mn, ()) for t in [_int(ops, j)] if t is not None]
    if mn == 'X_BRANCH' and len(ops) >= 3:
        return targets                              # if/else: no fall-through
    return targets + [i + 1]


def _unreachable(ins) -> List[Issue]:
    seen, todo = set(), [0] if ins else []
    while todo:
        i = todo.pop()
        if i in seen or not 0 <= i < len(ins):
            continue
        seen.add(i)
        todo.extend(_successors(ins, i))
    issues, prev_dead = [], False
    for i, st in enumerate(ins):
        dead = i not in seen
        if dead and not prev_dead:
            issues.append(_issue(S.LOW, CAT_L, "Instructions from here never run (no jump reaches them); "
                                 "they still cost wire bytes", st['line'], 'scrawl-unreachable',
                                 "Remove them or jump to them with a label"))
        prev_dead = dead
    return issues


def logic_issues(tree) -> List[Issue]:
    """Opcodes that trap, jump targets, consensus and identity flow, unreachable code."""
    issues, proposed, derived, seen_trap = [], set(), set(), set()
    ins = tree['instructions']
    count = len(ins)
    clean = not tree['errors']           # indexes are only meaningful when every line compiled
    for st in ins:
        mn, ops, line = st['mnemonic'], st['operands'], st['line']
        if mn not in isa.VM_IMPLEMENTED and mn != 'LEX_CALL' and (line, mn) not in seen_trap:
            seen_trap.add((line, mn))
            issues.append(_issue(S.MEDIUM, CAT_L, f"{mn} compiles but traps when it runs: {VM_NOTE}", line,
                                 'scrawl-vm-trap', "Check the Rosetta Stone's 'VM runs it' column"))
        if clean:
            for j in rosetta.JUMP_OPERANDS.get(mn, ()):
                t = _int(ops, j)
                if t is not None and not 0 <= t <= count:
                    issues.append(_issue(S.MEDIUM, CAT_L, f"{mn} target {t} is past the end of the program "
                                         f"({count} instructions)", line, 'scrawl-branch-target',
                                         "Use a label (name:) so the target cannot drift"))
        if mn == 'C_PROPOSE':
            proposed.add(_int(ops, 0))
        elif mn in ('C_VOTE', 'C_QUORUM', 'C_COMMIT') and _int(ops, 0) not in proposed:
            issues.append(_issue(S.LOW, CAT_L, f"{mn} refers to a proposal that is not proposed earlier in this "
                                 "program", line, 'scrawl-unknown-proposal', "The VM ignores it (commit writes 0)"))
        if mn == 'C_QUORUM' and len(ops) > 1 and isinstance(ops[1], float) and ops[1] > 1:
            issues.append(_issue(S.MEDIUM, CAT_L, "Quorum threshold above 1.0 can never be met by the listed agents",
                                 line, 'scrawl-quorum-range', "Use a fraction between 0 and 1"))
        if mn in ('I_DERIVE', 'I_BASELINE'):
            derived.add(_int(ops, 0))
        elif mn == 'I_VERIFY' and _int(ops, 0) not in derived:
            issues.append(_issue(S.LOW, CAT_L, "identity.verify reads a context register with no identity.derive "
                                 "earlier in this program", line, 'scrawl-verify-no-baseline',
                                 "The VM writes 0 (not verified) when the baseline is missing"))
    if clean:
        issues += _unreachable(ins)
    return issues


# --------------------------------------------------------------------------- performance
def _idiom_issues(analyzer, tree) -> List[Issue]:
    ops = [s['mnemonic'] for s in tree['instructions']]
    issues, k = [], 0
    while k < len(ops):
        hit = next((i for i in isa.IDIOMS if tuple(ops[k:k + len(i[1])]) == i[1]), None)
        if hit is None:
            k += 1
            continue
        name, seq, full, packed = hit
        issues += analyzer.style('scrawl-idiom-available', CAT_P,
                                 f"Sequence matches the SCRAWL Idioms 1.0 '{name}' "
                                 f"({full} B frame, {packed} B as LEX_CALL)",
                                 tree['instructions'][k]['line'],
                                 suggestion=f'Write lex.call("{name}") if the registers match the idiom '
                                            '(pack_idioms() compares opcodes only)')
        k += len(seq)
    return issues


def performance_issues(tree) -> List[Issue]:
    """Instructions that add wire bytes without effect."""
    issues, seen = [], set()
    for st in tree['instructions']:
        if st['mnemonic'] == 'X_NOP':
            issues.append(_issue(S.LOW, CAT_P, "nop adds bytes to every frame and does nothing", st['line'],
                                 'scrawl-nop', "Remove it"))
        if st['mnemonic'] == 'I_DERIVE':
            key = tuple(st['operands'][:3])
            if key in seen:
                issues.append(_issue(S.LOW, CAT_P, "Identity baseline re-derived with the same seed and depth",
                                     st['line'], 'scrawl-redundant-derive',
                                     "The chain is recomputed and resent; reuse the context register"))
            seen.add(key)
    return issues


# --------------------------------------------------------------------------- security
def _reads_register(st, idx: int) -> bool:
    ops = st['operands']
    for j in READS_R.get(st['mnemonic'], ()):
        v = ops[j] if j < len(ops) else None
        if v == idx or isinstance(v, list) and idx in v:
            return True
    return False


def security_issues(tree) -> List[Issue]:
    """Identity verification before trust, and consensus thresholds."""
    issues, verified = [], False
    ins = tree['instructions']
    for n, st in enumerate(ins):
        mn, ops = st['mnemonic'], st['operands']
        if mn == 'I_VERIFY':
            verified = True
            dest = _int(ops, 2)
            if dest is not None and not any(_reads_register(later, dest) for later in ins[n + 1:]):
                issues.append(_issue(S.LOW, CAT_S, "Result of identity.verify is never checked", st['line'],
                                     'scrawl-verify-unchecked', "Branch on it or yield it before trusting "
                                     "the identity", 'CWE-252'))
        elif mn == 'C_COMMIT' and not verified:
            issues.append(_issue(S.MEDIUM, CAT_S, "Consensus commit without an identity.verify earlier in the program",
                                 st['line'], 'scrawl-unauthenticated-commit',
                                 "Verify the identity baseline before committing", 'CWE-306'))
        elif mn == 'C_QUORUM' and len(ops) > 1 and isinstance(ops[1], (int, float)) and ops[1] <= 0:
            issues.append(_issue(S.MEDIUM, CAT_S, "Quorum threshold of 0 or less lets a single approval commit",
                                 st['line'], 'scrawl-weak-quorum',
                                 "The VM still needs one approval; set the real fraction", 'CWE-285'))
    return issues


# --------------------------------------------------------------------------- architecture (style)
def _has_readable_form(mn: str, n_ops: int) -> bool:
    if mn == 'C_VOTE':
        return n_ops == 3
    if mn == 'LEX_CALL':
        return True
    return any(m == mn and not why and rosetta.placeholder_count(segs) == n_ops for m, _, why, segs in rosetta._FORMS)


def architecture_issues(analyzer, tree) -> List[Issue]:
    """Opt-in structure rules."""
    issues = []
    ins = tree['instructions']
    if ins and not tree['errors']:
        last = ins[-1]
        ends = (last['mnemonic'] in ('X_HALT', 'X_RETURN', 'X_ABORT', 'X_TRAP')
                or last['mnemonic'] == 'LEX_CALL' and _int(last['operands'], 0) in (1, 2, 3)
                or last['mnemonic'] == 'X_BRANCH' and len(last['operands']) >= 3)
        if not ends:
            issues += analyzer.style('scrawl-missing-halt', CAT_A, "Program does not end with halt",
                                     last['line'], suggestion="End the program with 'halt'")
    first = next((ln.strip() for ln in tree['lines'] if ln.strip()), '')
    if ins and not first.startswith('#'):
        issues += analyzer.style('scrawl-missing-header', CAT_A, "Program has no header comment",
                                 1, suggestion="Start with '#' lines saying what the program does")
    for st in tree['statements']:
        if st['kind'] != 'statement' or st['error']:
            continue
        mn = st['instructions'][0][0] if st.get('instructions') else None
        if st.get('form') == 'template' and mn in rosetta.JUMP_OPERANDS and not st.get('refs'):
            issues += analyzer.style('scrawl-numeric-target', CAT_A, "Jump target is an instruction number",
                                     st['line'], suggestion="Name the target with a label (name:) and write "
                                     "goto name; numbers drift when lines are added")
        if st.get('form') == 'raw' and _has_readable_form(mn, len(st['instructions'][0][1])):
            issues += analyzer.style('scrawl-raw-form', CAT_A, f"{mn} is written in the raw form", st['line'],
                                     suggestion="Use its readable form (see the Rosetta Stone); "
                                     "`rosetta list FILE` prints it")
    return issues


class SCRAWLAnalyzer(LanguageAnalyzer):
    """SCRAWL (ROSETTA) analyzer: compiler-accurate syntax, VM-accurate logic, wire-size and trust checks."""
    LINE_COMMENT_PREFIXES = ('#',)

    def __init__(self, config=None):
        super().__init__(Language.SCRAWL, SCRAWLParser(), config)

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: lines the ROSETTA v1.4 compiler rejects (and the real compiler, when installed)"""
        return syntax_issues(tree) + compiler_check_issues(tree, self.config)

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: compiler notes, register banks, VM support, jumps, consensus and identity flow"""
        return note_issues(tree) + register_issues(tree) + logic_issues(tree)

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: wire bytes (SCRAWL exists to cut latency)"""
        return performance_issues(tree) + _idiom_issues(self, tree)

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: identity verification and consensus thresholds"""
        return security_issues(tree)

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: program structure (opt-in style rules)"""
        return architecture_issues(self, tree)

    def compute_metrics(self, code: str, tree: Any) -> Dict[str, Any]:
        metrics = super().compute_metrics(code, tree)
        metrics.update(scrawl_instructions=len(tree['instructions']), scrawl_frame_bytes=tree['frame_bytes'],
                       scrawl_labels=len(tree['labels']), scrawl_compiles=not tree['errors'],
                       scrawl_compiler=tree.get('compiler', 'off'))
        return metrics
