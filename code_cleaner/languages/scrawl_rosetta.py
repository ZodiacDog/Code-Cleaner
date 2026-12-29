"""
ROSETTA v1.4 front end in pure Python (SCRAWL readable text -> SCRAWL instructions -> SYNAPSE bytes)
ML Innovations - M. L. McKnight
December 2026
SCRAWL created by M. L. McKnight / ML Innovations Research Lab
Contributor: Korg (AI assistant, Grok Bot) - SCRAWL language support

A line-for-line port of the ROSETTA v1.4 compiler in SCRAWL v1.4.0 (src/rosetta.rs,
https://github.com/ZodiacDog/SCRAWL-v1.1). It has no dependencies, so Code Cleaner can read SCRAWL
exactly as the real compiler does without needing Rust or SCRAWL's unpublished Python core:

  * the form table (FORMS) is extracted from src/rosetta.rs, in the same order;
  * matching, operand scanning, the canonical vote and lex.call forms, the raw form
    MNEMONIC(operands), the three built-in macros and labels follow the Rust code;
  * instruction_bytes() / encode() produce the same SYNAPSE bytes as rosetta::encode.

Unlike the Rust compiler, compile_program() does not stop at the first error: every line gets
its own result, so an analyzer can report all problems at once. tests/test_scrawl_rosetta.py
checks it against the published byte strings, and CI compares it with the real `rosetta`
binary when one is installed.
"""

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from . import scrawl_isa as isa

ROSETTA_VERSION = '1.4'
SCRAWL_VERSION = '1.4.0'
GENERAL_REGISTERS, TENSOR_REGISTERS, CONTEXT_REGISTERS = 256, 64, 16
I64_MIN, I64_MAX, U64 = -(1 << 63), (1 << 63) - 1, 1 << 64

MODE_TABLES = {
    'COMPOSE': ('DOT', 'HADAMARD', 'OUTER', 'CONCAT', 'KRONECKER'),
    'DECOMPOSE': ('SVD', 'QR', 'EIGEN', 'IDENTITY'),
    'REDUCE': ('SUM', 'MEAN', 'MAX', 'MIN', 'PROD'),
    'QUANTIZE': ('NEAREST', 'STOCHASTIC', 'SYMMETRIC', 'ASYMMETRIC'),
    'NORM': ('L1', 'L2', 'INF', 'BATCH', 'LAYER'),
    'COMPARE': ('EQ', 'NE', 'LT', 'LE', 'GT', 'GE'),
    'MASK': ('CAUSAL', 'SPARSE', 'BLOCK', 'CUSTOM', 'PADDING'),
    'POOL': ('MEAN', 'MAX', 'WEIGHTED'),
    'SYNC': ('BARRIER', 'BROADCAST', 'REDUCE', 'ALLREDUCE'),
    'VOTE': ('APPROVE', 'REJECT', 'ABSTAIN'),
}
BANKS = {'R': ('R', GENERAL_REGISTERS), 'ARGS': ('R', GENERAL_REGISTERS), 'TR': ('TR', TENSOR_REGISTERS),
         'CR': ('CR', CONTEXT_REGISTERS)}

# (mnemonic, template, legacy note or None), extracted from src/rosetta.rs FORMS (SCRAWL v1.4.0).
# A template is literal text with placeholders {N:KIND}; N is the operand index on the wire.
FORMS = [
    ('T_COMPOSE', '{0:TR} = tensor.compose({1:TR}, {2:TR}, mode={3:COMPOSE})', None),
    ('T_DECOMPOSE', '{0:TR} = tensor.decompose({1:TR}, method={2:DECOMPOSE})', None),
    ('T_TRANSFORM', '{0:TR} = tensor.transform({1:TR}, {2:TR})', None),
    ('T_RESHAPE', '{0:TR} = tensor.reshape({1:TR}, shape={2:DIMS})', None),
    ('T_SLICE', '{0:TR} = tensor.slice({1:TR}, ranges={2:RANGES})', None),
    ('T_REDUCE', '{0:TR} = tensor.reduce({1:TR}, op={2:REDUCE})', None),
    ('T_REDUCE', '{0:TR} = tensor.reduce({1:TR}, axis={3:INT}, op={2:REDUCE})', None),
    ('T_QUANTIZE', '{0:TR} = tensor.quantize({1:TR}, bits={2:INT}, scheme={3:QUANTIZE})', None),
    ('T_BROADCAST', '{0:TR} = tensor.broadcast({1:TR}, shape={2:DIMS})', None),
    ('T_FILL', '{0:TR} = tensor.fill(value={1:FLOAT})', None),
    ('T_COPY', '{0:TR} = tensor.copy({1:TR})', None),
    ('T_COMPARE', '{0:R} = tensor.compare({1:TR}, {2:TR}, op={3:COMPARE})', None),
    ('T_COMPARE', '{0:R} = tensor.compare({1:TR}, {2:TR})', None),
    ('T_CONVERT', '{0:TR} = tensor.convert({1:TR}, dtype={2:INT})', None),
    ('T_NORM', '{0:TR} = tensor.normalize({1:TR}, mode={2:NORM})', None),
    ('T_RANDOM', '{0:TR} = tensor.random(shape={1:DIMS}, dist={2:INT})', None),
    ('A_ROUTE', '{3:TR} = attention.route(q={0:TR}, k={1:TR}, v={2:TR})', None),
    ('A_MASK', '{0:TR} = attention.mask({1:TR}, mode={2:MASK})', None),
    ('A_FOCUS', 'attention.focus({0:TR}, indices={1:TR}, weight={2:FLOAT})', None),
    ('A_SCATTER', 'attention.scatter({0:TR}, agents={1:AGENTS}, dst={2:TR})', None),
    ('A_GATHER', '{0:TR} = attention.gather(agents={1:AGENTS}, src={2:TR})', None),
    ('A_CROSS', '{2:TR} = attention.cross(q={0:TR}, kv={1:TR}, agent={3:INT})', None),
    ('A_SELF', '{1:TR} = attention.self({0:TR})', None),
    ('A_MULTI_HEAD', '{1:TR} = attention.multi_head({0:TR}, heads={2:INT})', None),
    ('A_SPARSE', '{3:TR} = attention.sparse(q={0:TR}, k={1:TR}, v={2:TR})', None),
    ('A_LINEAR', '{2:TR} = attention.linear(q={0:TR}, k={1:TR})', None),
    ('A_FLASH', '{3:TR} = attention.flash(q={0:TR}, k={1:TR}, v={2:TR})', None),
    ('A_WINDOW', '{1:TR} = attention.window({0:TR}, size={2:INT})', None),
    ('A_POOL', '{1:TR} = attention.pool({0:TR}, mode={2:POOL})', None),
    ('A_TOPK', '{1:TR} = attention.topk({0:TR}, k={2:INT})', None),
    ('X_NOP', 'nop', None),
    ('X_HALT', 'halt', None),
    ('X_YIELD', 'yield {0:R}', None),
    ('X_ABORT', 'abort(error={0:INT}, context={1:R})', None),
    ('X_ABORT', 'abort', None),
    ('X_BRANCH', 'if {0:R}: goto {1:INT} else: goto {2:INT}', None),
    ('X_BRANCH', 'if {0:R}: goto {1:INT}', None),
    ('X_LOOP', 'loop {0:R}: goto {1:INT}', None),
    ('X_CALL', '{2:R} = call {0:TARGET}({1:ARGS})', None),
    ('X_CALL', 'call {0:TARGET}', None),
    ('X_RETURN', 'return {0:R}', None),
    ('X_RETURN', 'return', None),
    ('X_FORK', 'execution.fork(branches={0:INT}, targets={1:INT})', None),
    ('X_JOIN', 'execution.join(barrier={0:INT}, timeout_ms={1:INT})', None),
    ('X_TRAP', 'trap({0:INT})', None),
    ('X_TRAP', 'trap', None),
    ('X_RESUME', 'execution.resume({0:R})', None),
    ('X_SPAWN', 'execution.spawn({0:R}, entry={1:INT})', None),
    ('X_KILL', 'execution.kill({0:R})', None),
    ('X_SLEEP', 'execution.sleep({0:INT}ms)', None),
    ('X_WAKE', 'execution.wake({0:R})', None),
    ('S_SYNC', 'state.sync(agents={0:AGENTS}, mode={1:SYNC})', None),
    ('S_LOCK', 'state.lock({0:RESOURCE}, timeout_ms={1:INT})', None),
    ('S_UNLOCK', 'state.unlock({0:RESOURCE})', None),
    ('S_DELTA', '{0:R} = state.compute_delta({1:R}, {2:R})', None),
    ('S_APPLY', '{0:R} = state.apply_delta({1:R}, {2:R})', None),
    ('S_SNAPSHOT', 'state.snapshot({0:SNAPSHOT}, {1:R})', None),
    ('S_RESTORE', '{1:R} = state.restore({0:SNAPSHOT})', None),
    ('S_PUBLISH', 'state.publish({0:R}, topic={1:INT})', None),
    ('S_SUBSCRIBE', 'state.subscribe(topic={0:INT}, handler={1:INT})', None),
    ('S_WATCH', 'state.watch({0:R}, condition={1:INT}, handler={2:INT})', None),
    ('S_CAS', '{3:R} = state.compare_and_swap({0:R}, expected={1:INT}, new={2:INT})', None),
    ('S_CAS', '{0:R} = state.compare_and_swap({1:R}, {2:R})',
     'ROSETTA v1.1 three-operand compare_and_swap: the v1.2 VM needs (reg, expected, new, result) and traps on it; write R3 = state.compare_and_swap(R0, expected=E, new=N)'),
    ('S_LOAD', '{0:R} = state.load(addr={1:INT})', None),
    ('S_STORE', 'state.store(addr={0:INT}, {1:R})', None),
    ('S_EVICT', 'state.evict(addr={0:INT})', None),
    ('S_PREFETCH', 'state.prefetch(addr={0:INT})', None),
    ('C_PROPOSE', 'consensus.propose(proposal_{0:INT}, data={1:R}, agents={2:AGENTS})', None),
    ('C_COMMIT', '{1:R} = consensus.commit(proposal_{0:INT})', None),
    ('C_REJECT', 'consensus.reject(proposal_{0:INT}, reason={1:INT})', None),
    ('C_REJECT', 'consensus.reject(proposal_{0:INT})', None),
    ('C_QUORUM', 'consensus.quorum(proposal_{0:INT}, threshold={1:FLOAT})', None),
    ('C_ESCALATE', 'consensus.escalate(proposal_{0:INT}, level={1:INT})', None),
    ('C_TIMEOUT', 'consensus.timeout(proposal_{0:INT}, ms={1:INT})', None),
    ('C_REVOKE', 'consensus.revoke(proposal_{0:INT})', None),
    ('C_DELEGATE', 'consensus.delegate(proposal_{0:INT}, to={1:INT})', None),
    ('C_AUDIT', '{1:R} = consensus.audit(proposal_{0:INT})', None),
    ('C_VETO', 'consensus.veto(proposal_{0:INT}, reason={1:INT})', None),
    ('C_RATIFY', 'consensus.ratify(proposal_{0:INT})', None),
    ('I_DERIVE', '{0:CR} = identity.derive(seed={1:HEX}, depth={2:INT})', None),
    ('I_VERIFY', '{2:R} = identity.verify({0:CR}, {1:R})', None),
    ('I_BASELINE', '{0:CR} = identity.establish_baseline(seed={1:HEX}, depth={2:INT})', None),
    ('I_BASELINE', '{0:CR} = identity.establish_baseline(pair={1:PAIR})',
     'ROSETTA v1.1 pair form of establish_baseline: the v1.2 VM runs I_BASELINE like I_DERIVE (cr, seed, depth) and traps on it; write CR0 = identity.establish_baseline(seed=S, depth=D)'),
    ('I_RECONSTRUCT', '{0:CR} = identity.reconstruct({1:CR}, delta={2:R})', None),
    ('I_ROTATE', '{0:CR} = identity.rotate({1:CR}, params={2:R})', None),
    ('I_CHALLENGE', 'identity.challenge({0:CR}, nonce={1:INT})', None),
    ('I_RESPOND', 'identity.respond({0:CR}, proof={1:R})', None),
    ('I_BIND', 'identity.bind({0:CR}, data={1:R})', None),
    ('I_UNBIND', 'identity.unbind({0:CR}, data={1:R})', None),
    ('I_FINGERPRINT', '{0:R} = identity.fingerprint({1:CR})', None),
    ('I_CHAIN', '{1:R} = identity.chain({0:CR})', None),
    ('I_CHAIN', '{1:R} = identity.chain({0:CR}, depth={2:INT})', None),
    ('I_SPLIT', '{0:CR} = identity.split(n={1:INT}, threshold={2:INT})', None),
]
VOTE_FORM = 'consensus.vote(proposal={0:INT}, agent={1:INT}, vote={2:VOTE})'
LEGACY_VOTE_FORM = 'consensus.vote(proposal_{0:INT}, vote={1:VOTE}, evidence={2:R})'
LEGACY_VOTE_NOTE = ('legacy ROSETTA v1.1 vote form: compiled to (proposal, vote, evidence) as in v1.1, '
                    'which the v1.2 VM reads as (proposal, agent, vote); write consensus.vote(proposal=N, agent=A, '
                    'vote=V)')
MACROS = {'fused_attention': ('q', 'k', 'v', 'dst'), 'identity_check': ('cr', 'result'),
          'state_checkpoint': ('snap_id', 'reg')}
RESERVED_LABEL_NAMES = ('if', 'else', 'goto', 'loop', 'call', 'return', 'yield', 'halt', 'nop', 'abort', 'trap')
# Operand positions that hold an instruction index the VM jumps to.
JUMP_OPERANDS = {'X_BRANCH': (1, 2), 'X_LOOP': (1,), 'X_CALL': (0,)}
LEX_PARAMS = {1: (('seed', 'seed', 0xCAFE), ('depth', 'int', 16)),
              2: (('seed', 'seed', 0xCAFE), ('depth', 'int', 16)),
              3: (('prop', 'int', 1), ('data_reg', 'reg', 0), ('agent0', 'agent', 0), ('agent1', 'agent', 1),
                  ('quorum', 'float', 0.5), ('dest', 'reg', 1))}
HOST_LEVEL_IDIOMS = {4}
LEXICON_NAME = 'SCRAWL Idioms 1.0'
OPCODE_BYTES = dict(isa.MNEMONICS, LEX_CALL=0x60)


class Float(float):
    """A float operand (tag 0x02), kept distinct from int operands (tag 0x01)."""


# --------------------------------------------------------------------------- templates
_PH = re.compile(r'\{(\d+):([A-Z]+)\}')


def parse_template(t: str) -> List[Tuple[str, Any]]:
    segs, pos = [], 0
    for m in _PH.finditer(t):
        if m.start() > pos:
            segs.append(('lit', t[pos:m.start()]))
        segs.append(('ph', (int(m.group(1)), m.group(2))))
        pos = m.end()
    if pos < len(t):
        segs.append(('lit', t[pos:]))
    return segs


def placeholder_count(segs) -> int:
    return max((v[0] + 1 for k, v in segs if k == 'ph'), default=0)


def destinations(template: str) -> Tuple[int, ...]:
    """Wire indexes written before ' = ' (the registers the statement assigns)."""
    if ' = ' not in template or not template.startswith('{'):
        return ()
    return tuple(int(i) for i, _ in _PH.findall(template[:template.index(' = ')]))


_FORMS = [(mn, t, why, parse_template(t)) for mn, t, why in FORMS]


# --------------------------------------------------------------------------- scanning
def _is_word(c: str) -> bool:
    return c == '_' or ('0' <= c <= '9') or ('a' <= c <= 'z') or ('A' <= c <= 'Z')


def _skip_ws(s: str, pos: int) -> int:
    while pos < len(s) and s[pos].isspace():
        pos += 1
    return pos


def _match_lit(lit: str, s: str, pos: int) -> Optional[int]:
    for c in lit:
        if c == ' ':
            pos = _skip_ws(s, pos)
            continue
        if not _is_word(c):
            pos = _skip_ws(s, pos)
        if s.startswith(c, pos):
            pos += 1
        else:
            return None
        if not _is_word(c):
            pos = _skip_ws(s, pos)
    return pos


def _take(s: str, pos: int, pred) -> Tuple[str, int]:
    start = pos
    while pos < len(s) and pred(s[pos]):
        pos += 1
    return s[start:pos], pos


def _wrap_i64(v: int) -> int:
    v %= U64
    return v - U64 if v > I64_MAX else v


def _all_digits(t: str) -> bool:
    return bool(t) and all('0' <= c <= '9' for c in t)


def parse_int(tok: str) -> Optional[int]:
    """Decimal, 0x hex (as u64, then i64), optional leading '-'. None if it does not parse."""
    neg, body = (True, tok[1:]) if tok.startswith('-') else (False, tok)
    if body[:2] in ('0x', '0X'):
        h = body[2:]
        if h.startswith('+'):
            h = h[1:]
        if not h or not all(c in '0123456789abcdefABCDEF' for c in h):
            return None
        v = int(h, 16)
        if v >= U64:
            return None
        v = _wrap_i64(v)
    else:
        if not _all_digits(body):
            return None
        v = int(body)
        if v > I64_MAX:
            return None
    return _wrap_i64(-v) if neg else v


def _scan_int(s: str, pos: int) -> Tuple[Optional[int], int]:
    start = pos
    if s.startswith('-', pos):
        pos += 1
    if s.startswith(('0x', '0X'), pos):
        _, pos = _take(s, pos + 2, lambda c: c in '0123456789abcdefABCDEF')
    else:
        _, pos = _take(s, pos, lambda c: '0' <= c <= '9')
    return parse_int(s[start:pos]), pos


def parse_reg_token(tok: str) -> Optional[int]:
    """R5, TR5, CR5 or a bare 5 (ROSETTA does not encode the prefix)."""
    for p in ('TR', 'CR', 'R'):
        if tok.startswith(p):
            tok = tok[len(p):]
            break
    if not _all_digits(tok):
        return None
    v = int(tok)
    return v if v <= I64_MAX else None


def register_prefix(tok: str) -> Optional[str]:
    for p in ('TR', 'CR', 'R'):
        if tok.startswith(p) and _all_digits(tok[len(p):]):
            return p
    return None


def _scan_word(s: str, pos: int) -> Tuple[str, int]:
    return _take(s, pos, _is_word)


def _scan_prefixed(s: str, pos: int, prefix: str) -> Tuple[Optional[int], int]:
    tok, end = _scan_word(s, pos)
    body = tok[len(prefix):] if tok.startswith(prefix) else tok
    v = parse_int(body)
    if v is not None and v >= 0:
        return v, end
    return None, pos


def _parse_float(tok: str) -> Optional[float]:
    # Rust's f64::from_str: no underscores, no surrounding space.
    if not tok or '_' in tok or tok != tok.strip():
        return None
    try:
        return float(tok)
    except ValueError:
        return None


def _scan_float(s: str, pos: int) -> Tuple[Optional[float], int]:
    tok, end = _take(s, pos, lambda c: c.isascii() and (c.isalnum() or c in '.-+'))
    v = _parse_float(tok)
    if v is None or v != v or v in (float('inf'), float('-inf')):
        return None, end
    return Float(v), end


def _scan_mode(s: str, pos: int, table) -> Tuple[Optional[int], int]:
    tok, end = _scan_word(s, pos)
    up = tok.upper()
    if up in table:
        return table.index(up), end
    return parse_int(tok), end


def _scan_seq(s: str, pos: int, open_: str, close: str, item) -> Tuple[Optional[list], int]:
    if not s.startswith(open_, pos):
        return None, pos
    pos = _skip_ws(s, pos + 1)
    out: List[int] = []
    if s.startswith(close, pos):
        return out, pos + 1
    while True:
        pos = _skip_ws(s, pos)
        got, pos = item(s, pos)
        if got is None:
            return None, pos
        out.extend(got)
        pos = _skip_ws(s, pos)
        if s.startswith(',', pos):
            pos += 1
        elif s.startswith(close, pos):
            return out, pos + 1
        else:
            return None, pos


def _agent_item(s, pos):
    v, pos = _scan_prefixed(s, pos, 'agent_')
    return ([v] if v is not None else None), pos


def _int_item(s, pos):
    v, pos = _scan_int(s, pos)
    return ([v] if v is not None else None), pos


def _range_item(s, pos):
    a, pos = _scan_int(s, pos)
    if a is None:
        return None, pos
    pos = _skip_ws(s, pos)
    if not s.startswith(':', pos):
        return None, pos
    pos = _skip_ws(s, pos + 1)
    b, pos = _scan_int(s, pos)
    return ([a, b] if b is not None else None), pos


def _reg_item(s, pos):
    tok, pos = _scan_word(s, pos)
    v = parse_reg_token(tok)
    return ([v] if v is not None else None), pos


class CompileFailure(Exception):
    """A line the compiler rejects; the message matches the Rust compiler's."""


def _scan_register(s, pos, kind):
    tok, end = _scan_word(s, pos)
    v = parse_reg_token(tok)
    if v is None:
        return None, pos
    bank, size = BANKS[kind]
    if v >= size:
        raise CompileFailure(f"{tok} is outside the {bank} register bank ({bank}0-{bank}{size - 1})")
    return v, end


def _scan_target(s, pos):
    tok, end = _scan_word(s, pos)
    if tok.startswith('func_'):
        h = tok[5:]
        v = int(h, 16) if h and all(c in '0123456789abcdefABCDEF' for c in h) and int(h, 16) <= I64_MAX else None
    else:
        v = parse_int(tok)
    return (None, pos) if v is None or v < 0 else (v, end)


def _scan_pair(s, pos):
    v, end = _scan_seq(s, pos, '(', ')', _agent_item)
    return (None if v is not None and len(v) != 2 else v), end


def _scan_bare_args(s, pos):
    out, end = [], pos
    while True:
        end = _skip_ws(s, end)
        if s.startswith(')', end):
            return out, end
        got, end = _reg_item(s, end)
        if got is None:
            return None, end
        out.extend(got)
        end = _skip_ws(s, end)
        if s.startswith(',', end):
            end += 1


def _scan_args(s, pos):
    if s.startswith('[', pos):
        v, end = _scan_seq(s, pos, '[', ']', _reg_item)
    else:
        v, end = _scan_bare_args(s, pos)
    if v is not None:
        bad = next((r for r in v if r >= GENERAL_REGISTERS), None)
        if bad is not None:
            raise CompileFailure(f"call argument R{bad} is outside the R register bank (R0-R255)")
    return v, end


_SCANNERS = {
    'INT': _scan_int, 'HEX': _scan_int, 'FLOAT': _scan_float,
    'SNAPSHOT': lambda s, pos: _scan_prefixed(s, pos, 'snapshot_'),
    'RESOURCE': lambda s, pos: _scan_prefixed(s, pos, 'resource_'),
    'TARGET': _scan_target,
    'AGENTS': lambda s, pos: _scan_seq(s, pos, '[', ']', _agent_item),
    'DIMS': lambda s, pos: _scan_seq(s, pos, '(', ')', _int_item),
    'RANGES': lambda s, pos: _scan_seq(s, pos, '[', ']', _range_item),
    'PAIR': _scan_pair,
    'ARGS': _scan_args,
}


def _scan_value(s: str, pos: int, kind: str):
    """(operand or None, new position, raw text). Raises CompileFailure for an out-of-bank register."""
    pos = _skip_ws(s, pos)
    if kind in ('R', 'TR', 'CR'):
        v, end = _scan_register(s, pos, kind)
    elif kind in MODE_TABLES:
        v, end = _scan_mode(s, pos, MODE_TABLES[kind])
    elif kind in _SCANNERS:
        v, end = _SCANNERS[kind](s, pos)
    else:
        raise ValueError(kind)
    if v is None:
        return None, pos, ''
    return v, end, s[pos:end]


def match_template(segs, line: str):
    """(operands, raw texts by wire index) if the template matches the whole line, else None."""
    pos = 0
    slots: List[Any] = [None] * placeholder_count(segs)
    raws: Dict[int, Tuple[str, str]] = {}
    for kind, val in segs:
        if kind == 'lit':
            pos = _match_lit(val, line, pos)
            if pos is None:
                return None
        else:
            i, k = val
            v, pos, raw = _scan_value(line, pos, k)
            if v is None:
                return None
            slots[i] = v
            raws[i] = (k, raw)
    if _skip_ws(line, pos) != len(line):
        return None
    return slots, raws


# --------------------------------------------------------------------------- call-style arguments
def call_args(line: str, name: str):
    """None if `line` is not name(...); else the argument list. Raises CompileFailure if malformed."""
    if not line.startswith(name):
        return None
    rest = line[len(name):].lstrip()
    if not rest.startswith('('):
        return None
    inner = rest[1:]
    depth, in_str, args, cur, end = 0, False, [], [], None
    for i, c in enumerate(inner):
        if in_str:
            cur.append(c)
            if c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
            cur.append(c)
        elif c in '([':
            depth += 1
            cur.append(c)
        elif c == ')' and depth == 0:
            end = i
            break
        elif c in ')]':
            depth -= 1
            cur.append(c)
        elif c == ',' and depth == 0:
            args.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(c)
    if end is None:
        raise CompileFailure("missing closing ')'")
    after = inner[end + 1:].strip()
    if after:
        raise CompileFailure(f"unexpected text after ')': '{after}'")
    last = ''.join(cur).strip()
    if last or args:
        args.append(last)
    if any(not a for a in args):
        raise CompileFailure('empty argument')
    return args


def split_named(arg: str) -> Optional[Tuple[str, str]]:
    if '=' not in arg:
        return None
    k, v = arg.split('=', 1)
    k = k.strip()
    if k and all(_is_word(c) for c in k):
        return k, v.strip()
    return None


def _whole(tok: str, fn):
    v, pos = fn(tok, 0)
    return v if v is not None and pos == len(tok) else None


def parse_raw_operand(tok: str):
    if tok.startswith('['):
        return _whole(tok, lambda s, p: _scan_seq(s, p, '[', ']', _int_item))
    v = parse_int(tok)
    if v is not None:
        return v
    f = _parse_float(tok)
    return Float(f) if f is not None else None


# --------------------------------------------------------------------------- special forms
def compile_vote(args: List[str], notes: List[str]):
    positional = [a for a in args if split_named(a) is None]
    if positional:
        line = 'consensus.vote(' + ', '.join(args) + ')'
        hit = match_template(parse_template(LEGACY_VOTE_FORM), line)
        if hit is not None:
            notes.append(LEGACY_VOTE_NOTE)
            return hit[0], 'legacy'
        raise CompileFailure('this vote form does not compile: name every field, as in '
                             'consensus.vote(proposal=1, agent=0, vote=APPROVE) (the ROSETTA v1.1 '
                             'positional form consensus.vote(proposal_N, vote=V, evidence=R) is legacy)')
    got: Dict[str, int] = {}
    for arg in args:
        k, v = split_named(arg)
        if k == 'evidence':
            r = parse_reg_token(v)
            if r is None or r >= GENERAL_REGISTERS:
                raise CompileFailure(f"evidence must be a register, got '{v}'")
            notes.append(f"evidence={v} is accepted for documentation but not carried: the vote layout "
                         "(proposal, agent, vote) has no evidence slot")
            continue
        if k not in ('proposal', 'agent', 'vote'):
            raise CompileFailure(f"unknown vote field '{k}' (expected proposal, agent, vote, evidence)")
        if k in got:
            raise CompileFailure(f"vote field '{k}' given twice")
        if k == 'proposal':
            x = _whole(v, lambda s, p: _scan_prefixed(s, p, 'proposal_'))
        elif k == 'agent':
            x = _whole(v, lambda s, p: _scan_prefixed(s, p, 'agent_'))
        else:
            x = _whole(v, lambda s, p: _scan_mode(s, p, MODE_TABLES['VOTE']))
        if x is None:
            raise CompileFailure(f"bad value for vote field '{k}': '{v}'")
        got[k] = x
    missing = [n for n in ('proposal', 'agent', 'vote') if n not in got]
    if missing:
        raise CompileFailure('consensus.vote needs proposal, agent and vote; missing: ' + ', '.join(missing))
    if got['agent'] > 0xFFFFFFFF:
        raise CompileFailure(f"agent {got['agent']} does not fit the VM's 32-bit agent id")
    return [got['proposal'], got['agent'], got['vote']], 'canonical'


def normalize_phrase(phrase: str) -> str:
    return ' '.join(phrase.split()).lower()


def _lex_ident(first: str, notes: List[str]) -> int:
    """The idiom id named by lex.call's first argument (a phrase in quotes, or id=N)."""
    if first.startswith('"'):
        if len(first) < 2 or not first.endswith('"'):
            raise CompileFailure('unterminated phrase string')
        phrase = first[1:-1]
        ident = next((i for i, p in isa.LEXICON.items() if normalize_phrase(p) == normalize_phrase(phrase)), None)
        if ident is None:
            raise CompileFailure(f'unknown phrase "{phrase}" in {LEXICON_NAME} v1')
        if phrase != isa.LEXICON[ident]:
            notes.append(f'phrase "{phrase}" matched "{isa.LEXICON[ident]}"; the lexicon spelling is canonical')
        return ident
    named = split_named(first)
    if named is None or named[0] != 'id':
        raise CompileFailure("lex.call's first argument is the phrase in double quotes, or id=N")
    ident = parse_int(named[1])
    if ident is None:
        raise CompileFailure(f"bad idiom id '{named[1]}'")
    if not 0 <= ident <= 0xFFFF:
        raise CompileFailure(f'idiom id {ident} out of range')
    return ident


def _lex_value(kind: str, v: str):
    """One idiom parameter value, or None if it does not parse."""
    if kind in ('seed', 'int'):
        return parse_int(v)
    if kind == 'reg':
        r = parse_reg_token(v)
        return r if r is not None and r < GENERAL_REGISTERS else None
    if kind == 'agent':
        return _whole(v, lambda s, p: _scan_prefixed(s, p, 'agent_'))
    return _whole(v, _scan_float)


def _lex_params(args: List[str], spec) -> List[Any]:
    """Named idiom parameters, in operand order (None where not given)."""
    given: List[Any] = [None] * len(spec)
    for arg in args:
        named = split_named(arg)
        if named is None:
            raise CompileFailure(f"idiom parameters are named (name=value), got '{arg}'")
        k, v = named
        idx = next((i for i, (n, _, _) in enumerate(spec) if n == k), None)
        if idx is None:
            raise CompileFailure(f"unknown parameter '{k}' for this idiom (expected "
                                 + ', '.join(n for n, _, _ in spec) + ')')
        if given[idx] is not None:
            raise CompileFailure(f"parameter '{k}' given twice")
        op = _lex_value(spec[idx][1], v)
        if op is None:
            raise CompileFailure(f"bad value for '{k}': '{v}'")
        given[idx] = op
    return given


def compile_lex(args: List[str], notes: List[str]):
    """lex.call(...) -> (LEX_CALL operands, idiom id). Parameters up to the last one given are
    emitted, with the idiom's defaults filled in before it."""
    if not args:
        raise CompileFailure('lex.call needs a phrase or id=N')
    ident = _lex_ident(args[0], notes)
    if ident in HOST_LEVEL_IDIOMS:
        raise CompileFailure(f'"{isa.LEXICON[ident]}" (id {ident}) is a host-level idiom, not a VM program: '
                             f'LEX_CALL {ident} traps in the VM')
    if ident not in LEX_PARAMS:
        raise CompileFailure(f'unknown idiom id {ident} in {LEXICON_NAME} v1')
    spec = LEX_PARAMS[ident]
    given = _lex_params(args[1:], spec)
    ops: List[Any] = [ident]
    last = max((i for i, g in enumerate(given) if g is not None), default=-1)
    for i in range(last + 1):
        d = spec[i][2]
        ops.append(given[i] if given[i] is not None else (Float(d) if isinstance(d, float) else d))
    return ops, ident


def expand_macro(name: str, a: List[int]) -> List[Tuple[str, list]]:
    if name == 'fused_attention':
        return [('A_MASK', [a[1], a[1], 0]), ('A_ROUTE', [a[0], a[1], a[2], a[3]])]
    if name == 'identity_check':
        return [('I_VERIFY', [a[0], 0, a[1]]), ('I_FINGERPRINT', [a[1], a[0]])]
    return [('S_LOCK', [a[0], 5000]), ('S_SNAPSHOT', [a[0], a[1]]), ('S_UNLOCK', [a[0]])]


def strip_comment(line: str) -> str:
    in_str = False
    for i, c in enumerate(line):
        if c == '"':
            in_str = not in_str
        elif c == '#' and not in_str:
            return line[:i]
    return line


def _form_key(template: str) -> str:
    t = template[template.index(' = ') + 3:] if template.startswith('{') and ' = ' in template else template
    end = min([i for i in (t.find('('), t.find(' '), t.find('{')) if i >= 0], default=len(t))
    return t[:end]


def _is_mnemonic_head(head: str) -> bool:
    return bool(head) and all(c.isascii() and (c.isupper() or c.isdigit() or c == '_') for c in head)


def _compile_macro(line: str):
    """(macro name, instructions) for a built-in macro line, or None."""
    for name, params in MACROS.items():
        args = call_args(line, name)
        if args is None:
            continue
        if len(args) != len(params):
            raise CompileFailure(f"macro {name} takes {len(params)} arguments ({', '.join(params)}), "
                                 f"got {len(args)}")
        vals = []
        for a in args:
            v = parse_reg_token(a)
            if v is None and a.startswith('func_'):
                h = a[5:]
                v = int(h, 16) if h and all(c in '0123456789abcdefABCDEF' for c in h) else None
            if v is None:
                raise CompileFailure(f"bad macro argument '{a}'")
            vals.append(v)
        return name, expand_macro(name, vals)
    return None


def _compile_raw(line: str):
    """(mnemonic, operands) for the raw form MNEMONIC(operand, ...), or None."""
    head, _ = _scan_word(line, 0)
    if not (_is_mnemonic_head(head) and head in OPCODE_BYTES):
        return None
    args = call_args(line, head)
    if args is None:
        return None
    ops = []
    for a in args:
        v = parse_raw_operand(a)
        if v is None:
            raise CompileFailure(f"bad raw operand '{a}'")
        ops.append(v)
    return head, ops


def _compile_template(line: str, notes: List[str]):
    """(mnemonic, template, why, (operands, raws)) for the first form that matches."""
    first_err = None
    for mn, template, why, segs in _FORMS:
        try:
            hit = match_template(segs, line)
        except CompileFailure as e:
            first_err = first_err or e
            continue
        if hit is not None:
            if why:
                notes.append(why)
            return mn, template, why, hit
    if first_err is not None:
        raise first_err
    hints = [t for _, t, _, _ in _FORMS if len(_form_key(t)) > 2 and _form_key(t) in line]
    if hints:
        raise CompileFailure('no ROSETTA form matches; expected ' + ' or '.join(hints))
    raise CompileFailure('no ROSETTA form matches this line')


def compile_statement(line: str) -> Dict[str, Any]:
    """Compile one statement (comment stripped, trimmed, labels resolved).

    Returns a dict with: instructions [(mnemonic, operands)], form ('template', 'legacy', 'canonical',
    'raw' or 'macro'), template, raws {wire index: (kind, text)}, dst (wire indexes assigned), notes.
    Raises CompileFailure with the Rust compiler's message when the line does not compile.
    """
    notes: List[str] = []
    out = {'notes': notes, 'template': None, 'raws': {}, 'dst': (), 'macro': None, 'lex_id': None}
    args = call_args(line, 'consensus.vote')
    if args is not None:
        ops, form = compile_vote(args, notes)
        return dict(out, instructions=[('C_VOTE', ops)], form=form)
    args = call_args(line, 'lex.call')
    if args is not None:
        ops, ident = compile_lex(args, notes)
        return dict(out, instructions=[('LEX_CALL', ops)], form='canonical', lex_id=ident)
    macro = _compile_macro(line)
    if macro is not None:
        return dict(out, instructions=macro[1], form='macro', macro=macro[0])
    if 'tensor.einsum(' in line:
        raise CompileFailure("tensor.einsum's expr is a string, and SYNAPSE has no string operand type, so this "
                             "form cannot be encoded; write the operands raw, e.g. T_EINSUM(0, 1)")
    raw = _compile_raw(line)
    if raw is not None:
        return dict(out, instructions=[raw], form='raw')
    mn, template, why, hit = _compile_template(line, notes)
    return dict(out, instructions=[(mn, hit[0])], form='legacy' if why else 'template',
                template=template, raws=hit[1], dst=destinations(template))


# --------------------------------------------------------------------------- labels
def _is_ident(name: str) -> bool:
    return bool(name) and (name[0] == '_' or name[0].isascii() and name[0].isalpha()) and all(
        _is_word(c) for c in name)


def _is_numeric_target(tok: str) -> bool:
    if parse_int(tok) is not None:
        return True
    h = tok[5:] if tok.startswith('func_') else ''
    return bool(h) and all(c in '0123456789abcdefABCDEF' for c in h)


def label_definition(text: str) -> Optional[str]:
    if not text.endswith(':'):
        return None
    name = text[:-1].rstrip()
    return name if _is_ident(name) else None


def label_name_problem(name: str) -> Optional[str]:
    if not _is_ident(name):
        return (f"'{name}' is not a label name (use letters, digits and _, starting with a letter or _)")
    if name in RESERVED_LABEL_NAMES:
        return f"'{name}' is a ROSETTA keyword and cannot be a label"
    if parse_reg_token(name) is not None:
        return f"'{name}' reads as a register and cannot be a label"
    if _is_numeric_target(name):
        return f"'{name}' reads as a numeric call target (func_XXXX) and cannot be a label"
    return None


def label_references(text: str) -> List[Tuple[str, int, int]]:
    """(name, start, end) of every label reference after `goto` or `call` (outside strings)."""
    refs, i, in_str = [], 0, False
    while i < len(text):
        c = text[i]
        if c == '"':
            in_str = not in_str
        boundary = i == 0 or not (_is_word(text[i - 1]) or text[i - 1] == '.')
        if not in_str and boundary:
            kw = next((k for k in ('goto', 'call') if text.startswith(k, i)
                       and text[i + len(k):i + len(k) + 1] in (' ', '\t')), None)
            if kw:
                j = i + len(kw)
                while j < len(text) and text[j] in ' \t':
                    j += 1
                k = j
                while k < len(text) and _is_word(text[k]):
                    k += 1
                tok = text[j:k]
                if _is_ident(tok) and not _is_numeric_target(tok):
                    refs.append((tok, j, k))
                i = k
                continue
        i += 1
    return refs


def resolve_labels(text: str, labels: Optional[Dict[str, int]]) -> str:
    out, last = [], 0
    for name, j, k in label_references(text):
        if labels is None:
            index = 0
        elif name in labels:
            index = labels[name]
        else:
            raise CompileFailure(f"undefined label '{name}'")
        out.append(text[last:j] + str(index))
        last = k
    return ''.join(out) + text[last:]


# --------------------------------------------------------------------------- programs
def source_lines(source: str) -> List[str]:
    """Rust str::lines(): split on \\n, drop one trailing \\r."""
    lines = source.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    return [ln[:-1] if ln.endswith('\r') else ln for ln in lines]


def _label_statement(st: Dict[str, Any], name: str, count: int, statements, labels: Dict[str, int]) -> None:
    st.update(kind='label', name=name, index=count)
    problem = label_name_problem(name)
    first = next((s for s in statements if s['kind'] == 'label' and s['name'] == name), None)
    if problem:
        st['error'] = problem
    elif first is not None:
        st['error'] = f"label '{name}' is already defined on line {first['line']}"
    else:
        labels[name] = count


def _first_pass(source: str):
    """Statements (labels and instructions) and label indexes; targets are not resolved yet."""
    statements: List[Dict[str, Any]] = []
    labels: Dict[str, int] = {}
    count = 0
    for num, raw in enumerate(source_lines(source), 1):
        text = strip_comment(raw).strip()
        if not text:
            continue
        st: Dict[str, Any] = {'line': num, 'text': text, 'raw': raw, 'error': None, 'notes': []}
        name = label_definition(text)
        if name is not None:
            _label_statement(st, name, count, statements, labels)
            statements.append(st)
            continue
        st['kind'] = 'statement'
        try:
            st['refs'] = [r[0] for r in label_references(text)]
            count += len(compile_statement(resolve_labels(text, None))['instructions'])
        except CompileFailure as e:
            st['error'] = str(e)
        statements.append(st)
    return statements, labels


def _second_pass(statements, labels: Dict[str, int]):
    """Compile with labels resolved. Returns the instructions and the label names used."""
    instructions: List[Dict[str, Any]] = []
    used = set()
    for st in statements:
        if st['kind'] == 'label' or st['error']:
            continue
        used.update(st['refs'])
        try:
            res = compile_statement(resolve_labels(st['text'], labels))
        except CompileFailure as e:
            st['error'], st['second_pass'] = str(e), True
            continue
        st.update(res)
        st['index'] = len(instructions)
        for n, (mn, ops) in enumerate(res['instructions']):
            instructions.append({'mnemonic': mn, 'operands': ops, 'line': st['line'], 'statement': st,
                                 'index': len(instructions), 'first': n == 0})
    return instructions, used


def compile_program(source: str) -> Dict[str, Any]:
    """Compile every line. Returns statements (one per non-blank line), labels, instructions,
    errors [(line, text, message)], notes [(line, message)] and first_error. Unlike
    rosetta::compile_program it keeps going after an error; `first_error` is the one error the Rust
    compiler reports."""
    statements, labels = _first_pass(source)
    instructions, used = _second_pass(statements, labels)
    notes: List[Tuple[int, str]] = []
    errors: List[Tuple[int, str, str]] = []
    first: List[Tuple[int, str, str]] = []
    for st in statements:
        if st['kind'] == 'label' and not st['error'] and st['name'] not in used:
            st['notes'] = [f"label '{st['name']}' is defined but never used"]
        notes += [(st['line'], m) for m in st.get('notes', [])]
        if st['error']:
            errors.append((st['line'], st['text'], st['error']))
            # The Rust compiler stops at the first error of its first pass (syntax, label
            # definitions), and reports undefined labels (second pass) only when that pass is clean.
            if not st.get('second_pass'):
                first.append(errors[-1])
    return {'statements': statements, 'labels': labels, 'instructions': instructions, 'errors': errors,
            'notes': notes, 'first_error': (first or errors or [None])[0]}


# --------------------------------------------------------------------------- SYNAPSE bytes
def encode_varint(v: int) -> bytes:
    v %= U64
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def instruction_bytes(mnemonic: str, operands: list) -> bytes:
    out = bytearray([OPCODE_BYTES[mnemonic], len(operands) & 0xFF])
    for op in operands:
        if isinstance(op, list):
            out += b'\x03' + encode_varint(len(op)) + b''.join(encode_varint(x) for x in op)
        elif isinstance(op, float):
            out += b'\x02' + struct.pack('<d', op)
        else:
            out += b'\x01' + encode_varint(op)
    return bytes(out)


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def encode(instructions: List[Tuple[str, list]], sequence: int = 0) -> bytes:
    """One SYNAPSE frame, as rosetta::encode (lexicon flag 0x01 when the program has a LEX_CALL)."""
    payload = encode_varint(len(instructions)) + b''.join(instruction_bytes(m, o) for m, o in instructions)
    flags = 0x01 if any(m == 'LEX_CALL' for m, _ in instructions) else 0
    frame = b'SCRW' + bytes([0x10, flags]) + struct.pack('<I', sequence) + encode_varint(len(payload)) + payload
    return frame + struct.pack('<I', crc32c(frame))


def program_frame(program: Dict[str, Any]) -> bytes:
    return encode([(i['mnemonic'], i['operands']) for i in program['instructions']])
