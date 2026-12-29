"""
SCRAWL instruction-set tables used by the SCRAWL (ROSETTA) parser and analyzer
ML Innovations - M. L. McKnight
December 2026
SCRAWL created by M. L. McKnight / ML Innovations Research Lab
Contributor: Korg (AI assistant, Grok Bot) - SCRAWL language support

Everything here is transcribed from the SCRAWL v1.4.0 sources, nothing is invented:
  * opcode bytes and mnemonics:   src/opcodes.rs (84 base opcodes, 6 domains; LEX_CALL 0x60 is
                                  added in scrawl_rosetta.OPCODE_BYTES)
  * opcodes the VM executes:      src/vm.rs (39 of 84, plus LEX_CALL)
  * Idioms 1.0 lexicon:           src/idioms.rs
The ROSETTA v1.4 statement forms, macros and label rules live in scrawl_rosetta.py, which is a
port of src/rosetta.rs.
"""

# Opcode byte -> mnemonic (src/opcodes.rs)
OPCODES = {
    0x00: 'T_COMPOSE', 0x01: 'T_DECOMPOSE', 0x02: 'T_TRANSFORM', 0x03: 'T_RESHAPE', 0x04: 'T_SLICE',
    0x05: 'T_REDUCE', 0x06: 'T_QUANTIZE', 0x07: 'T_BROADCAST', 0x08: 'T_FILL', 0x09: 'T_COPY',
    0x0A: 'T_COMPARE', 0x0B: 'T_CONVERT', 0x0C: 'T_NORM', 0x0D: 'T_RANDOM', 0x0E: 'T_EINSUM',
    0x10: 'A_ROUTE', 0x11: 'A_MASK', 0x12: 'A_FOCUS', 0x13: 'A_SCATTER', 0x14: 'A_GATHER',
    0x15: 'A_CROSS', 0x16: 'A_SELF', 0x17: 'A_MULTI_HEAD', 0x18: 'A_SPARSE', 0x19: 'A_LINEAR',
    0x1A: 'A_FLASH', 0x1B: 'A_WINDOW', 0x1C: 'A_POOL', 0x1D: 'A_TOPK',
    0x20: 'X_NOP', 0x21: 'X_HALT', 0x22: 'X_YIELD', 0x23: 'X_ABORT', 0x24: 'X_BRANCH', 0x25: 'X_LOOP',
    0x26: 'X_CALL', 0x27: 'X_RETURN', 0x28: 'X_FORK', 0x29: 'X_JOIN', 0x2A: 'X_TRAP', 0x2B: 'X_RESUME',
    0x2C: 'X_SPAWN', 0x2D: 'X_KILL', 0x2E: 'X_SLEEP', 0x2F: 'X_WAKE',
    0x30: 'S_SYNC', 0x31: 'S_LOCK', 0x32: 'S_UNLOCK', 0x33: 'S_DELTA', 0x34: 'S_APPLY',
    0x35: 'S_SNAPSHOT', 0x36: 'S_RESTORE', 0x37: 'S_PUBLISH', 0x38: 'S_SUBSCRIBE', 0x39: 'S_WATCH',
    0x3A: 'S_CAS', 0x3B: 'S_LOAD', 0x3C: 'S_STORE', 0x3D: 'S_EVICT', 0x3E: 'S_PREFETCH',
    0x40: 'C_PROPOSE', 0x41: 'C_VOTE', 0x42: 'C_COMMIT', 0x43: 'C_REJECT', 0x44: 'C_QUORUM',
    0x45: 'C_ESCALATE', 0x46: 'C_TIMEOUT', 0x47: 'C_REVOKE', 0x48: 'C_DELEGATE', 0x49: 'C_AUDIT',
    0x4A: 'C_VETO', 0x4B: 'C_RATIFY',
    0x50: 'I_DERIVE', 0x51: 'I_VERIFY', 0x52: 'I_BASELINE', 0x53: 'I_RECONSTRUCT', 0x54: 'I_ROTATE',
    0x55: 'I_CHALLENGE', 0x56: 'I_RESPOND', 0x57: 'I_BIND', 0x58: 'I_UNBIND', 0x59: 'I_FINGERPRINT',
    0x5A: 'I_CHAIN', 0x5B: 'I_SPLIT',
}
MNEMONICS = {m: b for b, m in OPCODES.items()}

# Opcodes the SCRAWL Rust VM executes (unchanged from v1.2 through v1.4); every other base opcode traps.
VM_IMPLEMENTED = frozenset((
    'X_NOP', 'X_HALT', 'X_YIELD', 'X_ABORT', 'X_TRAP', 'X_BRANCH', 'X_LOOP', 'X_CALL', 'X_RETURN',
    'I_DERIVE', 'I_BASELINE', 'I_VERIFY', 'I_FINGERPRINT', 'I_CHAIN',
    'C_PROPOSE', 'C_VOTE', 'C_QUORUM', 'C_COMMIT', 'C_REJECT', 'C_AUDIT',
    'T_FILL', 'T_NORM', 'T_COPY', 'T_RESHAPE', 'T_COMPOSE', 'T_COMPARE', 'T_CONVERT', 'T_REDUCE',
    'A_ROUTE', 'A_SELF',
    'S_SYNC', 'S_LOCK', 'S_UNLOCK', 'S_SNAPSHOT', 'S_RESTORE', 'S_LOAD', 'S_STORE', 'S_CAS', 'S_EVICT',
))

# SCRAWL Idioms 1.0 built-ins that src/idioms.rs pack_idioms() replaces with one LEX_CALL
# (longest match first). Sizes are the measured SYNAPSE frames from docs/IDIOMS.md.
IDIOMS = [
    ('Named Heartbeat', ('I_DERIVE', 'I_VERIFY', 'I_FINGERPRINT', 'X_YIELD', 'X_HALT'), 46, 26),
    ('Heartbeat at Cafe', ('I_DERIVE', 'I_VERIFY', 'X_YIELD', 'X_HALT'), 40, 26),
]

# SCRAWL Idioms 1.0 standard lexicon (src/idioms.rs standard_lexicon()): sticky id -> phrase.
# Ids 1-3 expand to VM programs; id 4 is host-level (DeltaCompressor), and LEX_CALL 4 traps.
# The text form is lex.call("<phrase>") or lex.call(id=N), compiled by ROSETTA v1.3+ (scrawl_rosetta.py).
LEXICON = {1: 'Heartbeat at Cafe', 2: 'Named Heartbeat', 3: 'The Round at Two', 4: 'Silent Retransmit'}
