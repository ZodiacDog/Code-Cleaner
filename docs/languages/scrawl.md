# SCRAWL

**Structured Compressed Runtime for Agent-to-Agent Workload Language**

SCRAWL is a binary instruction set and runtime for communication between AI agents. Where existing
protocols treat agent messages as text to be parsed, SCRAWL treats them as programs to be executed:
84 opcodes across six domains, sent in a compact binary wire format (SYNAPSE), with delta
compression derived from the ML Identity equation. One agent compiles intent into SCRAWL
instructions, and the receiving agent executes them directly on a register-based VM.

SCRAWL was created by M. L. McKnight / ML Innovations Research Lab (2026).
Code Cleaner analyzes SCRAWL source written in its readable form, ROSETTA (`.rosetta` or `.scrawl`
files; same language, and `.scrawl` is the extension for SCRAWL-first source such as
[Code-Cleaner-SCRAWL](https://github.com/ZodiacDog/Code-Cleaner-SCRAWL)).

**Canonical text forms.** On December 4, 2026, ML Innovations chose two readable forms: the
all-named vote `consensus.vote(proposal=1, agent=0, vote=APPROVE)` and the Darmok line
`lex.call("Heartbeat at Cafe")`. The **ROSETTA compiler in the SCRAWL repository** (`src/rosetta.rs`
and the `rosetta` command-line tool, ROSETTA v1.4 in SCRAWL v1.4.0; reference:
[docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md)) compiles both
to the byte strings shown on the Rosetta Stone. Code Cleaner 1.4 carries a pure-Python port of that
compiler, so it checks and compiles SCRAWL with no extra install. See [scrawl/DECISIONS.md](scrawl/DECISIONS.md).

**New to SCRAWL?** Start with [Using SCRAWL with Code Cleaner](scrawl/USING_SCRAWL.md): install,
a first program, analyze, compile and run it.

Companion files in this repository:

- [scrawl/ROSETTA_STONE.md](scrawl/ROSETTA_STONE.md): all 84 opcodes side by side as ROSETTA
  text, mnemonic and SYNAPSE bytes, with a byte-by-byte worked example.
- [scrawl/USING_SCRAWL.md](scrawl/USING_SCRAWL.md): the user guide (install, first program, analyze,
  compile, run, the Rosetta Stone, Darmok idioms).
- [`examples/scrawl/`](../../examples/scrawl/): the starter program `hello.scrawl`, the four SCRAWL
  v1.4.0 self-hosted programs (`self/programs/`, including the label example `countdown.rosetta`),
  `readable_round.scrawl`, `darmok.scrawl`, and the SCRAWL `self/README.md`.
- [rules.md](../rules.md): every `scrawl-*` rule (generated from the source).

## Functional purpose: combating latency

SCRAWL was created to combat latency in agent-to-agent communication. Its launch document states
the problem it solves: "AI agents waste bandwidth, latency, and compute parsing text when they could
be executing binary instructions." It attacks that cost in four ways:

- **Binary, not text.** Messages are SYNAPSE frames of opcodes and varint operands, not JSON.
- **Execute, don't parse.** The receiver runs the instructions directly on its register VM: no
  deserialization step, no schema validation, no type coercion.
- **Delta compression.** Agents that share an ML Identity baseline send XOR deltas instead of
  full state. An identical retransmit of a payload up to 255 bytes is 3 bytes.
- **Idioms.** A named phrase from the shared SCRAWL Idioms 1.0 lexicon stands for a whole
  instruction sequence, and travels as a single `LEX_CALL` instruction.

Measured wire sizes (SCRAWL v1.2 Rust `SynapseEncoder` against the equivalent JSON payloads in
`benchmarks/bench_scrawl.py`; source: SCRAWL `README.md` and `BENCHMARKS.md`):

| Operation | SCRAWL | JSON | Smaller by |
|-----------|--------|------|------------|
| Identity derive + verify + halt | 36 B | 192 B | 81.2% |
| Attention route (Q, K, V → out) + halt | 28 B | 113 B | 75.2% |
| 3-agent consensus round + halt | 72 B | 471 B | 84.7% |
| 10-instruction mixed program | 102 B | 664 B | 84.6% |

So the same work travels in 75–85% fewer bytes than JSON. Idiom packing cuts the measured frames
further, for example "Named Heartbeat" from 46 B to 26 B. The first send of a fresh payload
through the delta compressor is raw size plus one flag byte; the 3-byte path is for unchanged
retransmits. The SCRAWL repositories do not publish end-to-end latency measurements, so none are
quoted here.

## Surface forms

The same program exists in several forms:

| Form | What it is | Where |
|------|------------|-------|
| ROSETTA text | Readable pseudocode, one statement per line (`R1 = identity.verify(CR0, R0)`). | `.rosetta` files; ROSETTA decompiler output |
| Host API | Instruction lists built in code (`Instruction::new(Opcode::Identity(IdentityOp::Derive), ...)` in Rust, `Instruction(IdentityOp.I_DERIVE, [...])` in Python). | Rust crate, Python core |
| SYNAPSE frame | The binary wire format agents exchange. | `src/synapse.rs` |
| Idiom phrase / `LEX_CALL` | A named phrase ("Heartbeat at Cafe") or opcode `0x60` with an idiom id. | `docs/IDIOMS.md`, `src/idioms.rs` |

Code Cleaner reads the ROSETTA text form.

## Instruction set

84 base opcodes in six domains (`src/opcodes.rs`):

| Domain | Bytes | Count | Examples |
|--------|-------|-------|----------|
| Tensor | `0x00`–`0x0E` | 15 | `T_COMPOSE`, `T_FILL`, `T_NORM` |
| Attention | `0x10`–`0x1D` | 14 | `A_ROUTE`, `A_SELF`, `A_MASK` |
| Execution | `0x20`–`0x2F` | 16 | `X_HALT`, `X_YIELD`, `X_BRANCH` |
| State | `0x30`–`0x3E` | 15 | `S_LOCK`, `S_SNAPSHOT`, `S_CAS` |
| Consensus | `0x40`–`0x4B` | 12 | `C_PROPOSE`, `C_VOTE`, `C_COMMIT` |
| Identity | `0x50`–`0x5B` | 12 | `I_DERIVE`, `I_VERIFY`, `I_FINGERPRINT` |

`0x60`–`0xFF` is reserved for extensions. SCRAWL Idioms 1.0 uses `0x60` for `LEX_CALL`. The full
table is in [the Rosetta Stone](scrawl/ROSETTA_STONE.md).

## Registers

| Bank | Prefix | Count | Holds |
|------|--------|-------|-------|
| General | `R` | 256 (`R0`–`R255`) | 64-bit integers |
| Tensor | `TR` | 64 (`TR0`–`TR63`) | tensors (flat `f64` data with a shape) |
| Context | `CR` | 16 (`CR0`–`CR15`) | byte strings, e.g. identity baselines and fingerprints |

Source: `src/registers.rs`. ROSETTA drops the prefix when it compiles (`CR0`, `R0` and `0` all
become operand `0`); the VM decides the bank per opcode. For example `identity.derive` writes a
context register and `identity.verify` reads a context register and writes a general one.

## SYNAPSE wire format

`Magic | Version | Flags | SeqID | Payload | CRC-32C` (`src/synapse.rs`, SYNAPSE v1.0):

- magic `SCRW` (`53 43 52 57`), version `0x10`, a flags byte (`0x01` = the payload may contain
  `LEX_CALL`), a 32-bit sequence id, the payload length as a varint, the payload, and a CRC-32C;
- the payload is an instruction count (varint), then per instruction: opcode byte, operand count
  byte, and the operands, each with a type tag (`01` integer as varint, `02` float as 8 bytes,
  `03` list as varint count plus varint items).

## ROSETTA

ROSETTA ("Readable Output System for Evaluating Transparent Transactions in Agents") is the
auditable, bidirectional transpiler between SCRAWL binary and readable pseudocode. Decompiling and
recompiling is deterministic, so any frame two agents exchange can be inspected as text.

ROSETTA syntax, as the ROSETTA v1.4 compiler (SCRAWL v1.4.0) reads it:

- One statement per line. Blank lines are ignored, and `#` starts a comment anywhere outside a
  string (`halt # stop`).
- Statements are dotted calls grouped by domain (`tensor.`, `attention.`, `execution.`, `state.`,
  `consensus.`, `identity.`), optionally assigned to a destination register (`TR3 =
  attention.self(TR0)`), plus `halt`, `nop`, `yield R`, `return R`, `trap(N)`, `abort(...)`,
  `if R: goto A else: goto B`, `loop R: goto A` and `R = call A(...)`.
- **Labels** (new in v1.4): `name:` alone on a line names the next instruction, and `goto`, `loop`
  and `call` take the name instead of a number. Names are letters, digits and `_`, not starting with
  a digit; keywords (`if`, `goto`, `halt`, ...) and register names (`R7`, `TR0`, `CR1`) are not
  allowed. Numeric targets still work. A label at the end of the program names the index one past
  the last instruction. An undefined or repeated label is an error; an unused one is a note.
- **Raw form**: any opcode as `MNEMONIC(operand, ...)`, for example `X_FORK(1, 2)` or
  `T_EINSUM(0, 1)`, with integers, floats and `[lists]`.
- Named operands: `proposal_N`, `agent_N` (in lists `[agent_0, agent_1]`), `resource_N`,
  `snapshot_N`, `func_XXXX` (hex), seeds as `0x...` or decimal, and mode names such as `APPROVE`,
  `CAUSAL`, `DOT`, `L2`.
- The canonical `consensus.vote(proposal=1, agent=0, vote=APPROVE)` and `lex.call("<phrase>")` forms.
- Built-in macros: `fused_attention`, `identity_check`, `state_checkpoint`, expanded in full.
- The compiler is strict: a line it cannot compile is an error, never silently dropped. Legacy v1.1
  forms the VM cannot run (the positional vote, three-operand `compare_and_swap`,
  `establish_baseline(pair=...)`) still compile, with a note.

The decompiler (`rosetta decompile`) writes canonical text and generates `L<index>:` labels for
in-program jump targets, so its output recompiles to the same bytes.

The four `.rosetta` programs in [`examples/scrawl/`](../../examples/scrawl/) are SCRAWL's
"SCRAWL-in-SCRAWL" programs (`self/programs/` in the SCRAWL repository): an identity chain check, a
full propose → vote → commit consensus round, an identity-verified attention pipeline, and a
countdown loop written with labels.

## The Darmok layer: SCRAWL Idioms 1.0

SCRAWL has two forms. The first is full SCRAWL: one instruction per step. The second is the
**Darmok form**, as the SCRAWL docs call it. It is "Darmok-style phrase speech": a short named
idiom stands for a whole multi-step command sequence. Agents that share the **SCRAWL Idioms 1.0**
lexicon can write, speak or send the phrase instead of the expanded instructions.

- **Lexicon.** `src/idioms.rs` defines four ids:
  1. "Heartbeat at Cafe"
  2. "Named Heartbeat"
  3. "The Round at Two"
  4. "Silent Retransmit"

  Ids 1–3 expand to fixed VM programs. Id 4 is host-level: a second
  `DeltaCompressor::compress()` of an unchanged buffer. `docs/IDIOMS.md` also specifies phrases
  5–16 for a later revision. They have no id or frozen expansion yet, and must not be sent as
  `LEX_CALL`.
- **Wire form.** A phrase travels as one `LEX_CALL` instruction: opcode `0x60`, the idiom id, then
  its parameters. The frame sets flag `0x01` (`SYNAPSE_FLAG_LEXICON`). `pack_idioms` replaces
  known sequences with `LEX_CALL`, trying the longest match first. Expansion is always legal
  SYNAPSE, so a sender that is unsure what the receiver knows sends the expanded list instead.
- **Execution.** The v1.2 VM expands `LEX_CALL` at run time with `idioms::expand` and runs the
  result against the same registers. A wrong id traps; it is never a silent no-op. That covers an
  unknown id, a host-level id, or an expansion error.
- **Agreement.** Each lexicon has a fingerprint, an 8-byte SHA-256 prefix over the lexicon name and
  version and each idiom's id, phrase and expansion. Agents fold it into their handshake key with
  `derive_shared_key_with_lexicon`. Agents with different lexicons therefore derive different keys
  and cannot silently disagree about what a phrase means.
- **Text form.** ROSETTA v1.1 has no syntax for phrases or `LEX_CALL`. The canonical readable form,
  chosen by ML Innovations on December 4, 2026, is `lex.call("Heartbeat at Cafe")` (or `lex.call(id=1)`),
  which maps to `LEX_CALL`. The ROSETTA compiler in the SCRAWL repository (v1.3 and later) compiles it. The Darmok form also exists as a spoken
  or planner phrase, as a host API call (`idioms::lex_call`, `encode_with_idioms`), and as SYNAPSE bytes.

**How the Darmok form serves the latency purpose.** It is a second layer of compression on top of
the binary format, applied in two places:

- **The wire.** Measured with the v1.2 Rust encoder:

  The `LEX_CALL` frames below carry the idiom's parameters explicitly. `lex.call("Heartbeat at Cafe")`
  with the defaults left out compiles to a 20-byte frame.

  | Idiom | Expanded frame | `LEX_CALL` frame | Smaller by |
  |-------|---------------:|-----------------:|-----------:|
  | Heartbeat at Cafe | 40 B | 26 B | 35.0% |
  | Named Heartbeat | 46 B | 26 B | 43.5% |
  | The Round at Two | 63 B | 39 B | 38.1% |

  "Silent Retransmit" covers the case where the state hasn't changed: it resends an unchanged
  50-byte payload in 3 bytes.
- **The text that planners and agents produce.** "Heartbeat at Cafe" is 17 bytes, while its four
  ROSETTA lines are 88 bytes.

Fewer bytes to send means less to transmit and less to parse on the receiving side. The receiving
VM expands the phrase locally, from a lexicon both sides have already agreed on. As elsewhere on
this page, these are size measurements. The SCRAWL sources publish no end-to-end timing figures.

The [Rosetta Stone](scrawl/ROSETTA_STONE.md#the-darmok-form-scrawl-idioms-10) lines up each idiom
three ways: the phrase, its `LEX_CALL` bytes, and the expanded ROSETTA text with mnemonics and
bytes. It also includes a run on the VM showing both forms give the same result.

## The ML Identity

SCRAWL's mathematical foundation, discovered by M. L. McKnight in 1999 at Raymond High School,
Mississippi: `a + a² + b = b²` where `b = a + 1`. SCRAWL uses it for shared baselines, gnomon
incremental chain updates, and an algebraic check in `C_COMMIT`. `I_VERIFY` recomputes the identity
chain from its seed and depth.

## Implementation status (as of SCRAWL v1.4.0, December 4, 2026)

- **Rust crate**: SYNAPSE encoder and decoder, identity, VM, idiom registry, and the ROSETTA
  compiler and decompiler (`src/rosetta.rs`, v1.3.0; labels in v1.4.0). The VM executes 39 of the 84
  base opcodes plus `LEX_CALL`; the other 45 trap with a clear error rather than doing nothing. Since
  v1.3 the VM honors `X_BRANCH` else targets, and `S_EVICT` past TR63 traps instead of panicking.
- **`rosetta` tool**: `compile`, `decompile`, `list`, `run` (on the VM), `check` and `--version`.
  Prebuilt binaries for Linux x86_64, macOS (Apple silicon and Intel) and Windows x86_64 are attached
  to each [SCRAWL release](https://github.com/ZodiacDog/SCRAWL-v1.1/releases) from v1.4.0, with
  `SHA256SUMS`; or `cargo install --git https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta`.
- **ROSETTA v1.4** ([docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md))
  differs from v1.1 in a few deliberate places, listed in its docs: it is strict, expands macros in
  full, checks register banks, emits the operand order the VM runs for `state.restore`,
  `identity.chain` and `tensor.reduce`, adds `loop R1: goto A`, `state.watch`, the raw form and labels,
  and has no readable form for `tensor.einsum` (use `T_EINSUM(...)`).
- **Python core**: described in the SCRAWL docs, not published in the SCRAWL GitHub repositories.
  Code Cleaner does not need it.

## What Code Cleaner checks

The SCRAWL analyzer compiles each file with Code Cleaner's built-in ROSETTA v1.4 compiler
(`code_cleaner/languages/scrawl_rosetta.py`, a pure-Python port of `src/rosetta.rs` that produces the
same bytes and the same error messages; CI compares the two on hundreds of generated programs) and
checks the result against the SCRAWL v1.4 VM. Every rule id starts with `scrawl-`;
[rules.md](../rules.md) lists them all.

**With the real compiler.** If the `rosetta` tool (1.4.0 or later) is on `PATH`,
`code-cleaner analyze` also runs `rosetta check` on each SCRAWL file.
A line it rejects that the built-in compiler accepted is reported as `scrawl-compile-error` (this
should never happen; it guards against the two drifting apart). Without `rosetta` the analysis is the
same and nothing is scored; the CLI prints one note, and the JSON metric `scrawl_compiler` says
`skipped: ...`. `--no-scrawl-compiler` (or `scrawl_compiler: off` in config) turns the check off.

| Tier | Checks |
|------|--------|
| Syntax | Lines the ROSETTA v1.4 compiler rejects, each with the compiler's own message: unknown statements, bare mnemonics without the raw form's parentheses, the v1.1 decompiler's `for i in range(` text, operands that do not fit (bad register names, unknown mode names), wrong macro arity, text after `)`, malformed `consensus.vote` and `lex.call` lines, unknown or host-level idioms, Idioms 1.0 phrases or `LEX_CALL` written bare, and undefined, repeated or badly named labels. |
| Notes | Lines that compile with a compiler note: the legacy positional vote, which the VM misreads (HIGH), other legacy v1.1 forms the VM traps on (HIGH), an `evidence=` that is not carried (INFO), a non-canonical idiom spelling (LOW), an unused label (LOW). |
| Logic | Register prefixes the VM does not use for that operand, opcodes that trap on the VM, numeric branch targets past the end, proposals or baselines that were never created, quorum thresholds out of range, unreachable code (after `halt` or jumped over). |
| Performance | Instructions that add wire bytes without effect (`nop`, re-deriving the same baseline). Opt-in: sequences that match a SCRAWL Idioms 1.0 phrase and could be sent as one `LEX_CALL`. |
| Security | Registers outside their bank (CWE-129); a consensus commit with no identity verification first (CWE-306); a quorum of 0 or less; a verification result that is never checked (CWE-252). |
| Architecture | Opt-in: no closing `halt`, no header comment, numeric jump targets (use a label), raw-form instructions that have a readable form. |

The shared checks (placeholder text, TODO comments) also run.

**Changed from Code Cleaner 1.3** (which modelled ROSETTA v1.1 and the v1.2 VM): any `#` starts a
comment, so `scrawl-comment-spacing` is gone; macros expand in full (`scrawl-macro-truncated` is gone);
the VM honors `else` (`scrawl-branch-else` is gone); call arguments are compiled (`scrawl-call-args`
is gone); bad agent-list items and register indices are compile errors (`scrawl-agent-list-item` and
`scrawl-register-range` are covered by `scrawl-bad-operand` and `scrawl-register-bounds`); and when
v1.1 and the VM disagree on operand order, the VM wins.

### Findings on the SCRAWL example programs

All of them compile with the built-in compiler and with `rosetta` 1.4.0, and run on the VM.

- `hello.scrawl`, `countdown.rosetta`, `consensus_round.rosetta`, `fused_attention.rosetta`,
  `readable_round.scrawl`, `darmok.scrawl`: no findings, with style rules on.
- `identity_chain.rosetta`: the `identity.verify` result in `R1` is never used (the program yields
  the fingerprint in `R10`), and, with style rules on, the program matches the "Named Heartbeat"
  idiom.
- `consensus_round.rosetta` is the SCRAWL v1.4.0 copy, with its votes in the canonical form
  `consensus.vote(proposal=1, agent=0, vote=APPROVE)`. (Code Cleaner 1.3 shipped the older copy, whose
  `consensus.vote(proposal_1, agent=agent_N, vote=APPROVE)` lines do not compile.)

---

**SCRAWL** created by M. L. McKnight / ML Innovations Research Lab, 2026.
SCRAWL support in Code Cleaner: Korg (AI assistant, Grok Bot), contributor.
