# The SCRAWL Rosetta Stone

## How to read this

A Rosetta Stone shows one message in several scripts so you can read the ones you don't know from
the one you do. Here the message is a SCRAWL instruction, and every row is written three ways, left
to right:

| Column | What it is | Who reads it |
|--------|------------|--------------|
| 1. **ROSETTA text** | Plain readable lines such as `yield R1`. | You. Start here. |
| 2. **Mnemonic** | The instruction's short name (`X_YIELD`). | Programs that build SCRAWL (the Rust and Python APIs). |
| 3. **SYNAPSE bytes** | The compact bytes that really cross the wire (`22 01 01 01`). | The receiving machine. |

**One example, read left to right.** Take the row for `yield R1`:

- `yield R1` says "hand the value in register 1 back as a result".
- `X_YIELD` is the same instruction's name: `X_` marks the Execution family, `YIELD` is the action.
- `22 01 01 01` is the same instruction as bytes: `22` is the opcode for `X_YIELD`, `01` says "one
  operand follows", and `01 01` says "an integer, value 1" (register 1).

If you can read column 1 you can check columns 2 and 3 against it, and the other way around.

**Then the Darmok row.** SCRAWL also has a shorter way to say a whole sequence at once, named for
the "Darmok" speech in Star Trek where a short phrase carries a whole story. The Darmok form of the
four-line "Heartbeat at Cafe" program is one line, `lex.call("Heartbeat at Cafe")`, which is the
four bytes `60 01 01 01` (`60` = `LEX_CALL`, one operand, the integer 1 = the idiom's id). Both
sides already know what phrase number 1 means, so the phrase can stand in for the four longer
instructions. The [Darmok section](#the-darmok-form-scrawl-idioms-10) lines up each phrase with the
full instructions it stands for.

> **Canonical text forms (a readability decision).** On 2026-12-04, ML Innovations chose two
> readable text forms for this page and for Code Cleaner: the all-named
> `consensus.vote(proposal=1, agent=0, vote=APPROVE)` and the Darmok line `lex.call("<phrase>")`.
> The chosen forms are described in [DECISIONS.md](DECISIONS.md). **The ROSETTA compiler in the
> SCRAWL repository (`src/rosetta.rs`; v1.3 and later, v1.4 in SCRAWL v1.4.0) reads both forms**, and
> so does the copy built into Code Cleaner (`code-cleaner scrawl compile`). Both compile them to the
> byte mappings below. Those bytes were first produced by the SCRAWL v1.2 Rust encoder, and the
> compilers' tests check that they match them. ROSETTA v1.4 also adds
> [labels and the raw form](#labels-and-the-raw-form-rosetta-v14). Reference: [docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md).

The same SCRAWL instruction can be written three ways. This page lines them up, the way the
Rosetta Stone lines up one decree in three scripts:

1. **ROSETTA text**: the readable pseudocode that people (and planners) write and that the
   ROSETTA decompiler prints. Files use the `.rosetta` extension (or `.scrawl`, the extension for
   SCRAWL-first source; same language).
2. **Mnemonic**: the opcode name used by the Rust and Python host APIs (`I_DERIVE`, `X_HALT`, ...).
3. **SYNAPSE bytes**: what actually goes over the wire between agents.

It also translates between full SCRAWL and its **Darmok form**: the SCRAWL Idioms 1.0 phrases.
Each phrase is a short name that stands for a whole instruction sequence, and it travels as a
single `LEX_CALL`. See [The Darmok form](#the-darmok-form-scrawl-idioms-10) below.

ROSETTA ("Readable Output System for Evaluating Transparent Transactions in Agents") is SCRAWL's
deterministic transpiler: it decompiles SCRAWL binary to readable pseudocode and compiles readable
pseudocode back to SCRAWL binary. The roundtrip is the point: agents exchange compact binary, and
any frame can still be audited as text.

Sources: opcode bytes and mnemonics from SCRAWL v1.2 `src/opcodes.rs`; ROSETTA text from the
ROSETTA v1.1 decompiler (`_decompile_instruction` in `rosetta.py`); compile support from the
ROSETTA v1.1 compiler table (`_PATTERNS`); VM support from the SCRAWL v1.2 `CHANGELOG.md` and
`src/vm.rs`. `rosetta.py` is part of the Python core, which is not published in the SCRAWL
GitHub repositories. See [../scrawl.md](../scrawl.md).

## Worked example: "Heartbeat at Cafe"

Encoded with the SCRAWL v1.2 Rust `SynapseEncoder` and executed on the v1.2 VM
(`success=true`, `yielded=[1]`). Each instruction is `opcode, operand count, operands`, and each
integer operand is a type tag `01` followed by a varint.

| ROSETTA text | Mnemonic | SYNAPSE bytes (hex) |
|--------------|----------|---------------------|
| `CR0 = identity.derive(seed=0xCAFE, depth=16)` | `I_DERIVE` | `50 03 01 00 01 fe 95 03 01 10` |
| `R1 = identity.verify(CR0, R0)` | `I_VERIFY` | `51 03 01 00 01 00 01 01` |
| `yield R1` | `X_YIELD` | `22 01 01 01` |
| `halt` | `X_HALT` | `21 00` |

The whole program as one SYNAPSE frame is 40 bytes:

```
53 43 52 57 10 00 00 00 00 00 19 04 50 03 01 00 01 fe 95 03 01 10 51 03 01 00 01 00 01 01 22 01 01 01 21 00 6e c0 82 a6
```

| Bytes | Field |
|-------|-------|
| `53 43 52 57` | magic `SCRW` |
| `10` | SYNAPSE version 1.0 |
| `00` | flags (`0x01` would mean the payload may contain `LEX_CALL`) |
| `00 00 00 00` | sequence id (u32, little-endian) |
| `19` | payload length, varint (25 bytes) |
| `04` | instruction count, varint |
| `50 03 ... 21 00` | the four instructions above |
| `6e c0 82 a6` | CRC-32C of everything before it |

That is the 40 B expanded frame listed for "Heartbeat at Cafe" in SCRAWL Idioms 1.0; packed as a
single `LEX_CALL` it is 26 B.

ROSETTA drops the `R` / `TR` / `CR` prefix when it compiles: `CR0`, `R0` and `0` all become the
integer `0`. Which bank an operand uses is decided by the VM for that opcode, which is why Code
Cleaner checks the prefixes (`scrawl-register-bank`).

## All 84 opcodes

`opN` is the N-th operand of the instruction (0-based), in the order the decompiler prints them.
"ROSETTA v1.1 compiles it" means the compiler has a statement form for it; "SCRAWL v1.2 VM runs it"
means the Rust VM executes it instead of trapping.

| Byte | Mnemonic | Domain | ROSETTA text (decompiler form) | ROSETTA v1.1 compiles it | SCRAWL v1.2 VM runs it |
|------|----------|--------|--------------------------------|--------------------------|------------------------|
| `0x00` | `T_COMPOSE` | Tensor | `op0 = tensor.compose(op1, op2, mode=op3)` | yes | yes |
| `0x01` | `T_DECOMPOSE` | Tensor | `op0 = tensor.decompose(op1, method=op2)` | yes | traps |
| `0x02` | `T_TRANSFORM` | Tensor | `op0 = tensor.transform(op1, op2)` | yes | traps |
| `0x03` | `T_RESHAPE` | Tensor | `op0 = tensor.reshape(op1, shape=op2)` | yes | yes |
| `0x04` | `T_SLICE` | Tensor | `op0 = tensor.slice(op1, ranges=op2)` | yes | traps |
| `0x05` | `T_REDUCE` | Tensor | `op0 = tensor.reduce(op1, axis=op2, op=op3)` | yes | yes |
| `0x06` | `T_QUANTIZE` | Tensor | `op0 = tensor.quantize(op1, bits=op2, scheme=op3)` | yes | traps |
| `0x07` | `T_BROADCAST` | Tensor | `op0 = tensor.broadcast(op1, shape=op2)` | yes | traps |
| `0x08` | `T_FILL` | Tensor | `op0 = tensor.fill(value=op1)` | yes | yes |
| `0x09` | `T_COPY` | Tensor | `op0 = tensor.copy(op1)` | yes | yes |
| `0x0A` | `T_COMPARE` | Tensor | `op0 = tensor.compare(op1, op2, op=op3)` | yes | yes |
| `0x0B` | `T_CONVERT` | Tensor | `op0 = tensor.convert(op1, dtype=op2)` | yes | yes |
| `0x0C` | `T_NORM` | Tensor | `op0 = tensor.normalize(op1, mode=op2)` | yes | yes |
| `0x0D` | `T_RANDOM` | Tensor | `op0 = tensor.random(shape=op1, dist=op2)` | yes | traps |
| `0x0E` | `T_EINSUM` | Tensor | `op0 = tensor.einsum(op1, expr=op2)` | yes | traps |
| `0x10` | `A_ROUTE` | Attention | `op3 = attention.route(q=op0, k=op1, v=op2)` | yes | yes |
| `0x11` | `A_MASK` | Attention | `op0 = attention.mask(op1, mode=op2)` | yes | traps |
| `0x12` | `A_FOCUS` | Attention | `attention.focus(op0, indices=op1, weight=op2)` | yes | traps |
| `0x13` | `A_SCATTER` | Attention | `attention.scatter(op0, agents=op1, dst=op2)` | yes | traps |
| `0x14` | `A_GATHER` | Attention | `op0 = attention.gather(agents=op1, src=op2)` | yes | traps |
| `0x15` | `A_CROSS` | Attention | `op2 = attention.cross(q=op0, kv=op1, agent=op3)` | yes | traps |
| `0x16` | `A_SELF` | Attention | `op1 = attention.self(op0)` | yes | yes |
| `0x17` | `A_MULTI_HEAD` | Attention | `op1 = attention.multi_head(op0, heads=op2)` | yes | traps |
| `0x18` | `A_SPARSE` | Attention | `op3 = attention.sparse(q=op0, k=op1, v=op2)` | yes | traps |
| `0x19` | `A_LINEAR` | Attention | `op2 = attention.linear(q=op0, k=op1)` | yes | traps |
| `0x1A` | `A_FLASH` | Attention | `op3 = attention.flash(q=op0, k=op1, v=op2)` | yes | traps |
| `0x1B` | `A_WINDOW` | Attention | `op1 = attention.window(op0, size=op2)` | yes | traps |
| `0x1C` | `A_POOL` | Attention | `op1 = attention.pool(op0, mode=op2)` | yes | traps |
| `0x1D` | `A_TOPK` | Attention | `op1 = attention.topk(op0, k=op2)` | yes | traps |
| `0x20` | `X_NOP` | Execution | `nop` | yes | yes |
| `0x21` | `X_HALT` | Execution | `halt` | yes | yes |
| `0x22` | `X_YIELD` | Execution | `yield op0` | yes | yes |
| `0x23` | `X_ABORT` | Execution | `abort(error=op0, context=op1)` | yes | yes |
| `0x24` | `X_BRANCH` | Execution | `if op0: goto op1 else: goto op2` | yes | yes |
| `0x25` | `X_LOOP` | Execution | `for i in range(op0): # body@op1, end@op2` | **no** | yes |
| `0x26` | `X_CALL` | Execution | `op2 = call op0(op1)` | yes | yes |
| `0x27` | `X_RETURN` | Execution | `return op0` | yes | yes |
| `0x28` | `X_FORK` | Execution | `execution.fork(branches=op0, targets=op1)` | yes | traps |
| `0x29` | `X_JOIN` | Execution | `execution.join(barrier=op0, timeout_ms=op1)` | yes | traps |
| `0x2A` | `X_TRAP` | Execution | `trap(op0)` | yes | yes |
| `0x2B` | `X_RESUME` | Execution | `execution.resume(op0)` | yes | traps |
| `0x2C` | `X_SPAWN` | Execution | `execution.spawn(op0, entry=op1)` | yes | traps |
| `0x2D` | `X_KILL` | Execution | `execution.kill(op0)` | yes | traps |
| `0x2E` | `X_SLEEP` | Execution | `execution.sleep(op0ms)` | yes | traps |
| `0x2F` | `X_WAKE` | Execution | `execution.wake(op0)` | yes | traps |
| `0x30` | `S_SYNC` | State | `state.sync(agents=op0, mode=op1)` | yes | yes |
| `0x31` | `S_LOCK` | State | `state.lock(op0, timeout_ms=op1)` | yes | yes |
| `0x32` | `S_UNLOCK` | State | `state.unlock(op0)` | yes | yes |
| `0x33` | `S_DELTA` | State | `op0 = state.compute_delta(op1, op2)` | yes | traps |
| `0x34` | `S_APPLY` | State | `op0 = state.apply_delta(op1, op2)` | yes | traps |
| `0x35` | `S_SNAPSHOT` | State | `state.snapshot(op0, op1)` | yes | yes |
| `0x36` | `S_RESTORE` | State | `op0 = state.restore(op1)` | yes | yes |
| `0x37` | `S_PUBLISH` | State | `state.publish(op0, topic=op1)` | yes | traps |
| `0x38` | `S_SUBSCRIBE` | State | `state.subscribe(topic=op0, handler=op1)` | yes | traps |
| `0x39` | `S_WATCH` | State | `state.watch(op0, condition=op1, handler=op2)` | **no** | traps |
| `0x3A` | `S_CAS` | State | `op0 = state.compare_and_swap(op1, op2)` | yes | yes |
| `0x3B` | `S_LOAD` | State | `op0 = state.load(addr=op1)` | yes | yes |
| `0x3C` | `S_STORE` | State | `state.store(addr=op0, op1)` | yes | yes |
| `0x3D` | `S_EVICT` | State | `state.evict(addr=op0)` | yes | yes |
| `0x3E` | `S_PREFETCH` | State | `state.prefetch(addr=op0)` | yes | traps |
| `0x40` | `C_PROPOSE` | Consensus | `consensus.propose(proposal_op0, data=op1, agents=op2)` | yes | yes |
| `0x41` | `C_VOTE` | Consensus | `consensus.vote(proposal=op0, agent=op1, vote=op2)` (canonical; legacy v1.1: `consensus.vote(proposal_op0, vote=op1, evidence=op2)`, see [vote forms](#c_vote-the-canonical-form-and-the-legacy-one)) | yes (legacy form only) | yes |
| `0x42` | `C_COMMIT` | Consensus | `op1 = consensus.commit(proposal_op0)` | yes | yes |
| `0x43` | `C_REJECT` | Consensus | `consensus.reject(proposal_op0, reason=op1)` | yes | yes |
| `0x44` | `C_QUORUM` | Consensus | `consensus.quorum(proposal_op0, threshold=op1)` | yes | yes |
| `0x45` | `C_ESCALATE` | Consensus | `consensus.escalate(proposal_op0, level=op1)` | yes | traps |
| `0x46` | `C_TIMEOUT` | Consensus | `consensus.timeout(proposal_op0, ms=op1)` | yes | traps |
| `0x47` | `C_REVOKE` | Consensus | `consensus.revoke(proposal_op0)` | yes | traps |
| `0x48` | `C_DELEGATE` | Consensus | `consensus.delegate(proposal_op0, to=op1)` | yes | traps |
| `0x49` | `C_AUDIT` | Consensus | `op1 = consensus.audit(proposal_op0)` | yes | yes |
| `0x4A` | `C_VETO` | Consensus | `consensus.veto(proposal_op0, reason=op1)` | yes | traps |
| `0x4B` | `C_RATIFY` | Consensus | `consensus.ratify(proposal_op0)` | yes | traps |
| `0x50` | `I_DERIVE` | Identity | `op0 = identity.derive(seed=op1, depth=op2)` | yes | yes |
| `0x51` | `I_VERIFY` | Identity | `op2 = identity.verify(op0, op1)` | yes | yes |
| `0x52` | `I_BASELINE` | Identity | `op0 = identity.establish_baseline(pair=op1)` | yes | yes |
| `0x53` | `I_RECONSTRUCT` | Identity | `op0 = identity.reconstruct(op1, delta=op2)` | yes | traps |
| `0x54` | `I_ROTATE` | Identity | `op0 = identity.rotate(op1, params=op2)` | yes | traps |
| `0x55` | `I_CHALLENGE` | Identity | `identity.challenge(op0, nonce=op1)` | yes | traps |
| `0x56` | `I_RESPOND` | Identity | `identity.respond(op0, proof=op1)` | yes | traps |
| `0x57` | `I_BIND` | Identity | `identity.bind(op0, data=op1)` | yes | traps |
| `0x58` | `I_UNBIND` | Identity | `identity.unbind(op0, data=op1)` | yes | traps |
| `0x59` | `I_FINGERPRINT` | Identity | `op0 = identity.fingerprint(op1)` | yes | yes |
| `0x5A` | `I_CHAIN` | Identity | `op0 = identity.chain(op1, depth=op2)` | yes | yes |
| `0x5B` | `I_SPLIT` | Identity | `op0 = identity.split(n=op1, threshold=op2)` | yes | traps |

This table describes ROSETTA v1.1 (operand order as the v1.1 decompiler prints it) and the v1.2 VM.
The ROSETTA v1.3 compiler in SCRAWL v1.3.0 compiles every row except `T_EINSUM`, whose `expr` is a
string that SYNAPSE cannot carry (write it in the raw form, `T_EINSUM(0, 1)`). It also adds
`loop R1: goto N` for `X_LOOP` and a `state.watch` form, and ROSETTA v1.4 lets every `goto N` take a
label instead of `N`.
For three rows it puts the operands in the order the VM reads:

- `S_RESTORE`: `R7 = state.restore(snapshot_1)` is `(1, 7)`.
- `I_CHAIN`: `R3 = identity.chain(CR0)` is `(0, 3)`.
- `T_REDUCE`: `TR1 = tensor.reduce(TR0, op=MEAN)` is `(1, 0, 1)`.

Its full 84-row table is in [docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md).

Not in the table: `LEX_CALL` (`0x60`), the SCRAWL Idioms 1.0 extension opcode. The v1.2 VM runs
it; ROSETTA v1.1 has no text form for it, and ROSETTA v1.3 and later write it `lex.call(...)`. `0x60`–`0xFF` is reserved for extensions. See the
Darmok form section below.

## C_VOTE: the canonical form and the legacy one

`C_VOTE` is the one instruction where the ROSETTA v1.1 text and the v1.2 VM disagree about operand
order, so the readable text is spelled out in full here. The v1.2 VM reads a vote's operands as
`(proposal, agent, vote)` (`src/vm.rs` and `src/idioms.rs`). ROSETTA v1.1 compiles
`consensus.vote(proposal_N, vote=V, evidence=R)` to `(proposal, vote, evidence)`, which the VM then
misreads (the vote value becomes the agent id).

**Canonical form** (chosen for readability, 2026-12-04): name every field, so the order cannot be
misread. Fields may appear in any order; `proposal`, `agent` and `vote` are required.

| Canonical text | Mnemonic | Operands (prop, agent, vote) | SYNAPSE bytes (hex) |
|----------------|----------|------------------------------|---------------------|
| `consensus.vote(proposal=1, agent=0, vote=APPROVE)` | `C_VOTE` | 1, 0, 0 | `41 03 01 01 01 00 01 00` |
| `consensus.vote(proposal=1, agent=1, vote=APPROVE)` | `C_VOTE` | 1, 1, 0 | `41 03 01 01 01 01 01 00` |
| `consensus.vote(proposal=1, agent=1, vote=REJECT)` | `C_VOTE` | 1, 1, 1 | `41 03 01 01 01 01 01 01` |

All three rows' bytes were produced by the SCRAWL v1.2 Rust encoder (the first two match
`idioms.rs`; `VoteValue` gives REJECT = 1). Values are `APPROVE` = 0, `REJECT` = 1, `ABSTAIN` = 2. `proposal=1` and `proposal=proposal_1` mean the
same, as do `agent=0` and `agent=agent_0`. An optional `evidence=R5` is accepted for documentation,
but the v1.2 vote layout has no slot for it, so it is not carried (Code Cleaner: INFO
`scrawl-vote-evidence-dropped`).

**Legacy forms**, which Code Cleaner still reads but flags:

| Legacy text | What the compiler / VM does | Code Cleaner |
|-------------|------------------------------|--------------|
| `consensus.vote(proposal_1, vote=APPROVE, evidence=R2)` | ROSETTA v1.1 and v1.4 compile it to `(1, 0, 2)` (v1.4 with a note); the VM reads agent 0 voting 2 (ABSTAIN) | HIGH `scrawl-vote-operand-order` |
| `consensus.vote(proposal_1, agent=agent_0, vote=APPROVE)` | ROSETTA v1.1 has no pattern for it and drops the line; ROSETTA v1.3 and later reject it ("this vote form does not compile") | HIGH `scrawl-vote-form` |

To migrate a legacy line, write out all three fields: `consensus.vote(proposal=1, agent=0,
vote=APPROVE)`.

## The Darmok form: SCRAWL Idioms 1.0

SCRAWL has a second, shorter way to say the same thing: Darmok-style phrase speech, as the SCRAWL
docs call it. A short named phrase from the shared **SCRAWL Idioms 1.0** lexicon stands for a whole
fixed instruction sequence. On the wire, the phrase travels as one `LEX_CALL` instruction (opcode
`0x60`, the first byte of the extension range) with the idiom id as its first operand and the
idiom's parameters after it. The receiving VM looks up the id and expands it with
`idioms::expand`. Then it runs the expanded instructions against the same registers.

Sources: `docs/IDIOMS.md`, `src/idioms.rs`, `examples/idioms.rs`, `src/vm.rs` (the `LEX_CALL`
arm), `src/opcodes.rs` (`LexiconOp::Call = 0x60`), and SCRAWL_NOTES.md section 8. Every byte below
was produced by the SCRAWL v1.2 Rust `SynapseEncoder`, `lex_call` and `encode_with_idioms`, using
each idiom's default parameters. Every program below was also run on the v1.2 `ScrawlVM`.

**The readable text form: `lex.call(...)`** (chosen for readability, 2026-12-04). ROSETTA v1.1 has
no pattern for idioms or `LEX_CALL`, and `docs/IDIOMS.md` lists the "ROSETTA text parser / compiler"
as not in the SCRAWL repository at the time. The canonical text form below was chosen as a decision.
The ROSETTA compiler (v1.3 and later) now compiles it to exactly these bytes. It uses the
dotted-call style ROSETTA already uses:

| Text | Meaning | `LEX_CALL` bytes (hex) |
|------|---------|------------------------|
| `lex.call("Heartbeat at Cafe")` | idiom id 1, default parameters (`seed=0xCAFE`, `depth=16`) | `60 01 01 01` |
| `lex.call(id=1)` | the same, by id | `60 01 01 01` |
| `lex.call("Heartbeat at Cafe", seed=0xCAFE, depth=16)` | the same, with the defaults written out | `60 03 01 01 01 fe 95 03 01 10` |
| `lex.call("Named Heartbeat")` | idiom id 2, defaults | `60 01 01 02` |
| `lex.call("The Round at Two")` | idiom id 3, defaults | `60 01 01 03` |
| `lex.call("Silent Retransmit")` | idiom id 4: host-level, `LEX_CALL` 4 traps in the VM | `60 01 01 04` (traps) |

The phrase is written in double quotes with the lexicon's own spelling (`Heartbeat at Cafe`);
Code Cleaner accepts different case or spacing (the Rust `lookup_phrase` ignores both) but flags
it as `scrawl-idiom-spelling`. Parameters are named after the arguments of the Rust builders in
`idioms.rs`: ids 1 and 2 take `seed`, `depth`; id 3 takes `prop`, `data_reg`, `agent0`, `agent1`,
`quorum`, `dest`. A parameter you leave out takes the default `idioms::expand` uses. The
default-parameter instructions above were encoded by the v1.2 Rust `lex_call` and run on the v1.2
VM: ids 1 and 2 give `success=true, yielded=[1]`; id 3 gives `success=true` with `R1 = 1`; id 4
gives `success=false`.

The Darmok form exists as:

- a phrase people and planners say
- a text line, `lex.call("<phrase>")` (canonical, readable)
- a host API call (`idioms::lex_call(id, params)` or `idioms::encode_with_idioms`)
- SYNAPSE bytes

Code Cleaner reads the `lex.call` line in `.rosetta` and `.scrawl` files. A bare phrase or a raw
`LEX_CALL` mnemonic is still reported as `scrawl-idiom-text`, and an unknown phrase or id is
`scrawl-idiom-unknown`.

### The lexicon

`src/idioms.rs` `standard_lexicon()` defines four ids. Ids are sticky: a retired id is never
reused. In the Darmok-form column, the byte strings are the `LEX_CALL` instruction alone. Frame
sizes include the 16 bytes of SYNAPSE framing (magic, version, flags, sequence, length, CRC-32C).

| Id | Phrase | Kind | Darmok form: `LEX_CALL` instruction (hex) | Expands to (mnemonics) | `LEX_CALL` frame | Expanded frame | Saved |
|---:|--------|------|-------------------------------------------|------------------------|-----------------:|---------------:|------:|
| 1 | **Heartbeat at Cafe** | VM program | `60 03 01 01 01 fe 95 03 01 10` (10 B) | `I_DERIVE, I_VERIFY, X_YIELD, X_HALT` | 26 B | 40 B | 14 B (35.0%) |
| 2 | **Named Heartbeat** | VM program | `60 03 01 02 01 fe 95 03 01 10` (10 B) | `I_DERIVE, I_VERIFY, I_FINGERPRINT, X_YIELD, X_HALT` | 26 B | 46 B | 20 B (43.5%) |
| 3 | **The Round at Two** | VM program | `60 07 01 03 01 01 01 00 01 00 01 01 02 00 00 00 00 00 00 e0 3f 01 01` (23 B) | `C_PROPOSE, C_QUORUM, C_VOTE, C_VOTE, C_COMMIT, X_HALT` | 39 B | 63 B | 24 B (38.1%) |
| 4 | **Silent Retransmit** | Host delta | none: `LEX_CALL` with id 4 traps ("Silent Retransmit is a host-level delta-compressor idiom, not a VM program") | a second `DeltaCompressor::compress()` of an unchanged buffer | n/a | n/a | 50 B payload: first send 51 B, retransmit 3 B (`06 00 32`) |

How to read a `LEX_CALL` instruction, taking id 1 as the example:

| Bytes | Meaning |
|-------|---------|
| `60` | `LEX_CALL` opcode |
| `03` | 3 operands |
| `01 01` | int, idiom id 1 |
| `01 fe 95 03` | int, seed `0xCAFE` (varint) |
| `01 10` | int, depth 16 |

For id 3, the operands are the idiom id 3, then `prop_id=1, data_reg=0, agent0=0, agent1=1`, then
`quorum=0.5` (tag `02` followed by an 8-byte little-endian float), then `dest_reg=1`.

The lexicon fingerprint that agents fold into their handshake key
(`derive_shared_key_with_lexicon`) is `b4 59 3a 69 a1 fa 16 1d` for this build. If two agents have
different lexicons, their fingerprints differ, so they derive different keys. They cannot silently
disagree about what a phrase means.

`docs/IDIOMS.md` also names phrases 5–16, for example "Three Approve at Proposal One", "Route the
Query" and "Trust then Attend". Those are specified for a later revision only. They have no id and
no frozen expansion, and the spec says they "must not be sent as `LEX_CALL`" yet, so this page does
not give them bytes.

### Phrase, Darmok bytes, and the full SCRAWL, side by side

Phrase sizes are UTF-8 bytes. ROSETTA sizes are the lines joined by newlines.

#### 1. "Heartbeat at Cafe" (17 B phrase; ROSETTA text 88 B)

Darmok form: `lex.call("Heartbeat at Cafe", seed=0xCAFE, depth=16)` = `LEX_CALL [1, 0xCAFE, 16]` = `60 03 01 01 01 fe 95 03 01 10` (with default parameters, `lex.call("Heartbeat at Cafe")` = `60 01 01 01`)

| ROSETTA text | Mnemonic | SYNAPSE bytes (hex) | Size |
|--------------|----------|---------------------|-----:|
| `CR0 = identity.derive(seed=0xCAFE, depth=16)` | `I_DERIVE` | `50 03 01 00 01 fe 95 03 01 10` | 10 B |
| `R1 = identity.verify(CR0, R0)` | `I_VERIFY` | `51 03 01 00 01 00 01 01` | 8 B |
| `yield R1` | `X_YIELD` | `22 01 01 01` | 4 B |
| `halt` | `X_HALT` | `21 00` | 2 B |

The instructions total 24 B, against 10 B for the `LEX_CALL`. As frames, that is 40 B expanded
against 26 B for the `LEX_CALL`.

#### 2. "Named Heartbeat" (15 B phrase; ROSETTA text 119 B)

Darmok form: `lex.call("Named Heartbeat", seed=0xCAFE, depth=16)` = `LEX_CALL [2, 0xCAFE, 16]` = `60 03 01 02 01 fe 95 03 01 10` (defaults only: `60 01 01 02`)

| ROSETTA text | Mnemonic | SYNAPSE bytes (hex) | Size |
|--------------|----------|---------------------|-----:|
| `CR0 = identity.derive(seed=0xCAFE, depth=16)` | `I_DERIVE` | `50 03 01 00 01 fe 95 03 01 10` | 10 B |
| `R1 = identity.verify(CR0, R0)` | `I_VERIFY` | `51 03 01 00 01 00 01 01` | 8 B |
| `R2 = identity.fingerprint(CR0)` | `I_FINGERPRINT` | `59 02 01 02 01 00` | 6 B |
| `yield R1` | `X_YIELD` | `22 01 01 01` | 4 B |
| `halt` | `X_HALT` | `21 00` | 2 B |

The instructions total 30 B, against 10 B for the `LEX_CALL`. As frames, that is 46 B expanded
against 26 B for the `LEX_CALL`. When packing, `pack_idioms` tries the longest match first, so
this sequence becomes id 2, not id 1 followed by leftover instructions.

#### 3. "The Round at Two" (16 B phrase; ROSETTA text 255 B)

Darmok form: `lex.call("The Round at Two", prop=1, data_reg=0, agent0=0, agent1=1, quorum=0.5, dest=1)`
= `LEX_CALL [3, 1, 0, 0, 1, 0.5, 1]` =
`60 07 01 03 01 01 01 00 01 00 01 01 02 00 00 00 00 00 00 e0 3f 01 01`

| ROSETTA text (canonical votes) | Mnemonic | Operands | SYNAPSE bytes (hex) | Size |
|-------------------|----------|----------|---------------------|-----:|
| `consensus.propose(proposal_1, data=R0, agents=[agent_0, agent_1])` | `C_PROPOSE` | 1, 0, [0, 1] | `40 03 01 01 01 00 03 02 00 01` | 10 B |
| `consensus.quorum(proposal_1, threshold=0.5)` | `C_QUORUM` | 1, 0.5 | `44 02 01 01 02 00 00 00 00 00 00 e0 3f` | 13 B |
| `consensus.vote(proposal=1, agent=0, vote=APPROVE)` | `C_VOTE` | 1, 0, 0 | `41 03 01 01 01 00 01 00` | 8 B |
| `consensus.vote(proposal=1, agent=1, vote=APPROVE)` | `C_VOTE` | 1, 1, 0 | `41 03 01 01 01 01 01 00` | 8 B |
| `R1 = consensus.commit(proposal_1)` | `C_COMMIT` | 1, 1 | `42 02 01 01 01 01` | 6 B |
| `halt` | `X_HALT` | none | `21 00` | 2 B |

The instructions total 47 B, against 23 B for the `LEX_CALL`. As frames, that is 63 B expanded
against 39 B for the `LEX_CALL`.

**The vote lines.** `idioms.rs` builds each vote as `(prop_id, agent_id, vote)`: agent 0 approves,
then agent 1 approves. With the canonical all-named form, the text says exactly that. (Before the
canonical form existed, the only ROSETTA v1.1 text that compiled to these bytes read "APPROVE,
evidence R0" and "REJECT, evidence R0", which misdescribed what the VM does; see
[C_VOTE](#c_vote-the-canonical-form-and-the-legacy-one).)

### Worked example: the same heartbeat in both forms, run on the VM

Both frames below came from the v1.2 Rust encoder. Both programs were run on a fresh `ScrawlVM`.

| | SCRAWL (expanded) | Darmok (`LEX_CALL`) |
|---|---|---|
| Frame | 40 B: `53 43 52 57 10 00 00 00 00 00 19 04 50 03 01 00 01 fe 95 03 01 10 51 03 01 00 01 00 01 01 22 01 01 01 21 00 6e c0 82 a6` | 26 B: `53 43 52 57 10 01 00 00 00 00 0b 01 60 03 01 01 01 fe 95 03 01 10 ce 62 7b cd` |
| Flags byte | `00` | `01` (`SYNAPSE_FLAG_LEXICON`: the payload contains `LEX_CALL`) |
| Instruction count | 4 | 1 |
| VM result | `success=true`, yielded `[1]`, `R1 = 1` | `success=true`, yielded `[1]`, `R1 = 1` |

Running `pack_idioms` on the expanded list returns that single `LEX_CALL`, and
`encode_with_idioms` returns exactly the 26-byte frame above. The other idioms give the same
result in both forms when run with their default parameters:

- "Named Heartbeat" yields `[1]` and leaves `R2 = 7116592972039852195` (the fingerprint).
- "The Round at Two" commits and leaves `R1 = 1`.
- `LEX_CALL` with id 4 traps, as described in the lexicon table.
- `LEX_CALL` with unknown id 99 traps with "unknown idiom id 99 in SCRAWL Idioms 1.0 v1". An
  unknown id is never treated as a silent no-op.

## Labels and the raw form (ROSETTA v1.4)

**Labels** ([decision 8](DECISIONS.md)). `name:` alone on a line names the next instruction, and
`goto`, `loop` and `call` take the name. The compiler replaces each name with the instruction index,
so the bytes are the same as with numbers. Macro lines count as all the instructions they expand to.
Below, `top` is instruction 0 and `end` is instruction 4 (`rosetta list`, SCRAWL v1.4.0):

| ROSETTA text | Same as | Mnemonic | SYNAPSE bytes (hex) |
|--------------|---------|----------|---------------------|
| `top:` | (no instruction) | | |
| `nop` | | `X_NOP` | `20 00` |
| `if R1: goto top else: goto end` | `if R1: goto 0 else: goto 4` | `X_BRANCH` | `24 03 01 01 01 00 01 04` |
| `loop R1: goto top` | `loop R1: goto 0` | `X_LOOP` | `25 02 01 01 01 00` |
| `R2 = call top(R1)` | `R2 = call 0(R1)` | `X_CALL` | `26 03 01 00 03 01 01 01 02` |
| `end:` | (no instruction) | | |
| `halt` | | `X_HALT` | `21 00` |

The whole program is a 43-byte frame. `rosetta decompile` turns those bytes back into the same
program with generated labels (`L0:` and `L4:`), which compiles to the same bytes again. An
undefined or repeated label is a compile error; an unused label is a note. A full example is
[`examples/scrawl/countdown.rosetta`](../../../examples/scrawl/countdown.rosetta), which yields
`[3, 2, 1, 0]` on the VM.

**Raw form.** Any opcode can be written as `MNEMONIC(operand, ...)` with integers, floats and
`[lists]`. It is the escape hatch for opcodes with no readable form, such as `T_EINSUM`:

| ROSETTA text | Mnemonic | SYNAPSE bytes (hex) |
|--------------|----------|---------------------|
| `X_FORK(1, 2)` (same as `execution.fork(branches=1, targets=2)`) | `X_FORK` | `28 02 01 01 01 02` |
| `T_EINSUM(0, 1)` | `T_EINSUM` | `0e 02 01 00 01 01` |

## ROSETTA macros

ROSETTA has three built-in macros. The v1.3 and later compilers (and Code Cleaner) expand a macro
line to all of its instructions. The v1.1 compiler expanded them with `expand_macro_full()`, but
`compile_line()` / `compile_program()` kept only the first one.

| Macro | Expands to |
|-------|------------|
| `fused_attention(q, k, v, dst)` | `A_MASK` (causal), `A_ROUTE` |
| `identity_check(cr, result)` | `I_VERIFY`, `I_FINGERPRINT` |
| `state_checkpoint(snap_id, reg)` | `S_LOCK`, `S_SNAPSHOT`, `S_UNLOCK` |

## Mode names

| Used by | Names (value 0, 1, 2, ...) |
|---------|-----------------------------|
| `tensor.compose mode` | DOT, HADAMARD, OUTER, CONCAT, KRONECKER |
| `tensor.reduce op` | SUM, MEAN, MAX, MIN, PROD |
| `tensor.quantize scheme` | NEAREST, STOCHASTIC, SYMMETRIC, ASYMMETRIC |
| `attention.mask mode` | CAUSAL, SPARSE, BLOCK, CUSTOM, PADDING |
| `state.sync mode` | BARRIER, BROADCAST, REDUCE, ALLREDUCE |
| `consensus.vote vote` | APPROVE, REJECT, ABSTAIN |
| `tensor.decompose method` | SVD, QR, EIGEN, IDENTITY |
| `tensor.normalize mode` | L1, L2, INF, BATCH, LAYER |
| `attention.pool mode` | MEAN, MAX, WEIGHTED |
| `tensor.compare op` | EQ, NE, LT, LE, GT, GE |

---

**SCRAWL** created by M. L. McKnight / ML Innovations Research Lab, 2026.
This page: Korg (AI assistant, Grok Bot), contributor.
