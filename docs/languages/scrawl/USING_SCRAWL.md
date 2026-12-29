# Using SCRAWL with Code Cleaner

**ML Innovations - M. L. McKnight**  
SCRAWL created by M. L. McKnight / ML Innovations Research Lab. Contributor: Korg (AI assistant, Grok Bot).

This guide takes you from nothing to a SCRAWL program that you have checked, compiled to SYNAPSE
bytes and run on the SCRAWL VM. SCRAWL is ML Innovations Research Lab's instruction set for
agent-to-agent messages: agents send compact binary programs and execute them instead of parsing
text. You write it in its readable form, ROSETTA (`.scrawl` or `.rosetta` files). For the
background, see [../scrawl.md](../scrawl.md).

| You want to | Command | Needs |
|-------------|---------|-------|
| Find problems in SCRAWL code | `code-cleaner analyze FILE` | Code Cleaner |
| Check that a file compiles | `code-cleaner scrawl check FILE` | Code Cleaner |
| Compile to SYNAPSE bytes | `code-cleaner scrawl compile FILE [-o OUT]` | Code Cleaner |
| Run on the SCRAWL VM | `code-cleaner scrawl run FILE` | Code Cleaner + `rosetta` |
| See which compiler is in use | `code-cleaner scrawl toolchain` | Code Cleaner |

## 1. Install

**Code Cleaner** (Python 3.10 or newer; no other dependencies):

```bash
pip install "git+https://github.com/ZodiacDog/Code-Cleaner@v1.4.0"
```

That is enough to analyze, check and compile SCRAWL: Code Cleaner has its own copy of the ROSETTA
v1.4 compiler, written in Python, which produces the same bytes as the SCRAWL repository's compiler.

**The SCRAWL `rosetta` tool** (optional; needed to *run* programs). It is the SCRAWL repository's
own compiler and VM. With it installed, `code-cleaner analyze` also double-checks every SCRAWL file
with it. Pick one:

- **Prebuilt binary.** Download the file for your system from the
  [SCRAWL v1.4.0 release](https://github.com/ZodiacDog/SCRAWL-v1.1/releases/tag/v1.4.0):

  | System | File |
  |--------|------|
  | Linux x86_64 | `rosetta-v1.4.0-x86_64-unknown-linux-gnu.tar.gz` |
  | macOS, Apple silicon | `rosetta-v1.4.0-aarch64-apple-darwin.tar.gz` |
  | macOS, Intel | `rosetta-v1.4.0-x86_64-apple-darwin.tar.gz` |
  | Windows x86_64 | `rosetta-v1.4.0-x86_64-pc-windows-msvc.zip` |

  Check it against `SHA256SUMS` from the same page, unpack it, and put the `rosetta` (or
  `rosetta.exe`) file on your `PATH`:

  ```bash
  sha256sum -c SHA256SUMS --ignore-missing        # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
  tar xzf rosetta-v1.4.0-x86_64-unknown-linux-gnu.tar.gz
  sudo cp rosetta-v1.4.0-x86_64-unknown-linux-gnu/rosetta /usr/local/bin/
  ```

  If macOS refuses to open a binary downloaded with a browser, remove the quarantine flag:
  `xattr -d com.apple.quarantine rosetta`. On Windows, unzip it and add the folder to `PATH`.

- **From source** with Rust's `cargo`:

  ```bash
  cargo install --locked --git https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta
  ```

Code Cleaner finds `rosetta` on `PATH` only. To use a copy somewhere else for one command, put its
folder first: `PATH=/path/to/folder:$PATH code-cleaner scrawl run hello.scrawl`.

Check the setup:

```console
$ rosetta --version
rosetta 1.4.0 (ROSETTA 1.4)
$ code-cleaner scrawl toolchain
built-in: ROSETTA 1.4 compiler (pure Python port of SCRAWL 1.4.0 src/rosetta.rs): check and compile
rosetta:  rosetta 1.4.0 at /usr/local/bin/rosetta
```

## 2. Your first program

Save this as `hello.scrawl` (it is also [`examples/scrawl/hello.scrawl`](../../../examples/scrawl/hello.scrawl)):

```text
# hello.scrawl: a first SCRAWL program.
CR0 = identity.derive(seed=0xCAFE, depth=16)   # ML Identity baseline in context register CR0
R1 = identity.verify(CR0, R0)                  # R1 = 1 when the baseline checks out

if R1: goto trusted else: goto untrusted       # labels name instructions; no counting by hand

untrusted:
trap(1)                                        # stop with error code 1

trusted:
yield R1                                       # send the result back to the caller
halt
```

How to read it:

- One statement per line. `#` starts a comment.
- `R0`-`R255` hold integers, `TR0`-`TR63` tensors, `CR0`-`CR15` byte strings such as identity
  baselines.
- `identity.derive` builds a shared ML Identity baseline; `identity.verify` checks it and writes
  1 or 0.
- `name:` on its own line is a **label**. `goto`, `loop` and `call` jump to it.
- `yield` hands a value back; `halt` ends the program.

## 3. Analyze it

```console
$ code-cleaner analyze hello.scrawl
hello.scrawl [scrawl] quality 100.0/100, security A (100), 0 issue(s)
```

Now a program with mistakes, `oops.scrawl`:

```text
# broken
CR0 = identity.derive(seed=0xCAFE, depth=16)
R1 = identity.verify(CR0, R0)
if R1: goto trusted
consensus.vote(proposal_1, vote=APPROVE, evidence=R2)
yield R1
halt
```

```console
$ code-cleaner analyze oops.scrawl
oops.scrawl [scrawl] quality 69.3/100, security A (100), 3 issue(s)
      4  HIGH     scrawl-label-undefined             Does not compile: undefined label 'trusted'
      5  HIGH     scrawl-vote-operand-order          Legacy ROSETTA v1.1 vote form: it compiles to (proposal, vote, evidence), but the VM reads (proposal, agent, vote)
      5  LOW      scrawl-unknown-proposal            C_VOTE refers to a proposal that is not proposed earlier in this program
```

Add `--style-rules` for style advice (for example, a sequence that could be one Darmok idiom),
`--format json` or `--format sarif` for tools, and `--fail-on high` to make CI fail on HIGH
findings. Every rule is listed in [rules.md](../../rules.md) (search for `scrawl-`).

If `rosetta` is not installed, the analysis is exactly the same and the command prints one note
saying the real compiler was not used. In JSON, the `scrawl_compiler` metric says `checked with
rosetta 1.4.0` or `skipped: ...`. `--no-scrawl-compiler` turns the double-check off.

## 4. Compile it

```console
$ code-cleaner scrawl check hello.scrawl
hello.scrawl: ok, 6 instructions, 52 byte frame
hello.scrawl: ok with rosetta 1.4.0
$ code-cleaner scrawl compile hello.scrawl
53 43 52 57 10 00 00 00 00 00 25 06 50 03 01 00 01 fe 95 03 01 10 51 03 01 00 01 00 01 01 24 03 01 01 01 04 01 03 2a 01 01 01 22 01 01 01 21 00 99 4a 23 da
$ code-cleaner scrawl compile hello.scrawl -o hello.synapse
6 instructions, 52 byte frame -> hello.synapse
```

That is a SYNAPSE frame: `SCRW` magic, version, flags, sequence id, payload length, six
instructions, and a CRC-32C. It is what one agent sends another. `scrawl check` exits 1 if a file
does not compile, so it works as a CI step; it checks with `rosetta` too when it is installed.

`rosetta list hello.scrawl` shows each line next to its mnemonic and bytes, and `rosetta decompile`
turns bytes back into text, with generated labels:

```console
$ rosetta decompile hello.synapse
CR0 = identity.derive(seed=0xCAFE, depth=16)
R1 = identity.verify(CR0, R0)
if R1: goto L4 else: goto L3
L3:
trap(1)
L4:
yield R1
halt
```

## 5. Run it

```console
$ code-cleaner scrawl run hello.scrawl
success: true
halted: true
instructions executed: 5
yielded: [1]
```

This runs the program on the SCRAWL VM through `rosetta run`. The exit code is 0 when the program
succeeds and 1 when it traps. Without `rosetta`, `scrawl run` exits 2 and says how to install it.
The VM executes 39 of the 84 opcodes (plus `LEX_CALL`); the rest trap with a clear message, and
`code-cleaner analyze` warns about them (`scrawl-vm-trap`).

For a loop, see [`examples/scrawl/countdown.rosetta`](../../../examples/scrawl/countdown.rosetta)
(yields `[3, 2, 1, 0]`).

## 6. The Rosetta Stone

[ROSETTA_STONE.md](ROSETTA_STONE.md) lines up every one of the 84 opcodes three ways: ROSETTA text,
mnemonic and SYNAPSE bytes, starting with a byte-by-byte walk through one program. Use it to look up
how to write an instruction, what an opcode byte means, or whether the VM runs it. Its
[labels and raw form](ROSETTA_STONE.md#labels-and-the-raw-form-rosetta-v14) section covers
`MNEMONIC(operands)`, the escape hatch for any opcode without a readable form (for example
`T_EINSUM(0, 1)`).

## 7. Darmok idioms

SCRAWL's second form is the **Darmok form**: a short phrase from the shared SCRAWL Idioms 1.0
lexicon stands for a whole instruction sequence and travels as one `LEX_CALL` instruction. This
one line ([`examples/scrawl/darmok.scrawl`](../../../examples/scrawl/darmok.scrawl)):

```text
lex.call("Heartbeat at Cafe")
```

does the same as the four lines `identity.derive`, `identity.verify`, `yield R1`, `halt`:

```console
$ code-cleaner scrawl run darmok.scrawl
success: true
halted: true
instructions executed: 5
yielded: [1]
```

It compiles to a 20-byte frame instead of 40. The phrases are:

| Phrase | id | Stands for |
|--------|----|------------|
| `lex.call("Heartbeat at Cafe")` | 1 | derive a baseline, verify it, yield the result, halt |
| `lex.call("Named Heartbeat")` | 2 | the same, plus a fingerprint |
| `lex.call("The Round at Two")` | 3 | a two-agent propose, quorum, vote, vote, commit round |

`lex.call(id=1)` is the same as the phrase, and parameters can be named, for example
`lex.call("Named Heartbeat", seed=0xBEEF, depth=8)`. "Silent Retransmit" (id 4) is host-level and
cannot be sent as `LEX_CALL`; Code Cleaner reports it. Run `code-cleaner analyze --style-rules` and
it tells you when a sequence you wrote matches an idiom (`scrawl-idiom-available`). The Rosetta
Stone's [Darmok section](ROSETTA_STONE.md#the-darmok-form-scrawl-idioms-10) has the bytes for each.

## More

- [../scrawl.md](../scrawl.md): what SCRAWL is for, the instruction set, registers, the wire
  format, and everything the analyzer checks.
- [DECISIONS.md](DECISIONS.md): why the text forms (named votes, `lex.call`, labels) look the way
  they do.
- The SCRAWL repository: [ZodiacDog/SCRAWL-v1.1](https://github.com/ZodiacDog/SCRAWL-v1.1), and its
  compiler reference, [docs/ROSETTA.md](https://github.com/ZodiacDog/SCRAWL-v1.1/blob/main/docs/ROSETTA.md).

---

**SCRAWL** created by M. L. McKnight / ML Innovations Research Lab, 2026.
This guide: Korg (AI assistant, Grok Bot), contributor.
