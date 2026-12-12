"""
Code Cleaner v2.0 - SCRAWL v1.4.0 rule-graph and policy-flow verifier
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

A SCRAWL policy program is a rule graph: 'if R: goto T else: goto E' rules route the inputs a host
sets (as compare-and-swap lines, the CadenceGate convention) to verdicts that are yielded.
This module

  1. parses the ROSETTA v1.4 control subset (labels, if/else, loop, call/return, yield, halt,
     trap, abort, nop, compare_and_swap, load, store) and resolves labels exactly as rosetta does
     (one instruction per line; macros such as lex.call / state_checkpoint mark the program as
     not exactly modelled);
  2. finds the policy inputs (prologue CAS lines 'Rd = state.compare_and_swap(Rk, expected=0,
     new=1)' for registers that a rule tests, plus '# @policy inputs=...');
  3. executes the program on a model of the SCRAWL v1.4 VM for EVERY input combination
     (registers u64, CAS/branch/loop/call semantics copied from the reference VM) and records
     coverage, branch directions, CAS conflicts, yields, traps and state repetition;
  4. reports unreachable rules, shadowed branches, conflicting verdicts, non-termination, paths
     without a verdict and traps; with a '# @policy allow=.. deny=.. auth=.. output=..' comment
     it also proves fail-closed defaults and finds privilege-escalation paths.

Every finding carries its witness input combination; code_cleaner.verify.scrawl_runner renders that
combination and replays it on the real 'rosetta' 1.4.0 VM to turn the finding into a Proven Bug.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from .findings import Finding, FunctionInfo

KEYWORDS = {"if", "else", "goto", "loop", "call", "return", "yield", "halt", "nop", "abort", "trap"}
NUM = r"(-?(?:0[xX][0-9a-fA-F]+|\d+))"
RE_LABEL = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:$")
RE_CAS = re.compile(r"^R?(\d+)\s*=\s*state\.compare_and_swap\(\s*R?(\d+)\s*,\s*expected\s*=\s*" + NUM
                    + r"\s*,\s*new\s*=\s*" + NUM + r"\s*\)$")
RE_CAS_LEGACY = re.compile(r"^R?(\d+)\s*=\s*state\.compare_and_swap\(\s*R?(\d+)\s*,\s*R?(\d+)\s*\)$")
RE_IF = re.compile(r"^if\s+R?(\d+)\s*:\s*goto\s+([A-Za-z_0-9]+)(?:\s+else\s*:\s*goto\s+([A-Za-z_0-9]+))?$")
RE_LOOP = re.compile(r"^loop\s+R?(\d+)\s*:\s*goto\s+([A-Za-z_0-9]+)$")
RE_CALL = re.compile(r"^(?:R?(\d+)\s*=\s*)?call\s+([A-Za-z_0-9]+)(?:\s*\(([^)]*)\))?$")
RE_RETURN = re.compile(r"^return(?:\s+R?(\d+))?$")
RE_YIELD = re.compile(r"^yield\s+R?(\d+)$")
RE_TRAP = re.compile(r"^trap(?:\s*\(\s*" + NUM + r"\s*\))?$")
RE_ABORT = re.compile(r"^abort(?:\s*\(.*\))?$")
RE_LOAD = re.compile(r"^R?(\d+)\s*=\s*state\.load\(\s*addr\s*=\s*(\d+)\s*\)$")
RE_STORE = re.compile(r"^state\.store\(\s*addr\s*=\s*(\d+)\s*,\s*R?(\d+)\s*\)$")
RE_WRITES_R = re.compile(r"^R\d+\s*=")
RE_POLICY = re.compile(r"#\s*@policy\b(.*)$")
MACROS = ("lex.call", "state_checkpoint", "fused_attention", "identity_check")
MAX_RUNS = 1024
MAX_STEPS = 200000
U64 = (1 << 64) - 1


def _int(s: str) -> int:
    v = int(s, 16) if s.lower().lstrip("-").startswith("0x") else int(s)
    if s.startswith("-") and s.lower().startswith("-0x"):
        v = -int(s[1:], 16)
    return v


def strip_comment(line: str) -> str:
    out = []
    in_str = False
    for c in line:
        if c == '"':
            in_str = not in_str
        if c == "#" and not in_str:
            break
        out.append(c)
    return "".join(out).strip()


class Instr:
    __slots__ = ("op", "args", "line", "text")

    def __init__(self, op: str, args: tuple, line: int, text: str):
        self.op = op          # cas cas_legacy if loop call return yield halt nop trap abort load store opaque
        self.args = args
        self.line = line
        self.text = text


class Program:
    def __init__(self, source: str):
        self.source = source
        self.instrs: List[Instr] = []
        self.labels: Dict[str, int] = {}
        self.exact = True
        self.numeric_targets = False
        self.policy: Dict[str, Any] = {}
        self.errors: List[Tuple[int, str]] = []
        self._parse()

    def _parse(self):
        pending = []
        for n, raw in enumerate(self.source.split("\n"), 1):
            m = RE_POLICY.search(raw)
            if m:
                for part in m.group(1).split():
                    if "=" in part:
                        k, v = part.split("=", 1)
                        self.policy[k.strip()] = [x.strip() for x in v.split(",") if x.strip()]
            text = strip_comment(raw)
            if not text:
                continue
            lm = RE_LABEL.match(text)
            if lm and lm.group(1) not in KEYWORDS:
                self.labels[lm.group(1)] = len(self.instrs)
                continue
            self.instrs.append(self._instr(text, n))
        for ins in self.instrs:
            if ins.op in ("if", "loop", "call"):
                resolved = []
                for t in ins.args[1:]:
                    if t is None:
                        resolved.append(None)
                    elif t in self.labels:
                        resolved.append(self.labels[t])
                    elif re.fullmatch(r"\d+", t):
                        resolved.append(int(t))
                        self.numeric_targets = True
                    else:
                        self.errors.append((ins.line, "undefined label '" + t + "'"))
                        resolved.append(None)
                ins.args = (ins.args[0],) + tuple(resolved)

    def _instr(self, text: str, line: int) -> Instr:
        ins = self._instr_raw(text, line)
        regs = []
        if ins.op == "cas":
            regs = [ins.args[0], ins.args[1]]
        elif ins.op in ("if", "loop", "yield", "load"):
            regs = [ins.args[0]]
        elif ins.op == "return" and ins.args[0] is not None:
            regs = [ins.args[0]]
        elif ins.op == "store":
            regs = [ins.args[1]]
        if any(r > 255 for r in regs):
            self.exact = False      # the VM has R0..R255; rosetta rejects the program
            return Instr("opaque", (), line, text)
        return ins

    def _instr_raw(self, text: str, line: int) -> Instr:
        m = RE_CAS.match(text)
        if m:
            return Instr("cas", (int(m.group(1)), int(m.group(2)), _int(m.group(3)), _int(m.group(4))), line, text)
        if RE_CAS_LEGACY.match(text):
            return Instr("trap", ("S_CAS requires (reg, expected, new, result_reg)",), line, text)
        m = RE_IF.match(text)
        if m:
            return Instr("if", (int(m.group(1)), m.group(2), m.group(3)), line, text)
        m = RE_LOOP.match(text)
        if m:
            return Instr("loop", (int(m.group(1)), m.group(2)), line, text)
        m = RE_CALL.match(text)
        if m:
            return Instr("call", (None, m.group(2)), line, text)
        m = RE_RETURN.match(text)
        if m:
            return Instr("return", (int(m.group(1)) if m.group(1) else None,), line, text)
        m = RE_YIELD.match(text)
        if m:
            return Instr("yield", (int(m.group(1)),), line, text)
        if text == "halt":
            return Instr("halt", (), line, text)
        if text == "nop":
            return Instr("nop", (), line, text)
        m = RE_TRAP.match(text)
        if m:
            return Instr("trap", ("X_TRAP code=" + str(_int(m.group(1))) if m.group(1) else "X_TRAP",), line, text)
        if RE_ABORT.match(text):
            return Instr("trap", ("X_ABORT",), line, text)
        m = RE_LOAD.match(text)
        if m:
            return Instr("load", (int(m.group(1)), int(m.group(2))), line, text)
        m = RE_STORE.match(text)
        if m:
            return Instr("store", (int(m.group(1)), int(m.group(2))), line, text)
        if text.startswith(MACROS) or RE_WRITES_R.match(text) or text.startswith("consensus.reject"):
            self.exact = False
        return Instr("opaque", (), line, text)

    # ------------------------------------------------------------------ inputs
    def tested_registers(self) -> List[int]:
        return sorted({i.args[0] for i in self.instrs if i.op == "if"})

    def prologue_len(self) -> int:
        n = 0
        for ins in self.instrs:
            if ins.op != "cas":
                break
            n += 1
        return n

    def domains(self) -> Dict[int, List[int]]:
        out: Dict[int, List[int]] = {}
        for key, vals in self.policy.items():
            m = re.fullmatch(r"values\.R?(\d+)", key)
            if m:
                dom = []
                for v in vals:
                    if re.fullmatch(r"\d+", v) and int(v) not in dom:
                        dom.append(int(v))
                if dom:
                    out[int(m.group(1))] = dom
        return out

    def inputs(self) -> List[Tuple[int, Optional[int], Optional[List[int]]]]:
        """[(register, prologue instruction index or None, value domain or None for boolean)]."""
        tested = set(self.tested_registers())
        doms = self.domains()
        pro = self.prologue_len()
        written_later = set()
        for ins in self.instrs[pro:]:
            if ins.op == "cas":
                written_later.add(ins.args[1])
                written_later.add(ins.args[0])
            elif ins.op in ("load", "store"):
                written_later.add(ins.args[0])
        out: List[Tuple[int, Optional[int], Optional[List[int]]]] = []
        seen = set()
        for idx in range(pro):
            d, r, e, nv = self.instrs[idx].args
            if r in seen:
                continue
            if r in doms and e == 0:
                out.append((r, idx, doms[r]))
                seen.add(r)
            elif e == 0 and nv == 1 and r in tested and r not in written_later:
                out.append((r, idx, None))
                seen.add(r)
        for name in self.policy.get("inputs", []):
            m = re.fullmatch(r"R?(\d+)", name)
            if m and int(m.group(1)) not in seen and not self.numeric_targets:
                reg = int(m.group(1))
                out.append((reg, None, doms.get(reg)))
                seen.add(reg)
        kept, total = [], 1
        for inp in out:
            size = len(inp[2]) if inp[2] else 2
            if total * size > MAX_RUNS:
                break
            kept.append(inp)
            total *= size
        return kept

    def assignments(self) -> List[List[int]]:
        """Every input combination (values), first input varying fastest."""
        inputs = self.inputs()
        doms = [inp[2] if inp[2] else [0, 1] for inp in inputs]
        total = 1
        for dom in doms:
            total *= len(dom)
        result = []
        for i in range(total):
            vals = []
            rem = i
            for dom in doms:
                vals.append(dom[rem % len(dom)])
                rem //= len(dom)
            result.append(vals)
        return result

    def flag_register(self) -> int:
        for ins in self.instrs[:self.prologue_len()]:
            return ins.args[0]
        used = set()
        for ins in self.instrs:
            for a in ins.args:
                if isinstance(a, int):
                    used.add(a)
        for r in range(255, 0, -1):
            if r not in used:
                return r
        return 255

    @staticmethod
    def _input_line(flag: int, reg: int, value: int, domain) -> Tuple[str, tuple]:
        if domain:
            return ("R%d = state.compare_and_swap(R%d, expected=0, new=%d)" % (flag, reg, value), (flag, reg, 0, value))
        if value:
            return ("R%d = state.compare_and_swap(R%d, expected=0, new=1)" % (flag, reg), (flag, reg, 0, 1))
        return ("R%d = state.compare_and_swap(R%d, expected=1, new=0)" % (flag, reg), (flag, reg, 1, 0))

    def render(self, assignment: List[int]) -> Tuple[str, List[Instr]]:
        """ROSETTA text + instruction list with the input lines set to 'assignment'."""
        inputs = self.inputs()
        flag = self.flag_register()
        by_idx = {idx: (r, v, dom) for (r, idx, dom), v in zip(inputs, assignment) if idx is not None}
        extra = [(r, v, dom) for (r, idx, dom), v in zip(inputs, assignment) if idx is None]
        lines: List[str] = []
        instrs: List[Instr] = []
        for r, v, dom in extra:
            txt, args = self._input_line(flag, r, v, dom)
            lines.append(txt)
            instrs.append(Instr("cas", args, 0, txt))
        shift = len(extra)
        label_at: Dict[int, List[str]] = {}
        for name, idx in self.labels.items():
            label_at.setdefault(idx, []).append(name)
        for idx, ins in enumerate(self.instrs):
            for name in sorted(label_at.get(idx, [])):
                lines.append(name + ":")
            if idx in by_idx:
                r, v, dom = by_idx[idx]
                txt, args = self._input_line(ins.args[0], r, v, dom)
                lines.append(txt)
                instrs.append(Instr("cas", args, ins.line, txt))
            else:
                lines.append(ins.text)
                if ins.op in ("if", "loop", "call") and shift:
                    args = (ins.args[0],) + tuple(None if t is None else t + shift for t in ins.args[1:])
                    instrs.append(Instr(ins.op, args, ins.line, ins.text))
                else:
                    instrs.append(ins)
        for name in sorted(label_at.get(len(self.instrs), [])):
            lines.append(name + ":")
        return "\n".join(lines) + "\n", instrs


class RunResult:
    __slots__ = ("yields", "outcome", "message", "executed", "branches", "conflicts", "last_line", "steps")

    def __init__(self):
        self.yields: List[Tuple[int, int, int]] = []   # (register, value, line)
        self.outcome = "end"                           # end halt trap nonterm
        self.message = ""
        self.executed: set = set()
        self.branches: Dict[int, set] = {}
        self.conflicts: List[Tuple[int, int, int, int, int]] = []   # idx, reg, held, new, set_line
        self.last_line = 0
        self.steps = 0

    def yielded_values(self) -> List[int]:
        return [v for _, v, _ in self.yields]


def run_model(instrs: List[Instr], offset: int = 0) -> RunResult:
    """Execute on a model of the SCRAWL v1.4 VM. 'offset' = number of inserted instructions at the top."""
    regs = [0] * 256
    writer: Dict[int, int] = {}
    stack: List[int] = []
    pc = 0
    res = RunResult()
    seen_states = set()
    n = len(instrs)
    while pc < n:
        ins = instrs[pc]
        state = hash((pc, tuple(regs), tuple(stack)))   # 64-bit digest keeps memory bounded
        if state in seen_states or res.steps >= MAX_STEPS:
            res.outcome = "nonterm"
            res.last_line = ins.line
            return res
        seen_states.add(state)
        res.steps += 1
        res.executed.add(pc - offset)
        res.last_line = ins.line
        op, a = ins.op, ins.args
        nxt = pc + 1
        if op == "cas":
            d, r, e, nv = a
            if regs[r] == (e & U64):
                regs[r] = nv & U64
                regs[d] = 1
                writer[r] = ins.line
            else:
                if r in writer and pc - offset >= 0 and regs[r] != (nv & U64):
                    res.conflicts.append((pc - offset, r, regs[r], nv & U64, writer[r]))
                regs[d] = 0
            writer.setdefault(d, ins.line)
        elif op == "if":
            r, t, e = a
            taken = regs[r] != 0
            res.branches.setdefault(pc - offset, set()).add(taken)
            if taken:
                nxt = t
            elif e is not None:
                nxt = e
        elif op == "loop":
            r, t = a
            if regs[r] > 0:
                regs[r] -= 1
                if regs[r] > 0:
                    nxt = t
        elif op == "call":
            stack.append(pc + 1)
            nxt = a[1]
        elif op == "return":
            if a[0] is not None:
                res.yields.append((a[0], regs[a[0]], ins.line))
            if stack:
                nxt = stack.pop()
            else:
                res.outcome = "halt"
                return res
        elif op == "yield":
            res.yields.append((a[0], regs[a[0]], ins.line))
        elif op == "halt":
            res.outcome = "halt"
            return res
        elif op == "trap":
            res.outcome = "trap"
            res.message = a[0]
            return res
        elif op == "load":
            regs[a[0]] = regs[a[1]]
        elif op == "store":
            regs[a[0]] = regs[a[1]]
        if nxt is None:
            res.outcome = "trap"
            res.message = "jump to an undefined target"
            return res
        pc = nxt
    res.outcome = "end"
    return res


def _assign_text(inputs, values) -> str:
    return " ".join("R%d=%d" % (inp[0], v) for inp, v in zip(inputs, values)) or "(no inputs)"


def _regs(names) -> List[int]:
    out = []
    for nm in names or []:
        m = re.fullmatch(r"R?(\d+)", nm)
        if m:
            out.append(int(m.group(1)))
    return out


def _ints(names) -> List[int]:
    out = []
    for nm in names or []:
        if re.fullmatch(r"-?\d+", nm):
            out.append(int(nm))
    return out


def all_runs(prog: Program) -> List[Tuple[List[int], RunResult]]:
    inputs = prog.inputs()
    extra = len([1 for inp in inputs if inp[1] is None])
    runs = []
    for vals in prog.assignments():
        _, instrs = prog.render(vals)
        runs.append((vals, run_model(instrs, offset=extra)))
    return runs


def analyze_scrawl(code: str, file: str) -> Tuple[List[Finding], List[FunctionInfo], Dict[str, Any]]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    prog = Program(code)
    n_lines = len(code.split("\n"))
    cx = 1 + sum(1 for i in prog.instrs if i.op in ("if", "loop"))
    inputs = prog.inputs()
    info = FunctionInfo(file=file, name="<program>", line=1, end_line=max(1, n_lines), complexity=cx,
                        exposed=bool(inputs), sink_calls=sum(1 for i in prog.instrs if i.op in ("yield", "return")),
                        unsafe_blocks=0, calls=[], types=[])
    metrics: Dict[str, Any] = {"instructions": len(prog.instrs), "inputs": len(inputs), "exact": prog.exact}
    findings: List[Finding] = []
    if prog.errors or not prog.instrs:
        metrics["exact"] = False
        return findings, [info], metrics
    if not prog.exact:
        return findings, [info], metrics
    runs = all_runs(prog)
    metrics["runs"] = len(runs)
    pro = prog.prologue_len()
    input_idx = {inp[1] for inp in inputs if inp[1] is not None}
    executed = set()
    for _, r in runs:
        executed |= r.executed
    total = len(runs)
    combos = "input combination" if total == 1 else "input combinations"

    def add(rule, line, msg, witness=None):
        f = Finding(rule, file, line, "<program>", msg, evidence="model")
        f.trace = [{"line": line, "note": "witness: " + witness}] if witness else []
        findings.append(f)

    # unreachable rules (contiguous ranges, prologue input lines excluded)
    dead = [k for k in range(len(prog.instrs)) if k not in executed and k not in input_idx]
    k = 0
    while k < len(dead):
        j = k
        while j + 1 < len(dead) and dead[j + 1] == dead[j] + 1:
            j += 1
        a, b = prog.instrs[dead[k]].line, prog.instrs[dead[j]].line
        if dead[k] > 0 and prog.instrs[dead[k] - 1].op == "trap" and (dead[k] - 1) in executed:
            k = j + 1   # dead only because the preceding trap stops the VM; SC-TRAP-PATH reports it
            continue
        where = "Rule on line %d is" % a if a == b else "Rules on lines %d-%d are" % (a, b)
        add("SC-UNREACHABLE", a, where + " never executed for any of the %d %s (dead code / shadowed rule)"
            % (total, combos))
        k = j + 1
    # shadowed branches
    if inputs:
        for idx, ins in enumerate(prog.instrs):
            if ins.op != "if":
                continue
            dirs = set()
            for _, r in runs:
                dirs |= r.branches.get(idx, set())
            if len(dirs) == 1:
                way = "taken" if True in dirs else "not taken"
                add("SC-SHADOWED-BRANCH", ins.line, "Branch on R%d always goes the same way (%s) across all %d %s"
                    " - the rule is decided by an earlier one" % (ins.args[0], way, total, combos))
    out_reg = _regs(prog.policy.get("output"))
    allow = set(_ints(prog.policy.get("allow")))
    deny = set(_ints(prog.policy.get("deny")))
    auth = _regs(prog.policy.get("auth"))
    any_yield = any(r.yields for _, r in runs)
    reported = set()
    for bits, r in runs:
        w = _assign_text(inputs, bits)
        for idx, reg, held, nv, set_line in r.conflicts:
            ins = prog.instrs[idx]
            key = ("conflict", idx)
            if key not in reported:
                reported.add(key)
                add("SC-CONFLICT-VERDICT", ins.line, "R%d already holds %d (set on line %d), so 'new=%d' on line %d is"
                    " silently discarded - two rules write conflicting values" % (reg, held, set_line, nv, ins.line), w)
        if out_reg:
            vals = sorted({v for rg, v, _ in r.yields if rg == out_reg[0]})
            if len(vals) > 1 and ("multi", out_reg[0]) not in reported:
                reported.add(("multi", out_reg[0]))
                line = [ln for rg, v, ln in r.yields if rg == out_reg[0]][1]
                add("SC-CONFLICT-VERDICT", line, "One input combination yields %d different verdicts on R%d: %s"
                    % (len(vals), out_reg[0], ", ".join(str(v) for v in vals)), w)
        if r.outcome == "nonterm" and "nonterm" not in reported:
            reported.add("nonterm")
            add("SC-NONTERMINATION", r.last_line, "Input combination %s never terminates (the VM state repeats at line"
                " %d)" % (w, r.last_line), w)
        if r.outcome == "trap" and ("trap", r.last_line) not in reported:
            reported.add(("trap", r.last_line))
            add("SC-TRAP-PATH", r.last_line, "Input combination %s traps at line %d (%s)" % (w, r.last_line, r.message), w)
        if any_yield and not r.yields and r.outcome in ("halt", "end") and ("noverdict", r.last_line) not in reported:
            reported.add(("noverdict", r.last_line))
            add("SC-NO-VERDICT", r.last_line, "Input combination %s ends at line %d without yielding a verdict"
                " (not fail-closed)" % (w, r.last_line), w)

    def verdict(r: RunResult) -> Optional[Tuple[int, int]]:
        for rg, v, ln in r.yields:
            if not out_reg or rg == out_reg[0]:
                return v, ln
        return None

    if allow or deny:
        bits0, r0 = runs[0]
        v0 = verdict(r0)
        if v0 is not None and (v0[0] in allow or (deny and v0[0] not in deny)):
            add("SC-FAIL-OPEN-DEFAULT", v0[1], "With every input false the program yields %d, which is not a deny"
                " verdict (the default must fail closed)" % v0[0], _assign_text(inputs, bits0))
    if auth and allow:
        auth_set = set(auth)
        for bits, r in runs:
            if any(v for inp, v in zip(inputs, bits) if inp[0] in auth_set):
                continue
            v = verdict(r)
            if v is not None and v[0] in allow:
                add("SC-PRIV-ESC", v[1], "Allow verdict %d is reachable with every auth input (%s) false: %s"
                    % (v[0], ", ".join("R%d" % a for a in auth), _assign_text(inputs, bits)), _assign_text(inputs, bits))
                break
    return findings, [info], metrics
