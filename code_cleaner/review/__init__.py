"""
Code Cleaner v2.0 - opt-in, Prove-or-Drop AI deep review
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Strictly opt-in ('code-cleaner hunt --ai-review'). Without that flag no network call is ever made and
every scan stays deterministic, offline and free.

* Any OpenAI-compatible endpoint: a local server (Ollama, llama.cpp, vLLM, LM Studio) via
  --ai-base-url / CODE_CLEANER_AI_BASE_URL, or a hosted API with CODE_CLEANER_AI_API_KEY.
* The model sees ONLY the top-K triage slices (code_cleaner.triage), never the whole repository.
* Prove-or-Drop: every proposed bug must carry a minimal reproducer. code_cleaner.verify executes it
  (Python: pytest/script in an isolated subprocess; Rust: cargo test on a copy of the crate;
  SCRAWL: the claimed input combination replayed on the rosetta VM). Only confirmed reproducers
  become Proven Bugs; everything else is dropped and listed with the reason.
"""

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from ..dataflow.findings import Finding
from ..verify import gate, python_runner, rust_runner, scrawl_runner

DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"
DEFAULT_MODEL = "qwen2.5-coder:7b"

SYSTEM_PROMPT = """You are the deep-review stage of Code Cleaner v2.0, a bug hunter.
You receive compact code slices that a deterministic analyzer ranked as the riskiest.
Report ONLY real bugs you can PROVE with a minimal reproducer. Unproven claims are discarded.
Answer with a JSON array (no prose). Each element:
{"file": "<path as given>", "line": <int>, "title": "<one line>", "explanation": "<why it is a bug>",
 "reproducer": {"language": "python" | "rust" | "scrawl", "code": "<reproducer>"}}
Reproducer rules - a reproducer must PASS only when the bug is present:
- python: a pytest test (def test_...) or a script that prints CODE_CLEANER_BUG_CONFIRMED; it is run with
  the project directory on PYTHONPATH and must import and call the function named in the slice.
- rust: an integration test file (tests/*.rs) for the crate, e.g. #[test] #[should_panic] calling the function.
- scrawl: "code" is the input combination, e.g. "R1=0 R2=1", plus "expect" (list of yielded integers)
  that the program produces for it.
Return [] if you cannot prove anything."""


class AIConfig:
    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None, api_key: Optional[str] = None,
                 timeout: int = 120, top_k: int = 5):
        self.base_url = (base_url or os.environ.get("CODE_CLEANER_AI_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.model = model or os.environ.get("CODE_CLEANER_AI_MODEL") or DEFAULT_MODEL
        self.api_key = api_key if api_key is not None else os.environ.get("CODE_CLEANER_AI_API_KEY")
        self.timeout = timeout
        self.top_k = top_k


POLICY_PROVEN, POLICY_DROPPED, POLICY_NOT_SENT = 1, 3, 4


def ai_policy(opted_in: bool, in_top_k: bool, has_reproducer: bool, confirmed: bool) -> int:
    """Same decision table as scrawl/ai_review_policy.scrawl (checked for every input combination
    by scrawl/run_scrawl_suite.py): 1 = Proven Bug, 3 = Dropped, 4 = never sent to a model."""
    if not opted_in or not in_top_k:
        return POLICY_NOT_SENT
    if has_reproducer and confirmed:
        return POLICY_PROVEN
    return POLICY_DROPPED


def chat(cfg: AIConfig, messages: List[Dict[str, str]]) -> str:
    body = json.dumps({"model": cfg.model, "messages": messages, "temperature": 0}).encode("utf-8")
    req = urllib.request.Request(cfg.base_url + "/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    if cfg.api_key:
        req.add_header("Authorization", "Bearer " + cfg.api_key)
    with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:   # nosec - user-configured endpoint
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def parse_proposals(text: str) -> List[Dict[str, Any]]:
    """Extract the JSON array from a model answer (tolerates code fences and surrounding prose)."""
    m = re.search(r"\[.*\]", text, re.S)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except ValueError:
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def build_prompt(slices: List[Dict[str, Any]]) -> str:
    parts = ["Review these %d slices (highest risk first)." % len(slices)]
    for s in slices:
        parts.append("=== %s :: %s (risk score %d) ===" % (s["file"], s["function"], s["score"]))
        parts.append(s["slice"]["text"])
    return "\n".join(parts)


def slice_at(slices: List[Dict[str, Any]], prop: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The reviewed slice that contains the proposal's file:line (innermost unit wins)."""
    try:
        line = int(prop.get("line") or 0)
    except (TypeError, ValueError):
        return None
    hits = [s for s in slices if s["file"] == prop.get("file") and s["line"] <= line <= s["end_line"]]
    if not hits:
        return None
    return min(hits, key=lambda s: (s["end_line"] - s["line"], s["line"]))


def _verify(prop: Dict[str, Any], slices: List[Dict[str, Any]], sources: Dict[str, str],
            rosetta: Optional[str]) -> Dict[str, Any]:
    rep = prop.get("reproducer") or {}
    lang = rep.get("language")
    code = rep.get("code") or ""
    target = slice_at(slices, prop)
    if target is None:
        return {"status": "rejected", "detail": "file:line is not inside one of the reviewed slices"}
    if not code:
        return {"status": "rejected", "detail": "no reproducer"}
    fname = target["function"].split(".")[-1].split("::")[-1]
    if fname.startswith("<"):
        # module-level / program-level slice: the reproducer must at least import that module
        fname = os.path.splitext(os.path.basename(target["file"]))[0]
    if lang == "python":
        return python_runner.run_reproducer(code, os.path.dirname(os.path.abspath(target["file"])) or ".",
                                            must_reference=fname)
    if lang == "rust":
        crate = rust_runner.find_crate(target["file"])
        if crate is None:
            return {"status": "rejected", "detail": "no Cargo.toml above " + target["file"]}
        return rust_runner.run_reproducer(crate, code, must_reference=fname)
    if lang == "scrawl":
        if rosetta is None:
            return {"status": "unavailable", "detail": "rosetta 1.4.0 not installed"}
        from ..dataflow.scrawl_graph import Program
        prog = Program(sources.get(target["file"], ""))
        vals = dict(re.findall(r"R(\d+)\s*=\s*(\d+)", code))
        bits = [int(vals.get(str(inp[0]), "0")) for inp in prog.inputs()]
        text, _ = prog.render(bits)
        real = scrawl_runner.run_text(rosetta, text)
        expect = rep.get("expect")
        ok = isinstance(expect, list) and real["yields"] == [int(x) for x in expect]
        return {"status": "confirmed" if ok else "not-confirmed", "detail": "rosetta yielded %r" % (real["yields"],)}
    return {"status": "rejected", "detail": "unknown reproducer language %r" % (lang,)}


def review(slices: List[Dict[str, Any]], sources: Dict[str, str], cfg: AIConfig,
           classify=gate.classify) -> Dict[str, Any]:
    """Send the top-K slices, verify every proposal, return proven findings + dropped list."""
    chosen = slices[:cfg.top_k]
    result: Dict[str, Any] = {"enabled": True, "endpoint": cfg.base_url, "model": cfg.model,
                              "slices_sent": len(chosen), "proposals": 0, "proven": [], "dropped": []}
    if not chosen:
        return result
    try:
        answer = chat(cfg, [{"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": build_prompt(chosen)}])
    except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError) as e:
        result["error"] = "AI endpoint failed: %s" % e
        return result
    proposals = parse_proposals(answer)
    result["proposals"] = len(proposals)
    rosetta, _ = scrawl_runner.find_rosetta()
    for prop in proposals:
        ver = _verify(prop, chosen, sources, rosetta)
        confirmed = ver.get("status") == "confirmed"
        has_rep = bool((prop.get("reproducer") or {}).get("code"))
        decision = ai_policy(True, True, has_rep, confirmed)
        # the generic Prove-or-Drop gate must agree (reproduced -> proven, AI-origin alone -> dropped)
        if (decision == POLICY_PROVEN) != (classify(confirmed, True, False) == gate.PROVEN):
            raise AssertionError("ai_review_policy and verify_gate disagree")
        entry = {"file": prop.get("file"), "line": prop.get("line"), "title": prop.get("title"),
                 "reproducer_language": (prop.get("reproducer") or {}).get("language"),
                 "verification": ver.get("status"), "detail": str(ver.get("detail", ""))[-400:]}
        entry["policy"] = decision
        if decision == POLICY_PROVEN:
            line = int(prop.get("line") or 0)
            target = slice_at(chosen, prop)
            f = Finding("AI-PROVEN-BUG", prop["file"], line, target["function"],
                        str(prop.get("title") or "AI-reported bug") + " (reproducer confirmed)",
                        status="proven", evidence="reproduced",
                        trace=[{"line": line, "note": "AI proposal: " + str(prop.get("explanation", ""))[:300]},
                               {"line": line, "note": "reproducer (%s) executed: confirmed" % entry["reproducer_language"]}])
            result["proven"].append(f)
        else:
            result["dropped"].append(entry)
    return result
