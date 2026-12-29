#!/usr/bin/env python3
"""
Code Cleaner v2.0 - reproducible benchmarks (precision / recall / F1 / false-positive rate / latency)
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Every number is measured by running the two complete implementations as a user would:
    python -m code_cleaner hunt <path> --format json        (Python implementation)
    rust/target/release/code-cleaner-rs hunt <path> ...     (Rust implementation)

Ground truth (benchmarks/corpus/): a trailing '# BUG: RULE-ID' ('// BUG: RULE-ID' in Rust) marks a
real bug on that line (several rules: 'BUG: A, B'); '# SAFE' / '// SAFE' marks a look-alike that is safe.
  TP  = reported (file, line, rule) that matches a BUG marker
  FP  = reported bug-rule finding (any rule except CLEAN-*) that matches no BUG marker
  FN  = BUG marker that no finding matches (the corpus deliberately contains bugs the engine
        misses - *_hard_misses.* - so recall is honest, not 100% by construction)
  precision = TP / (TP + FP)   recall = TP / (TP + FN)   F1 = harmonic mean
  false-positive rate = SAFE look-alike lines that got a bug finding / all SAFE lines
Latency: wall clock of the whole CLI process (median of --repeat runs, interpreter start-up
included) plus the engine's own 'timing_ms'.

Usage:  python benchmarks/run_benchmarks.py [--repeat 5] [--cadencegate PATH] [--out benchmarks/results.json]
"""

import argparse
import datetime
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "benchmarks", "corpus")
RUST_BIN = os.path.join(ROOT, "rust", "target", "release", "code-cleaner-rs")
sys.path.insert(0, ROOT)

from code_cleaner.dataflow.findings import RULE_INFO  # noqa: E402

BUG_RE = re.compile(r"(?:#|//)\s*BUG:\s*([A-Z][A-Z0-9-]+(?:\s*,\s*[A-Z][A-Z0-9-]+)*)")
SAFE_RE = re.compile(r"(?:#|//)\s*SAFE(?:\s|$)")
LANG_DIRS = ("python", "rust", "scrawl")


def ground_truth():
    bugs, safe = set(), set()
    for lang in LANG_DIRS:
        d = os.path.join(CORPUS, lang)
        for name in sorted(os.listdir(d)):
            rel = os.path.join("benchmarks", "corpus", lang, name)
            with open(os.path.join(d, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh.read().split("\n"), 1):
                    for m in BUG_RE.finditer(line):
                        for rule in (r.strip() for r in m.group(1).split(",")):
                            if rule in RULE_INFO:      # the header line's literal 'BUG: RULE' is not a rule
                                bugs.add((rel, n, rule))
                    if SAFE_RE.search(line):
                        safe.add((rel, n))
    return bugs, safe


def command(impl, target):
    if impl == "python":
        return [sys.executable, "-m", "code_cleaner", "hunt", target, "--format", "json", "--fail-on", "none"]
    return [RUST_BIN, "hunt", target, "--format", "json", "--fail-on", "none"]


def run(impl, target, repeat):
    """Run one implementation on a directory several times; return the last report and the timings."""
    if not os.path.isdir(target) or target.startswith("-"):
        raise SystemExit("benchmark target must be an existing directory: %r" % (target,))
    walls, engine, rep = [], [], None
    for _ in range(repeat):
        t0 = time.perf_counter()
        p = subprocess.run(command(impl, target), cwd=ROOT, capture_output=True, text=True, check=False)
        walls.append((time.perf_counter() - t0) * 1000.0)
        if p.returncode not in (0, 1):
            raise RuntimeError("%s failed on %s: %s" % (impl, target, p.stderr[-800:]))
        rep = json.loads(p.stdout)
        engine.append(rep["timing_ms"])
    return rep, {"wall_ms_median": round(statistics.median(walls), 2), "wall_ms_min": round(min(walls), 2),
                 "engine_ms_median": round(statistics.median(engine), 2), "runs": repeat}


def score(findings, bugs, safe, prefix=None):
    def keep(t):
        return prefix is None or t[0].startswith(prefix)
    bugs = {b for b in bugs if keep(b)}
    safe = {s for s in safe if keep(s)}
    reported = {(f["file"], f["line"], f["rule_id"]) for f in findings
                if not f["rule_id"].startswith("CLEAN-") and keep((f["file"],))}
    tp = reported & bugs
    fp = reported - bugs
    fn = bugs - reported
    flagged_safe = {s for s in safe if any((s[0], s[1]) == (r[0], r[1]) for r in reported)}
    p = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 1.0
    r = len(tp) / (len(tp) + len(fn)) if (tp or fn) else 1.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"ground_truth_bugs": len(bugs), "safe_lookalikes": len(safe), "tp": len(tp), "fp": len(fp), "fn": len(fn),
            "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
            "false_positive_rate": round(len(flagged_safe) / len(safe), 4) if safe else 0.0,
            "safe_lines_flagged": len(flagged_safe),
            "false_positives": sorted("%s:%d %s" % x for x in fp),
            "missed": sorted("%s:%d %s" % x for x in fn)}


def corpus_metrics(rep, bugs, safe):
    findings = rep["proven_bugs"] + rep["static_warnings"]
    proven = rep["proven_bugs"]
    out = {"all_findings": score(findings, bugs, safe)}
    out["proven_bugs_only"] = {k: v for k, v in score(proven, bugs, safe).items() if k not in ("missed",)}
    for lang in LANG_DIRS:
        out[lang] = score(findings, bugs, safe, prefix=os.path.join("benchmarks", "corpus", lang) + os.sep)
    return out


def tool_versions():
    def first(cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
            return (p.stdout or p.stderr).strip().split("\n")[0]
        except OSError:
            return None
    commit = first(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"])
    return {"python": platform.python_version(), "rustc": first(["rustc", "--version"]),
            "rosetta": first(["rosetta", "--version"]), "platform": platform.platform(),
            "cpu_count": os.cpu_count(), "git_commit": commit}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--cadencegate", default=os.environ.get("CADENCEGATE_DIR", ""),
                    help="optional CadenceGate checkout to scan (or set CADENCEGATE_DIR)")
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmarks", "results.json"))
    args = ap.parse_args(argv)
    if not os.path.isfile(RUST_BIN):
        sys.exit("build the Rust implementation first: (cd rust && cargo build --release)")
    bugs, safe = ground_truth()
    results = {"tool": "code-cleaner", "version": "2.0.1",
               "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "environment": tool_versions(), "method": __doc__.split("Usage:")[0].strip(), "corpus": {}, "latency": {}}
    reps = {}
    for impl in ("python", "rust"):
        rep, timing = run(impl, "benchmarks/corpus", args.repeat)
        reps[impl] = rep
        results["corpus"][impl] = corpus_metrics(rep, bugs, safe)
        results["latency"].setdefault("benchmarks/corpus", {})[impl] = timing
    key = lambda r: [json.dumps(f, sort_keys=True) for f in r["proven_bugs"] + r["static_warnings"]]
    results["corpus"]["python_rust_identical_findings"] = key(reps["python"]) == key(reps["rust"])
    targets = [("self: code_cleaner/", "code_cleaner"), ("self: rust/src/", "rust/src"), ("self: scrawl/", "scrawl")]
    if args.cadencegate and os.path.isdir(args.cadencegate):
        targets.insert(0, ("CadenceGate", args.cadencegate))
    results["real_world"] = {}
    for label, path in targets:
        entry = {"path": path}
        for impl in ("python", "rust"):
            rep, timing = run(impl, path, args.repeat)  # code-cleaner: ignore[taint-command-injection]
            findings = rep["proven_bugs"] + rep["static_warnings"]
            entry[impl] = {"summary": rep["summary"], "timing": timing,
                           "unbalanced_braces_rust_files": sum(1 for f in findings if f["rule_id"] == "SYNTAX-UNBALANCED"
                                                               and f["file"].endswith(".rs")),
                           "proven_bugs": ["%s:%d %s" % (f["file"], f["line"], f["rule_id"]) for f in rep["proven_bugs"]]}
            results["latency"].setdefault(label, {})[impl] = timing
        results["real_world"][label] = entry
    # identical findings check for each real-world target (one extra run each, no timing)
    for label, path in targets:
        a, _ = run("python", path, 1)  # code-cleaner: ignore[taint-command-injection]
        b, _ = run("rust", path, 1)  # code-cleaner: ignore[taint-command-injection]
        results["real_world"][label]["python_rust_identical_findings"] = key(a) == key(b)
    for label, t in results["latency"].items():
        t["rust_speedup_wall"] = round(t["python"]["wall_ms_median"] / t["rust"]["wall_ms_median"], 2)
        if t["rust"]["engine_ms_median"] > 0:
            t["rust_speedup_engine"] = round(t["python"]["engine_ms_median"] / t["rust"]["engine_ms_median"], 2)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
        fh.write("\n")
    c = results["corpus"]["python"]["all_findings"]
    print("corpus: precision %.3f recall %.3f F1 %.3f FP-rate %.3f (TP %d FP %d FN %d; %d bugs, %d safe look-alikes)"
          % (c["precision"], c["recall"], c["f1"], c["false_positive_rate"], c["tp"], c["fp"], c["fn"],
             c["ground_truth_bugs"], c["safe_lookalikes"]))
    print("python/rust identical findings on corpus:", results["corpus"]["python_rust_identical_findings"])
    for label, t in results["latency"].items():
        print("%-22s python %8.1f ms  rust %7.1f ms  (wall, median)  speed-up x%.1f" % (
            label, t["python"]["wall_ms_median"], t["rust"]["wall_ms_median"], t["rust_speedup_wall"]))
    print("wrote", os.path.relpath(args.out, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
