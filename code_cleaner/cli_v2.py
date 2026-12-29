"""
Code Cleaner v2.0 - 'hunt' and 'rules' commands
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

    code-cleaner hunt PATH [PATH ...] [--format text|json|sarif|scrawl-audit] [--output FILE]
                      [--changed-only [--base REF]] [--top-k N] [--verify] [--reproducer FILE ...]
                      [--scrawl-gate] [--ai-review [--ai-base-url URL] [--ai-model M] [--ai-top-k N]]
                      [--fail-on proven|warning|none] [--exclude GLOB]
    code-cleaner rules [--format text|json]
"""

import json
import os
import re
import sys

from .dataflow.findings import MISSION, VERSION

HUNT_HELP = (MISSION + " 'hunt' runs the deterministic bug hunt (CFG + taint for Python, token flow for "
             "Rust, exhaustive rule-graph execution for SCRAWL), splits Proven Bugs from Static Warnings, "
             "ranks risk, and optionally verifies findings and runs a Prove-or-Drop AI review.")


def add_parsers(sub) -> None:
    h = sub.add_parser("hunt", help="v2.0 bug hunt: proven bugs vs static warnings (Python, Rust, SCRAWL)",
                       description=HUNT_HELP)
    h.add_argument("paths", nargs="+")
    h.add_argument("--format", choices=["text", "json", "sarif", "scrawl-audit"], default="text")
    h.add_argument("--output", "-o")
    h.add_argument("--changed-only", action="store_true", help="only report findings on lines changed vs --base (git)")
    h.add_argument("--base", default="HEAD", help="git ref for --changed-only (default HEAD)")
    h.add_argument("--top-k", type=int, default=10, help="triage slices to keep (default 10)")
    h.add_argument("--verify", action="store_true",
                   help="dynamic verification: rosetta replay/round trip, cargo test/clippy/miri, reproducers")
    h.add_argument("--reproducer", action="append", default=[],
                   help="reproducer file whose first line is '# code-cleaner-reproduces: FILE:LINE' "
                        "('//' for Rust); a confirmed run upgrades that finding to a Proven Bug")
    h.add_argument("--scrawl-gate", action="store_true",
                   help="decide Proven/Warning/Dropped by executing scrawl/verify_gate.scrawl on rosetta")
    h.add_argument("--ai-review", action="store_true",
                   help="OPT-IN: send top-K triage slices to an OpenAI-compatible endpoint; Prove-or-Drop")
    h.add_argument("--ai-base-url", help="OpenAI-compatible base URL (or CODE_CLEANER_AI_BASE_URL); "
                                         "API key from CODE_CLEANER_AI_API_KEY")
    h.add_argument("--ai-model")
    h.add_argument("--ai-top-k", type=int, default=5)
    h.add_argument("--fail-on", choices=["proven", "warning", "none"], default="proven")
    h.add_argument("--exclude", action="append", default=[])
    h.set_defaults(func=cmd_hunt)
    r = sub.add_parser("rules", help="list the v2.0 bug-hunting rules (shared by Python, Rust and SCRAWL)")
    r.add_argument("--format", choices=["text", "json"], default="text")
    r.set_defaults(func=cmd_rules)


def cmd_rules(args) -> int:
    from .report_v2 import rules_json
    rows = rules_json()
    if args.format == "json":
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print("%2d  %-22s %-8s %-8s %s" % (r["code"], r["id"], r["severity"], r["cwe"] or "-", r["title"]))
    return 0


def cmd_hunt(args) -> int:
    from . import report_v2
    from .hunt import hunt, missing_paths, supported_extensions, unsupported_files
    from .gitdiff import GitError
    missing = missing_paths(args.paths)
    for m in missing:
        print("code-cleaner: no such file or directory: %s" % m, file=sys.stderr)
    for u in unsupported_files(args.paths):
        print("code-cleaner: note: skipping unsupported file %s (hunt supports %s; use 'code-cleaner analyze' "
              "for other languages)" % (u, supported_extensions()), file=sys.stderr)
    cfg = None
    if args.ai_review:
        from .review import AIConfig
        cfg = AIConfig(base_url=args.ai_base_url, model=args.ai_model, top_k=args.ai_top_k)
    try:
        rep = hunt(args.paths, exclude=args.exclude, changed_only=args.changed_only, base=args.base,
                   top_k=args.top_k, verify=args.verify or bool(args.reproducer), ai_review=args.ai_review,
                   ai_config=cfg, scrawl_gate=args.scrawl_gate, reproducers=args.reproducer)
    except GitError as e:
        print("code-cleaner: --changed-only needs a git repository: %s" % e, file=sys.stderr)
        return 2
    except (FileNotFoundError, RuntimeError) as e:
        print("code-cleaner: %s" % e, file=sys.stderr)
        return 2
    if args.format == "json":
        text = json.dumps(rep, indent=2, default=str)
    elif args.format == "sarif":
        text = json.dumps(report_v2.to_sarif(rep), indent=2)
    elif args.format == "scrawl-audit":
        text = report_v2.to_scrawl_audit(rep)
    else:
        text = report_v2.to_text(rep)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    if missing and not rep["summary"]["files"]:
        return 2
    if args.fail_on == "proven" and rep["summary"]["proven"]:
        return 1
    if args.fail_on == "warning" and (rep["summary"]["proven"] or rep["summary"]["warnings"]):
        return 1
    return 0


def parse_reproducer_header(text: str):
    m = re.match(r"\s*(?:#|//)\s*code-cleaner-reproduces:\s*(\S+):(\d+)", text)
    return (m.group(1), int(m.group(2))) if m else None
