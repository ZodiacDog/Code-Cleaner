"""
Code Cleaner v2.0 - deterministic data-flow and bug-hunting engines
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

python_cfg   Python: ast -> basic-block CFG -> reaching definitions + taint + branch-sensitive bug checks
rust_cfg     Rust: lexer -> per-function token flow -> taint, unsafe and panic bug checks
scrawl_graph SCRAWL v1.4.0: rule graph + exhaustive policy execution -> contradiction/shadow/escalation checks
clean_rules  shared code-cleaning checks (complexity, length, TODO markers, bracket balance)
"""
