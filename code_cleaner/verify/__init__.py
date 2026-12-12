"""
Code Cleaner v2.0 - dynamic verification wrapper (turns static suspicions into proof)
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

gate           the Prove-or-Drop classifier (mirrors scrawl/verify_gate.scrawl; can run it on rosetta)
python_runner  isolated, timed subprocess runner for Python reproducers / pytest (+ Hypothesis if installed)
rust_runner    cargo test, cargo clippy --message-format=json, optional cargo miri / cargo fuzz
scrawl_runner  rosetta 1.4.0 round trip + replay of every SCRAWL finding's witness on the real VM

Nothing here fakes a result: a tool that is not installed is reported as unavailable.
"""
