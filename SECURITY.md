# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 2.0.x | Yes |
| 1.4.x | No (upgrade to 2.0.x) |
| < 1.4 | No (please upgrade) |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report them privately through the repository's GitHub security advisory form (Security tab,
"Report a vulnerability") with the subject
`Code Cleaner security`. Please include:

- the Code Cleaner version (`code-cleaner version`) and Python version;
- a minimal input file or command that reproduces the problem;
- the impact you expect (for example code execution, denial of service, or a leaked secret).

The maintainer will acknowledge the report, investigate, and agree on a fix and a disclosure date
with you by email. Credit in the release notes is offered unless you prefer to stay anonymous.

## Scope

In scope:
- Code Cleaner executing, importing or writing anything it should not while analyzing a file.
  The analyzer must treat input as data only. The one exception is the Python standard-library
  modules that `ai-hallucinated-attribute` imports by name to check that an attribute exists.
- Denial of service: inputs that make analysis take far longer than linear time, or crash it.
- The fix loop sending data anywhere other than the endpoint you configured, or exposing your
  API key. The key is read from an environment variable and only sent as the `Authorization`
  header to `--base-url`.

Out of scope:
- False negatives (a vulnerability that Code Cleaner does not detect) and false positives.
  Please report those as normal issues.

## Using the fix loop safely

`code-cleaner fix` sends the **full source file** and its findings to the LLM endpoint you
configure. Do not use it on code you may not share with that provider. Use a local
OpenAI-compatible server (Ollama, LM Studio, vLLM) for private code. Review every change before
committing it. `--in-place` overwrites the file, so keep it under version control.
