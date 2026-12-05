#!/usr/bin/env bash
# Optional shell setup for demo.tape (sourced while hidden).
# Requires `code-cleaner` and `jq` on PATH. The SCRAWL `rosetta` binary is optional.
# To record, also install vhs, ttyd and ffmpeg: https://github.com/charmbracelet/vhs
if ! command -v code-cleaner >/dev/null 2>&1; then
  echo "demo-env.sh: code-cleaner is not on PATH" >&2
  echo "  pip install ." >&2
  echo "  # or: pip install \"git+https://github.com/ZodiacDog/Code-Cleaner\"" >&2
  return 1 2>/dev/null || exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "demo-env.sh: jq is not on PATH (needed for show.jq)" >&2
  return 1 2>/dev/null || exit 1
fi
export PS1='\[\e[1;35m\]❯\[\e[0m\] '
export PROMPT_COMMAND=
rm -f round.syn
cd "$(dirname "${BASH_SOURCE[0]}")"
