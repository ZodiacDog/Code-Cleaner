# Code Cleaner 30-second demo

The GIF and MP4 at the top of the repository README are a real terminal recording, made with
[VHS](https://github.com/charmbracelet/vhs) from `demo.tape`. Every command on screen runs live
against Code Cleaner during the recording. The committed assets are in
[`docs/assets/demo/`](../../docs/assets/demo/).

## Files

- `agent_tools.py`: a small Flask tool server for an LLM agent (the "before" file). It has a
  hardcoded key, `subprocess` with `shell=True`, and an f-string SQL query, all reached from
  `request.get_json()` through helper functions. Do not use this code.
- `fixed/agent_tools.py`: the same server, fixed by hand (key from the environment, an allow-listed
  argv with no shell, bound SQL parameters).
- `requirements.txt`: declares `flask`, so the import is not reported as a hallucinated package.
- `show.jq`: a compact view of `code-cleaner analyze --format json`. It prints only real JSON
  fields, including the inter-procedural taint trace.
- `round.scrawl` / `round.json`: the same 3-agent consensus round as SCRAWL text and as JSON. The
  JSON equals the "Consensus round" payload in the SCRAWL repository's `benchmarks/bench_scrawl.py`.
- `caption.sh`: caption cards for the recording (plain captions, not tool output). The size line
  computes its percentage from the compiled frame and `round.json`.
- `demo-env.sh`: hidden shell setup for the recording (prompt, working directory, PATH checks).
  It has no machine-specific paths.
- `demo.tape`: the VHS script.

## Regenerate the recording

You need `code-cleaner` and `jq` on your `PATH`, plus [VHS](https://github.com/charmbracelet/vhs)
(`vhs`, `ttyd`, and `ffmpeg`). The SCRAWL `rosetta` binary is optional; the built-in compiler is
enough for `code-cleaner scrawl compile`.

```bash
# from the repository root
pip install .
# install vhs, ttyd, ffmpeg, and jq (see https://github.com/charmbracelet/vhs)
cd examples/demo
source ./demo-env.sh
vhs demo.tape
```

That writes `docs/assets/demo/demo.mp4` and `docs/assets/demo/demo.gif`, replacing the committed
assets. Play the MP4 and check a few frames before committing: font, wraps, and that the quality
scores and byte counts still match a live run.

The hidden steps are only the shell setup and the caption cards. `caption.sh` erases its own
command line so only the caption is visible.
