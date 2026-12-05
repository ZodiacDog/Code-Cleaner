# Code Cleaner 30-second demo (VHS tape).
# From this directory:
#   source ./demo-env.sh
#   vhs demo.tape
# Needs vhs, ttyd, ffmpeg, jq, and `code-cleaner` on PATH (see README.md).
# Every command typed on screen is real and runs live while recording.
# The only hidden steps are shell setup and the clear+printf caption cards (plain captions, not tool output).
# Outputs go next to the README image so a re-record updates the committed assets.

Output ../../docs/assets/demo/demo.mp4
Output ../../docs/assets/demo/demo.gif

Set Shell "bash"
Set FontFamily "Cascadia Code"
Set FontSize 22
Set LineHeight 1.25
Set Width 1280
Set Height 720
Set Padding 36
Set Theme "Catppuccin Mocha"
Set TypingSpeed 28ms
Set CursorBlink false
Set WindowBar Colorful
Set WindowBarSize 40
Set BorderRadius 10
Set Margin 0

Hide
Type "source ./demo-env.sh && clear" Enter
Sleep 500ms
Show

# ---- 0. title card (caption) -------------------------------------------
Hide
Type "clear && ./caption.sh title" Enter
Sleep 300ms
Show
Sleep 3.2s

# ---- 1. find it: inter-procedural taint ---------------------------------
Hide
Type "clear && ./caption.sh find" Enter
Sleep 300ms
Show
Sleep 600ms
Type "code-cleaner analyze agent_tools.py --format json | jq -rf show.jq"
Sleep 300ms
Enter
Sleep 7.2s

# ---- 2. fix it, re-scan --------------------------------------------------
Hide
Type "clear && ./caption.sh fix" Enter
Sleep 300ms
Show
Sleep 500ms
Type "code-cleaner analyze fixed/agent_tools.py"
Sleep 200ms
Enter
Sleep 3.6s

# ---- 3. SCRAWL: agent-to-agent latency ----------------------------------
Hide
Type "clear && ./caption.sh scrawl" Enter
Sleep 300ms
Show
Sleep 300ms
Type "cat round.scrawl"
Enter
Sleep 1.6s
Type "code-cleaner scrawl compile round.scrawl -o round.syn && wc -c round.json"
Sleep 200ms
Enter
Sleep 700ms
Hide
Type "./caption.sh scrawl-result" Enter
Sleep 300ms
Show
Sleep 3s

# ---- 4. end card (caption) ----------------------------------------------
Hide
Type "clear && ./caption.sh end" Enter
Sleep 300ms
Show
Sleep 4s
