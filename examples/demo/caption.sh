#!/usr/bin/env bash
# Caption cards for demo.tape. These are plain captions, not Code Cleaner output.
# Each one first erases its own command line so only the caption shows.
printf '\e[1A\r\e[2K'
B=$'\e[1m'; D=$'\e[2m'; C=$'\e[1;36m'; G=$'\e[1;32m'; M=$'\e[1;35m'; R=$'\e[0m'
case "$1" in
  title)
    printf '\n\n\n'
    printf '   %sCode Cleaner%s  %sv1.4.0%s\n\n' "$C" "$R" "$D" "$R"
    printf '   %sStatic analysis built for AI-written code.%s\n\n' "$B" "$R"
    printf '   %sA real terminal: every result below is live Code Cleaner output.%s\n\n\n' "$D" "$R"
    ;;
  find)
    printf '%s# 1. A tool server for an LLM agent. The tool call arrives as JSON,%s\n' "$D" "$R"
    printf '%s#    flows through a helper function, and lands in a shell and in SQL.%s\n' "$D" "$R"
    ;;
  fix)
    printf '%s# 2. Fixed: key from env, allow-listed argv (no shell), bound SQL params. Re-scan:%s\n' "$D" "$R"
    ;;
  scrawl)
    printf '%s# 3. SCRAWL: compact binary messages between agents, to cut latency.%s\n' "$D" "$R"
    printf '%s#    A 3-agent consensus round, compiled vs. the same round as JSON:%s\n' "$D" "$R"
    ;;
  scrawl-result)
    s=$(wc -c < round.syn | tr -d ' '); j=$(wc -c < round.json | tr -d ' ')
    pct=$(awk -v s="$s" -v j="$j" 'BEGIN{printf "%.1f", (1-s/j)*100}')
    printf '\n%s%s bytes vs %s bytes: %s%% smaller on the wire.%s\n' "$G" "$s" "$j" "$pct" "$R"
    ;;
  end)
    printf '\n\n'
    printf '   %sCode Cleaner%s\n\n' "$C" "$R"
    printf '   %s11 languages · taint tracking · SARIF · zero core dependencies%s\n\n' "$B" "$R"
    printf '   %spip install "git+https://github.com/ZodiacDog/Code-Cleaner"%s\n\n' "$G" "$R"
    printf '   %sgithub.com/ZodiacDog/Code-Cleaner%s\n\n' "$M" "$R"
    printf '   %sML Innovations Research Lab%s\n' "$D" "$R"
    ;;
esac
