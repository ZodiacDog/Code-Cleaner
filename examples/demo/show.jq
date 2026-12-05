# Compact view of `code-cleaner analyze --format json` (real fields only, no invented text).
def sev: if . == "critical" then "\u001b[1;31mCRITICAL\u001b[0m" elif . == "high" then "\u001b[33mHIGH    \u001b[0m" else ascii_upcase end;
.files[] |
"\u001b[1m\(.file)\u001b[0m  quality \u001b[1;31m\(.quality_score)/100\u001b[0m  security \u001b[1;31m\(.security_grade)\u001b[0m  \(.issues | length) issues",
(.issues[] |
  "  L\(.line | tostring | .[0:3] + "   "[0:3 - (. | length)])\(.severity | sev)  \(if .trace then .rule_id else .message end)",
  (.trace // [] | .[] | "        \u001b[36m↳ L\(.line)\u001b[0m  \(.note)"))
