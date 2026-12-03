#!/usr/bin/env bash
#===============================================================================
# Regressionstest TUI-Checkliste (v2.1.2-Bug: ((i++)) killte das Menue unter set -e)
# Simuliert: markieren, abwaehlen, runter, markieren, Enter -> erwartet genau "b"
# Braucht `script` (util-linux) fuer ein Pseudo-Terminal.
#===============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

inner="$(mktemp)"
trap 'rm -f "$inner"' EXIT
cat > "$inner" <<EOF
set -euo pipefail
source "$ROOT/install.sh" >/dev/null 2>&1
mapfile -t r < <(tui_checklist "T" a A b B c C 2>/dev/null)
echo "RESULT=\${r[*]}"
EOF

out="$( (sleep 1; for k in ' ' ' ' $'\x1b[B' ' ' $'\r'; do printf '%s' "$k"; sleep 0.5; done; sleep 1) \
    | script -qec "bash $inner" /dev/null 2>&1 | tr -d '\r' || true)"
got="$(grep -a '^RESULT=' <<< "$out" || true)"

if [[ "$got" == "RESULT=b" ]]; then
    echo "PASS: tui_checklist"
else
    echo "FAIL: tui_checklist - erwartet 'RESULT=b', bekommen '${got}'" >&2
    echo "--- Ausgabe ---" >&2
    printf '%s\n' "$out" >&2
    exit 1
fi
