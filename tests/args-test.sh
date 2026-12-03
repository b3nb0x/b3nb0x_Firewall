#!/usr/bin/env bash
#===============================================================================
# Argument-Test install.sh: --help und unbekanntes Profil (ohne root, ohne Netz)
#===============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0

# check <Beschreibung> <erwartet: 0|nonzero> <rc> [<Ausgabe> <Muss-Text>]
check() {
    local desc="$1" want="$2" rc="$3" out="${4:-}" needle="${5:-}"
    if { [[ "$want" == 0 && "$rc" -eq 0 ]] || [[ "$want" == nonzero && "$rc" -ne 0 ]]; } \
        && [[ "$out" == *"$needle"* ]]; then
        echo "PASS: $desc"
    else
        echo "FAIL: $desc (rc=$rc)" >&2
        printf '%s\n' "$out" >&2
        fail=1
    fi
}

out="$(timeout 30 bash "$ROOT/install.sh" --help 2>&1 </dev/null)"; rc=$?
check "install.sh --help" 0 "$rc" "$out"

out="$(timeout 30 bash -s -- --help < "$ROOT/install.sh" 2>&1)"; rc=$?
check "cat install.sh | bash -s -- --help" 0 "$rc" "$out"

out="$(timeout 30 bash "$ROOT/install.sh" --profile=bogus 2>&1 </dev/null)"; rc=$?
check "install.sh --profile=bogus" nonzero "$rc" "$out" "Unbekanntes Profil"

exit "$fail"
