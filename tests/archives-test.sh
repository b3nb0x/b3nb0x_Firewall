#!/usr/bin/env bash
#===============================================================================
# Test build-distro.sh: Fremdquellen im ISO-Build nur mit signed-by
# (ohne root, ohne Netz: verified_key wird durch einen Stub ersetzt)
#===============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0
pass() { echo "PASS: $*"; }
bad()  { echo "FAIL: $*" >&2; fail=1; }

# shellcheck source=../build-distro.sh
B3NSECU_BUILD_LIB=1 source "$ROOT/build-distro.sh"
set +e

# Stub: legt einen Platzhalter-Keyring an, statt herunterzuladen
verified_key() { printf 'KEY %s\n' "$2" > "$3"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/config/archives"
# Reste eines aelteren Builds: muessen verschwinden, sonst bleiben sie global vertrauenswuerdig
touch "$work/config/archives/elastic.key.chroot" "$work/config/archives/old.key"

(cd "$work" && write_archives) || bad "write_archives bricht ab"

shopt -s nullglob
keys=("$work"/config/archives/*.key "$work"/config/archives/*.key.chroot "$work"/config/archives/*.key.binary)
[[ ${#keys[@]} -eq 0 ]] && pass "keine global vertrauten *.key(.chroot)" || bad "global vertraute Schluessel: ${keys[*]}"

for f in "$work"/config/archives/*.list.chroot; do
    name="$(basename "$f")"
    while read -r line; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        if [[ "$line" == *deb.debian.org* ]]; then
            continue   # Debian selbst: Debian-Archivschluessel
        fi
        if [[ "$line" =~ signed-by=(/usr/share/keyrings/[A-Za-z0-9._-]+\.gpg) ]]; then
            kr="${BASH_REMATCH[1]}"
            pass "$name: signed-by=$kr"
            printf '%s\n' "$kr" >> "$work/needed"
        else
            bad "$name ohne signed-by: $line"
        fi
    done < "$f"
done

deb=("$work"/config/archives/*.deb)
if [[ ${#deb[@]} -eq 1 ]]; then
    pass "Keyring-Paket vorhanden: $(basename "${deb[0]}")"
    contents="$(dpkg-deb -c "${deb[0]}")"
    while read -r kr; do
        [[ "$contents" == *".$kr"* ]] && pass "Paket enthaelt $kr" || bad "Paket ohne $kr"
    done < "$work/needed"
    [[ "$(dpkg-deb -f "${deb[0]}" Architecture)" == all ]] && pass "Architecture: all" || bad "Architecture nicht all"
else
    bad "genau ein Keyring-Paket in config/archives erwartet, gefunden: ${#deb[@]}"
fi
[[ $(wc -l < "$work/needed") -ge 4 ]] && pass "vier Fremdquellen" || bad "weniger als vier Fremdquellen"

exit "$fail"
