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
source "$ROOT/build-distro.sh"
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

# Pinning: jede Fremdquelle mit Prioritaet 100, im Build und identisch in install.sh
pref="$work/config/archives/b3nsecu.pref.chroot"
if [[ -f "$pref" ]]; then
    for host in artifacts.elastic.co packages.wazuh.com apt.grafana.com download.opensuse.org; do
        grep -qx "Pin-Priority: 100" <<< "$(grep -A1 -x "Pin: origin $host" "$pref")" \
            && pass "Pinning $host = 100" || bad "Pinning fuer $host fehlt"
    done
    inst="$(sed -n "/preferences.d\/b3nsecu-fremdquellen/,/^EOF\$/p" "$ROOT/install.sh" | sed '1d;$d')"
    [[ "$inst" == "$(cat "$pref")" ]] && pass "install.sh nutzt dasselbe Pinning" || bad "Pinning in install.sh weicht ab"
else
    bad "kein Pinning (b3nsecu.pref.chroot)"
fi
# Keyrings des Pakets kollidieren nicht mit denen von install.sh
while read -r kr; do
    grep -q "$kr" "$ROOT/install.sh" && bad "install.sh schreibt $kr (gehoert dem Paket)" || pass "$kr nur im Paket"
done < "$work/needed"
# ausgefuehrt (nicht gesourct) startet build-distro.sh immer den Bau, auch mit gesetzter Variable
out="$(B3NSECU_BUILD_LIB=1 bash "$ROOT/build-distro.sh" 2>&1)"; rc=$?
[[ $rc -ne 0 && "$out" == *root* ]] && pass "Variable schaltet den Bau nicht ab" || bad "Bau still uebersprungen (rc=$rc)"

# Pakete je Profil: nur aus Quellen, die install.sh fuer dieses Profil einrichtet
declare -F profil_pakete >/dev/null && pass "profil_pakete vorhanden" || bad "profil_pakete fehlt"
grep -q 'profil_pakete "$PROFILE" > config/package-lists/b3nsecu.list.chroot' "$ROOT/build-distro.sh" \
    && pass "Paketliste kommt aus profil_pakete" || bad "Paketliste nicht je Profil"
[[ $(profil_pakete full | wc -l) -eq 15 ]] && pass "full enthaelt alles" || bad "full unvollstaendig"
declare -A QUELLE=([elasticsearch]=siem [logstash]=siem [kibana]=siem [wazuh-manager]=edr
    [grafana]=monitor [zeek]="firewall sensor")
for profil in full firewall sensor siem edr monitor; do
    while read -r paket; do
        [[ -n "${QUELLE[$paket]:-}" ]] || continue
        ok=0
        for komp in ${QUELLE[$paket]}; do
            [[ "$profil" == full || "$profil" == "$komp" ]] && ok=1
        done
        [[ $ok == 1 ]] && pass "$profil: $paket mit Updatequelle" || bad "$profil: $paket ohne Updatequelle"
    done < <(profil_pakete "$profil")
done
[[ "$(profil_pakete firewall | grep -c 'wazuh\|grafana\|elasticsearch')" == 0 ]] \
    && pass "firewall-ISO ohne wazuh/grafana/elastic" || bad "firewall-ISO mit fremden Paketen"

exit "$fail"
