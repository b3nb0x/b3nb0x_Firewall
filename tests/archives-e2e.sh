#!/usr/bin/env bash
#===============================================================================
# E2E (braucht Netz und Docker, nicht in der CI): echte Schluessel holen, das
# Keyring-Paket bauen, in debian:trixie installieren und mit den signed-by-Listen und dem
# Pinning apt-get update fahren. Gegenprobe: falscher Schluessel an einer Quelle wird
# abgelehnt. Nutzung: bash tests/archives-e2e.sh
#===============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work" || exit 1
# shellcheck source=../build-distro.sh
source "$ROOT/build-distro.sh"
set +e
write_archives || exit 1
cat > run.sh <<'EOF'
set -u
fail=0
apt-get -qq update >/dev/null && apt-get -qq install -y ca-certificates >/dev/null 2>&1
dpkg -i /w/config/archives/*.deb >/dev/null || { echo "FAIL: Keyring-Paket"; exit 1; }
extra=$(ls /etc/apt/trusted.gpg.d/ | grep -v debian)
[ -z "$extra" ] && echo "PASS: keine zusaetzlichen global vertrauten Schluessel" || { echo "FAIL: $extra"; fail=1; }
for f in /w/config/archives/*.list.chroot; do cp "$f" "/etc/apt/sources.list.d/$(basename "$f" .chroot)"; done
cp /w/config/archives/b3nsecu.pref.chroot /etc/apt/preferences.d/b3nsecu
log=$(apt-get update 2>&1)
for host in artifacts.elastic.co packages.wazuh.com apt.grafana.com download.opensuse.org; do
    if grep -E "^(Err|W:|E:).*$host" <<<"$log" >/dev/null; then echo "FAIL: $host"; fail=1
    else echo "PASS: $host signiert und erreichbar"; fi
done
for p in wazuh-manager grafana zeek elasticsearch; do
    c=$(apt-cache policy "$p" | awk '/Candidate/{print $2}')
    [ -n "$c" ] && [ "$c" != "(none)" ] && echo "PASS: $p installierbar ($c)" || { echo "FAIL: $p"; fail=1; }
done
# Pinning: Fremdquellen mit Prioritaet 100
for host in artifacts.elastic.co packages.wazuh.com apt.grafana.com download.opensuse.org; do
    prio=$(apt-cache policy | grep -B2 "origin $host" | head -1 | awk '{print $1}')
    [ "$prio" = 100 ] && echo "PASS: Pinning $host = 100" || { echo "FAIL: Pinning $host = $prio"; fail=1; }
done
c=$(apt-cache policy libc6 | awk '/Candidate/{print $2}')
apt-cache policy libc6 | grep -A1 -F "*** $c" | grep -q deb.debian.org \
    && echo "PASS: libc6 kommt von Debian" || { echo "FAIL: libc6"; fail=1; }
sed -i 's#b3nsecu-iso-elastic#b3nsecu-iso-grafana#' /etc/apt/sources.list.d/elastic.list
if apt-get update 2>&1 | grep -E "^(Err|W:|E:).*artifacts.elastic.co" >/dev/null; then
    echo "PASS: falscher Schluessel wird abgelehnt"
else echo "FAIL: falscher Schluessel angenommen"; fail=1; fi
exit $fail
EOF
docker run --rm -v "$work":/w:ro debian:trixie bash /w/run.sh
