#!/usr/bin/env bash
#===============================================================================
# b3nsecu Distro-Builder
#-------------------------------------------------------------------------------
# Baut eine bootbare Debian-13-ISO mit vorinstalliertem Security-Stack.
# Voraussetzungen: live-build, debootstrap (apt install live-build debootstrap)
#
# Nutzung:
#   sudo ./build-distro.sh                    # ISO mit Profil 'full'
#   sudo ./build-distro.sh --profile=firewall # ISO nur mit Firewall-Stack
#===============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
PROFILE="full"
VERSION="$(cat "${SCRIPT_DIR}/VERSION" 2>/dev/null || echo "1.0.0")"

log()  { echo -e "\033[0;34m[BUILD]\033[0m $*"; }
ok()   { echo -e "\033[0;32m[ OK  ]\033[0m $*"; }
die()  { echo -e "\033[0;31m[FEHLER]\033[0m $*" >&2; exit 1; }

# Schluessel laden, Fingerprint (Primaerschluessel) pruefen, erst dann ablegen
# $1 = URL, $2 = erwarteter Fingerprint, $3 = Ziel (binaerer Keyring)
verified_key() {
    local tmp got
    tmp="$(mktemp -d)"
    curl -fsSL "$1" -o "$tmp/key.asc" || { rm -rf "$tmp"; die "Download fehlgeschlagen: $1"; }
    got="$(GNUPGHOME="$tmp" gpg --batch --show-keys --with-colons "$tmp/key.asc" 2>/dev/null \
        | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')"
    [[ "$got" == "$2" ]] || { rm -rf "$tmp"; die "Fingerprint passt nicht fuer $1: erwartet $2, erhalten ${got:-keiner}"; }
    GNUPGHOME="$tmp" gpg --batch --yes --dearmor -o "$3" "$tmp/key.asc"
    rm -rf "$tmp"
}

#-------------------------------------------------------------------------------
# Fremdquellen fuer den ISO-Build (Elastic, Wazuh, Zeek-OBS, Grafana)
#-------------------------------------------------------------------------------
# Jede Fremdquelle ist per signed-by= an genau ihren Schluessel gebunden. Die Schluessel
# kommen NICHT als config/archives/*.key.chroot (die legt live-build nach
# /etc/apt/trusted.gpg.d, dann duerfte jeder Fremdschluessel auch Debian-Pakete signieren),
# sondern als kleines Keyring-Paket config/archives/*.deb: live-build installiert es per
# dpkg -i VOR dem ersten apt-get update (scripts/build/chroot_archives, Abschnitt
# "Check local keyring packages" vor "Apt chroot update"; gilt ohne --cache-indices, das
# hier ausdruecklich aus ist). Zusaetzlich ein Pinning (Prioritaet 100): Eine Fremdquelle
# kann eigene Pakete liefern, aber kein gleichnamiges Debian-Paket (libc6, openssl) ersetzen.
# Die Keyrings heissen anders als die von install.sh: Das Paket besitzt seine Dateien allein.
# Erwartet als aktuelles Verzeichnis das live-build-Verzeichnis (mit config/).
KEYRING_DIR=/usr/share/keyrings
write_archives() {
    local pkg="b3nsecu-archive-keyrings" stage
    mkdir -p config/archives
    # Reste frueherer Builds entfernen: alte *.key.chroot waeren weiter global vertrauenswuerdig
    rm -f config/archives/*.key config/archives/*.key.chroot config/archives/*.key.binary \
        config/archives/"${pkg}"_*.deb config/archives/b3nsecu.pref.chroot
    rm -f config/includes.chroot/usr/share/keyrings/{elasticsearch,wazuh,zeek-obs}-keyring.gpg

    cat > config/archives/elastic.list.chroot <<EOF
deb [signed-by=${KEYRING_DIR}/b3nsecu-iso-elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main
EOF
    cat > config/archives/wazuh.list.chroot <<EOF
deb [signed-by=${KEYRING_DIR}/b3nsecu-iso-wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main
EOF
    cat > config/archives/zeek-obs.list.chroot <<EOF
deb [signed-by=${KEYRING_DIR}/b3nsecu-iso-zeek-obs.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_13/ /
EOF
    cat > config/archives/grafana.list.chroot <<EOF
deb [signed-by=${KEYRING_DIR}/b3nsecu-iso-grafana.gpg] https://apt.grafana.com stable main
EOF
    cat > config/archives/backports.list.chroot <<EOF
deb http://deb.debian.org/debian trixie-backports main
EOF
    fremdquellen_pinning > config/archives/b3nsecu.pref.chroot

    # Schluessel herunterladen, Fingerprint pruefen, ins Keyring-Paket legen
    # (Werte wie in install.sh; Elastic/Wazuh/Grafana laut Hersteller, Zeek-OBS Stand 2026-12-06)
    stage="$(mktemp -d)"
    chmod 0755 "$stage"   # wird zu "/" im Paket; dpkg-deb verlangt 0755 fuer DEBIAN
    install -d -m 0755 "${stage}/usr" "${stage}/usr/share" "${stage}${KEYRING_DIR}" "${stage}/DEBIAN"
    verified_key https://artifacts.elastic.co/GPG-KEY-elasticsearch \
        46095ACC8548582C1A2699A9D27D666CD88E42B4 "${stage}${KEYRING_DIR}/b3nsecu-iso-elastic.gpg"
    verified_key https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        0DCFCA5547B19D2A6099506096B3EE5F29111145 "${stage}${KEYRING_DIR}/b3nsecu-iso-wazuh.gpg"
    verified_key "https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key" \
        F9FA0223B56B116C363737EF5DA57BDD6DD785CA "${stage}${KEYRING_DIR}/b3nsecu-iso-zeek-obs.gpg"
    verified_key https://apt.grafana.com/gpg.key \
        B53AE77BADB630A683046005963FA27710458545 "${stage}${KEYRING_DIR}/b3nsecu-iso-grafana.gpg"
    chmod 0644 "${stage}${KEYRING_DIR}"/*.gpg
    cat > "${stage}/DEBIAN/control" <<EOF
Package: ${pkg}
Version: ${VERSION}
Architecture: all
Maintainer: b3nsecu <root@localhost>
Priority: optional
Section: misc
Description: Schluessel der b3nsecu-Fremdquellen (nur per signed-by genutzt)
 Elastic, Wazuh, Zeek (openSUSE OBS) und Grafana; Fingerprints beim Bau geprueft.
EOF
    dpkg-deb --root-owner-group --build "$stage" "config/archives/${pkg}_${VERSION}_all.deb" >/dev/null \
        || { rm -rf "$stage"; die "Keyring-Paket konnte nicht gebaut werden"; }
    rm -rf "$stage"
}

# APT-Pinning der Fremdquellen (auch von install.sh benutzt, dort per eigener Kopie)
fremdquellen_pinning() {
    cat <<'EOF'
Explanation: b3nsecu: Fremdquellen duerfen keine Debian-Pakete ersetzen
Package: *
Pin: origin artifacts.elastic.co
Pin-Priority: 100

Package: *
Pin: origin packages.wazuh.com
Pin-Priority: 100

Package: *
Pin: origin apt.grafana.com
Pin-Priority: 100

Package: *
Pin: origin download.opensuse.org
Pin-Priority: 100
EOF
}

# Pakete im Live-Image je Profil. Nur was install.sh fuer dasselbe Profil auch als
# Paketquelle einrichtet: Sonst bliebe z. B. wazuh-manager im Profil "firewall" ohne
# Sicherheitsupdates (Quelle nur bei edr). Zuordnung wie install.sh (full = alle).
profil_pakete() {
    local p="$1"
    printf '%s\n' linux-image-amd64 live-boot systemd-sysv sudo openssh-client nftables
    case "$p" in full|firewall|sensor) printf '%s\n' suricata zeek ;; esac
    case "$p" in full|siem) printf '%s\n' elasticsearch logstash kibana ;; esac
    case "$p" in full|edr) printf '%s\n' wazuh-manager ;; esac
    case "$p" in full|monitor) printf '%s\n' grafana prometheus prometheus-node-exporter ;; esac
}

#-------------------------------------------------------------------------------
# Voraussetzungen pruefen
#-------------------------------------------------------------------------------
check_prerequisites() {
    [[ $EUID -eq 0 ]] || die "Bitte als root ausfuehren (sudo ./build-distro.sh)"
    for cmd in lb debootstrap git openssl gpg curl dpkg-deb; do
        command -v "$cmd" >/dev/null || die "'$cmd' fehlt. Installation: apt install live-build debootstrap git openssl gnupg curl"
    done
    log "Voraussetzungen erfuellt."
}

#-------------------------------------------------------------------------------
# Live-Build konfigurieren
#-------------------------------------------------------------------------------
configure_live_build() {
    log "Konfiguriere live-build (Profil: ${PROFILE})..."
    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"

    # Optionale zusaetzliche lb-Argumente (ENV: LB_EXTRA_ARGS="--foo --bar")
    read -r -a LB_EXTRA <<< "${LB_EXTRA_ARGS:-}"

    lb config noauto \
        --distribution trixie \
        --architecture amd64 \
        --archive-areas "main contrib non-free non-free-firmware" \
        --mirror-bootstrap "https://deb.debian.org/debian" \
        --mirror-binary "https://deb.debian.org/debian" \
        --iso-volume "b3nsecu-${VERSION}" \
        --iso-application "b3nsecu Security Appliance" \
        --bootappend-live "boot=live components hostname=b3nsecu" \
        --debian-installer live \
        --image-name b3nsecu \
        --apt-recommends false \
        --cache-indices false \
        "${LB_EXTRA[@]}"

    write_archives

    # Paketliste fuer das Live-Image
    mkdir -p config/package-lists config/hooks/live/
    profil_pakete "$PROFILE" > config/package-lists/b3nsecu.list.chroot
    # frueher eigene Liste fuer SIEM: aus einem alten Build nie liegen lassen
    rm -f config/package-lists/siem.list.chroot

    # Preseed fuer Unattended-Installation einbinden
    mkdir -p config/includes.installer/preseed
    if [[ -f "${SCRIPT_DIR}/preseed/b3nsecu-preseed.cfg" ]]; then
        # Admin-Passwort pro Build: zufaellig (oder B3NSECU_PASSWORD_HASH vorgeben).
        # Ein Hash im Repo waere ein oeffentlich bekanntes Passwort.
        local hash="${B3NSECU_PASSWORD_HASH:-}" pw=""
        if [[ -z "$hash" ]]; then
            pw="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
            hash="$(printf '%s\n' "$pw" | openssl passwd -6 -stdin)"
        fi
        [[ "$hash" =~ ^\$[0-9a-z]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$ ]] || die "Ungueltiger Passwort-Hash"
        # | als sed-Trenner: kommt in crypt-Hashes nicht vor
        sed "s|@B3NSECU_PASSWORD_HASH@|${hash}|" "${SCRIPT_DIR}/preseed/b3nsecu-preseed.cfg" \
            > config/includes.installer/preseed/b3nsecu-preseed.cfg
        ! grep -q '@B3NSECU_PASSWORD_HASH@' config/includes.installer/preseed/b3nsecu-preseed.cfg \
            || die "Passwort-Platzhalter im Preseed nicht ersetzt"
        if [[ -n "$pw" ]]; then
            mkdir -p "${SCRIPT_DIR}/images"
            CRED_OUT="${SCRIPT_DIR}/images/b3nsecu-${VERSION}-amd64.credentials"
            ( umask 077; printf 'b3nsecu ISO %s (Profil %s) - Konsolen-Login: b3nsecu / %s\n(Wechsel beim ersten Login erzwungen)\n' \
                "$VERSION" "$PROFILE" "$pw" > "$CRED_OUT" )
            log "Admin-Passwort fuer diese ISO: ${CRED_OUT} (nur root)"
        fi
        log "Preseed eingebunden (Boot: auto=true file=/preseed/b3nsecu-preseed.cfg)"
    fi

    # Konfigurationen ins Live-System uebernehmen
    mkdir -p config/includes.chroot/opt/b3nsecu config/includes.chroot/etc
    cp -R "${SCRIPT_DIR}/config"/* config/includes.chroot/opt/b3nsecu/
    cp "${SCRIPT_DIR}/install.sh" config/includes.chroot/opt/b3nsecu/
    # Erststart-Regelsatz statt Debian-Default (alles erlaubt): gilt im Live-System
    # und - weil der Live-Installer 1:1 kopiert - im installierten System bis zum Erststart
    install -m 755 "${SCRIPT_DIR}/preseed/b3nsecu-firstboot.nft" config/includes.chroot/etc/nftables.conf

    # WICHTIG: install.sh + config auch auf die ISO-Root (fuer den Installer!)
    # includes.binary landet direkt auf der ISO unter /b3nsecu/ - der
    # debian-installer kann sie dort per /cdrom/b3nsecu/ erreichen.
    mkdir -p config/includes.binary/b3nsecu
    cp -R "${SCRIPT_DIR}/config" config/includes.binary/b3nsecu/
    cp "${SCRIPT_DIR}/install.sh" config/includes.binary/b3nsecu/
    # Firstboot-Unit + late_command + Erststart-Regelsatz; die Unit liest das Profil aus "profile"
    cp "${SCRIPT_DIR}/preseed/b3nsecu-firstboot.service" "${SCRIPT_DIR}/preseed/b3nsecu-late.sh" \
       "${SCRIPT_DIR}/preseed/b3nsecu-firstboot.nft" config/includes.binary/b3nsecu/
    printf '%s\n' "$PROFILE" > config/includes.binary/b3nsecu/profile

    # Hook: User + Auto-Login (Fix fuer "Authentication failure" beim Boot)
    if [[ -f "${SCRIPT_DIR}/hooks-live/live-autologin.hook.chroot" ]]; then
        cp "${SCRIPT_DIR}/hooks-live/live-autologin.hook.chroot" \
           config/hooks/live/live-autologin.hook.chroot
        chmod +x config/hooks/live/live-autologin.hook.chroot
        log "Autologin-Fix-Hook eingebunden"
    fi

    # Hook: Dienste fuer das Live-System aktivieren
    cat > config/hooks/live/b3nsecu-postinst.hook.chroot <<'HOOK'
#!/bin/bash
set -e
echo "[b3nsecu] Aktiviere Dienste im Live-System..."
# Nur die Firewall: Prometheus/node-exporter haben keinen Login und lauschen
# sonst bis zum Erststart-Installer auf allen Interfaces
systemctl enable nftables 2>/dev/null || true
HOOK

    ok "live-build konfiguriert."
}

#-------------------------------------------------------------------------------
# ISO bauen
#-------------------------------------------------------------------------------
build_iso() {
    log "Starte ISO-Bau (kann 30-60 Min. dauern)..."
    cd "${BUILD_DIR}"
    lb build 2>&1 | tee "${SCRIPT_DIR}/build-$(date +%Y%m%d-%H%M%S).log"

    # live-build haengt Architektur+Typ an den Image-Namen (z.B. b3nsecu-amd64.hybrid.iso)
    local iso_file
    iso_file="$(find . -maxdepth 1 -name '*.iso' | head -1)"

    if [[ -n "$iso_file" ]]; then
        mkdir -p "${SCRIPT_DIR}/images"
        mv "$iso_file" "${SCRIPT_DIR}/images/b3nsecu-${VERSION}-amd64.iso"
        ok "ISO erfolgreich gebaut: images/b3nsecu-${VERSION}-amd64.iso"
    else
        die "ISO-Bau fehlgeschlagen. Pruefe build.log"
    fi
}

#-------------------------------------------------------------------------------
# Main
#-------------------------------------------------------------------------------
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --profile=*) PROFILE="${1#*=}" ;;
            *) die "Unbekanntes Argument: $1" ;;
        esac
        shift
    done
    # landet in der ISO (Datei "profile") und von dort als --profile= beim Erststart
    case "$PROFILE" in
        full|firewall|sensor|siem|edr|monitor) ;;
        *) die "Unbekanntes Profil: $PROFILE (full|firewall|sensor|siem|edr|monitor)" ;;
    esac
}

# Tests laden nur die Funktionen (per source); ausgefuehrt laeuft immer der Bau
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    parse_args "$@"
    check_prerequisites
    configure_live_build
    build_iso
fi
