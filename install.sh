#!/usr/bin/env bash
#===============================================================================
#  b3nb0x Firewall - Debian 13 Universal Installer
#-------------------------------------------------------------------------------
#  Kompletter Security-Stack: NGFW + IDS/IPS + SIEM + EDR + Monitoring
#
#  curl-to-shell:
#    curl -fsSL https://raw.githubusercontent.com/b3nb0x/b3nb0x_Firewall/main/install.sh | bash
#
#  Lokal:
#    bash install.sh
#
#  Features:
#    - Root/Benutzer-Erkennung (sudo-Fallback, curl|bash-kompatibel)
#    - Interaktives Menue (Profil + Interfaces)
#    - Alle Konfigurationen inline (keine Repo-Abhaengigkeit)
#    - Erweiterte Paketauswahl (Diagnose, Security, Tools)
#===============================================================================
set -Eeuo pipefail
# Repo-Schluessel/Configs muessen fuer apt (_apt) und Dienstnutzer lesbar sein; Geheimnisse setzen ihre Rechte selbst
umask 022

B3N_VERSION="2.4.0"
C_RED='\033[0;31m'; C_GREEN='\033[0;32m'; C_YELLOW='\033[1;33m'
C_BLUE='\033[0;34m'; C_CYAN='\033[0;36m'; C_OFF='\033[0m'

WARNINGS=()          # alle Warnungen, werden in show_summary wiederholt

log()  { echo -e "${C_BLUE}[INFO ]${C_OFF} $*"; }
ok()   { echo -e "${C_GREEN}[ OK  ]${C_OFF} $*"; }
# Nicht in $(...) oder Pipes aufrufen - sonst geht der WARNINGS-Eintrag verloren
warn() { echo -e "${C_YELLOW}[WARN ]${C_OFF} $*"; WARNINGS+=("$*"); }
die()  { echo -e "${C_RED}[FEHLER]${C_OFF} $*" >&2; exit 1; }

#===============================================================================
# Konfiguration
#===============================================================================
SUDO=""              # in main gesetzt (leer als root, sonst "sudo")
SELECTED=()          # gewaehlte Komponenten (Array, Mehrfachauswahl!)
IFACE_WAN=""
IFACE_LAN=""
INCOMPLETE=""        # gesetzt, wenn ein Standard-Login nicht ersetzt werden konnte -> Exit 1
SSH_FROM=""          # zusaetzliche SSH-Quelle (--ssh-from oder die laufende SSH-Sitzung)
GATEWAY="no"         # yes = Profil firewall mit WAN != LAN (Routing/NAT/IPS)
IPS_FAIL_CLOSED="no" # yes = NFQUEUE ohne bypass (--ips-fail-closed)
INSTALL_SECURITY_TOOLS="yes"
ES_PASS=""           # Superuser elastic - nur fuer die Zugangsdaten-Datei
GRAFANA_ES_PASS=""   # von task_siem gesetzt (User grafana_reader), von task_monitor genutzt

has_component() { [[ " ${SELECTED[*]} " == *" $1 "* ]]; }

usage() {
    cat <<EOF
b3nb0x Firewall - Debian 13 Universal Installer v${B3N_VERSION}

Aufruf:
  bash install.sh                                  interaktives Menue
  bash install.sh --profile=<name> [Optionen]      ohne Rueckfragen
  curl -fsSL <url>/install.sh | bash -s -- --profile=<name>

Profile (--profile mehrfach moeglich):
  firewall   NGFW: nftables-Gateway + Suricata IPS (NFQUEUE) + Zeek
  sensor     IDS-Sensor: Suricata (af-packet) + Zeek
  siem       Elasticsearch + Logstash + Kibana
  edr        Wazuh Manager
  monitor    Prometheus + Grafana
  full       = firewall siem edr monitor

Optionen:
  --iface-wan=<if>   WAN-/Sensor-Interface (Default: Interface der Default-Route)
  --iface-lan=<if>   LAN-Interface (Default: = WAN, dann kein Routing/NAT/IPS)
  --ssh-from=<ip>    SSH zusaetzlich von dieser IP/diesem Netz erlauben
                     (Default: Absender der laufenden SSH-Sitzung)
  --no-security      fail2ban/ClamAV/YARA/Lynis nicht installieren
  --ips-fail-closed  IPS ohne Bypass: laeuft Suricata nicht, wird NICHT
                     weitergeleitet (Standard: fail-open, Internet bleibt da)
  --help, -h         diese Hilfe
EOF
}

#===============================================================================
# Pure-Bash-TUI (kein whiptail/newt - funktioniert bei curl|bash zuverlaessig)
#===============================================================================
tui_checklist() {
    # $1=Titel, Rest: "tag" "beschreibung" Paare
    local title="$1"; shift
    local -a tags=() descs=()
    while [[ $# -gt 1 ]]; do
        tags+=("$1"); descs+=("$2"); shift 2
    done

    local -a checked
    for _ in "${tags[@]}"; do checked+=(0); done
    local cursor=0 first=1
    local n=${#tags[@]}

    # ALLE TUI-Zeichnungen auf STDERR (Ergebnis bleibt auf stdout sauber!)
    printf '\033[?25l' >&2
    while true; do
        # Gezeichnet werden n+2 Zeilen (Titel, n Eintraege, Hilfe)
        [[ $first -eq 1 ]] || printf '\033[%dA' "$((n+2))" >&2
        first=0
        printf '\r\033[K%b\033[0m\n' "$title" >&2
        local i=0
        for tag in "${tags[@]}"; do
            local mark="[ ]" color="$C_OFF"
            [[ ${checked[$i]} -eq 1 ]] && mark="[x]" && color="$C_GREEN"
            local arrow="  "
            [[ $i -eq $cursor ]] && arrow="> " && color="$C_CYAN"
            printf '\r\033[K%b%b %s %s - %s\033[0m\n' "$arrow" "$color" "$mark" "$tag" "${descs[$i]}" >&2
            i=$((i+1))
        done
        printf '\r\033[K%b\n' "  Leertaste=markieren  Pfeile=navigieren  Enter=fertig" >&2

        # Taste lesen; EOF = Abbruch ohne Auswahl (Aufrufer meldet "nichts gewaehlt")
        local key
        if ! IFS= read -rsn1 key; then
            printf '\033[?25h' >&2
            return 0
        fi
        case "$key" in
            $'\x1b')
                local rest=""
                IFS= read -rsn2 -t 0.1 rest || true
                case "$rest" in
                    '[A') ((cursor > 0)) && cursor=$((cursor-1)) ;;
                    '[B') ((cursor < n-1)) && cursor=$((cursor+1)) ;;
                esac ;;
            ' ')  checked[cursor]=$((1 - checked[cursor])) ;;
            ''|$'\r'|$'\n')   break ;;
        esac
    done
    printf '\033[?25h' >&2

    # Ergebnis: gewaehlte Tags zurueckgeben (STDOUT - sauber von TUI getrennt!)
    local out=()
    local j=0
    for tag in "${tags[@]}"; do
        [[ ${checked[$j]} -eq 1 ]] && out+=("$tag")
        j=$((j+1))
    done
    # Leeres Array: nichts ausgeben (printf wuerde sonst eine Leerzeile liefern)
    [[ ${#out[@]} -eq 0 ]] || printf '%s\n' "${out[@]}"
}

tui_menu() {
    # Einfach-Auswahl: $1=Titel, Rest: "tag" "beschreibung" Paare
    local title="$1"; shift
    local -a tags=() descs=()
    while [[ $# -gt 1 ]]; do
        tags+=("$1"); descs+=("$2"); shift 2
    done
    local cursor=0 first=1
    local n=${#tags[@]}

    printf '\033[?25l' >&2
    while true; do
        [[ $first -eq 1 ]] || printf '\033[%dA' "$((n+2))" >&2
        first=0
        printf '\r\033[K%b\033[0m\n' "$title" >&2
        local i=0
        for tag in "${tags[@]}"; do
            local arrow="  " color="$C_OFF"
            [[ $i -eq $cursor ]] && arrow="> " && color="$C_CYAN"
            printf '\r\033[K%b%b %s - %s\033[0m\n' "$arrow" "$color" "$tag" "${descs[$i]}" >&2
            i=$((i+1))
        done
        printf '\r\033[K%b\n' "  Pfeile=navigieren  Enter=waehlen" >&2

        local key
        if ! IFS= read -rsn1 key; then
            printf '\033[?25h' >&2
            return 0
        fi
        case "$key" in
            $'\x1b')
                local rest=""
                IFS= read -rsn2 -t 0.1 rest || true
                case "$rest" in
                    '[A') ((cursor > 0)) && cursor=$((cursor-1)) ;;
                    '[B') ((cursor < n-1)) && cursor=$((cursor+1)) ;;
                esac ;;
            ''|$'\r'|$'\n')   break ;;
        esac
    done
    printf '\033[?25h' >&2
    printf '%s\n' "${tags[$cursor]}"
}

#===============================================================================
# Komponenten-Auswahl (Leertaste = markieren, Mehrfachauswahl)
#===============================================================================
select_profiles() {
    echo ""
    local -a selection
    mapfile -t selection < <(tui_checklist \
        "b3nsecu Security Installer v${B3N_VERSION} - Komponenten waehlen:" \
        "firewall" "NGFW: nftables + Suricata IPS + Zeek (Gateway)" \
        "sensor"   "IDS-Sensor: Suricata + Zeek (SPAN-Port)" \
        "siem"     "SIEM: Elasticsearch + Logstash + Kibana" \
        "edr"      "EDR: Wazuh Manager (FIM-Realtime)" \
        "monitor"  "Monitoring: Prometheus + Grafana")

    [[ -n "${selection[0]:-}" ]] || die "Keine Komponente gewaehlt!"
    SELECTED=("${selection[@]}")

    # Security-Tools-Frage
    echo ""
    local s=""
    read -rp "Security-Tools installieren (fail2ban, ClamAV, YARA, Lynis)? [J/n]: " s || s=""
    [[ "${s,,}" == "n" ]] && INSTALL_SECURITY_TOOLS="no"

    log "Gewaehlt: ${SELECTED[*]}"
}

#===============================================================================
# Auswahl normalisieren: full aufloesen, pruefen, deduplizieren, sortieren
#===============================================================================
normalize_selection() {
    local t
    local -A want=()
    for t in "${SELECTED[@]}"; do
        case "$t" in
            full) want[firewall]=1; want[siem]=1; want[edr]=1; want[monitor]=1 ;;
            firewall|sensor|siem|edr|monitor) want[$t]=1 ;;
            *) die "Unbekanntes Profil: $t (erlaubt: firewall sensor siem edr monitor full)" ;;
        esac
    done
    if [[ -n "${want[firewall]:-}" && -n "${want[sensor]:-}" ]]; then
        warn "firewall + sensor gewaehlt: sensor entfaellt (firewall enthaelt Suricata + Zeek bereits)."
        unset 'want[sensor]'
    fi
    # Feste Reihenfolge: monitor braucht das Grafana-Passwort aus siem
    SELECTED=()
    for t in firewall sensor siem edr monitor; do
        [[ -n "${want[$t]:-}" ]] && SELECTED+=("$t")
    done
    [[ ${#SELECTED[@]} -gt 0 ]] || die "Kein Profil angegeben."
}

#===============================================================================
# Interface-Auswahl (nur bei firewall/sensor)
#===============================================================================
select_interfaces() {
    has_component firewall || has_component sensor || return 0

    # "eth0.10@eth0" -> "eth0.10"
    local -a ifaces
    mapfile -t ifaces < <(ip -o link show | awk -F': ' '{sub(/@.*/, "", $2)} $2 !~ /^(lo|docker0|veth|br-)/ {print $2}' | sort)
    [[ -n "${ifaces[0]:-}" ]] || die "Keine Netzwerk-Interfaces gefunden!"

    # Nur 1 Interface: automatisch WAN+LAN
    if [[ ${#ifaces[@]} -eq 1 ]]; then
        IFACE_WAN="${ifaces[0]}"
        IFACE_LAN="${ifaces[0]}"
        log "Nur ein Interface gefunden: $IFACE_WAN (WAN = LAN)"
        return 0
    fi

    # Default-Route ermitteln (wahrscheinlichster Uplink)
    local default_iface
    default_iface="$(detect_primary_iface)"
    [[ -n "$default_iface" ]] && log "Default-Route: $default_iface (WAN-Vorschlag)"

    # WAN waehlen
    echo ""
    local -a wan_entries=()
    local iface ip_addr
    for iface in "${ifaces[@]}"; do
        ip_addr="$(ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{sub(/\/.*/, "", $4); printf "%s%s", s, $4; s=", "}' || true)"
        wan_entries+=("$iface" "${ip_addr:-keine IP}")
    done
    IFACE_WAN="$(tui_menu "WAN-Interface (Uplink) waehlen:" "${wan_entries[@]}")"
    [[ -n "$IFACE_WAN" ]] || die "Kein WAN-Interface gewaehlt!"

    # LAN waehlen (der Sensor hat keins)
    IFACE_LAN="$IFACE_WAN"
    if has_component firewall; then
        echo ""
        IFACE_LAN="$(tui_menu "LAN-Interface (internes Netz) waehlen:" "${wan_entries[@]}")"
        [[ -n "$IFACE_LAN" ]] || die "Kein LAN-Interface gewaehlt!"
    fi

    ok "WAN: $IFACE_WAN | LAN: $IFACE_LAN"
}

#===============================================================================
# System-Erkennung
#===============================================================================
check_system() {
    command -v apt-get >/dev/null 2>&1 || die "apt-get nicht gefunden."

    # Das Zeek-Repo ist fest auf Debian_13 verdrahtet
    local os
    os="$(. /etc/os-release 2>/dev/null && echo "${ID:-}:${VERSION_ID:-}")" || os=""
    [[ "$os" == "debian:13" ]] || die "Nur Debian 13 wird unterstuetzt (gefunden: ${os:-unbekannt})."
    log "System: Debian $(cat /etc/debian_version 2>/dev/null || echo 13)"

    local arch
    arch="$(dpkg --print-architecture)"
    log "Architektur: ${arch}"
    [[ "$arch" == "amd64" ]] || warn "Architektur ${arch} ist ungetestet (Elastic/Wazuh/Zeek-Pakete evtl. nicht verfuegbar)."
}

# Zufallspasswort (20 alnum); ohne tr|head-Pipe, die unter pipefail per SIGPIPE scheitern kann
# sudo (env_reset) verwirft DEBIAN_FRONTEND; confold: eigene Configs bei Re-Runs behalten;
# Lock-Timeout: beim ersten Boot haelt apt-daily oft die Sperre
apt_get() {
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get \
        -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 "$@"
}

gen_pass() {
    local p
    p="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
    echo "${p:0:20}"
}

CRED_FILE="/root/b3nsecu-credentials.txt"
CRED_INIT="no"
B3N_STATE_DIR="${B3N_STATE_DIR:-/var/lib/b3nsecu}"   # Marker fuer Wiederholungslaeufe

# Fingerprints der Paket-Signaturschluessel (Primaerschluessel). Elastic, Wazuh und
# Grafana entsprechen den Herstellerangaben; Zeek-OBS: Stand 2026-12-06.
FPR_ELASTIC="46095ACC8548582C1A2699A9D27D666CD88E42B4"
FPR_WAZUH="0DCFCA5547B19D2A6099506096B3EE5F29111145"
FPR_GRAFANA="B53AE77BADB630A683046005963FA27710458545"
FPR_ZEEK_OBS="F9FA0223B56B116C363737EF5DA57BDD6DD785CA"

# Schluessel laden, Fingerprint pruefen, erst dann als Keyring ablegen.
# $1 = URL, $2 = erwarteter Fingerprint, $3 = Ziel (binaerer Keyring)
fetch_repo_key() {
    local url="$1" want="$2" dest="$3" tmp got
    tmp="$(mktemp -d)"
    if ! curl -fsSL "$url" -o "$tmp/key.asc"; then
        rm -rf "$tmp"; die "Schluessel-Download fehlgeschlagen: $url"
    fi
    got="$(GNUPGHOME="$tmp" gpg --batch --show-keys --with-colons "$tmp/key.asc" 2>/dev/null \
        | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')"
    if [[ "$got" != "$want" ]]; then
        rm -rf "$tmp"
        die "Fingerprint passt nicht fuer ${url}: erwartet ${want}, erhalten ${got:-keiner}"
    fi
    GNUPGHOME="$tmp" gpg --batch --yes --dearmor -o "$tmp/key.gpg" "$tmp/key.asc"
    $SUDO install -m 644 "$tmp/key.gpg" "$dest"
    rm -rf "$tmp"
}

save_cred() {
    # Erster Aufruf pro Lauf: alte Datei sichern, frisch (0600) beginnen.
    # Sicherungen tragen einen Zeitstempel - ein dritter Lauf ueberschreibt nichts.
    if [[ "$CRED_INIT" == "no" ]]; then
        if $SUDO test -e "$CRED_FILE"; then
            $SUDO cp -p "$CRED_FILE" "${CRED_FILE}.$(date +%Y%m%d-%H%M%S-%N).bak"
            $SUDO mv -f "$CRED_FILE" "${CRED_FILE}.bak"
        fi
        $SUDO install -m 600 /dev/null "$CRED_FILE"
        printf '# b3nsecu Zugangsdaten - Lauf vom %s\n' "$(date '+%F %T')" | $SUDO tee -a "$CRED_FILE" >/dev/null
        CRED_INIT="yes"
    fi
    printf '%s\n' "$*" | $SUDO tee -a "$CRED_FILE" >/dev/null
}

detect_primary_iface() {
    ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true
}

#===============================================================================
# APT-Repositorien
#===============================================================================
setup_repos() {
    export DEBIAN_FRONTEND=noninteractive

    log "Aktualisiere Paketquellen..."
    apt_get update -qq

    # apt-transport-https ist seit Debian 11 in apt integriert (obsolet, aber harmlos)
    apt_get install -y -qq ca-certificates curl gnupg lsb-release apt-transport-https

    # Elastic Stack 8.x
    if has_component "siem"; then
        log "Fuege Elastic-Repository hinzu..."
        fetch_repo_key https://artifacts.elastic.co/GPG-KEY-elasticsearch "$FPR_ELASTIC" \
            /usr/share/keyrings/elasticsearch-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
            | $SUDO tee /etc/apt/sources.list.d/elastic-8.x.list >/dev/null
    fi

    # Wazuh 4.x
    if has_component "edr"; then
        log "Fuege Wazuh-Repository hinzu..."
        fetch_repo_key https://packages.wazuh.com/key/GPG-KEY-WAZUH "$FPR_WAZUH" \
            /usr/share/keyrings/wazuh-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/wazuh-keyring.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
            | $SUDO tee /etc/apt/sources.list.d/wazuh.list >/dev/null
    fi

    # Grafana
    if has_component "monitor"; then
        log "Fuege Grafana-Repository hinzu..."
        $SUDO mkdir -p /etc/apt/keyrings
        fetch_repo_key https://apt.grafana.com/gpg.key "$FPR_GRAFANA" /etc/apt/keyrings/grafana.gpg
        echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" \
            | $SUDO tee /etc/apt/sources.list.d/grafana.list >/dev/null
    fi

    # Zeek (OBS - nicht in Debian main)
    if has_component "firewall" || has_component "sensor"; then
        log "Fuege Zeek-OBS-Repository hinzu..."
        fetch_repo_key "https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key" \
            "$FPR_ZEEK_OBS" /usr/share/keyrings/zeek-obs-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/zeek-obs-keyring.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_13/ /" \
            | $SUDO tee /etc/apt/sources.list.d/zeek-obs.list >/dev/null
    fi

    # Fremdquellen duerfen keine Debian-Pakete ersetzen (wie im ISO-Build, build-distro.sh)
    $SUDO tee /etc/apt/preferences.d/b3nsecu-fremdquellen >/dev/null <<'EOF'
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

    apt_get update -qq
    ok "Repositorien konfiguriert."
}

#===============================================================================
# Basis-Pakete (immer)
#===============================================================================
install_base() {
    log "Installiere Basis-Pakete..."
    apt_get install -y -qq \
        curl wget git vim tmux rsync jq tree unzip \
        htop ncdu lsof strace sysstat \
        tcpdump nmap mtr-tiny traceroute dnsutils net-tools ethtool \
        chrony unattended-upgrades
    ok "Basis-Pakete installiert."
}

#===============================================================================
# Security-Tools (optional, empfohlen)
#===============================================================================
install_security_tools() {
    log "Installiere Security-Tools (fail2ban, clamav, yara, lynis)..."
    apt_get install -y -qq \
        fail2ban lynis rkhunter yara || warn "Einige Security-Tools fehlgeschlagen (optional)"

    # ClamAV (gross - nur wenn gewuenscht)
    apt_get install -y -qq clamav clamav-daemon || warn "ClamAV fehlgeschlagen (optional)"

    # fail2ban Grundkonfiguration: SSH schuetzen
    if $SUDO test -x /usr/bin/fail2ban-server && [[ -d /etc/fail2ban/jail.d ]]; then
        # backend=systemd: Debian 13 schreibt standardmaessig kein /var/log/auth.log
        $SUDO tee /etc/fail2ban/jail.d/b3nsecu-ssh.local >/dev/null <<'EOF'
[b3nsecu-ssh]
enabled = true
port = ssh
filter = sshd
backend = systemd
maxretry = 5
bantime = 3600
findtime = 600
EOF
        if [[ ! -d /run/systemd/system ]]; then
            log "fail2ban: SSH-Jail geschrieben (wird beim Boot aktiv)."
        elif $SUDO systemctl restart fail2ban; then
            ok "fail2ban: SSH-Schutz aktiviert (5 Versuche, 1h Ban)"
        else
            warn "fail2ban konnte nicht gestartet werden (journalctl -u fail2ban)."
        fi
    fi

    ok "Security-Tools installiert."
}

#===============================================================================
# Host-/Gateway-Firewall (nftables) - fuer ALLE Profile, vor allen Diensten
#===============================================================================
# Strenge Pruefung fuer --ssh-from: nur IPv4/IPv6-Adresse oder -Netz, keine
# Hostnamen (nft wuerde sie beim Laden aufloesen; ohne DNS laedt dann gar nichts)
# und kein /0 (= ganze Welt).
valid_cidr() {
    local a="${1:-}" addr pfx="" max
    [[ -n "$a" && "$a" != *[[:space:]]* ]] || return 1
    addr="${a%%/*}"
    if [[ "$a" == */* ]]; then
        pfx="${a#*/}"
        [[ "$pfx" =~ ^[0-9]{1,3}$ ]] || return 1
        pfx=$((10#$pfx))
    fi
    if [[ "$addr" == *:* ]]; then
        [[ "$addr" =~ ^[0-9A-Fa-f:]{2,39}$ && "$addr" == *::* || "$addr" =~ ^([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}$ ]] || return 1
        [[ "$addr" != *:::* ]] || return 1
        max=128
    else
        [[ "$addr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
        local o
        for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
        max=32
    fi
    [[ -z "$pfx" ]] || (( pfx >= 1 && pfx <= max ))
}

# Interface-Namen landen in nftables/sysctl/systemd-Dateien: nur echte Interfaces
# (".", ".." und Verzeichnisse ohne ifindex sind keine).
valid_iface() {
    local x="${1:-}"
    [[ $x =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]{0,14}$ && "$x" != "." && "$x" != ".." ]] \
        && [[ -r /sys/class/net/$x/ifindex ]]
}

# Gibt den nftables-Regelsatz aus (GATEWAY, IFACE_WAN/LAN, SSH_FROM, IPS_FAIL_CLOSED)
nft_ruleset() {
    # Kibana (5601), Elasticsearch (9200), Prometheus (9090) und node-exporter (9100)
    # fehlen bewusst: sie lauschen nur auf 127.0.0.1 (Zugriff per SSH-Tunnel/Grafana)
    local ports="22, 1514, 1515, 3000, 55000"
    local mode="host" src_rules fwd_rules="" extra="" queue="queue flags bypass to 0"
    [[ "${IPS_FAIL_CLOSED:-no}" == "yes" ]] && queue="queue to 0"
    if [[ "$GATEWAY" == "yes" ]]; then
        mode="gateway (WAN: ${IFACE_WAN} | LAN: ${IFACE_LAN})"
        # Management nur vom LAN-Interface - nicht von jedem Interface ausser WAN
        # (VPN-, Gast- oder spaeter hinzugefuegte Interfaces waeren sonst offen)
        src_rules="        iifname \"${IFACE_LAN}\" tcp dport { ${ports} } accept"
        fwd_rules="        ct state invalid drop
        ct state established,related accept
        iifname \"${IFACE_LAN}\" oifname \"${IFACE_WAN}\" accept"
        extra="
    # IPS: erlaubten Forward-Traffic an Suricata (NFQUEUE 0) uebergeben.
    # priority 10 = nach dem Filter. Standard: bypass = fail-open, falls Suricata
    # nicht laeuft (Internet bleibt erreichbar). --ips-fail-closed: ohne bypass,
    # dann ist ohne laufendes Suricata kein Forwarding moeglich.
    chain ips {
        type filter hook forward priority 10; policy accept;
        ${queue}
    }
}

table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100;
        oifname \"${IFACE_WAN}\" masquerade
    }"
    else
        src_rules="        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport { ${ports} } accept
        ip6 saddr { fe80::/10, fc00::/7 } tcp dport { ${ports} } accept"
    fi
    if [[ -n "${SSH_FROM:-}" ]]; then
        local fam="ip"; [[ "$SSH_FROM" == *:* ]] && fam="ip6"
        src_rules+="
        ${fam} saddr ${SSH_FROM} tcp dport 22 accept"
    fi

    cat <<NFT
#!/usr/sbin/nft -f
# b3nsecu Firewall - nftables Regelsatz v${B3N_VERSION}
# Modus: ${mode}

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop

        # SSH + Management/Wazuh-Agenten: gateway = nur vom LAN, host = nur private Quellnetze
${src_rules}

        # ICMP/ICMPv6 erlaubt (PMTU, NDP), aber begrenzt
        ip protocol icmp limit rate 20/second accept
        ip6 nexthdr icmpv6 limit rate 50/second accept
        ip6 saddr fe80::/10 udp dport 546 accept

        limit rate 5/second log prefix "nft-drop-input: " level warn
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
${fwd_rules}
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
${extra}
}
NFT
}

setup_nftables() {
    log "Installiere und konfiguriere nftables..."
    apt_get install -y -qq nftables

    local mode="host"
    [[ "$GATEWAY" == "yes" ]] && mode="gateway (WAN: ${IFACE_WAN} | LAN: ${IFACE_LAN})"

    # Wer per SSH ueber eine oeffentliche IP installiert, saegt sich sonst den Ast ab
    local ssh_conn="${SSH_CONNECTION:-}" ssh_auto
    ssh_auto="${ssh_conn%% *}"
    # sudo verwirft SSH_CONNECTION - dann die Herkunft des Terminals nehmen
    [[ -n "$ssh_auto" ]] || ssh_auto="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9A-Fa-f.:]*\))$/\1/p' || true)"
    SSH_FROM="${SSH_FROM:-$ssh_auto}"
    if [[ -n "$SSH_FROM" ]]; then
        valid_cidr "$SSH_FROM" || die "Ungueltige --ssh-from-Adresse: $SSH_FROM"
        warn "SSH bleibt zusaetzlich von ${SSH_FROM} erlaubt (/etc/nftables.conf)."
    fi

    local nft_tmp
    nft_tmp="$($SUDO mktemp /etc/nftables.conf.XXXXXX)"
    nft_ruleset | $SUDO tee "$nft_tmp" >/dev/null

    # In Containern ohne NET_ADMIN kann nft nicht pruefen - dort wird auch nichts geladen
    # Erst pruefen, dann ersetzen - ein kaputter Regelsatz hiesse beim naechsten Boot: gar kein Filter
    if ! $SUDO nft -c -f "$nft_tmp"; then
        if [[ -d /run/systemd/system ]]; then
            $SUDO rm -f "$nft_tmp"
            die "Erzeugter nftables-Regelsatz ist ungueltig - /etc/nftables.conf bleibt unveraendert."
        fi
        warn "nftables-Regelsatz konnte nicht geprueft werden (nft -c) - vor dem Boot manuell pruefen!"
    fi
    $SUDO chmod 755 "$nft_tmp"
    $SUDO mv -f "$nft_tmp" /etc/nftables.conf
    # enable klappt auch im chroot (Preseed) - sonst bootet die Box ungefiltert
    $SUDO systemctl enable nftables >/dev/null 2>&1 || warn "nftables nicht aktivierbar - nach dem Boot: systemctl enable --now nftables"

    if [[ -d /run/systemd/system ]]; then
        if [[ "$GATEWAY" == "yes" ]]; then
            warn "nftables wird jetzt geladen: neue eingehende Verbindungen vom WAN (${IFACE_WAN}) sind ab sofort blockiert (bestehende Sitzungen bleiben per conntrack)."
        else
            warn "nftables wird jetzt geladen: SSH/Management ab sofort nur noch aus privaten Netzen (10/8, 172.16/12, 192.168/16, fe80::/10, fc00::/7); bestehende Sitzungen bleiben per conntrack."
        fi
        $SUDO systemctl restart nftables || die "nftables konnte nicht geladen werden (journalctl -u nftables)."
        ok "nftables aktiv (Modus: ${mode})."
    else
        warn "systemd nicht aktiv - nftables-Regelsatz geschrieben, aber NICHT geladen (wird beim Boot aktiv)."
    fi
}

#===============================================================================
# Task: Firewall (Suricata IPS + Zeek) / Sensor (Suricata IDS + Zeek)
#===============================================================================
# systemd-Override fuer Suricata: eigene Argumente, Neustart nach Absturz
# (im Inline-Modus heisst "Suricata aus": fail-open bzw. kein Forwarding)
suricata_override() {
    cat <<EOF
[Service]
Type=simple
PIDFile=
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml $1
Restart=on-failure
RestartSec=5
EOF
}

task_firewall() {
    local mode="${1:-firewall}"   # nur fuer Meldungen; IPS vs. IDS entscheidet GATEWAY
    log "Installiere ${mode}-Stack: Suricata + Zeek..."

    # suricata-update ist nur "Recommends" - fehlt ohne Recommends (z.B. ISO-Installation)
    apt_get install -y -qq suricata suricata-update zeek

    # --- Suricata: Regeln laden (ohne Regeln erkennt Suricata nichts) ----------
    # ET-Regeln sind "alert"; nur diese konservativen Gruppen werden im IPS zu "drop".
    if [[ "$GATEWAY" == "yes" ]]; then
        $SUDO tee /etc/suricata/drop.conf >/dev/null <<'EOF'
# b3nsecu IPS: diese Regelgruppen blockieren (Rest nur alert)
group:emerging-drop.rules
group:compromised.rules
group:ciarmy.rules
group:emerging-malware.rules
EOF
    fi
    log "Lade Suricata-Regeln (ET Open via suricata-update)..."
    if ! $SUDO suricata-update -q; then
        # ohne Regeln erkennt/blockt Suricata nichts - das ist kein "fertig"
        warn "suricata-update fehlgeschlagen - Suricata laeuft OHNE Regeln."
        INCOMPLETE+=" suricata(keine-Regeln)"
    fi

    # Regeln taeglich aktualisieren (sonst bleibt der Stand vom Installationstag);
    # Fehler landen im Journal (journalctl -t b3nsecu-suricata-update)
    $SUDO tee /etc/cron.daily/b3nsecu-suricata-update >/dev/null <<'EOF'
#!/bin/sh
if ! out="$(suricata-update -q 2>&1)"; then
    logger -p daemon.err -t b3nsecu-suricata-update "suricata-update fehlgeschlagen: $out"
    exit 1
fi
systemctl try-reload-or-restart suricata \
    || logger -p daemon.err -t b3nsecu-suricata-update "Suricata-Reload fehlgeschlagen"
EOF
    $SUDO chmod 755 /etc/cron.daily/b3nsecu-suricata-update

    # --- Suricata: Gateway = Inline-IPS (NFQUEUE), sonst IDS (af-packet) -------
    local suri_args="--af-packet=${IFACE_WAN}"
    [[ "$GATEWAY" == "yes" ]] && suri_args="-q 0"
    log "Konfiguriere Suricata (${suri_args})..."
    $SUDO mkdir -p /etc/systemd/system/suricata.service.d
    suricata_override "$suri_args" | $SUDO tee /etc/systemd/system/suricata.service.d/override.conf >/dev/null

    # --- Zeek: Interface konfigurieren -----------------------------------------
    local units=(suricata) u
    if [[ -f /opt/zeek/etc/node.cfg ]]; then
        # Gateway: am LAN lauschen - am WAN saehe Zeek nur den Verkehr nach dem NAT
        # (keine Zuordnung zu LAN-Hosts, kein Abgleich mit Suricata-Alerts)
        local zeek_if="$IFACE_WAN"
        [[ "$GATEWAY" == "yes" ]] && zeek_if="$IFACE_LAN"
        log "Konfiguriere Zeek (Interface: ${zeek_if})..."
        $SUDO sed -i "s/^interface=.*/interface=${zeek_if}/" /opt/zeek/etc/node.cfg
        $SUDO grep -qx "interface=${zeek_if}" /opt/zeek/etc/node.cfg \
            || warn "Zeek: interface=${zeek_if} nicht in /opt/zeek/etc/node.cfg gesetzt - Zeek lauscht evtl. am falschen Interface."
        $SUDO tee /etc/systemd/system/zeek.service >/dev/null <<'EOF'
[Unit]
Description=Zeek Network Security Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
ExecStart=/opt/zeek/bin/zeekctl deploy
ExecStop=/opt/zeek/bin/zeekctl stop

[Install]
WantedBy=multi-user.target
EOF
        units+=(zeek)
    else
        warn "Zeek: /opt/zeek/etc/node.cfg fehlt - Zeek wurde NICHT konfiguriert/gestartet."
    fi

    # --- systemd-Fallback (Container/Umgebungen ohne systemd) ------------------
    if [[ -d /run/systemd/system ]]; then
        $SUDO systemctl daemon-reload
        for u in "${units[@]}"; do
            $SUDO systemctl enable "$u" >/dev/null 2>&1 || warn "Dienst ${u} konnte nicht aktiviert werden."
            if ! $SUDO systemctl restart "$u"; then
                warn "Dienst ${u} konnte nicht gestartet werden (journalctl -u ${u})."
                # Suricata ist der Schutz: ohne sie ist das IPS aus (fail-open) bzw. das Forwarding tot
                [[ "$u" == suricata ]] && INCOMPLETE+=" suricata(start-fehlgeschlagen)"
            fi
        done
        ok "${mode}-Stack konfiguriert (Suricata ${suri_args}, Interface: ${IFACE_WAN})."
    else
        warn "systemd nicht aktiv - ${units[*]} konfiguriert, aber NICHT aktiviert/gestartet: Installer auf dem gebooteten System erneut ausfuehren."
    fi
}

#===============================================================================
# Task: SIEM (Elasticsearch + Logstash + Kibana)
#===============================================================================
# PUT gegen die ES-Security-API als elastic; Passwort und Body per stdin (nicht in argv)
es_put() {
    local code
    code="$(printf 'user = "elastic:%s"\ndata = "%s"\n' "$ES_PASS" "${2//\"/\\\"}" \
        | curl -s -o /dev/null -w '%{http_code}' -K - -X PUT -H 'Content-Type: application/json' \
            "http://127.0.0.1:9200$1" || true)"
    [[ "$code" == "200" ]] || die "Elasticsearch-API $1 fehlgeschlagen (HTTP ${code})."
}

task_siem() {
    log "Installiere ELK-Stack 8.x (kann einige Minuten dauern)..."

    apt_get install -y -qq elasticsearch logstash kibana

    # Elasticsearch: Single-Node, localhost-only
    log "Konfiguriere Elasticsearch..."
    $SUDO tee /etc/elasticsearch/elasticsearch.yml >/dev/null <<'EOF'
cluster.name: b3nsecu
node.name: node-1
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 127.0.0.1
http.port: 9200
xpack.security.enabled: true
xpack.security.http.ssl.enabled: false
xpack.security.transport.ssl.enabled: false
discovery.type: single-node
EOF

    # Ohne laufendes ES gibt es keine Passwoerter - dann keine Configs mit leeren Passwoertern schreiben
    if [[ ! -d /run/systemd/system ]]; then
        warn "SIEM: systemd nicht aktiv - ELK nur installiert, NICHT konfiguriert/gestartet (keine Passwoerter). Installer auf dem gebooteten System erneut ausfuehren!"
        return 0
    fi

    $SUDO systemctl daemon-reload
    $SUDO systemctl enable elasticsearch logstash kibana
    log "Starte Elasticsearch (max. 180s)..."
    $SUDO systemctl restart elasticsearch
    local code=""
    for _ in $(seq 1 90); do
        code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9200 || true)"
        [[ "$code" == "200" || "$code" == "401" ]] && break
        sleep 2
    done
    [[ "$code" == "200" || "$code" == "401" ]] \
        || die "Elasticsearch antwortet nach 180s nicht auf 127.0.0.1:9200 (journalctl -u elasticsearch)."

    log "Generiere Passwoerter (elastic, kibana_system)..."
    local kibana_pass ls_pass
    for _ in $(seq 1 10); do
        ES_PASS="$($SUDO /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic -b -s || true)"
        [[ -n "$ES_PASS" && "$ES_PASS" != *[[:space:]]* ]] && break
        sleep 5
    done
    kibana_pass="$($SUDO /usr/share/elasticsearch/bin/elasticsearch-reset-password -u kibana_system -b -s || true)"
    [[ -n "$ES_PASS" && -n "$kibana_pass" && "${ES_PASS}${kibana_pass}" != *[[:space:]]* ]] \
        || die "elasticsearch-reset-password lieferte kein gueltiges Passwort (elastic/kibana_system)."
    save_cred "Elasticsearch/Kibana : elastic / ${ES_PASS}  (nur 127.0.0.1 - per SSH-Tunnel)"

    # Least Privilege: Logstash und Grafana bekommen eigene Konten statt des Superusers
    log "Lege Konten logstash_writer und grafana_reader an..."
    ls_pass="$(gen_pass)"
    GRAFANA_ES_PASS="$(gen_pass)"
    es_put /_security/role/logstash_writer \
        '{"cluster":["monitor","manage_index_templates","manage_ilm"],"indices":[{"names":["suricata-*"],"privileges":["create_index","create","write","auto_configure"]}]}'
    es_put /_security/user/logstash_writer "{\"password\":\"${ls_pass}\",\"roles\":[\"logstash_writer\"]}"
    es_put /_security/role/grafana_reader \
        '{"indices":[{"names":["suricata-*"],"privileges":["read","view_index_metadata"]}]}'
    es_put /_security/user/grafana_reader "{\"password\":\"${GRAFANA_ES_PASS}\",\"roles\":[\"grafana_reader\"]}"
    save_cred "Elasticsearch        : logstash_writer / ${ls_pass}"
    save_cred "Elasticsearch        : grafana_reader / ${GRAFANA_ES_PASS}"

    # Kibana: localhost
    log "Konfiguriere Kibana..."
    $SUDO tee /etc/kibana/kibana.yml >/dev/null <<EOF
server.host: "127.0.0.1"
server.port: 5601
elasticsearch.hosts: ["http://127.0.0.1:9200"]
elasticsearch.username: "kibana_system"
elasticsearch.password: "${kibana_pass}"
EOF

    # Logstash: Suricata EVE-JSON-Pipeline
    log "Konfiguriere Logstash-Pipeline (Suricata EVE-JSON)..."
    # Passwort im Klartext: Datei von Anfang an nur fuer root + logstash lesbar
    $SUDO install -m 640 -o root -g logstash /dev/null /etc/logstash/conf.d/suricata.conf
    $SUDO tee /etc/logstash/conf.d/suricata.conf >/dev/null <<EOF
input {
  file {
    path => "/var/log/suricata/eve.json"
    start_position => "beginning"
    sincedb_path => "/var/lib/logstash/sincedb_suricata"
    codec => json
    type => "suricata"
  }
}

filter {
  if [type] == "suricata" {
    date {
      match => ["timestamp", "ISO8601"]
      target => "@timestamp"
    }
    geoip {
      source => "src_ip"
      target => "geoip"
    }
  }
}

output {
  elasticsearch {
    hosts => ["http://127.0.0.1:9200"]
    user => "logstash_writer"
    password => "${ls_pass}"
    index => "suricata-%{+YYYY.MM.dd}"
  }
}
EOF

    if $SUDO systemctl restart logstash kibana; then
        ok "ELK-Stack gestartet: ES 127.0.0.1:9200, Kibana 127.0.0.1:5601, Logstash-Pipeline suricata."
    else
        warn "Logstash/Kibana konnten nicht gestartet werden (journalctl -u logstash -u kibana)."
    fi
}

#===============================================================================
# Task: EDR (Wazuh Manager)
#===============================================================================
task_edr() {
    log "Installiere Wazuh Manager..."
    apt_get install -y -qq wazuh-manager

    local conf="/var/ossec/etc/ossec.conf"
    $SUDO test -f "$conf" || die "Wazuh: ${conf} fehlt nach der Installation."

    # FIM-Realtime-Monitoring aktivieren (Default ist nur 12h-Scan!)
    log "Aktiviere FIM-Realtime-Monitoring..."
    $SUDO grep -q 'realtime="yes"' "$conf" \
        || $SUDO sed -i 's|<directories>|<directories check_all="yes" realtime="yes">|g' "$conf"
    if $SUDO grep -q 'realtime="yes"' "$conf"; then
        ok "FIM-Realtime aktiviert (inotify)."
    else
        warn "Wazuh: FIM-Realtime NICHT aktiviert (kein <directories>-Eintrag in ${conf})."
    fi

    # Agent-Registrierung nur mit Passwort (sonst kann jeder im LAN Agenten anmelden)
    log "Aktiviere authd-Passwort fuer Agent-Registrierung..."
    # Bestehendes Passwort behalten - sonst passen bereits verteilte Enrollment-Passwoerter nicht mehr
    local authd_pass
    authd_pass="$($SUDO cat /var/ossec/etc/authd.pass 2>/dev/null || true)"
    if [[ -z "$authd_pass" ]]; then
        authd_pass="$(gen_pass)"
        $SUDO install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/authd.pass
        printf '%s\n' "$authd_pass" | $SUDO tee /var/ossec/etc/authd.pass >/dev/null
    fi
    if ! enable_authd_password "$conf"; then
        # offenes Enrollment: jeder im LAN koennte Agenten anmelden -> kein "fertig"
        warn "WAZUH: <use_password>yes</use_password> nicht setzbar in ${conf} - Agent-Enrollment waere OHNE Passwort offen, Manager wird nicht gestartet!"
        INCOMPLETE+=" wazuh-manager(enrollment-ohne-passwort)"
        $SUDO systemctl disable --now wazuh-manager >/dev/null 2>&1 || true
        return 0
    fi
    save_cred "Wazuh Agent-Enrollment: ${authd_pass}  (WAZUH_ENROLL_PASS=... enroll-agent.sh <IP> <GRUPPE>)"

    if [[ ! -d /run/systemd/system ]]; then
        warn "WAZUH: systemd nicht aktiv - Manager NICHT gestartet, API-Login wazuh/wazuh unveraendert, Gruppe linux-agents fehlt. Installer auf dem gebooteten System erneut ausfuehren!"
        save_cred "WARNUNG Wazuh-API    : Passwort nicht gesetzt - Standard-Login wazuh/wazuh evtl. noch aktiv!"
        return 0
    fi

    $SUDO systemctl enable wazuh-manager
    $SUDO systemctl restart wazuh-manager
    # Standardgruppe von enroll-agent.sh
    $SUDO test -d /var/ossec/etc/shared/linux-agents \
        || $SUDO /var/ossec/bin/agent_groups -a -g linux-agents -q >/dev/null \
        || warn "Wazuh: Agent-Gruppe linux-agents konnte nicht angelegt werden (agent_groups -a -g linux-agents)."
    set_wazuh_api_pass

    ok "Wazuh Manager gestartet: API https://$(hostname -I | awk '{print $1}'):55000"
}

# authd: Agent-Registrierung nur mit Passwort. Rueckgabe != 0, wenn ossec.conf
# danach nicht nachweislich <use_password>yes</use_password> enthaelt.
enable_authd_password() {
    local conf="$1"
    $SUDO sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' "$conf"
    $SUDO grep -q '<use_password>yes</use_password>' "$conf"
}

# Wazuh-API: Standard-Logins wazuh/wazuh-wui (ID 1/2) auf Zufallspasswort setzen
set_wazuh_api_pass() {
    local api="https://127.0.0.1:55000" jwt='^[A-Za-z0-9._-]+$' token="" err="" i u code old
    # Policy verlangt Gross/Klein/Ziffer/Sonderzeichen
    local pw; pw="$(gen_pass).Aa1"
    log "Warte auf Wazuh-API (max. 180s) und setze neues Passwort..."
    for i in $(seq 1 90); do
        # -k: selbstsigniertes Zertifikat, nur localhost
        token="$(curl -sk -u wazuh:wazuh -X POST "${api}/security/user/authenticate?raw=true" || true)"
        [[ "$token" =~ $jwt ]] && break
        token=""; sleep 2
    done
    [[ -n "$token" ]] || err="kein Login mit wazuh/wazuh (API nicht bereit oder Passwort bereits geaendert)"

    # Erst ID 2 (wazuh-wui), dann ID 1: das eigene Passwort zu aendern kann das Token entwerten.
    # Token und neues Passwort gehen per stdin an curl (nicht in argv).
    if [[ -z "$err" ]]; then
        for i in 2 1; do
            code="$(printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\ndata = "{\\"password\\":\\"%s\\"}"\n' "$token" "$pw" \
                | curl -sk -o /dev/null -w '%{http_code}' -K - -X PUT "${api}/security/users/${i}" || true)"
            [[ "$code" == "200" ]] || { err="Passwort-Aenderung fuer User-ID ${i} lieferte HTTP ${code}"; break; }
        done
    fi
    # Gegenprobe: Login mit dem neuen Passwort
    if [[ -z "$err" ]]; then
        for u in wazuh wazuh-wui; do
            token="$(printf 'user = "%s:%s"\n' "$u" "$pw" \
                | curl -sk -K - -X POST "${api}/security/user/authenticate?raw=true" || true)"
            [[ "$token" =~ $jwt ]] || { err="Login als ${u} mit neuem Passwort fehlgeschlagen"; break; }
        done
    fi

    if [[ -n "$err" ]]; then
        warn "WAZUH-API: Passwort NICHT gesetzt (${err}) - Standard-Login wazuh/wazuh evtl. noch aktiv, manuell pruefen!"
        save_cred "WARNUNG Wazuh-API    : Passwort nicht gesetzt (${err}) - Standard-Login wazuh/wazuh evtl. noch aktiv!"
        # Wiederholter Lauf: das frueher gesetzte Passwort steht nur noch im .bak - mitnehmen
        old="$($SUDO grep -s -m1 '^Wazuh-API ' "${CRED_FILE}.bak" || true)"
        if [[ -n "$old" ]]; then
            save_cred "${old%%  \[aus frueherem Lauf*}  [aus frueherem Lauf, ungeprueft]"
        fi
        # Marker statt Zugangsdatei: die darf der Nutzer loeschen (so rät die Zusammenfassung)
        if $SUDO test -e "${B3N_STATE_DIR}/wazuh-api-pass-set"; then
            warn "WAZUH-API: Passwort wurde bei einem frueheren Lauf gesetzt - Manager laeuft weiter."
        else
            # Erstinstallation: lieber kein Wazuh als eines mit oeffentlichem Admin-Login
            $SUDO systemctl disable --now wazuh-manager || true
            INCOMPLETE+=" wazuh-manager(gestoppt:Standard-Login)"
        fi
        return 0
    fi
    save_cred "Wazuh-API            : wazuh / ${pw}  (auch wazuh-wui)"
    $SUDO mkdir -p "$B3N_STATE_DIR"
    $SUDO touch "${B3N_STATE_DIR}/wazuh-api-pass-set"
    ok "Wazuh-API-Passwort gesetzt und verifiziert."
}

#===============================================================================
# Task: Monitoring (Prometheus + Grafana)
#===============================================================================
# Prometheus und node-exporter haben keinen Login -> nur localhost.
# Grafana fragt Prometheus ueber localhost ab; Zugriff von aussen nur ueber Grafana.
# $1 = Wurzelverzeichnis (Tests), Standard /
write_monitor_defaults() {
    local root="${1:-}"
    $SUDO mkdir -p "${root}/etc/default"
    printf '%s\n' '# b3nsecu: ohne Login -> nur localhost (Zugriff ueber Grafana oder SSH-Tunnel)' \
        'ARGS="--web.listen-address=127.0.0.1:9090"' \
        | $SUDO tee "${root}/etc/default/prometheus" >/dev/null
    printf '%s\n' '# b3nsecu: ohne Login -> nur localhost' \
        'ARGS="--web.listen-address=127.0.0.1:9100"' \
        | $SUDO tee "${root}/etc/default/prometheus-node-exporter" >/dev/null
}

task_monitor() {
    log "Installiere Prometheus + Grafana..."
    apt_get install -y -qq prometheus prometheus-node-exporter grafana
    write_monitor_defaults ""   # "" = echtes Wurzelverzeichnis
    # Grafana-Provisioning: Datasources + Dashboards
    log "Konfiguriere Grafana-Provisioning..."
    $SUDO mkdir -p /etc/grafana/provisioning/datasources \
                 /etc/grafana/provisioning/dashboards \
                 /var/lib/grafana/dashboards

    # Elasticsearch-Datasource nur mit SIEM (und nur mit echtem Passwort)
    local es_ds="" prom_default="true"
    if [[ -n "$GRAFANA_ES_PASS" ]]; then
        prom_default="false"
        es_ds="  - name: b3nsecu-elk
    uid: b3nsecu-elk
    type: elasticsearch
    access: proxy
    url: http://localhost:9200
    isDefault: true
    jsonData:
      index: suricata-*
      timeField: \"@timestamp\"
      esVersion: 8.0.0
      maxConcurrentShardRequests: 5
    basicAuth: true
    basicAuthUser: grafana_reader
    secureJsonData:
      basicAuthPassword: \"${GRAFANA_ES_PASS}\"
"
    fi

    # Passwort im Klartext: Datei von Anfang an nur fuer root + grafana lesbar
    $SUDO install -m 640 -o root -g grafana /dev/null /etc/grafana/provisioning/datasources/b3nsecu.yml
    $SUDO tee /etc/grafana/provisioning/datasources/b3nsecu.yml >/dev/null <<EOF
apiVersion: 1
datasources:
${es_ds}  - name: b3nsecu-prometheus
    uid: b3nsecu-prom
    type: prometheus
    access: proxy
    url: http://localhost:9090
    isDefault: ${prom_default}
    jsonData:
      timeInterval: 15s
EOF

    $SUDO tee /etc/grafana/provisioning/dashboards/b3nsecu.yml >/dev/null <<'EOF'
apiVersion: 1
providers:
  - name: b3nsecu
    orgId: 1
    folder: b3nsecu
    type: file
    disableDeletion: false
    updateIntervalSeconds: 30
    options:
      path: /var/lib/grafana/dashboards
EOF

    # Suricata-Dashboard (kompakt, provisioniert) - braucht die Elasticsearch-Datasource
    if [[ -n "$es_ds" ]]; then
        $SUDO tee /var/lib/grafana/dashboards/b3nsecu-suricata.json >/dev/null <<'EOF'
{
  "annotations": { "list": [] },
  "editable": true,
  "panels": [
    {
      "datasource": { "type": "elasticsearch", "uid": "b3nsecu-elk" },
      "gridPos": { "h": 4, "w": 8, "x": 0, "y": 0 },
      "id": 1,
      "options": { "colorMode": "value", "graphMode": "area", "reduceOptions": { "calcs": ["sum"] }, "textMode": "auto" },
      "targets": [{
        "refId": "A", "query": "event_type:alert", "timeField": "@timestamp",
        "metrics": [{ "id": "1", "type": "count" }],
        "bucketAggs": [{ "id": "2", "type": "date_histogram", "field": "@timestamp", "settings": { "interval": "auto" } }]
      }],
      "title": "Alerts (24h)",
      "type": "stat"
    },
    {
      "datasource": { "type": "elasticsearch", "uid": "b3nsecu-elk" },
      "gridPos": { "h": 4, "w": 8, "x": 8, "y": 0 },
      "id": 2,
      "options": { "colorMode": "value", "graphMode": "area", "reduceOptions": { "calcs": ["sum"] }, "textMode": "auto" },
      "targets": [{
        "refId": "A", "query": "event_type:dns", "timeField": "@timestamp",
        "metrics": [{ "id": "1", "type": "count" }],
        "bucketAggs": [{ "id": "2", "type": "date_histogram", "field": "@timestamp", "settings": { "interval": "auto" } }]
      }],
      "title": "DNS-Queries (24h)",
      "type": "stat"
    },
    {
      "datasource": { "type": "elasticsearch", "uid": "b3nsecu-elk" },
      "gridPos": { "h": 4, "w": 8, "x": 16, "y": 0 },
      "id": 3,
      "options": { "colorMode": "value", "graphMode": "area", "reduceOptions": { "calcs": ["sum"] }, "textMode": "auto" },
      "targets": [{
        "refId": "A", "query": "event_type:tls", "timeField": "@timestamp",
        "metrics": [{ "id": "1", "type": "count" }],
        "bucketAggs": [{ "id": "2", "type": "date_histogram", "field": "@timestamp", "settings": { "interval": "auto" } }]
      }],
      "title": "TLS-Handshakes (24h)",
      "type": "stat"
    }
  ],
  "refresh": "30s",
  "schemaVersion": 39,
  "tags": ["b3nsecu", "suricata"],
  "time": { "from": "now-24h", "to": "now" },
  "title": "b3nsecu - Suricata Overview",
  "uid": "b3nsecu-suricata",
  "version": 1
}
EOF
    fi

    $SUDO chown -R grafana:grafana /var/lib/grafana/dashboards

    if [[ ! -d /run/systemd/system ]]; then
        warn "MONITORING: systemd nicht aktiv - Prometheus/Grafana NICHT gestartet, Grafana-Login admin/admin unveraendert. Installer auf dem gebooteten System erneut ausfuehren!"
        return 0
    fi

    $SUDO systemctl enable prometheus prometheus-node-exporter grafana-server
    $SUDO systemctl restart prometheus prometheus-node-exporter grafana-server

    # reset-admin-password braucht die fertig migrierte Datenbank
    log "Warte auf Grafana (max. 60s)..."
    local up="no" graf_pass cli_out=""
    for _ in $(seq 1 30); do
        if curl -fs -o /dev/null http://127.0.0.1:3000/api/health; then up="yes"; break; fi
        sleep 2
    done
    graf_pass="$(gen_pass)"
    # Ohne paths.data schreibt grafana-cli in /usr/share/grafana/data statt in die DB des Dienstes.
    # Danach per Login gegenpruefen: grafana-cli meldet auch bei falscher DB Erfolg.
    # Passwort per stdin (--password-from-stdin), nicht in argv (ps/Prozessliste)
    if [[ "$up" == "yes" ]] && cli_out="$(printf '%s\n' "$graf_pass" | $SUDO grafana-cli --homepath /usr/share/grafana --config /etc/grafana/grafana.ini \
            --configOverrides cfg:default.paths.data=/var/lib/grafana \
            admin reset-admin-password --password-from-stdin 2>&1)" \
        && { cli_out="neues Passwort greift nicht"
             printf 'user = "admin:%s"\n' "$graf_pass" | curl -fs -o /dev/null -K - http://127.0.0.1:3000/api/org; }; then
        save_cred "Grafana              : admin / ${graf_pass}"
    else
        warn "GRAFANA: Passwort nicht gesetzt (${cli_out:-Grafana antwortet nicht auf :3000}) - Grafana wird gestoppt (sonst Login admin/admin)."
        $SUDO systemctl disable --now grafana-server || true
        INCOMPLETE+=" grafana-server(gestoppt:Standard-Login)"
    fi
    # grafana-cli lief als root - die DB muss dem Dienst gehoeren
    $SUDO chown grafana:grafana /var/lib/grafana/grafana.db 2>/dev/null || warn "Grafana: chown auf grafana.db fehlgeschlagen."

    ok "Monitoring gestartet: Prometheus :9090, Grafana :3000"
}

#===============================================================================
# Task: Haertung (SSH, Kernel, Sysctl) - fuer ALLE Profile
#===============================================================================
task_harden() {
    log "Systemhaertung..."

    # SSH als Drop-in: Debians sshd_config bindet sshd_config.d zuerst ein, der erste Wert gewinnt
    if [[ -d /etc/ssh/sshd_config.d ]]; then
        local dropin="/etc/ssh/sshd_config.d/00-b3nsecu.conf" pwauth=""
        # Ohne hinterlegten Key wuerde "PasswordAuthentication no" aussperren
        if $SUDO sh -c 'grep -qsE "^[^#[:space:]]" /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys'; then
            pwauth="PasswordAuthentication no"
        elif grep -qx 'passwordauthentication no' < <($SUDO sshd -T 2>/dev/null); then
            log "SSH-Passwort-Login ist bereits deaktiviert (z.B. ISO-Preseed) - Key nach ~/.ssh/authorized_keys legen."
        else
            warn "Kein SSH-Key gefunden - Passwort-Login bleibt aktiv (sonst Aussperrung)."
        fi
        local sshd_before="ok"
        $SUDO sshd -t 2>/dev/null || sshd_before="defekt"
        printf '%s\n' "# b3nsecu SSH-Haertung" "PermitRootLogin prohibit-password" "$pwauth" \
            | $SUDO tee "$dropin" >/dev/null
        if [[ "$sshd_before" == "defekt" ]]; then
            # Fehler liegt nicht an uns - Haertung nicht wegwerfen (fail-closed)
            warn "sshd -t schlug schon vor der Haertung fehl - Drop-in bleibt, SSH-Konfiguration pruefen (sshd -t)."
        elif ! $SUDO sshd -t; then
            $SUDO rm -f "$dropin"
            warn "sshd -t fehlgeschlagen - SSH-Drop-in wieder entfernt, SSH ist NICHT gehaertet."
        elif [[ -d /run/systemd/system ]]; then
            $SUDO systemctl restart ssh 2>/dev/null || $SUDO systemctl restart sshd \
                || warn "SSH-Dienst konnte nicht neu gestartet werden - Haertung erst nach Neustart aktiv."
        fi
    fi

    # Routing nur im Gateway-Modus und nur IPv4 (mit NAT). IPv6-Forwarding bleibt aus,
    # solange weder Prefix Delegation/RA fuers LAN noch v6-Anti-Spoofing eingerichtet sind.
    local fwd=""
    if [[ "$GATEWAY" == "yes" ]]; then
        fwd="net.ipv4.ip_forward = 1"
    fi
    $SUDO tee /etc/sysctl.d/99-b3nsecu.conf >/dev/null <<EOF
# b3nsecu - Kernel-Haertung
${fwd}
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.log_martians = 1
EOF
    # sysctl braucht Kernel-Rechte (CAP_SYS_ADMIN) - in Containern ohne
    # privileged schlaegt es fehl; Haertung darf nicht fatal sein.
    if $SUDO sysctl --system >/dev/null 2>&1; then
        ok "Haertung angewendet (SSH, Anti-Spoofing, SYN-Cookies${fwd:+, IP-Forwarding})."
    else
        warn "sysctl nicht (vollstaendig) anwendbar (Container ohne Kernel-Rechte?) - wird beim Boot gesetzt."
    fi
}

#===============================================================================
# Zusammenfassung
#===============================================================================
show_summary() {
    echo ""
    echo -e "${C_GREEN}===============================================================${C_OFF}"
    echo -e "${C_GREEN}  b3nsecu Installation beendet (v${B3N_VERSION})${C_OFF}"
    echo -e "${C_GREEN}===============================================================${C_OFF}"
    echo ""
    echo -e "  Komponenten:  ${C_CYAN}${SELECTED[*]}${C_OFF}"
    echo -e "  WAN:     ${C_CYAN}${IFACE_WAN:-n/a}${C_OFF}  |  LAN: ${C_CYAN}${IFACE_LAN:-n/a}${C_OFF}"
    if [[ "$GATEWAY" == "yes" ]]; then
        local ips_mode="fail-open"; [[ "$IPS_FAIL_CLOSED" == "yes" ]] && ips_mode="fail-closed"
        echo -e "  Firewall: Gateway (NAT auf ${IFACE_WAN}, Suricata IPS inline NFQUEUE 0, ${ips_mode}; Management nur von ${IFACE_LAN})"
    else
        echo -e "  Firewall: Host-Regelsatz (kein Routing/NAT; SSH/Management nur aus privaten Netzen)"
    fi
    echo ""
    echo -e "  Dienste (systemctl is-active):"
    if [[ -d /run/systemd/system ]]; then
        local units=(nftables) u
        if has_component firewall || has_component sensor; then units+=(suricata zeek); fi
        if has_component siem; then units+=(elasticsearch logstash kibana); fi
        if has_component edr; then units+=(wazuh-manager); fi
        if has_component monitor; then units+=(prometheus grafana-server); fi
        for u in "${units[@]}"; do
            printf '    - %-16s: %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
        done
    else
        echo -e "    systemd nicht aktiv - es wurden KEINE Dienste gestartet."
    fi
    echo ""
    echo -e "  Zugriff:"
    if has_component siem; then
        echo -e "    - Kibana/Elasticsearch lauschen nur auf 127.0.0.1 - per SSH-Tunnel:"
        echo -e "        ssh -L 5601:127.0.0.1:5601 <user>@<host>   ->  http://localhost:5601"
    fi
    if has_component edr; then echo -e "    - Wazuh-API  : https://<host>:55000 (Agenten: 1514/1515)"; fi
    if has_component monitor; then echo -e "    - Grafana    : http://<host>:3000 | Prometheus: http://<host>:9090"; fi
    echo -e "    - SSH/Management sind nur aus dem LAN bzw. aus privaten Netzen erreichbar."
    echo ""
    echo -e "  ${C_YELLOW}Naechste Schritte:${C_OFF}"
    echo -e "    1. Zugangsdaten: ${CRED_FILE} (nur root) - sicher ablegen, dann loeschen"
    echo -e "    2. Wazuh-Agenten registrieren: config/wazuh/enroll-agent.sh"
    echo -e "    3. Dashboards in Grafana pruefen (b3nsecu-Folder)"
    if [[ ${#WARNINGS[@]} -gt 0 ]]; then
        echo ""
        echo -e "  ${C_YELLOW}Warnungen (${#WARNINGS[@]}):${C_OFF}"
        printf '    ! %s\n' "${WARNINGS[@]}"
    fi
    echo ""
    echo -e "${C_GREEN}===============================================================${C_OFF}"
}

#===============================================================================
# Hauptprogramm
#===============================================================================
main() {
    # Traps erst hier: beim source (Tests) bleibt die aufrufende Shell unberuehrt
    trap 'echo "FEHLER in Zeile $LINENO: $BASH_COMMAND" >&2' ERR
    trap '[[ -t 2 ]] && printf "\033[?25h" >&2' EXIT
    # "su" ohne "-" laesst /usr/sbin weg (nft, sshd, sysctl)
    export PATH="$PATH:/usr/sbin:/sbin"

    # curl|bash-Fallstrick: stdin ist die PIPE (vom curl), kein Terminal!
    # Fuer den interaktiven Modus stdin vom Terminal (/dev/tty) umleiten.
    if [[ $# -eq 0 ]] && [[ ! -t 0 ]]; then
        # -r /dev/tty ist auch ohne Kontroll-Terminal wahr - nur echtes Oeffnen zeigt es
        { : </dev/tty; } 2>/dev/null \
            || die "Kein TTY verfuegbar. Nutze: curl ... | bash -s -- --profile=<name>"
        exec 0</dev/tty
        log "curl|bash erkannt - Interaktion ueber Terminal."
    fi

    # Interaktiv wenn: kein Argument (und jetzt TTY)
    if [[ $# -eq 0 ]]; then
        select_profiles
        normalize_selection
        select_interfaces
    else
        # CLI-Argumente
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --profile=*)    SELECTED+=("${1#*=}") ;;
                --iface-wan=*)  IFACE_WAN="${1#*=}" ;;
                --iface-lan=*)  IFACE_LAN="${1#*=}" ;;
                --ssh-from=*)   SSH_FROM="${1#*=}"
                                valid_cidr "$SSH_FROM" \
                                    || die "Ungueltige --ssh-from-Adresse: $SSH_FROM (IPv4/IPv6-Adresse oder -Netz, kein /0)" ;;
                --no-security)  INSTALL_SECURITY_TOOLS="no" ;;
                --ips-fail-closed) IPS_FAIL_CLOSED="yes" ;;
                --help|-h)      usage; exit 0 ;;
                *) die "Unbekanntes Argument: $1 (siehe --help)" ;;
            esac
            shift
        done
        normalize_selection
        # Ohne --iface-*: Default-Route als WAN, LAN = WAN (z.B. Preseed-Aufruf)
        IFACE_WAN="${IFACE_WAN:-$(detect_primary_iface)}"
        IFACE_LAN="${IFACE_LAN:-$IFACE_WAN}"
    fi

    # Interface-Namen landen in nftables/sysctl/systemd-Dateien - streng pruefen
    if has_component firewall || has_component sensor; then
        [[ -n "$IFACE_WAN" ]] || die "Kein WAN-Interface erkannt. Nutze --iface-wan=<name>."
        local x
        for x in "$IFACE_WAN" "$IFACE_LAN"; do
            valid_iface "$x" || die "Ungueltiges oder unbekanntes Interface: '$x'"
        done
    fi
    if has_component firewall; then
        if [[ "$IFACE_WAN" != "$IFACE_LAN" ]]; then
            GATEWAY="yes"
        else
            warn "Firewall-Profil mit nur einem Interface (${IFACE_WAN}): kein Routing/NAT/IPS, Suricata als IDS."
        fi
    fi

    # Root/Benutzer-Erkennung (curl|bash-kompatibel: kein exec-self-trick)
    if [[ $EUID -eq 0 ]]; then
        log "Laeufe als root."
    elif command -v sudo >/dev/null 2>&1; then
        log "Laeufe als Benutzer - nutze sudo fuer privilegierte Befehle."
        SUDO="sudo"
    else
        die "Weder root noch sudo verfuegbar. Bitte als root oder mit sudo starten."
    fi

    check_system
    setup_repos
    install_base
    # Firewall + Haertung VOR allen Diensten: nichts lauscht je ungefiltert
    setup_nftables
    task_harden
    [[ "$INSTALL_SECURITY_TOOLS" == "yes" ]] && install_security_tools

    # Alle gewaehlten Komponenten nacheinander installieren
    local task
    for task in "${SELECTED[@]}"; do
        case "$task" in
            firewall|sensor) task_firewall "$task" ;;
            siem)     task_siem ;;
            edr)      task_edr ;;
            monitor)  task_monitor ;;
        esac
    done

    show_summary
    [[ -z "$INCOMPLETE" ]] || die "Installation UNVOLLSTAENDIG:${INCOMPLETE} - Ursache beheben und Installer erneut starten."
}

# main nur bei DIREKTER Ausfuehrung (nicht beim source fuer Tests).
# BASH_SOURCE ist bei "curl | bash" leer; exit, weil bash sonst nach dem
# exec 0</dev/tty weitere Befehle vom Terminal lesen wuerde.
if [[ "${BASH_SOURCE[0]:-$0}" == "${0}" ]]; then
    main "$@"
    exit
fi
