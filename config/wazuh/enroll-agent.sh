#!/usr/bin/env bash
#===============================================================================
# b3nsecu Wazuh-Agent Enrollment
# Registriert einen Debian-Agenten am b3nsecu Wazuh-Manager.
#
# Nutzung:
#   sudo WAZUH_ENROLL_PASS='...' ./enroll-agent.sh <MANAGER-IP> [GRUPPE]
#   sudo ./enroll-agent.sh 192.168.1.10 linux-agents     # fragt das Passwort ab
#   (Passwort: /root/b3nsecu-credentials.txt auf dem Manager. Nur per ENV
#    WAZUH_ENROLL_PASS oder Abfrage am Terminal - nie als Argument, sonst steht
#    es in der Prozessliste und der Shell-History.)
#===============================================================================
set -euo pipefail

log() { echo -e "\033[0;34m[INFO ]\033[0m $*"; }
warn() { echo -e "\033[0;33m[WARN ]\033[0m $*" >&2; }
ok()  { echo -e "\033[0;32m[ OK  ]\033[0m $*"; }
die() { echo -e "\033[0;31m[FEHLER]\033[0m $*" >&2; exit 1; }

USAGE="Nutzung: [WAZUH_ENROLL_PASS=...] $0 <MANAGER-IP> [GRUPPE]"
MANAGER="${1:?$USAGE}"
GROUP="${2:-linux-agents}"
[[ $# -le 2 ]] || die "Passwort nicht als Argument uebergeben (Prozessliste/History). $USAGE"
PASS="${WAZUH_ENROLL_PASS:-}"

# Paket-Signaturschluessel Wazuh (Herstellerangabe) - vor der Nutzung pruefen
FPR_WAZUH="0DCFCA5547B19D2A6099506096B3EE5F29111145"

[[ $EUID -eq 0 ]] || die "Bitte als root ausfuehren"
# Werte landen per sed in ossec.conf -> nur unkritische Zeichen zulassen
[[ "$MANAGER" =~ ^[A-Za-z0-9.:-]+$ ]] || die "Ungueltige Manager-Adresse: $MANAGER"
[[ "$GROUP" =~ ^[A-Za-z0-9_.-]+$ ]] || die "Ungueltiger Gruppenname: $GROUP"
if [[ -z "$PASS" ]]; then
    { : </dev/tty; } 2>/dev/null || die "Kein Terminal fuer die Passwort-Abfrage. $USAGE"
    read -rsp "Wazuh Enrollment-Passwort: " PASS </dev/tty; echo
fi
[[ -n "$PASS" ]] || die "Enrollment-Passwort fehlt (Manager verlangt es)."

#--- Wazuh-Repo einrichten ------------------------------------------------------
log "Richte Wazuh-Repository ein..."
if [[ ! -f /usr/share/keyrings/wazuh-keyring.gpg ]]; then
    ktmp="$(mktemp -d)"
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$ktmp/key.asc"
    kfpr="$(GNUPGHOME="$ktmp" gpg --batch --show-keys --with-colons "$ktmp/key.asc" 2>/dev/null \
        | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')"
    [[ "$kfpr" == "$FPR_WAZUH" ]] \
        || { rm -rf "$ktmp"; die "Wazuh-Schluessel: Fingerprint ${kfpr:-?} statt ${FPR_WAZUH}"; }
    GNUPGHOME="$ktmp" gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh-keyring.gpg "$ktmp/key.asc"
    rm -rf "$ktmp"
fi
echo "deb [signed-by=/usr/share/keyrings/wazuh-keyring.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list

WAS_INSTALLED=no
dpkg-query -W -f='${db:Status-Abbrev}' wazuh-agent 2>/dev/null | grep -q '^ii' && WAS_INSTALLED=yes

apt-get update -qq
log "Installiere Wazuh-Agent..."
# Offizielle Deployment-Variablen: setzen Manager, Gruppe und authd.pass beim Paket-Setup
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_GROUP="$GROUP" WAZUH_REGISTRATION_PASSWORD="$PASS" \
    apt-get install -y -qq wazuh-agent
[[ "$WAS_INSTALLED" == no ]] \
    || warn "wazuh-agent war bereits installiert - die Gruppe wird NICHT auf '${GROUP}' geaendert."

#--- Manager-Adresse setzen ----------------------------------------------------
log "Konfiguriere Manager: ${MANAGER}"
[[ -f /var/ossec/etc/ossec.conf ]] || die "/var/ossec/etc/ossec.conf fehlt - wazuh-agent nicht korrekt installiert?"
sed -i "s|<address>.*</address>|<address>${MANAGER}</address>|" /var/ossec/etc/ossec.conf

#--- Enrollment-Passwort (auch falls Agent schon installiert war) --------------
# install legt die Datei direkt mit 640 an (kein welt-lesbares Zeitfenster)
install -m 640 -o root -g wazuh /dev/stdin /var/ossec/etc/authd.pass <<< "$PASS"

#--- Dienst starten (mit/ohne systemd) -------------------------------------------
if [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl enable wazuh-agent
    systemctl restart wazuh-agent
else
    # Container/Umgebung ohne systemd: Wazuh-Control direkt nutzen
    /var/ossec/bin/wazuh-control start
fi

#--- Registrierung pruefen ------------------------------------------------------
# Eine nicht leere client.keys reicht nicht: war der Agent schon registriert,
# steht dort ein alter Schluessel - auch bei falschem Manager/Passwort. Erst
# status='connected' im Agent-Status zeigt, dass der Manager ihn angenommen hat.
STATE=/var/ossec/var/run/wazuh-agentd.state
log "Warte auf Verbindung zum Manager (max. 60 s)..."
for _ in {1..60}; do
    [[ -s /var/ossec/etc/client.keys ]] && grep -qs "^status='connected'" "$STATE" && break
    sleep 1
done
[[ -s /var/ossec/etc/client.keys ]] && grep -qs "^status='connected'" "$STATE" \
    || die "Agent nicht mit ${MANAGER} verbunden (Passwort falsch? Ports 1514/1515 am Manager erreichbar? Gruppe '${GROUP}' vorhanden?). Details: /var/ossec/logs/ossec.log, ${STATE}"

ok "Wazuh-Agent installiert und mit dem Manager ${MANAGER} verbunden."
log "Pruefe auf dem Manager: /var/ossec/bin/agent_control -l"
