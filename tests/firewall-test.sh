#!/usr/bin/env bash
# Die Variablen (GATEWAY, IFACE_*, SSH_FROM, ...) liest das gesourcte install.sh
# shellcheck disable=SC2034
#===============================================================================
# Firewall-/Validierungs-Test install.sh (ohne root, ohne Netz)
# Sourced install.sh und prueft Regelsatz-Erzeugung, Eingabe-Pruefungen und
# die Dienst-Konfiguration, die der Installer schreibt.
#===============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../install.sh
source "$ROOT/install.sh"
set +e
fail=0

pass() { echo "PASS: $1"; }
bad()  { echo "FAIL: $1" >&2; fail=1; }
has()    { if [[ "$2" == *"$3"* ]]; then pass "$1"; else bad "$1 (fehlt: $3)"; printf '%s\n' "$2" >&2; fi; }
hasnt()  { if [[ "$2" != *"$3"* ]]; then pass "$1"; else bad "$1 (unerwartet: $3)"; fi; }
ok_rc()  { if "${@:2}" >/dev/null 2>&1; then pass "$1"; else bad "$1"; fi; }
bad_rc() { if "${@:2}" >/dev/null 2>&1; then bad "$1"; else pass "$1"; fi; }

# --- Regelsatz: Gateway ---------------------------------------------------------
GATEWAY=yes IFACE_WAN=wan0 IFACE_LAN=lan0 SSH_FROM="" IPS_FAIL_CLOSED=no
rs="$(nft_ruleset)"
has   "Gateway: Management nur vom LAN-Interface" "$rs" 'iifname "lan0" tcp dport'
hasnt "Gateway: keine Freigabe 'alles ausser WAN'" "$rs" 'iifname != '
hasnt "Prometheus 9090 nicht freigegeben" "$rs" '9090'
hasnt "node-exporter 9100 nicht freigegeben" "$rs" '9100'
has   "IPS standardmaessig mit bypass (fail-open, dokumentiert)" "$rs" 'queue flags bypass to 0'
has   "ICMP vom WAN begrenzt" "$rs" 'limit rate'

IPS_FAIL_CLOSED=yes
rs="$(nft_ruleset)"
has   "IPS fail-closed: Queue ohne bypass" "$rs" 'queue to 0'
hasnt "IPS fail-closed: kein bypass" "$rs" 'queue flags bypass'

# --- Regelsatz: Host ------------------------------------------------------------
GATEWAY=no IFACE_WAN=eth0 IFACE_LAN=eth0 SSH_FROM="203.0.113.7" IPS_FAIL_CLOSED=no
rs="$(nft_ruleset)"
has   "Host: Management nur aus privaten Netzen" "$rs" 'ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport'
hasnt "Host: 9090/9100 nicht freigegeben" "$rs" '9100'
has   "Host: --ssh-from wird als SSH-Regel uebernommen" "$rs" 'ip saddr 203.0.113.7 tcp dport 22 accept'

# Syntax mit echtem nft pruefen, falls moeglich (eigener User-/Netz-Namespace oder sudo -n)
nft_check=""
if command -v nft >/dev/null; then
    if command -v unshare >/dev/null && unshare -rn true 2>/dev/null; then nft_check="unshare -rn nft"
    elif sudo -n nft --version >/dev/null 2>&1; then nft_check="sudo -n nft"; fi
fi
if [[ -n "$nft_check" ]]; then
    for gw in yes no; do
        GATEWAY=$gw IFACE_WAN=wan0 IFACE_LAN=lan0 SSH_FROM="2001:db8::/48"
        f="$(mktemp)"; nft_ruleset > "$f"
        # shellcheck disable=SC2086
        ok_rc "nft -c akzeptiert den Regelsatz (gateway=$gw)" $nft_check -c -f "$f"
        rm -f "$f"
    done
else
    echo "SKIP: nft -c (weder unprivilegierter Namespace noch sudo -n verfuegbar)"
fi

# --- --ssh-from ----------------------------------------------------------------
for a in 192.168.1.10 10.0.0.0/8 203.0.113.0/24 2001:db8::1 2001:db8::/48 fe80::1/64; do
    ok_rc "ssh-from gueltig: $a" valid_cidr "$a"
done
for a in abc.de dead.beef 10.0.0.0/0 10.0.0.0/00 0.0.0.0/0 ::/0 300.1.1.1 1.2.3 \
         10.0.0.1/33 2001:db8::/129 "" "1.2.3.4 5.6.7.8" "1.2.3.4;" ; do
    bad_rc "ssh-from abgelehnt: '$a'" valid_cidr "$a"
done

# --- Interface-Namen -----------------------------------------------------------
ok_rc  "Interface lo ist gueltig" valid_iface lo
for x in . .. "" "a b" "eth0;rm" verylonginterfacename0 does-not-exist0; do
    bad_rc "Interface abgelehnt: '$x'" valid_iface "$x"
done

# --- Monitoring: nur localhost ---------------------------------------------------
t="$(mktemp -d)"
SUDO="" write_monitor_defaults "$t"
has "Prometheus lauscht nur auf 127.0.0.1" "$(cat "$t/etc/default/prometheus")" \
    '--web.listen-address=127.0.0.1:9090'
has "node-exporter lauscht nur auf 127.0.0.1" "$(cat "$t/etc/default/prometheus-node-exporter")" \
    '--web.listen-address=127.0.0.1:9100'
rm -rf "$t"

# --- Suricata-Unit: Neustart bei Absturz ----------------------------------------
ov="$(suricata_override "-q 0")"
has "Suricata: Restart=on-failure" "$ov" 'Restart=on-failure'
has "Suricata: ExecStart mit Argumenten" "$ov" 'ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0'

# --- ISO / Firstboot -------------------------------------------------------------
bd="$(cat "$ROOT/build-distro.sh")"
unit="$(cat "$ROOT/preseed/b3nsecu-firstboot.service")"
late="$(cat "$ROOT/preseed/b3nsecu-late.sh")"
fbnft="$ROOT/preseed/b3nsecu-firstboot.nft"
hasnt "Live-Image aktiviert Prometheus/node-exporter nicht" "$bd" 'enable prometheus'
has   "Live-Image bekommt den Erststart-Regelsatz" "$bd" 'includes.chroot/etc/nftables.conf'
has   "ISO enthaelt das Build-Profil" "$bd" 'b3nsecu/profile'
has   "Build-Profil wird geprueft" "$bd" 'Unbekanntes Profil'
has   "Alte siem.list.chroot wird entfernt" "$bd" 'rm -f config/package-lists/siem.list.chroot'
hasnt "install.sh-Kopie auf die ISO wird nicht verschluckt" "$bd" 'install.sh" config/includes.binary/b3nsecu/ 2>/dev/null || true'
hasnt "Firstboot: Profil nicht fest verdrahtet" "$unit" '--profile=full'
has   "Firstboot: Profil aus der ISO" "$unit" '/opt/b3nsecu/profile'
has   "late.sh: Erststart-Regelsatz ins Zielsystem" "$late" 'b3nsecu-firstboot.nft'
has   "late.sh: nftables aktiviert" "$late" 'systemctl enable nftables'
if [[ -f "$fbnft" ]]; then
    fb="$(cat "$fbnft")"
    has   "Erststart-Regelsatz: input policy drop" "$fb" 'policy drop'
    has   "Erststart-Regelsatz: SSH nur aus privaten Netzen" "$fb" '192.168.0.0/16 } tcp dport 22 accept'
    hasnt "Erststart-Regelsatz: keine Monitoring-Ports" "$fb" '9100'
    if [[ -n "$nft_check" ]]; then
        # shellcheck disable=SC2086
        ok_rc "nft -c akzeptiert den Erststart-Regelsatz" $nft_check -c -f "$fbnft"
    fi
else
    bad "preseed/b3nsecu-firstboot.nft fehlt"
fi

# --- Repo-Schluessel: nur mit passendem Fingerprint ------------------------------
if command -v gpg >/dev/null; then
    kd="$(mktemp -d)"; mkdir -m 700 "$kd/gnupg"
    GNUPGHOME="$kd/gnupg" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
        --quick-gen-key "b3nsecu test <t@example.invalid>" ed25519 sign never 2>/dev/null
    tfpr="$(GNUPGHOME="$kd/gnupg" gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')"
    GNUPGHOME="$kd/gnupg" gpg --armor --export > "$kd/key.asc" 2>/dev/null
    SUDO="" fetch_repo_key "file://$kd/key.asc" "$tfpr" "$kd/ok.gpg" >/dev/null 2>&1
    if [[ -s "$kd/ok.gpg" ]]; then pass "Schluessel mit passendem Fingerprint wird installiert"
    else bad "Schluessel mit passendem Fingerprint wird installiert"; fi
    ( SUDO="" fetch_repo_key "file://$kd/key.asc" "0000000000000000000000000000000000000000" "$kd/bad.gpg" ) >/dev/null 2>&1
    rc=$?
    if [[ $rc -ne 0 && ! -e "$kd/bad.gpg" ]]; then pass "Falscher Fingerprint: Abbruch, kein Keyring"
    else bad "Falscher Fingerprint: Abbruch, kein Keyring (rc=$rc)"; fi
    gpgconf --homedir "$kd/gnupg" --kill gpg-agent 2>/dev/null
    rm -rf "$kd"
else
    echo "SKIP: gpg fehlt"
fi
for s in install.sh build-distro.sh config/wazuh/enroll-agent.sh; do
    n="$(grep -c -- '--dearmor' "$ROOT/$s")"
    if [[ "$n" -le 1 ]]; then pass "$s: --dearmor nur im Fingerprint-Helfer ($n)"
    else bad "$s: --dearmor $n-mal - ungepruefte Schluessel-Downloads?"; fi
done
has "Fingerprint Elastic hinterlegt" "$(cat "$ROOT/install.sh")" '46095ACC8548582C1A2699A9D27D666CD88E42B4'
has "Fingerprint Wazuh im Agent-Skript" "$(cat "$ROOT/config/wazuh/enroll-agent.sh")" '0DCFCA5547B19D2A6099506096B3EE5F29111145'
has "Fingerprints im ISO-Build" "$(cat "$ROOT/build-distro.sh")" 'B53AE77BADB630A683046005963FA27710458545'

# --- Wazuh: Wiederholungslauf stoppt keinen funktionierenden Manager ------------
wt="$(mktemp -d)"
sleep() { :; }
SYSTEMCTL_LOG="$wt/systemctl.log"
systemctl() { echo "$*" >> "$SYSTEMCTL_LOG"; }
curl() { return 0; }   # Login wazuh/wazuh scheitert (Passwort frueher geaendert)
SUDO="" CRED_FILE="$wt/cred.txt" CRED_INIT=no B3N_STATE_DIR="$wt/state" INCOMPLETE=""
set_wazuh_api_pass >/dev/null 2>&1
if grep -q "disable --now wazuh-manager" "$SYSTEMCTL_LOG" 2>/dev/null && [[ "$INCOMPLETE" == *wazuh* ]]; then
    pass "Erstinstallation ohne gesetztes Passwort: Manager gestoppt"
else bad "Erstinstallation ohne gesetztes Passwort: Manager gestoppt"; fi
: > "$SYSTEMCTL_LOG"; mkdir -p "$wt/state"; touch "$wt/state/wazuh-api-pass-set"
CRED_INIT=no INCOMPLETE=""
set_wazuh_api_pass >/dev/null 2>&1
if ! grep -q "disable" "$SYSTEMCTL_LOG" 2>/dev/null && [[ -z "$INCOMPLETE" ]]; then
    pass "Wiederholungslauf (Passwort schon gesetzt): Manager laeuft weiter"
else bad "Wiederholungslauf (Passwort schon gesetzt): Manager laeuft weiter"; fi
rm -f "$wt/state/wazuh-api-pass-set"
curl() { if [[ " $* " == *" -w "* ]]; then echo 200; else echo "aaa.bbb.ccc"; fi; cat >/dev/null 2>&1 || true; }
CRED_INIT=no INCOMPLETE=""
set_wazuh_api_pass >/dev/null 2>&1
if [[ -f "$wt/state/wazuh-api-pass-set" ]]; then pass "Erfolgreich gesetztes Passwort hinterlaesst Marker"
else bad "Erfolgreich gesetztes Passwort hinterlaesst Marker"; fi
# Zugangsdaten: aeltere Sicherung wird nicht ueberschrieben
printf 'alt1\n' > "$wt/cred.txt"; CRED_INIT=no; save_cred "x" >/dev/null 2>&1
printf 'alt2\n' >> "$wt/cred.txt"; CRED_INIT=no; save_cred "y" >/dev/null 2>&1
if grep -rqs '^alt1' "$wt"/cred.txt.*; then pass "Zugangsdaten-Sicherungen bleiben erhalten"
else bad "Zugangsdaten-Sicherungen bleiben erhalten"; fi
unset -f curl systemctl sleep

# --- Wazuh: Enrollment ohne Passwortpflicht ist kein Erfolg ----------------------
printf '<auth>\n  <use_password>no</use_password>\n</auth>\n' > "$wt/ok.conf"
printf '<auth>\n</auth>\n' > "$wt/kaputt.conf"
ok_rc  "authd-Passwortpflicht wird gesetzt" env SUDO="" bash -c "source '$ROOT/install.sh'; enable_authd_password '$wt/ok.conf'"
has    "ossec.conf: use_password yes" "$(cat "$wt/ok.conf")" '<use_password>yes</use_password>'
bad_rc "Ohne use_password-Eintrag: Fehler statt Warnung" env SUDO="" bash -c "source '$ROOT/install.sh'; enable_authd_password '$wt/kaputt.conf'"
rm -rf "$wt"

# --- Passwoerter nicht in argv ---------------------------------------------------
ea="$(cat "$ROOT/config/wazuh/enroll-agent.sh")"
hasnt "enroll-agent.sh: Passwort nicht als 3. Argument" "$ea" 'PASS="${WAZUH_ENROLL_PASS:-${3:-}}"'
hasnt "install.sh: Hinweis empfiehlt kein Passwort-Argument" "$(cat "$ROOT/install.sh")" '<GRUPPE> <PASSWORT>'
has   "grafana-cli bekommt das Passwort per stdin" "$(cat "$ROOT/install.sh")" '--password-from-stdin'
has   "Agent-Registrierung prueft die Verbindung zum Manager" "$ea" "status='connected'"

# --- Keine oeffentlich bekannten Passwoerter --------------------------------------
pre="$(cat "$ROOT/preseed/b3nsecu-preseed.cfg")"
hook="$(cat "$ROOT/hooks-live/live-autologin.hook.chroot")"
hasnt "Preseed enthaelt keinen festen Passwort-Hash" "$pre" 'password $6$'
has   "Preseed hat Platzhalter fuer den Build-Hash" "$pre" '@B3NSECU_PASSWORD_HASH@'
has   "ISO-Build erzeugt Passwort-Hash pro Build" "$bd" 'openssl passwd -6'
has   "ISO-Build ersetzt den Platzhalter" "$bd" '@B3NSECU_PASSWORD_HASH@'
hasnt "Live-Image: kein bekanntes root-Passwort" "$hook" 'root:b3nsecu'
has   "Live-Image: root gesperrt" "$hook" 'passwd -l root'

hasnt "IPv6-Forwarding aus (kein v6-Routing/PD/Anti-Spoofing konfiguriert)" "$(cat "$ROOT/install.sh")" 'net.ipv6.conf.all.forwarding = 1'
has   "Zeek im Gateway-Modus am LAN (vor dem NAT)" "$(cat "$ROOT/install.sh")" 'zeek_if="$IFACE_LAN"'
has   "Zeek-Interface wird nach dem sed geprueft" "$(cat "$ROOT/install.sh")" 'grep -qx "interface=${zeek_if}"'

exit "$fail"
