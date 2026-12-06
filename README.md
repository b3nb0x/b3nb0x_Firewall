# b3nb0x Firewall – Security Appliance

Debian-13-basierter Security-Stack: NGFW + IDS/IPS + SIEM + EDR + Monitoring.

## 🚀 Schnellstart (curl to shell)

```bash
curl -fsSL https://raw.githubusercontent.com/b3nb0x/b3nb0x_Firewall/main/install.sh | bash
```

**Sicherer** – auf einen Release-Tag festlegen und die Prüfsumme vergleichen:

```bash
curl -fsSLO https://raw.githubusercontent.com/b3nb0x/b3nb0x_Firewall/vX.Y.Z/install.sh
echo "<sha256>  install.sh" | sha256sum -c - && bash install.sh
```

`main` kann sich jederzeit ändern; mit Tag + Prüfsumme läuft genau der Stand,
den du geprüft hast.

Das Script erkennt automatisch:
- **Root vs. Benutzer** (sudo-Fallback, curl|bash-kompatibel)
- **Netzwerk-Interfaces** (interaktive Auswahl mit IP-Anzeige)
- **Debian-Version** (getestet auf 13.7 / trixie)

## 📋 Profile

| Profil      | Inhalt                                             |
|-------------|----------------------------------------------------|
| `firewall`  | nftables + Suricata + Zeek – Gateway-Modus bei zwei Interfaces, sonst Host-Modus |
| `sensor`    | Suricata IDS (af-packet) + Zeek, kein Routing (SPAN-Port) |
| `siem`      | Elasticsearch + Logstash + Kibana                  |
| `edr`       | Wazuh Manager (FIM-Realtime aktiviert)             |
| `monitor`   | Prometheus + Grafana (mit provisioniertem Dashboard) |
| `full`      | Alles oben                                         |

Voraussetzung: Debian 13 mit systemd. Jedes Profil schreibt ein
nftables-Regelwerk, härtet SSH (`/etc/ssh/sshd_config.d/00-b3nsecu.conf`) und
schaltet den SSH-Passwort-Login nur ab, wenn ein `authorized_keys` existiert.

## 🧱 Firewall-Modi

| Modus     | Wann                                                    | Verhalten |
|-----------|---------------------------------------------------------|-----------|
| `gateway` | Profil `firewall` mit zwei verschiedenen Interfaces     | Routing + NAT, Suricata als Inline-IPS (NFQUEUE, fail-open; `--ips-fail-closed` möglich); SSH und Management-Ports (1514, 1515, 3000, 55000) nur vom LAN-Interface |
| `host`    | alle anderen Fälle, auch `firewall` mit nur einem Interface | kein Routing/NAT, Suricata nur als IDS; SSH und Management-Ports (1514, 1515, 3000, 55000) nur aus privaten Quellnetzen |

Das Regelwerk wird **sofort geladen**: neue eingehende Verbindungen am WAN
werden ab dann blockiert. Damit du dich bei einer Installation per SSH nicht
aussperrst, bleibt SSH zusätzlich von der Adresse der laufenden SSH-Sitzung
erlaubt; mit `--ssh-from=<IP oder Netz>` legst du die Quelle selbst fest (nur IPv4/IPv6-Adresse
oder -Netz, keine Hostnamen, kein `/0`). Kibana (5601), Elasticsearch (9200), Prometheus (9090)
und node-exporter (9100) lauschen nur auf 127.0.0.1 – Zugriff per SSH-Tunnel:

```bash
ssh -L 5601:127.0.0.1:5601 <user>@<appliance>
# dann im Browser: http://127.0.0.1:5601
```

## 🔧 Direkter Aufruf (non-interactive)

```bash
# Firewall-Gateway:
bash install.sh --profile=firewall --iface-wan=ens18 --iface-lan=ens19

# SIEM-Server:
bash install.sh --profile=siem

# EDR-Zentrale:
bash install.sh --profile=edr

# Ohne Security-Tools:
bash install.sh --profile=monitor --no-security

# SIEM auf einem Server mit öffentlicher IP, SSH nur von der eigenen Adresse:
bash install.sh --profile=siem --ssh-from=203.0.113.7

# Gateway, bei dem ohne laufendes IPS nichts durchgehen darf:
bash install.sh --profile=firewall --iface-wan=ens18 --iface-lan=ens19 --ips-fail-closed
```

## 📦 Enthaltene Pakete

**Basis (immer):** curl, wget, git, vim, tmux, htop, ncdu, lsof, strace,
sysstat, tcpdump, nmap, mtr, traceroute, dnsutils, net-tools, ethtool,
jq, tree, rsync, chrony, unattended-upgrades

**Security (optional, `--no-security` zum Überspringen):**
fail2ban (SSH-Schutz vorkonfiguriert), clamav, yara, lynis, rkhunter

## 🌐 Ports & Dienste

| Layer     | Tool              | Port             |
|-----------|-------------------|------------------|
| Firewall  | nftables          | –                |
| IDS/IPS   | Suricata 7.x      | – (NFQUEUE nur im Gateway-Modus, sonst af-packet) |
| NTA       | Zeek              | –                |
| SIEM      | Elasticsearch 8.x | 9200 (nur 127.0.0.1, SSH-Tunnel) |
| Dashboards| Kibana            | 5601 (nur 127.0.0.1, SSH-Tunnel) |
| EDR       | Wazuh Manager     | 55000 (API), 1514/1515 (Agenten) – nur private Quellnetze |
| Metrics   | Prometheus        | 9090, 9100 (node-exporter) – nur 127.0.0.1 (Grafana/SSH-Tunnel) |
| Visuals   | Grafana           | 3000 – Gateway: nur LAN-Interface, Host: nur private Quellnetze |
| Zugang    | SSH               | 22 – nur private Quellnetze |

## 🛡️ IPS-Modus (nur Gateway-Modus)

Erlaubter Forward-Traffic geht per nftables `queue` an Suricata. Blockiert wird
nur, was in `/etc/suricata/drop.conf` steht (ET drop/compromised/ciarmy/malware),
alles andere erzeugt nur Alerts. Läuft Suricata nicht, wird standardmäßig ungeprüft
durchgelassen (`bypass`, fail-open) – damit das Internet bei einem Suricata-Absturz
nicht wegfällt. systemd startet Suricata nach einem Absturz neu (`Restart=on-failure`);
scheitern Regel-Download oder Start, meldet der Installer „UNVOLLSTÄNDIG“. Mit
`--ips-fail-closed` wird ohne laufendes Suricata gar nicht weitergeleitet.
Fehler der täglichen Regel-Aktualisierung: `journalctl -t b3nsecu-suricata-update`.
Nach Änderungen an `drop.conf`:
`sudo suricata-update && sudo systemctl restart suricata`.

## 🔐 Zugangsdaten

Alle Passwörter werden generiert und in `/root/b3nsecu-credentials.txt`
(nur root lesbar) abgelegt: Elasticsearch/Kibana (`elastic`), Grafana (`admin`),
Wazuh-API (`wazuh`, `wazuh-wui`) und das Wazuh-Agent-Enrollment-Passwort.
Logstash und Grafana greifen mit eigenen, eingeschränkten Konten auf
Elasticsearch zu (`logstash_writer`, `grafana_reader`).

Lässt sich ein Standard-Login (Wazuh-API, Grafana) nicht ersetzen, wird der
betroffene Dienst gestoppt und der Installer endet mit Fehler.

- **ISO / Preseed:** Der Stack wird erst beim **ersten Boot** installiert
  (`b3nsecu-firstboot.service`, Log: `/var/log/b3nsecu-install.log`); bis dahin
  gibt es keine Credentials-Datei.
- **Admin-Passwort (`b3nsecu`):** `build-distro.sh` erzeugt es pro Build zufällig
  und legt es in `images/b3nsecu-<VERSION>-amd64.credentials` ab (nur root);
  eigenes Passwort: `B3NSECU_PASSWORD_HASH="$(openssl passwd -6)" sudo -E ./build-distro.sh`.
  Es gilt **nur an der Konsole**; dort wird beim ersten Login ein neues erzwungen.
  SSH-Passwort-Login und Root-Login per SSH sind abgeschaltet
  (`/etc/ssh/sshd_config.d/00-b3nsecu-preseed.conf`).
- **SSH-Key:** an der Konsole anmelden und den Public-Key nach
  `~/.ssh/authorized_keys` legen.
- **Live-System:** `user` mit Autologin und sudo; root ist gesperrt. Der
  Installer entfernt `user` beim Installieren.

## 🔑 Wazuh-Agent anbinden (Client)

```bash
sudo WAZUH_ENROLL_PASS='<passwort>' ./config/wazuh/enroll-agent.sh <MANAGER-IP> [GRUPPE]
# ohne WAZUH_ENROLL_PASS: 3. Argument, sonst Abfrage am Terminal
```

Das Passwort steht auf dem Manager in `/root/b3nsecu-credentials.txt`. Gruppe
ist standardmäßig `linux-agents` (legt der Manager an). Das Script wartet bis
zu 30 s auf die Registrierung und bricht sonst mit Fehler ab. War der Agent
schon installiert, wird die Gruppe nicht geändert.

## 🏗️ Eigene Distro bauen (optional)

```bash
sudo apt install live-build debootstrap git openssl gnupg curl
sudo ./build-distro.sh
# → images/b3nsecu-<VERSION>-amd64.iso
```

**Hinweis:** Der curl|bash-Weg ist der empfohlene Standard. Der Distro-Bau
ist für vorinstallierte Appliances (Preseed in der Installer-initrd); der
Stack-Download beim ersten Boot braucht trotzdem Netz.

## 🧪 Getestet

- **v2.4.0 ist noch NICHT Ende-zu-Ende auf einem echten Debian-13-System
  verifiziert** (weder curl|bash noch ISO/Preseed).
- Die CI prüft: Bash-Syntax, ShellCheck, TUI-Regressionstest, Argument-Tests
  `tests/archives-test.sh` (signed-by im ISO-Build) und `tests/firewall-test.sh` (erzeugte nftables-Regelsätze mit `nft -c`,
  `--ssh-from`-/Interface-Prüfung, localhost-Bind von Prometheus/node-exporter,
  Suricata-Unit, ISO-Erststart-Regelsatz) sowie die Firstboot-Unit per
  `systemd-analyze verify`.
- Frühere Versionen (bis v2.1.x) liefen auf Debian 13.7 in QEMU und Docker.

## 📝 Änderungen in v2.4.1

- **ISO je Profil:** Das Live-Image enthält nur die Pakete seines Profils (z. B. `firewall`:
  Suricata und Zeek, kein Wazuh/Grafana). Bisher lagen `wazuh-manager` und `grafana` in jedem
  ISO, ihre Paketquelle richtete der Erststart aber nur bei `edr` bzw. `monitor` ein: Sie
  bekamen keine Sicherheitsupdates. **Verhaltensänderung** für ISOs mit `firewall`, `sensor`,
  `siem`, `edr` oder `monitor`.

- **ISO-Build:** Jede Fremdquelle (Elastic, Wazuh, Zeek-OBS, Grafana) ist per `signed-by=` an genau
  ihren Schlüssel gebunden. Die Schlüssel liegen nicht mehr global in `/etc/apt/trusted.gpg.d`,
  sondern im Paket `b3nsecu-archive-keyrings` (`/usr/share/keyrings/b3nsecu-iso-*.gpg`), das
  live-build vor dem ersten `apt-get update` installiert. Ein fremder Schlüssel signiert damit nur
  noch seine eigene Quelle.
- **Pinning (ISO und Installer):** Fremdquellen haben die APT-Priorität 100. Sie liefern ihre
  eigenen Pakete und deren Updates, können aber kein gleichnamiges Debian-Paket (z. B. `libc6`,
  `openssl`) ersetzen (`/etc/apt/preferences.d/b3nsecu-fremdquellen`).
- Geprüft mit `tests/archives-test.sh` (CI) und `tests/archives-e2e.sh` (Netz + Docker, gegen die
  echten Quellen in `debian:trixie`: alle vier signiert, Pinning 100, `libc6` von Debian, falscher
  Schlüssel wird abgelehnt). Ein vollständiger `lb build` lief nicht. `build-distro.sh` braucht
  zusätzlich `dpkg-deb`.

## 📝 Änderungen in v2.3.0 / v2.4.0

- **Gateway:** SSH/Management (22, 1514, 1515, 3000, 55000) nur noch vom LAN-Interface, nicht mehr
  von jedem Interface außer WAN. **Verhaltensänderung:** Zugriff über weitere Interfaces (VPN, Gast)
  ist damit gesperrt.
- **Prometheus (9090) und node-exporter (9100)** lauschen nur noch auf 127.0.0.1 und sind aus der
  Firewall-Freigabe entfernt (kein Login).
- **IPS:** Suricata startet nach Absturz neu; fehlgeschlagener Regel-Download oder Start ergibt
  „UNVOLLSTÄNDIG“; Fehler des täglichen Updates im Journal; neue Option `--ips-fail-closed`.
- **Eingaben:** `--ssh-from` nur noch echte IPv4/IPv6-Adressen/-Netze (keine Hostnamen, kein `/0`,
  Oktette ≤ 255); Interfaces `.`/`..` abgelehnt.
- **ICMP/ICMPv6** vom Netz begrenzt (`limit rate`).
- **ISO:** Live-Image und frisch installiertes System haben bis zum Erststart einen Drop-Regelsatz
  statt „alles erlaubt“; Prometheus/node-exporter werden im Live-Image nicht mehr aktiviert; der
  Erststart nutzt das Build-Profil statt immer `full`; Build-Profil wird geprüft; keine
  liegengebliebene `siem.list.chroot`; Kopierfehler brechen den Build ab.
- **Zugangsdaten:** kein Passwort-Hash mehr im Repo (Admin-Passwort pro ISO-Build), root im
  Live-Image gesperrt; Grafana- und Enrollment-Passwörter nicht mehr in der Prozessliste
  (`enroll-agent.sh` nimmt das Passwort nur noch per `WAZUH_ENROLL_PASS` oder Abfrage).
- **Paketquellen:** Signaturschlüssel von Elastic, Wazuh, Grafana und Zeek-OBS werden nur mit
  hinterlegtem Fingerprint übernommen (Installer, ISO-Build, Agent-Skript).
- **Wazuh:** ein zweiter Installer-Lauf stoppt keinen Manager mehr, dessen API-Passwort schon
  gesetzt ist (Marker `/var/lib/b3nsecu/wazuh-api-pass-set`); Zugangsdaten-Sicherungen tragen
  einen Zeitstempel; ohne Enrollment-Passwortpflicht startet der Manager nicht; die
  Agent-Registrierung gilt erst bei `status='connected'` als erfolgreich.
- **Netz:** IPv6-Forwarding aus (es gab weder Prefix Delegation noch v6-Anti-Spoofing); Zeek
  lauscht im Gateway-Modus am LAN statt am WAN (sieht Hosts vor dem NAT).
