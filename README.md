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
| `gateway` | Profil `firewall` mit zwei verschiedenen Interfaces     | Routing + NAT, Suricata als Inline-IPS (NFQUEUE, fail-open) |
| `host`    | alle anderen Fälle, auch `firewall` mit nur einem Interface | kein Routing/NAT, Suricata nur als IDS; SSH und Management-Ports (1514, 1515, 3000, 9090, 9100, 55000) nur aus privaten Quellnetzen |

Das Regelwerk wird **sofort geladen**: neue eingehende Verbindungen am WAN
werden ab dann blockiert. Damit du dich bei einer Installation per SSH nicht
aussperrst, bleibt SSH zusätzlich von der Adresse der laufenden SSH-Sitzung
erlaubt; mit `--ssh-from=<IP oder Netz>` legst du die Quelle selbst fest. Kibana (5601) und Elasticsearch (9200) lauschen nur
auf 127.0.0.1 – Zugriff per SSH-Tunnel:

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
| Metrics   | Prometheus        | 9090, 9100 (node-exporter) – nur private Quellnetze |
| Visuals   | Grafana           | 3000 – nur private Quellnetze |
| Zugang    | SSH               | 22 – nur private Quellnetze |

## 🛡️ IPS-Modus (nur Gateway-Modus)

Erlaubter Forward-Traffic geht per nftables `queue` an Suricata. Blockiert wird
nur, was in `/etc/suricata/drop.conf` steht (ET drop/compromised/ciarmy/malware),
alles andere erzeugt nur Alerts. Läuft Suricata nicht, wird ungeprüft
durchgelassen (`bypass`, fail-open). Nach Änderungen an `drop.conf`:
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
- Das Standard-Passwort (`b3nsecu` / `b3nsecu`) ist öffentlich bekannt und gilt
  **nur an der Konsole**; dort wird beim ersten Login ein neues erzwungen.
  SSH-Passwort-Login und Root-Login per SSH sind abgeschaltet
  (`/etc/ssh/sshd_config.d/00-b3nsecu-preseed.conf`).
- **SSH-Key:** an der Konsole anmelden und den Public-Key nach
  `~/.ssh/authorized_keys` legen.
- **Live-System:** `user/live` (Autologin), `root/b3nsecu` (Wechsel beim ersten
  Login erzwungen).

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
sudo apt install live-build debootstrap git
sudo ./build-distro.sh
# → images/b3nsecu-<VERSION>-amd64.iso
```

**Hinweis:** Der curl|bash-Weg ist der empfohlene Standard. Der Distro-Bau
ist für vorinstallierte Appliances (Preseed in der Installer-initrd); der
Stack-Download beim ersten Boot braucht trotzdem Netz.

## 🧪 Getestet

- **v2.2.0 ist noch NICHT Ende-zu-Ende auf einem echten Debian-13-System
  verifiziert** (weder curl|bash noch ISO/Preseed).
- Die CI prüft nur: Bash-Syntax, ShellCheck, TUI-Regressionstest und
  Argument-Tests (`tests/tui-test.sh`, `tests/args-test.sh`).
- Frühere Versionen (bis v2.1.x) liefen auf Debian 13.7 in QEMU und Docker.
