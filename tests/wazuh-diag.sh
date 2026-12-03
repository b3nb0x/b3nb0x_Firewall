#!/usr/bin/env bash
#===============================================================================
# b3nsecu Wazuh-Diagnose: Daemons + Listening-Ports pruefen
#===============================================================================
echo "=== Wazuh-Daemon-Prozesse ==="
for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd=$(tr "\0" " " 2>/dev/null < "$d/cmdline")
  [[ "$cmd" == *wazuh* || "$cmd" == *ossec* ]] && echo "  PID $pid: $(echo "$cmd" | head -c 70)"
done

echo ""
echo "=== Listening-Ports ==="
# 55000 = API, 1514 = remoted, 1515 = authd (hex, 4-stellig in /proc/net/tcp{,6})
# Nur LISTEN-Sockets (Status 0A) mit exakt passendem lokalen Port zaehlen.
for port_hex in D6D8 05EA 05EB; do
  if awk -v p=":$port_hex\$" '$4 == "0A" && toupper($2) ~ p { f = 1 } END { exit !f }' \
      /proc/net/tcp6 /proc/net/tcp 2>/dev/null; then
    case $port_hex in
      D6D8) echo "  Port 55000 (API)      : AKTIV" ;;
      05EA) echo "  Port 1514 (remoted)  : AKTIV" ;;
      05EB) echo "  Port 1515 (authd)    : AKTIV" ;;
    esac
  else
    case $port_hex in
      D6D8) echo "  Port 55000 (API)     : inaktiv" ;;
      05EA) echo "  Port 1514 (remoted)  : inaktiv" ;;
      05EB) echo "  Port 1515 (authd)    : inaktiv" ;;
    esac
  fi
done
