#!/bin/sh
# shellcheck disable=SC2086  # $DC ist absichtlich ungequotet ("docker compose")
# Hivornet Installation (NAS, Raspberry Pi, Linux-Server mit Docker).
# Verändert am System nichts außer den Docker-Containern in diesem Ordner
# (und, nur wenn du zustimmst, die Firewall-Regeln der Netzsperre).
set -eu
umask 077
cd "$(dirname "$0")"
# shellcheck source=tools/common.sh
. ./tools/common.sh
find_compose

# --- Sprache (nur bei der ersten Installation und nur, wenn jemand am Terminal sitzt) ---
WANT_LANG=${HIVE_LANG:-}
if [ ! -f .env ] && [ -z "$WANT_LANG" ] && [ -t 0 ]; then
  printf 'Sprache / Language:\n  1) Deutsch   2) English   3) 简体中文   4) हिन्दी   5) Español   6) العربية   7) Français\n[1-7] '
  read -r answer
  case "$answer" in 1) WANT_LANG=de ;; 2) WANT_LANG=en ;; 3) WANT_LANG=zh ;; 4) WANT_LANG=hi ;; 5) WANT_LANG=es ;; 6) WANT_LANG="ar" ;; 7) WANT_LANG=fr ;; esac
fi
if [ -n "$WANT_LANG" ]; then [ "$WANT_LANG" = "de" ] && SCRIPT_LANG=de || SCRIPT_LANG=en; fi

# --- .env anlegen ---
NEW_PASSWORD=""
if [ ! -f .env ]; then
  [ -f .env.example ] || die "$(L ".env.example fehlt." ".env.example is missing.")"
  cp .env.example .env
  chmod 600 .env
  NEW_PASSWORD=$(rand 16)
  env_set HIVORNET_TOKEN "$(rand 48)"
  env_set HIVE_ADMIN_PASSWORD "$NEW_PASSWORD"
  # eigener Gerätename je Installation, sonst ließe sich Hivornet am Namen erkennen
  case "$(rand 1)" in [a-iA-I]) kind=srv ;; [j-rJ-R]) kind=nas ;; *) kind=web ;; esac
  env_set COWRIE_HOSTNAME "$kind-$(rand 400 | tr -dc '1-9' | cut -c1-3)"
  [ -z "$WANT_LANG" ] || env_set HIVE_LANG "$WANT_LANG"
  IP=$(lan_ip) # nur private Adressen (tools/common.sh)
  if [ -n "$IP" ]; then
    env_set HIVE_BIND "$IP" # UI nur auf der LAN-Adresse der NAS
  else
    say "$(L "Keine private Heimnetz-Adresse gefunden: Die UI lauscht nur auf 127.0.0.1 (Zugriff z. B. per SSH-Tunnel; HIVE_BIND in .env)." "No private LAN address found: the UI only listens on 127.0.0.1 (use an SSH tunnel, for example; HIVE_BIND in .env).")"
  fi
  say "$(L ".env angelegt (Token und Admin-Passwort erzeugt, UI an ${IP:-127.0.0.1} gebunden)." "Created .env (token and admin password generated, UI bound to ${IP:-127.0.0.1}).")"
else
  say "$(L ".env existiert schon, wird nicht verändert." ".env already exists and is left unchanged.")"
fi

# --- Ports prüfen ---
busy=""
for name in PORT_SSH PORT_TELNET PORT_FTP PORT_HTTP PORT_HTTPS PORT_HTTP_ALT PORT_DOCKER PORT_SSH_TARPIT PORT_MYSQL PORT_REDIS PORT_RAW HIVE_PORT; do
  p=$(env_get "$name")
  [ -n "$p" ] || continue
  if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$p\$"; then
    docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^hivornet-' || busy="$busy $p"
  fi
done
[ -z "$busy" ] || say "$(L "WARNUNG: Diese Ports sind auf diesem Gerät schon belegt:$busy  (in .env ändern)" "WARNING: these ports are already in use on this device:$busy  (change them in .env)")"

# --- Bauen und starten ---
say "$(L "Baue und starte Hivornet (beim ersten Mal einige Minuten) ..." "Building and starting Hivornet (takes a few minutes the first time) ...")"
$DC up -d --build

# --- Startpasswort aus .env entfernen, sobald das Konto angelegt ist ---
if [ -n "$NEW_PASSWORD" ]; then
  i=0
  while [ $i -lt 30 ] && ! $DC logs hive 2>/dev/null | grep -q "Admin-Konto"; do sleep 2; i=$((i+1)); done
  if $DC logs hive 2>/dev/null | grep -q "Admin-Konto"; then
    env_set HIVE_ADMIN_PASSWORD ""
    $DC up -d hive >/dev/null 2>&1 || true # Umgebung ohne Passwort neu setzen
  fi
fi

# --- Netzsperre anbieten ---
if [ "$(id -u)" = "0" ] && [ -t 0 ]; then
  printf '%s' "$(L "Netzsperre für die Honeypot-Container jetzt setzen (dringend empfohlen)? [J/n] " "Set up the network lock for the honeypot containers now (strongly recommended)? [Y/n] ")"
  read -r answer
  case "$answer" in
    n|N|nein|no) say "$(L "Übersprungen. Später: sudo sh tools/firewall.sh" "Skipped. Later: sudo sh tools/firewall.sh")" ;;
    *) if sh tools/firewall.sh apply; then
         # Die Regeln gelten nur bis zum Neustart: mit systemd gleich dauerhaft einrichten
         if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && [ -d /etc/systemd/system ]; then
           sed "s|/opt/hivornet/|$(pwd)/|" tools/hivornet-firewall.service >/etc/systemd/system/hivornet-firewall.service &&
             systemctl daemon-reload && systemctl enable hivornet-firewall >/dev/null 2>&1 &&
             say "$(L "Die Netzsperre wird ab jetzt bei jedem Start gesetzt (Dienst hivornet-firewall)." "The network lock will now be set up at every boot (service hivornet-firewall).")"
         else
           say "$(L "WICHTIG: Nach einem Neustart ist die Netzsperre weg. Trage 'sh $(pwd)/tools/firewall.sh' als Aufgabe beim Hochfahren ein (Synology: Aufgabenplaner, Benutzer root)." "IMPORTANT: the network lock is gone after a reboot. Add 'sh $(pwd)/tools/firewall.sh' as a boot-time task (Synology: Task Scheduler, user root).")"
         fi
       else
         false
       fi || say "$(L "Netzsperre konnte nicht gesetzt werden, siehe README." "The network lock could not be set up, see the README.")" ;;
  esac
fi

# --- Zusammenfassung ---
BIND=$(env_get HIVE_BIND); BIND=${BIND:-127.0.0.1}
PORT=$(env_get HIVE_PORT); PORT=${PORT:-8088}
say ""
say "$(L "Hivornet läuft." "Hivornet is running.")"
say "  Web-UI:      http://$BIND:$PORT   $(L "(nur im Heimnetz, NICHT im Router freigeben)" "(home network only, do NOT expose it on the router)")"
say "  $(L "Benutzer:   " "User:       ") $(env_get HIVE_ADMIN_USER)"
if [ -n "$NEW_PASSWORD" ]; then
  say "  $(L "Passwort:   " "Password:   ") $NEW_PASSWORD"
  say "               $(L "Jetzt notieren: Es steht nicht mehr in .env. Nach dem ersten Login in der UI ändern." "Write it down now: it is no longer in .env. Change it in the UI after the first login.")"
fi
say ""
say "$(L "Im Router weiterleiten (extern -> dieses Gerät, $BIND):" "Forward on your router (external -> this device, $BIND):")"
say "  22 -> $(env_get PORT_SSH)   23 -> $(env_get PORT_TELNET)   21 -> $(env_get PORT_FTP)   80 -> $(env_get PORT_HTTP)   443 -> $(env_get PORT_HTTPS)"
say "  8080 -> $(env_get PORT_HTTP_ALT)   2375 -> $(env_get PORT_DOCKER)   2222 -> $(env_get PORT_SSH_TARPIT)   3306 -> $(env_get PORT_MYSQL)"
say "  6379 -> $(env_get PORT_REDIS)   5900 -> $(env_get PORT_RAW)"
say ""
say "Status:  $DC ps      Logs:  $DC logs -f --tail 50      Backup:  sh tools/backup.sh"
