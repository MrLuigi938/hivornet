#!/bin/sh
# shellcheck disable=SC2086  # $DC ist absichtlich ungequotet ("docker compose")
# Hivornet stoppen und entfernen.
#   sh uninstall.sh          Container entfernen, Daten behalten
#   sh uninstall.sh --purge  zusätzlich alle Daten löschen (Datenbank, Cowrie-Logs, Downloads)
set -eu
cd "$(dirname "$0")"
# shellcheck source=tools/common.sh
. ./tools/common.sh
find_compose

if [ "${1:-}" = "--purge" ]; then
  printf '%s' "$(L "Wirklich ALLE Hivornet-Daten löschen? Das kann nicht rückgängig gemacht werden. [ja/nein] " "Really delete ALL Hivornet data? This cannot be undone. [yes/no] ")"
  read -r answer
  [ "$answer" = "$(L ja yes)" ] || { L "Abgebrochen." "Cancelled."; echo; exit 1; }
  $DC --profile cowrie down -v --rmi local
  say "$(L "Hivornet und alle Daten entfernt. Die Datei .env und der Ordner backups liegen noch hier." "Hivornet and all data removed. The .env file and the backups folder are still here.")"
else
  $DC --profile cowrie down
  say "$(L "Hivornet gestoppt. Daten bleiben erhalten (Neustart: $DC up -d)." "Hivornet stopped. Your data is kept (restart: $DC up -d).")"
fi
if [ "$(id -u)" = "0" ] && iptables -S HIVORNET-OUT >/dev/null 2>&1; then
  say "$(L "Hinweis: Die Netzsperre ist noch aktiv. Entfernen mit" "Note: the network lock is still active. Remove it with"): sudo sh tools/firewall.sh remove"
fi
