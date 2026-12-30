#!/bin/sh
# shellcheck disable=SC2086  # $DC ist absichtlich ungequotet ("docker compose")
# Hivornet aktualisieren. Sichert vorher die Datenbank; Daten und Einstellungen bleiben erhalten.
#   sh update.sh             neuen Code holen (falls Git), neu bauen, neu starten
# Zurückrollen: git checkout <alte Version> && sh update.sh  (Backups unter ./backups)
set -eu
umask 077
cd "$(dirname "$0")"
# shellcheck source=tools/common.sh
. ./tools/common.sh
find_compose

say "$(L "Aktuelle Version" "Current version"): $($DC exec -T hive /hive version 2>/dev/null || L unbekannt unknown)"
if $DC ps --status running hive 2>/dev/null | grep -q hive; then
  say "$(L "Sichere die Datenbank ..." "Backing up the database ...")"
  sh tools/backup.sh || die "$(L "Backup fehlgeschlagen, Update abgebrochen." "Backup failed, update cancelled.")"
fi

if [ -d .git ] && command -v git >/dev/null 2>&1; then
  if git symbolic-ref -q HEAD >/dev/null; then
    git pull --ff-only
  else # nach "git checkout <Version>": genau diese Version bauen
    say "$(L "Feste Version ausgecheckt, es wird nichts geholt" "Fixed version checked out, nothing is pulled")"
  fi
  say "$(L "Code-Stand" "Code version"): $(git describe --tags --always 2>/dev/null || git rev-parse --short HEAD)"
fi
# Versionsnummer in .env nachziehen: sonst zeigen Bilder und UI nach dem Update weiter die alte
NEWVER=$(sed -n 's/^HIVORNET_VERSION=//p' .env.example | head -n 1)
if [ -f .env ] && [ -n "$NEWVER" ] && [ "$(env_get HIVORNET_VERSION)" != "$NEWVER" ]; then
  env_set HIVORNET_VERSION "$NEWVER"
fi
$DC pull cowrie janitor 2>/dev/null || true
$DC build --pull
# Geänderte Netzwerk-Einstellungen (z. B. fester Bridge-Name hv-ingest seit 0.7) lassen sich
# nicht im laufenden Betrieb übernehmen: dann einmal alles stoppen (Daten bleiben) und neu starten.
if ! $DC up -d; then
  say "$(L "Netze werden neu angelegt ..." "Recreating the networks ...")"
  $DC down
  $DC up -d
fi
$DC ps
say "$(L "Netzsperre danach neu setzen (deckt seit 0.7 auch das interne Netz hv-ingest ab)" "Now set up the network lock again (since 0.7 it also covers the internal network hv-ingest)"): sudo sh tools/firewall.sh"
say "$(L "Neue Version" "New version"): $($DC exec -T hive /hive version 2>/dev/null || L unbekannt unknown)"
