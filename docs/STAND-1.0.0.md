# Zwischenstand 1.0.0 (29.12.2026)

Arbeitsnotiz für Branch `version-1.0.0`. Vor der Veröffentlichung löschen.

## Fertig
- Übersetzung (de + en, zh, hi, es, ar, fr), Einrichtung, Rundgang, Hilfe, zweiter Faktor, E-Mail
- Köder Next.js, KI-Anwendungen, MongoDB; Audit-Befunde an Hive und Sensor (`audit5_test.go` in beiden Modulen)
- Skripte: feste Werkzeugversionen, signierte Image-Prüfsummen, Netzsperre über systemd, Pi-Updater prüft beide Dienste

## In Arbeit: Köder „loot“ (gestohlene Zugangsdaten)
Entscheidung von Luis: `/.env` direkt sofort ausliefern, Ordner mit 7 bis 12 s Wartezeit, endloses Backup statt
„Bombe“, dazu Verfolgung, Seite „Gestohlene Köder“, Alarm bei Benutzung, falsche Admin-Seite.
- Sensor gebaut, ungeprüft: `honeypot/lootcode.go`, `honeypot/lures_loot.go`. Eigene Tests fehlen (Dekodieren, gültiger
  SSH-Schlüssel, Wartezeit, Tröpfeln, Admin-Anmeldung, HEAD, voller Tarpit).
- Hive fehlt: `lootcode.go` liegt bereit, wird aber noch nicht benutzt. Beim Eingang jedes Ereignis nach Kennungen absuchen
  und `bait_ref` setzen, `baitUsed` darauf erweitern, Tabellen `loot_thefts` und `loot_uses` (Migration 10), Diebstahl aus
  `bait_id`/`bait_file` eintragen, SSH-Schlüssel aus Cowrie zuordnen, `lureExecuted` prüfen, API, Seite, Alarm mit
  „gestohlen am … von …, benutzt von …“. Test, dass beide `lootcode.go` gleich sind.

## Offen
- Rot, weil alte Erwartungen: `TestLureSet`, `TestHTTPBaitFiles` (Sensor) sowie `TestI18nKataloge` (19 Texte und 2 Mehrzahlformen
  je Sprache fehlen nach späteren Textänderungen; dazu kommen die Texte des neuen Köders)
- `api_probe` und `known_exploit` erscheinen auf der Seite Angriffe noch deutsch (`hive/analyze.go`, `serverfelder.js`)
- „Probe“ (Probemodus) in funde.js/settings.js in „Probelauf“ umbenennen: Das Wort heißt sonst Ausspähen
- Browser: Einrichtung bei Erstinstallation, andere Themes, Handybreite, restliche Sprachen
- Audit der neuen Teile (TOTP, E-Mail, i18n, Köder, loot), Abhängigkeiten, staticcheck, govulncheck, 386
- README, ARCHITEKTUR, events.md, CHANGELOG; Hinweis auf Umgebung „release“ mit Freigabe und geschützten Tags auf GitHub
- Übersetzungshilfen: `docs/uebersetzung/` (Pfade in `teile.py` anpassen; Auszug: `I18N_QUELLE=… go test -run TestI18nQuelle .`)
