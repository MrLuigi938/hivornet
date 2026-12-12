# Rasterglas in Hivornet: Bestandsliste und offene Punkte

Stand 12.12.2026, Branch `rasterglas-oidc`. Grundlage: KONZEPT.md des Designsystems (Abschnitt 12).

Rasterglas heißt in der Auswahl **„Standard“** (id `rasterglas`) und gilt für alle Browser ohne eigene Wahl. Das frühere Aussehen „Standard“ ist auf Luis' Wunsch nicht mehr wählbar; es bleibt intern als Rückfall, falls ein Theme nicht lädt, und wer es gemerkt hatte, bekommt den neuen Standard. Leitstand, Kacheln, Taschenformat, Terminal und Weltlage bleiben wählbar.

## Wo was liegt

| Was | Datei |
|---|---|
| Systemdateien, unverändert aus dem Designsystem | `hive/web/rasterglas/` (werte.css, rasterglas.css, bewegung.css, symbole.js, rasterglas.js, grund.js, personal.js, schrift/, bilder/) |
| Hivornet-Teil: Rahmen, Anmeldeseite, Personalisierung, Weltkarte aus Punkten | `hive/web/skins/rasterglas.js` |
| Werte des Standards → Rasterglas, Maße, Schrift ab 14 px | `hive/web/skins/rasterglas.css` |
| Eintrag und Voreinstellung | `hive/web/themes.js` (`DEFAULT_THEME`, Rückfall bei Fehlern immer `standard`) |

Der Teil „Mindestgröße der Schrift“ in `skins/rasterglas.css` ist aus `style.css` erzeugt. Ändert sich dort eine Schriftgröße unter 14 px, muss er neu erzeugt werden.

## Bestandsliste

| Bisher | Danach |
|---|---|
| Farbmodus Dunkel, Hell, wie das System | **geht auf** in „Modus“ der Personalisierung. Wird in beide Richtungen mit dem bisherigen Wert abgeglichen, damit andere Themes und die Karte ihn sehen. Beim ersten Öffnen übernimmt Rasterglas den gemerkten Modus. Solange Rasterglas aktiv ist, fehlt die Karte „Farbmodus“, weil sie doppelt wäre. |
| Theme-Auswahl (Standard, Leitstand, Kacheln, Taschenformat, Terminal, Weltlage) | **bleibt**, „Standard“ ist jetzt Rasterglas; das frühere Aussehen ist nur noch Rückfall (von Luis so entschieden) |
| Eigenes der Themes (Kacheln: Akzent, Anordnung; Terminal: Farbe, CRT; Weltlage: Bereiche) | **bleibt** im jeweiligen Theme |
| Karte im Dashboard: Angriffslinien als Spur | **bleibt** |
| Seite Angriffe: Lagebild oder klassisch | **bleibt** |
| Live-Anzeige in der Kopfleiste | **bleibt**, Punkt voll = verbunden, Ring = getrennt, kein Blinken mehr. Ab 1024 px abwärts ausgeblendet (Abschnitt 5.6) |
| Benutzermenü (Einstellungen, Darstellung, Protokolle, Abmelden) | **bleibt** |
| Update-Hinweis in der Fußzeile, „Jetzt aktualisieren“ | **bleibt**. In Rasterglas fragt ein Dialog nach statt `confirm()` |
| Fußzeile | **bleibt**, jetzt genau nach Abschnitt 9 (Herz und Funke als Symbole, keine Emojis) |
| Weltkarte | **bleibt**, in Rasterglas aus Punkten, Länder mit Angriffen zusätzlich mit feinem Umriss, damit auch kleine sichtbar bleiben |
| Bewegung auf der Karte (Ring um den Honeypot, dauerhaft pulsierend) | **bleibt** (von Luis bestätigt: dort erlaubt) |

## Farbschema

Von Luis gewählt: **Moos auf Schiefer**, Akzent `--rg-farbton: 125`, Grundton `--rg-grundton: 220` (in `skins/rasterglas.css`). Der Moos-Akzent bleibt Hivornets Farbe, auf dem kühlen Schiefergrund heben sich die warmen Angriffsstufen am deutlichsten ab. Verworfen: Moos 125/125 (Grund nachts olivbraun, zu nah an den Stufenfarben) und Indigo 270/270 (nur Mindestabstand zu Moonjelly). Was der Nutzer selbst einstellt, geht vor.

## Neu in Rasterglas

- Personalisierung vollständig nach Abschnitt 8 unter Einstellungen → Darstellung → Theme. Gemerkt im Browser unter `rasterglas:hivornet`, eigene Bilder im Browser (IndexedDB). Mitgeliefert: die Bilder Nebel und Düne des Designsystems.
- Geprägter Grund. Er zeigt echten Zustand: Warnung (orange), solange der Hive Warnungen meldet (`/api/system`) oder der Live-Strom getrennt ist. Ein neuer Download eines Angreifers löst höchstens einmal pro Minute einen einzelnen Ring aus.
- Kopfleiste `rg-kopf`. Passen nicht alle acht Bereiche, wandern die hinteren in „Mehr“. Bis 640 px stehen vier Bereiche und „Mehr“ unten.
- Anmeldeseite auf dem Grund mit Glaslinse, Knopf für die Einmalanmeldung (OIDC), Fußzeile ohne Name und Version.

## Offen, braucht Luis' Entscheidung

1. **Aussehen der Anmeldeseite** (Abschnitt 8): gebaut. Admins öffnen unter Einstellungen → Darstellung → Theme → „Anmeldeseite gestalten“ eine Vorschau mit der vollständigen Personalisierung (eigener Schlüssel `hivornet-anmeldung`) sowie Position, Titel und Satz. Gespeichert im Hive (`hive/loginlook.go`, kv `login_look`, eigene Bilder in Tabelle `login_images`, nur JPEG/PNG/WebP, höchstens 12). Nach der Anmeldung lädt die Seite neu, dann gilt wieder die eigene Personalisierung.
2. **`confirm()`**: ersetzt durch `frage()` in `dom.js`, ein Dialog mit Knöpfen, die sagen, was passiert; der sichere Knopf hat den Fokus. Gilt in allen Themes (im Standard als `.rg-dialog`). Übrig bleibt nur die Warnung des Browsers beim Neuladen oder Schließen mit ungespeicherten Änderungen (`beforeunload`), die sich nicht ersetzen lässt.
3. **Seiten des Standards** nutzen weiter ihr eigenes Markup (`.card`, `.btn`, `.seg` …). Rasterglas gleicht sie über CSS an: Farben, Schrift, matte Flächen, Glas auf der Wahl, Maße. Die dichten Datenseiten (Funde, Analyse, Forensik) sind nicht einzeln neu gestaltet.
4. **Im Designsystem behoben** (Hinweis aus dem Audit): Scroll-Listener der Aufklappliste in `rasterglas.js` und Bildwechsel-Zeitgeber in `personal.js`. Die neuen Systemdateien sind übernommen; beim Wechsel auf ein anderes Theme ruft Hivornet `RasterglasPersonal.stop()`.
5. **Übersicht** ist die des Standards im neuen Aussehen. Eine eigene Übersicht (`dashboard`-Einhängepunkt) für Rasterglas wäre der nächste Schritt.

## Prüfung (Abschnitt 14)

- `pruefe_projekt.py` auf den neuen Dateien: 0 Fehler, 2 Hinweise (Grund und `personal.js` werden per Skript eingebunden, nicht im HTML; das Prüfprogramm sucht sie im Markup).
- `pruefe_seite.js` in der Konsole auf allen Hauptseiten, Tag und Nacht, bei 1440 und 390 px. Übrig sind nur Fehlalarme:
  - „Ungleich hoch“ bei Knöpfen *in* einer Auswahlleiste (`.seg`): Die Leiste selbst ist so hoch wie ihre Nachbarn. Bei `.rg-wahl` nimmt das Prüfprogramm die inneren Knöpfe aus, bei `.seg` kennt es sie nicht.
  - „Überschneidung“ durch Text in der zugeklappten Hilfe „Suchsprache“: Er ist unsichtbar, Chrome meldet trotzdem Maße.
  - „Ragt hinaus“ bei Zellen breiter Tabellen auf dem Handy: Die Tabelle rollt in ihrem Behälter, die Seite selbst wird nicht breiter.
- Selbst angesehen: 390, 1024, 1280 und 1440 px, Tag und Nacht, ein anderer Grundton, Wechsel auf ein anderes Theme und zurück.
- Fußzeile: Bei der Entwicklungsversion „dev“ fällt die Version weg, wie Abschnitt 9 es verlangt. Das Prüfprogramm meldet das trotzdem.
