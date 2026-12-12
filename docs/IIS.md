# IIS-Köder (NemesIIS)

Stand: 12.12.2026. Code: `honeypot/lures_iis.go`, Regeln: `hive/cverules.go`.

## Die Lücken

| CVE | Name | Was | Patch | Ausnutzung |
|---|---|---|---|---|
| CVE-2026-142748 | NemesIIS | Code-Injektion in ASP.NET (.NET Framework 3.5/4.x), ohne Anmeldung, CVSS 9.8. Eine GET-Anfrage: Cookieless-Sitzung `/(X(…))/`, `..?`, Mehrfachpunkte `/.../`, Pfad über 259 Zeichen, Ziel eine `.aspx` unter `C:\Windows\WinSxS`; VB.NET mit Ersatzzeichen für Anführungszeichen und Zeilen landet im Compiler (`vbc.exe` unter `w3wp.exe`). Standard-IIS mit ASP.NET ist betroffen. | 8.12.2026 (.NET Framework) | seit 9.12., öffentliche PoCs, CISA KEV (9.12.) |
| CVE-2026-105519 | – | IIS-Pfadäquivalenz, CVSS 8.1: Cookieless-Marker, `/..?` bzw. `%2e%2e` und `WebResource.axd` umgehen Zugriffsregeln bei Forms-Anmeldung mit `<location>`-Sperren. | 10.12.2026 (außer der Reihe) | ausgenutzt, CISA KEV (10.12.) |
| CVE-2026-145705 | IIS2Bleed | HTTP.sys liest bei Mehrfach-Range über HTTP/2 und HTTP/3 über das Dateiende hinaus; Vorstufe ist eine Anfrage nach `WEB~1.CON` (404). | 8.12.2026 | laut Microsoft nicht ausgenutzt |

Quellen: [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/), [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/), [Tenable NemesIIS](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework), [Tenable CVE-2026-105519](https://www.tenable.com/blog/cve-2026-105519-frequently-asked-questions-about-microsoft-iis-zero-day-vulnerability-patched), [watchTowr](https://watchtowr.com/intelligence/microsoft-iis-cve-2026-105519-faq/), [CERT-EU](https://cert.europa.eu/publications/security-advisories/2026-024/), PoC-Beschreibungen auf GitHub (z. B. [dinosn](https://github.com/dinosn/CVE-2026-142748), [offftherecord](https://github.com/offftherecord/nemesiis)).

## Was der Köder spielt

IIS 10.0 auf Windows Server 2022 (Build 10.0.20348.5913), ASP.NET 4.8.4797.0, also vor beiden Updates.

| Anfrage | Antwort |
|---|---|
| `GET /`, `/iisstart.htm`, `/iisstart.png` (nur wenn der Köder allein läuft) | IIS-Startseite „IIS Windows Server“, `Server: Microsoft-IIS/10.0`, `X-Powered-By: ASP.NET`, ETag im IIS-Format |
| unbekannte Datei | IIS-Fehlerseite „404 - File or directory not found.“ |
| unbekannte `.aspx`, `.asmx`, `.ashx`, `.axd`, `.svc` | ASP.NET „Server Error in '/' Application“ mit Versionszeile, `X-AspNet-Version: 4.0.30319`, `Cache-Control: private` |
| `OPTIONS` | `Allow`/`Public: OPTIONS, TRACE, GET, HEAD, POST` |
| andere Verben | IIS-Seite 405 |
| kaputte Anfrage (nur allein) | HTTP.sys „Bad Request“, `Server: Microsoft-HTTPAPI/2.0` |
| NemesIIS-Form mit Code | 200; `Response.Write`, `Response.AddHeader`/`AppendHeader`, `Environment.MachineName`, `Request.Headers(…)` usw. werden ausgewertet, damit Marker in Body oder Kopfzeile erscheinen. Befehle aus `Process.Start`, `ProcessStartInfo`, `WScript.Shell.Exec/Run`, `Shell` gehen als `command` an den Hive und bekommen Ausgaben aus der statischen Shell. Die dekodierte Seite geht als `payload` an den Hive. Antwort nach 2–5 s (Übersetzen der Seite). |
| NemesIIS-Form ohne erkennbaren Code | 500 „Runtime Error“ (customErrors RemoteOnly) |
| CVE-2026-105519-Form mit `web.config` im Ziel | 200 mit einer `web.config`: Köder-Zugangsdaten (`bait.go`) im Connection String, erfundener machineKey, Forms-Anmeldung mit `<location path="admin">` |
| CVE-2026-105519-Form sonst | 404 „This is an invalid webresource request.“ |
| `WEB~1.CON`, `web.config` | 404 wie bei IIS |
| `POST` mit `__VIEWSTATE` an eine `.aspx` | als `command` aufgezeichnet, 500 „Runtime Error“ |
| in `C:\inetpub\wwwroot\` „geschriebene“ Webshell (`echo … > …\sh.aspx`, `File.WriteAllText`) | je Angreifer eine Stunde gemerkt; Aufrufe mit `cmd=`, `c=`, `exec=` … gehen als `command` mit `webshell` an den Hive und bekommen Shell-Ausgaben |

Statische Shell (`iisShell`): `whoami` (auch `/priv` mit aktivem `SeImpersonatePrivilege`, das lockt Potato-Werkzeuge), `hostname`, `ver`, `ipconfig`, `systeminfo`, `net user`, `tasklist`, `netstat`, `route print`, `dir`, `type`/`findstr` auf `web.config`, `set`, `echo`, PowerShell `-c`/`-enc`. Downloads (`certutil -urlcache`, `bitsadmin`, `Invoke-WebRequest`, `curl` …) scheitern an einer Zeitüberschreitung, Benutzer anlegen und Dienste ändern an „Access is denied“.

IIS nimmt Anfrageziele mit `%uXXXX` und Steuerzeichen an, die Go ablehnt. Ist der Köder an, entschärft der Honeypot solche Zeilen vor dem Parsen und zeichnet das Ziel wie gesendet auf; gehört die Anfrage nicht dem IIS-Köder, bleibt es bei 400.

## Einschalten

Einstellung `lures` des Sensors: leer bei Profil „bisher“ (alle Köder), `all`, oder eine Liste mit `iis`. `lures: iis` allein macht aus dem Web-Honeypot einen vollständigen IIS; neben anderen Ködern übernimmt er nur ASP.NET- und IIS-Pfade sowie Exploit-Formen. Die Linux-Profile schalten ihn nicht ein.

## Im Hive

| Regel | Art | CVE |
|---|---|---|
| `iis-nemesiis` | Ausnutzung | CVE-2026-142748 |
| `iis-pathequiv` | Ausnutzung | CVE-2026-105519 |
| `iis-cookieless` | Probe | – (Cookieless-Sitzung im Pfad) |
| `iis2bleed-shortname` | Probe | CVE-2026-145705 |

Details zu den CVEs (KEV, NVD, EPSS) kommen wie bei allen Regeln aus `cvedb.go`. Wer die Köder-Zugangsdaten aus der `web.config` später benutzt, wird als „Köder benutzt“ markiert.

## Bewusst nicht gebaut

- HTTP/2 und HTTP/3: Das Auslesen von IIS2Bleed ist nicht nachgebildet.
- Kein echter ViewState-Abgleich mit dem erfundenen machineKey.
- Keine Antworten vom Sprachmodell: Die Mimik des Hive beschreibt eine Linux-Shell.
- Reihenfolge der Kopfzeilen wie bei allen Ködern (Server, Date, Content-Type …), nicht wie bei IIS; `Connection: keep-alive` wird gesendet.
- Ausgaben der eingeschleusten Seite und der Webshells ohne `<` und `>`, damit der Sensor keine fremden HTML-Seiten ausliefert. Kopfzeilen aus `Response.AddHeader` nur als `X-…` (ohne bekannte Sicherheitsköpfe), höchstens 256 Zeichen.
- Grenzen je Anfrage: Zwischenergebnisse höchstens 64 KiB, zusammen 4 MiB, 20.000 Auswertungsschritte, 20 Befehle. Gemerkte Webshells höchstens 20 je IP.
