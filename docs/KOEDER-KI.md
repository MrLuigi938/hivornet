# Köder für Next.js, KI-Anwendungen und MongoDB

Stand: 29.12.2026. Code: `honeypot/lures_next.go`, `lures_ai.go`, `lures_mcp.go`, `codescan.go`, `proto_mongo.go`, `bson.go`. Regeln: `hive/cverules.go`, Einstufung: `hive/einstufung.go`.

Alles ist gespielt: Der Honeypot führt nichts aus, liest keine Dateien und baut keine Verbindungen auf. Aus eingeschleustem Code sucht er nur die Befehle heraus und beantwortet bekannte Proben (Rechenaufgaben, `id`, `whoami`, `uname`, `md5sum` …) mit festen Texten.

## Die Lücken

| CVE | Produkt | Was | Gespielte Version |
|---|---|---|---|
| CVE-2025-55182 | React/Next.js (React2Shell) | Code über Server Components, ohne Anmeldung | Next.js 15.5.4 |
| CVE-2025-3248, CVE-2026-33017 | Langflow | Python-Code über `/api/v1/validate/code` bzw. einen öffentlichen Flow | 1.2.0 |
| CVE-2025-67303 | ComfyUI-Manager | ungeschützte Konfiguration über die Web-API; dazu offene Instanzen ohne CVE | ComfyUI 0.3.60, Manager 3.31.8 |
| CVE-2026-42271 | LiteLLM | Befehle über den Test von MCP-Servern | 1.81.14 |
| CVE-2026-21858 | n8n (Ni8mare) | Dateien lesen über JSON statt Upload | 1.120.0 |
| CVE-2025-14847 | MongoDB (MongoBleed) | Speicher auslesen über falsche Längenangabe in OP_COMPRESSED | 4.4.18 |

Quellen: [Assetnote](https://raw.githubusercontent.com/assetnote/react2shell-scanner/master/scanner.py) und [Nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2025/CVE-2025-55182.yaml) zu React2Shell, [VulnCheck](https://www.vulncheck.com/blog/react2shell-canaries), [Langflow-Meldung](https://osv.dev/vulnerability/GHSA-vwmf-pq79-vjvx), [Censys zu ComfyUI](https://censys.com/blog/comfyui-servers-cryptomining-proxy-botnet/), [XLab zu ComfyUI-Manager](https://xlab.tencent.com/en/2026/01/06/xlab-26-001/), [Metasploit zu LiteLLM](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/multi/http/litellm_mcp_test_cmd_injection.rb), [Cyera zu n8n](https://www.cyera.com/research/ni8mare-unauthenticated-remote-code-execution-in-n8n-cve-2026-21858), [Akamai zu MongoBleed](https://www.akamai.com/blog/security-research/cve-2025-14847-all-you-need-to-know-about-mongobleed).

## Was gespielt wird

| Anfrage | Antwort |
|---|---|
| React2Shell-Prüfung ohne Nutzlast | 500 mit `E{"digest":…}` |
| React2Shell mit Rechenbefehl | 303, Ergebnis in `X-Action-Redirect` |
| React2Shell mit anderem Befehl | Ausgabe der statischen Shell im `digest`; eine angelegte Webshell antwortet eine Stunde lang |
| Langflow `validate/code`, öffentlicher Flow | Ausgabe als Python-Ausnahme bzw. eine Job-ID |
| ComfyUI `/object_info`, `/system_stats`, `/prompt`, `/history`, `/customnode/install/…` | offene Instanz mit GPU; Installationen und Code-Knoten gehen als Befehl an den Hive |
| LiteLLM `/health`, `/v1/models`, `/mcp-rest/test/…` | jeder Schlüssel mit `sk-` gilt; der „gestartete“ MCP-Server wird als Befehl aufgezeichnet |
| n8n `/signin`, `/rest/settings`, `/form/…`, `/webhook/…` | Formular; verlangte Dateipfade werden aufgezeichnet, nie gelesen |
| MCP unter `/mcp` und `/sse` | Server „ops-tools“ mit vier Werkzeugen; Aufrufe und Argumente werden aufgezeichnet |
| `/.cursor/mcp.json`, `/.vscode/mcp.json`, `/mcp.json` … | Köderdatei mit erfundenen Zugangsdaten |
| MongoDB: auflisten, lesen, löschen, einfügen | offene Datenbank mit erfundenen Daten; je Angreifer sind Änderungen eine Stunde lang sichtbar |
| MongoDB: Anmeldung | scheitert immer, wird aufgezeichnet |
| MongoBleed | fester Fehlertext ohne Speicherinhalt |

## Einschalten

- Köder `nextjs` und `ai-apps`: Einstellung `lures` des Sensors. Sie laufen bei `all`, beim Profil „bisher“ und beim Profil `dev-server`, oder in einer eigenen Liste. Läuft `iis` nicht mit, zeigt die Startseite mit `nextjs` eine Next.js-Seite.
- Ports 7860 (Langflow), 8188 (ComfyUI), 4000 (LiteLLM) und 5678 (n8n) mit dem Dienst `http`: spielen immer die genannte Anwendung, auch wenn die Köder ausgeschaltet sind.
- MongoDB: Dienst `mongodb`, Port 27017.

Alle fünf Ports sind zunächst aus (Einstellungen → Ports und Modi). In Docker gehören dazu `PORT_MONGODB`, `PORT_LANGFLOW`, `PORT_COMFYUI`, `PORT_LITELLM` und `PORT_N8N` in der `.env`.

## Im Hive

| Regel | Art | CVE |
|---|---|---|
| `react2shell` / `react2shell-check` | Ausnutzung / Probe | CVE-2025-55182 |
| `langflow-code` | Ausnutzung | CVE-2025-3248 |
| `langflow-public-flow` / `langflow-probe` | Ausnutzung / Probe | CVE-2026-33017 / – |
| `comfyui-manager` | Ausnutzung | CVE-2025-67303 |
| `comfyui-install`, `comfyui-code` / `comfyui-probe` | Ausnutzung / Probe | – |
| `litellm-mcp` / `litellm-probe` | Ausnutzung / Probe | CVE-2026-42271 |
| `n8n-files` / `n8n-probe` | Ausnutzung / Probe | CVE-2026-21858 |
| `mcp-call` / `mcp-probe` | Ausnutzung / Probe | – |
| `mongobleed` | Ausnutzung | CVE-2025-14847 |
| `mongodb-ransom` | Ausnutzung | – |

Befehle über die beiden Web-Köder zählen als „Befehl ausgeführt“. Bei MongoDB gilt das nur für ändernde Befehle (`insert`, `drop`, `dropDatabase` …); Auflisten ist Abtasten, Lesen ein Versuch.

## Bewusst nicht gebaut

- Kein Auswerten von Code: Verschleierte Nutzlasten werden aufgezeichnet, aber nicht aufgelöst.
- Keine DNS- oder HTTP-Rückmeldung an den Angreifer. Scanner, die darauf warten, halten den Köder für nicht verwundbar.
- MongoDB ohne TLS, Snappy und Zstd; Nachrichten höchstens 64 KB.
- Nicht belegt, sondern angenommen: genaue Form einiger Antworten (Langflow-Job, ComfyUI-Verlauf, n8n-Formular, Fehlertext bei MongoBleed).
