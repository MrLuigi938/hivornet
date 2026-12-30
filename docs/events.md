# Ereignisformat

Sensoren schicken Ereignisse gebündelt an die Sensor-API des Hive. Im Docker-Betrieb ist das Port 8089, nur im internen Netz `ingest` erreichbar.

```
POST /api/ingest
Authorization: Bearer <HIVORNET_TOKEN>
Content-Type: application/json

{"sensor":"nas","events":[ {Ereignis}, ... ]}
```

## Ereignis

| Feld | Typ | Pflicht | Bedeutung |
|---|---|---|---|
| `eid` | Text, ≤ 64 | empfohlen | Zufällige ID. Der Hive verwirft Ereignisse mit bereits gesehener ID (die letzten 200.000), damit wiederholtes Senden keine Duplikate erzeugt. |
| `ts` | RFC 3339 | ja | Zeitpunkt; Werte mehr als 1 h in der Zukunft werden durch „jetzt“ ersetzt |
| `sensor` | Text, ≤ 64 | nein | sonst der Wert aus dem Block |
| `service` | Text, ≤ 32 | ja | Dienste des Honeypots: `http`, `https`, `dockerapi`, `ftp`, `redis`, `mysql`, `ssh-tarpit`, `raw`, `telnet`, `smtp`, `vnc`, `rdp`; von Cowrie: `ssh`, `telnet` |
| `type` | siehe unten | ja | |
| `src_ip` | IPv4/IPv6 | ja | |
| `src_port`, `dst_port` | Zahl | nein | `dst_port` ist der echte Dienst-Port (80, nicht 10080) |
| `session` | Text, ≤ 64 | nein | verbindet die Ereignisse einer Verbindung |
| `username`, `password` | Text, ≤ 256 | bei `login` | |
| `data` | JSON-Objekt, ≤ 16 KB | nein | Inhalt je Typ; größere Objekte kürzt der Hive feldweise und setzt `"truncated": true` |
| `duration_ms` | Zahl | bei `disconnect` | Dauer der Verbindung |
| `tarpit`, `tarpit_ms` | bool, Zahl | bei `disconnect` | festgehalten und wie lange |

Geo-Felder (`country`, `city`, `lat`, `lon`, `asn`, `as_org`) ergänzt der Hive selbst. Was ein Sensor dort mitschickt, wird verworfen.

## Typen

| Typ | Inhalt in `data` |
|---|---|
| `connect` | `mode` |
| `disconnect` | `bytes_out` |
| `login` | `success` (Cowrie), `path` (HTTP), `password_hashed`, `auth_hex`, `database`, `plugin` (MySQL); `accepted` (Telnet und FTP des Honeypots: Login wurde zum Schein angenommen); `bait` (Köder-Zugangsdaten benutzt, bei MySQL am Hash erkannt); `password_hashed`, `challenge`, `response` (VNC, Hex; in den Desktop-Modi zusätzlich `accepted`); `cookie`, `protocols` (RDP: nur Benutzername aus dem Cookie); `client_id`, `protocol` (MQTT); `database`, `application`, `success` (PostgreSQL) |
| `command` | `input`, optional `truncated`; bei FTP nach dem Login `cwd` und bei `STOR`/`APPE` `upload: true`; bei ADB `channel` (`shell`, `sync` für Datei-Ablagen, `service`); bei PostgreSQL `extended` (Abfrage im erweiterten Protokoll); beim VNC-Desktop `desktop: "terminal"`; beim IIS-Köder `lure: "iis"`, `cve`, `via` (`Process.Start`, `ProcessStartInfo`, `WScript.Shell`, `Assembly.Load`, `file.writealltext` …, dazu `sample` bzw. `content`), bei Webshells `webshell` (Pfad), bei ViewState `viewstate`; bei den Ködern `nextjs` und `ai-apps` siehe unten |
| `request` | `method`, `path`, `host`, `user_agent`, `version`, `headers`, `body`, `body_truncated`, `header_order` (Namen der Kopfzeilen in gesendeter Reihenfolge, ab 0.5.3); bei Cowrie `forward_to` |
| `download` | `url`, `sha256`, `failed`, bzw. `filename`, `upload` |
| `client_version` | `version`; bei RDP zusätzlich `client_name`, `keyboard_layout` |
| `fingerprint` | `hassh`, `hassh_algorithms` (Cowrie) |
| `payload` | `text` (nicht druckbare Bytes als `\xNN`), `bytes`; bei SMTP `mail: true` (Anfang einer Mail, `bytes` = gelesene Größe); beim VNC-Desktop `clipboard: true` (eingefügter Text, höchstens 1.024 Bytes aufgezeichnet, `bytes` = volle Länge); beim IIS-Köder `lure: "iis"`, `cve` (die eingeschleuste VB.NET-Seite, dekodiert) |
| `tls` | `sni`; ab 0.5.3 bei HTTPS auch `client_hello` (für JA3/JA4); TLS-Handshake an einem Klartext-Port (Honeypot ab 0.5.3): `plain: true`, `client_hello` (erster TLS-Record als Hex, höchstens 3.072 Bytes), `bytes` (Länge des Records), `truncated` |
| `tty` | `shasum`, `size`, `duration_s`: Cowrie hat einen Terminal-Mitschnitt geschrieben. Entsteht nur im Hive (Cowrie-Leser), nie über die Sensor-API |
| `fingerprint` (Modbus, S7) | `protocol` (`modbus`/`s7`), `sequence` (Folge der ersten Anfragen), `requests`; Modbus `units`, `unit_count`; S7 `tsap_src`, `tsap_dst`, `pdu_size` |
| `click` | `target` (worauf geklickt wurde, z. B. `Terminal` oder `Settings: Firewall`), `x`, `y`: Mausklick auf dem falschen VNC-Desktop (Modi `desktop` und `desktop-tarpit`) |
| `ai_reply` | `kind` (`shell`/`web`), `input`, `output`, `status` (nur Web), `cached`: Der Honeypot hat eine Antwort des Sprachmodells ausgeliefert (Einstellungen → Antworten mit Sprachmodell). Der Text des Modells wird nicht als Befehl ausgewertet; Suche `ki:ja` |


### Neue Dienste (seit 0.9.8)

| Dienst | Ereignisse und Felder in `data` |
|---|---|
| `proxy` (HTTP-Proxy und SOCKS 4/4a/5, nie weitergeleitet) | `request`: `proxy` (`http`, `socks4`, `socks4a`, `socks5`), `method`, `host`, `port`, `path` (Ziel `host:port` bzw. volle URL), bei SOCKS4 `user`, bei HTTP die üblichen Kopf-Felder. `login`: `accepted: true`, `proxy` (SOCKS5-Anmeldung, `Proxy-Authorization`). `tls`: `tunnel: true`, `target`, `sni`, `client_hello`. `payload`: `tunnel: true`, `target`, `text`, `bytes` |
| `pop3`, `imap` | `login`: `accepted: false`, `mech` (`user`, `apop`, `plain`, `login`), bei APOP `password_hashed`, `response`. `command`: unbekannte Befehle, STLS/STARTTLS, IMAP ID |
| `mssql` | `client_version`: `version`, `prelogin_version`, `encryption`, `instance`, `tds_version`, `library`, `tls_attempt`. `login`: `success: false`, `tds_version`, `client_name`, `application`, `server`, `library`, `database`, `language`, optional `sspi`, `malformed` |
| `modbus`, `s7` | `command`: Modbus `function`, `function_name`, `unit`, `address`, `quantity`, `values`, `write`, `read_device_id` …; S7 `rosctr`, `function`, `szl_id`, `szl_index`, `items`, `write` …, `hex` (höchstens 256 Bytes). S7 `login`: `protocol: "s7"` (Passwort der Schutzstufe). Am Ende `fingerprint` |
| `ntp`, `ssdp`, `memcached`, `cldap` (UDP, antworten nie) | `request`: `method` (z. B. `NTP monlist`, `SSDP M-SEARCH ssdp:all`, `memcached stats`, `CLDAP rootDSE`), `reflection` (sieht nach Reflexions-Scan aus), `bytes`, `hex` (erste 64 Bytes); dazu je Dienst `ntp_mode`, `reqcode`, `st`, `man`, `framed`, `filter`, `attributes` u. a. Unbekanntes als `payload` |

### Neu seit 1.0.0

| Quelle | Ereignisse und Felder in `data` |
|---|---|
| `mongodb` | `client_version`: `version`, `application`, `platform`, `os` (aus dem Gruß des Treibers). `command`: `input` (Befehl als JSON, ohne die Verwaltungsfelder der Treiber), `command` (Name), `database`. `login`: `success: false`, `mech`, `database`, bei SCRAM `password_hashed`, `challenge`, `response`, bei PLAIN das Passwort im Klartext, `bait` beim Köder-Passwort. `payload`: Erpressernotiz mit `ransom_note: true`, `database`, `collection` (Text beginnt mit `ransom note in`); MongoBleed mit `cve`, `claimed_size`, `actual_size`, `compressor` (Text beginnt mit `OP_COMPRESSED`); Unlesbares mit `opcode` |
| Köder `nextjs` (Dienste `http`, `https`) | `payload`: `lure: "nextjs"`, `cve`, `text` (eingeschleuster JavaScript-Code). `command`: `lure`, `cve` bzw. bei einer angelegten Webshell `webshell` (Pfad) |
| Köder `ai-apps` (Dienste `http`, `https`) | `payload` und `command`: `lure: "ai-apps"`, `app` (`langflow`, `comfyui`, `litellm`, `n8n`, `mcp`), `cve` (falls es eine gibt); LiteLLM zusätzlich `env`, n8n `file` (verlangte Dateien), MCP `method` und `tool`. MCP-Clients als `client_version` mit `version`, `protocol` |
| Köder `loot` (Dienste `http`, `https`) | `request`: `lure: "loot"`, `bait_id` (Kennung des Abrufs, 8 Hexzeichen), `bait_file` (`env`, `php`, `git`, `aws`, `ssh`, `compose`, `backup`). `command` in der Verwaltungsseite: `lure: "loot"`, `bait_ref` (Kennung des Diebstahls, dessen Passwort die Tür geöffnet hat) |

Die beiden Textanfänge bei `mongodb` wertet der Hive aus (Regeln `mongobleed` und `mongodb-ransom`); sie gehören zum Format.

`bait_ref` trägt der Hive selbst nach, sobald ein Ereignis (`login`, `request`, `command`, `payload`, nicht über UDP) einen Wert aus einer gestohlenen Köderdatei enthält. Bei SSH-Anmeldungen mit einem gestohlenen Schlüssel legt der Cowrie-Leser ein `login` mit `ssh_key: true` und `bait_ref` an.

Den Köderschlüssel bekommt der Sensor mit `GET /api/sensor/config` in der Kopfzeile `X-Hivornet-Koeder` (64 Hexzeichen), auch bei Status 204. Ohne ihn liefert er die Köder aus `bait.go`, abgeleitet aus seinem Token.

## Kompatibilität

Das Format hat keine Versionsnummer; es wird nur ergänzt. Neue Dienste und neue Felder in `data` versteht jeder Hive (Dienst ist freier Text, `data` ein beliebiges Objekt). Einen unbekannten **Typ** verwirft der Hive einzeln, der Rest des Blocks wird angenommen. Ein Sensor mit neueren Diensten läuft also an einem älteren Hive; dieser kann die neuen Dienste aber nicht in den Einstellungen anbieten.

Was der Hive aus Ereignissen ableitet (Angriffsmuster, Werkzeuge, Nachlade-Adressen), steht nicht im Ereignis, sondern in der Zähltabelle `top_hourly` und im Angriffsbericht (siehe [ARCHITEKTUR.md](ARCHITEKTUR.md)).

## Größenbudget

Der Honeypot hält jedes Ereignis unter 12 KB JSON:
- Kopfzeilen und Body je höchstens 1.536 Zeichen, Pfad 1.024, Payload und Befehle 2.048.
- `printable` begrenzt die **Ausgabe**, nicht die Eingabe. JSON-Maskierung kann sie höchstens verdoppeln.

Blöcke umfassen höchstens 200 Ereignisse bzw. 1 MB. Die Vertragstests `TestEventSizeContract` (`honeypot/honeypot_test.go`) und `TestNewProtocolsSizeBudget` (`honeypot/proto_new_test.go`) prüfen das gegen das Hive-Limit.

## Antworten

| Status | Bedeutung | Sensor |
|---|---|---|
| 200 | angenommen | weiter |
| 400, 413 | Block ungültig | verwerfen, nicht wiederholen |
| 401 | Token falsch | verwerfen |
| 429, 5xx, Netzfehler | vorübergehend | später erneut senden (Pause wächst bis 30 s) |

## Weitere Sensor-Endpunkte

- `GET /api/sensor/config` (Header `X-Sensor: <Name>`): wirksame Konfiguration. Das ist die eigene des Sensors oder die für alle. `204`, solange keine existiert.
- `POST /api/sensor/heartbeat`: Zustand alle 10 s: Ports, Zähler, Speicher, Ergebnis der Netzsperren-Prüfung (`egress`), Verdacht auf Userland-Proxy (`proxied_conns`).
