# Anmeldung über OIDC (SSO)

Der Hive kann Benutzer über einen OpenID-Connect-Anbieter anmelden, z. B. Authentik, Keycloak
oder Pocket ID. Verwendet wird der Authorization Code Flow mit PKCE (S256). Die Passwort-
anmeldung bleibt daneben bestehen. Code: `hive/oidc.go`, `hive/oidcjwt.go`.

## Einrichtung beim Anbieter

1. Eine neue Anwendung bzw. einen Client vom Typ **OpenID Connect** anlegen (vertraulich mit
   Client-Secret oder öffentlich ohne Secret; PKCE nutzt der Hive in beiden Fällen).
2. Als **Redirect-URL** genau die Adresse eintragen, unter der der Hive erreichbar ist, mit
   `/api/oidc/callback` am Ende, z. B. `https://hive.example/api/oidc/callback`. Dieselbe
   Adresse kommt in die Einstellungen des Hives. Sie wird nie aus dem Host-Header abgeleitet.
3. **Scopes**: `openid profile email` reichen für den Benutzernamen. Für die Admin-Gruppe muss
   der Anbieter die Gruppen mitliefern:
   - **Authentik**: Provider „OAuth2/OpenID“, Scopes `openid profile email` (der Scope
     `profile` enthält `groups`). Issuer ist `https://auth.example/application/o/<slug>/`,
     **mit** Schrägstrich am Ende.
   - **Keycloak**: Client mit „Client authentication“ an, Issuer
     `https://kc.example/realms/<realm>`. Für Gruppen einen Mapper „Group Membership“ mit dem
     Claim-Namen `groups` anlegen, „Full group path“ aus.
   - **Pocket ID**: OIDC-Client anlegen, Issuer ist die Adresse von Pocket ID ohne Pfad.
     Gruppen kommen mit dem Scope `groups`, also `openid profile email groups` eintragen.
4. Im Hive unter Einstellungen → Zugang: Issuer, Client-ID, Client-Secret und Redirect-URL
   eintragen, „Verbindung prüfen“ (ruft die Discovery ab und lädt die Schlüssel), dann
   einschalten.

Der Issuer muss **exakt** dem Wert `issuer` im Discovery-Dokument
(`<issuer>/.well-known/openid-configuration`) entsprechen, auch beim Schrägstrich am Ende.
Issuer, Redirect-URL und alle Endpunkte des Anbieters müssen `https://` sein; `http://` gilt nur
für `localhost`, `127.0.0.1` und `[::1]`. Läuft der Hive hinter einem Reverse-Proxy unter einem
eigenen Namen, muss dieser Name erlaubt sein (`HIVE_ALLOWED_HOSTS`), sonst antwortet der Hive
auch auf die Rückkehr vom Anbieter mit 421. Der Proxy muss den Host-Header unverändert
weitergeben: Ein Start unter einer anderen Adresse (z. B. der IP im Heimnetz) leitet der Hive auf
die Adresse der Redirect-URL um, damit das Cookie mit dem `state` beim selben Host liegt wie die
Rückkehr; passt der Host auch danach nicht, kommt `andere-adresse`.

## Verhalten

- **Zuordnung nur über Issuer und Subject** (`sub`), nie über den Benutzernamen. Ein Nutzer beim
  Anbieter, der sich `admin` nennt, bekommt deshalb nicht das Konto `admin`.
- **Vorhandenes Konto verknüpfen**: angemeldet unter Einstellungen → Zugang „Mit SSO
  verknüpfen“, **mit dem Passwort des Kontos** (gleiche Drossel wie beim Login). So kann eine
  gestohlene Sitzung keine fremde Identität dauerhaft an das Konto binden. Danach meldet die
  SSO-Anmeldung an diesem Konto an. Die Rolle eines verknüpften Kontos ändert der Hive nie.
  Eine Identität gehört zu höchstens einem Konto. Wird die Sitzung bis zur Rückkehr vom
  Anbieter abgemeldet oder läuft sie ab, wird nicht verknüpft (`nicht-angemeldet`).
- **Verknüpfung lösen**: das eigene Konto selbst, andere Konten ein Admin in der
  Benutzerverwaltung. Beides nur bei Konten mit Passwort, sonst käme niemand mehr hinein
  (solche Konten löscht man stattdessen).
- **Automatisch anlegen** (aus, wenn nicht eingeschaltet): Meldet sich jemand ohne verknüpftes
  Konto an, legt der Hive ein Konto ohne Passwort an. Der Name kommt aus dem Claim
  `username_claim` (Standard `preferred_username`), klein geschrieben, und muss den Regeln für
  Benutzernamen entsprechen (2 bis 32 Zeichen `A-Za-z0-9._-`, nur ASCII, am Anfang ein
  Buchstabe; eine E-Mail-Adresse passt also nicht). Ist der Name schon vergeben, bricht die Anmeldung ab
  (`name-vergeben`), es wird **nicht** automatisch verknüpft.
- **Rolle**: neue Konten bekommen die Standardrolle (`viewer`), oder `admin`, wenn eine
  Admin-Gruppe eingetragen ist und im Gruppen-Claim (Standard `groups`) steht. Bei automatisch
  angelegten Konten gleicht der Hive die Rolle bei jeder Anmeldung an, solange eine Admin-Gruppe
  eingetragen ist und der Gruppen-Claim tatsächlich vorliegt (fehlt er, bleibt die Rolle);
  den letzten Admin stuft er dabei nicht herab.
- **Achtung:** Standardrolle `admin` mit automatischem Anlegen und ohne Admin-Gruppe macht
  **jeden** Nutzer des Anbieters zum Admin des Hives. Besonders gefährlich bei Selbst-
  registrierung oder öffentlichen Anbietern. Den Client beim Anbieter auf die gewünschten
  Nutzer oder Gruppen beschränken oder eine Admin-Gruppe eintragen.
- Fehlen Benutzername oder Gruppen im ID-Token, fragt der Hive den Userinfo-Endpunkt und nimmt
  die Angaben nur, wenn dort derselbe `sub` steht.
- Konten ohne Passwort können sich nicht mit Passwort anmelden, kein Passwort setzen
  (`/api/password` lehnt ab; ein Setzen ohne altes Passwort machte aus einer gestohlenen
  Sitzung einen dauerhaften Zugang am Anbieter vorbei) und keine Sicherung herunterladen
  (die verlangt das Passwort).
- Fehlgeschlagene Rückkehrversuche zählen wie Fehlversuche beim Passwort-Login (gleiche
  Drossel je Adresse). Anmeldungen und Fehler stehen im Server-Log, ohne Tokens oder Secrets.
- **Sperre beim Anbieter**: Eine Hive-Sitzung gilt nach der Anmeldung bis zu 7 Tage, auch wenn
  der Nutzer beim Anbieter gesperrt oder gelöscht wird. Sofort wirkt nur, das Konto im Hive zu
  löschen (beendet seine Sitzungen) bzw. sich abzumelden.
- **Notweg bei Ausfall des Anbieters**: Konten ohne Passwort kommen dann nicht hinein. Ein
  Konto mit Passwort (z. B. das Admin-Konto aus der Ersteinrichtung) sollte daher bleiben; im
  Notfall setzt `HIVE_RESET_ADMIN=1` mit `HIVE_ADMIN_PASSWORD` das Admin-Konto neu (löscht dabei
  alle Konten und Sitzungen).

## Sicherheit im Ablauf

`state`, `nonce` und PKCE-Verifier (je 32 Byte Zufall) liegen nur im Speicher des Hives,
höchstens 10 Minuten und einmal verwendbar; der Browser bekommt nur `state` im Cookie `hv_oidc`
(`HttpOnly`, `SameSite=Lax`; über https als `__Host-hv_oidc` mit `Secure` und Pfad `/`, nur
ohne https (localhost) als `hv_oidc` mit Pfad `/api/oidc/`). Je Adresse sind 20 Starts in
10 Minuten erlaubt, bei IPv6 je /64 und zusätzlich 60 je /48; sind 500 Anmeldungen offen,
verdrängt eine neue die älteste. Das ID-Token muss mit einem Schlüssel aus dem
JWKS des Anbieters signiert sein (RS256/384/512, PS256/384/512, ES256/384/512, EdDSA; `none` und
HS* werden abgelehnt); geprüft werden `iss`, `aud`/`azp`, `exp`, `iat`, `nbf` und `nonce`. Nach
einem Neustart des Hives sind offene Anmeldungen verloren und müssen neu gestartet werden.

## Rückmeldungen

Der Callback leitet immer auf feste Ziele um: `/` nach der Anmeldung,
`/?oidc=verknuepft#/settings/zugang` nach dem Verknüpfen, sonst `/?oidc=<code>` (beim Verknüpfen
mit `#/settings/zugang`):

| Code | Bedeutung |
|---|---|
| `aus` | SSO ist ausgeschaltet oder unvollständig eingerichtet |
| `abgelaufen` | Anmeldung abgelaufen, schon verwendet, oder Cookie fehlt |
| `nicht-angemeldet` | Die Sitzung, die das Verknüpfen begann, gilt nicht mehr |
| `passwort-noetig` | alter Aufruf `start?mode=link`; Verknüpfen geht nur mit Passwort |
| `andere-adresse` | Der Host der Anfrage passt nicht zur Redirect-URL (Proxy schreibt den Host um) |
| `nicht-erreichbar` | Discovery des Anbieters fehlgeschlagen |
| `idp` | Der Anbieter meldet einen Fehler (z. B. abgebrochen) |
| `token` | Tausch des Codes oder Prüfung des ID-Tokens fehlgeschlagen |
| `kein-konto` | keine Verknüpfung und automatisches Anlegen aus |
| `name-ungueltig` | Benutzername aus dem Claim fehlt oder passt nicht zu den Regeln |
| `name-vergeben` | Benutzername ist schon vergeben |
| `schon-verknuepft` | diese Identität gehört schon zu einem anderen Konto |
| `zu-viele` | zu viele Versuche von dieser Adresse |
| `fehler` | interner Fehler (Datenbank) |
