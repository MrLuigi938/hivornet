// Übersetzt Texte, die der Hive in seinen Antworten mitschickt (Muster, Hinweise, Zustände). Nur Felder, die der
// Hive selbst beschriftet; Eingaben von Angreifern stehen in anderen Feldern oder treffen kein Muster.
// Läuft einmal je Antwort in dom.js (api). Auf Deutsch passiert nichts.
//
// Vergleicht oder verlinkt die Oberfläche einen Wert, steht das Original daneben: x.type_roh usw. (roh()).
import { sprache, PSEUDO, ts, landName, _ } from "./i18n.js";

const AKTIV = sprache !== "de" || PSEUDO;
export const roh = (o, feld) => (o && o[feld + "_roh"] !== undefined ? o[feld + "_roh"] : o?.[feld]);

// Felder nach Namen; gelten in jeder Antwort außer Einstellungen, die wieder gespeichert werden.
const FELDER = new Set(["profile", "why", "detail", "reason", "disabled_reason", "ceiling_reason", "pressure", "last_error", "error",
  "note", "problem", "hint", "missing", "arch", "disabled", "current_text", "bot", "reasons", "marks", "notes", "phases", "throttled"]);
// Felder, deren Name allein nicht genügt: Ende des Pfads
const PFADE = [/(^|\.)(tags|patterns|edges|groups|fields|points|exploits|suggestions|rules)\.(label|name|desc|kind|title|product)$/, /(^|\.)(files|stages|info)\.type$/, /(^|\.)(items|strings)\.tag$/,
  /(^|\.)elf\.kind$/, /(^|\.)geoip\.status$/, /(^|\.)cowrie_auth\.text$/, /(^|\.)services\.label$/, /(^|\.)reserved_ports\.\d+$/, /(^|\.)rows\.(product|name)$/, /(^|\.)recent\.pattern$/];
// Hier wird nichts angefasst: Rohdaten der Angreifer, Texte der KI, Protokolle
const NIE = new Set(["data", "commands", "proto_commands", "paths", "script", "sent", "comment", "answer", "config", "custom_rules", "output", "input"]);
// Antworten, die als Ganzes wieder zum Hive zurückgehen
const ZURUECK = /^(extras|oidc\/config|anmeldung|feed$|sensors?\/|users|cve\/rules)/;

const geteilt = (s) => { const i = s.indexOf(": "); return i < 0 ? ts(s) : `${ts(s.slice(0, i))}: ${ts(s.slice(i + 2))}`; };

// Namen von Familien: „Angreifertext“ über Dienst, ohne Anführungszeichen steht dort ein Mustername
function familie(s) {
  const m = /^(.+?) über (.+)$/s.exec(s);
  if (!m) return ts(s);
  return ts(m[1].startsWith("„") ? s : `${ts(m[1])} über ${m[2]}`, true);
}

function setze(o, k, neu) {
  if (neu === o[k]) return;
  o[k + "_roh"] = o[k];
  o[k] = neu;
}

function gehe(o, pfad) {
  if (Array.isArray(o)) { for (const x of o) if (x && typeof x === "object") gehe(x, pfad); return; }
  if (typeof o.country === "string" && typeof o.country_name === "string" && o.country) setze(o, "country_name", o.country === "LAN" ? ts("Lokales Netz") : landName(o.country) || o.country_name);
  for (const k of Object.keys(o)) {
    const v = o[k], p = pfad ? pfad + "." + k : k;
    if (NIE.has(k)) continue;
    const text = FELDER.has(k) || PFADE.some((re) => re.test(p));
    if (typeof v === "string") {
      if (/(^|\.)cves\.label$/.test(p)) setze(o, k, geteilt(v));
      else if (/(^|\.)families\.name$/.test(p)) setze(o, k, familie(v));
      else if (/(^|\.)nodes\.label$/.test(p)) { if (o.kind !== "host" && o.kind !== "file") setze(o, k, ts(v, true)); }
      else if (k === "throttled") setze(o, k, v.split(", ").map((x) => ts(x)).join(", "));
      else if (text && !(o.custom && (k === "name" || k === "product"))) setze(o, k, ts(v));
    } else if (Array.isArray(v) && typeof v[0] === "string") {
      if (text) setze(o, k, v.map((x) => ts(x)));
    } else if (v && typeof v === "object") gehe(v, p);
  }
}

// Listen mit Schlüssel und Beschriftung (stats/top, firstseen)
function listen(d, feld, zeilen) {
  if (!Array.isArray(zeilen)) return;
  for (const z of zeilen) {
    if (!z || typeof z !== "object") continue;
    if (feld === "country") setze(z, "label", z.key === "LAN" ? ts("Lokales Netz") : landName(z.key) || z.label);
    else if (feld === "tag" && z.label) setze(z, "label", ts(z.label));
    else if (feld === "cve" && z.label) setze(z, "label", geteilt(z.label));
  }
}

export function uebersetzeAntwort(route, d) {
  if (!AKTIV || !d || typeof d !== "object" || ZURUECK.test(route)) return d;
  const feld = /^stats\/top\?(?:.*&)?field=(\w+)/.exec(route)?.[1];
  if (feld) { listen(d, feld, Array.isArray(d) ? d : d.items || d.rows); return d; }
  if (/^firstseen/.test(route)) { for (const k of Object.keys(d)) listen(d, k, d[k]); return d; }
  gehe(d, "");
  // Angriffsübersicht: Beschriftung neben dem Wert, der Wert bleibt für die Verknüpfung
  const felder = d.fields || d.overview?.fields;
  for (const f of Array.isArray(felder) ? felder : []) {
    for (const x of f.top || []) {
      if (f.key === "country") x.l = landName(x.v) || x.l;
      else if (f.key === "tag" && x.l) x.l = ts(x.l);
      else if (f.key === "art") x.l = ts(x.v);
    }
  }
  return d;
}
