// Mehrsprachigkeit der Web-UI. Deutsch ist die Quelle und steht im Code; je Sprache gibt es lang/<code>.json.
//
//   _("Speichern")                      fester Text
//   _`Version ${v} ist da`              Text mit Werten; Schlüssel im Katalog: "Version {0} ist da"
//   mehrzahl(n, "Angriff", "Angriffe")  Wort passend zur Zahl; Schlüssel "Angriff|Angriffe" (Abschnitt "plural")
//   ts(text)                            Text vom Hive (Fehlermeldung, Name eines Musters …), Abschnitt "server"
//
// Regeln:
// - Nur eigene Texte markieren, nie Angreifer- oder Fremddaten (Benutzernamen, Befehle, Pfade, Netzbetreiber).
//   Werte in ${…} werden unverändert eingesetzt.
// - Leerzeichen am Rand gehören nicht zum Schlüssel, sie bleiben von selbst erhalten.
// - Neue Texte in alle Dateien unter lang/ eintragen; der Test TestI18nKataloge (hive/i18n_test.go) findet Lücken.
// - Das Modul lädt den Katalog, bevor andere Module laufen (await auf oberster Ebene). Deshalb darf _() auch in
//   Konstanten stehen. Ein Sprachwechsel lädt die Seite neu.
// Zum Suchen vergessener Texte: localStorage "hv.pseudo" = "1" klammert alles Übersetzte in ⟦ ⟧ ein.

export const SPRACHEN = [
  ["de", "Deutsch"], ["en", "English"], ["zh", "简体中文"], ["hi", "हिन्दी"], ["es", "Español"], ["ar", "العربية"], ["fr", "Français"],
];
const W = document.documentElement;
const kennt = (c) => SPRACHEN.some(([k]) => k === c);
const lies = (k) => { try { return localStorage.getItem("hv." + k); } catch { return null; } };

function ausBrowser() {
  for (const l of navigator.languages || [navigator.language]) {
    const c = String(l).slice(0, 2).toLowerCase();
    if (kennt(c)) return c;
  }
  return "en";
}

// Reihenfolge: eigene Wahl in diesem Browser, Systemsprache des Hives (steht im HTML), Sprache des Browsers
export const systemSprache = kennt(W.dataset.sprache) ? W.dataset.sprache : "";
export const eigeneSprache = kennt(lies("lang")) ? lies("lang") : "";
const gewaehlt = eigeneSprache || systemSprache || ausBrowser();
export const PSEUDO = lies("pseudo") === "1";

async function lade(code) {
  if (code === "de") return null;
  const r = await fetch(new URL(`lang/${code}.json`, import.meta.url), { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
let katalog = null, geladen = "de";
try { katalog = await lade(gewaehlt); geladen = gewaehlt; } catch (e) {
  console.error(`Sprache „${gewaehlt}“ ließ sich nicht laden, es gilt Deutsch:`, e);
}

export const sprache = geladen;
export const LOCALE = katalog?.meta?.locale || "de-DE";
export const RTL = katalog?.meta?.dir === "rtl";
W.lang = sprache;
W.dir = RTL ? "rtl" : "ltr";

const besitzt = (o, k) => !!o && Object.hasOwn(o, k);
const RAND = /^(\s*)([\s\S]*?)(\s*)$/;
const merk = new Map();
function suche(text) {
  if (!katalog && !PSEUDO) return text;
  let u = merk.get(text);
  if (u === undefined) {
    const [, vorn, kern, hinten] = RAND.exec(text);
    u = PSEUDO ? `${vorn}⟦${kern}⟧${hinten}` : besitzt(katalog.ui, kern) && katalog.ui[kern] ? vorn + katalog.ui[kern] + hinten : text;
    merk.set(text, u);
  }
  return u;
}
const fuelle = (vorlage, werte) => vorlage.replace(/\{(\d+)\}/g, (m, i) => (i in werte ? String(werte[i]) : m));

export function _(text, ...werte) {
  if (typeof text === "string") return werte.length ? fuelle(suche(text), werte) : suche(text);
  return fuelle(suche(text.reduce((a, teil, i) => a + `{${i - 1}}` + teil)), werte);
}

const regel = new Intl.PluralRules(LOCALE);
export function mehrzahl(n, ein, mehr) {
  const z = Number(n);
  const formen = katalog && besitzt(katalog.plural, `${ein}|${mehr}`) ? katalog.plural[`${ein}|${mehr}`] : null;
  const wort = formen ? formen[regel.select(z)] ?? formen.other : null;
  return wort ?? _(z === 1 ? ein : mehr);
}

// ---------- Texte vom Hive ----------
// Erst wörtlich, sonst über Muster aus Einträgen mit {0}. Eingesetzte Werte bleiben, wie sie sind. Muster mit kaum
// festem Text („Port {0}“) träfen auch Eingaben von Angreifern und gelten nur auf Wunsch (kurz).
let muster = null;
const maskiere = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function baueMuster() {
  muster = [];
  for (const [de, u] of Object.entries(katalog?.server || {})) {
    if (!/\{\d+\}/.test(de)) continue;
    const nr = [];
    const re = de.split(/\{(\d+)\}/).map((teil, i) => (i % 2 ? (nr.push(Number(teil)), "([\\s\\S]*?)") : maskiere(teil))).join("");
    muster.push({ anfang: de.slice(0, de.indexOf("{")), re: new RegExp(`^${re}$`), nr, u, laenge: de.replace(/\{\d+\}/g, "").length, kurz: (de.replace(/\{\d+\}/g, "").match(/\p{L}/gu) || []).length < 6 });
  }
  muster.sort((a, b) => b.laenge - a.laenge); // das genaueste Muster zuerst
}
const merkServer = new Map();
export function ts(text, kurz = false) {
  if (typeof text !== "string" || !text || (!katalog && !PSEUDO)) return text;
  if (PSEUDO) return text.startsWith("⟦") ? text : `⟦${text}⟧`;
  const merkt = (kurz ? "1" : "0") + text;
  let u = merkServer.get(merkt);
  if (u !== undefined) return u;
  const [, vorn, kern, hinten] = RAND.exec(text);
  if (besitzt(katalog.server, kern)) u = vorn + katalog.server[kern] + hinten;
  else {
    if (!muster) baueMuster();
    u = text;
    for (const m of muster) {
      if (m.kurz && !kurz || !kern.startsWith(m.anfang)) continue;
      const t = m.re.exec(kern);
      if (!t) continue;
      const werte = [];
      m.nr.forEach((n, i) => { werte[n] = t[i + 1]; });
      u = vorn + fuelle(m.u, werte) + hinten;
      break;
    }
  }
  if (merkServer.size > 5000) merkServer.clear();
  merkServer.set(merkt, u);
  return u;
}

// ---------- Fertige Oberflächenteile fremder Dateien ----------
// Die Personalisierung von Rasterglas (rasterglas/personal.js) baut ihre Texte selbst und bleibt unverändert.
// Übersetzt nur Knoten, deren Text genau einem der übergebenen Texte entspricht ({ deutsch: übersetzt }).
export function uebersetzeBaum(wurzel, texte) {
  if (sprache === "de" && !PSEUDO) return;
  const eins = (v) => (besitzt(texte, v?.trim()) ? v.replace(v.trim(), () => texte[v.trim()]) : null);
  const lauf = document.createTreeWalker(wurzel, NodeFilter.SHOW_TEXT);
  for (let n = lauf.nextNode(); n; n = lauf.nextNode()) { const u = eins(n.nodeValue); if (u !== null && u !== n.nodeValue) n.nodeValue = u; }
  for (const el of wurzel.querySelectorAll("[aria-label],[title],[placeholder]")) {
    for (const a of ["aria-label", "title", "placeholder"]) { const u = eins(el.getAttribute(a)); if (u !== null) el.setAttribute(a, u); }
  }
}

// Sprache für diesen Browser festlegen ("" = wieder wie der Hive) und neu laden
export function setzeSprache(code) {
  try { if (kennt(code)) localStorage.setItem("hv.lang", code); else localStorage.removeItem("hv.lang"); } catch { /* ohne Speicher gilt sie nur hier nicht */ }
  location.reload();
}

const laenderNamen = sprache === "de" ? null : new Intl.DisplayNames([LOCALE], { type: "region", fallback: "none" });
export function landName(cc) {
  try { return laenderNamen?.of(cc) || ""; } catch { return ""; }
}
