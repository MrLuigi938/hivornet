// Kleine DOM-Helfer. Texte werden IMMER als Textknoten eingefügt, nie als HTML:
// alles, was Angreifer schicken (Befehle, User-Agents, Pfade), bleibt so harmlos.

import { LOCALE, _, mehrzahl, sprache, ts } from "./i18n.js";
import { uebersetzeAntwort } from "./serverfelder.js";

const SVGNS = "http://www.w3.org/2000/svg";

// Steuerzeichen und Richtungszeichen (z. B. U+202E) aus Angreifertexten sichtbar
// ersetzen, damit sie die Anzeige nicht verdrehen oder Inhalte verstecken.
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F؜​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
export const safeText = (s) => String(s).replace(CONTROL, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);

// Flagge als Emoji aus dem Ländercode. Angezeigt wird sie mit der eingebetteten
// Schrift "Twemoji Country Flags" (flags.woff2), weil Windows Flaggen-Emojis sonst
// nur als zwei Buchstaben darstellt.
export function flag(cc) {
  if (!/^[A-Z]{2}$/.test(cc || "")) return null;
  const emoji = String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
  const el = document.createElement("span");
  el.className = "flag";
  el.setAttribute("aria-hidden", "true");
  el.textContent = emoji;
  return el;
}

function append(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(safeText(k)));
  }
}

// Adress-Attribute nur mit harmlosen Schemata (zweite Sicherung, Hinweis aus dem dritten
// Audit): relativ, http(s), mailto oder blob. javascript:, data: und alles andere wird
// nicht gesetzt. Browser übergehen Leer- und Steuerzeichen im Schema ("java\tscript:"),
// darum werden sie vor der Prüfung entfernt.
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href", "poster", "srcset"]);
const SAFE_SCHEME = new Set(["http", "https", "mailto", "blob"]);
export function safeURL(v) {
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(String(v).replace(/[\u0000- \u007f-\u009f]/g, ""));
  return !m || SAFE_SCHEME.has(m[1].toLowerCase());
}

function setAttrs(el, attrs, svg) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (URL_ATTRS.has(k.toLowerCase()) && !safeURL(v)) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class") el.setAttribute("class", v);
    else if (k === "style" && typeof v === "object") {
      for (const [sk, sv] of Object.entries(v)) sk.startsWith("--") ? el.style.setProperty(sk, sv) : (el.style[sk] = sv);
    }
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (!svg && (k === "value" || k === "checked" || k === "disabled" || k === "selected")) el[k] = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
}

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  setAttrs(el, attrs, false);
  append(el, kids);
  return el;
}

export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  setAttrs(el, attrs, true);
  append(el, kids);
  return el;
}

export function mount(el, ...kids) {
  el.replaceChildren();
  append(el, kids);
  return el;
}

// ---------- Rückfrage ----------
// Statt confirm(): ein Dialog mit Knöpfen, die sagen, was passiert (Rasterglas, Abschnitt 7 und 13).
// frage("„Home“ löschen?", "9 Kacheln verschwinden.", { ja: "Löschen", gefahr: true }) → Promise<boolean>
// Esc und „nein“ ergeben false. Der sichere Knopf hat den Fokus, damit Enter nichts Unumkehrbares auslöst.
let frageNr = 0;
export function frage(titel, text, { ja = _("Weiter"), nein = _("Abbrechen"), gefahr = false } = {}) {
  return new Promise((fertig) => {
    const id = "hv-frage-" + (++frageNr);
    const neinBtn = h("button", { type: "button", class: "btn", autofocus: true }, nein);
    const jaBtn = h("button", { type: "button", class: gefahr ? "btn danger voll" : "btn primary" }, ja);
    const d = h("dialog", { class: "rg-dialog frage", "aria-labelledby": id },
      h("h2", { class: "rg-abschnitt", id }, titel),
      text ? h("p", null, text) : null,
      h("div", { class: "rg-reihe ende frage-knoepfe" }, neinBtn, jaBtn));
    let antwort = false;
    neinBtn.onclick = () => d.close();
    jaBtn.onclick = () => { antwort = true; d.close(); };
    zeigeDialog(d, () => fertig(antwort));
    neinBtn.focus();
  });
}
function zeigeDialog(d, zu) {
  d.addEventListener("close", () => { zu?.(); setTimeout(() => d.remove(), 400); }); // erst nach dem Ausblenden entfernen
  document.body.append(d);
  d.showModal();
}
// Kurze Meldung statt alert()
export function hinweis(titel, text) {
  const id = "hv-frage-" + (++frageNr);
  const zu = h("button", { type: "button", class: "btn", autofocus: true }, _("Schließen"));
  const d = h("dialog", { class: "rg-dialog frage", "aria-labelledby": id },
    h("h2", { class: "rg-abschnitt", id }, titel), text ? h("p", null, text) : null,
    h("div", { class: "rg-reihe ende frage-knoepfe" }, zu));
  zu.onclick = () => d.close();
  zeigeDialog(d);
}
// Eine Zeile Text abfragen statt prompt(): Promise mit dem Text, null bei Abbruch
export function eingabe(titel, name, { ja = _("Weiter"), wert = "", maxlength = 200 } = {}) {
  return new Promise((fertig) => {
    const id = "hv-frage-" + (++frageNr);
    const feld = h("input", { value: wert, maxlength, required: true, autocomplete: "off" });
    const nein = h("button", { type: "button", class: "btn" }, _("Abbrechen"));
    let antwort = null;
    const d = h("dialog", { class: "rg-dialog frage", "aria-labelledby": id },
      h("form", { method: "dialog", onsubmit: () => { antwort = feld.value.trim() || null; } },
        h("h2", { class: "rg-abschnitt", id }, titel),
        h("label", { class: "frage-feld" }, h("span", null, name), feld),
        h("div", { class: "rg-reihe ende frage-knoepfe" }, nein, h("button", { type: "submit", class: "btn primary" }, ja))));
    nein.onclick = () => d.close();
    zeigeDialog(d, () => fertig(antwort));
    feld.focus();
  });
}

// ---------- API ----------

export class AuthError extends Error {}

export async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", credentials: "same-origin", headers: { "X-Sprache": sprache } };
  if (init.method !== "GET") init.headers["X-Requested-With"] = "hivornet";
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let r = await fetch("api/" + path, init);
  // 503 mit Retry-After: Der Hive rechnet noch (große Datenbank). Weiter warten, solange die Seite offen ist.
  const ort = location.hash, bis = Date.now() + 5 * 60e3;
  while (r.status === 503 && r.headers.get("Retry-After") && init.method === "GET" && location.hash === ort && Date.now() < bis) {
    await new Promise((f) => setTimeout(f, 1000 * Math.min(10, Number(r.headers.get("Retry-After")) || 2)));
    r = await fetch("api/" + path, init);
  }
  let data = null;
  try { data = await r.json(); } catch { /* leer */ }
  if (r.status === 401 && !opts.noAuthRedirect) throw new AuthError(_("nicht angemeldet"));
  if (!r.ok) throw Object.assign(new Error(ts((data && data.error) || "") || r.statusText), { status: r.status });
  return uebersetzeAntwort(path, data);
}

// ---------- Formatierung ----------

const nf = new Intl.NumberFormat(LOCALE);
export const fmtNum = (n) => nf.format(Number(n) || 0);
// Zahl mit fester Zahl von Nachkommastellen in der Schreibweise der Sprache (deutsch 1,5; englisch 1.5)
export const fmtKomma = (n, stellen) => Number(n).toLocaleString(LOCALE, { minimumFractionDigits: stellen, maximumFractionDigits: stellen });

export function fmtBytes(b) {
  if (b === undefined || b === null || b < 0) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? fmtKomma(b, 1) : b) + " " + u[i];
}

export function fmtDur(ms) {
  ms = Number(ms) || 0;
  if (ms < 1000) return ms + " ms";
  let sec = Math.round(ms / 1000);
  const d = Math.floor(sec / 86400); sec -= d * 86400;
  const hh = Math.floor(sec / 3600); sec -= hh * 3600;
  const mm = Math.floor(sec / 60); sec -= mm * 60;
  if (d) return _`${d} T ${hh} Std`;
  if (hh) return _`${hh} Std ${mm} Min`;
  if (mm) return _`${mm} Min ${sec} s`;
  return `${sec} s`;
}

// Datum und Uhrzeit in der gewählten Sprache. Im Arabischen setzt der Browser Richtungszeichen zwischen
// die Ziffern; sie kommen weg, weil safeText sie wie in Angreifertext sichtbar machte.
const ohneRichtung = (s) => s.replace(/[\u061c\u200e\u200f]/g, "");
export const lokal = (d, opt) => ohneRichtung(new Date(d).toLocaleString(LOCALE, opt));
const dtf = new Intl.DateTimeFormat(LOCALE, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const tf = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
export function toMs(t) { return typeof t === "number" ? t : Date.parse(t); }
export function fmtTime(t) {
  const ms = toMs(t);
  if (!ms) return "–";
  const d = new Date(ms);
  return Date.now() - ms < 86400000 && d.getDate() === new Date().getDate() ? tf.format(d) : ohneRichtung(dtf.format(d));
}
export function fmtDateTime(t) { const ms = toMs(t); return ms ? ohneRichtung(dtf.format(new Date(ms))) : "–"; }

// Uhrzeit "HH:MM" (für Achsen und Zeitspannen); fmtClockDay setzt bei einem anderen Tag als heute "TT.MM." davor.
const hm = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" });
const dm = new Intl.DateTimeFormat(LOCALE, { day: "2-digit", month: "2-digit" });
const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
export function fmtClock(t) { const ms = toMs(t); return ms ? hm.format(new Date(ms)) : "–"; }
export function fmtClockDay(t, ref = Date.now()) {
  const ms = toMs(t);
  if (!ms) return "–";
  return (sameDay(ms, ref) ? "" : ohneRichtung(dm.format(new Date(ms))) + " ") + hm.format(new Date(ms));
}
// Zeitspanne: "17:43–18:02"; ist der Beginn nicht von heute, steht das Datum davor, bei Tageswechsel auch beim Ende.
export function fmtSpan(first, last) {
  const a = toMs(first), b = toMs(last);
  if (!a || !b) return "–";
  return fmtClockDay(a) + "–" + (sameDay(a, b) ? fmtClock(b) : fmtClockDay(b, a));
}

// Plural: plural(1, "Sitzung", "Sitzungen") -> "1 Sitzung", plural(2, ...) -> "2 Sitzungen"
export function plural(n, ein, mehr) { return `${fmtNum(n)} ${mehrzahl(n, ein, mehr)}`; }
// Tag und Monat kurz, für Achsen: deutsch "12.3.", englisch "12/3"
const tagKurz = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "numeric" });
export const fmtTagKurz = (d) => ohneRichtung(tagKurz.format(d instanceof Date ? d : new Date(d)));

// Anzeige einer Zugangsdaten-Kombination "Benutzer / Passwort": leere Teile heißen "(leer)", nicht nur " / "
export function credText(key) {
  const k = String(key ?? ""), i = k.indexOf(" / ");
  if (i < 0) return k.trim() === "/" ? _("(leer) / (leer)") : k;
  const pw = k.slice(i + 3);
  return `${k.slice(0, i) || _("(leer)")} / ${pw === "(gehasht)" ? _("(gehasht)") : pw || _("(leer)")}`;
}

// Wann gilt ein Angreifer als "aktiv"? Eine Definition für Kopfzeile, Seite Angriffe, Dashboard und Profil:
// Aktivität in den letzten 15 Minuten (gleich dem Abstand, der Ereignisse zu einem Angriff bündelt, hive/attacks.go).
// "Läuft gerade" ist enger (unter einer Minute) und heißt deshalb anders.
export const ACTIVE_MS = 15 * 60e3, LIVE_MS = 60e3;
export const ACTIVE_TITLE = _("aktiv = Aktivität in den letzten 15 Minuten");
export function activeBadge(last, now = Date.now()) {
  const age = now - toMs(last);
  if (age < LIVE_MS) return h("span", { class: "badge active", title: _("läuft gerade = letztes Ereignis vor weniger als einer Minute") }, _("● läuft gerade"));
  if (age < ACTIVE_MS) return h("span", { class: "badge active", title: ACTIVE_TITLE }, _("● aktiv"));
  return null;
}

export function relTime(t) {
  const ms = toMs(t);
  if (!ms || ms < 0 || new Date(ms).getFullYear() < 2000) return _("nie");
  const d = (Date.now() - ms) / 1000;
  if (d < 5) return _("gerade eben");
  if (d < 60) return _`vor ${Math.round(d)} s`;
  if (d < 3600) return _`vor ${Math.round(d / 60)} Min`;
  if (d < 86400) return _`vor ${Math.round(d / 3600)} Std`;
  return _`vor ${Math.round(d / 86400)} T`;
}

// ---------- Tooltip ----------

const tip = () => document.getElementById("tip");

export function showTip(ev, title, rows) {
  const t = tip();
  mount(t, h("div", { class: "t" }, title),
    (rows || []).map(([k, v, color]) => h("div", { class: "row" },
      h("span", null, color ? h("i", { class: "swatch", style: { background: color } }) : null, k),
      h("span", { class: "num" }, v))));
  t.hidden = false;
  moveTip(ev);
}

export function moveTip(ev) {
  const t = tip();
  const pad = 14;
  let x = ev.clientX + pad, y = ev.clientY + pad;
  const r = t.getBoundingClientRect();
  if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - pad;
  if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - pad;
  t.style.left = Math.max(4, x) + "px";
  t.style.top = Math.max(4, y) + "px";
}

export function hideTip() { tip().hidden = true; }

export function hoverTip(el, fn) {
  el.addEventListener("mouseenter", (e) => { const [t, r] = fn(); showTip(e, t, r); });
  el.addEventListener("mousemove", moveTip);
  el.addEventListener("mouseleave", hideTip);
  return el;
}

// ---------- Speicher pro Browser ----------

export function store(key, val) {
  try {
    if (val === undefined) return localStorage.getItem("hv." + key);
    localStorage.setItem("hv." + key, val);
  } catch { /* privates Fenster o. ä. */ }
  return null;
}

// ---------- Reiter am Fuß einer Karte (statt gestapelter Aufklapplisten) ----------
// panels([{ label, count, tone, body }], { open, key }): Eine Leiste mit Reitern; jeder zeigt
// Titel und Zähler. Ein Klick öffnet den Inhalt darunter, ein zweiter schließt ihn wieder.
// body ist ein Knoten oder eine Funktion, die ihn beim ersten Öffnen baut (lädt erst dann).
// tone "warn"/"err" färbt den Zähler. key merkt sich im Browser, welcher Reiter offen war.
let panelSeq = 0;
export function panels(items, { open = null, key = null } = {}) {
  items = items.filter(Boolean);
  const id = "pn" + ++panelSeq;
  const built = new Map();
  const body = h("div", { class: "panel-body", role: "tabpanel", hidden: true });
  let cur = -1;
  const btns = items.map((it, i) => h("button", {
    type: "button", class: "panel-tab", role: "tab", id: `${id}-${i}`, "aria-selected": "false", "aria-controls": id,
    onclick: () => show(cur === i ? -1 : i),
  }, h("span", null, it.label),
  it.count !== undefined && it.count !== null ? h("span", { class: "count" + (it.tone ? " " + it.tone : "") }, typeof it.count === "number" ? fmtNum(it.count) : it.count) : null,
  h("i", { class: "chev", "aria-hidden": "true" })));
  body.id = id;
  function show(i) {
    cur = i;
    btns.forEach((b, j) => { b.setAttribute("aria-selected", String(j === i)); b.classList.toggle("on", j === i); });
    if (key) store("panel." + key, i < 0 ? "" : items[i].label);
    if (i < 0) { body.hidden = true; mount(body); return; }
    if (!built.has(i)) built.set(i, typeof items[i].body === "function" ? items[i].body() : items[i].body);
    mount(body, built.get(i));
    body.setAttribute("aria-labelledby", btns[i].id);
    body.hidden = false;
  }
  const remembered = key ? store("panel." + key) : null;
  const start = remembered !== null && remembered !== undefined ? items.findIndex((it) => it.label === remembered) : items.findIndex((it) => it.label === open);
  if (start >= 0) show(start);
  return h("div", { class: "panels" }, h("div", { class: "panel-tabs", role: "tablist" }, btns), body);
}
