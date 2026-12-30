// Theme „Rasterglas“: die gemeinsame Designsprache unserer Programme, Standard von Hivornet (Regeln: KONZEPT.md des Designsystems,
// Systemdateien unverändert unter web/rasterglas/, Hivornet-Eigenes hier und in skins/rasterglas.css mit Präfix hv-).
// Einhängepunkte (themes.js): shell (Kopfleiste rg-kopf, geprägter Grund, Fußzeile, Handy-Leiste unten),
// onRoute (Auswahl der Handy-Leiste), einstellungen (vollständige Personalisierung, Abschnitt 8),
// login (Anmeldeseite auf dem Grund mit Glaslinse), cleanup.
// Die vier Fragen aus Abschnitt 11:
//   Gegenstand: die Angriffe.  Aufbau: Lagebild mit Weltkarte, Zeitleiste und Listen (Seiten des Standards).
//   Die Punkte zeigen: im Grund den Zustand des Hives (Warnungen, Verbindung), auf der Karte die Herkunft der Angriffe.
//   Eigenes Element: die Weltkarte aus Punkten, Länder in den Angriffsstufen --rg-stufe-*.
import { _, sprache, uebersetzeBaum } from "../i18n.js";
import { RASTERGLAS_TEXTE } from "./rasterglas-texte.js";
import { sprachAuswahl } from "../einrichtung.js";
import { h, s, mount, api, store, fmtNum } from "../dom.js";
import { state } from "../app.js";
import { colorMode, setColorMode } from "../themes.js";

// ---------- Systemdateien laden (klassische Skripte, einmal je Seite) ----------
const SYS = "rasterglas/";
function skript(datei, extra) {
  return new Promise((ok, nein) => {
    const el = document.createElement("script");
    el.src = SYS + datei;
    if (extra) Object.assign(el.dataset, extra);
    // Hängt eine Anfrage (langsamer Pi, Proxy), gilt nach 8 s der Standard statt einer leeren Seite
    const frist = setTimeout(() => nein(new Error(_`Rasterglas: ${datei} lädt nicht (Zeitüberschreitung)`)), 8000);
    el.onload = () => { clearTimeout(frist); ok(); };
    el.onerror = () => { clearTimeout(frist); nein(new Error(_`Rasterglas: ${datei} fehlt`)); };
    document.head.append(el);
  });
}
document.documentElement.dataset.programm = "hivornet";
// Gestalten-Modus der Anmeldeseite (?anmeldung-gestalten, nur Admins): eigener Schlüssel nach Abschnitt 8,
// damit das Aussehen der Anmeldeseite nicht die eigene Personalisierung überschreibt.
const GESTALTEN = new URLSearchParams(location.search).has("anmeldung-gestalten");
if (!window.RasterglasPersonal) {
  // Reihenfolge wie in KONZEPT.md, Abschnitt 4: symbole vor rasterglas, personal mit eigenem Schlüssel
  await skript("personal.js", { schluessel: GESTALTEN ? "hivornet-anmeldung" : "hivornet" });
  await skript("symbole.js");
  await skript("rasterglas.js");
  await skript("grund.js");
}

// Mitgebrachte Hintergrundbilder (eigene lädt der Nutzer in den Einstellungen hoch, sie liegen im Browser)
const BILDER = [{ id: "nebel", name: _("Nebel"), url: SYS + "bilder/nebel.svg" }, { id: "duene", name: _("Düne"), url: SYS + "bilder/duene.svg" }];
const MODUS = { dunkel: "dark", hell: "light", system: "system" };
const MODUS_ZURUECK = { dark: "dunkel", light: "hell", system: "system" };

// Voreinstellungen der Personalisierung (wie VORGABE in personal.js). Die Anmeldeseite startet damit,
// bis ein Admin etwas anderes speichert; so zeigt sie nie die Einstellungen des zuletzt angemeldeten Browsers.
const VORGABE = { modus: "dunkel", hintergrund: "raster", grund: "licht", punktlicht: "an", ausbreitung: .3, motiv: "zustand", bilder: [], wechsel: "seite",
  dimmen: .6, weich: 0, ecken: "rund", dichte: "normal", bewegung: "an", farbton: null, ton: null, satt: 1, licht: 0, tiefe: .6 };
const ANMELDE_SATZ = _("Melde dich an, um die Angriffe auf deine Honeypots zu sehen.");

// Eigene Bilder der Anmeldeseite liegen auf dem Hive (loginlook.go), damit alle sie sehen (start({ ablage })).
const anmeldeAblage = {
  liste: () => api("anmeldung/bilder", { noAuthRedirect: true }),
  lade: (id) => "api/anmeldung/bilder/" + encodeURIComponent(id),
  lege: async (blob, name) => {
    // toWellFormed: personal.js kürzt Namen auf 60 Zeichen und kann dabei ein Emoji teilen (encodeURIComponent würfe)
    const r = await fetch("api/anmeldung/bilder?name=" + encodeURIComponent((name || "").toWellFormed?.() ?? ""), {
      method: "POST", credentials: "same-origin", headers: { "X-Requested-With": "hivornet", "Content-Type": "image/jpeg" }, body: blob });
    const d = await r.json().catch(() => null);
    if (!r.ok) throw new Error((d && d.error) || _("Hochladen fehlgeschlagen"));
    return d;
  },
  weg: (id) => api("anmeldung/bilder/" + encodeURIComponent(id), { method: "DELETE" }),
};

// Übernahme alter Einstellungen (Abschnitt 8): Hatte der Browser schon einen Farbmodus, gilt er beim ersten Mal.
try {
  if (!GESTALTEN && localStorage.getItem("rasterglas:hivornet") === null && store("theme")) RasterglasPersonal.setze({ modus: MODUS_ZURUECK[colorMode()] });
} catch { /* ohne Speicher gilt die Voreinstellung */ }

// Die Systemdateien schreiben ihre Texte deutsch in die Seite; hier werden sie übersetzt (rasterglas-texte.js)
if (sprache !== "de") {
  const deutsch = Rasterglas.hinweis, u = (x) => RASTERGLAS_TEXTE[x] || x;
  Rasterglas.hinweis = (text, o) => deutsch(u(text), o && { ...o, knopf: o.knopf && u(o.knopf) });
}
function personalBauen(box) {
  RasterglasPersonal.baue(box);
  const uebersetze = () => uebersetzeBaum(box, RASTERGLAS_TEXTE);
  uebersetze();
  new MutationObserver(uebersetze).observe(box, { childList: true, subtree: true }); // nach „Zurücksetzen“ und neuen Bildern
}

// Symbol als Knoten. Die Zeichenketten kommen aus symbole.js, nie aus Daten.
function sym(name, extra) {
  const t = document.createElement("template");
  t.innerHTML = RasterglasSymbole.linie(name);
  const el = t.content.firstElementChild;
  if (extra) el.classList.add(extra);
  return el;
}

// Tag/Nacht aus der Personalisierung an Hivornet weitergeben, damit Karten, Diagramme und andere Themes
// denselben Modus sehen. Gemerkt bleibt er unter "theme" wie bisher.
function aufPersonal(e) {
  const m = MODUS[e.detail?.modus];
  if (m && m !== colorMode()) setColorMode(m);
}

// ---------- Zustand ----------
let R = null; // { grund, unten, mehr, sysTimer, liveAus, pulsZuletzt }
const AN = "rg"; // Klasse am body, solange das Theme aktiv ist

// Ein Grund für Rahmen und Anmeldeseite. data-warnung zeigt echten Zustand (Abschnitt 5.4).
function neuerGrund() {
  return h("canvas", { class: "rg-grund", "data-rg-grund": "", "data-rollt": "", "data-warnung": "0", "aria-hidden": "true" });
}
function grundStart(optionen) {
  document.body.classList.add(AN);
  RasterglasGrund.start();
  document.removeEventListener("rg-personal", aufPersonal);
  if (optionen) { RasterglasPersonal.start({ bilder: BILDER, ...optionen }); return; } // Anmeldeseite: nichts weitergeben
  RasterglasPersonal.start({ bilder: BILDER });
  document.addEventListener("rg-personal", aufPersonal);
}

// Muster für die Weltkarte: gefüllte Landfläche mit Punkten darauf, je Angriffsstufe ein Muster (Kartenkoordinaten in Grad).
function kartenMuster() {
  if (document.getElementById("hv-muster")) return null;
  const defs = s("defs", null, [0, 1, 2, 3, 4, 5].map((k) =>
    s("pattern", { id: "hv-p" + k, width: 3, height: 3, patternUnits: "userSpaceOnUse" },
      s("rect", { class: "hv-f" + k, x: -0.1, y: -0.1, width: 3.2, height: 3.2 }), // etwas größer, sonst sieht man Nähte
      s("circle", { class: "hv-p hv-p" + k, cx: 1.5, cy: 1.5, r: 0.55 }))));
  return s("svg", { id: "hv-muster", class: "hv-muster", width: 0, height: 0, "aria-hidden": "true", focusable: "false" }, defs);
}

// ---------- Fußzeile (Abschnitt 9) ----------
function fuss(inApp) {
  const u = state.user || {};
  const name = inApp ? [h("b", null, "Hivornet"), u.version && u.version !== "dev" ? h("span", { class: "version" }, u.version) : null, " · "] : null;
  const zeile = h("span", null, name,
    _("Erdacht mit "), sym("herz", "herz"), _(" von "),
    h("a", { href: "https://github.com/MrLuigi938", target: "_blank", rel: "noopener noreferrer" }, _("Luis Blum")),
    _(" · gebaut mit KI "), sym("funke", "funke"));
  let neu = null;
  if (inApp && u.update) {
    neu = h("span", { class: "hv-update" },
      h("a", { class: "neu", href: u.update.url, target: "_blank", rel: "noopener noreferrer" }, sym("oben"), _`Version ${u.update.version} ist da`),
      u.can_install && u.role === "admin" ? h("button", { type: "button", class: "rg-knopf leise niedrig", onclick: () => updateFragen(u.update.version) }, _("Jetzt aktualisieren")) : null);
  }
  return h("footer", { class: "rg-fuss" }, zeile, neu);
}

// Rückfrage als Dialog statt confirm() (Verbotsliste, Abschnitt 13)
function updateFragen(version) {
  const titel = "hv-upd-t";
  const melde = h("p", { class: "rg-leise", hidden: true });
  const ja = h("button", { type: "button", class: "rg-knopf haupt" }, _("Jetzt aktualisieren"));
  const nein = h("button", { type: "button", class: "rg-knopf leise", autofocus: true }, _("Später"));
  const d = h("dialog", { class: "rg-dialog", "aria-labelledby": titel },
    h("h2", { class: "rg-abschnitt", id: titel }, _`Auf Version ${version} aktualisieren?`),
    h("p", null, _("Die Dienste starten dabei neu. Die Seite lädt danach von selbst neu.")),
    melde,
    h("div", { class: "rg-reihe ende" }, nein, ja));
  nein.onclick = () => d.close();
  d.addEventListener("close", () => setTimeout(() => d.remove(), 400)); // Ausgang zu Ende laufen lassen
  ja.onclick = async () => {
    ja.disabled = true;
    try {
      await api("update", { method: "POST" });
      melde.textContent = _("Update läuft. Die Seite lädt in etwa zwei Minuten neu.");
      melde.hidden = false;
      setTimeout(() => location.reload(), 120000);
    } catch (e) { melde.textContent = e.message; melde.hidden = false; ja.disabled = false; }
  };
  document.body.append(d);
  d.showModal();
}

// ---------- Zustand im Grund: Warnungen des Hives oder getrennte Verbindung ----------
async function zustand() {
  if (!R) return;
  let warn = false;
  try { const sys = await api("system", { noAuthRedirect: true }); warn = !!(sys && sys.warnings && sys.warnings.length); } catch { /* bleibt */ }
  const live = document.getElementById("live");
  if (live && live.dataset.state === "getrennt") warn = true;
  if (R?.grund) R.grund.dataset.warnung = warn ? "1" : "0";
}

// ---------- Einhängepunkt: Rahmen ----------
const UNTEN = [["#/", _("Start"), "haus"], ["#/attacks", _("Angriffe"), "schild"], ["#/funde", _("Funde"), "fund"], ["#/system", _("System"), "chip"]];
const ICONS = { "#/analysis": "balken", "#/insights": "licht", "#/creds": "schluessel", "#/koeder": "blatt", "#/tarpit": "uhr" };

export function shell(app, teile) {
  cleanup();
  if (GESTALTEN && teile.user.role === "admin") return gestalten(app);
  const grund = neuerGrund();
  const logo = h("img", { class: "hv-logo", src: "favicon.svg", alt: "" });
  // Passen nicht alle Bereiche, wandern die hinteren in „Mehr“ (Regel 2: nichts überschneidet sich)
  const navMehr = h("button", { type: "button", class: "hv-navmehr", hidden: true, "aria-haspopup": "menu", onclick: (e) => menueAuf(e.currentTarget, R.mehrOben) }, _("Mehr"), sym("unten"));
  const nav = h("nav", { class: "rg-wahl rg-ab-640 hv-nav", "aria-label": _("Bereiche"), "data-selbst": "" },
    teile.nav.map(([href, label]) => h("a", { href, "data-navlink": "" }, label)), navMehr);
  const mehrOben = h("div", { class: "rg-menue", popover: "", id: "hv-mehr-oben" });
  teile.live.classList.add("rg-ab-1024");
  // Name im Benutzerknopf auf dem Handy ausblenden (CSS), der Anfangsbuchstabe bleibt
  const ub = teile.userMenu.querySelector("button");
  if (ub) {
    const name = [...ub.childNodes].find((n) => n.nodeType === 3);
    if (name) ub.replaceChild(h("span", { class: "hv-name" }, name.textContent), name);
    ub.setAttribute("aria-label", _("Benutzermenü von ") + teile.user.username);
  }
  const top = h("div", { class: "top" });
  const main = h("div");
  // Überschrift und Seite wechseln gemeinsam (Rasterglas.tausche, Abschnitt 6.2)
  const inhalt = h("div", { class: "hv-inhalt" }, top, main);
  const seite = h("div", { class: "hv-seite" },
    h("header", { class: "rg-kopf hv-kopf" }, h("a", { class: "name", href: "#/" }, logo, "Hivornet"), nav, teile.live, teile.userMenu),
    h("main", null, inhalt),
    fuss(true));

  // Handy: vier Bereiche und „Mehr“ unten (Abschnitt 5.6, bis 640 px)
  const unten = h("nav", { class: "rg-wahl unten", "aria-label": _("Bereiche unten"), "data-selbst": "" },
    UNTEN.map(([href, label, icon]) => h("button", { type: "button", "data-href": href, onclick: () => { location.hash = href; } }, sym(icon), label)),
    h("button", { type: "button", "data-mehr": "", "aria-haspopup": "menu", onclick: (e) => menueAuf(e.currentTarget, R.mehr) }, sym("mehr"), _("Mehr")));
  const rest = teile.nav.filter(([href]) => !UNTEN.some(([u]) => u === href));
  const mehr = h("div", { class: "rg-menue", popover: "", id: "hv-mehr" },
    rest.map(([href, label]) => h("button", { type: "button", onclick: () => { mehr.hidePopover(); location.hash = href; } }, sym(ICONS[href] || "rechts"), label)));

  mount(app, grund, seite, h("div", { class: "hv-unten rg-bis-640" }, unten), mehr, mehrOben, kartenMuster());
  R = { grund, unten, mehr, mehrOben, nav, navMehr, inhalt, top, main, pfad: null, navHash: null,
    folge: [...teile.nav.map(([href]) => href), "#/settings", "#/logs"], sysTimer: setInterval(() => { if (!document.hidden) zustand(); }, 60000), pulsZuletzt: 0 };
  // Auswahlleisten des Standards (.seg, .subnav) bekommen gleitendes Glas; Werte der Übersicht laufen um
  R.inhaltBeob = new MutationObserver(() => segs(inhalt));
  R.inhaltBeob.observe(inhalt, { childList: true, subtree: true });
  R.mainBeob = new MutationObserver((liste) => werteUmlaufen(liste));
  R.mainBeob.observe(main, { childList: true });
  R.navBeob = new ResizeObserver(() => passeNav());
  R.navBeob.observe(seite);
  document.fonts?.ready.then(() => passeNav());
  // Neue Funde mit Download sind wichtig genug für einen einzelnen Ring im Grund (Abschnitt 6.1, sparsam)
  const onEv = (ev) => {
    if (!R || ev?.type !== "download" || Date.now() - R.pulsZuletzt < 60000) return;
    R.pulsZuletzt = Date.now();
    RasterglasGrund.puls(R.grund);
  };
  state.liveFns.add(onEv);
  R.liveAus = () => state.liveFns.delete(onEv);
  // Verbindung getrennt/verbunden sofort im Grund zeigen
  R.liveBeob = new MutationObserver(() => zustand());
  R.liveBeob.observe(teile.live, { attributes: true, attributeFilter: ["data-state"] });

  grundStart();
  Rasterglas.start(seite);
  Rasterglas.start(unten);
  Rasterglas.start(mehr);
  zustand();
  return { main, top };
}

function menueAuf(knopf, menue) {
  const r = knopf.getBoundingClientRect();
  Rasterglas.menue(menue === R.mehr ? r.right : r.left, menue === R.mehr ? r.top : r.bottom + 8, menue);
}

// Kopfleiste: so viele Bereiche zeigen, wie hineinpassen, den Rest in „Mehr“
function passeNav() {
  if (!R || !R.nav.isConnected) return;
  const links = [...R.nav.querySelectorAll("a[data-navlink]")];
  links.forEach((a) => { a.hidden = false; });
  R.navMehr.hidden = true;
  const weg = [];
  if (R.nav.scrollWidth > R.nav.clientWidth + 1) {
    R.navMehr.hidden = false;
    for (let i = links.length - 1; i > 0 && R.nav.scrollWidth > R.nav.clientWidth + 1; i--) { links[i].hidden = true; weg.unshift(links[i]); }
  }
  mount(R.mehrOben, weg.map((a) => h("button", { type: "button", onclick: () => { R.mehrOben.hidePopover(); location.hash = a.getAttribute("href"); } },
    sym(ICONS[a.getAttribute("href")] || "rechts"), a.textContent)));
  markiereMehr();
}
function markiereMehr() {
  if (!R) return;
  const verdeckt = [...R.nav.querySelectorAll("a[data-navlink][hidden]")].some((a) => a.hasAttribute("aria-current"));
  if (verdeckt) R.navMehr.setAttribute("aria-current", "true"); else R.navMehr.removeAttribute("aria-current");
}

// ---------- Einhängepunkt: Seitenwechsel ----------
export function onRoute({ navHash }) {
  if (!R) return;
  let gefunden = false;
  for (const b of R.unten.querySelectorAll("button[data-href]")) {
    const href = b.dataset.href;
    const on = href === "#/" ? navHash === "#/" || navHash === "" : navHash.startsWith(href);
    if (on) { b.setAttribute("aria-current", "true"); gefunden = true; } else b.removeAttribute("aria-current");
  }
  const m = R.unten.querySelector("[data-mehr]");
  if (gefunden) m.removeAttribute("aria-current"); else m.setAttribute("aria-current", "true");
  markiereMehr();
}

// ---------- Einhängepunkt: Bereichswechsel (Abschnitt 6) ----------
// Gleicher Bereich mit anderem Zeitraum oder Filter: kein Wechsel. Sonst Punktblende in Richtung der Reihenfolge.
const stelle = (navHash) => {
  if (!R) return 0;
  const i = R.folge.findIndex((href) => (href === "#/" ? navHash === "#/" || navHash === "" : navHash.startsWith(href)));
  return i < 0 ? R.folge.length : i;
};
export function wechsel({ tun, hash, navHash }) {
  if (!R?.inhalt?.isConnected) return false;
  const pfad = hash.split("?")[0];
  if (!R.pfad) { R.pfad = pfad; R.navHash = navHash; tun(); auftritt(); return true; } // erstes Öffnen
  if (pfad === R.pfad) return false;
  const i = stelle(navHash), j = stelle(R.navHash);
  const richtung = i !== j ? Math.sign(i - j) : 1;
  R.pfad = pfad; R.navHash = navHash;
  Rasterglas.tausche(R.inhalt, tun, richtung);
  // Sicherheitsnetz: Endet die Blende nicht sauber (Fenster verdeckt, Ereignis eines Kindes), bleibt keine Maske hängen
  const el = R.inhalt;
  clearTimeout(R.wechselRest);
  R.wechselRest = setTimeout(() => { el.classList.remove("rg-wechsel"); el.parentNode?.querySelectorAll(".rg-geht").forEach((x) => x.remove()); }, 1600);
  return true;
}

// Ein Auftritt pro Ansicht, nur beim ersten Öffnen (rg-auftritt am Elternelement der Kacheln, Abschnitt 6.4)
function auftritt() {
  R.auftrittBeob?.disconnect();
  const pruefe = () => {
    const host = R?.main.firstElementChild;
    if (!host || !host.firstElementChild || host.firstElementChild.matches("p.laden, p.muted")) return;
    let el = host;
    while (el.children.length === 1) el = el.firstElementChild;
    el.classList.add("rg-auftritt");
    beob.disconnect();
  };
  const beob = new MutationObserver(pruefe);
  R.auftrittBeob = beob;
  beob.observe(R.main, { childList: true, subtree: true });
  pruefe(); // die vorbereitete Seite ist oft schon da
}

// .seg und .subnav des Standards wie .rg-wahl führen: Das Glas gleitet zur Wahl. data-selbst: Die Seite setzt
// die Wahl selbst. Leisten nur mit „on“-Klasse bekommen aria-pressed, damit rasterglas.js die Wahl findet.
const gefuehrt = new WeakSet();
function segs(wurzel) {
  for (const el of wurzel.querySelectorAll(".seg:not(.rg-wahl), .subnav:not(.rg-wahl)")) {
    if (gefuehrt.has(el)) continue;
    gefuehrt.add(el);
    el.classList.add("rg-wahl");
    el.setAttribute("data-selbst", "");
    const knoepfe = () => [...el.children].filter((k) => k.matches("button, a"));
    const abgleich = () => {
      for (const k of knoepfe()) {
        if (k.hasAttribute("aria-current") || (k.hasAttribute("aria-pressed") && !k.dataset.hvPressed)) continue;
        k.dataset.hvPressed = "1"; // von hier gesetzt, folgt der Klasse
        k.setAttribute("aria-pressed", String(k.classList.contains("on")));
      }
      for (const k of knoepfe()) if (k.dataset.hvPressed) k.setAttribute("aria-pressed", String(k.classList.contains("on")));
    };
    abgleich();
    new MutationObserver(abgleich).observe(el, { attributes: true, subtree: true, attributeFilter: ["class"] });
    Rasterglas.start(el.parentElement || el); // start() richtet Nachfahren ein, nicht das Element selbst
  }
}

// Werte laufen um (Abschnitt 6.3): Ersetzt die stille Aktualisierung der Übersicht die Kacheln, zählen
// gleich benannte Zahlen vom alten zum neuen Wert. Nur auf der Übersicht, nie bei sekündlichen Werten.
const zahlAus = (text) => { // "1.234" bzw. "1,234" -> 1234; alles, was keine reine Zahl der Sprache ist: NaN
  const z = text.replace(/[^\d]/g, "");
  return z && fmtNum(Number(z)) === text ? Number(z) : NaN;
};
function zaehle(el, von, nach) { // wie Rasterglas.zahl, aber in der Schreibweise der gewählten Sprache
  const w = getComputedStyle(document.documentElement).getPropertyValue("--rg-t-auftritt").trim();
  const dauer = parseFloat(w) * (w.endsWith("ms") ? 1 : 1000) * 1.2, t0 = performance.now();
  const schritt = (t) => {
    const p = dauer > 5 ? Math.min(1, Math.max(0, (t - t0) / dauer)) : 1;
    el.textContent = fmtNum(Math.round(von + (nach - von) * p * p * (3 - 2 * p)));
    if (p < 1) requestAnimationFrame(schritt);
  };
  schritt(t0);
}
function werteUmlaufen(liste) {
  if (!R || R.pfad !== "#/") return;
  const weg = liste.flatMap((m) => [...m.removedNodes]).find((n) => n.nodeType === 1);
  const neu = R.main.firstElementChild;
  if (!weg || !neu || weg === neu) return;
  const alt = new Map([...weg.querySelectorAll(".kpis .tile")].map((k) => [k.querySelector(".label")?.textContent, k.querySelector(".value")]));
  for (const k of neu.querySelectorAll(".kpis .tile")) {
    const vorher = alt.get(k.querySelector(".label")?.textContent), wert = k.querySelector(".value");
    if (!vorher || !wert || wert.children.length || vorher.children.length) continue;
    const a = vorher.textContent.trim(), b = wert.textContent.trim();
    if (a === b || Number.isNaN(zahlAus(a)) || Number.isNaN(zahlAus(b))) continue;
    zaehle(wert, zahlAus(a), zahlAus(b));
  }
}

// ---------- Einhängepunkt: Einstellungen → Darstellung ----------
export function einstellungen() {
  const box = h("div", { class: "hv-personal" });
  personalBauen(box);
  if (state.user?.role === "admin") {
    // Abschnitt 8, Anmeldeseite: eigenes Aussehen, das ein Admin für alle einstellt
    box.append(h("section", { class: "hv-anmelde-eintrag" },
      h("h3", { class: "rg-gross" }, _("Anmeldeseite")),
      h("div", { class: "rg-zeile" },
        h("div", null, h("b", null, _("Aussehen der Anmeldeseite")), h("small", null, _("Gilt für alle, die sich anmelden: Farben, Hintergrund, Bewegung, Position des Formulars, Titel und ein Satz darunter."))),
        h("a", { class: "rg-knopf leise niedrig", href: location.pathname + "?anmeldung-gestalten#/" }, _("Gestalten")))));
  }
  Rasterglas.start(box);
  return box;
}

// ---------- Einhängepunkt: Anmeldeseite ----------
// teile = { fehler, anmelden(user, pass, { neuLaden }) → Promise, oidc: { label, href } | null }
// Das Aussehen stellt ein Admin ein (Abschnitt 8); nach der Anmeldung lädt die Seite neu, damit wieder die
// eigene Personalisierung gilt.
export function login(app, teile) {
  cleanup(); // nach dem Abmelden: Zeitgeber und Live-Handler des Rahmens abräumen
  api("anmeldung/aussehen", { noAuthRedirect: true }).catch(() => null).then((look) => {
    anmeldeSeite(app, look || {}, teile);
    grundStart({ werte: { ...VORGABE, ...(look?.werte || {}) }, ablage: anmeldeAblage });
    Rasterglas.start(app);
    (teile.oidc ? app.querySelector(".rg-knopf.haupt") : app.querySelector("#hv-lp"))?.focus();
  });
  return true;
}

// Baut die Anmeldeseite. Ohne teile (Gestalten-Modus) ist das Formular nur Vorschau.
function anmeldeSeite(app, look, teile) {
  const vorschau = !teile;
  const grund = neuerGrund();
  const meldung = h("p", { class: "hv-meldung", role: "alert" }, teile?.fehler || "");
  const user = h("input", { class: "rg-eingabe", id: "hv-lb", name: "username", autocomplete: "username", required: true, value: "admin", disabled: vorschau });
  const pass = h("input", { class: "rg-eingabe", id: "hv-lp", name: "password", type: "password", autocomplete: "current-password", required: true, disabled: vorschau });
  const oidc = teile?.oidc;
  // Zweiter Faktor: erscheint erst, wenn das Passwort stimmt und das Konto ihn verlangt
  const code = h("input", { class: "rg-eingabe", id: "hv-lc", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 20 });
  const codeZeile = h("div", { class: "rg-feld", hidden: true }, h("label", { for: "hv-lc" }, _("Code aus der Authenticator-App (oder ein Notfallcode)")), code);
  const senden = h("button", { type: "submit", class: oidc ? "rg-knopf leise" : "rg-knopf haupt", disabled: vorschau }, _("Anmelden"));
  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      if (vorschau) return;
      meldung.textContent = "";
      senden.setAttribute("aria-busy", "true");
      try {
        if (await teile.anmelden(user.value, pass.value, { neuLaden: true, code: code.value }) === "code") { codeZeile.hidden = false; code.focus(); }
      } catch (ex) { meldung.textContent = ex.message; code.value = ""; (codeZeile.hidden ? pass : code).focus(); } finally { senden.removeAttribute("aria-busy"); }
    },
  },
  h("div", { class: "rg-feld" }, h("label", { for: "hv-lb" }, _("Benutzername")), user),
  h("div", { class: "rg-feld" }, h("label", { for: "hv-lp" }, _("Passwort")), pass),
  codeZeile,
  meldung, senden);
  // Einmalanmeldung: ein Link, kein Formular (CSP form-action erlaubt keine Weiterleitung zum Anbieter)
  const sso = oidc ? [
    h("a", { class: "rg-knopf haupt", href: oidc.href }, oidc.label, punktbild("schluessel")),
    h("p", { class: "hv-oder" }, _("oder mit Passwort")),
  ] : null;
  const pos = ["links", "mitte", "rechts"].includes(look.position) ? look.position : "links";
  const titel = h("h1", { class: "rg-titel" }, look.titel || "Hivornet");
  const satz = h("p", { class: "rg-leise" }, look.text || ANMELDE_SATZ);
  const seite = h("div", { class: "hv-anmeldung hv-pos-" + pos },
    h("main", null, titel, satz, sso, form, vorschau ? null : sprachAuswahl()),
    fuss(false));
  mount(app, grund, h("div", { class: "hv-linse hv-linse-" + pos, "aria-hidden": "true" }), seite);
  return { seite, titel, satz };
}

// ---------- Gestalten-Modus der Anmeldeseite (nur Admins) ----------
// Vorschau der Anmeldeseite, daneben als Seitenpanel die Personalisierung (eigener Schlüssel) und
// Position, Titel, Satz. Jede Änderung geht sofort an den Hive. Router und Seiten laufen ins Leere.
function gestalten(app) {
  const leer = { main: h("div"), top: h("div") };
  api("anmeldung/aussehen").catch(() => ({})).then((look) => {
    look = { position: "links", titel: "", text: "", ...look };
    let werte = { ...VORGABE, ...(look.werte || {}) };
    const teile = anmeldeSeite(app, look, null);
    const status = h("span", { class: "rg-leise", role: "status" });
    let zeit = null;
    const speichere = () => {
      clearTimeout(zeit);
      zeit = setTimeout(async () => {
        try {
          await api("anmeldung/aussehen", { method: "PUT", body: { werte, position: look.position, titel: look.titel, text: look.text } });
          status.textContent = _("Gespeichert.");
        } catch (e) { status.textContent = e.message; }
      }, 400);
    };
    const wendeAn = () => {
      teile.seite.className = "hv-anmeldung hv-pos-" + look.position;
      app.querySelector(".hv-linse").className = "hv-linse hv-linse-" + look.position;
      teile.titel.textContent = look.titel || "Hivornet";
      teile.satz.textContent = look.text || ANMELDE_SATZ;
    };
    const posWahl = h("div", { class: "rg-wahl", role: "group", "aria-label": _("Position des Formulars") },
      [["links", _("Links")], ["mitte", _("Mitte")], ["rechts", _("Rechts")]].map(([v, l]) =>
        h("button", { type: "button", "aria-pressed": String(look.position === v), onclick: () => { look.position = v; wendeAn(); speichere(); } }, l)));
    const titelIn = h("input", { class: "rg-eingabe", maxlength: 60, value: look.titel, placeholder: "Hivornet", "aria-label": _("Titel") });
    const satzIn = h("input", { class: "rg-eingabe", maxlength: 200, value: look.text, placeholder: _("Satz unter dem Titel"), "aria-label": _("Satz unter dem Titel") });
    titelIn.addEventListener("input", () => { look.titel = titelIn.value.trim(); wendeAn(); });
    satzIn.addEventListener("input", () => { look.text = satzIn.value.trim(); wendeAn(); });
    titelIn.addEventListener("change", speichere); // Textfelder speichern beim Verlassen (Abschnitt 9)
    satzIn.addEventListener("change", speichere);
    const box = h("div", { class: "hv-personal" });
    const panel = h("dialog", { class: "rg-dialog seite hv-gestalten", "aria-labelledby": "hv-gest-t" },
      h("h2", { class: "rg-abschnitt", id: "hv-gest-t" }, _("Anmeldeseite gestalten")),
      h("p", { class: "rg-leise" }, _("Gilt für alle, die sich anmelden. Änderungen speichert der Hive sofort.")),
      box,
      h("div", { class: "rg-reihe ende hv-gestalten-fuss" }, status,
        h("a", { class: "rg-knopf haupt", href: location.pathname + "#/settings/darstellung" }, _("Fertig"))));
    app.append(panel);
    grundStart({ werte, ablage: anmeldeAblage }); // erst die Werte der Anmeldeseite setzen, dann die Einstellungen bauen
    personalBauen(box);
    // Eigenes der Anmeldeseite in den Abschnitt „Form und Bewegung“ (data-eigen bleibt beim Neuaufbau erhalten)
    const zeile = (name, hilfe, teil) => h("div", { class: "rg-zeile voll", "data-eigen": "" }, h("div", null, h("b", null, name), h("small", null, hilfe)), teil);
    box.querySelector('[data-teil="form"]')?.append(
      zeile(_("Position des Formulars"), _("Wo das Formular auf dem Grund steht."), posWahl),
      zeile(_("Titel"), _("Groß über dem Formular. Leer: Hivornet."), titelIn),
      zeile(_("Satz darunter"), _("Eine Zeile unter dem Titel."), satzIn));
    document.addEventListener("rg-personal", (e) => { werte = { ...e.detail }; speichere(); });
    Rasterglas.start(app);
    panel.addEventListener("cancel", (e) => e.preventDefault()); // Esc schließt das Panel nicht, „Fertig“ führt zurück
    panel.show();
  });
  return leer;
}

function punktbild(name) {
  const t = document.createElement("template");
  t.innerHTML = RasterglasSymbole.punkte(name);
  return t.content.firstElementChild;
}

// ---------- Einhängepunkt: Aufräumen beim Wechsel auf ein anderes Theme ----------
export function cleanup() {
  if (R) {
    clearInterval(R.sysTimer);
    clearTimeout(R.wechselRest);
    R.liveAus?.();
    R.liveBeob?.disconnect();
    R.navBeob?.disconnect();
    R.inhaltBeob?.disconnect();
    R.mainBeob?.disconnect();
    R.auftrittBeob?.disconnect();
    for (const m of [R.mehr, R.mehrOben]) { try { m.hidePopover?.(); } catch { /* war zu */ } }
    R = null;
  }
  document.removeEventListener("rg-personal", aufPersonal);
  document.getElementById("hv-muster")?.remove();
}

// Wird ein anderes Theme gewählt, entfernt themes.js nur die CSS-Datei. Die Spuren der Personalisierung
// am <html> und <body> räumt dieser Beobachter ab, damit sie nicht in andere Themes durchschlagen.
new MutationObserver(() => {
  const w = document.documentElement;
  if (w.dataset.skin === "rasterglas") return;
  RasterglasPersonal.stop(); // zeitgesteuerten Bildwechsel anhalten; start() nimmt ihn beim Zurückwechseln wieder auf
  document.body.classList.remove(AN);
  for (const a of ["modus", "dichte", "bewegung", "ecken"]) delete w.dataset[a];
  for (const p of ["--rg-ton", "--rg-satt", "--rg-licht", "--rg-farbton"]) w.style.removeProperty(p);
}).observe(document.documentElement, { attributes: true, attributeFilter: ["data-skin"] });
