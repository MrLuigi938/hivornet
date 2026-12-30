// Einführungsrunde: führt einmal durch die Oberfläche und zeigt, was wo ist und was zu tun bleibt.
// Beginnt nach der Einrichtung von selbst, sonst über das Benutzermenü, die Hilfe (hilfe.js) oder die
// Einladung auf dem Dashboard. Funktioniert in jedem Theme: Findet ein Schritt sein Ziel nicht, steht er mittig.
import { h, store } from "./dom.js";
import { _ } from "./i18n.js";

const nav = (href) => [`a[data-navlink][href="${href}"]:not([hidden])`, `[data-href="${href}"]`, ".hv-navmehr:not([hidden])", "[data-mehr]"];

function schritte(admin) {
  return [
    { titel: _("Willkommen bei Hivornet"), text: _("Dieser Rundgang zeigt dir in zwei Minuten, was du wo findest. Du kannst ihn jederzeit beenden und später im Benutzermenü unter „Hilfe“ neu starten.") },
    { seite: "#/", ziel: [".kpis", ".kc-grid", ".tf-hero", ".lage"], titel: _("Die Übersicht"), text: _("Hier steht das Wichtigste auf einen Blick: wie viele Verbindungen ankamen, woher sie stammen und wer gerade aktiv ist. Jede Zahl ist anklickbar und führt zur passenden Liste.") },
    { seite: "#/", ziel: [".map", ".kc-map", "svg[role=img]"], titel: _("Die Weltkarte"), text: _("Je kräftiger ein Land leuchtet, desto mehr Verbindungen kamen von dort. Mit dem Mausrad zoomst du, ein Doppelklick zeigt wieder die ganze Welt.") },
    { seite: "#/attacks", ziel: nav("#/attacks"), titel: _("Angriffe"), text: _("Alles, was eine Adresse in einem Zug getan hat, wird zu einem Angriff gebündelt. Die Stufe zeigt, wie weit jemand kam: vom bloßen Abtasten bis zum Nachladen von Schadsoftware.") },
    { seite: "#/analysis", ziel: nav("#/analysis"), titel: _("Analyse und Erkenntnisse"), text: _("Die Analyse erkennt Muster, Werkzeuge und ausgenutzte Sicherheitslücken. Unter „Erkenntnisse“ siehst du, was neu oder ungewöhnlich ist.") },
    { seite: "#/funde", ziel: nav("#/funde"), titel: _("Funde"), text: _("Hier landet, was Angreifer nachladen wollten: Adressen und Dateien, untersucht, aber nie ausgeführt.") },
    { seite: "#/koeder", ziel: nav("#/koeder"), titel: _("Gestohlene Köder"), text: _("Dein Honeypot legt Dateien mit erfundenen Zugangsdaten aus. Hier siehst du, wer sie geholt hat und wer sie später benutzt.") },
    { seite: "#/system", ziel: nav("#/system"), titel: _("System"), text: _("Läuft alles? Hier siehst du, ob der Honeypot verbunden ist, ob die Netzsperre greift und wie es Speicher und Datenbank geht. Warnungen erscheinen auch auf der Übersicht.") },
    { ziel: [".usermenu > button", ".usermenu"], titel: _("Benutzermenü"), text: admin
      ? _("Hier findest du Einstellungen, Darstellung und Hilfe. In den Einstellungen schaltest du Dienste ein, richtest Benachrichtigungen ein und legst Benutzer an.")
      : _("Hier findest du Darstellung und Hilfe. Einstellungen ändern kann nur ein Admin.") },
    { seite: "#/hilfe", ziel: [".erste-schritte"], titel: _("Was du jetzt tun solltest"), text: admin
      ? _("Damit Angreifer den Honeypot überhaupt erreichen, müssen im Router die Ports weitergeleitet sein. Diese Liste zeigt dir, was schon erledigt ist und was noch fehlt.")
      : _("Hier findest du jederzeit nach, was die Seiten und Begriffe bedeuten.") },
  ];
}

let aktiv = null;
export const rundgangLaeuft = () => !!aktiv;

export function starteRundgang({ admin }) {
  aktiv?.ende();
  const liste = schritte(admin);
  let nr = 0, ziel = null, warte = 0;
  const vorher = document.activeElement;
  const rahmen = h("div", { class: "rundgang-rahmen", hidden: true, "aria-hidden": "true" });
  const titel = h("h2", { id: "rundgang-t", tabindex: "-1" }), text = h("p", { id: "rundgang-p" }), stand = h("span", { class: "muted" });
  const zurueck = h("button", { type: "button", class: "btn", onclick: () => zeige(nr - 1) }, _("Zurück"));
  const weiter = h("button", { type: "button", class: "btn primary", onclick: () => (nr === liste.length - 1 ? ende(true) : zeige(nr + 1)) });
  const karte = h("div", { class: "rundgang", role: "dialog", "aria-modal": "false", "aria-labelledby": "rundgang-t", "aria-describedby": "rundgang-p" },
    h("div", { class: "rundgang-kopf" }, stand, h("button", { type: "button", class: "linklike", onclick: () => ende(false) }, _("Beenden"))),
    titel, text, h("div", { class: "rundgang-fuss" }, zurueck, weiter));

  const finde = (sel) => {
    for (const q of sel || []) for (const el of document.querySelectorAll(q)) {
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden") return el;
    }
    return null;
  };
  // Karte neben das Ziel legen, ohne es zu verdecken; auf schmalen Bildschirmen steht sie unten (CSS)
  function lege() {
    const r = ziel?.isConnected ? ziel.getBoundingClientRect() : null;
    rahmen.hidden = !r;
    karte.classList.toggle("mittig", !r);
    if (!r) { karte.style.left = karte.style.top = ""; return; }
    const p = 6, W = document.documentElement.clientWidth, H = window.innerHeight;
    Object.assign(rahmen.style, { left: `${r.left - p}px`, top: `${r.top - p}px`, width: `${r.width + 2 * p}px`, height: `${Math.min(r.height, H) + 2 * p}px` });
    const k = karte.getBoundingClientRect(), frei = 14;
    let top = r.bottom + p + frei;
    if (top + k.height > H - 8) top = r.top - p - frei - k.height;
    if (top < 8) top = Math.max(8, H - k.height - 16);
    karte.style.top = `${top}px`;
    karte.style.left = `${Math.max(8, Math.min(W - k.width - 8, r.left + r.width / 2 - k.width / 2))}px`;
  }
  function zeige(n) {
    nr = Math.max(0, Math.min(liste.length - 1, n));
    const x = liste[nr], meiner = ++warte;
    titel.textContent = x.titel;
    text.textContent = x.text;
    stand.textContent = _`${nr + 1} von ${liste.length}`;
    zurueck.hidden = nr === 0;
    weiter.textContent = nr === 0 ? _("Los geht’s") : nr === liste.length - 1 ? _("Fertig") : _("Weiter");
    if (x.seite && (location.hash || "#/") !== x.seite) location.hash = x.seite;
    // Die Seite baut sich erst auf: kurz auf das Ziel warten, dann mittig zeigen
    let versuche = 0;
    const suche = () => {
      if (meiner !== warte || !aktiv) return;
      ziel = finde(x.ziel);
      if (!ziel && x.ziel && versuche++ < 20) { setTimeout(suche, 100); return; }
      if (ziel) { const r = ziel.getBoundingClientRect(); if (r.top < 0 || r.top > window.innerHeight - 120) ziel.scrollIntoView({ block: "center" }); }
      lege();
    };
    ziel = null;
    suche();
    titel.focus({ preventScroll: true });
  }
  const taste = (e) => {
    if (e.target.closest?.("input, textarea, select, dialog")) return;
    if (e.key === "Escape") ende(false);
    else if (e.key === "ArrowRight" && nr < liste.length - 1) zeige(nr + 1);
    else if (e.key === "ArrowLeft" && nr > 0) zeige(nr - 1);
    else return;
    e.preventDefault();
    e.stopPropagation();
  };
  const nachfuehren = () => requestAnimationFrame(lege);
  function ende(fertig) {
    if (!aktiv) return;
    aktiv = null;
    clearInterval(takt);
    window.removeEventListener("keydown", taste, true);
    window.removeEventListener("resize", nachfuehren);
    window.removeEventListener("scroll", nachfuehren, true);
    rahmen.remove(); karte.remove();
    store("rundgang", "fertig");
    if (!fertig && vorher?.isConnected) vorher.focus?.();
  }
  aktiv = { ende };
  document.body.append(rahmen, karte);
  window.addEventListener("keydown", taste, true);
  window.addEventListener("resize", nachfuehren);
  window.addEventListener("scroll", nachfuehren, true);
  const takt = setInterval(lege, 400); // Inhalte rutschen beim Laden nach
  zeige(0);
}

// Nach der Einrichtung einmal von selbst; sonst nur eine Einladung, die man wegklicken kann.
export const rundgangFaellig = () => store("rundgang") === "start";
export function einladung(starte) {
  if (store("rundgang")) return null;
  const box = h("div", { class: "msg einladung" }, h("span", null, _("Neu hier? Der Rundgang zeigt dir in zwei Minuten das Wichtigste.")),
    h("button", { type: "button", class: "btn small", onclick: () => { box.remove(); starte(); } }, _("Rundgang starten")),
    h("button", { type: "button", class: "linklike", onclick: () => { store("rundgang", "nein"); box.remove(); } }, _("Nicht mehr zeigen")));
  return box;
}
