// Ersteinrichtung im Browser: Sprache, Passwort, Standort. Erscheint nur, solange es kein Konto gibt
// (hive/setup.go). Danach startet der Rundgang (rundgang.js).
import { h, s, mount, api, store } from "./dom.js";
import { COUNTRIES } from "./world.js";
import { _, sprache, setzeSprache, SPRACHEN } from "./i18n.js";

// Auswahl der Sprache mit den Namen in der jeweiligen Sprache; auch in den Einstellungen und auf der Anmeldeseite
export function sprachKacheln(aktiv, wahl) {
  return h("div", { class: "sprachen", role: "radiogroup", "aria-label": _("Sprache") }, SPRACHEN.map(([code, name]) =>
    h("button", { type: "button", role: "radio", lang: code, "aria-checked": String(code === aktiv), class: code === aktiv ? "on" : null, onclick: () => wahl(code) }, name)));
}
export function sprachAuswahl() {
  return h("select", { class: "sprachwahl", "aria-label": _("Sprache"), onchange: (e) => setzeSprache(e.target.value) },
    SPRACHEN.map(([code, name]) => h("option", { value: code, lang: code, selected: code === sprache }, name)));
}

// Weltkarte zum Anklicken: x = Länge + 180, y = 90 - Breite (wie world.js)
function ortsKarte(lat, lon) {
  const punkt = s("circle", { class: "ort", r: 3.2 });
  const setze = () => { punkt.setAttribute("cx", Number(lon.value) + 180); punkt.setAttribute("cy", 90 - Number(lat.value)); };
  const svg = s("svg", { class: "orts-karte", viewBox: "0 5 360 150", role: "img", "aria-label": _("Weltkarte: anklicken, wo dein Honeypot steht") },
    COUNTRIES.map((c) => s("path", { d: c.d })), punkt);
  svg.addEventListener("click", (e) => {
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.getScreenCTM().inverse());
    lon.value = Math.max(-180, Math.min(180, Math.round((p.x - 180) * 10) / 10));
    lat.value = Math.max(-90, Math.min(90, Math.round((90 - p.y) * 10) / 10));
    setze();
  });
  for (const f of [lat, lon]) f.addEventListener("input", setze);
  setze();
  return svg;
}

export function einrichtung(app, st, { fertig, fuss }) {
  const err = h("div", { class: "msg err", hidden: true, role: "alert" });
  const fehler = (text) => { err.textContent = text; err.hidden = !text; };
  const p1 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 10, maxlength: 72 });
  const p2 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 10, maxlength: 72 });
  const home = st.home || { lat: 51.1, lon: 10.4, label: "Honeypot" };
  const lat = h("input", { type: "number", step: 0.1, min: -90, max: 90, value: home.lat, required: true });
  const lon = h("input", { type: "number", step: 0.1, min: -180, max: 180, value: home.lon, required: true });
  const label = h("input", { maxlength: 40, value: home.label || "" });

  const schritte = [
    { titel: _("Willkommen bei Hivornet"), knopf: _("Weiter"), inhalt: () => [
      h("p", { class: "sub" }, _("Hivornet stellt Attrappen ins Internet, beobachtet, was Angreifer damit versuchen, und bremst sie aus. Die Einrichtung dauert etwa eine Minute.")),
      h("h3", null, _("Welche Sprache möchtest du?")),
      sprachKacheln(sprache, setzeSprache), // lädt neu und beginnt wieder hier
      h("p", { class: "muted" }, _("Sie gilt für die Oberfläche, Benachrichtigungen und Berichte. Ändern kannst du sie jederzeit unter Einstellungen → Darstellung."))] },
    { titel: _("Passwort festlegen"), knopf: _("Weiter"), inhalt: () => [
      h("p", { class: "sub" }, _`Damit meldest du dich künftig an. Der Benutzername ist „${st.user || "admin"}“.`),
      h("label", null, _("Passwort (10 bis 72 Zeichen)"), p1),
      h("label", null, _("Passwort wiederholen"), p2)],
      pruefe: () => (p1.value.length < 10 ? _("Das Passwort braucht mindestens 10 Zeichen.") : p1.value !== p2.value ? _("Die beiden Passwörter stimmen nicht überein.") : "") },
    { titel: _("Wo steht dein Honeypot?"), knopf: _("Einrichten und starten"), inhalt: () => [
      h("p", { class: "sub" }, _("Klicke ungefähr auf deinen Wohnort. Dorthin zeigen später die Angriffslinien auf der Karte; der Ort wird nirgends veröffentlicht.")),
      ortsKarte(lat, lon),
      h("details", null, h("summary", null, _("Genau eingeben")),
        h("div", { class: "pair" }, h("label", null, _("Breite"), lat), h("label", null, _("Länge"), lon)),
        h("label", null, _("Bezeichnung"), label))] },
  ];
  let nr = 0;
  const inhalt = h("div", { class: "schritt" }), titel = h("h1", null), punkte = h("ol", { class: "schritt-punkte", "aria-hidden": "true" }, schritte.map(() => h("li")));
  const stand = h("p", { class: "muted schritt-nr", role: "status" });
  const weiter = h("button", { class: "btn primary", type: "submit" });
  const zurueck = h("button", { class: "btn", type: "button", onclick: () => zeige(nr - 1) }, _("Zurück"));
  function zeige(n) {
    nr = n;
    const x = schritte[nr];
    fehler("");
    titel.textContent = x.titel;
    stand.textContent = _`Schritt ${nr + 1} von ${schritte.length}`;
    [...punkte.children].forEach((p, i) => p.classList.toggle("on", i <= nr));
    mount(inhalt, x.inhalt());
    weiter.textContent = x.knopf;
    zurueck.hidden = nr === 0;
    if (nr === 1) p1.focus(); else titel.focus();
  }
  titel.tabIndex = -1;
  const form = h("form", { novalidate: true, onsubmit: async (e) => {
    e.preventDefault();
    const grund = schritte[nr].pruefe?.();
    if (grund) return fehler(grund);
    if (nr < schritte.length - 1) return zeige(nr + 1);
    weiter.disabled = true;
    try {
      await api("setup", { method: "POST", noAuthRedirect: true, body: {
        password: p1.value, sprache, home: { lat: Number(lat.value) || 0, lon: Number(lon.value) || 0, label: label.value.trim() } } });
      store("rundgang", "start"); // rundgang.js beginnt nach dem ersten Laden von selbst
      fertig();
    } catch (ex) { fehler(ex.message); weiter.disabled = false; }
  } },
  h("div", { class: "brand" }, h("img", { src: "favicon.svg", alt: "" }), "Hivornet"),
  punkte, stand, titel, inhalt, err,
  h("div", { class: "schritt-fuss" }, zurueck, weiter));
  mount(app, h("div", { class: "login setup" }, form, fuss));
  zeige(0);
}
