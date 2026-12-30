// Einstellungen: sechs Unterseiten (#/settings/<bereich>), jede mit Bereichen, die genau
// das speichern, was in ihnen steht. Knopf und Stand sitzen in der Fußzeile des Bereichs;
// ungespeicherte Änderungen markieren den Bereich, und beim Verlassen der Seite fragt die UI nach.
//
// Endpunkte: /api/settings (Sensor-Konfiguration, Aufbewahrung, erlaubte Hostnamen),
// /api/extras (Zusatzfunktionen; jeder Bereich schickt nur seinen Teil, der Rest bleibt
// wie zuletzt gespeichert), /api/feed, /api/cowrie/auth, /api/users, /api/sensor-tokens,
// /api/password, /api/backup/*.
//
// Wie überall: nur h() und Textknoten, nie HTML aus Zeichenketten.
import { LOCALE, SPRACHEN, _, eigeneSprache, mehrzahl, setzeSprache, sprache } from "./i18n.js";
import { sprachKacheln } from "./einrichtung.js";
import { h, s, mount, api, frage, fmtNum, fmtBytes, fmtDateTime, relTime, store, panels, hinweis, plural, lokal } from "./dom.js";
import { svcName } from "./charts.js";
import { state, header, card, route, MODE_NAME } from "./app.js";
import { forgetHome } from "./extra.js";
import { aiStatusReset } from "./ai.js";
import { layoutPicker } from "./attacks.js";
import { THEMES, COLOR_MODES, colorMode, themeId, setColorMode, setTheme, skinOptions } from "./themes.js";

const TABS = [
  ["honeypot", _("Honeypot"), _("Welche Dienste der Honeypot anbietet, wie er sich ausweist und wie er Angreifer festhält.")],
  ["auswertung", _("Auswertung und KI"), _("Sprachmodelle für Berichte und Antworten sowie Nachschlagen bei Dritten.")],
  ["weitergabe", _("Weitergabe und Meldungen"), _("Benachrichtigungen, Meldungen an AbuseIPDB, URLhaus, MalwareBazaar und DShield sowie die Blockliste für die eigene Firewall.")],
  ["zugang", _("Zugang und Sicherheit"), _("Konten, weitere Sensoren, eigene Netze und der Zugriff über einen Reverse-Proxy.")],
  ["daten", _("Daten und Wartung"), _("Wie lange Rohdaten bleiben, wie groß die Datenbank werden darf, und die verschlüsselte Sicherung.")],
  ["darstellung", _("Darstellung"), _("Sprache, Aussehen und die Ansicht der Seite Angriffe. Gilt nur für diesen Browser.")],
];
const ADMIN_ONLY = new Set(["auswertung", "weitergabe"]); // brauchen /api/extras (nur Admin)

// Bereiche mit ungespeicherten Änderungen (für die Rückfrage beim Verlassen)
const dirtyCards = new Set();

const row = (label, input, help) => h("div", { class: "form-row" }, h("label", null, label), input, help ? h("div", { class: "help" }, help) : null);
const isAdmin = () => state.user && state.user.role === "admin";

// section: Bereich mit eigenem Speichern. save() speichert und liefert optional einen
// Erfolgstext; wirft bei Fehlern. Ohne save (oder für die Leserolle) gibt es keinen Knopf.
// Jede Eingabe im Bereich markiert ihn als geändert; Aktionen ohne Eingabefeld rufen markDirty().
function section(title, { intro, save, saveLabel = _("Speichern"), id } = {}, ...kids) {
  const canSave = !!save && isAdmin();
  const badge = h("span", { class: "dirty-badge", hidden: true }, _("Nicht gespeichert"));
  const status = h("span", { class: "save-status", role: "status" });
  const btn = canSave ? h("button", { class: "btn primary", disabled: true, onclick: () => doSave() }, saveLabel) : null;
  const el = h("section", { class: "card setting", id },
    h("div", { class: "head" }, h("h2", null, title), h("div", { class: "grow" }), badge),
    intro ? h("p", { class: "sub" }, intro) : null,
    ...kids,
    canSave ? h("div", { class: "card-foot" }, status, btn) : null);
  const sec = {
    el,
    isDirty: () => dirtyCards.has(sec),
    markDirty() {
      if (!canSave) return;
      dirtyCards.add(sec);
      el.classList.add("is-dirty");
      badge.hidden = false;
      btn.disabled = false;
      status.className = "save-status";
      status.textContent = "";
    },
    // offer: Speichern anbieten, ohne den Bereich als geändert zu markieren (Vorschläge,
    // die beim Verlassen der Seite nicht nachfragen sollen)
    offer(text) {
      if (!canSave) return;
      btn.disabled = false;
      status.className = "save-status";
      status.textContent = text || "";
    },
    markClean() {
      dirtyCards.delete(sec);
      el.classList.remove("is-dirty");
      badge.hidden = true;
      if (btn) btn.disabled = true;
    },
    say(text, cls) { status.className = "save-status " + (cls || ""); status.textContent = text; },
    title,
  };
  async function doSave() {
    btn.disabled = true;
    sec.say(_("Speichere …"));
    try {
      const text = await save();
      sec.markClean();
      sec.say(text || _("Gespeichert."), "ok");
    } catch (e) {
      btn.disabled = false;
      sec.say(e.message, "err");
    }
  }
  if (canSave) {
    const onEdit = (e) => { if (!e.target.closest("[data-nodirty]")) sec.markDirty(); };
    el.addEventListener("input", onEdit);
    el.addEventListener("change", onEdit);
  }
  return sec;
}

// ---------- Seite ----------

export async function viewSettings(el, ctx, tab) {
  header(_("Einstellungen"));
  dirtyCards.clear();
  const tabs = TABS.filter(([k]) => isAdmin() || !ADMIN_ONLY.has(k));
  if (!tabs.some(([k]) => k === tab)) tab = isAdmin() ? tabs[0][0] : "darstellung";
  const [, , lead] = TABS.find(([k]) => k === tab);

  // Rückfrage beim Verlassen mit ungespeicherten Änderungen (Unterseite, andere Seite, Neuladen)
  const names = () => [...dirtyCards].map((s) => "„" + s.title + "“").join(", ");
  state.leaveGuard = async () => !dirtyCards.size || frage(_("Ungespeicherte Änderungen verwerfen?"), _`Nicht gespeichert: ${names()}.`, { ja: _("Verwerfen und verlassen"), nein: _("Hierbleiben"), gefahr: true });
  const beforeUnload = (e) => { if (dirtyCards.size) { e.preventDefault(); e.returnValue = ""; } };
  window.addEventListener("beforeunload", beforeUnload);
  ctx.onCleanup(() => { state.leaveGuard = null; window.removeEventListener("beforeunload", beforeUnload); dirtyCards.clear(); });

  const nav = h("nav", { class: "subnav", "aria-label": _("Bereiche der Einstellungen") },
    tabs.map(([k, label]) => h("a", { href: "#/settings/" + k, class: k === tab ? "on" : null, "aria-current": k === tab ? "page" : null }, label)));
  const body = h("div", { class: "stack" }, h("p", { class: "muted laden" }, h("i", { class: "rg-laden", "aria-hidden": "true" }), _("Lade …")));
  mount(el, h("div", { class: "settings" }, nav,
    h("p", { class: "lead" }, lead),
    isAdmin() || tab === "darstellung" ? null : h("div", { class: "msg" }, _("Nur Lesezugriff: Ändern kann nur ein Admin. Dein eigenes Passwort kannst du unter „Zugang und Sicherheit“ ändern.")),
    body));
  nav.querySelector("a.on")?.scrollIntoView({ block: "nearest", inline: "center" }); // schmaler Bildschirm: aktive Unterseite sichtbar
  const build = { honeypot: tabHoneypot, auswertung: tabAuswertung, weitergabe: tabWeitergabe, zugang: tabZugang, daten: tabDaten, darstellung: tabDarstellung }[tab];
  mount(body, await build());
}

// ---------- Darstellung ----------
// Nur im Browser gemerkt (localStorage), kein Serveraufruf; deshalb auch für die Leserolle.

function tabDarstellung() {
  const markiere = (box, wert) => box.querySelectorAll("button").forEach((b) => {
    const on = b.dataset.v === wert;
    b.classList.toggle("on", on);
    b.setAttribute("aria-checked", String(on));
  });
  const modus = h("div", { class: "seg", role: "radiogroup", "aria-label": _("Farbmodus") },
    COLOR_MODES.map(([v, l]) => h("button", { class: v === colorMode() ? "on" : null, role: "radio", "aria-checked": String(v === colorMode()), "data-v": v,
      onclick: () => { setColorMode(v); markiere(modus, v); } }, l)));
  const themes = h("div", { class: "theme-list", role: "radiogroup", "aria-label": _("Theme") },
    THEMES.map((t) => h("button", { class: "th" + (t.id === themeId() ? " on" : ""), role: "radio", "aria-checked": String(t.id === themeId()), "data-v": t.id,
      onclick: () => { setTheme(t.id); markiere(themes, t.id); themes.querySelectorAll(".th").forEach((b) => b.classList.toggle("on", b.dataset.v === t.id)); } },
      t.name, h("span", null, t.beschreibung))));
  // Sprache: gilt in diesem Browser; als Admin außerdem für den Hive (Benachrichtigungen, Berichte, neue Browser)
  const systemWahl = h("select", { "aria-label": _("Sprache des Hives"), onchange: async (e) => {
    sprachStatus.className = "save-status";
    try {
      await api("sprache", { method: "PUT", body: { system: e.target.value } });
      if (!eigeneSprache) return setzeSprache("");
      sprachStatus.classList.add("ok"); sprachStatus.textContent = _("Gespeichert.");
    } catch (ex) { sprachStatus.classList.add("err"); sprachStatus.textContent = ex.message; }
  } }, [["", _("nicht festgelegt")], ...SPRACHEN].map(([v, l]) => h("option", { value: v, lang: v || null, selected: v === (state.user.sprache || "") }, l)));
  const sprachStatus = h("span", { class: "save-status", role: "status" });
  const sprachKarte = card(_("Sprache"), h("div", { class: "card-body" },
    sprachKacheln(sprache, setzeSprache),
    h("div", { class: "help" }, eigeneSprache
      ? [_("Diese Sprache hast du für diesen Browser gewählt. "), h("button", { type: "button", class: "linklike", onclick: () => setzeSprache("") }, _("Wieder die Sprache des Hives nehmen"))]
      : _("Gilt für diesen Browser und wirkt sofort.")),
    isAdmin() ? row(_("Sprache des Hives"), systemWahl, _("Für Benachrichtigungen, Berichte und alle, die in ihrem Browser nichts gewählt haben.")) : null,
    isAdmin() ? sprachStatus : null));
  const aktiv = THEMES.find((t) => t.id === themeId());
  const fest = aktiv?.farbmodus;
  if (fest) modus.querySelectorAll("button").forEach((b) => { b.disabled = true; });
  return [
    sprachKarte,
    // Bringt das Theme Tag/Nacht selbst mit (Rasterglas: Personalisierung unter „Theme“), entfällt die Karte
    aktiv?.eigenerFarbmodus ? null : card(_("Farbmodus"), h("div", { class: "card-body" }, modus,
      h("div", { class: "help" }, fest ? _("Das gewählte Theme gibt es nur dunkel; dein Farbmodus gilt wieder in den anderen Themes.") : _("„Wie das System“ folgt der Einstellung deines Geräts.")))),
    card(_("Karte im Dashboard"), h("div", { class: "card-body" },
      h("label", { class: "inline" }, h("input", { type: "checkbox", checked: store("mapSpur") === "1", onchange: (e) => store("mapSpur", e.target.checked ? "1" : "0") }),
        _("Angriffslinien als Spur: jede neue Verbindung zieht einen Bogen zum Honeypot, der einige Minuten sichtbar bleibt und langsam verblasst")),
      h("div", { class: "help" }, _("Aus: Linien nur, solange ein Angreifer gerade aktiv ist (wandernde Striche). Im Theme Leitstand ist die Spur immer an.")))),
    card(_("Seite Angriffe"), h("div", { class: "card-body" },
      layoutPicker(null, { gross: true, erklaerung: {
        lagebild: _("Verlauf mit Stufen, kompakte Zeilen zum Aufklappen, gleiche Abläufe gebündelt und Feldstatistik zum Filtern."),
        klassisch: _("Große Karten je Angriff, wie bis Version 0.9.4."),
      } }))),
    card(_("Theme"), h("div", { class: "card-body" }, themes, skinOptions(),
      h("div", { class: "help" }, _("Ein Theme bestimmt Farben und Anordnung (etwa die Navigation und die Übersicht) und wirkt sofort, nur in diesem Browser. Weitere folgen.")))),
  ];
}

// ---------- Honeypot ----------

async function tabHoneypot() {
  const sensor = store("settingsSensor") || "";
  const s = await api("settings?sensor=" + encodeURIComponent(sensor));
  const out = [];
  if (s.sensors && s.sensors.length > 1) out.push(sensorPicker(s, sensor));
  if (!s.sensor_config) {
    out.push(card(_("Noch keine Sensor-Konfiguration"),
      h("p", null, _("Der Honeypot hat sich noch nicht beim Hive gemeldet. Sobald er läuft (ca. 10 Sekunden nach dem Start), erscheint hier seine Konfiguration.")),
      h("button", { class: "btn", onclick: () => route() }, _("Neu laden"))));
  } else {
    const saved = structuredClone(s.sensor_config); // Stand auf dem Hive
    const saveCfg = async (part) => {
      await api("settings", { method: "PUT", body: { sensor, sensor_config: { ...structuredClone(saved), ...structuredClone(part) } } });
      Object.assign(saved, structuredClone(part));
      return sensor ? _`Für ${sensor} gespeichert. Der Sensor übernimmt es innerhalb von 15 Sekunden.` : _("Gespeichert. Der Sensor übernimmt es innerhalb von 15 Sekunden.");
    };
    // Verbindungen je Port (hive/silentports.go): Hinweis auf stille Ports, Folgen eines Profilwechsels
    const act = await api("ports/activity?sensor=" + encodeURIComponent(sensor)).catch(() => null);
    const byPort = new Map(((act && act.ports) || []).map((p) => [p.port, p]));
    const ports = portsCard(s, saved, saveCfg, byPort);
    out.push(ports.el, profileCard(s, saved, saveCfg, ports, byPort).el, tarpitCard(s, saved, saveCfg).el);
  }
  if (isAdmin()) {
    out.push(cowrieAuthCard());
    const ex = await extrasCtx().catch(() => null);
    if (ex) out.push(bruteCard(ex).el, homeCard(ex).el, zoneCard(ex).el);
  }
  return out;
}

function sensorPicker(s, sensor) {
  return card(_("Sensor"),
    h("div", { class: "filters" },
      h("select", { "aria-label": _("Sensor"), onchange: async (e) => {
        if (state.leaveGuard && !(await state.leaveGuard())) { e.target.value = sensor; return; }
        dirtyCards.clear();
        store("settingsSensor", e.target.value); route();
      } },
      h("option", { value: "", selected: !sensor }, _("Alle Sensoren (Standard)")),
      s.sensors.map((n) => h("option", { value: n, selected: n === sensor }, n))),
      sensor ? h("span", { class: "muted" }, s.own_config ? _("Dieser Sensor hat eine eigene Konfiguration.") : _("Dieser Sensor nutzt den Standard; Speichern legt eine eigene an.")) : null,
      sensor && s.own_config && isAdmin() ? h("button", {
        class: "btn small",
        onclick: async () => {
          if (!(await frage(_`Eigene Konfiguration von ${sensor} löschen?`, _("Der Sensor nutzt danach wieder die Konfiguration für alle Sensoren."), { ja: _("Löschen"), nein: _("Behalten"), gefahr: true }))) return;
          await api("settings", { method: "PUT", body: { sensor, reset_own: true } });
          dirtyCards.clear(); route();
        },
      }, _("Auf Standard zurücksetzen")) : null),
    h("p", { class: "help" }, _("Ports, Geräteprofil und Tarpit gelten für den hier gewählten Sensor.")));
}

// Ports und Modi. Wählt man in einer Zeile den Dienst, springt der Port auf dessen Standardport
// (vom Server: default_ports), solange der Port in dieser Zeile nicht von Hand geändert wurde.
function portsCard(s, saved, saveCfg, byPort = new Map()) {
  const defs = s.default_ports || {};
  const reserved = s.reserved_ports || {};
  let ls = [];
  const meta = new WeakMap(); // Zeile -> { auto, note, isNew, portIn, hint }
  const listBody = h("tbody");

  const pubInfo = (port) => {
    if (s.direct_ports) return h("span", { class: "muted" }, _("direkt am Gerät"));
    const p = s.published[String(port)];
    if (p && p.host) return h("span", null, h("span", { class: "num" }, p.host), h("span", { class: "muted" }, ` (${p.env})`));
    if (p) return h("span", { class: "warn-text" }, _`${p.env} fehlt in .env`);
    return h("span", { class: "warn-text" }, _("nicht in docker-compose.yml freigegeben"));
  };
  const hintFor = (l) => {
    const m = meta.get(l);
    if (!l.service) return h("span", { class: "muted" }, _("Dienst wählen; der Port wird dann vorgeschlagen."));
    if (m.note) return h("span", { class: "warn-text" }, m.note);
    if (!l.port) return h("span", { class: "warn-text" }, _("Port fehlt."));
    if (reserved[l.port]) return h("span", { class: "warn-text" }, _`Port ${l.port} ist reserviert (${reserved[l.port]}).`);
    const other = ls.find((o) => o !== l && o.port === l.port);
    if (other) return h("span", { class: "warn-text" }, _`Port ${l.port} ist schon belegt (${svcName(other.service) || other.service}).`);
    const a = l.enabled && byPort.get(l.port);
    if (a && a.silent) return h("div", null, h("span", { class: "warn-text" }, a.text), " ", pubInfo(l.port));
    if (a && a.active_since) return h("div", null, pubInfo(l.port), h("div", { class: "muted" }, _`7 Tage: ${plural(a.conns_7d, "Verbindung", "Verbindungen")}`));
    return pubInfo(l.port);
  };
  const refreshHints = () => { for (const l of ls) mount(meta.get(l).hint, hintFor(l)); };

  // Modi zur Auswahl: die Desktop-Modi nur bei VNC (bzw. wenn eine Zeile sie schon hat)
  function modeOptions(l) {
    return s.modes.filter((v) => !v.startsWith("desktop") || l.service === "vnc" || v === l.mode)
      .map((v) => h("option", { value: v, selected: v === l.mode }, MODE_NAME[v] || v));
  }

  function pickService(l, v) {
    const m = meta.get(l);
    l.service = v;
    // SSH-Tarpit hält nur fest: in neuen Zeilen den Modus mitnehmen, solange er nicht von Hand gewählt wurde
    if (m.isNew && !m.modeTouched) l.mode = v === "ssh-tarpit" ? "tarpit" : "emulate";
    // Desktop-Modi gibt es nur bei VNC
    if (v !== "vnc" && l.mode.startsWith("desktop")) l.mode = "emulate";
    m.modeSel.replaceChildren(...modeOptions(l));
    const def = defs[v];
    m.note = "";
    if (m.auto && def) {
      const taken = ls.find((o) => o !== l && o.port === def);
      if (taken) m.note = _`Standardport ${def} ist schon belegt (${svcName(taken.service) || taken.service}). Bitte einen anderen Port eintragen.`;
      else if (reserved[def]) m.note = _`Standardport ${def} ist reserviert (${reserved[def]}). Bitte einen anderen Port eintragen.`;
      else { l.port = def; m.portIn.value = def; }
    }
    refreshHints();
  }

  // SSH und Telnet gehören Cowrie: feste Zeilen oben in der Liste, nicht änderbar. Sie stehen
  // hier, damit sie bei den Freigaben im Router nicht vergessen werden (Live-Check 0.9.2: nach
  // der Liste freigegeben, 22 und 23 fehlten, SSH blieb einen halben Tag still).
  const cowrieRows = () => {
    const ports = s.direct_ports ? [["SSH", 22], [_("Telnet"), 23]]
      : [["SSH", Number(s.cowrie && s.cowrie.ssh) || 0], [_("Telnet"), Number(s.cowrie && s.cowrie.telnet) || 0]].filter(([, p]) => p > 0);
    return ports.map(([name, port]) => {
      const a = byPort.get(port);
      return h("tr", { class: "fixed", title: _("Gehört Cowrie und lässt sich hier nicht ändern") },
        h("td", { class: "on", "data-label": _("Aktiv") }, h("input", { type: "checkbox", checked: true, disabled: true, "aria-label": _("aktiv (fest)") })),
        h("td", { class: "svc", "data-label": _("Dienst") }, _`${name} (Cowrie)`),
        h("td", { class: "port num", "data-label": _("Port") }, String(port)),
        h("td", { class: "mode", "data-label": _("Modus") }, _("Aufzeichnen")),
        h("td", { class: "hint", "data-label": _("Hinweis") },
          a && a.silent ? h("div", null, h("span", { class: "warn-text" }, a.text)) : null,
          h("span", { class: "fixed-note" }, _("Im Router freigeben – meistangegriffener Port")),
          a && a.active_since ? h("div", { class: "muted" }, _`7 Tage: ${plural(a.conns_7d, "Verbindung", "Verbindungen")}`) : null),
        h("td", { class: "act" }, h("span", { class: "badge" }, _("fest"))));
    });
  };

  function renderRows() {
    listBody.replaceChildren(...cowrieRows(), ...ls.map((l, i) => {
      const m = meta.get(l);
      m.hint = h("td", { class: "hint", "data-label": _("Hinweis") });
      m.portIn = h("input", { type: "number", "aria-label": _("Port"), min: 1, max: 65535, value: l.port || "", placeholder: _("Port"), class: "port-in",
        oninput: (e) => { m.auto = false; m.note = ""; l.port = Number(e.target.value) || 0; refreshHints(); } });
      m.modeSel = h("select", { "aria-label": _("Modus"), onchange: (e) => { l.mode = e.target.value; m.modeTouched = true; } }, modeOptions(l));
      return h("tr", null,
        h("td", { class: "on", "data-label": _("Aktiv") }, h("input", { type: "checkbox", checked: l.enabled, "aria-label": _("aktiv"), onchange: (e) => { l.enabled = e.target.checked; } })),
        h("td", { class: "svc", "data-label": _("Dienst") }, h("select", { "aria-label": _("Dienst"), onchange: (e) => pickService(l, e.target.value) },
          l.service ? null : h("option", { value: "", selected: true, disabled: true }, _("Dienst wählen …")),
          s.services.map((v) => h("option", { value: v, selected: v === l.service }, svcName(v))))),
        h("td", { class: "port", "data-label": _("Port") }, m.portIn),
        h("td", { class: "mode", "data-label": _("Modus") }, m.modeSel),
        m.hint,
        h("td", { class: "act" }, h("button", { class: "btn small", onclick: () => { ls.splice(i, 1); renderRows(); sec.markDirty(); } }, _("Entfernen"))));
    }));
    refreshHints();
  }
  function reset() {
    ls = structuredClone(saved.listeners);
    for (const l of ls) meta.set(l, { auto: defs[l.service] === l.port, note: "", isNew: false });
    renderRows();
    sec.markClean();
  }
  function add() {
    const l = { service: "", port: 0, mode: "emulate", enabled: true };
    meta.set(l, { auto: true, note: "", isNew: true });
    ls.push(l);
    renderRows();
    sec.markDirty();
    meta.get(l).hint.closest("tr").querySelector("select").focus();
  }

  const cowrieNote = s.direct_ports
    ? _("SSH (22) und Telnet (23) gehören Cowrie und sind hier gesperrt; der Go-Honeypot nimmt dafür 2222 (SSH-Tarpit) und 2323 (Telnet).")
    : _`SSH und Telnet laufen über Cowrie (NAS-Ports ${s.cowrie.ssh || "–"} und ${s.cowrie.telnet || "–"}, eingestellt in der .env). Der Go-Honeypot nimmt 2222 (SSH-Tarpit) und 2323 (Telnet).`;
  const sec = section(_("Ports und Modi"), {
    intro: s.direct_ports ? _("Welche Dienste der Go-Honeypot anbietet. Er lauscht direkt auf diesen Ports des Geräts.") :
      _("Welche Dienste der Go-Honeypot anbietet. Die Spalte „Hinweis“ zeigt den Port auf der NAS laut .env; nur dort freigegebene Ports sind von außen erreichbar."),
    saveLabel: _("Ports speichern"),
    save: async () => {
      const bad = ls.findIndex((l) => !l.service || !l.port);
      if (bad >= 0) throw new Error(_`Zeile ${bad + 1}: bitte Dienst und Port angeben.`);
      const r = await saveCfg({ listeners: ls.map(({ service, port, mode, enabled }) => ({ service, port, mode, enabled })) });
      for (const l of ls) Object.assign(meta.get(l), { auto: defs[l.service] === l.port, isNew: false, note: "" });
      return r;
    },
  },
  h("div", { class: "msg info router-ports" },
    h("b", null, _("Im Router freigeben: ")),
    s.direct_ports ? _("alle aktiven Ports dieser Liste auf dieses Gerät weiterleiten, auch SSH 22 und Telnet 23 (Cowrie). Ohne sie fehlen die meisten Angriffe.")
      : _("alle aktiven Ports dieser Liste auf die NAS weiterleiten (Spalte „Hinweis“), auch die Cowrie-Ports für SSH und Telnet. Ohne sie fehlen die meisten Angriffe.")),
  h("div", { class: "tablewrap" }, h("table", { class: "ports" },
    h("thead", null, h("tr", null, [_("Aktiv"), _("Dienst"), _("Port"), _("Modus"), _("Hinweis"), ""].map((t) => h("th", null, t)))), listBody)),
  h("div", { class: "btnrow" }, h("button", { class: "btn", onclick: add }, _("Port hinzufügen"))),
  silentBox(s, saved, byPort, (port) => {
    const l = ls.find((x) => x.port === port);
    if (!l) return;
    l.enabled = false;
    renderRows();
    sec.markDirty();
  }),
  h("p", { class: "muted" }, cowrieNote),
  panels([{ label: _("Was die Modi bedeuten"), body: h("dl", { class: "modes" },
      h("dt", null, _("Aufzeichnen")), h("dd", null, _("Spielt den Dienst nach, zeichnet Logins, Befehle und Anfragen auf und antwortet normal.")),
      h("dt", null, _("Tarpit")), h("dd", null, _("Hält die Verbindung sofort fest und sendet endlos winzige Datenstücke. Bremst Scanner aus, zeichnet aber kaum etwas auf.")),
      h("dt", null, _("Hybrid")), h("dd", null, _("Zeichnet erst den Login oder die erste Anfrage auf und hält die Verbindung dann fest. Daten und Ausbremsen zugleich.")),
      h("dt", null, _("Desktop (nur VNC)")), h("dd", null, _("Nimmt jedes VNC-Passwort an und zeigt einen nachgebauten Linux-Desktop mit Fenstern, Terminal und Memes. Dahinter läuft nichts; Klicks, Eingaben im Terminal und die Zwischenablage werden aufgezeichnet.")),
      h("dt", null, _("Desktop-Tarpit (nur VNC)")), h("dd", null, _("Derselbe Desktop, aber jedes Bild kommt nur in schmalen Streifen im Takt des Tarpits an. Die Verbindung zählt als festgehalten."))) }]));
  sec.reset = reset;
  reset();
  return sec;
}

// Stille Ports: Kasten über den Ports mit Erklärung, Prüfhinweisen und „Abschalten“.
// Geprüft wird nichts aktiv; Shodan (System) und ein Portprüfer im Browser nur auf Knopfdruck.
function silentBox(s, saved, byPort, switchOff) {
  const silent = saved.listeners.filter((l) => l.enabled && byPort.get(l.port)?.silent);
  if (!silent.length) return null;
  const box = h("div", { class: "msg warn silent-ports" },
    h("b", null, `${plural(silent.length, "Port bekommt keine Verbindungen", "Ports bekommen keine Verbindungen")}`),
    h("ul", null, silent.map((l) => h("li", null, byPort.get(l.port).text, " ",
      isAdmin() ? h("button", { type: "button", class: "btn small", onclick: (e) => { e.target.disabled = true; e.target.textContent = _("Abgeschaltet (noch speichern)"); switchOff(l.port); } }, _("Dienst abschalten")) : null))),
    panels([{ label: _("Woran das liegen kann und wie du es prüfst"), body: h("ul", null,
        h("li", null, _("Viele Internetanbieter (etwa Vodafone) sperren an Privatanschlüssen eingehend Port 25 (Mail) und 445 (Windows-Freigaben). Dann kommt dort nie etwas an; Abschalten spart nur Ressourcen.")),
        h("li", null, s.direct_ports ? _("Im Router muss der Port auf dieses Gerät weitergeleitet sein (Portfreigabe).")
          : _("Im Docker-Betrieb muss der Port in der .env freigegeben und im Router auf denselben NAS-Port weitergeleitet sein (Spalte „Hinweis“).")),
        h("li", null, _("Ob der Port von außen offen ist, zeigt „Wie Shodan dich sieht“ unter System (Abfrage nur auf Knopfdruck) oder ein Online-Portprüfer, den du selbst im Browser aufrufst. Der Hive prüft nichts von außen."))) }]));
  return box;
}

// Geräteprofile wie in honeypot/profile.go: passende Dienste und ein Hostname.
// Banner und Versionen setzt der Honeypot selbst passend zum Profil.
const PROFILES = {
  "": { name: _("Bisher (gemischt, wie vor 0.5.3)"), desc: _("Alle Dienste mit den bisherigen Kennungen, damit sich bestehende Installationen nicht ändern. Von außen wirkt das Gerät widersprüchlich (Windows-RDP, Router-Telnet und Ubuntu-Mailserver zugleich).") },
  "linux-server": { name: _("Linux-Server (Ubuntu 22.04)"), host: "web01", desc: _("Gemieteter Web- und Datenbankserver mit nginx, MySQL, PostgreSQL, Redis, Postfix und Docker."),
    services: ["http", "https", "ssh-tarpit", "ftp", "mysql", "redis", "postgres", "smtp", "dockerapi"] },
  "nas": { name: _("Heim-NAS (Debian 11)"), host: "nas-backup01", desc: _("Heim-NAS wie openmediavault: Weboberfläche, FTP, MariaDB, Redis, Docker, Mail und SNMP."),
    services: ["http", "https", "ftp", "ssh-tarpit", "mysql", "redis", "dockerapi", "smtp", "snmp"] },
  "router": { name: _("WLAN-Router (BusyBox, MIPS)"), host: "router", desc: _("Router mit Hersteller-Firmware (lighttpd, Dropbear, BusyBox), wie ihn IoT-Botnetze über Telnet angreifen."),
    services: ["http", "https", "telnet", "ftp", "ssh-tarpit", "dns", "snmp", "sip"] },
  "ip-camera": { name: _("IP-Kamera (BusyBox, ARM)"), host: "ipcam-hof", desc: _("Billige IP-Kamera mit Boa-Webserver und Telnet-Zugang mit Werkspasswort."),
    services: ["http", "telnet", "ftp", "ssh-tarpit"] },
  "smart-home": { name: _("Smart-Home-Zentrale (Raspberry Pi)"), host: "raspberrypi", desc: _("Raspberry Pi 4 mit Raspberry Pi OS (Debian 12, 64 Bit): MQTT-Broker, Weboberfläche, VNC und Docker."),
    services: ["http", "https", "mqtt", "ssh-tarpit", "vnc", "dockerapi"] },
  "dev-server": { name: _("Entwicklungs- und KI-Server (Ubuntu 24.04)"), host: "gpu-dev01", desc: _("Server mit Docker, Kubernetes, Ollama, Elasticsearch und Datenbanken; beliebtes Ziel für Krypto-Miner."),
    services: ["http", "https", "ssh-tarpit", "dockerapi", "kubernetes", "ollama", "elasticsearch", "postgres", "mongodb", "redis", "mysql"] },
};

// Hostname nach RFC 952/1123 (wie hive/hostname.go): Buchstaben, Ziffern, Bindestrich,
// je Teil höchstens 63 Zeichen, kein Bindestrich am Rand. "" = gültig oder leer.
export function hostnameProblem(v) {
  if (!v) return "";
  if (v.length > 64) return _("höchstens 64 Zeichen");
  for (const c of v) {
    if (c === "_") return _("Unterstriche sind in Hostnamen nicht erlaubt");
    if (c === " ") return _("Leerzeichen sind in Hostnamen nicht erlaubt");
    if (c.charCodeAt(0) > 0x7f) return _("Umlaute und andere Sonderzeichen sind nicht erlaubt");
    if (!/[A-Za-z0-9.-]/.test(c)) return _`Zeichen „${c}“ ist nicht erlaubt (nur Buchstaben, Ziffern und Bindestrich)`;
  }
  for (const l of v.split(".")) {
    if (!l) return _("leerer Namensteil (zwei Punkte hintereinander oder Punkt am Anfang/Ende)");
    if (l.length > 63) return _("ein Namensteil darf höchstens 63 Zeichen haben");
    if (l.startsWith("-") || l.endsWith("-")) return _("kein Bindestrich am Anfang oder Ende");
  }
  return "";
}

export function suggestHostname(v) {
  v = v.trim().toLowerCase().replace(/ä/g, "ae").replace(/ö/g, "oe").replace(/ü/g, "ue").replace(/ß/g, "ss");
  v = v.replace(/[^a-z0-9.]/g, "-");
  let s = v.split(".").map((p) => p.replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 63).replace(/-$/, "")).filter(Boolean).join(".");
  if (s.length > 64) s = s.slice(0, 64).replace(/-+$/, "").replace(/\.+$/, "");
  return s;
}

// Wie viele Verbindungen die Dienste brachten, die ein Profil ausschaltet ("" = unbekannt oder keine).
function offImpact(off, byPort) {
  const parts = off.map((l) => ({ name: svcName(l.service), n: byPort.get(l.port)?.conns_7d || 0 })).filter((x) => x.n > 0);
  if (!parts.length) return "";
  const total = parts.reduce((a, x) => a + x.n, 0);
  const names = [...new Set(parts.map((x) => x.name))];
  const list = names.length > 1 ? names.slice(0, -1).join(", ") + _(" und ") + names.at(-1) : names[0];
  return _`Zuletzt über ${list}: ~${plural(total, "Verbindung", "Verbindungen")} pro Woche` +
    (parts.length > 1 ? ` (${parts.map((x) => `${x.name} ${fmtNum(x.n)}`).join(", ")})` : "") + ".";
}

function profileCard(s, saved, saveCfg, ports, byPort = new Map()) {
  const known = s.profiles || Object.keys(PROFILES);
  const keys = Object.keys(PROFILES).filter((k) => known.includes(k));
  const info = h("p", { class: "help" });
  const preview = h("p", { class: "help" });
  const impact = h("p", { class: "warn-text", role: "status" });
  const sel = h("select", { "aria-label": _("Profil"), onchange: () => { apply.checked = !!PROFILES[sel.value].services; show(); } },
    keys.map((k) => h("option", { value: k, selected: (saved.profile || "") === k }, PROFILES[k].name)));
  const hostHint = h("div", { class: "host-hint", role: "status" });
  const hostIn = h("input", { value: saved.hostname, maxlength: 64, "aria-label": _("Hostname"), spellcheck: "false", autocomplete: "off", oninput: () => checkHost() });
  // Hinweis beim Tippen, mit Vorschlag zum Übernehmen
  const checkHost = () => {
    const v = hostIn.value.trim(), why = hostnameProblem(v);
    hostIn.setAttribute("aria-invalid", why ? "true" : "false");
    if (!why) { hostHint.replaceChildren(); return; }
    const sug = suggestHostname(v);
    hostHint.replaceChildren(h("div", { class: "msg warn" },
      _`So heißt kein echtes Gerät: ${why}. Erlaubt sind Buchstaben, Ziffern und Bindestrich (je Teil höchstens 63 Zeichen, kein Bindestrich am Anfang oder Ende).`,
      sug && !hostnameProblem(sug) ? [_(" Vorschlag: "), h("b", { class: "num" }, sug), " ",
        h("button", { type: "button", class: "btn small", onclick: () => { hostIn.value = sug; checkHost(); sec.markDirty(); } }, _("Übernehmen"))] : null));
  };
  // Köder des Web-Honeypots (honeypot/lures.go); eine eigene Liste aus der YAML-Datei bleibt erhalten
  const lureOpts = { "": _("Passend zum Profil"), all: _("Alle"), loot: _("Nur gestohlene Zugangsdaten"), "ai-apps,nextjs": _("Nur Next.js und KI-Anwendungen"), iis: _("Nur Microsoft IIS (ganzer Webserver)"), off: _("Aus") };
  if (saved.lures && !(saved.lures in lureOpts)) lureOpts[saved.lures] = _("Eigene Auswahl: ") + saved.lures;
  const lureSel = h("select", { "aria-label": _("Köder") },
    Object.keys(lureOpts).map((k) => h("option", { value: k, selected: (saved.lures || "") === k }, lureOpts[k])));
  const apply = h("input", { type: "checkbox", onchange: () => show() });
  const applyRow = h("label", { class: "inline" }, apply, _("Passende Dienste einschalten, die übrigen ausschalten, und den Hostnamen vorschlagen"));
  const show = () => {
    const p = PROFILES[sel.value];
    info.textContent = p.desc;
    applyRow.hidden = !p.services;
    if (apply.checked && p.host && hostIn.value === saved.hostname) { hostIn.value = p.host; checkHost(); }
    if (!p.services || !apply.checked) { preview.textContent = ""; impact.textContent = ""; return; }
    const on = [], off = [], offL = [];
    for (const l of saved.listeners) {
      const want = p.services.includes(l.service);
      if (want && !l.enabled) on.push(`${svcName(l.service)} ${l.port}`);
      if (!want && l.enabled) { off.push(`${svcName(l.service)} ${l.port}`); offL.push(l); }
    }
    impact.textContent = offImpact(offL, byPort);
    const missing = p.services.filter((v) => !saved.listeners.some((l) => l.service === v)).map(svcName);
    preview.textContent = [on.length ? _("Schaltet ein: ") + on.join(", ") : "", off.length ? _("Schaltet aus: ") + off.join(", ") : "",
      missing.length ? _("Nicht eingerichtet (unter „Ports und Modi“ hinzufügen): ") + missing.join(", ") : ""].filter(Boolean).join(" · ") || _("Die Dienste passen schon zum Profil.");
  };
  const sec = section(_("Geräteprofil"), {
    intro: _("Damit das Gerät von außen stimmig wirkt: Das Profil bestimmt Banner, Versionen und Kernel aller Dienste des Go-Honeypots. Cowrie (SSH/Telnet) behält seine eigenen Einstellungen."),
    saveLabel: _("Profil speichern"),
    save: async () => {
      const p = PROFILES[sel.value];
      const part = { profile: sel.value, hostname: hostIn.value.trim(), lures: lureSel.value };
      if (part.hostname !== saved.hostname && hostnameProblem(part.hostname)) {
        const sug = suggestHostname(part.hostname);
        if (!sug || hostnameProblem(sug) || !(await frage(_`„${sug}“ statt „${part.hostname}“ speichern?`, _`„${part.hostname}“ ist kein gültiger Hostname (${hostnameProblem(part.hostname)}).`, { ja: _`„${sug}“ speichern`, nein: _("Abbrechen") })))
          throw new Error(_("Hostname ungültig: bitte korrigieren oder den Vorschlag übernehmen."));
        part.hostname = hostIn.value = sug;
        checkHost();
      }
      if (apply.checked && p.services) {
        if (ports.isDirty()) throw new Error(_("Bitte zuerst „Ports und Modi“ speichern; das Profil schaltet dort Dienste um."));
        const lost = offImpact(saved.listeners.filter((l) => l.enabled && !p.services.includes(l.service)), byPort);
        if (lost && !(await frage(_("Trotzdem speichern?"), _`Das Profil schaltet Dienste aus: ${lost}`, { ja: _("Speichern"), nein: _("Abbrechen") }))) throw new Error(_("Nicht gespeichert."));
        part.listeners = saved.listeners.map((l) => ({ ...l, enabled: p.services.includes(l.service) }));
      }
      const r = await saveCfg(part);
      if (part.listeners) ports.reset();
      apply.checked = false;
      show();
      return r;
    },
  },
  row(_("Profil"), sel), info,
  row(_("Hostname"), h("div", null, hostIn, hostHint),
    _("Erscheint in Login-Seiten, Bannern, Zertifikaten sowie Docker- und Redis-Antworten und geht mit den Befehlen an den Anbieter des Sprachmodells, falls die KI-Antworten eingeschaltet sind. ") +
    _("Ein unauffälliger Name wie „web01“ oder „nas-backup01“ wirkt echt; ungültige oder seltsame Namen verraten den Honeypot. Bitte keine echten Personennamen oder Hinweise auf dich verwenden.")),
  row(_("Köder"), lureSel, [_("Der Köder „Gestohlene Zugangsdaten“ liefert .env-Dateien mit verfolgbaren Werten, einen Ordner /backup/ mit 7 bis 12 Sekunden Wartezeit je Ordner, Datensicherungen, deren Herunterladen nie fertig wird, und eine Verwaltungsseite /admin. Er läuft außer bei Router, Kamera und Smart Home immer mit. "), h("a", { href: "#/koeder" }, _("Gestohlene Köder")), h("br"), _("Glaubwürdige Seiten für oft angegriffene Produkte (FortiGate, Ivanti, Cisco ASA, Hikvision, ONVIF, Tomcat, Jira, Keycloak, Next.js mit der Lücke React2Shell, KI-Werkzeuge wie Langflow, ComfyUI und n8n sowie Microsoft IIS mit den Lücken NemesIIS und CVE-2026-105519). Passend zum Profil: Kamera zeigt Hikvision und ONVIF, Server zeigen Tomcat und Java-Anwendungen, der Entwicklungsserver auch Next.js und KI-Werkzeuge. „Nur Microsoft IIS“ lässt den ganzen Webserver wie einen ungepatchten Windows-IIS antworten.")]),
  applyRow, preview, impact);
  show();
  checkHost();
  return sec;
}

function tarpitCard(s, saved, saveCfg) {
  const t = structuredClone(saved.tarpit);
  const num = (val, min, max, onset, step) => h("input", { type: "number", min, max, step: step || 1, value: val, style: { width: "110px" }, onchange: (e) => onset(Number(e.target.value)) });
  return section(_("Tarpit"), {
    intro: _("Gilt für alle Ports im Modus Tarpit oder Hybrid."),
    saveLabel: _("Tarpit speichern"),
    save: () => saveCfg({ tarpit: t }),
  },
  row(_("Intervall (Sekunden)"), num(t.interval_ms / 1000, 0.2, 600, (v) => { t.interval_ms = Math.round(v * 1000); }, 0.1), _("Abstand zwischen zwei Datenstücken. 10 s ist ein guter Wert.")),
  row(_("Max. Verbindungen gesamt"), num(t.max_conns, 1, s.max_tarpit_conns, (v) => { t.max_conns = v; }),
    _`Höchstens ${fmtNum(s.max_tarpit_conns)}. Jede gehaltene Verbindung kostet etwa 10–20 KB RAM; 4096 sind rund 60 MB.`),
  row(_("Max. Verbindungen pro IP"), num(t.max_per_ip, 1, s.max_tarpit_conns, (v) => { t.max_per_ip = v; })),
  row(_("Max. Dauer (Minuten)"), num(t.max_duration_min, 0, 525600, (v) => { t.max_duration_min = v; }), _("Danach wird die Verbindung losgelassen. 1440 = 24 Stunden, 0 = unbegrenzt.")));
}

// SSH und Telnet (Cowrie): Anmelderegel. Raspberry Pi: über hivornet-cowrie-config (root)
// angewendet; Docker: nur Anzeige, die Regel steht in der .env.
function cowrieAuthCard() {
  const body = h("div", null, h("p", { class: "muted laden" }, h("i", { class: "rg-laden", "aria-hidden": "true" }), _("Lade …")));
  const box = card(_("SSH und Telnet (Cowrie): Anmeldung"), body);
  box.classList.add("setting");
  const load = async () => {
    let d;
    try { d = await api("cowrie/auth"); } catch (e) { mount(body, h("div", { class: "msg err" }, e.message)); return; }
    if (d.platform === "none") { mount(body, h("p", { class: "muted" }, _("Cowrie ist hier nicht eingerichtet."))); return; }
    const cur = d.current || { mode: "random", min: 2, max: 5 };
    const mode = h("select", { "aria-label": _("Anmelderegel") },
      h("option", { value: "random", selected: cur.mode === "random" }, _("Erst nach mehreren Versuchen (empfohlen)")),
      h("option", { value: "all", selected: cur.mode === "all" }, _("Jede Kombination sofort (auffällig)")));
    const min = h("input", { type: "number", min: 1, max: 20, value: cur.min || 2, style: { width: "80px" }, "aria-label": _("Mindestens") });
    const max = h("input", { type: "number", min: 1, max: 20, value: cur.max || 5, style: { width: "80px" }, "aria-label": _("Höchstens") });
    const range = h("div", { class: "form-row" }, h("label", null, _("Versuche je IP")),
      h("div", null, _("zwischen "), min, _(" und "), max, h("div", { class: "help", style: { marginTop: "4px" } },
        _("Cowrie wählt je Angreifer-IP zufällig eine Zahl in diesem Bereich. Erst dann klappt eine Anmeldung; die erfolgreiche Kombination gilt für diese IP weiter."))));
    const sync = () => { range.style.display = mode.value === "random" ? "" : "none"; };
    mode.addEventListener("change", sync);
    sync();
    const st = d.status;
    const status = h("span", { class: "save-status", role: "status" });
    const btn = h("button", { class: "btn primary", disabled: true }, _("Regel übernehmen"));
    const edited = () => { btn.disabled = false; box.classList.add("is-dirty"); status.className = "save-status"; status.textContent = _("Nicht übernommen"); };
    for (const x of [mode, min, max]) x.addEventListener("input", edited);
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      status.textContent = _("Wird übernommen …");
      try {
        await api("cowrie/auth", { method: "PUT", body: { mode: mode.value, min: Number(min.value), max: Number(max.value) } });
        box.classList.remove("is-dirty");
        status.className = "save-status ok"; status.textContent = _("Angefordert; Cowrie startet in wenigen Sekunden neu.");
        setTimeout(load, 6000);
      } catch (e) { btn.disabled = false; status.className = "save-status err"; status.textContent = e.message; }
    });
    mount(body,
      h("p", { class: "sub" }, _("Wie leicht Angreifer in die gefälschte Shell kommen. Nimmt Cowrie jede Kombination sofort an, erkennen geübte Bots den Honeypot; "),
        _("zu hohe Hürden bedeuten dagegen, dass weniger Angreifer Befehle eingeben.")),
      h("p", null, _("Aktuell: "), h("b", null, d.current_text || _("unbekannt")),
        st ? h("span", { class: "muted" }, _` · zuletzt geändert ${relTime(st.since)}${st.state === "failed" ? _(" (fehlgeschlagen: ") + st.text + ")" : ""}`) : null,
        d.pending ? h("span", { class: "muted" }, _(" · Änderung wird gerade übernommen …")) : null),
      d.can_apply ? [
        h("div", { class: "form-row" }, h("label", null, _("Regel")), mode), range,
        h("div", { class: "card-foot" }, status, btn),
      ] : h("div", { class: "msg" }, _("Im Docker-Betrieb steht die Regel in der Datei .env: "),
        h("code", null, "COWRIE_AUTH_CLASS=AuthRandom"), _(" und "), h("code", null, "COWRIE_AUTH_PARAMS=2, 5, 10"),
        _(" (Mindest- und Höchstzahl der Versuche) bzw. "), h("code", null, "COWRIE_AUTH_CLASS=UserDB"), _(" für jede Kombination sofort. Danach "),
        h("code", null, _("docker compose up -d")), "."));
  };
  load();
  return box;
}

// Dauer-Brute-Force (hive/bruteforce.go): Erkennen, Verdichten und Drossel in der Firewall.
// Raspberry Pi: Die Drossel übernimmt hivornet-cowrie-config (root) beim Speichern; Docker: Aufruf
// von tools/firewall.sh auf dem Host, den die Karte mit den gespeicherten Werten anzeigt.
function bruteCard(ex) {
  const b = ex.x.brute = ex.x.brute || { condense: true, min_logins: 200, min_minutes: 30, max_clients: 3, limit: false, rate: 6, burst: 20, ban_minutes: 15 };
  const state = h("div", null, h("p", { class: "muted laden" }, h("i", { class: "rg-laden", "aria-hidden": "true" }), _("Lade …")));
  const show = async () => {
    let d;
    try { d = await api("brute"); } catch (e) { mount(state, h("div", { class: "msg err" }, e.message)); return; }
    const st = d.status;
    mount(state,
      d.condensed || d.summaries ? h("p", { class: "muted" }, _`Seit dem Start verdichtet: ${fmtNum(d.condensed)} Ereignisse in ${fmtNum(d.summaries)} Sammelzeilen.`) : null,
      d.platform === "pi" ? h("p", null, _("Drossel in der Firewall: "),
        h("b", null, st ? (st.state === "ok" ? st.text : _("fehlgeschlagen: ") + st.text) : _("noch nie angefordert")),
        st ? h("span", { class: "muted" }, ` · ${relTime(st.since)}`) : null,
        d.pending ? h("span", { class: "muted" }, _(" · Änderung wird gerade übernommen …")) : null) : null,
      d.platform === "docker" ? h("div", { class: "msg" },
        _("Im Docker-Betrieb setzt die Firewall auf dem Host die Drossel. Nach dem Speichern auf der NAS im Ordner von Hivornet ausführen (auch im Aufgabenplaner bzw. in "),
        h("code", null, "tools/hivornet-firewall.service"), _(" eintragen, sonst gilt nach einem Neustart wieder der alte Stand):"),
        h("pre", { class: "term" }, d.command)) : null,
      d.platform === "none" ? h("p", { class: "muted" }, _("Cowrie ist hier nicht eingerichtet; die Drossel betrifft nur die Cowrie-Ports.")) : null);
  };
  show();
  return section(_("Dauer-Brute-Force"), {
    intro: _("Manche Bots melden sich stundenlang alle paar Sekunden mit neuen Zugangsdaten an, jede Kombination in einer eigenen Verbindung. ") +
      _("Der Hive erkennt sie und speichert ab dann fehlgeschlagene Logins und Verbindungen nur noch gesammelt. Zähler je Kombination, angenommene Logins, ") +
      _("Befehle und Downloads bleiben vollständig. Eigene Netze und „Nie sperren“ (Weitergabe → Blockliste) sind immer ausgenommen."),
    saveLabel: _("Dauer-Brute-Force speichern"),
    save: async () => { await ex.save(["brute"]); await show(); },
  },
  row(_("Erkennen ab"), h("div", null, ex.num(b, "min_logins", 20, 100000, 10), _(" Logins über mindestens "), ex.num(b, "min_minutes", 5, 1440, 5), _(" Minuten")),
    _("Pausen unter 15 Minuten zählen mit (wie bei den Angriffen). Kurze, heftige Angriffe bleiben damit einzeln sichtbar.")),
  row(_("Höchstens"), h("div", null, ex.num(b, "max_clients", 1, 20, 1), _(" verschiedene Clients bzw. HASSH")),
    _("Ein Dauer-Brute-Forcer benutzt meist immer dasselbe Werkzeug.")),
  row(_("Verdichten"), ex.check(b, "condense", _("Fehlgeschlagene Logins erkannter Dauer-Brute-Forcer gesammelt speichern (empfohlen)")),
    _("Aus: Der Hive markiert sie nur. Bereits gespeicherte Ereignisse bleiben, wie sie sind.")),
  row(_("Drossel"), ex.check(b, "limit", _("Neue Verbindungen auf die Cowrie-Ports (SSH, Telnet) je Quell-IP begrenzen")),
    _("Die Firewall verwirft überzählige Verbindungsversuche ohne Antwort; der Bot wartet dann bis zu seiner Zeitüberschreitung. Nur die Cowrie-Ports, nie private Adressen, eigene Netze und „Nie sperren“.")),
  row(_("Rate"), h("div", null, ex.num(b, "rate", 2, 120, 1), _(" neue Verbindungen je Minute, Spitze "), ex.num(b, "burst", 5, 1000, 1)),
    _("Gewöhnliche Angreifer bleiben darunter. Der Bot aus dem Anlass kam auf etwa 9 je Minute.")),
  row(_("Sperre"), h("div", null, ex.num(b, "ban_minutes", 0, 1440, 5), _(" Minuten nach Überschreiten")),
    _("0 = nur drosseln. Mit Sperre bekommt die IP so lange gar keine neue Verbindung zu Cowrie; danach beginnt sie von vorn.")),
  state);
}

// ---------- Zusatzfunktionen (/api/extras) ----------
// Ein Bereich schickt seine Schlüssel aus der Arbeitskopie, alles andere aus dem zuletzt
// gespeicherten Stand. Geheimnisse: leer = behalten, „-“ = löschen; jeder Bereich setzt nur seine.

// Geheimnis (Name in der API) -> Ort im Objekt; muss zu secretFields in hive/extras.go passen
// (Test TestExtrasSecretsSentByUI).
const SECRET_AT = {
  ntfy_token: ["notify", "ntfy_token"], telegram_token: ["notify", "telegram_token"], email_password: ["notify", "email_password"],
  ai_api_key: ["ai", "api_key"], mimic_api_key: ["mimic", "api_key"],
  abuseipdb_key: [null, "abuseipdb_key"], greynoise_key: [null, "greynoise_key"], abusech_key: [null, "abusech_key"],
  nvd_key: ["cvedb", "nvd_key"],
  dshield_key: ["dshield", "api_key"],
};
const SECRET_HINT = _("gespeichert – leer lassen zum Behalten, „-“ zum Löschen");

async function extrasCtx() {
  const d = await api("extras");
  const x = structuredClone(d.extras);
  x.own = x.own || { private: true, nets: [], in_stats: false };
  x.abuse_report = x.abuse_report || { enabled: false, dry_run: true, daily_limit: 50, interval_hours: 24, skip_scanners: true };
  const ex = { d, x, saved: structuredClone(x), inputs: {} };
  ex.text = (obj, key, attrs = {}) => h("input", { value: obj[key] ?? "", class: "wide", ...attrs, onchange: (e) => { obj[key] = e.target.value.trim(); } });
  ex.num = (obj, key, min, max, step) => h("input", { type: "number", value: obj[key], min, max, step, style: { width: "120px" }, onchange: (e) => { obj[key] = Number(e.target.value); } });
  ex.check = (obj, key, label) => h("label", { class: "inline" }, h("input", { type: "checkbox", checked: !!obj[key], onchange: (e) => { obj[key] = e.target.checked; } }), label);
  ex.secret = (name) => (ex.inputs[name] = h("input", { type: "password", autocomplete: "off", class: "wide", placeholder: d.secrets[name] ? SECRET_HINT : _("nicht gesetzt") }));
  // Speichert die Schlüssel keys und die Geheimnisse secrets dieses Bereichs.
  ex.save = async (keys, secrets = []) => {
    const body = structuredClone(ex.saved);
    for (const k of keys) body[k] = structuredClone(ex.x[k]);
    for (const [obj, key] of Object.values(SECRET_AT)) (obj ? body[obj] : body)[key] = "";
    for (const name of secrets) { const [obj, key] = SECRET_AT[name]; (obj ? body[obj] : body)[key] = ex.inputs[name].value.trim(); }
    await api("extras", { method: "PUT", body });
    for (const k of keys) ex.saved[k] = structuredClone(ex.x[k]);
    for (const name of secrets) {
      const inp = ex.inputs[name], v = inp.value.trim();
      if (v) d.secrets[name] = v !== "-";
      inp.value = "";
      inp.placeholder = d.secrets[name] ? SECRET_HINT : _("nicht gesetzt");
    }
    if (keys.includes("home")) forgetHome();
  };
  return ex;
}

function homeCard(ex) {
  const x = ex.x;
  return section(_("Standort für die Karte"), {
    intro: _("Dorthin zeigen die Angriffslinien auf der Karte. Ein ungefährer Ort genügt; er wird nirgends veröffentlicht."),
    saveLabel: _("Standort speichern"),
    save: () => ex.save(["home"]),
  },
  row(_("Breite"), ex.num(x.home, "lat", -90, 90, 0.1), _("Nordhalbkugel positiv, z. B. 52.5 für Berlin.")),
  row(_("Länge"), ex.num(x.home, "lon", -180, 180, 0.1), _("Östlich von Greenwich positiv, z. B. 13.4 für Berlin.")),
  row(_("Bezeichnung"), ex.text(x.home, "label", { maxlength: 40 })));
}

// Zeitzone für Uhrzeiten in Texten des Hives (Angriffsbericht, Wochenbericht, KI-Texte) und
// für seine Zeitpläne. Die Seiten selbst zeigen Zeiten immer in der Zeitzone des Browsers.
function zoneCard(ex) {
  const x = ex.x;
  let browser = "";
  try { browser = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch { /* alter Browser */ }
  let zones = [];
  try { zones = Intl.supportedValuesOf("timeZone"); } catch { /* alter Browser: freie Eingabe */ }
  // Noch nichts eingestellt: Vorschlag aus dem Browser eintragen (erst Speichern übernimmt ihn)
  const suggest = !x.time_zone && !!browser && isAdmin();
  if (suggest) x.time_zone = browser;
  const list = h("datalist", { id: "tz-list" }, zones.map((z) => h("option", { value: z })));
  const input = h("input", { value: x.time_zone || "", class: "wide", list: "tz-list", maxlength: 64, placeholder: _("z. B. Europe/Berlin"), onchange: (e) => { x.time_zone = e.target.value.trim(); } });
  const eff = ex.d.time_zone_effective || "UTC";
  const sec = section(_("Zeitzone"), {
    intro: _("Für Uhrzeiten, die der Hive selbst schreibt (Angriffsbericht, Wochenbericht, KI-Texte, Fehlermeldungen), und für Zeitpläne wie „Wochenbericht montags ab 8 Uhr“. Die Seiten hier zeigen Zeiten immer in der Zeitzone deines Browsers."),
    saveLabel: _("Zeitzone speichern"),
    save: async () => { await ex.save(["time_zone"]); return _("Gespeichert. Gilt sofort für neue Texte."); },
  },
  row(_("Zeitzone"), h("div", null, input, list),
    suggest ? _`Vorschlag aus deinem Browser, noch nicht gespeichert; der Hive rechnet zurzeit in ${eff}.`
      : x.time_zone ? _`Wirksam: ${eff}.` : _`Nicht eingestellt; der Hive rechnet in ${eff} (Umgebungsvariable TZ, sonst UTC).`),
  browser && browser !== x.time_zone ? h("p", { class: "help" }, _`Dein Browser nutzt ${browser}. `,
    h("button", { class: "btn small", type: "button", onclick: () => { input.value = browser; x.time_zone = browser; sec.markDirty(); } }, _("Übernehmen"))) : null);
  if (suggest) sec.offer(_("Vorschlag – mit Speichern übernehmen")); // kein Nachfragen beim Verlassen
  return sec;
}

// ---------- Auswertung und KI ----------

async function tabAuswertung() {
  const ex = await extrasCtx();
  const x = ex.x;
  return [
    section(_("KI-Auswertung"), {
      intro: _("Lässt einen Angriffsbericht von einem Sprachmodell in Worte fassen, auf Knopfdruck im Bericht. Funktioniert mit jeder OpenAI-kompatiblen Schnittstelle: lokal mit Ollama oder LM Studio, oder über einen Dienst wie OpenRouter."),
      saveLabel: _("KI-Auswertung speichern"),
      save: () => ex.save(["ai"], ["ai_api_key"]),
    },
    h("div", { class: "msg warn" }, _("Datenschutz: Bei einem Dienst im Internet verlassen IP-Adressen, Zugangsdaten und Befehle der Angreifer dein Netz. Mit einem lokalen Modell bleibt alles im Haus.")),
    row(_("Aktiv"), ex.check(x.ai, "enabled", _("KI-Auswertung anbieten"))),
    row(_("Adresse"), ex.text(x.ai, "base_url", { placeholder: "http://192.168.1.10:11434/v1" }), _("Ollama: http://<Rechner>:11434/v1 · OpenRouter: https://openrouter.ai/api/v1")),
    row(_("Modell"), ex.text(x.ai, "model", { placeholder: "llama3.1:8b" }), _("Name, wie ihn die Schnittstelle erwartet, z. B. llama3.1:8b; bei OpenRouter der dort angezeigte Modellname.")),
    row(_("API-Schlüssel"), ex.secret("ai_api_key"), _("Für lokale Modelle meist leer."))).el,

    aiPlusCard(ex),

    section(_("Antworten vom Sprachmodell"), {
      intro: _("Kennt die Telnet-Shell des Honeypots einen Befehl nicht oder der Web-Honeypot einen Pfad nicht, erzeugt ein Sprachmodell eine glaubwürdige Antwort. Das hilft gegen Bots, die mit Testbefehlen prüfen, ob die Shell echt ist. Jede Antwort wird gespeichert: Dieselbe Eingabe bekommt immer dieselbe Antwort und kostet nur einmal."),
      saveLabel: _("Sprachmodell-Antworten speichern"),
      save: () => ex.save(["mimic"], ["mimic_api_key"]),
    },
    h("div", { class: "msg warn" }, _("Bei einem Dienst im Internet (z. B. OpenRouter) gehen die Eingaben der Angreifer dorthin und jede neue Antwort kostet Geld. Die Grenzen unten deckeln das; darüber antwortet der Honeypot wie bisher. "),
      _("Private Adressen und die öffentliche Adresse des Anschlusses werden vorher durch Platzhalter ersetzt; die öffentliche ermittelt der Hive automatisch (Zugang und Sicherheit → Eigene öffentliche Adresse). Die IP des Angreifers und der Host-Kopf gehen nie hinaus.")),
    row(_("Aktiv"), ex.check(x.mimic, "enabled", _("Sprachmodell-Antworten einschalten"))),
    row(_("Wofür"), [ex.check(x.mimic, "shell", _("unbekannte Befehle der Telnet-Shell")), " ", ex.check(x.mimic, "web", _("unbekannte Pfade des Web-Honeypots"))]),
    row(_("Adresse"), ex.text(x.mimic, "base_url", { placeholder: _("leer = wie KI-Auswertung") }), _("Eigene Schnittstelle, z. B. https://openrouter.ai/api/v1. Leer: Adresse und Schlüssel der KI-Auswertung.")),
    row(_("Modell"), ex.text(x.mimic, "model", { placeholder: _("leer = wie KI-Auswertung") }), _("Ein kleines, schnelles Modell genügt; der Angreifer wartet höchstens 10 Sekunden; langsamere Antworten werden im Hintergrund fertig erzeugt und beim nächsten gleichen Befehl verwendet.")),
    row(_("API-Schlüssel"), ex.secret("mimic_api_key"), _("Nur nötig, wenn oben eine eigene Adresse steht.")),
    row(_("Höchstens pro Stunde"), ex.num(x.mimic, "max_per_hour", 1, 5000, 1), _("Neue Anfragen ans Modell insgesamt; gespeicherte Antworten zählen nicht.")),
    row(_("Je Angreifer pro Stunde"), ex.num(x.mimic, "max_per_ip_hour", 1, 500, 1)),
    row(_("Höchstens pro Tag"), ex.num(x.mimic, "max_per_day", 1, 50000, 1), _("Tagesbudget für neue Anfragen ans Modell; deckelt die Kosten auch bei gezielten Versuchen, den Speicher zu umgehen.")),
    h("h3", null, _("Stand")),
    mimicStatusBox()).el,

    section(_("Nachschlagen bei Dritten"), {
      intro: _("Schlüssel für Abfragen auf Knopfdruck, auf der Seite eines Angreifers und im Angriffsbericht. Den AbuseIPDB-Schlüssel gibt es unter „Weitergabe und Meldungen“; er dient auch zum Nachschlagen."),
      saveLabel: _("Schlüssel speichern"),
      save: () => ex.save([], ["greynoise_key", "abusech_key"]),
    },
    row(_("GreyNoise"), ex.secret("greynoise_key"), _("Zeigt, ob eine IP als Massen-Scanner oder harmloser Dienst (z. B. Suchmaschine) bekannt ist. Geht ohne Schlüssel mit kleinem Tageskontingent; ein kostenloser Schlüssel von greynoise.io erhöht es.")),
    row(_("URLhaus und MalwareBazaar"), ex.secret("abusech_key"), _("Auth-Key von auth.abuse.ch: schlägt Nachlade-Adressen und Datei-Hashes nach; derselbe Schlüssel dient zum Melden an URLhaus und MalwareBazaar."))).el,

    section(_("Lückendetails (CVE)"), {
      intro: _("Zeigt zu erkannten Lücken CVSS, Beschreibung, EPSS und ob die Lücke im CISA-Katalog der ausgenutzten Lücken (KEV) steht. Der Katalog wird einmal am Tag geladen; NVD und FIRST werden je Lücke gefragt und die Antworten zwischengespeichert. Hinaus gehen nur CVE-Nummern."),
      saveLabel: _("Lückendetails speichern"),
      save: () => ex.save(["cvedb"], ["nvd_key"]),
    },
    row(_("Aktiv"), ex.check(x.cvedb, "enabled", _("Lückendetails von CISA KEV, NVD und FIRST EPSS laden"))),
    row(_("NVD-Schlüssel"), ex.secret("nvd_key"), _("Optional. Ohne Schlüssel fragt Hivornet die NVD höchstens alle 7 Sekunden; ein kostenloser Schlüssel (nvd.nist.gov) erlaubt eine Abfrage je Sekunde.")),
    cveStatusBox()).el,
  ];
}

// Stand der Lückendetails (hive/cvedb.go)
function cveStatusBox() {
  const box = h("div", { class: "muted", "data-nodirty": "" }, _("Lade …"));
  const load = () => api("cve/status").then((d) => mount(box,
    h("p", { class: "muted" }, d.kev_count ? _`CISA KEV: ${fmtNum(d.kev_count)} Einträge, Stand ${d.kev_version || fmtDateTime(d.kev_updated)}, zuletzt geprüft ${relTime(d.kev_checked)}. ` : _("CISA KEV noch nicht geladen. "),
      _`Seit dem Start ${fmtNum(d.asked)} Lücken bei NVD und FIRST nachgeschlagen, ${fmtNum(d.pending)} ausstehend.`,
      d.kev_error ? h("span", { class: "warn-text" }, " KEV: " + d.kev_error) : null,
      d.last_error ? h("span", { class: "warn-text" }, _(" Letzter Fehler: ") + d.last_error) : null),
    d.enabled ? h("button", { class: "btn small", onclick: async (e) => {
      e.target.disabled = true;
      try { await api("cve/refresh", { method: "POST" }); setTimeout(load, 4000); } catch (err) { hinweis(_("Das hat nicht geklappt"), err.message); e.target.disabled = false; }
    } }, _("KEV jetzt neu laden")) : null)).catch((e) => mount(box, h("span", { class: "warn-text" }, e.message)));
  load();
  return box;
}

// Weitere KI-Funktionen (hive/aiplus.go): je Funktion ein Schalter, ein gemeinsames Tagesbudget.
function aiPlusCard(ex) {
  const p = ex.x.ai_plus = ex.x.ai_plus || { max_per_day: 40, brief_per_day: 15 };
  return section(_("Weitere KI-Funktionen"), {
    intro: _("Zusätzliche Auswertungen mit Adresse, Modell und Schlüssel der KI-Auswertung oben. Jede Funktion ist einzeln schaltbar und zunächst aus; alle zusammen teilen sich ein Tagesbudget."),
    saveLabel: _("KI-Funktionen speichern"),
    save: async () => { await ex.save(["ai_plus"]); aiStatusReset(); },
  },
  h("div", { class: "msg warn" }, _("Die Daten gehen an den Anbieter des Modells, bei einem Dienst im Internet also aus deinem Netz: Wochenzahlen, Befehle, Pfade, nachgeladene Skripte und Herkunftsländer der Angreifer. "),
    _("Die IP des Angreifers geht bei der Kurzanalyse nicht mit; private Adressen und die öffentliche Adresse des Anschlusses werden durch Platzhalter ersetzt, Anweisungen an eine KI in Angreiferdaten vorher entfernt. "),
    _("Die Antworten erscheinen nur als Text und lösen nichts aus.")),
  row(_("KI-Wochenbericht"), ex.check(p, "weekly", _("Woche zusammenfassen: neu, gefährlich, was zu tun ist")),
    _("Oben unter Erkenntnisse, dort auch auf Knopfdruck neu. Ist der Wochenbericht unter „Weitergabe und Meldungen“ an, kommt die Zusammenfassung montags mit.")),
  row(_("Kurzanalyse"), [ex.check(p, "brief", _("schwere Angriffe automatisch kurz analysieren")), " ", ex.check(p, "brief_notify", _("auch als Benachrichtigung schicken"))],
    _("Für Angriffe mit ausgeführten Befehlen, Downloads oder einem schweren Muster: Ziel, Werkzeuge und Gefahr in zwei bis vier Sätzen, in der Angriffskarte und im Bericht. Ähnliche Angriffe (gleiche Angriffsfamilie) übernehmen die Analyse ohne neuen Aufruf.")),
  row(_("Suche in Alltagssprache"), ex.check(p, "search", _("Fragen in die Suchsprache übersetzen (Seite Angriffe)")),
    _("Das Modell sieht nur die Feldliste und deine Frage, keine Angriffsdaten. Die übersetzte Suche wird angezeigt und erst nach deinem Klick angewendet.")),
  row(_("Skripte erklären"), ex.check(p, "explain", _("Knopf „Mit KI erklären“ für Befehle und nachgeladene Skripte")),
    _("Schritt für Schritt, gefährliche Schritte hervorgehoben; je Inhalt nur einmal gefragt, danach aus dem Speicher.")),
  row(_("Tagesbudget"), ex.num(p, "max_per_day", 1, 5000, 1), _("Höchstens so viele Aufrufe ans Modell je Tag für alle Funktionen dieses Bereichs zusammen.")),
  row(_("Davon Kurzanalysen"), ex.num(p, "brief_per_day", 1, 5000, 1), _("Damit die automatischen Analysen das Budget nicht allein aufbrauchen.")),
  h("h3", null, _("Stand")),
  aiPlusStatusBox()).el;
}

function aiPlusStatusBox() {
  const box = h("div", { class: "muted", "data-nodirty": "" }, _("Lade …"));
  api("ai/status").then((d) => mount(box,
    d.ai_enabled ? null : h("div", { class: "msg warn" }, _("Die KI-Auswertung oben ist nicht eingerichtet; ohne sie bleiben diese Funktionen aus.")),
    h("p", { class: "muted" }, _`Heute: ${fmtNum(d.used_today)} von ${fmtNum(d.max_per_day)} Aufrufen, davon ${fmtNum(d.briefs_today)} Kurzanalysen. `,
      _`Seit dem Start: ${fmtNum(d.calls)} Aufrufe, ${fmtNum(d.failed)} fehlgeschlagen. `,
      _`Schutz: ${fmtNum(d.cleaned)} Zeilen mit Anweisungen an eine KI nicht weitergegeben, ${fmtNum(d.rejected)} verräterische Antworten verworfen.`,
      d.last_error ? h("span", { class: "warn-text" }, _(" Letzter Fehler: ") + d.last_error) : null))).catch((e) => mount(box, e.message));
  return box;
}

// Stand der Sprachmodell-Antworten (hive/mimic.go)
function mimicStatusBox() {
  const box = h("div", { class: "muted", "data-nodirty": "" }, _("Lade …"));
  const load = () => api("mimic/status").then((d) => mount(box,
    h("p", { class: "muted" }, _`Gespeichert: ${fmtNum(d.cached)} Antworten, zusammen ${fmtNum(d.cache_hits_total)}-mal wiederverwendet. `,
      _`Seit dem Start: ${fmtNum(d.asked)} Anfragen ans Modell, ${fmtNum(d.hits)} aus dem Speicher, ${fmtNum(d.limited)} wegen Grenze statisch, ${fmtNum(d.failed)} fehlgeschlagen. `,
      _`Schutz: ${fmtNum(d.blocked || 0)} Manipulationsversuche nicht ans Modell gegeben, ${fmtNum(d.rejected || 0)} verräterische Antworten verworfen.`,
      d.last_error ? h("span", { class: "warn-text" }, _(" Letzter Fehler: ") + d.last_error) : null),
    d.recent.length ? panels([{ label: _("Zuletzt erzeugt"), count: d.recent.length,
      body: h("ul", { class: "mono-list" }, d.recent.map((r) => h("li", null, `[${r.kind}] ${r.input}`, r.hits ? h("span", { class: "muted" }, _` · ${fmtNum(r.hits)}× wiederverwendet`) : null))) }]) : null,
    h("button", { class: "btn small", onclick: async () => {
      if (!(await frage(_("Alle gespeicherten Antworten löschen?"), _("Sinnvoll nach einem Wechsel des Geräteprofils."), { ja: _("Alle löschen"), nein: _("Behalten"), gefahr: true }))) return;
      await api("mimic/cache", { method: "DELETE" }); load();
    } }, _("Gespeicherte Antworten löschen")))).catch((e) => mount(box, e.message));
  load();
  return box;
}

// ---------- Weitergabe und Meldungen ----------

async function tabWeitergabe() {
  const ex = await extrasCtx();
  const x = ex.x, n = x.notify, st = ex.d.notify_status || {};
  const notify = section(_("Benachrichtigungen"), {
    intro: _("Meldung per E-Mail, aufs Handy oder an einen Webhook, wenn etwas Wichtiges passiert. Je Angreifer und Anlass höchstens eine Meldung in 10 Minuten."),
    saveLabel: _("Benachrichtigungen speichern"),
    save: () => ex.save(["notify"], ["ntfy_token", "telegram_token", "email_password"]),
  },
  row(_("Aktiv"), ex.check(n, "enabled", _("Benachrichtigungen senden"))),
  h("details", { class: "gruppe", open: !!n.email_to }, h("summary", null, _("E-Mail")),
    row(_("Empfänger"), ex.text(n, "email_to", { placeholder: "du@example.org", maxlength: 500 }), _("Eine oder mehrere Adressen, mit Komma getrennt. Leer: keine E-Mail.")),
    row(_("SMTP-Server"), ex.text(n, "email_host", { placeholder: "smtp.example.org:587", maxlength: 260 }), _("Der Postausgangsserver deines Mail-Anbieters.")),
    row(_("Verschlüsselung"), (() => {
      const wahl = h("select", { onchange: () => { n.email_tls = wahl.value; } },
        [["starttls", _("STARTTLS (meist Port 587)")], ["tls", _("TLS (meist Port 465)")], ["none", _("Keine (nur ohne Anmeldung)")]].map(([v, l]) => h("option", { value: v, selected: v === (n.email_tls || "starttls") }, l)));
      return wahl;
    })()),
    row(_("Benutzername"), ex.text(n, "email_user", { maxlength: 200 })),
    row(_("Passwort"), ex.secret("email_password"), _("Viele Anbieter verlangen hier ein eigenes App-Passwort.")),
    row(_("Absender"), ex.text(n, "email_from", { maxlength: 200 }), _("Leer: der erste Empfänger."))),
  row(_("ntfy-Adresse"), ex.text(n, "ntfy_url", { placeholder: "https://ntfy.sh/mein-geheimes-thema" }), _("Vollständige Adresse des Themas. Bei ntfy.sh ist der Themenname das einzige Geheimnis: lang und zufällig wählen.")),
  row(_("ntfy-Token"), ex.secret("ntfy_token"), _("Nur für geschützte Themen oder einen eigenen ntfy-Server.")),
  row(_("Telegram-Bot-Token"), ex.secret("telegram_token"), _("Vom BotFather.")),
  row(_("Telegram-Chat-ID"), ex.text(n, "telegram_chat", { maxlength: 64 })),
  row(_("Webhook-Adresse"), ex.text(n, "webhook_url", { placeholder: "https://…" }), _("Bekommt JSON mit title, text, kind, ip und time (z. B. für Home Assistant oder Discord).")),
  row(_("Anlässe"), h("div", { class: "checklist" },
    ex.check(n, "on_login", _("Erfolgreicher Login (Cowrie)")),
    ex.check(n, "on_download", _("Datei geladen")),
    ex.check(n, "on_severe", _("Schweres Angriffsmuster (Nachladen, Miner, Übernahme)")),
    ex.check(n, "on_command", _("Erster Befehl einer Sitzung")),
    ex.check(n, "on_warning", _("Kritische Systemwarnung (Sensor still, Netzsperre fehlt)")),
    ex.check(n, "on_spike", _("Ungewöhnlich viele Angriffe auf einen Dienst (Spitze)")),
    ex.check(n, "weekly_report", _("Wochenbericht (montags ab 8 Uhr)")))),
  row(_("Höchstens pro Stunde"), ex.num(n, "max_per_hour", 1, 500, 1), _("Darüber wird nur gezählt.")),
  panels([{ label: _("Vorschau des Wochenberichts (letzte 7 Tage)"), body: weeklyBox }]),
  h("p", { class: "muted" }, _`Bisher gesendet: ${fmtNum(st.sent)}, unterdrückt: ${fmtNum(st.suppressed)}.`,
    st.last_error ? h("span", { class: "warn-text" }, _(" Letzter Fehler: ") + st.last_error) : null));
  const testBtn = h("button", { class: "btn small", onclick: async () => {
    if (notify.isDirty()) { notify.say(_("Erst speichern, dann testen: Die Testnachricht nutzt die gespeicherten Einstellungen."), "err"); return; }
    try { await api("extras/test-notify", { method: "POST" }); notify.say(_("Testnachricht gesendet."), "ok"); }
    catch (e) { notify.say(_("Senden fehlgeschlagen: ") + e.message, "err"); }
  } }, _("Testnachricht senden"));
  notify.el.querySelector(".card-foot").prepend(testBtn);

  const ar = x.abuse_report;
  const abuse = section(_("AbuseIPDB"), {
    intro: _("Mit einem kostenlosen Schlüssel von abuseipdb.com lässt sich auf der Seite eines Angreifers nachsehen, wie oft seine IP weltweit gemeldet wurde, und Angreifer lassen sich automatisch melden."),
    saveLabel: _("AbuseIPDB speichern"),
    save: () => ex.save(["abuse_report"], ["abuseipdb_key"]),
  },
  row(_("API-Schlüssel"), ex.secret("abuseipdb_key")),
  h("h3", null, _("Angreifer automatisch melden")),
  h("p", { class: "sub" }, _("Meldet echte Angriffsversuche (Login-Versuche, Exploits, Befehle, Downloads), damit andere sie blockieren können. "),
    _("Nie gemeldet werden eigene und private Adressen, Angriffe nur über UDP (Absender fälschbar) und reines Abtasten. "),
    _("Der Kommentar enthält keine Passwörter, keine IP-Adressen und keine Hostnamen des Honeypots.")),
  row(_("Aktiv"), ex.check(ar, "enabled", _("Automatisch melden"))),
  row(_("Probemodus"), ex.check(ar, "dry_run", _("Nur protokollieren, was gemeldet würde (nichts senden)")), _("Zum Ausprobieren: erst eine Weile im Probemodus laufen lassen und das Protokoll unten ansehen.")),
  row(_("Höchstens pro Tag"), ex.num(ar, "daily_limit", 1, 1000, 1), _("Das kostenlose Kontingent von AbuseIPDB liegt bei 1.000 Meldungen am Tag.")),
  row(_("Abstand je IP (Stunden)"), ex.num(ar, "interval_hours", 1, 720, 1), _("AbuseIPDB nimmt dieselbe IP höchstens alle 15 Minuten an.")),
  row(_("Ausnahmen"), h("div", { class: "checklist" },
    ex.check(ar, "skip_scanners", _("Forschungsscanner (Shodan, Censys, Shadowserver …) nicht melden")),
    ex.check(ar, "include_web_probe", _("Auch die Suche nach .env, .git und Anmeldeseiten als Web-Angriff melden")))),
  await abuseLogBox());

  const delay = section(_("Zeitpunkt der Meldungen"), {
    intro: _("Gilt für AbuseIPDB, URLhaus, MalwareBazaar und DShield: Gemeldet wird erst, wenn ein Angriff so lange ruhig ist. So erfährt der Angreifer nicht mitten im Angriff, dass er gemeldet wird, und die Meldung umfasst den ganzen Angriff."),
    saveLabel: _("Verzögerung speichern"),
    save: () => ex.save(["report_delay_min"]),
  },
  row(_("Verzögerung (Minuten)"), ex.num(x, "report_delay_min", 0, 1440, 5),
    _("Standard 15. AbuseIPDB: die IP war so lange still. URLhaus: die Nachlade-Adresse wurde so lange nicht benutzt. MalwareBazaar: Die Datei wird sofort geholt (Adressen gehen schnell offline), aber erst danach gemeldet. DShield: nur Ereignisse, die mindestens so alt sind. 0 = sofort. Was wartet, steht bei jedem Dienst im Reiter „Wartet“.")));

  const hint = h("div", { class: "msg" }, _("Alles, was gemeldet wurde oder würde, mit Dateien, Quarantäne, KI-Antworten und dem genauen Wortlaut jeder Meldung, steht übersichtlich im Tab "),
    h("a", { href: "#/funde" }, _("Funde")), ".");
  return [hint, notify.el, delay.el, abuse.el, ...(await shareCards(ex)), feedCard().el];
}

// ---------- Weitergabe an die Community (hive/share.go, samplecollect.go, dshield.go) ----------
// Je Dienst ein Bereich mit eigenem Speichern; Protokolle aus /api/share/status.

const SHARE_ST = { ok: [_("gesendet"), "ok"], dry: [_("Probelauf"), ""], error: [_("Fehler"), "err"], known: [_("bekannt"), "ok"], skipped: [_("übersprungen"), ""] };

// shareLog: Stand eines Dienstes (Zähler, Pause, letzter Fehler) und Reiter für Protokoll,
// Warteliste (Verzögerung, hive/delay.go) und weitere (extra, vorn).
function shareLog(ch, subjectLabel, okText, extra = []) {
  if (!ch) return h("div", { class: "empty" }, _("Noch nichts."));
  const errs = ch.log.filter((e) => e.status === "error").length;
  return h("div", null,
    h("p", { class: "muted" }, _`Letzte 24 Stunden: ${fmtNum(ch.ok_24h)} ${okText}`,
      ch.last_run ? _` · zuletzt geprüft ${new Date(ch.last_run).toLocaleTimeString(LOCALE)}` : ""),
    ch.pause_until ? h("div", { class: "msg warn" }, _("Pausiert bis ") + lokal(ch.pause_until) + ".") : null,
    ch.last_error ? h("div", { class: "msg err" }, _("Letzter Fehler: ") + ch.last_error) : null,
    panels([...extra,
      { label: _("Protokoll"), count: ch.log.length, tone: errs ? "err" : "", body: () => shareLogTable(ch, subjectLabel) },
      ch.waiting ? { label: _("Wartet"), count: ch.waiting.length, tone: ch.waiting.length ? "warn" : "", body: () => waitTable(ch.waiting, subjectLabel) } : null]));
}

const IP_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)$/i;

// Einträge, die auf die Verzögerung warten (hive/delay.go).
function waitTable(list, subjectLabel) {
  if (!list || !list.length) return h("div", { class: "empty" }, _("Nichts wartet. Neue Funde werden nach der eingestellten Verzögerung gemeldet."));
  return h("div", { class: "tablewrap" }, h("table", null,
    h("thead", null, h("tr", null, [subjectLabel, _("Gemeldet ab"), _("Hinweis")].map((t) => h("th", null, t)))),
    h("tbody", null, list.map((w) => h("tr", null,
      h("td", { class: "mono", style: { wordBreak: "break-all" } }, IP_RE.test(w.subject) ? h("a", { href: "#/attacker/" + encodeURIComponent(w.subject) }, w.subject) : w.subject),
      h("td", { class: "num" }, lokal(w.until)),
      h("td", null, w.detail || ""))))));
}

function shareLogTable(ch, subjectLabel) {
  return h("div", null,
    ch.log.length ? h("div", { class: "tablewrap" }, h("table", null,
      h("thead", null, h("tr", null, [_("Zeit"), subjectLabel, _("Status"), _("Hinweis")].map((t) => h("th", null, t)))),
      h("tbody", null, ch.log.slice(0, 50).map((e) => {
        const [label, cls] = SHARE_ST[e.status] || [e.status, ""];
        return h("tr", null,
          h("td", { class: "num" }, lokal(e.time)),
          h("td", { class: "mono", style: { wordBreak: "break-all" } }, e.subject),
          h("td", null, h("span", { class: "badge " + cls }, label)),
          h("td", null, e.error || e.detail || ""));
      })))) : h("div", { class: "empty" }, _("Noch keine Einträge.")));
}

// Nachlade-Adressen, die der Hive bewusst nicht geholt hat (hive/share.go, sampleSkip).
function skippedTable(list) {
  const intro = h("p", { class: "muted" }, _("Jede Runde (alle 5 Minuten) sucht in Befehlen und Downloads seit der letzten vollständigen Runde, beim ersten Mal in den letzten 24 Stunden. "),
    _("Geholt wird nur aus ausgeführten Befehlen und Downloads; Adressen in Web-Anfragen oder Rohdaten (z. B. Forschungsscanner) zählen in der Übersicht als Nachladeversuch, werden aber nie geholt."));
  if (!list || !list.length) return h("div", null, intro, h("div", { class: "empty" }, _("Seit dem letzten Start nichts übersprungen.")));
  return h("div", null, intro, h("div", { class: "tablewrap" }, h("table", null,
    h("thead", null, h("tr", null, [_("Zeit"), _("Adresse"), _("Grund")].map((t) => h("th", null, t)))),
    h("tbody", null, list.map((s) => h("tr", null,
      h("td", { class: "num" }, lokal(s.time)),
      h("td", { class: "mono", style: { wordBreak: "break-all" } }, s.url),
      h("td", null, s.reason)))))));
}

function quarantineTable(q) {
  if (!q || !q.files.length) return h("div", { class: "empty" }, _("Die Quarantäne ist leer."));
  return h("div", null,
    h("p", { class: "muted" }, _`${plural(q.files.length, "Datei", "Dateien")}, ${fmtBytes(q.bytes)} von höchstens ${fmtBytes(q.max_bytes)}. `,
      _("Angezeigt werden nur Hash und Merkmale; die Dateien selbst gibt die Web-UI nie heraus.")),
    h("div", { class: "tablewrap" }, h("table", null,
      h("thead", null, h("tr", null, [_("Geholt"), "SHA-256", _("Typ"), _("Größe"), _("Server"), _("MalwareBazaar")].map((t) => h("th", null, t)))),
      h("tbody", null, q.files.map((f) => h("tr", null,
        h("td", { class: "num" }, lokal(f.time)),
        h("td", { class: "mono", style: { wordBreak: "break-all" } }, f.sha256),
        h("td", null, [f.type, f.arch].filter(Boolean).join(", ") || "–"),
        h("td", { class: "num" }, fmtBytes(f.size)),
        h("td", { class: "mono" }, f.host || "–"),
        h("td", null, ({ ok: _("hochgeladen"), known: _("bekannt"), dry: _("Probelauf"), skipped: _("nicht hochgeladen") })[f.bazaar] || "–")))))));
}

async function shareCards(ex) {
  const x = ex.x;
  let st = null;
  try { st = await api("share/status"); } catch (e) { /* Protokolle fehlen dann nur */ }
  const noKey = () => st && !st.abusech_key ? h("div", { class: "msg warn" }, _("Kein abuse.ch-Schlüssel hinterlegt. Eintragen unter „Auswertung und KI“ → „Nachschlagen bei Dritten“; derselbe Schlüssel dient für URLhaus und MalwareBazaar.")) : null;

  const uh = x.urlhaus_report;
  const urlhaus = section(_("URLhaus: Nachlade-Adressen melden"), {
    intro: _("Meldet Adressen, von denen Angreifer Schadsoftware nachladen wollten, an URLhaus (abuse.ch). Von dort gelangen sie in Blocklisten von Providern, Browsern und Virenscannern."),
    saveLabel: _("URLhaus speichern"),
    save: () => ex.save(["urlhaus_report"]),
  },
  noKey(),
  h("p", { class: "sub" }, _("Gemeldet werden nur Adressen aus ausgeführten Befehlen (wget, curl, tftp …) und aus Downloads, jede nur einmal. "),
    _("Nie gemeldet werden private und eigene Adressen, Rückruf-Adressen von Scannern (interactsh, Burp …), Funde von Forschungsscannern und eigene Tests. "),
    _("URLhaus nimmt nur Adressen an, die gerade Schadsoftware ausliefern; wer wiederholt Falsches meldet, kann gesperrt werden.")),
  row(_("Aktiv"), ex.check(uh, "enabled", _("Nachlade-Adressen automatisch melden"))),
  row(_("Probemodus"), ex.check(uh, "dry_run", _("Nur protokollieren, was gemeldet würde (nichts senden)"))),
  row(_("Nur bestätigte"), ex.check(uh, "verified_only", _("Nur Adressen melden, deren Datei der Hive selbst geholt und als Schadsoftware erkannt hat (Programm oder eindeutiges Schadskript)")),
    _("Empfohlen. Setzt „Dateien sammeln“ voraus; ftp- und tftp-Adressen werden dann nie gemeldet.")),
  row(_("Höchstens pro Tag"), ex.num(uh, "daily_limit", 1, 150, 1)),
  shareLog(st && st.urlhaus, _("Adresse"), _("gemeldet")));

  const sc = x.samples;
  const samples = section(_("Dateien sammeln (Quarantäne)"), {
    intro: _("Holt die Datei einer Nachlade-Adresse selbst, legt sie in eine Quarantäne und wertet sie aus wie die Downloads von Cowrie. Nur so lassen sich Adressen bestätigen und Proben an MalwareBazaar geben."),
    saveLabel: _("Sammeln speichern"),
    save: () => ex.save(["samples"]),
  },
  h("div", { class: "msg warn" }, _("Der Hive verbindet sich dafür selbst mit dem Server des Angreifers und verrät ihm dabei seine öffentliche IP-Adresse. "),
    _("Die kennt der Angreifer ohnehin, denn er greift sie ja an. Honeypot und Cowrie bleiben weiter ohne Internet.")),
  h("p", { class: "sub" }, _("Schutz: nur http und https; vor jeder Verbindung (auch nach Weiterleitungen und neuer Namensauflösung) wird geprüft, dass das Ziel "),
    _("weder im Heimnetz noch sonst privat, lokal oder die eigene Adresse ist. Größe und Zeit sind begrenzt, HTML-Seiten werden verworfen. "),
    _("Dateien heißen nur nach ihrem SHA-256, sind nicht ausführbar und werden nie entpackt, ausgeführt oder über die Web-UI ausgeliefert.")),
  st && !st.own_ip_known ? h("div", { class: "msg" }, _("Die eigene öffentliche Adresse ist noch unbekannt. Unter Zugang und Sicherheit → „Eigene öffentliche Adresse“ die automatische Ermittlung einschalten oder „Jetzt ermitteln“ klicken; dann holt und meldet der Hive sie nie.")) : null,
  row(_("Aktiv"), ex.check(sc, "enabled", _("Dateien von Nachlade-Adressen holen"))),
  row(_("Downloads pro Tag"), ex.num(sc, "daily_limit", 1, 100, 1), _("Jeder Versuch zählt, auch ein gescheiterter.")),
  row(_("Je Server und Tag"), ex.num(sc, "per_host_daily", 1, 20, 1)),
  row(_("Größe je Datei (MB)"), ex.num(sc, "max_mb", 1, 32, 1)),
  row(_("Aufbewahrung (Tage)"), ex.num(sc, "keep_days", 1, 365, 1)),
  row(_("Platz insgesamt (MB)"), ex.num(sc, "max_total_mb", 10, 10000, 10), _("Darüber werden die ältesten Dateien gelöscht.")),
  row(_("User-Agent"), ex.text(sc, "user_agent", { maxlength: 120 }), _("Wie ein gewöhnliches Werkzeug, z. B. Wget/1.21.4 oder curl/8.5.0. Keine Angaben, die auf dich hinweisen.")),
  shareLog(st && st.sample ? { ...st.sample, waiting: null } : null, _("Adresse"), _("geholt"), [
    { label: _("Quarantäne"), count: st && st.quarantine ? st.quarantine.files.length : 0, body: () => quarantineTable(st && st.quarantine) },
    { label: _("Nicht geholt"), count: st && st.sample && st.sample.skipped ? st.sample.skipped.length : 0, body: () => skippedTable(st && st.sample && st.sample.skipped) }]));

  const bz = x.bazaar;
  const bazaar = section(_("MalwareBazaar: Proben teilen"), {
    intro: _("Schlägt den Hash gesammelter Dateien bei MalwareBazaar (abuse.ch) nach und lädt unbekannte Schadprogramme hoch, damit Virenscanner sie erkennen."),
    saveLabel: _("MalwareBazaar speichern"),
    save: () => ex.save(["bazaar"]),
  },
  noKey(),
  h("p", { class: "sub" }, _("Hochgeladen werden nur frisch geholte Programme (ELF, Windows) und Skripte mit eindeutig schädlichen Mustern, nie Text, HTML oder Archive. "),
    _("Tags: honeypot, Dateityp und Architektur. Die Probe stammt vom Angreifer und enthält nichts über dich.")),
  row(_("Nachschlagen"), ex.check(bz, "lookup", _("Hash gesammelter Dateien nachschlagen"))),
  row(_("Hochladen"), ex.check(bz, "upload", _("Unbekannte Schadprogramme hochladen"))),
  row(_("Probemodus"), ex.check(bz, "dry_run", _("Nur protokollieren, was hochgeladen würde"))),
  shareLog(st && st.bazaar, "SHA-256", _("erledigt")));

  const ds = x.dshield;
  const dshield = section(_("DShield (SANS Internet Storm Center)"), {
    intro: _("Sendet stündlich Verbindungsversuche, Web-Anfragen und SSH-/Telnet-Anmeldungen an DShield. Daraus entstehen die weltweiten Angriffsstatistiken und Blocklisten des ISC."),
    saveLabel: _("DShield speichern"),
    save: () => ex.save(["dshield"], ["dshield_key"]),
  },
  h("p", { class: "sub" }, _("Konto unter isc.sans.edu anlegen. Den API-Schlüssel findest du dort unter „My Account“ → „API Key“. "),
    _("Trag E-Mail-Adresse und Schlüssel ein und klick „Zugang prüfen“: Der Hive fragt bei isc.sans.edu nach und trägt die Benutzer-ID (eine Zahl) selbst ein. "),
    _("Die eigene Adresse wird nie gesendet (Ziel immer 0.0.0.0), ebenso keine Absender aus dem eigenen Netz. In Pfaden werden eigene IP und Hostnamen ersetzt.")),
  row(_("Aktiv"), ex.check(ds, "enabled", _("Daten an DShield senden"))),
  row(_("Probemodus"), ex.check(ds, "dry_run", _("Nur protokollieren, wie viel gesendet würde"))),
  row(_("E-Mail-Adresse"), ex.text(ds, "email", { type: "email", autocomplete: "off", placeholder: _("Anmeldung bei isc.sans.edu") }), _("Nur für die Prüfung; DShield-Daten tragen sie nicht.")),
  row(_("API-Schlüssel"), ex.secret("dshield_key"), _("Unter isc.sans.edu → My Account → API Key (Buchstaben und Ziffern, oft mit = am Ende). Nicht das Passwort.")),
  row(_("Benutzer-ID"), (() => {
    const idInput = ex.num(ds, "user_id", 0, 999999999999, 1); // ISC-IDs haben heute 10 Stellen
    const out = h("span", { class: "save-status", role: "status" });
    const btn = isAdmin() ? h("button", { class: "btn", type: "button", onclick: async () => {
      btn.disabled = true;
      out.className = "save-status";
      out.textContent = _("Frage isc.sans.edu …");
      try {
        const r = await api("share/dshield/check", { method: "POST", body: { email: ds.email || "", api_key: ex.inputs.dshield_key.value.trim() } });
        ds.user_id = r.user_id;
        idInput.value = r.user_id;
        Object.assign(ex.saved.dshield, { user_id: r.user_id, email: ds.email });
        if (ex.inputs.dshield_key.value.trim()) { ex.d.secrets.dshield_key = true; ex.inputs.dshield_key.value = ""; ex.inputs.dshield_key.placeholder = SECRET_HINT; }
        out.className = "save-status ok";
        out.textContent = _`Zugang stimmt. Benutzer-ID ${r.user_id} ist eingetragen und gespeichert.`;
      } catch (e) {
        out.className = "save-status err";
        out.textContent = e.message;
      } finally { btn.disabled = false; }
    } }, _("Zugang prüfen")) : null;
    return h("div", null, idInput, " ", btn, " ", out);
  })(), _("Die Zahl unter My Account (z. B. 123456), nicht der Anmeldename. „Zugang prüfen“ ermittelt sie aus E-Mail-Adresse und Schlüssel.")),
  row(_("Was senden"), h("div", { class: "checklist" },
    ex.check(ds, "firewall", _("Verbindungsversuche (wie ein Firewall-Protokoll)")),
    ex.check(ds, "web", _("Web-Anfragen (ohne Host-Kopfzeile)")),
    ex.check(ds, "logins", _("SSH- und Telnet-Anmeldeversuche mit Benutzername und Passwort")))),
  shareLog(st && st.dshield, _("Umfang"), _("Sendungen")));

  return [urlhaus.el, samples.el, bazaar.el, dshield.el];
}

const ABUSE_CAT = { 5: "FTP-Brute-Force", 11: "E-Mail-Spam", 14: _("Port-Scan"), 15: _("Hacking"), 16: "SQL-Injection", 18: _("Brute-Force"), 20: _("Befallener Rechner"), 21: _("Web-App-Angriff"), 22: "SSH", 23: _("IoT") };
async function abuseLogBox() {
  let d;
  try { d = await api("abuse/log"); } catch (e) { return h("div", { class: "msg err" }, e.message); }
  const st = { ok: _("gemeldet"), dry: _("würde melden"), error: _("Fehler") };
  return h("div", null,
    h("p", { class: "muted" }, _`Letzte 24 Stunden gemeldet: ${fmtNum(d.sent_24h)}`,
      d.remaining >= 0 ? _` · Kontingent bei AbuseIPDB: noch ${fmtNum(d.remaining)} von ${fmtNum(d.limit)}` : "",
      d.last_run ? _` · zuletzt geprüft ${new Date(d.last_run).toLocaleTimeString(LOCALE)}` : ""),
    d.pause_until ? h("div", { class: "msg warn" }, _("Pausiert bis ") + lokal(d.pause_until) + _(" (Kontingent erschöpft).")) : null,
    d.last_error ? h("div", { class: "msg err" }, _("Letzter Fehler: ") + d.last_error) : null,
    panels([
      { label: _("Protokoll"), count: d.log.length, tone: d.log.some((e) => e.status === "error") ? "err" : "", body: () => d.log.length ? h("div", { class: "tablewrap" }, h("table", null,
        h("thead", null, h("tr", null, [_("Zeit"), "IP", _("Status"), _("Kategorien"), _("Kommentar")].map((t) => h("th", null, t)))),
        h("tbody", null, d.log.slice(0, 50).map((e) => h("tr", null,
          h("td", { class: "num" }, lokal(e.time)),
          h("td", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(e.ip) }, e.ip)),
          h("td", null, h("span", { class: "badge " + (e.status === "ok" ? "ok" : e.status === "error" ? "err" : ""), title: e.error || "" }, st[e.status] || e.status)),
          h("td", null, (e.categories || []).map((c) => ABUSE_CAT[c] || c).join(", ")),
          h("td", { class: "mono" }, e.comment)))))) : h("div", { class: "empty" }, _("Noch keine Meldungen.")) },
      { label: _("Wartet"), count: (d.waiting || []).length, tone: (d.waiting || []).length ? "warn" : "", body: () => waitTable(d.waiting, "IP") }]));
}

function weeklyBox() {
  const pre = h("pre", { class: "mono", style: { whiteSpace: "pre-wrap" } }, _("Lade …"));
  api("weekly").then((d) => { pre.textContent = d.text; }).catch((e) => { pre.textContent = e.message; });
  return pre;
}

// Blockliste zum Abonnieren (hive/feed.go). Einstellungen werden mit „Blockliste speichern“
// übernommen; „Neues Token“ gilt sofort (mit Rückfrage).
const FEED_STUFEN = [_("Abtasten (alle)"), _("Versuche"), _("Login angenommen"), _("Befehle ausgeführt"), _("Datei nachgeladen")];
function feedCard() {
  const body = h("div", { class: "muted" }, _("Lade …"));
  let saved = null, c = null, info = null;
  const sec = section(_("Blockliste zum Abonnieren"), {
    intro: _("Eingeschaltet erzeugt der Hive eine Adresse mit Token, die eine Firewall im Heimnetz regelmäßig abrufen kann, um Angreifer auch vom echten Netz fernzuhalten."),
    saveLabel: _("Blockliste speichern"),
    save: async () => { load(await api("feed", { method: "PUT", body: c })); },
  }, body);
  const load = (d) => { info = d; saved = d.config; c = structuredClone(saved); render(); };
  const render = () => {
    const d = info;
    const url = location.origin + d.path;
    const sel = (key, opts) => h("select", { onchange: (e) => { c[key] = key === "min_stufe" ? Number(e.target.value) : e.target.value; } },
      opts.map(([v, l]) => h("option", { value: v, selected: String(c[key]) === String(v) }, l)));
    mount(body,
      h("label", { class: "inline" }, h("input", { type: "checkbox", checked: c.enabled, onchange: (e) => { c.enabled = e.target.checked; render(); } }), _("Blockliste unter einer eigenen Adresse anbieten")),
      c.enabled ? [
        saved.enabled ? [
          h("div", { class: "form-row" }, h("label", null, _("Adresse")),
            h("input", { value: url, readonly: true, class: "mono wide", "data-nodirty": "", onfocus: (e) => e.target.select() }),
            h("div", { class: "help" }, _("In der Firewall als URL-Liste eintragen (OPNsense/pfSense: Alias vom Typ „URL Table (IPs)“). Die Adresse enthält ein Token; wer sie kennt, sieht die Liste. Nur im Heimnetz erreichbar wie die Web-UI."))),
          h("div", { class: "btnrow" },
            h("button", { class: "btn small", onclick: () => navigator.clipboard?.writeText(url) }, _("Adresse kopieren")),
            h("button", { class: "btn small", onclick: async () => {
              if (!(await frage(_("Neues Token erzeugen?"), _("Die alte Adresse funktioniert sofort nicht mehr."), { ja: _("Neues Token erzeugen"), nein: _("Abbrechen"), gefahr: true }))) return;
              try { const keep = c; load(await api("feed", { method: "PUT", body: { ...saved, rotate: true } })); c = { ...keep, token: c.token }; render(); sec.say(_("Neues Token gilt ab sofort."), "ok"); }
              catch (e) { sec.say(e.message, "err"); }
            } }, _("Neues Token (sofort)"))),
        ] : h("p", { class: "help" }, _("Die Adresse erscheint nach dem Speichern.")),
        h("div", { class: "form-row" }, h("label", null, _("Zeitraum")), sel("range", [["24h", _("24 Stunden")], ["7d", _("7 Tage")], ["30d", _("30 Tage")]])),
        h("div", { class: "form-row" }, h("label", null, _("Ab Stufe")), sel("min_stufe", FEED_STUFEN.map((l, i) => [i, l])),
          h("div", { class: "help" }, _("„Versuche“ lässt reines Abtasten weg (das sind oft Forschungsscanner)."))),
        h("label", { class: "inline" }, h("input", { type: "checkbox", checked: c.skip_scanners, onchange: (e) => { c.skip_scanners = e.target.checked; } }), _("Forschungsscanner und geprüfte Suchmaschinen-Bots auslassen")),
        h("h3", null, _("Schutz vor gefälschten Einträgen")),
        h("p", { class: "sub" }, _("Wird ein Honeypot übernommen, könnte er Ereignisse mit fremden Adressen fälschen und so Dienste sperren lassen, die du brauchst. "),
          _("Deshalb kommen öffentliche DNS-Resolver nie in die Liste, Sensoren mit eigenem Token nur, wenn du ihnen vertraust (Zugang und Sicherheit → Weitere Sensoren), und je Stunde nur begrenzt viele neue Adressen.")),
        h("div", { class: "form-row" }, h("label", null, _("Nie sperren")),
          h("textarea", { rows: 4, class: "mono wide", placeholder: _("z. B. die feste IP deines VPN-Anbieters\n203.0.113.0/24"),
            onchange: (e) => { c.never_block = e.target.value.split("\n").map((v) => v.trim()).filter(Boolean); } }, (c.never_block || []).join("\n")),
          h("div", { class: "help" }, _("Eine Adresse oder ein Netz (CIDR) je Zeile. Gilt auch für die automatische Meldung an AbuseIPDB."))),
        h("div", { class: "form-row" }, h("label", null, _("Neue Adressen je Stunde")),
          h("input", { type: "number", min: 1, max: 100000, value: c.max_new_per_hour, style: { width: "120px" }, onchange: (e) => { c.max_new_per_hour = Number(e.target.value); } }),
          h("div", { class: "help" }, _("Darüber hält der Hive neue Adressen zurück und warnt (Systemwarnung)."))),
        d.held ? h("div", { class: "msg warn" }, _`Zuletzt ${fmtNum(d.held)} neue Adressen zurückgehalten. Kommen ungewöhnlich viele Angreifer auf einmal, prüfe die Sensoren.`) : null,
        d.untrusted ? h("p", { class: "muted" }, _`${fmtNum(d.untrusted)} Sensor(en) mit eigenem Token speisen die Liste nicht, bis du ihnen vertraust.`) : null,
        saved.enabled ? h("p", { class: "muted" }, d.count != null ? _`Derzeit ${fmtNum(d.count)} Adressen` + (d.sample?.length ? ", z. B. " + d.sample.join(", ") : "") + _(". Nie enthalten: eigene Netze, private Adressen und Angreifer, die nur über UDP kamen (Absender fälschbar).") : _("Anzahl wird berechnet …")) : null,
      ] : null);
  };
  api("feed").then(load).catch((e) => mount(body, h("div", { class: "msg err" }, e.message)));
  return sec;
}

// ---------- Zugang und Sicherheit ----------

async function tabZugang() {
  const out = [passwordCard(), totpKarte(), await ssoLinkCard()];
  if (!isAdmin()) return out;
  const [s, ex] = await Promise.all([api("settings"), extrasCtx()]);
  out.push(await usersCard(), await oidcCard(), sensorTokensCard(), ownNetsCard(ex).el, ownIPCard(ex).el, accessCard(s).el);
  return out;
}

// ---------- Einmalanmeldung (OIDC, hive/oidc.go) ----------

// Eigenes Konto mit dem Anmeldedienst verknüpfen oder die Verknüpfung lösen (auch für die Leserolle).
async function ssoLinkCard() {
  const info = await api("oidc/info").catch(() => null);
  const linked = !!state.user.oidc_linked;
  const msg = state.oidcMsg || "";
  state.oidcMsg = "";
  if (!linked && !(info && info.enabled) && !msg) return null;
  const status = h("div", { class: "msg " + (state.oidcOk ? "ok" : "err"), hidden: !msg }, msg);
  const noPw = state.user.has_password === false;
  const unlink = h("button", {
    class: "btn", type: "button", disabled: noPw,
    title: noPw ? _("Dieses Konto hat kein Passwort. Ohne Verknüpfung könnte sich niemand mehr damit anmelden.") : null,
    onclick: async () => {
      if (!(await frage(_("Verknüpfung mit dem Anmeldedienst lösen?"), _("Danach meldest du dich nur noch mit Passwort an."), { ja: _("Verknüpfung lösen"), nein: _("Behalten"), gefahr: true }))) return;
      unlink.disabled = true;
      try {
        await api("oidc/link", { method: "DELETE" });
        state.user.oidc_linked = false;
        route();
      } catch (e) { status.className = "msg err"; status.textContent = e.message; status.hidden = false; unlink.disabled = false; }
    },
  }, _("Verknüpfung lösen"));
  // Verknüpfen nur mit dem aktuellen Passwort: Eine kurz geliehene oder gestohlene Sitzung soll keine
  // dauerhafte Hintertür anlegen können. Der Hive prüft es und nennt die Adresse des Anbieters; dorthin
  // navigiert der Browser selbst (kein Formular: form-action der CSP erlaubt keine fremde Adresse).
  const linkPw = h("input", { type: "password", autocomplete: "current-password", maxlength: 72, required: true });
  const linkBtn = h("button", { class: "btn primary", type: "submit" }, _("Mit SSO verknüpfen"));
  const linkCode = state.user.totp ? codeFeld() : null;
  const link = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      linkBtn.disabled = true;
      try {
        const r = await api("oidc/link", { method: "POST", body: { password: linkPw.value, code: linkCode?.value || "" }, noAuthRedirect: true }); // 401 heißt hier meist „Passwort falsch“
        linkPw.value = "";
        if (!r || typeof r.url !== "string" || !/^https?:\/\//.test(r.url)) throw new Error(_("Der Hive hat keine Adresse des Anbieters geliefert."));
        location.href = r.url;
      } catch (ex) { status.className = "msg err"; status.textContent = ex.message; status.hidden = false; linkBtn.disabled = false; }
    },
  }, row(_("Dein Passwort"), linkPw, _("Zur Bestätigung. Danach geht es kurz zum Anbieter und zurück.")), linkCode ? row(_("Code"), linkCode) : null, h("div", { class: "card-foot" }, linkBtn));
  const box = card(_("Einmalanmeldung (SSO)"),
    h("p", { class: "sub" }, linked
      ? (noPw ? _("Dein Konto meldet sich nur über den Anmeldedienst an. Ein Passwort gibt es dafür nicht.")
        : _("Dein Konto ist mit dem Anmeldedienst verknüpft. Du kannst dich damit oder mit deinem Passwort anmelden."))
      : _("Verknüpfe dein Konto mit dem Anmeldedienst, dann kannst du dich ohne Passwort anmelden. Du wirst dafür kurz zum Anbieter weitergeleitet.")),
    status,
    linked ? h("div", { class: "card-foot" }, unlink) : (info && info.enabled && !noPw ? link : null));
  box.classList.add("setting");
  return box;
}

// Einrichtung der Einmalanmeldung (nur Admin). Das Client-Secret kommt nie zurück, nur ob es gesetzt ist.
async function oidcCard() {
  let c;
  try { c = await api("oidc/config"); } catch (e) { return h("div", { class: "msg err" }, _("Einmalanmeldung nicht abrufbar: ") + e.message); }
  const callback = location.origin + location.pathname.replace(/[^/]*$/, "") + "api/oidc/callback";
  const enabled = h("input", { type: "checkbox", checked: !!c.enabled });
  const issuer = h("input", { class: "wide", value: c.issuer || "", placeholder: "https://…", autocomplete: "off", spellcheck: false });
  const clientId = h("input", { class: "wide", value: c.client_id || "", autocomplete: "off", spellcheck: false });
  const secret = h("input", { class: "wide", type: "password", autocomplete: "new-password", placeholder: c.secret_set ? _("gespeichert") : "" });
  const clearSecret = h("input", { type: "checkbox" });
  const redirect = h("input", { class: "wide", value: c.redirect_url || callback, autocomplete: "off", spellcheck: false });
  const scopes = h("input", { class: "wide", value: c.scopes || "openid profile email", autocomplete: "off", spellcheck: false });
  const label = h("input", { class: "wide", value: c.label || "", maxlength: 40, placeholder: _("Mit SSO anmelden") });
  const userClaim = h("input", { value: c.username_claim || "preferred_username", autocomplete: "off", spellcheck: false, "aria-label": _("Claim für den Benutzernamen") });
  const autoCreate = h("input", { type: "checkbox", checked: !!c.auto_create });
  const defRole = h("select", { "aria-label": _("Rolle neuer Konten") },
    h("option", { value: "viewer", selected: c.default_role !== "admin" }, _("Nur ansehen")), h("option", { value: "admin", selected: c.default_role === "admin" }, _("Admin")));
  const groupsClaim = h("input", { value: c.groups_claim || "groups", autocomplete: "off", spellcheck: false, "aria-label": _("Claim für die Gruppen") });
  const adminGroup = h("input", { value: c.admin_group || "", autocomplete: "off", spellcheck: false, "aria-label": _("Gruppe für Admins") });
  const status = h("span", { class: "save-status", role: "status" });
  const say = (text, ok) => { status.className = "save-status " + (ok ? "ok" : "err"); status.textContent = text; };
  // Auto-Anlegen als Admin ohne Admin-Gruppe macht jeden Nutzer des Anbieters zum Admin
  const gefahr = h("div", { class: "msg err", hidden: true }, _("Achtung: So wird jedes Konto beim Anbieter, das sich anmeldet, Admin in Hivornet. Wähle „Nur ansehen“ oder trage eine Gruppe für Admins ein, besonders wenn sich beim Anbieter jeder selbst registrieren kann."));
  const pruefeGefahr = () => { gefahr.hidden = !(autoCreate.checked && defRole.value === "admin" && !adminGroup.value.trim()); };
  for (const el of [autoCreate, defRole, adminGroup]) { el.addEventListener("change", pruefeGefahr); el.addEventListener("input", pruefeGefahr); }
  pruefeGefahr();
  const save = async (e) => {
    e.preventDefault();
    const body = {
      enabled: enabled.checked, issuer: issuer.value.trim(), client_id: clientId.value.trim(), redirect_url: redirect.value.trim(),
      scopes: scopes.value.trim(), label: label.value.trim(), username_claim: userClaim.value.trim(), auto_create: autoCreate.checked,
      default_role: defRole.value, groups_claim: groupsClaim.value.trim(), admin_group: adminGroup.value.trim(),
    };
    if (clearSecret.checked) body.clear_secret = true;
    else if (secret.value) body.client_secret = secret.value;
    try {
      c = await api("oidc/config", { method: "PUT", body });
      secret.value = ""; clearSecret.checked = false;
      secret.placeholder = c.secret_set ? _("gespeichert") : "";
      say(c.enabled ? _("Gespeichert. Auf der Anmeldeseite erscheint jetzt der Knopf.") : _("Gespeichert."), true);
    } catch (ex) { say(ex.message, false); }
  };
  const test = h("button", {
    class: "btn", type: "button",
    onclick: async () => {
      test.disabled = true; say(_("Prüfe …"), true);
      try {
        const r = await api("oidc/test", { method: "POST", body: { issuer: issuer.value.trim() } });
        say(_`Anbieter erreichbar: ${r.keys} Schlüssel, ${r.pkce_s256 ? _("PKCE S256") : _("ohne PKCE-Angabe")}, Anmeldung am Token-Endpunkt per ${r.auth_method}.`, true);
      } catch (ex) { say(ex.message, false); } finally { test.disabled = false; }
    },
  }, _("Verbindung prüfen"));
  const box = card(_("Einmalanmeldung einrichten (OIDC)"),
    h("p", { class: "sub" }, _("Anmeldung über einen eigenen Anmeldedienst wie Authentik, Keycloak oder Pocket ID. Lege dort eine Anwendung (vertraulicher Client) an und trage diese Weiterleitungsadresse ein: "),
      h("code", null, callback), _(". Konten werden nur über die feste Kennung des Anbieters zugeordnet, nie über den Namen.")),
    h("form", { onsubmit: save },
      h("label", { class: "inline" }, enabled, _("Einmalanmeldung einschalten")),
      row(_("Issuer"), issuer, _("Adresse des Anbieters, etwa https://auth.example.de/application/o/hivornet/. Nur https, außer für localhost.")),
      row(_("Client-ID"), clientId),
      row(_("Client-Secret"), secret, c.secret_set ? _("Leer lassen, um das gespeicherte zu behalten.") : _("Leer lassen bei einem öffentlichen Client.")),
      c.secret_set ? h("label", { class: "inline" }, clearSecret, _("Gespeichertes Secret löschen")) : null,
      row(_("Weiterleitungsadresse"), redirect, _("So beim Anbieter eintragen. Muss auf /api/oidc/callback enden.")),
      row(_("Scopes"), scopes, _("Muss openid enthalten. Für Gruppen oft zusätzlich groups.")),
      row(_("Text des Knopfs"), label),
      row(_("Claim für den Benutzernamen"), userClaim, _("Meist preferred_username. Erlaubt sind Kleinbuchstaben und _.")),
      h("label", { class: "inline" }, autoCreate, _("Unbekannte Konten beim ersten Anmelden anlegen")),
      row(_("Rolle neuer Konten"), defRole),
      row(_("Claim für Gruppen"), groupsClaim),
      row(_("Gruppe für Admins"), adminGroup, _("Optional. Automatisch angelegte Konten in dieser Gruppe werden Admin, die Rolle wird bei jeder Anmeldung angeglichen. Verknüpfte Konten behalten ihre Rolle.")),
      gefahr,
      h("p", { class: "help" }, _("Wird ein Konto beim Anbieter gesperrt, bleiben schon offene Sitzungen im Hive bis zu 7 Tage gültig. Dann das Konto hier löschen.")),
      h("div", { class: "card-foot" }, status, test, h("button", { class: "btn primary", type: "submit" }, _("Speichern")))));
  box.classList.add("setting");
  return box;
}

// ---------- Zweiter Faktor (hive/totp.go) ----------
const codeFeld = () => h("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: 20, spellcheck: false, class: "code-feld", placeholder: "123456" });
function qrBild(zeilen) {
  const n = zeilen.length;
  let d = "";
  zeilen.forEach((z, y) => { for (let x = 0; x < n; x++) if (z[x] === "1") d += `M${x} ${y}h1v1h-1z`; });
  return s("svg", { class: "qr", viewBox: `-4 -4 ${n + 8} ${n + 8}`, role: "img", "aria-label": _("QR-Code für die Authenticator-App"), "shape-rendering": "crispEdges" }, s("path", { d }));
}
function totpKarte() {
  if (state.user.has_password === false) return null; // darum kümmert sich der Anmeldedienst
  const koerper = h("div", { class: "card-body" });
  const status = h("div", { class: "msg err", role: "alert", hidden: true });
  const fehler = (text) => { status.textContent = text; status.hidden = !text; };
  const box = card(_("Zweiter Faktor"), koerper, status);
  box.classList.add("setting");
  const formular = (felder, knopf, tun, klasse = "btn primary") => {
    const b = h("button", { class: klasse, type: "submit" }, knopf);
    return h("form", { onsubmit: async (e) => {
      e.preventDefault();
      fehler("");
      b.disabled = true;
      try { await tun(); } catch (ex) { fehler(ex.message); } finally { b.disabled = false; }
    } }, felder, h("div", { class: "card-foot" }, b));
  };
  const passwort = () => h("input", { type: "password", autocomplete: "current-password", maxlength: 72, required: true });
  function aus() {
    const pw = passwort();
    mount(koerper, h("p", { class: "sub" }, _("Beim Anmelden fragt Hivornet dann zusätzlich nach einem Code aus einer Authenticator-App auf deinem Handy. Ein gestohlenes Passwort allein genügt nicht mehr.")),
      formular([row(_("Dein Passwort"), pw, _("Zur Bestätigung."))], _("Einrichten"), async () => { einrichten(await api("totp/start", { method: "POST", body: { password: pw.value } })); }));
  }
  function einrichten(d) {
    const code = codeFeld();
    mount(koerper, h("ol", { class: "totp-schritte" },
      h("li", null, _("Öffne deine Authenticator-App und scanne diesen Code:"), qrBild(d.qr),
        h("details", null, h("summary", null, _("Lässt sich nicht scannen?")), h("p", { class: "muted" }, _("Gib in der App diesen Schlüssel von Hand ein:")), h("code", null, d.secret.replace(/(.{4})(?=.)/g, "$1 ")))),
      h("li", null, _("Gib den sechsstelligen Code ein, den die App jetzt anzeigt:"))),
    formular([row(_("Code"), code)], _("Einschalten"), async () => { const r = await api("totp/confirm", { method: "POST", body: { code: code.value } }); state.user.totp = true; notfall(r.codes); }));
    code.focus();
  }
  function notfall(codes) {
    mount(koerper, h("div", { class: "msg ok" }, _("Der zweite Faktor ist eingeschaltet. Andere Sitzungen wurden abgemeldet.")),
      h("h3", null, _("Notfallcodes")),
      h("p", null, _("Schreibe dir diese Codes auf und bewahre sie sicher auf. Jeder ersetzt einmal die App, falls du dein Handy verlierst. Sie werden nur jetzt angezeigt.")),
      h("ul", { class: "notfallcodes" }, codes.map((c) => h("li", null, h("code", null, c)))),
      h("div", { class: "card-foot" },
        h("button", { type: "button", class: "btn", onclick: async (e) => { try { await navigator.clipboard.writeText(codes.join("\n")); e.target.textContent = _("Kopiert"); } catch { fehler(_("Kopieren geht nur über https. Schreibe die Codes bitte ab.")); } } }, _("Kopieren")),
        h("button", { type: "button", class: "btn primary", onclick: an }, _("Ich habe sie notiert"))));
  }
  function an() {
    const pw = passwort(), code = codeFeld();
    mount(koerper, h("p", { class: "sub" }, h("span", { class: "badge ok" }, _("eingeschaltet")), " ", _("Beim Anmelden brauchst du dein Passwort und einen Code aus der App.")),
      h("details", null, h("summary", null, _("Ausschalten")),
        formular([row(_("Dein Passwort"), pw), row(_("Code"), code, _("Aus der App oder ein Notfallcode."))], _("Zweiten Faktor ausschalten"), async () => {
          await api("totp", { method: "DELETE", body: { password: pw.value, code: code.value } }); state.user.totp = false; aus();
        }, "btn danger")));
  }
  if (state.user.totp) an(); else aus();
  return box;
}

function passwordCard() {
  if (state.user.has_password === false) {
    return card(_`Eigenes Passwort (${state.user.username})`,
      h("p", { class: "sub" }, _("Dieses Konto wurde über die Einmalanmeldung angelegt und hat kein Passwort. Du meldest dich über den Anmeldedienst an.")));
  }
  const pwCur = h("input", { type: "password", autocomplete: "current-password", maxlength: 72, required: true });
  const pwNew = h("input", { type: "password", autocomplete: "new-password", minlength: 10, maxlength: 72, required: true });
  const status = h("span", { class: "save-status", role: "status" });
  async function changePw(e) {
    e.preventDefault();
    try {
      await api("password", { method: "POST", body: { current: pwCur.value, new: pwNew.value } });
      status.className = "save-status ok"; status.textContent = _("Passwort geändert. Alle anderen Sitzungen wurden abgemeldet.");
      pwCur.value = pwNew.value = "";
    } catch (ex) { status.className = "save-status err"; status.textContent = ex.message; }
  }
  const box = card(_`Eigenes Passwort (${state.user.username})`,
    h("form", { onsubmit: changePw },
      row(_("Aktuelles Passwort"), pwCur), row(_("Neues Passwort"), pwNew, _("10 bis 72 Zeichen. Andere angemeldete Geräte werden abgemeldet.")),
      h("div", { class: "card-foot" }, status, h("button", { class: "btn primary", type: "submit" }, _("Passwort ändern")))));
  box.classList.add("setting");
  return box;
}

async function usersCard() {
  const body = h("tbody");
  const msg = h("div", { class: "msg", hidden: true });
  const show = (text, ok) => { msg.className = "msg " + (ok ? "ok" : "err"); msg.textContent = text; msg.hidden = false; };
  async function load() {
    const list = await api("users");
    body.replaceChildren(...list.map((u) => h("tr", null,
      h("td", null, u.username), h("td", null, u.role === "admin" ? _("Admin") : _("Nur ansehen")),
      h("td", null, u.oidc ? (u.has_password === false ? "SSO" : _("Passwort und SSO")) : _("Passwort")),
      h("td", null, u.oidc && u.has_password !== false ? h("button", {
        class: "btn small", title: _("Die Verknüpfung mit dem Anmeldedienst entfernen. Das Konto meldet sich dann nur noch mit Passwort an."),
        onclick: async () => {
          if (!(await frage(_`Verknüpfung von ${u.username} lösen?`, _("Das Konto meldet sich danach nur noch mit Passwort an."), { ja: _("Verknüpfung lösen"), nein: _("Behalten"), gefahr: true }))) return;
          try { await api("users/" + encodeURIComponent(u.username) + "/oidc", { method: "DELETE" }); await load(); show(_("Verknüpfung gelöst."), true); } catch (e) { show(e.message, false); }
        },
      }, _("SSO lösen")) : null, " ", u.totp && u.username !== state.user.username ? h("button", {
        class: "btn small", title: _("Für jemanden, der Handy und Notfallcodes verloren hat."),
        onclick: async () => {
          if (!(await frage(_`Zweiten Faktor von ${u.username} zurücksetzen?`, _("Das Konto ist danach wieder nur mit dem Passwort geschützt."), { ja: _("Zurücksetzen"), nein: _("Behalten"), gefahr: true }))) return;
          try { await api("users/" + encodeURIComponent(u.username) + "/totp", { method: "DELETE" }); await load(); show(_("Zweiter Faktor zurückgesetzt."), true); } catch (e) { show(e.message, false); }
        },
      }, _("Code zurücksetzen")) : null, " ", h("button", {
        class: "btn small",
        onclick: async () => {
          if (!(await frage(_`Benutzer ${u.username} löschen?`, _("Das Konto und seine Sitzungen verschwinden sofort."), { ja: _("Löschen"), nein: _("Behalten"), gefahr: true }))) return;
          try { await api("users/" + encodeURIComponent(u.username), { method: "DELETE" }); await load(); show(_("Gelöscht."), true); } catch (e) { show(e.message, false); }
        },
      }, _("Löschen"))))));
  }
  const name = h("input", { maxlength: 32, placeholder: _("z. B. gast"), autocomplete: "off" });
  const pw = h("input", { type: "password", minlength: 10, maxlength: 72, autocomplete: "new-password" });
  const role = h("select", { "aria-label": _("Rolle") }, h("option", { value: "viewer" }, _("Nur ansehen")), h("option", { value: "admin" }, _("Admin")));
  const add = h("form", {
    class: "filters",
    onsubmit: async (e) => {
      e.preventDefault();
      try {
        await api("users", { method: "POST", body: { username: name.value.trim(), password: pw.value, role: role.value } });
        name.value = pw.value = "";
        await load();
        show(_("Benutzer angelegt."), true);
      } catch (ex) { show(ex.message, false); }
    },
  }, h("label", { class: "inline" }, _("Name"), name), h("label", { class: "inline" }, _("Passwort"), pw), role,
  h("button", { class: "btn", type: "submit" }, _("Anlegen")));
  try { await load(); } catch (e) { return h("div", { class: "msg err" }, _("Benutzer nicht abrufbar: ") + e.message); }
  return card(_("Benutzer"),
    h("p", { class: "sub" }, _("Weitere Konten für die Web-UI. „Nur ansehen“ sieht alle Auswertungen, kann aber nichts ändern und keine KI-Auswertung starten. Anlegen und Löschen gelten sofort.")),
    h("div", { class: "tablewrap" }, h("table", null, h("thead", null, h("tr", null, h("th", null, _("Name")), h("th", null, _("Rolle")), h("th", null, _("Anmeldung")), h("th", null, ""))), body)),
    h("h3", null, _("Neuer Benutzer")), add, msg);
}

// Weitere Sensoren mit eigenem Token (hive/sensortokens.go); jede Aktion gilt sofort.
function sensorTokensCard() {
  const body = h("div", { class: "muted" }, _("Lade …"));
  const msg = h("div", { class: "msg", hidden: true });
  const nameIn = h("input", { placeholder: _("z. B. vps-1"), maxlength: 32, style: { width: "200px" }, "aria-label": _("Name des Sensors") });
  const show = (cls, ...kids) => { msg.className = "msg " + cls; mount(msg, ...kids); msg.hidden = false; };
  const load = async () => {
    let list;
    try { list = await api("sensor-tokens"); } catch (e) { mount(body, h("div", { class: "msg err" }, e.message)); return; }
    mount(body, list.length ? h("div", { class: "tablewrap" }, h("table", null,
      h("thead", null, h("tr", null, [_("Sensor"), _("Angelegt"), _("Zuletzt gemeldet"), _("Darf Blockliste und AbuseIPDB speisen"), ""].map((t) => h("th", null, t)))),
      h("tbody", null, list.map((s) => h("tr", null, h("td", { class: "mono" }, s.name), h("td", { class: "num" }, fmtDateTime(s.created)),
        h("td", null, s.last_used ? relTime(s.last_used) : h("span", { class: "muted" }, _("noch nie"))),
        h("td", null, h("label", { class: "inline", title: _("Ein übernommener Sensor könnte Ereignisse fälschen und so fremde Adressen sperren oder melden lassen. Nur Sensoren freigeben, die du selbst sicher betreibst.") },
          h("input", { type: "checkbox", checked: !!s.trusted, onchange: async (e) => {
            try { await api("sensor-tokens/" + encodeURIComponent(s.name) + "/trust", { method: "POST", body: { trusted: e.target.checked } }); show("ok", _("Gespeichert.")); }
            catch (err) { e.target.checked = !e.target.checked; show("err", err.message); }
          } }), "vertrauen")),
        h("td", null, h("button", { class: "btn small", onclick: async () => {
          if (!(await frage(_`Token von „${s.name}“ widerrufen?`, _("Der Sensor kann danach nichts mehr melden."), { ja: _("Widerrufen"), nein: _("Behalten"), gefahr: true }))) return;
          try { await api("sensor-tokens/" + encodeURIComponent(s.name), { method: "DELETE" }); show("ok", _("Widerrufen.")); load(); } catch (e) { show("err", e.message); }
        } }, _("Widerrufen"))))))))
      : h("p", { class: "muted" }, _("Noch keine weiteren Sensoren.")));
  };
  const add = h("form", { class: "btnrow", onsubmit: async (e) => {
    e.preventDefault();
    try {
      const d = await api("sensor-tokens", { method: "POST", body: { name: nameIn.value } });
      nameIn.value = "";
      show("ok", h("div", null, h("b", null, _`Token für „${d.name}“ (wird nur jetzt angezeigt):`)),
        h("pre", { class: "term" }, _`HIVE_URL=http://<Hive über VPN erreichbar>:8089\nHIVORNET_TOKEN=${d.token}\nSENSOR_NAME=${d.name}`),
        h("div", { class: "aw-small" }, _("Diese drei Werte in die .env des entfernten Honeypots eintragen. Die Sensor-API (8089) nie ins Internet freigeben, sondern über ein VPN wie WireGuard erreichbar machen.")));
      load();
    } catch (err) { show("err", err.message); }
  } }, nameIn, h("button", { class: "btn small", type: "submit" }, _("Sensor anlegen")));
  load();
  return card(_("Weitere Sensoren"),
    h("p", { class: "sub" }, _("Ein zweiter Honeypot, z. B. auf einem kleinen Server, kann an diesen Hive melden. Jeder bekommt ein eigenes Token, das an seinen Namen gebunden ist und sich einzeln widerrufen lässt. Änderungen hier gelten sofort.")),
    body, add, msg);
}

function ownNetsCard(ex) {
  const own = ex.x.own;
  return section(_("Eigene Netze"), {
    intro: _("Verbindungen von hier sind eigene Tests: Sie werden gespeichert und sind auf der Seite Angriffe über den Filter „Eigene Tests“ einsehbar, zählen aber nicht in Kennzahlen, Top-Listen, „Gerade aktiv“ und Benachrichtigungen und werden nie gemeldet oder gesperrt. Gilt ab dem Speichern."),
    saveLabel: _("Eigene Netze speichern"),
    save: () => ex.save(["own"]),
  },
  row(_("Heimnetz"), ex.check(own, "private", _("Private Adressen (192.168.x.x, 10.x.x.x, 172.16–31.x.x, fd00::/8 …) sind eigene Tests"))),
  row(_("Weitere Netze"), h("textarea", { rows: 3, class: "wide", placeholder: "203.0.113.0/24\n198.51.100.7",
    onchange: (e) => { own.nets = e.target.value.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean); } }, (own.nets || []).join("\n")),
  _("Eine Adresse oder ein Netz (CIDR) je Zeile, z. B. die feste IP deines Anschlusses, wenn du von außen testest.")),
  row(_("Trotzdem zählen"), ex.check(own, "in_stats", _("Eigene Tests in Kennzahlen und Benachrichtigungen mitzählen"))));
}

// Eigene öffentliche Adresse und eigene Namen (hive/ownip.go): gehen nie nach außen.
function ownIPCard(ex) {
  const box = h("div", { class: "muted", "data-nodirty": "" }, _("Lade …"));
  const load = () => api("ownip").then((d) => mount(box,
    h("p", { class: "muted" },
      d.current && d.current.length ? [_("Aktuell: "), h("b", { class: "num" }, d.current.join(", ")), ". "] : _("Noch keine Adresse ermittelt. "),
      d.checked ? _`Zuletzt geprüft ${relTime(d.checked)}` : null,
      d.changed ? _`, zuletzt gewechselt ${fmtDateTime(d.changed)}. ` : (d.checked ? ". " : null),
      d.previous && d.previous.length ? _`Früher bekannt: ${d.previous.join(", ")}. ` : null,
      d.error ? h("span", { class: "warn-text" }, d.error) : null),
    h("button", { type: "button", class: "btn small", onclick: async (e) => {
      e.target.disabled = true;
      try { await api("ownip/refresh", { method: "POST" }); load(); } catch (err) { mount(box, h("span", { class: "warn-text" }, err.message)); }
    } }, _("Jetzt ermitteln")))).catch((e) => mount(box, h("span", { class: "warn-text" }, e.message)));
  load();
  const o = ex.x.own_ip = ex.x.own_ip || { auto: true, names: [] };
  return section(_("Eigene öffentliche Adresse"), {
    intro: _("Die öffentliche Adresse deines Anschlusses und eigene Namen (Domain, DynDNS) werden vor jeder Weitergabe entfernt: an Sprachmodelle, URLhaus, MalwareBazaar, DShield und AbuseIPDB-Kommentare. Nachlade-Adressen, die auf deinen Anschluss zeigen, werden nie geholt."),
    saveLabel: _("Speichern"),
    save: async () => { await ex.save(["own_ip"]); load(); },
  },
  row(_("Automatisch"), ex.check(o, "auto", _("Adresse stündlich ermitteln (empfohlen)")),
    _("Fragt bei api.ipify.org (und api6.ipify.org für IPv6) nach. ipify erfährt dabei nur deine Adresse, die es durch die Verbindung ohnehin sieht. Frühere Adressen bleiben 30 Tage bekannt.")),
  row(_("Eigene Namen"), h("textarea", { rows: 3, class: "mono wide", spellcheck: false, autocomplete: "off", placeholder: "hivornet.example.de\nmeinanschluss.dyndns.example",
    onchange: (e) => { o.names = e.target.value.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean); } }, (o.names || []).join("\n")),
  _("Ein Name je Zeile, z. B. die Domain deines Reverse-Proxys oder dein DynDNS-Name. Sie werden wie die Adresse behandelt.")),
  h("h3", null, _("Stand")),
  box);
}

// Zugriff über einen Reverse-Proxy (erlaubte Hostnamen)
function accessCard(s) {
  const area = h("textarea", { rows: 3, maxlength: 4000, spellcheck: false, autocomplete: "off", class: "mono wide", placeholder: "hivornet.example.de" });
  area.value = (s.allowed_hosts || []).join("\n");
  const env = s.allowed_hosts_env || [];
  return section(_("Zugriff über Reverse-Proxy"), {
    intro: _("Die Web-UI antwortet nur auf IP-Adressen und Heimnetz-Namen (z. B. .local, .lan, .fritz.box). Das schützt vor DNS-Rebinding. Rufst du sie über einen Reverse-Proxy unter eigener Domain auf, trage diese hier ein, einen Namen pro Zeile. Ein Punkt am Anfang (.example.de) erlaubt alle Unterdomänen."),
    saveLabel: _("Hostnamen speichern"),
    save: async () => {
      const r = await api("settings", { method: "PUT", body: { allowed_hosts: area.value.split(/[\s,]+/).filter(Boolean) } });
      area.value = r.allowed_hosts.join("\n");
      return r.allowed_hosts.length ? _("Gespeichert. Die Namen gelten sofort.") : _("Gespeichert. Es sind nur noch IP-Adressen und Heimnetz-Namen erlaubt.");
    },
  },
  row(_("Erlaubte Hostnamen"), area, _("Nur den Namen, ohne https:// und Port. Über die IP-Adresse bleibt die Web-UI immer erreichbar.")),
  env.length ? h("p", { class: "muted" }, _("Zusätzlich aus der Konfiguration (HIVE_ALLOWED_HOSTS): ") + env.join(", ")) : null,
  h("p", { class: "muted" }, _("Das Anmelde-Cookie ist automatisch nur über HTTPS gültig, wenn du dich über HTTPS anmeldest (der Proxy muss dafür X-Forwarded-Proto: https mitschicken). Gib die Web-UI nie ohne zusätzliche Anmeldung am Proxy oder VPN ins Internet frei.")));
}

// ---------- Daten und Wartung ----------

async function tabDaten() {
  const s = await api("settings");
  let retention = s.retention_days;
  const out = [section(_("Aufbewahrung"), {
    intro: _("Gilt für alle Sensoren. Danach werden Ereignisse und Angreifer-IPs gelöscht; Statistiken ohne IPs bleiben."),
    saveLabel: _("Aufbewahrung speichern"),
    save: async () => {
      await api("settings", { method: "PUT", body: { retention_days: retention } });
      return _`Gespeichert: Rohdaten bleiben ${fmtNum(retention)} Tage.`;
    },
  },
  row(_("Rohdaten aufbewahren (Tage)"), h("input", { type: "number", min: 1, max: 3650, value: retention, style: { width: "110px" }, onchange: (e) => { retention = Number(e.target.value); } }),
    _("1 bis 3650 Tage. Wird der Speicher knapp, löscht der Hive die ältesten Ereignisse auch früher."))).el];
  if (s.db_limit) out.push(dbLimitCard(s.db_limit));
  if (isAdmin()) out.push(backupCard()); // Import auch auf einem frisch installierten Gerät
  return out;
}

// Größengrenze der Datenbank (dblimit.go): Grenze in GB, Obergrenze aus dem Datenträger,
// automatische Erweiterung. Werte kommen als Bytes, gespeichert wird in MB.
const GB = 1024 * 1024 * 1024;
const gbText = (b) => fmtNum(Math.round((b / GB) * 100) / 100) + " GB";

function dbLimitCard(d0) {
  let d = d0;
  let touched = false, useDefault = false;
  const input = h("input", { type: "number", min: 0.25, step: 0.25, style: { width: "110px" },
    oninput: () => { touched = true; useDefault = false; } });
  const auto = h("input", { type: "checkbox" });
  const status = h("div", { class: "dblimit" });
  const help = h("div", { class: "help" });
  const log = h("div");
  const fill = () => {
    input.max = String(d.ceiling / GB);
    input.value = String(Math.round((d.limit / GB) * 100) / 100);
    auto.checked = !!d.auto_grow;
    const p = d.limit > 0 ? Math.min(100, (d.used / d.limit) * 100) : 0;
    mount(status,
      h("div", { class: "hw-bar", title: _`${Math.round(p)} % der Grenze belegt` },
        h("i", { style: { width: `${p}%`, background: p >= 90 ? "var(--critical)" : p >= 75 ? "var(--warning)" : "var(--s1)" } })),
      h("p", null, _`Belegt ${fmtBytes(d.used)} von ${gbText(d.limit)}`,
        d.source === "setting" ? _(" (eingestellt)") : _` (Vorgabe HIVE_MAX_DB_MB)`,
        _` · Obergrenze ${gbText(d.ceiling)}`,
        d.disk_total > 0 ? _` · Datenträger: ${fmtBytes(d.disk_free)} frei von ${fmtBytes(d.disk_total)}` : ""),
      d.auto_grow && d.at_ceiling ? h("div", { class: "msg warn" }, _("Die automatische Erweiterung hat die Obergrenze erreicht. Wird die Datenbank voll, löscht der Hive die ältesten Ereignisse.")) : null);
    mount(help, _`Vorschlag ${gbText(d.suggest)} (ein Viertel des Datenträgers, höchstens 10 GB). Möglich bis ${gbText(d.ceiling)}: ${d.ceiling_reason}. `,
      d.disk_total > 0 ? _`Die Obergrenze lässt immer mindestens ${gbText(d.reserve)} frei (für Cowrie-Logs, Updates, System und Sicherungen) und nimmt nie mehr als die Hälfte des Datenträgers. ` : "",
      d.env_cap > 0 ? _`HIVE_MAX_DB_CAP_MB begrenzt auf ${gbText(d.env_cap)}.` : "");
    const lg = d.grow_log || [];
    mount(log, lg.length ? h("div", null, h("div", { class: "muted" }, _("Automatisch erweitert:")),
      h("ul", { class: "plain" }, lg.map((e) => h("li", null, _`Grenze automatisch von ${gbText(e.from)} auf ${gbText(e.to)} erhöht am ${fmtDateTime(e.at)}`)))) : null);
  };
  const sec = section(_("Speicherplatz der Datenbank"), {
    intro: _("Wie groß die Datenbank werden darf. Ist sie voll, löscht der Hive die ältesten Ereignisse (vor Ablauf der Aufbewahrung); Statistiken ohne IPs bleiben. Gleiches gilt, wenn auf dem Datenträger zu wenig frei ist."),
    saveLabel: _("Speicher-Einstellung speichern"),
    save: async () => {
      const body = { db_autogrow: auto.checked };
      if (useDefault) body.db_limit_mb = 0;
      else if (touched) {
        const gb = Number(input.value);
        if (!(gb > 0)) throw new Error(_("Bitte eine Grenze in GB eingeben."));
        body.db_limit_mb = Math.round(gb * 1024);
        if (body.db_limit_mb * 1024 * 1024 < d.used && !(await frage(_("Älteste Ereignisse löschen lassen?"), _`Die Datenbank belegt schon ${fmtBytes(d.used)}. Bei ${gbText(body.db_limit_mb * 1024 * 1024)} löscht der Hive beim nächsten Aufräumen die ältesten Ereignisse.`, { ja: _("Trotzdem speichern"), nein: _("Abbrechen"), gefahr: true }))) throw new Error(_("Nicht gespeichert."));
      }
      const r = await api("settings", { method: "PUT", body });
      d = r.db_limit; touched = false; useDefault = false;
      fill();
      return _`Gespeichert: Grenze ${gbText(d.limit)}` + (d.auto_grow ? _`, wächst automatisch bis ${gbText(d.ceiling)}.` : ".");
    },
  },
  status,
  row(_("Grenze (GB)"), h("div", { class: "inline-row" }, input,
    isAdmin() ? h("button", { type: "button", class: "btn small", onclick: () => { input.value = String(d.suggest / GB); touched = true; useDefault = false; sec.markDirty(); } }, _("Vorschlag übernehmen")) : null,
    isAdmin() && d.source === "setting" ? h("button", { type: "button", class: "btn small", onclick: () => { input.value = String(Math.min(d.default, d.ceiling) / GB); useDefault = true; touched = false; sec.markDirty(); } }, _("Vorgabe verwenden")) : null), help),
  row(_("Automatisch erweitern"), h("label", { class: "inline" }, auto, _("Grenze anheben, wenn die Datenbank zu 90 % voll ist")),
    _("Schrittweise um ein Viertel (mindestens 512 MB), höchstens bis zur Obergrenze. Ist die erreicht, löscht der Hive wie bisher die ältesten Ereignisse. Standard: aus, damit die Datenbank nur so groß wird, wie du es festlegst.")),
  log);
  fill();
  return sec.el;
}

// Sicherung (Export und Import aller Daten, verschlüsselt)
function backupCard() {
  const msg = h("div", { class: "msg", hidden: true });
  const show = (text, cls) => { msg.className = "msg " + cls; msg.textContent = text; msg.hidden = false; };
  const pwOut = h("input", { type: "password", autocomplete: "current-password", maxlength: 72 });
  const pwIn = h("input", { type: "password", autocomplete: "off", maxlength: 72 });
  const pwSelf = h("input", { type: "password", autocomplete: "current-password", maxlength: 72 });
  const file = h("input", { type: "file", accept: ".hvbak" });
  const btnOut = h("button", { class: "btn", type: "submit" }, _("Sicherung herunterladen"));
  const btnIn = h("button", { class: "btn", type: "submit" }, _("Sicherung einspielen"));

  async function doExport(e) {
    e.preventDefault();
    if (!pwOut.value) { show(_("Bitte dein Passwort eingeben."), "err"); return; }
    btnOut.disabled = true;
    show(_("Sicherung wird erstellt und verschlüsselt … das kann bei vielen Daten etwas dauern."), "warn");
    try {
      const r = await fetch("api/backup/export", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-Requested-With": "hivornet" },
        body: JSON.stringify({ password: pwOut.value }),
      });
      if (!r.ok) {
        let err = r.statusText;
        try { err = (await r.json()).error || err; } catch { /* leer */ }
        throw new Error(err);
      }
      const blob = await r.blob();
      const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "hivornet-sicherung.hvbak";
      const url = URL.createObjectURL(blob);
      const a = h("a", { href: url, download: name });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      pwOut.value = "";
      show(_`Sicherung gespeichert (${fmtBytes(blob.size)}). Bewahre die Datei sicher auf; zum Einspielen brauchst du dasselbe Passwort.`, "ok");
    } catch (ex) {
      show(_("Export fehlgeschlagen: ") + ex.message, "err");
    } finally { btnOut.disabled = false; }
  }

  // Nach dem Einspielen startet der Hive neu; warten, bis er wieder antwortet.
  async function waitForRestart() {
    await new Promise((r) => setTimeout(r, 3000));
    for (let i = 0; i < 60; i++) {
      try {
        const r = await fetch("healthz", { cache: "no-store" });
        if (r.ok) { location.hash = "#/"; location.reload(); return; }
      } catch { /* startet noch */ }
      await new Promise((r) => setTimeout(r, 2000));
    }
    show(_("Der Hive meldet sich nicht zurück. Startet er nicht von selbst neu (z. B. ohne Docker oder systemd), bitte von Hand starten."), "err");
  }

  async function doImport(e) {
    e.preventDefault();
    const f = file.files && file.files[0];
    if (!f) { show(_("Bitte eine Sicherungsdatei (.hvbak) auswählen."), "err"); return; }
    if (!pwSelf.value) { show(_("Bitte dein Passwort eingeben."), "err"); return; }
    if (!pwIn.value) { show(_("Bitte das Passwort der Sicherung eingeben."), "err"); return; }
    if (!(await frage(_("Sicherung einspielen?"), _("Alle aktuellen Daten, Einstellungen und Benutzer werden durch die Sicherung ersetzt. Die bisherige Datenbank wird vorher unter backups/ aufgehoben."), { ja: _("Sicherung einspielen"), nein: _("Abbrechen"), gefahr: true }))) return;
    const fd = new FormData();
    fd.append("login", pwSelf.value);
    fd.append("password", pwIn.value); // zuerst: der Hive liest die Felder in dieser Reihenfolge
    fd.append("file", f);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "api/backup/import");
    xhr.setRequestHeader("X-Requested-With", "hivornet");
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) show(_`Lade hoch … ${Math.round((ev.loaded / ev.total) * 100)} %`, "warn");
    };
    xhr.upload.onload = () => show(_("Entschlüssele und prüfe die Sicherung …"), "warn");
    xhr.onload = () => {
      let d = null;
      try { d = JSON.parse(xhr.responseText); } catch { /* leer */ }
      if (xhr.status === 200) {
        pwIn.value = pwSelf.value = "";
        const m = (d && d.meta) || {};
        show(_`Sicherung vom ${m.created ? fmtDateTime(m.created) : "?"} mit ${fmtNum(m.events)} Ereignissen übernommen. Hivornet startet neu; danach meldest du dich mit den Zugangsdaten aus der Sicherung an …`, "ok");
        waitForRestart();
      } else {
        btnIn.disabled = false;
        show(_("Einspielen fehlgeschlagen: ") + ((d && d.error) || xhr.statusText), "err");
      }
    };
    xhr.onerror = () => { btnIn.disabled = false; show(_("Verbindung abgebrochen."), "err"); };
    btnIn.disabled = true;
    xhr.send(fd);
  }

  return card(_("Sicherung"),
    h("p", { class: "sub" }, _("Sichert alles in eine verschlüsselte Datei: Einstellungen, Zusatzfunktionen mit allen API-Schlüsseln, Benutzer sowie alle Angriffe, Statistiken und Berichte. "),
      _("So geht nichts verloren, wenn du den Raspberry Pi neu aufsetzt oder auf ein anderes Gerät umziehst. Nicht enthalten sind Cowrie-Mitschnitte und -Downloads.")),
    h("h3", null, _("Exportieren")),
    h("form", { onsubmit: doExport },
      row(_("Dein Passwort"), pwOut, _("Zur Bestätigung. Mit diesem Passwort wird die Datei verschlüsselt; ohne es lässt sie sich nicht einspielen.")),
      btnOut),
    h("h3", null, _("Importieren")),
    h("form", { onsubmit: doImport },
      row(_("Sicherungsdatei"), file),
      row(_("Dein Passwort"), pwSelf, _("Zur Bestätigung, da alle Konten ersetzt werden.")),
      row(_("Passwort der Sicherung"), pwIn, _("Das Admin-Passwort, mit dem die Sicherung erstellt wurde.")),
      btnIn),
    msg);
}
