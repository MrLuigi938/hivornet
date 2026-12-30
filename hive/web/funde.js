// Tab „Funde“ (hive/funde.go): Weg der Nachlade-Adressen vom Befehl bis zur Meldung,
// Stand je Anbieter, Fundbuch und Fallakte einer Datei mit Prüfprotokoll.
//
// Wie überall: Angreiferdaten nur als Text (h() aus dom.js); Adressen der Angreifer werden nie
// zu Links gemacht. Dateien gibt die Web-UI nie heraus, Skripte erscheinen nur als Text.
import { LOCALE, _ } from "./i18n.js";
import { roh } from "./serverfelder.js";
import { h, mount, api, fmtNum, fmtBytes, fmtDateTime, relTime, plural } from "./dom.js";
import { state, header, cc } from "./app.js";
import { explainSlot } from "./ai.js";

const PROV = {
  abuseipdb: [_("AbuseIPDB"), "var(--s2)"], urlhaus: ["URLhaus", "var(--s5)"], bazaar: [_("MalwareBazaar"), "var(--s7)"],
  dshield: ["DShield", "var(--s3)"], sample: [_("Dateien sammeln"), "var(--s4)"],
};
// Stand einer Meldung: [Text, Klasse]
const ST = {
  ok: [_("angenommen"), "ok"], known: [_("schon bekannt"), "known"], error: [_("Fehler"), "err"], wait: [_("wartet"), "wait"],
  dry: [_("Probelauf"), "dry"], skipped: [_("nicht gemeldet"), "dry"], "": ["–", "none"],
};
const stBadge = (s, text) => { const [t, c] = ST[s] || [s, "dry"]; return h("span", { class: "fd-st " + c }, h("i"), text || t); };
const KIND = { ip: "IP-Adresse", url: _("Adresse"), wallet: _("Wallet"), pool: _("Mining-Pool"), tmpl: _("Vorlage") };

// Zustand der Ansicht (bleibt beim Neuladen der Daten erhalten)
const V = { tab: "files", q: "", filter: "", sel: "", sub: "inhalt" };

export async function viewFunde(el, ctx, query) {
  const p = new URLSearchParams(query || "");
  if (p.get("f")) { V.sel = p.get("f"); V.tab = "files"; }
  if (p.get("t")) V.tab = p.get("t");
  header(_("Funde"), { range: true });
  const rng = /^(\d+)([hdwm])$/.test(state.range) ? state.range : "7d";
  const d = await api("funde?range=" + encodeURIComponent(rng));
  const cut = d.range_ms < ({ h: 36e5, d: 864e5, w: 6048e5, m: 2592e6 }[rng.slice(-1)] * Number(rng.slice(0, -1)));

  const reg = h("section", { class: "card" });
  const akte = h("section", { class: "card fd-akte", id: "fd-akte" });
  const renderReg = () => mount(reg, register(d, renderReg, openFile));
  function openFile(sha, sub) {
    V.sel = sha;
    V.sub = sub || "inhalt";
    V.tab = "files";
    history.replaceState(null, "", "#/funde?f=" + sha);
    renderReg();
    fileCase(akte, sha, ctx);
    akte.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  renderReg();
  mount(el, h("div", { class: "stack" },
    h("p", { class: "sub" }, _("Was Angreifer nachladen wollten, was der Hive davon geholt hat und was an wen gemeldet wurde oder würde. "),
      _("Ein Klick auf eine Datei öffnet ihre Fallakte mit Inhalt, Nachlade-Stufen, Verknüpfungen und dem genauen Wortlaut jeder Meldung."),
      cut ? h("span", { class: "muted" }, _(" Gezeigt werden höchstens die letzten 30 Tage.")) : null),
    funnel(d, (tab, filter) => { V.tab = tab; V.filter = filter; renderReg(); reg.scrollIntoView({ behavior: "smooth", block: "start" }); }),
    providers(d),
    reg,
    akte,
    exportBox(rng)));
  if (V.sel) fileCase(akte, V.sel, ctx);
  else akte.hidden = true;
}

// ---------- Export für andere Werkzeuge (hive/export.go) ----------
const EXPORT_STUFEN = [_("Abtasten (alle)"), _("Versuche"), _("Login angenommen"), _("Befehle ausgeführt"), _("Datei nachgeladen")];
function exportBox(rng) {
  const def = ["24h", "7d", "30d"].includes(rng) ? rng : "7d";
  const range = h("select", { "aria-label": _("Zeitraum für den Export") },
    [["24h", _("24 Std")], ["7d", _("7 Tage")], ["30d", _("30 Tage")]].map(([v, l]) => h("option", { value: v, selected: v === def }, l)));
  const stufe = h("select", { "aria-label": _("Angreifer ab Stufe") },
    EXPORT_STUFEN.map((l, i) => h("option", { value: String(i), selected: i === 1 }, l)));
  const qs = () => new URLSearchParams({ range: range.value, stufe: stufe.value }).toString();
  // Download über den angemeldeten Browser (wie der Export auf der Seite Ereignisse)
  const download = (path) => { const a = h("a", { href: path, download: "" }); document.body.append(a); a.click(); a.remove(); };
  return h("section", { class: "card" },
    h("div", { class: "head" }, h("h2", null, _("Export für andere Werkzeuge"))),
    h("p", { class: "muted" }, _("Angreifer-IPs ab der gewählten Stufe (mit Land, ASN, Stufe und Diensten), zulässige Nachlade-Adressen und SHA-256 der nachgeladenen Dateien, "),
      _("als MISP-Event (in MISP: Import from… → MISP JSON) oder als STIX-2.1-Bundle (z. B. für OpenCTI). "),
      _("Eigene Adressen, eigene Tests, nicht vertrauenswürdige Sensoren, Forschungsscanner und „Nie sperren“ bleiben draußen; höchstens 1.000 Einträge je Art, markiert als TLP:GREEN. "),
      _("IP-Adressen sind personenbezogene Daten: vor der Weitergabe an Dritte README → Recht und Datenschutz beachten.")),
    h("div", { class: "filters" },
      h("span", { class: "muted" }, _("Zeitraum:")), range,
      h("span", { class: "muted" }, _("Angreifer ab Stufe:")), stufe,
      h("button", { class: "btn small", title: _("MISP core format (JSON), ein Event mit Attributen ip-src, url, sha256 und filename|sha256"), onclick: () => download(`api/export/misp?${qs()}`) }, _("Als MISP-Event herunterladen")),
      h("button", { class: "btn small", title: _("STIX-2.1-Bundle mit Indikatoren; gleiche Werte behalten bei jedem Export dieselbe ID"), onclick: () => download(`api/export/stix?${qs()}`) }, _("Als STIX 2.1 herunterladen"))));
}

// ---------- Trichter ----------
function funnel(d, go) {
  const f = d.funnel, reasons = Object.entries(d.skip_reasons || {}).sort((a, b) => b[1] - a[1]);
  const reported = (f.urlhaus_ok || 0) + (f.urlhaus_error || 0);
  const steps = [
    [_("Nachlade-Adressen"), f.seen || 0, _("in Befehlen und Downloads"), "urls", ""],
    [_("zulässig"), f.allowed || 0, reasons.length ? _`${fmtNum((f.seen || 0) - (f.allowed || 0))} verworfen: ${reasons.slice(0, 2).map(([w]) => w.replace(/^Adresse nicht zulässig: /, "")).join(", ")}` : _("nichts verworfen"), "skip", ""],
    [_("geholt"), f.fetched || 0, [f.fetch_error ? _`${fmtNum(f.fetch_error)} Fehler` : "", f.not_tried ? _`${fmtNum(f.not_tried)} nicht versucht` : ""].filter(Boolean).join(" · ") || (f.allowed ? _("alle versucht") : "–"), "urls", "fetched"],
    [_("Schadsoftware"), f.malware || 0, f.fetched ? _`${fmtNum((f.fetched || 0) - (f.malware || 0))} harmlos oder unklar` : "–", "urls", "malware"],
    [_("an URLhaus"), reported, [f.urlhaus_wait ? _`${fmtNum(f.urlhaus_wait)} wartet` : "", f.urlhaus_dry ? _`${fmtNum(f.urlhaus_dry)} im Probelauf` : ""].filter(Boolean).join(" · ") || _("gesendet"), "urls", "reported"],
    [_("angenommen"), f.urlhaus_ok || 0, f.urlhaus_error ? _`${fmtNum(f.urlhaus_error)} abgelehnt` : _("keine Ablehnung"), "urls", f.urlhaus_error ? "rejected" : "accepted"],
  ];
  const top = Math.max(1, steps[0][1]);
  return h("div", { class: "fd-funnel", role: "list" }, steps.map(([l, v, hint, tab, filter], i) => h("button", {
    type: "button", role: "listitem", class: i === 5 && f.urlhaus_error ? "alarm" : "", onclick: () => go(tab, filter),
    title: _("Zeigt die passenden Einträge im Fundbuch"),
  }, h("span", { class: "l" }, l), h("span", { class: "v num" }, fmtNum(v)), h("span", { class: "h" }, hint),
  h("span", { class: "bar" }, h("i", { style: { width: Math.round((100 * v) / top) + "%" } })))));
}

// ---------- Anbieter ----------
function providers(d) {
  const row = (p) => {
    const c = p.counts || {}, [name, col] = PROV[p.kind];
    const sent = Object.values(c).reduce((a, b) => a + b, 0);
    const mode = !p.enabled ? h("span", { class: "chip", title: p.disabled ? _("aus: ") + p.disabled : _("in den Einstellungen ausgeschaltet") }, _("aus")) : p.dry_run ? h("span", { class: "chip" }, _("Probemodus")) : h("span", { class: "chip ok" }, _("aktiv"));
    const note = !p.enabled && p.disabled ? _("aus: ") + p.disabled : p.pause_until ? _("pausiert bis ") + new Date(p.pause_until).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })
      : p.last_error || (p.last_run ? _("zuletzt geprüft ") + relTime(p.last_run) : "");
    const maxDay = Math.max(1, ...p.days);
    return h("tr", null,
      h("td", null, h("span", { class: "fd-name", style: { "--c": col } }, h("i"), name)),
      h("td", null, mode),
      h("td", { class: "num" }, fmtNum(sent)),
      h("td", null, c.ok ? stBadge("ok", fmtNum(c.ok)) : h("span", { class: "muted" }, "0")),
      h("td", null, c.known ? stBadge("known", fmtNum(c.known)) : h("span", { class: "muted" }, "–")),
      h("td", null, c.error ? stBadge("error", fmtNum(c.error)) : h("span", { class: "muted" }, "0")),
      h("td", null, p.waiting ? stBadge("wait", fmtNum(p.waiting)) : h("span", { class: "muted" }, "0")),
      h("td", null, c.dry ? stBadge("dry", fmtNum(c.dry)) : c.skipped ? stBadge("skipped", fmtNum(c.skipped)) : h("span", { class: "muted" }, "–")),
      h("td", { class: "muted" }, p.quota || "–"),
      h("td", { class: p.last_error || p.pause_until ? "fd-errtext" : "muted", title: note }, note),
      h("td", null, h("span", { class: "fd-spark", title: _("Erfolge je Tag, letzte 7 Tage: ") + p.days.join(", ") }, p.days.map((v) => h("i", { style: { height: 2 + Math.round((v / maxDay) * 18) + "px" } })))));
  };
  return h("section", { class: "card" },
    h("div", { class: "head" }, h("h2", null, _("Anbieter")), h("div", { class: "grow" }),
      h("span", { class: "hint" }, d.delay_min ? _`Meldungen erst nach ${d.delay_min} Minuten Ruhe · ` : _("Meldungen ohne Verzögerung · ")),
      h("a", { class: "hint", href: "#/settings/weitergabe" }, _("Einstellungen"))),
    h("div", { class: "tablewrap" }, h("table", { class: "fd-prov" },
      h("thead", null, h("tr", null, [_("Anbieter"), _("Modus"), _("Einträge"), _("angenommen"), _("schon bekannt"), _("Fehler"), _("wartet"), _("Probe / ausgelassen"), _("Kontingent"), _("Hinweis"), _("7 Tage")].map((t) => h("th", null, t)))),
      h("tbody", null, d.providers.map(row)))));
}

// ---------- Fundbuch ----------
function register(d, rerender, openFile) {
  const tabs = [["files", _("Dateien"), d.files.length], ["urls", _("Nachlade-Adressen"), d.urls.length], ["attackers", _("Angreifer"), d.attackers.length],
    ["infra", _("Infrastruktur"), d.infra.length], ["ai", _("KI-Antworten an Angreifer"), d.ai.length], ["skip", _("Nicht geholt"), d.skipped.length + (d.fetch_skips || []).length]];
  const filters = {
    files: [["", _("Alle")], ["malware", _("nur Schadsoftware")], ["open", _("Meldung offen")], ["error", _("Fehler")]],
    urls: [["", _("Alle")], ["fetched", _("geholt")], ["malware", _("Schadsoftware")], ["reported", _("an URLhaus")], ["accepted", _("angenommen")], ["rejected", _("abgelehnt")], ["wait", _("wartet")]],
    attackers: [["", _("Alle")], ["files", _("mit Datei")], ["open", _("nicht gemeldet")]],
  }[V.tab] || [];
  const body = h("div", { class: "tablewrap" });
  const search = h("input", { type: "search", placeholder: _("Filtern: Adresse, Hash, IP, Typ …"), value: V.q, "aria-label": _("Fundbuch filtern"),
    oninput: (e) => { V.q = e.target.value.trim().toLowerCase(); mount(body, regTable(d, openFile)); } });
  mount(body, regTable(d, openFile));
  return [
    h("div", { class: "fd-tabs", role: "tablist" }, tabs.map(([k, l, n]) => h("button", { type: "button", role: "tab", "aria-selected": String(V.tab === k), class: V.tab === k ? "on" : "",
      onclick: () => { V.tab = k; V.filter = ""; rerender(); } }, l, h("span", { class: "n" }, fmtNum(n))))),
    h("div", { class: "fd-tools" }, search, filters.map(([k, l]) => h("button", { type: "button", class: "fchip" + (V.filter === k ? " on" : ""), onclick: () => { V.filter = k; rerender(); } }, l))),
    body,
  ];
}

const hit = (...parts) => !V.q || parts.join(" ").toLowerCase().includes(V.q);
const shortSha = (s) => (s ? s.slice(0, 12) + "…" + s.slice(-6) : "");
const ago = (t) => (t ? relTime(t) : "–");

function regTable(d, openFile) {
  let head = [], rows = [];
  const empty = (t) => h("tr", null, h("td", { colspan: head.length, class: "empty" }, t));
  if (V.tab === "files") {
    head = [_("Datei"), _("Typ"), _("Größe"), _("Muster"), _("Ziele"), _("Quellen"), _("Angreifer"), _("Zuletzt"), "URLhaus", _("MalwareBazaar")];
    rows = d.files.filter((f) => hit(f.sha256, f.name, f.type, f.arch, f.patterns.join(" "), f.sources.join(" ")))
      .filter((f) => V.filter === "malware" ? f.malware : V.filter === "open" ? f.malware && !f.urlhaus : V.filter === "error" ? f.urlhaus === "error" || f.bazaar === "error" : true)
      .map((f) => h("tr", { class: "click" + (V.sel === f.sha256 ? " sel" : ""), tabindex: 0, onclick: () => openFile(f.sha256), onkeydown: (e) => { if (e.key === "Enter") openFile(f.sha256); } },
        h("td", null, h("div", { class: "fd-strong" }, f.name || _("(ohne Namen)")), h("div", { class: "fd-hash" }, shortSha(f.sha256))),
        h("td", null, f.missing ? h("span", { class: "muted" }, f.missing) : [f.type || "–", h("div", { class: "muted small" }, [f.arch, f.bits ? f.bits + _(" Bit") : "", f.packed, f.static ? _("statisch") : ""].filter(Boolean).join(" · "))]),
        h("td", { class: "num" }, f.size ? fmtBytes(f.size) : "–"),
        h("td", null, f.patterns.length ? f.patterns.slice(0, 3).map((p) => h("span", { class: "chip" }, p)) : h("span", { class: "muted" }, "–")),
        h("td", { class: "num" }, f.iocs || "–"), h("td", { class: "num" }, f.sources.length), h("td", { class: "num" }, f.ips.length),
        h("td", { class: "muted" }, ago(f.last)), h("td", null, stBadge(f.urlhaus || "")), h("td", null, stBadge(f.bazaar || ""))));
    if (!rows.length) rows = [empty(d.files.length ? _("Nichts passt zum Filter.") : _("Im Zeitraum keine Dateien. Cowrie-Downloads und mit „Dateien sammeln“ geholte Dateien erscheinen hier."))];
  } else if (V.tab === "urls") {
    head = [_("Adresse"), _("Benutzt"), _("Angreifer"), _("Geholt"), _("Datei"), "URLhaus", _("Erstmals"), _("Zuletzt")];
    const flt = {
      fetched: (u) => u.fetch === "ok", malware: (u) => u.malware, reported: (u) => u.urlhaus === "ok" || u.urlhaus === "error",
      accepted: (u) => u.urlhaus === "ok", rejected: (u) => u.urlhaus === "error", wait: (u) => u.urlhaus === "wait",
    }[V.filter] || (() => true);
    rows = d.urls.filter(flt).filter((u) => hit(u.url, u.sha256, u.ips.join(" "))).map((u) => h("tr", { class: u.sha256 ? "click" : "", onclick: u.sha256 ? () => openFile(u.sha256) : null },
      h("td", { class: "mono wrap" }, u.url, h("div", { class: "muted small" }, u.services.join(", "))),
      h("td", { class: "num" }, fmtNum(u.uses) + "×"),
      h("td", null, u.ips.slice(0, 2).map((ip) => h("div", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(ip), onclick: (e) => e.stopPropagation() }, ip))), u.n_ips > 2 ? h("span", { class: "muted small" }, `+${u.n_ips - 2}`) : null),
      h("td", null, u.fetch === "ok" ? stBadge("ok", _("geholt")) : u.fetch === "error" ? stBadge("error", u.fetch_error || _("Fehler")) : h("span", { class: "muted" }, _("nicht versucht"))),
      h("td", null, u.sha256 ? [h("span", { class: "fd-hash" }, shortSha(u.sha256)), u.malware ? h("div", null, h("span", { class: "chip warn" }, _("Schadsoftware"))) : null] : h("span", { class: "muted" }, "–")),
      h("td", { title: u.note || "" }, stBadge(u.urlhaus || "", u.urlhaus === "wait" ? u.note : undefined)),
      h("td", { class: "muted" }, fmtDateTime(u.first)), h("td", { class: "muted" }, ago(u.last))));
    if (!rows.length) rows = [empty(_("Keine Nachlade-Adressen in diesem Filter."))];
  } else if (V.tab === "attackers") {
    head = [_("Angreifer"), _("Herkunft"), _("Adressen"), _("Dateien"), _("AbuseIPDB"), _("Erstmals"), _("Zuletzt")];
    rows = d.attackers.filter((a) => hit(a.ip, a.as_org, a.country)).filter((a) => V.filter === "files" ? a.files : V.filter === "open" ? !a.abuse || a.abuse === "dry" : true)
      .map((a) => h("tr", null,
        h("td", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(a.ip) }, a.ip)),
        h("td", null, cc(a.country), " ", h("span", { class: "muted" }, a.as_org || "")),
        h("td", { class: "num" }, a.urls), h("td", { class: "num" }, a.files || "–"),
        h("td", { title: a.note || "" }, stBadge(a.abuse || "", a.abuse === "ok" ? _("gemeldet") : a.abuse === "dry" ? _("würde melden") : a.abuse === "wait" ? a.note : undefined)),
        h("td", { class: "muted" }, fmtDateTime(a.first)), h("td", { class: "muted" }, ago(a.last))));
    if (!rows.length) rows = [empty(_("Keine Angreifer mit Nachlade-Adressen im Zeitraum."))];
  } else if (V.tab === "infra") {
    head = [_("Art"), _("Wert"), _("In Dateien"), ""];
    const byName = Object.fromEntries(d.files.map((f) => [f.sha256, f]));
    rows = d.infra.filter((x) => hit(x.value, x.kind)).map((x) => h("tr", null,
      h("td", null, h("span", { class: "chip" }, KIND[x.kind] || x.kind)),
      h("td", { class: "mono wrap" }, x.value),
      h("td", null, x.files.slice(0, 4).map((s) => h("button", { type: "button", class: "btn small", onclick: () => openFile(s, "ziele") }, (byName[s] && byName[s].name) || shortSha(s)))),
      h("td", null, h("a", { class: "small", href: attSearch(x.value), title: _("Sucht über den ganzen gespeicherten Zeitraum in Befehlen, Adressen und entschlüsselten Inhalten") }, _("In Angriffen suchen")))));
    if (!rows.length) rows = [empty(_("In den untersuchten Dateien stehen keine Adressen, Pools oder Wallets."))];
    rows.unshift(h("tr", null, h("td", { colspan: 4, class: "muted small" }, _("Ziele, die in den Dateien stehen (Steuerserver, weitere Adressen, Mining-Pools, Wallets). Sie werden nie aufgerufen und nie gemeldet."))));
  } else if (V.tab === "ai") {
    head = [_("Zeit"), _("Angreifer"), _("Art"), _("Eingabe des Angreifers"), _("Antwort an den Angreifer")];
    rows = d.ai.filter((x) => hit(x.ip, x.input, x.output)).map((x) => h("tr", null,
      h("td", { class: "muted num" }, fmtDateTime(x.t)),
      h("td", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(x.ip) }, x.ip)),
      h("td", null, x.kind === "web" ? _("Web") : _("Shell"), x.cached ? h("div", { class: "muted small" }, _("aus dem Speicher")) : null),
      h("td", { class: "mono wrap" }, x.input),
      h("td", null, outCell(x.output))));
    if (!rows.length) rows = [empty(_("Im Zeitraum keine Antworten des Sprachmodells an Angreifer (Einstellungen → Auswertung und KI → Sprachmodell-Antworten)."))];
  } else if (V.tab === "skip") {
    head = [_("Adresse"), _("Grund"), _("Benutzt"), _("Angreifer"), _("Zuletzt")];
    rows = d.skipped.filter((u) => hit(u.url, u.why)).map((u) => h("tr", null,
      h("td", { class: "mono wrap" }, u.url), h("td", null, u.why), h("td", { class: "num" }, fmtNum(u.uses) + "×"),
      h("td", null, u.ips.slice(0, 2).map((ip) => h("div", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(ip) }, ip)))),
      h("td", { class: "muted" }, ago(u.last))));
    for (const s of d.fetch_skips || []) {
      if (hit(s.url, s.reason)) rows.push(h("tr", null, h("td", { class: "mono wrap" }, s.url), h("td", null, s.reason), h("td", { class: "muted" }, "–"), h("td", { class: "muted" }, "–"), h("td", { class: "muted" }, ago(s.time))));
    }
    if (!rows.length) rows = [empty(_("Nichts verworfen."))];
  }
  return h("table", { class: "fd-reg" }, h("thead", null, h("tr", null, head.map((t) => h("th", null, t)))), h("tbody", null, rows));
}

// Link zur Seite Angriffe: über alles Gespeicherte (sonst gilt der zuletzt gewählte Zeitraum,
// oft 24 Stunden, und ältere Funde liefern nichts); in Anführungszeichen als ein Suchbegriff.
const attSearch = (v) => "#/attacks?range=all&q=" + encodeURIComponent('"' + String(v).replace(/"/g, "") + '"');

// Antwort des Sprachmodells: drei Zeilen als Vorschau, umgebrochen; Klick zeigt alles.
function outCell(text) {
  const t = String(text || "");
  if (!t) return h("span", { class: "muted" }, _("leer (404 vom Server)"));
  const box = h("div", { class: "fd-out", title: _("Klicken zeigt die ganze Antwort") }, t);
  const long = t.length > 220 || t.split("\n").length > 4;
  if (!long) { box.classList.add("open"); return box; }
  const more = h("button", { type: "button", class: "linklike small" }, _("ganz zeigen"));
  const toggle = () => { const on = box.classList.toggle("open"); more.textContent = on ? _("einklappen") : _("ganz zeigen"); };
  box.addEventListener("click", toggle);
  more.addEventListener("click", toggle);
  return h("div", null, box, more);
}

// ---------- Fallakte ----------
async function fileCase(box, sha, ctx) {
  box.hidden = false;
  mount(box, h("p", { class: "muted" }, _("Lade Fallakte …")));
  let d;
  try { d = await api("funde/file?sha=" + encodeURIComponent(sha)); } catch (e) { mount(box, h("div", { class: "msg err" }, e.message)); return; }
  if (!ctx.current()) return;
  const f = d.file, si = d.info;
  const subs = [["inhalt", _("Inhalt")], ["stufen", d.stages.length ? _`Nachlade-Stufen (${d.stages.length})` : _("Herkunft")], ["ziele", _("Eingebettete Ziele")],
    ["netz", _("Verknüpfungen")], ["protokoll", _`Prüfprotokoll (${d.audit.length})`], ["extern", _("Externe Daten")], ["ki", _`KI-Antworten (${d.ai.length})`]];
  const body = h("div");
  const nav = h("div", { class: "fd-subtabs", role: "tablist" });
  const show = (k) => {
    V.sub = k;
    mount(nav, subs.map(([s, l]) => h("button", { type: "button", role: "tab", "aria-selected": String(s === k), class: s === k ? "on" : "", onclick: () => show(s) }, l)));
    mount(body, caseBody(k, d));
  };
  const facts = [
    ["SHA-256", h("span", { class: "fd-hash" }, sha)], [_("Typ"), si ? si.type : f.missing || "–"], [_("Plattform"), si && si.arch ? [si.arch, si.bits ? si.bits + _(" Bit") : "", si.endian].filter(Boolean).join(" · ") : "–"],
    [_("Größe"), si ? fmtNum(si.size) + _(" Byte") : "–"], [_("Gepackt"), si && si.packed ? si.packed : _("nicht erkannt")], [_("Erstmals"), f.first ? fmtDateTime(f.first) : "–"],
    [_("Zuletzt"), ago(f.last)], [_("Sitzungen"), f.sessions || "–"], [_("Angreifer"), f.ips.length], [_("Quellen"), f.sources.length],
  ];
  mount(box,
    h("div", { class: "fd-title" }, h("span", { class: "fd-kicker" }, _("Fallakte · Datei")), h("h2", null, f.name || shortSha(sha)),
      f.malware ? h("span", { class: "chip warn" }, _("Schadsoftware")) : null, f.patterns.slice(0, 4).map((p) => h("span", { class: "chip" }, p)),
      h("div", { class: "grow" }),
      h("a", { class: "btn small", href: "#/attacks?q=" + encodeURIComponent(sha) }, _("Angriffe mit dieser Datei")),
      h("button", { type: "button", class: "btn small", onclick: () => { box.hidden = true; history.replaceState(null, "", "#/funde"); } }, _("Schließen"))),
    h("div", { class: "fd-facts" }, facts.map(([k, v]) => h("div", null, h("div", { class: "k" }, k), h("div", { class: "v" }, v)))),
    si && si.hash_mismatch ? h("div", { class: "msg warn" }, _("Der Inhalt passt nicht zum Hash im Dateinamen: Die Datei wurde nachträglich verändert.")) : null,
    nav, body);
  show(subs.some(([s]) => s === V.sub) ? V.sub : "inhalt");
}

function caseBody(k, d) {
  const f = d.file, si = d.info;
  if (k === "inhalt") {
    const left = d.script ? h("div", { class: "fd-box" }, h("h3", null, _("Inhalt"), h("span", { class: "r" }, _`${d.script.length} Zeilen · nur als Text, nie ausgeführt · Adressen markiert`)), si ? explainSlot({ hash: si.sha256 }) : null, codeBox(d.script))
      : si ? programBox(si.sha256 || f.sha256)
      : h("div", { class: "fd-box" }, h("h3", null, _("Inhalt")), h("p", { class: "muted", style: { margin: 0 } }, _("Die Datei liegt nicht (mehr) vor: ") + (f.missing || _("unbekannt")) + "."));
    return h("div", { class: "fd-cols" }, left, h("div", { class: "fd-side" },
      h("div", { class: "fd-box" }, h("h3", null, _("Einordnung")), h("p", { style: { margin: 0 } }, summarize(d))),
      h("div", { class: "fd-box" }, h("h3", null, _("Erkannte Muster")), f.patterns.length ? h("div", { class: "fd-chips" }, f.patterns.map((p) => h("span", { class: "chip" }, p))) : h("span", { class: "muted" }, _("keine"))),
      h("div", { class: "fd-box" }, h("h3", null, _("Merkmale")), h("dl", { class: "fd-kv" },
        dl(_("Format"), si ? si.type : "–"), si && si.interpreter ? dl(_("Interpreter"), h("span", { class: "mono" }, si.interpreter)) : null,
        dl(_("Plattform"), si && si.arch ? si.arch + (si.static ? _(", statisch gelinkt") : "") : "–"), dl(_("Zeichenketten"), si ? fmtNum(si.strings) : "–"),
        si && si.truncated ? dl(_("Untersucht"), _("nur der Anfang (Datei sehr groß)")) : null,
        d.quarantine ? dl(_("Geholt"), [fmtDateTime(d.quarantine.fetched), _(" von "), h("span", { class: "mono" }, d.quarantine.host || "?"), d.quarantine.content_type ? " · " + d.quarantine.content_type : ""]) : dl(_("Geholt"), _("von Cowrie beim Angriff")),
        dl(_("Ablage"), _("Quarantäne bzw. Cowrie-Downloads; nicht ausführbar, nie über die Web-UI"))))));
  }
  if (k === "stufen") {
    const src = h("div", { class: "fd-box" }, h("h3", null, _("Woher die Datei kam"), h("span", { class: "r" }, `${plural(d.sources.length, "Adresse", "Adressen")}`)),
      d.sources.length ? h("table", { class: "fd-mini" }, h("thead", null, h("tr", null, [_("Adresse"), _("Benutzt"), _("Angreifer"), _("Zuletzt"), "URLhaus"].map((t) => h("th", null, t)))),
        h("tbody", null, d.sources.map((u) => h("tr", null, h("td", { class: "mono wrap" }, u.url, h("div", null, h("a", { class: "small", href: attSearch(u.url) }, _("Angriffe mit dieser Adresse")))), h("td", { class: "num" }, u.uses ? fmtNum(u.uses) + "×" : "–"),
          h("td", { class: "num" }, u.n_ips || "–"), h("td", { class: "muted" }, ago(u.last)), h("td", { title: u.note || "" }, stBadge(u.urlhaus || "")))))) : h("div", { class: "muted" }, _("Keine Adresse bekannt (z. B. per SFTP hochgeladen).")));
    if (!d.stages.length) return src;
    const got = d.stages.filter((s) => s.fetch === "ok").length;
    return h("div", { class: "stack" }, src, h("div", { class: "fd-box" }, h("h3", null, _("Nachlade-Stufen"), h("span", { class: "r" }, _`Adressen in der Datei · ${got} geholt`)),
      h("table", { class: "fd-mini" }, h("thead", null, h("tr", null, [_("Adresse"), _("Benutzt"), _("Holen"), _("Datei"), "URLhaus"].map((t) => h("th", null, t)))),
        h("tbody", null, d.stages.map((s) => h("tr", { class: s.sha256 ? "click" : "", onclick: s.sha256 ? () => openOther(s.sha256) : null },
          h("td", { class: "mono wrap" }, s.url),
          h("td", { class: "num" }, s.seen ? fmtNum(s.seen) + "×" : h("span", { class: "muted" }, _("nie"))),
          h("td", null, s.why ? stBadge("skipped", _("nie: ") + s.why) : s.fetch === "ok" ? stBadge("ok", _("geholt")) : s.fetch === "error" ? stBadge("error", s.error || _("Fehler")) : h("span", { class: "muted" }, s.seen ? _("nicht versucht") : _("nicht benutzt, nicht geholt"))),
          h("td", null, s.sha256 ? [h("span", { class: "fd-hash" }, shortSha(s.sha256)), h("div", { class: "muted small" }, [s.type, s.arch].filter(Boolean).join(" · "))] : "–"),
          h("td", null, stBadge(s.urlhaus || ""))))))),
      h("p", { class: "muted small" }, _("Der Hive holt nur Adressen, die ein Angreifer wirklich benutzt hat, nie die aus einer Datei. Platzhalter wie $a stehen hier so, wie sie in der Datei stehen.")));
  }
  if (k === "ziele") {
    const list = [];
    if (si) {
      for (const [kind, vals] of [["url", si.urls], ["ip", si.ips], ["pool", si.pools], ["wallet", si.wallets], ["tmpl", d.url_templates]]) for (const v of vals || []) list.push([kind, v]);
    }
    return h("div", { class: "fd-box" }, h("h3", null, _("Eingebettete Ziele"), h("span", { class: "r" }, _("aus Zeichenketten und Inhalt der Datei"))),
      list.length ? list.map(([kind, v]) => h("div", { class: "fd-ioc" }, h("span", { class: "t" }, KIND[kind]), h("span", { class: "mono wrap" }, v),
        kind === "tmpl" ? h("span", { class: "small muted", title: _("Der Host oder Pfad enthält eine Shell-Variable; erst das Skript setzt die echte Adresse ein.") }, _("mit Variablen"))
          : h("a", { class: "small", href: attSearch(v), title: _("Sucht über den ganzen gespeicherten Zeitraum in Befehlen, Adressen und entschlüsselten Inhalten") }, _("In Angriffen suchen")))) : h("div", { class: "muted" }, si ? _("Keine Adressen, IPs, Pools oder Wallets gefunden.") : _("Datei nicht untersucht.")),
      h("p", { class: "muted small", style: { margin: "10px 0 0" } }, _("Eingebettete Ziele werden nie aufgerufen und nie gemeldet, nur angezeigt.")));
  }
  if (k === "netz") {
    return h("div", { class: "fd-cols" },
      h("div", { class: "fd-box" }, h("h3", null, _("Angreifer mit dieser Datei"), h("span", { class: "r" }, fmtNum(d.attackers.length))),
        d.attackers.length ? h("table", { class: "fd-mini" }, h("thead", null, h("tr", null, ["IP", _("Herkunft"), _("Adressen"), _("Dateien"), _("AbuseIPDB")].map((t) => h("th", null, t)))),
          h("tbody", null, d.attackers.map((a) => h("tr", null, h("td", null, h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(a.ip) }, a.ip)),
            h("td", null, cc(a.country), " ", h("span", { class: "muted small" }, a.as_org || "")), h("td", { class: "num" }, a.urls || "–"), h("td", { class: "num" }, a.files || "–"),
            h("td", { title: a.note || "" }, stBadge(a.abuse || "", a.abuse === "ok" ? _("gemeldet") : a.abuse === "dry" ? _("würde melden") : undefined)))))) : h("div", { class: "muted" }, _("unbekannt"))),
      h("div", { class: "fd-box" }, h("h3", null, _("Weitere Dateien vom selben Server"), h("span", { class: "r" }, fmtNum(d.same_host.length))),
        d.same_host.length ? h("table", { class: "fd-mini" }, h("tbody", null, d.same_host.map((x) => h("tr", { class: "click", onclick: () => openOther(x.sha256) },
          h("td", { class: "mono wrap" }, x.url), h("td", { class: "muted small" }, [x.type, x.arch].filter(Boolean).join(" · ")), h("td", { class: "fd-hash" }, shortSha(x.sha256)))))) : h("div", { class: "muted" }, _("keine"))));
  }
  if (k === "protokoll") {
    return h("div", { class: "fd-box" }, h("h3", null, _("Prüfprotokoll"), h("span", { class: "r" }, _("was den Hive verließ, wörtlich (ohne Schlüssel), und was zurückkam"))),
      d.audit.length ? h("div", { class: "fd-audit" }, d.audit.map((e) => h("div", { class: "e " + ((ST[e.status] || ["", "dry"])[1]) },
        h("div", { class: "h" }, h("span", { class: "muted num" }, e.status === "wait" ? _("jetzt") : fmtDateTime(e.time)), h("b", null, (PROV[e.kind] || [e.kind])[0]), stBadge(e.status),
          h("span", { class: "mono wrap small" }, e.subject)),
        e.detail ? h("div", { class: "small fd-detail" }, e.detail) : null,
        e.error ? h("div", { class: "small fd-errtext" }, e.error) : null,
        e.sent ? h("pre", { class: "fd-pre" }, e.sent) : null))) : h("div", { class: "muted" }, _("Noch nichts gemeldet oder versucht.")),
      h("p", { class: "muted small", style: { margin: "10px 0 0" } }, _("Einträge vor Version 0.9.5 haben keinen Wortlaut. DShield-Sendungen fassen alle Angreifer einer Stunde zusammen und stehen in den Einstellungen.")));
  }
  if (k === "extern") {
    const mb = d.external.malwarebazaar, uh = d.external.urlhaus || [];
    const kv = (obj) => h("dl", { class: "fd-kv" }, Object.entries(obj || {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && !v.length)).map(([k2, v]) => dl(k2, Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v))));
    const look = (label, path) => {
      const out = h("div", { class: "small muted" });
      return h("div", null, h("button", { type: "button", class: "btn small", onclick: async (e) => {
        e.target.disabled = true;
        out.textContent = _("frage nach …");
        try { const r = await api(path); mount(out, kv(r.data)); } catch (err) { out.textContent = err.message; }
        e.target.disabled = false;
      } }, label), out);
    };
    return h("div", { class: "fd-cols" },
      h("div", { class: "fd-box" }, h("h3", null, _("MalwareBazaar"), mb ? h("span", { class: "r" }, _("gespeichert ") + relTime(mb.at)) : null),
        mb ? kv(mb.data) : look(_("Jetzt bei MalwareBazaar nachschlagen"), "lookup/malwarebazaar?hash=" + f.sha256)),
      h("div", { class: "fd-box" }, h("h3", null, "URLhaus"),
        d.sources.map((u) => { const c = uh.find((x) => x.url === u.url); return h("div", { class: "fd-ext" }, h("div", { class: "mono wrap small" }, u.url), c ? kv(c.data) : look(_("Jetzt bei URLhaus nachschlagen"), "lookup/urlhaus?url=" + encodeURIComponent(u.url))); }),
        d.sources.length ? null : h("div", { class: "muted" }, _("Keine Adresse bekannt."))));
  }
  if (k === "ki") {
    return h("div", { class: "fd-box" }, h("h3", null, _("Antworten des Sprachmodells an diese Angreifer"), h("span", { class: "r" }, _("letzte 30 Tage"))),
      d.ai.length ? d.ai.map((x) => h("div", { class: "fd-ai" }, h("div", { class: "muted small" }, fmtDateTime(x.t), " · ", h("a", { class: "mono", href: "#/attacker/" + encodeURIComponent(x.ip) }, x.ip), " · ", x.kind === "web" ? _("Web") : _("Shell"), x.cached ? _(" · aus dem Speicher") : ""),
        h("div", { class: "q mono" }, x.input), h("div", { class: "a mono" }, x.output))) : h("div", { class: "muted" }, _("Keine Antworten des Sprachmodells an diese Angreifer.")),
      h("p", { class: "muted small", style: { margin: "10px 0 0" } }, _("Eine KI-Auswertung des ganzen Angriffs gibt es auf der Seite des Angreifers unter „Angriffsbericht“.")));
  }
  return null;
}

// openOther: andere Datei in der Fallakte öffnen (gleiche Ansicht, kein Neuladen der Liste)
function openOther(sha) {
  location.hash = "#/funde?f=" + sha;
}

function dl(k, v) { return [h("dt", null, k), h("dd", null, v)]; }

const URL_RE = /((?:https?|ftp|tftp):\/\/[^\s'"`;|&<>)]+)/g;
// markAddr: Adressen (und in Programmen auch IPs) als markierte Textstücke; nie als Link.
function markAddr(l, re = URL_RE) {
  const parts = [];
  let last = 0;
  for (const m of l.matchAll(re)) {
    if (m.index > last) parts.push(l.slice(last, m.index));
    parts.push(h("span", { class: "u" }, m[0]));
    last = m.index + m[0].length;
  }
  parts.push(l.slice(last));
  return parts;
}

function codeBox(lines) {
  return h("div", { class: "fd-code" }, lines.map((l) => h("div", { class: /^\s*#/.test(l) ? "c" : "" }, markAddr(l))));
}

// ---------- Programme lesbar (hive/program.go) ----------
// Nur Metadaten und Zeichenketten aus der statischen Auswertung, alles als Text. Die Datei
// selbst verlässt den Hive nie und wird nie ausgeführt.
const STR_RE = /((?:https?|ftp|tftp):\/\/[^\s'"`;|&<>)]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b)/g;
const PROG = new Map(); // sha → Auswertung (bleibt beim Wechsel der Reiter)
const STR_SHOW = 400;

function programBox(sha) {
  const box = h("div", { class: "fd-box fd-prog" }, h("h3", null, _("Inhalt")), h("p", { class: "muted", style: { margin: 0 } }, _("Werte das Programm statisch aus (Zeichenketten, Kopfdaten) …")));
  const render = (p) => mount(box, programView(p, sha));
  if (PROG.has(sha)) render(PROG.get(sha));
  else api("funde/program?sha=" + encodeURIComponent(sha)).then((p) => { PROG.set(sha, p); render(p); })
    .catch((e) => mount(box, h("h3", null, _("Inhalt")), h("div", { class: "msg err" }, e.message)));
  return box;
}

const hexOff = (o) => "0x" + Number(o || 0).toString(16).padStart(6, "0");

function strRow(x) {
  return h("div", { class: "fd-str" + (x.tag ? " hit" : "") },
    h("span", { class: "o", title: _("Stelle in der Datei") }, hexOff(x.o)),
    h("span", { class: "t" }, markAddr(x.t, STR_RE)),
    x.e === "u16" ? h("span", { class: "chip" }, "UTF-16") : x.e === "xor" ? h("span", { class: "chip" }, _("entschlüsselt")) : null,
    x.tag && x.tag !== "entschlüsselt" ? h("span", { class: "chip warn" }, x.tag.replace(/^entschlüsselt\s*/, "")) : null);
}

function strList(items, max = STR_SHOW) {
  return h("div", { class: "fd-strs" }, items.slice(0, max).map(strRow),
    items.length > max ? h("div", { class: "muted small", style: { padding: "4px 8px" } }, _`… ${fmtNum(items.length - max)} weitere; Filter nutzen`) : null);
}

function fold(title, open, ...kids) {
  return h("details", { class: "fd-fold", open }, h("summary", null, title), ...kids);
}

function programView(p, sha) {
  const e = p.elf, groups = p.groups || [];
  const all = groups.flatMap((g) => g.items).sort((a, b) => a.o - b.o);
  const shown = all.length, more = groups.reduce((n, g) => n + (g.more || 0), 0);
  const out = [h("h3", null, _("Inhalt"), h("span", { class: "r" }, _`statisch ausgewertet · nie ausgeführt · ${fmtNum(p.strings)} Zeichenketten · Adressen markiert`)),
    explainSlot({ hash: sha })];
  if (p.truncated) out.push(h("div", { class: "msg warn" }, _("Sehr große Datei: untersucht wurde nur der Anfang.")));
  if (e) {
    out.push(h("h4", { class: "fd-h4" }, _("Übersicht")), h("dl", { class: "fd-kv" },
      dl(_("Format"), `ELF ${e.bits} Bit · ${e.endian}` + (e.osabi ? ` · ${e.osabi}` : "")),
      dl(_("Architektur"), e.arch || "–"), dl(_("Art"), e.kind || "–"), dl(_("Einsprungpunkt"), h("span", { class: "mono" }, e.entry || "–")),
      dl(_("Bindung"), e.static ? _("statisch gelinkt (bringt alles mit, läuft ohne Bibliotheken)") : [_("dynamisch"), e.interpreter ? [_(" · Interpreter "), h("span", { class: "mono" }, e.interpreter)] : ""]),
      dl(_("Symbole"), e.stripped ? _("entfernt (gestrippt)") : _`vorhanden (${fmtNum((e.symbols || []).length)} Funktionsnamen)`),
      dl(_("Packer"), e.packer ? h("b", null, e.packer + _(" – der eigentliche Code ist komprimiert; lesbar ist vor allem der Entpacker")) : _("nicht erkannt")),
      (e.libraries || []).length ? dl(_("Bibliotheken"), h("span", { class: "mono" }, e.libraries.join(", "))) : null));
    if ((e.notes || []).length) out.push(h("div", { class: "msg warn" }, _("Auffällig: ") + e.notes.join(" · ")));
  }
  const x = p.xor;
  if (x) {
    out.push(h("h4", { class: "fd-h4" }, _`Entschlüsselte Mirai-Tabelle (${x.strings.length})`),
      h("p", { class: "muted small", style: { margin: "0 0 6px" } }, _`Ein-Byte-XOR mit Schlüssel ${x.key_hex}`,
        x.classic ? _(" – wie im veröffentlichten Mirai-Quelltext (0xDEADBEEF zusammengefaltet).") : _(" – eine Variante mit eigenem Schlüssel."),
        _` Erkannt an: ${x.marks.join(", ")}. Statisch entschlüsselt, nichts ausgeführt.`),
      strList(x.strings.map((s) => ({ ...s, e: "" })), 300));
  }
  const hits = groups.filter((g) => g.key !== "rest");
  if (hits.length) {
    out.push(h("h4", { class: "fd-h4" }, _("Auffällige Zeichenketten")));
    for (const g of hits) out.push(fold(`${g.label} (${fmtNum(g.items.length)}${g.more ? " +" + fmtNum(g.more) : ""})`, g.key !== "pfade", strList(g.items)));
  } else if (!x) out.push(h("p", { class: "muted" }, _("Keine auffälligen Zeichenketten gefunden (gepackt oder verschleiert?).")));
  // alle Zeichenketten, filterbar
  const list = h("div");
  const inp = h("input", { type: "search", placeholder: _("Zeichenketten filtern …"), "aria-label": _("Zeichenketten filtern"), class: "fd-filter" });
  const apply = () => {
    const q = inp.value.trim().toLowerCase();
    mount(list, strList(q ? all.filter((s) => s.t.toLowerCase().includes(q) || (s.tag || "").toLowerCase().includes(q)) : all));
  };
  inp.oninput = apply;
  apply();
  out.push(fold(_`Alle Zeichenketten (${fmtNum(shown)}${more ? _`, ${fmtNum(more)} weitere nicht gespeichert` : ""})`, false, inp, list));
  if (e && (e.segments || []).length) {
    out.push(fold(_`Segmente (${e.segments.length})`, false, h("div", { class: "fd-scroll" }, h("table", { class: "fd-mini" },
      h("thead", null, h("tr", null, [_("Typ"), _("Rechte"), _("Adresse"), _("Offset"), _("Größe Datei"), _("Größe Speicher")].map((t) => h("th", null, t)))),
      h("tbody", null, e.segments.map((s) => h("tr", null, h("td", null, s.type), h("td", { class: "mono", title: _("R = lesbar, W = beschreibbar, X = ausführbar") }, s.flags),
        h("td", { class: "mono" }, s.vaddr), h("td", { class: "mono" }, hexOff(s.offset)), h("td", { class: "num" }, fmtNum(s.filesz)), h("td", { class: "num" }, fmtNum(s.memsz)))))))));
  }
  if (e && (e.sections || []).length) {
    out.push(fold(_`Sections (${e.sections.length})`, false, h("div", { class: "fd-scroll" }, h("table", { class: "fd-mini" },
      h("thead", null, h("tr", null, [_("Name"), _("Typ"), _("Rechte"), _("Adresse"), _("Größe")].map((t) => h("th", null, t)))),
      h("tbody", null, e.sections.map((s) => h("tr", null, h("td", { class: "mono" }, s.name || "–"), h("td", null, s.type),
        h("td", { class: "mono", title: _("A = geladen, W = beschreibbar, X = ausführbar") }, s.flags || "–"), h("td", { class: "mono" }, s.addr), h("td", { class: "num" }, fmtNum(s.size)))))))));
  }
  if (e && ((e.imports || []).length || (e.symbols || []).length)) {
    out.push(fold(_("Importierte Funktionen und Symbole"), false,
      (e.imports || []).length ? h("div", null, h("div", { class: "muted small" }, _("Importiert")), h("pre", { class: "fd-pre" }, e.imports.join("\n"))) : null,
      (e.symbols || []).length ? h("div", null, h("div", { class: "muted small" }, _("Funktionsnamen")), h("pre", { class: "fd-pre" }, e.symbols.join("\n"))) : null));
  }
  if ((p.hex || []).length) out.push(fold(_`Hex-Ansicht (erste ${fmtNum(p.hex.length * 16)} Byte)`, false, h("pre", { class: "fd-pre fd-hex" }, p.hex.join("\n"))));
  return out;
}

// summarize: kurze Einordnung aus den Merkmalen (feste Regeln, kein Sprachmodell)
function summarize(d) {
  const f = d.file, si = d.info;
  if (!si) return _("Die Datei liegt nicht (mehr) vor; bekannt sind nur Hash und Herkunft.");
  const s = [];
  if (roh(si, "type") === "Skript") s.push(_`Ein Skript (${si.interpreter || _("Shell")})`);
  else if (si.type) s.push(_`Dateityp ${si.type}` + (si.arch ? _` für ${si.arch}` : ""));
  if (si.packed) s.push(_`gepackt mit ${si.packed}`);
  if (si.static) s.push(_("statisch gelinkt (läuft ohne Bibliotheken, typisch für Botnetze auf Routern)"));
  let t = s.join(", ") + ".";
  if (d.stages.length) t += _` Es enthält ${plural(d.stages.length, "weitere Adresse", "weitere Adressen")}; ${d.stages.filter((x) => x.fetch === "ok").length} davon hat der Hive geholt.`;
  if ((si.pools || []).length || (si.wallets || []).length) t += _(" Mining-Pool bzw. Wallet deuten auf einen Krypto-Miner.");
  if ((si.ips || []).length) t += _` Eingebettete IP-Adressen: ${si.ips.slice(0, 3).join(", ")}.`;
  if (f.ips.length) t += _` Geladen von ${plural(f.ips.length, "Angreifer", "Angreifern")} in ${plural(f.sessions || 0, "Sitzung", "Sitzungen")}.`;
  return t;
}
