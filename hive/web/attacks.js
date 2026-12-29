// Angriffe statt Ereignisse: Ereignisse einer IP werden zu Angriffen gebündelt
// (Lücke unter 15 Minuten, siehe hive/attacks.go). Karte je Angriff mit Stufe,
// vermuteter Art, Zusammenfassung und Zeitstreifen; kompakte Zeile fürs Dashboard.
import { LOCALE, _ } from "./i18n.js";
import { roh } from "./serverfelder.js";
import { h, mount, api, fmtNum, fmtTime, fmtDur, toMs, relTime, flag, store, fmtClock, fmtClockDay, fmtSpan, plural, credText, activeBadge, ACTIVE_MS, ACTIVE_TITLE, eingabe, fmtKomma, hinweis } from "./dom.js";
import { svcName, svcColor, countryName } from "./charts.js";
import { header, card, TYPE_NAME, rangePicker, rangeOK, liveActiveCount, liveStatFns } from "./app.js";
import { briefBox, loadBriefs, aiSearch } from "./ai.js";

export const STUFE = [_("Abtasten"), _("Versuche"), _("Login angenommen"), _("Befehle ausgeführt"), _("Datei nachgeladen")];
export const STUFE_KURZ = [_("Scan"), _("Versuche"), _("Login ok"), _("Befehle"), _("Download")];
export const sevColor = (n) => `var(--sev${n})`;
const TYPCOL = { connect: "var(--other)", client_version: "var(--other)", tls: "var(--other)", fingerprint: "var(--other)",
  login: "var(--sev1)", request: "var(--s2)", payload: "var(--s7)", command: "var(--sev3)", click: "var(--s2)", download: "var(--sev4)", tty: "var(--sev3)", ai_reply: "var(--s7)",
  condensed: "var(--sev1)" };
// Dauer-Brute-Force (hive/bruteforce.go): Erklärung für Merkmal und Filter
export const BRUTE_TITLE = _("Dauer-Brute-Force: sehr viele Logins über lange Zeit, meist mit demselben Client. Ab der Erkennung speichert der Hive fehlgeschlagene Logins und Verbindungen nur noch gesammelt; Zähler je Kombination, angenommene Logins und alles danach bleiben vollständig (Einstellungen → Honeypot → Dauer-Brute-Force).");
// Drossel und Sperren der Firewall (hive/brutebans.go); jede Antwort von /api/attacks bringt
// den Stand mit, noteBrute merkt ihn sich für die Hinweise an aktiven Dauer-Brute-Forcern.
const bruteState = { limit: null, bans: {} };
export function noteBrute(d) {
  if (!d) return;
  // zusammengehörige IPs (hive/related.go) an die Angriffe hängen
  if (d.groups && d.attacks) for (const a of d.attacks) a.group = d.groups[a.ip] || null;
  if (d.brute_limit) bruteState.limit = d.brute_limit;
  if (d.brute_bans) Object.assign(bruteState.bans, d.brute_bans);
}
// Dezentes Merkmal: gehört vermutlich mit anderen IPs zusammen (Einzelheiten auf der Angreiferseite)
export function groupBadge(a) {
  const g = a.group;
  if (!g || g.n_ips < 2) return null;
  return h("a", { class: "badge group", href: "#/attacker/" + encodeURIComponent(a.ip),
    title: _`Gehört vermutlich zu einer Gruppe von ${g.n_ips} IPs: ${(g.reasons || []).join("; ")}` }, _`Gruppe · ${g.n_ips} IPs`);
}

// Hinweis für einen gerade aktiven Dauer-Brute-Forcer, z. B.
// "Dauer-Brute-Force · wird gedrosselt (6/min) · gesperrt bis 14:05"
export function bruteHint(a) {
  if (!a.brute || Date.now() - a.last > ACTIVE_MS) return null;
  const l = bruteState.limit, until = bruteState.bans[a.ip];
  const parts = [_("Dauer-Brute-Force")];
  let title = BRUTE_TITLE;
  if (!l || !l.enabled) {
    parts.push(_("keine Drossel eingestellt"));
    title = _("Die Drossel lässt sich unter Einstellungen → Honeypot → Dauer-Brute-Force einschalten.");
  } else if (l.platform !== "pi") {
    parts.push(_`Drossel eingestellt (${l.rate}/min, Firewall des Hosts)`, _("Status je IP unbekannt"));
    title = l.note || title;
  } else {
    parts.push(_`wird gedrosselt (${l.rate}/min, Spitze ${l.burst})`);
    if (until && until > Date.now()) parts.push(_`gesperrt bis ${fmtClockDay(until)}`);
    else if (l.known) parts.push(l.ban_minutes ? _("zurzeit nicht gesperrt") : _("ohne Sperre"));
    else parts.push(_("Status je IP unbekannt"));
    title = l.known ? _("Stand der Sperrliste der Firewall, höchstens eine Minute alt.") : (l.note || _("Ob diese IP gerade gesperrt ist, sieht der Hive nicht."));
  }
  return h("div", { class: "brute-hint" + (until && until > Date.now() ? " banned" : ""), title }, parts.join(" · "));
}

// Top-Listen ohne Dauer-Brute-Force (hive/brutetop.go, nobrute=1): Standard, im Browser umschaltbar.
// Abgezogen wird alles von IPs, die als Dauer-Brute-Force markiert sind, auch rückwirkend.
export const bruteStatsParam = () => (store("statsBrute") === "1" ? "" : "&nobrute=1");
export function bruteStatsNote(onChange) {
  const hidden = store("statsBrute") !== "1";
  return h("p", { class: "muted brute-stats", title: _("Ausgeblendet wird alles von IPs, die als Dauer-Brute-Force markiert sind (Einstellungen → Honeypot → Dauer-Brute-Force), auch was sie vor der Erkennung versuchten. Die Rohdaten bleiben vollständig.") },
    hidden ? _("Ohne Dauer-Brute-Force · ") : _("Mit Dauer-Brute-Force · "),
    h("button", { class: "linklike", onclick: () => { store("statsBrute", hidden ? "1" : "0"); onChange(); } }, hidden ? _("einblenden") : _("ausblenden")));
}

const RANGES = [["1h", _("1 Std")], ["24h", _("24 Std")], ["7d", _("7 Tage")], ["30d", _("30 Tage")], ["90d", _("90 Tage")], ["all", _("Alles")]];

// Kurzfassung in einer Zeile
export function summary(a) {
  const c = a.counts || {}, p = [];
  if (c.login) p.push(`${plural(c.login, "Login-Versuch", "Login-Versuche")}`);
  if (a.success) p.push(_("Login angenommen"));
  const web = !a.services.every((s) => s === "sip" || s === "dns");
  if (c.request) p.push(web ? `${plural(c.request, "Web-Anfrage", "Web-Anfragen")}` : `${plural(c.request, "Anfrage", "Anfragen")}`);
  if (c.forward) p.push(`${plural(c.forward, "Weiterleitungsversuch", "Weiterleitungsversuche")} (SSH-Tunnel)`);
  if (c.payload) p.push(`${fmtNum(c.payload)}× Daten`);
  if (c.command) p.push(_`${plural(c.command, "Befehl", "Befehle")} ausgeführt`);
  const proto = (c.proto_command || 0) + (c.probe_command || 0);
  if (proto) p.push(`${plural(proto, "Protokoll-Befehl", "Protokoll-Befehle")}`);
  if (c.prompt) p.push(_`${fmtNum(c.prompt)}× Befehle an der Login-Abfrage`);
  if (c.tls_plain) p.push(_("TLS-Handshake am Klartext-Port"));
  if (c.foreign) p.push(_`${fmtNum(c.foreign)}× HTTP oder Binärdaten an fremdem Port`);
  if (c.download) p.push(`${plural(c.download, "Download", "Downloads")}`);
  if (c.ai_reply) p.push(_`${fmtNum(c.ai_reply)}× von der KI beantwortet`);
  if (c.click) p.push(_`${fmtNum(c.click)}× auf den VNC-Desktop geklickt`);
  if (!p.length) p.push(a.ports.length > 1 ? _`${a.ports.length} Ports abgetastet` : _`Verbindung zu Port ${a.ports[0] || "?"}`);
  return p.join(" · ");
}

const where = (a) => [a.country ? [a.city, a.country_name || countryName(a.country)].filter(Boolean).join(", ") : _("Herkunft unbekannt"), a.asn ? `AS${a.asn} ${a.as_org || ""}`.trim() : ""].filter(Boolean).join(" · ");
const svcBadges = (a) => a.services.map((sv) => h("span", { class: "badge svc", style: { background: svcColor(sv) } }, svcName(sv)));
const counted = (list, max, fmt = (k) => k) => list.slice(0, max).map((x) => (x.n > 1 ? `${fmt(x.key)} ×${fmtNum(x.n)}` : fmt(x.key)));

// ---------- Lückendetails (hive/cvedb.go): CVSS, EPSS, KEV ----------

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
const cveCache = new Map(); // CVE -> {info, at}
let cveWant = new Map(); // CVE -> [Rückrufe]
let cveTimer = null;

// cveInfo lädt Details gebündelt (eine Anfrage für alle Karten einer Seite) und merkt sie sich
// fünf Minuten; ausstehende Abfragen (NVD gedrosselt) werden nach einer Weile erneut gefragt.
export function cveInfo(id, cb) {
  if (!CVE_RE.test(id)) return;
  const c = cveCache.get(id);
  if (c && Date.now() - c.at < 300e3 && !c.info.pending) { cb(c.info); return; }
  if (!cveWant.has(id)) cveWant.set(id, []);
  cveWant.get(id).push(cb);
  if (!cveTimer) cveTimer = setTimeout(cveFlush, 30);
}

async function cveFlush() {
  const want = cveWant;
  cveWant = new Map();
  cveTimer = null;
  const ids = [...want.keys()];
  for (let i = 0; i < ids.length; i += 100) {
    const part = ids.slice(i, i + 100);
    let d;
    try { d = await api("cve/info?ids=" + part.join(",")); } catch { continue; }
    const again = [];
    for (const id of part) {
      const info = (d.info || {})[id];
      if (!info) continue;
      cveCache.set(id, { info, at: Date.now() });
      for (const cb of want.get(id)) cb(info);
      if (info.pending && d.status && d.status.enabled) again.push(id);
    }
    // nachfragen, solange die Abfrage aussteht (höchstens etwa zwei Minuten je Seite)
    for (const id of again) {
      const cbs = want.get(id).filter((cb) => !cb.tries || cb.tries < 8);
      for (const cb of cbs) cb.tries = (cb.tries || 0) + 1;
      if (cbs.length) setTimeout(() => cbs.forEach((cb) => cveInfo(id, cb)), 15e3);
    }
  }
}

const SEV_CLASS = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };
// Prozent mit sinnvoller Genauigkeit; knapp unter 100 % nicht auf 100 runden
const pct = (x) => (x >= 0.9995 ? "> " + fmtKomma(99.9, 1) : fmtKomma(x * 100, x >= 0.1 && x < 0.99 ? 0 : x >= 0.01 ? 1 : 2)) + " %";
const pctile = (x) => fmtKomma(Math.min(99.9, x * 100), 1) + " %";

// Kennzeichen einer CVE: CVSS, EPSS, KEV, Ransomware; Hinweis, solange etwas aussteht.
export function cveBadges(info) {
  if (!info) return [];
  const out = [];
  if (info.cvss) out.push(h("span", { class: "badge cvss " + (SEV_CLASS[info.severity] || ""), title: `CVSS ${info.cvss_version || ""} ${info.vector || ""}`.trim() }, `CVSS ${fmtNum(info.cvss)}`));
  if (info.epss) out.push(h("span", { class: "badge", title: _`EPSS: Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen (FIRST), höher als bei ${pctile(info.epss_pct)} aller CVEs` }, "EPSS " + pct(info.epss)));
  if (info.kev) out.push(h("span", { class: "badge err", title: _`Im CISA-Katalog der ausgenutzten Lücken seit ${info.kev_added || "?"}` }, "KEV"));
  if (info.ransomware) out.push(h("span", { class: "badge err", title: _("Laut CISA von Ransomware-Gruppen genutzt") }, _("Ransomware")));
  if (info.unknown) out.push(h("span", { class: "badge", title: _("Die NVD kennt diese Nummer nicht") }, _("unbekannt")));
  else if (info.pending && !info.cvss) out.push(h("span", { class: "muted small" }, _("Details werden geladen …")));
  return out;
}

// Ausführliche Angaben zu einer CVE (aufklappbar in Tabelle, Karte und Bericht).
export function cveDetails(id, info) {
  info = info || {};
  const rows = [
    info.kev_name ? ["CISA KEV", _`${info.kev_name} (aufgenommen ${info.kev_added || "?"})`] : null,
    info.vendor || info.product ? [_("Hersteller / Produkt"), [info.vendor, info.product].filter(Boolean).join(" / ")] : null,
    info.published ? [_("Veröffentlicht"), info.published] : null,
    info.cvss ? ["CVSS", `${fmtNum(info.cvss)} (${info.severity || "?"}, Version ${info.cvss_version || "?"})${info.vector ? " · " + info.vector : ""}`] : null,
    info.epss ? ["EPSS", _`${pct(info.epss)} · höher als bei ${pctile(info.epss_pct)} aller CVEs${info.epss_date ? _(" · Stand ") + info.epss_date : ""}`] : null,
    info.cwe && info.cwe.length ? [_("Schwäche"), info.cwe.join(", ")] : null,
  ].filter(Boolean);
  const links = [
    ["NVD", "https://nvd.nist.gov/vuln/detail/" + id],
    info.kev ? ["CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + id] : null,
    ["EPSS", "https://api.first.org/data/v1/epss?cve=" + id],
    ...(info.refs || []).map((u) => { try { const x = new URL(u); return x.protocol === "https:" ? [x.hostname, u] : null; } catch { return null; } }),
  ].filter(Boolean);
  return h("div", { class: "cve-details" },
    info.desc ? h("p", null, info.desc) : h("p", { class: "muted" }, info.pending ? _("Beschreibung wird bei der NVD abgefragt …") : _("Keine Beschreibung vorhanden (Lückendetails ausgeschaltet oder NVD ohne Eintrag).")),
    rows.length ? h("dl", null, rows.map(([k, v]) => [h("dt", null, k), h("dd", null, v)])) : null,
    h("p", { class: "cve-links" }, links.map(([t, u]) => h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, t))));
}

const KIND_LABEL = { exploit: _("Ausnutzung"), probe: _("Probe") };
export const kindChip = (kind) => h("span", { class: "chip" + (kind === "exploit" ? " warn" : ""), title: kind === "exploit" ? _("Die Anfrage trägt die Nutzlast der Lücke oder nutzt eine Fehlkonfiguration") : _("Prüft nur, ob das Produkt vorhanden ist") }, KIND_LABEL[kind] || kind);

// Regeltreffer eines Angriffs oder Berichts: Art, Produkt, Lücke mit Kennzeichen, Pfad.
export function exploitHits(list) {
  return h("ul", { class: "xp-hits" }, list.map((x) => {
    const badges = h("span", { class: "xp-badges" });
    const more = h("div", { hidden: true });
    let info = null;
    if (x.cve) cveInfo(x.cve, (i) => { info = i; mount(badges, cveBadges(i)); if (!more.hidden) mount(more, cveDetails(x.cve, info)); });
    const toggle = x.cve ? h("button", { class: "linklike", "aria-expanded": "false", onclick: () => {
      more.hidden = !more.hidden;
      toggle.setAttribute("aria-expanded", String(!more.hidden));
      if (!more.hidden) mount(more, cveDetails(x.cve, info));
    } }, x.cve) : h("span", { class: "muted" }, _("ohne CVE"));
    return h("li", null,
      h("div", { class: "row" }, kindChip(x.kind), h("b", null, x.product), h("span", null, x.name), x.custom ? h("span", { class: "chip", title: _("Eigene Regel aus einem KI-Vorschlag") }, _("eigene Regel")) : null),
      h("div", { class: "row" }, toggle, badges, x.n > 1 ? h("span", { class: "muted" }, fmtNum(x.n) + "×") : null, x.path ? h("code", { class: "mono", title: x.path }, x.path) : null),
      more);
  }));
}

// Ereignis als reiner Text (für zusammengefasste Zeilen)
function evText(e) {
  let d = e.data || {};
  if (typeof d === "string") { try { d = JSON.parse(d); } catch { d = {}; } }
  switch (e.type) {
    case "login": return d.cookie ? _`${e.username || "–"} (RDP-Cookie)` : `${e.username || _("(leer)")} / ${d.password_hashed ? _("(gehasht)") : e.password || _("(leer)")}${d.success || d.accepted ? _(" ✓ angenommen") : ""}`;
    case "request": return `${d.method || ""} ${d.path || ""}`.trim();
    case "command": return d.input || "";
    case "download": return d.url || "";
    case "client_version": return d.version || "";
    case "payload": return d.text || "";
    case "connect": return _`Port ${e.dst_port}`;
    case "tls": return d.sni ? `SNI ${d.sni}` : "TLS";
    case "fingerprint": return d.hassh ? `HASSH ${d.hassh}` : d.sequence ? _`${d.protocol || ""} Ablauf ${d.sequence}`.trim() : "";
    case "tty": return _("Terminal-Mitschnitt");
    case "click": return _`Klick auf ${d.target || "?"}`;
    case "condensed": {
      const t = d.types || {}, parts = [["login", _("Login"), _("Logins")], ["connect", _("Verbindung"), _("Verbindungen")]].filter(([k]) => t[k]).map(([k, e, m]) => plural(t[k], e, m));
      return _`${plural(d.n || 0, "Ereignis", "Ereignisse")} verdichtet (${parts.join(", ")}) seit ${fmtTime(d.from)}`;
    }
    case "ai_reply": return `${d.input || ""} → ${String(d.output || "").split("\n").find((l) => l.trim()) || _("(leer)")}`;
  }
  return "";
}

// Ereignisse eines Angriffs laden und gleichartige direkt hintereinander zusammenfassen
async function attackEvents(a) {
  const evs = await api(`events?src_ip=${encodeURIComponent(a.ip)}&from=${a.first}&to=${a.last}&limit=500`);
  evs.reverse();
  const out = [];
  for (const e of evs) {
    if (e.type === "disconnect") continue;
    const l = out[out.length - 1];
    if (l && l.type === e.type && l.service === e.service && e.type !== "command") { l.items.push(e); continue; }
    out.push({ type: e.type, service: e.service, items: [e] });
  }
  return { groups: out, more: evs.length >= 500 };
}
function eventGroups({ groups, more }) {
  return [groups.map((g) => {
    const kinds = [...new Set(g.items.map(evText))].filter(Boolean);
    return h("div", { class: "evrow" },
      h("span", { class: "num muted" }, fmtTime(g.items[0].ts)),
      h("b", null, TYPE_NAME[g.type] || g.type, " ", h("span", { class: "muted" }, svcName(g.service)), g.items.length > 1 ? h("span", { class: "xn" }, "×" + fmtNum(g.items.length)) : null),
      h("span", { class: "mono" }, kinds.slice(0, 6).join("  ·  ") + (kinds.length > 6 ? `  · +${kinds.length - 6}` : "")));
  }), more ? h("p", { class: "muted" }, _("Nur die neuesten 500 Ereignisse; alle unter Angreifer-Profil.")) : null];
}

// Antworten des Sprachmodells (Einstellungen → Antworten mit Sprachmodell): Eingabe des
// Angreifers und was der Honeypot daraufhin ausgeliefert hat. Nur Text, nie ausgeführt.
export function aiReplies(list, { max = 3 } = {}) {
  if (!list || !list.length) return null;
  const one = (r) => h("details", { class: "aireply" },
    h("summary", null, h("span", { class: "badge ai" }, r.kind === "web" ? _("Web") : _("Shell")), " ",
      h("span", { class: "mono" }, r.input), r.status ? h("span", { class: "muted" }, ` · HTTP ${r.status}`) : null,
      r.cached ? h("span", { class: "muted", title: _("Aus dem Zwischenspeicher, das Modell wurde nicht erneut gefragt") }, _(" · gespeichert")) : null,
      h("span", { class: "muted" }, " · " + fmtTime(r.t))),
    h("pre", { class: "mono" }, r.output || _("(leer)")));
  const box = h("div", { class: "ai-list" }, list.slice(0, max).map(one));
  if (list.length > max) {
    const btn = h("button", { class: "linklike", onclick: () => { mount(box, list.map(one)); btn.remove(); } }, _`alle ${list.length} anzeigen`);
    return h("div", null, box, btn);
  }
  return box;
}

// Große Karte (Seite "Angriffe", Angreifer-Profil)
// profileLink: Schaltfläche zum Angreifer-Profil (Standard wie showIP; im Lagebild an, obwohl die IP schon in der Zeile steht)
export function attackCard(a, { fresh = false, open = null, showIP = true, brief = null, profileLink = showIP } = {}) {
  const now = Date.now(), span = Math.max(1, a.last - a.first);
  const evBox = h("div", { class: "evs", hidden: true });
  const showText = _`${plural(a.events, "Ereignis", "Ereignisse")} anzeigen`;
  const toggle = h("button", null, showText);
  let loaded = false;
  const setOpen = async (on) => {
    evBox.hidden = !on;
    toggle.textContent = on ? _("Ereignisse ausblenden") : showText;
    if (open) on ? open.add(a.id) : open.delete(a.id);
    if (on && !loaded) {
      loaded = true;
      mount(evBox, h("p", { class: "muted" }, _("Lade …")));
      try { mount(evBox, eventGroups(await attackEvents(a))); } catch (e) { mount(evBox, h("div", { class: "msg err" }, e.message)); loaded = false; }
    }
  };
  toggle.onclick = () => setOpen(evBox.hidden);
  const facts = [
    a.creds && a.creds.length ? [_("Zugangsdaten") + (a.creds_distinct > 1 ? _` (${fmtNum(a.creds_distinct)} verschiedene)` : ""), counted(a.creds, 8, credText), a.creds_distinct > 8 ? `+${fmtNum(a.creds_distinct - 8)}` : null] : null,
    a.paths && a.paths.length ? [(a.services.every((s) => s === "sip" || s === "dns") ? _("Anfragen") : _("Aufgerufene Pfade")) + (a.paths_distinct > 1 ? ` (${fmtNum(a.paths_distinct)})` : ""), counted(a.paths, 8), a.paths_distinct > 8 ? `+${fmtNum(a.paths_distinct - 8)}` : null] : null,
    a.commands && a.commands.length ? [_("Befehle (ausgeführt)"), a.commands.slice(0, 6), a.commands.length > 6 ? `+${a.commands.length - 6}` : null] : null,
    a.proto_commands && a.proto_commands.length ? [_("Protokoll-Befehle (ohne Anmeldung)"), a.proto_commands.slice(0, 6), a.proto_commands.length > 6 ? `+${a.proto_commands.length - 6}` : null] : null,
    a.urls && a.urls.length ? [_("Nachlade-Adressen (nicht aufrufen)"), a.urls, null, "hot"] : null,
    a.forwards && a.forwards.length ? [_("Tunnel-Ziele (SSH-Weiterleitung, nicht ausgeführt)"), a.forwards, null] : null,
    a.decoded && a.decoded.length ? [_("Entschlüsselt (Base64, Hex …)"), a.decoded, null, "decoded"] : null,
    a.tags && a.tags.length ? [_("Erkannte Muster"), a.tags.map((t) => t.label || t.key), null, "tag"] : null,
    a.cves && a.cves.length && !(a.exploits && a.exploits.length) ? [_("Bekannte Lücken"), a.cves.map((c) => `${c.key} ${c.label || ""}`.trim()), null, "hot"] : null,
    a.clients && a.clients.length ? [_("Client"), a.clients, null] : null,
    a.fingerprints && a.fingerprints.length ? [_("Fingerabdrücke"), a.fingerprints, null] : null,
    a.mitre && a.mitre.length ? ["MITRE ATT&CK", a.mitre, null] : null,
  ].filter(Boolean);
  const el = h("article", { class: "atk" + (fresh ? " fresh" : ""), style: { "--c": sevColor(a.stufe) } },
    h("div", { class: "l1" },
      showIP ? [flag(a.country), h("a", { class: "ip mono", href: "#/attacker/" + encodeURIComponent(a.ip) }, a.ip), h("span", { class: "where" }, where(a))] : null,
      h("div", { class: "right" },
        a.own ? h("span", { class: "badge", title: _("Adresse aus einem eigenen Netz (Einstellungen → Eigene Netze)") }, _("eigener Test")) : null,
        a.brute ? h("span", { class: "badge", title: BRUTE_TITLE }, _("Dauer-Brute-Force") + (a.condensed ? _` · ${fmtNum(a.condensed)} verdichtet` : "")) : null,
        groupBadge(a),
        a.scanner ? h("span", { class: "badge", title: _("Bekannter Forschungs- oder Vermessungsdienst bzw. per DNS geprüfter Suchmaschinen-Bot") }, _("Scanner: ") + a.scanner) : null,
        a.bot && !a.scanner ? h("span", { class: "badge" + (roh(a, "bot").includes("gefälscht") ? " err" : ""), title: _("Prüfung per Rückwärts- und Vorwärtsauflösung") }, a.bot) : null,
        a.ai_replies && a.ai_replies.length ? h("span", { class: "badge ai", title: _("Das Sprachmodell hat diesem Angreifer geantwortet (Einstellungen → Antworten mit Sprachmodell)") }, _("beantwortet durch KI")) : null,
        a.seen > 1 ? h("span", { class: "badge" }, _`${a.seen}. Angriff dieser IP`) : null,
        activeBadge(a.last, now),
        h("span", { class: "num" }, `${fmtSpan(a.first, a.last)} · ${fmtDur(span)}`),
        h("span", null, relTime(a.last)))),
    h("div", { class: "l2" },
      h("span", { class: "badge stufe" }, STUFE[a.stufe]),
      h("span", { class: "prof" }, a.profile),
      svcBadges(a),
      h("span", { class: "muted" }, summary(a)),
      tarpitBadge(a)),
    bruteHint(a),
    a.strip && a.strip.length > 1 ? h("div", { class: "strip", title: _("Jeder Strich ist ein Ereignis; Farbe = Art") },
      a.strip.map((e) => h("i", { style: { left: `calc(${((e.t - a.first) / span) * 100}% - 1px)`, background: TYPCOL[e.type] || "var(--other)" } })),
      h("span", { class: "t", style: { left: 0 } }, fmtTime(a.first)), h("span", { class: "t", style: { right: 0 } }, fmtTime(a.last))) : null,
    brief ? briefBox(brief) : null, // KI-Kurzanalyse (hive/aiplus.go)
    facts.length ? h("div", { class: "facts", style: a.strip && a.strip.length > 1 ? null : { marginTop: "12px" } }, facts.map(([k, items, more, cls]) => h("div", { class: "fact" },
      h("div", { class: "k" }, k),
      h("div", { class: "v" }, items.map((x) => h("span", { class: "pill mono" + (cls ? " " + cls : ""), title: x }, x)), more ? h("span", { class: "muted" }, more) : null)))) : null,
    a.exploits && a.exploits.length ? h("div", { class: "fact xp-fact" }, h("div", { class: "k" }, _("Produkte und Lücken (Pfad → Produkt → CVE)")), exploitHits(a.exploits)) : null,
    a.ai_replies && a.ai_replies.length ? h("div", { class: "fact ai-fact" }, h("div", { class: "k" }, _("Antworten der KI (vom Honeypot ausgeliefert, nichts ausgeführt)")), aiReplies(a.ai_replies)) : null,
    h("div", { class: "foot" },
      toggle,
      profileLink ? h("a", { class: "btn small", href: "#/attacker/" + encodeURIComponent(a.ip) }, _("Angreifer-Profil und Bericht")) : null,
      (a.sessions || []).length && (a.counts.command || a.counts.tty) ? h("a", { href: "#/session/" + encodeURIComponent(a.sessions[a.sessions.length - 1]) }, _("Sitzung ansehen")) : null),
    evBox);
  if (open && open.has(a.id)) setOpen(true);
  return el;
}

// Kompakte Zeile ("Gerade aktiv" im Dashboard)
export function attackRow(a, { fresh = false, open = null } = {}) {
  const detail = h("div", { class: "detail" });
  const row = h("div", { class: "row" + (fresh ? " fresh" : ""), style: { "--c": sevColor(a.stufe) }, tabindex: 0, role: "button", "aria-expanded": "false" },
    h("div", { class: "bar" }),
    h("div", { style: { minWidth: 0 } },
      h("div", { class: "ip" }, flag(a.country), h("span", { class: "mono" }, a.ip)),
      h("div", { class: "where" }, where(a))),
    h("div", { class: "when" }, h("span", { "data-rel": a.last }, relTime(a.last)), h("span", { class: "badge stufe" }, STUFE_KURZ[a.stufe])),
    h("div", { class: "sum" }, h("b", null, a.profile), " – ", summary(a), bruteHint(a)),
    h("div", { class: "chips" }, a.services.map((sv) => h("span", { class: "badge svc", style: { background: svcColor(sv) } }, svcName(sv))),
      groupBadge(a),
      counted(a.creds || [], 3, credText).map((c) => h("span", { class: "chip mono", title: c }, c)),
      !a.creds?.length ? counted(a.paths || [], 2).map((c) => h("span", { class: "chip mono", title: c }, c)) : null),
    detail);
  let loaded = false;
  const toggle = async (ev) => {
    if (ev.target.closest("a")) return;
    const on = !row.classList.contains("open");
    row.classList.toggle("open", on);
    row.setAttribute("aria-expanded", String(on));
    if (open) on ? open.add(a.id) : open.delete(a.id);
    if (on && !loaded) {
      loaded = true;
      mount(detail, h("p", { class: "muted" }, _("Lade …")));
      try {
        const d = await attackEvents(a);
        d.groups = d.groups.slice(-14);
        mount(detail, eventGroups(d).map((x) => x), h("div", { class: "links" },
          h("a", { href: "#/attacker/" + encodeURIComponent(a.ip) }, _("Angreifer-Profil")), h("a", { href: "#/attacks?q=" + encodeURIComponent(a.ip) }, _("Alle Angriffe dieser IP"))));
        detail.querySelectorAll(".evrow").forEach((r) => r.classList.replace("evrow", "ev"));
      } catch (e) { mount(detail, h("div", { class: "msg err" }, e.message)); loaded = false; }
    }
  };
  row.addEventListener("click", toggle);
  row.addEventListener("keydown", (ev) => { if ((ev.key === "Enter" || ev.key === " ") && ev.target === row) { ev.preventDefault(); toggle(ev); } });
  if (open && open.has(a.id)) toggle({ target: row });
  return row;
}

// Live-Aktualisierung: IPs aus dem Live-Strom sammeln und alle 2 s deren aktuelle Angriffe holen.
export function liveAttacks(ctx, onUpdate) {
  const dirty = new Set();
  ctx.live((e) => { if (e.src_ip) dirty.add(e.src_ip); });
  ctx.every(2000, async () => {
    if (!dirty.size || document.hidden) return;
    const ips = [...dirty].slice(0, 50);
    ips.forEach((ip) => dirty.delete(ip));
    try {
      const d = await api("attacks?range=24h&limit=200&own=1&ip=" + ips.map(encodeURIComponent).join(","));
      noteBrute(d);
      // je IP nur der neueste Angriff hat sich geändert
      const seen = new Set(), latest = [];
      for (const a of d.attacks) if (!seen.has(a.ip)) { seen.add(a.ip); latest.push(a); }
      if (ctx.current()) onUpdate(latest);
    } catch { /* nächster Versuch */ }
  });
}

// ---------- Ansicht der Seite "Angriffe": Lagebild (Standard) oder Klassisch ----------
// Lagebild: Verlauf mit Stufen-Trichter, kompakte zweizeilige Angriffe (aufklappbar zur vollen
// Karte), gleiche Abläufe gebündelt, Feldstatistik zum Filtern. Klassisch: große Karten wie bis 0.9.4.
// Gewählt unter Einstellungen → Darstellung (layoutPicker), gemerkt im Browser.
export const attLayout = () => (store("attLayout") === "klassisch" ? "klassisch" : "lagebild");

export function layoutPicker(onChange, { gross = false, erklaerung = {} } = {}) {
  const box = h("div", { class: "layout-pick" + (gross ? " gross" : ""), role: "radiogroup", "aria-label": _("Ansicht der Seite Angriffe") });
  const opt = (k, label, sketch) => h("button", { class: "lp" + (attLayout() === k ? " on" : ""), role: "radio", "aria-checked": String(attLayout() === k), title: label,
    onclick: (e) => { e.stopPropagation(); store("attLayout", k); box.querySelectorAll(".lp").forEach((b) => { const on = b === e.currentTarget; b.classList.toggle("on", on); b.setAttribute("aria-checked", String(on)); }); onChange?.(k); } },
    h("span", { class: "sk" }, sketch), h("span", null, label), erklaerung[k] ? h("span", { class: "lp-desc" }, erklaerung[k]) : null);
  const bars = h("span", { class: "sk-bars" }, [3, 5, 2, 6, 4, 7, 3, 5, 6, 2].map((n) => h("i", { style: { height: n * 2 + "px" } })));
  mount(box,
    opt("lagebild", _("Lagebild"), [bars, [1, 2, 3, 4].map((i) => h("span", { class: "sk-row", style: { "--c": sevColor(i % 4) } }))]),
    opt("klassisch", _("Klassisch"), [1, 2].map((i) => h("span", { class: "sk-card", style: { "--c": sevColor(i + 1) } }))));
  return box;
}

// Gleicher Ablauf: Art plus die ersten Befehle, sonst Pfade, sonst Dienste
const ablaufKey = (a) => a.profile + "|" + ((a.commands || []).slice(0, 8).join("⏎") || (a.paths || []).slice(0, 3).map((p) => p.key).join("·") ||
  ((a.forwards || []).length ? "tunnel" : a.services.join(",")));

// Das Auffälligste eines Angriffs in einer Zeile: Login, Befehle, sonst Tunnel, Pfade, Zugangsdaten
function kernLine(a) {
  const out = [], sep = (s) => h("span", { class: "sep" }, s);
  if (a.success && a.success_cred) out.push(h("span", { class: "ok" }, "✓ " + a.success_cred), sep("→"));
  if ((a.commands || []).length) a.commands.slice(0, 10).forEach((c, i) => { if (i) out.push(sep("⏎")); out.push(c); });
  else if ((a.forwards || []).length) out.push(h("span", { class: "hot" }, "⇄ " + a.forwards.join(", ")));
  else if ((a.proto_commands || []).length) out.push(a.proto_commands.slice(0, 6).join(" ⏎ "));
  else if ((a.paths || []).length) out.push(counted(a.paths, 6).join("  ·  "));
  else if ((a.creds || []).length) out.push(counted(a.creds, 10, credText).join("  ·  "));
  else out.push(h("span", { class: "muted" }, summary(a)));
  if ((a.urls || []).length) out.push(sep("·"), h("span", { class: "hot" }, a.urls[0]));
  return out;
}

// Zweizeilige Zeile; Klick klappt die volle Karte (attackCard) darunter auf
export function attackLine(a, { fresh = false, open = null, brief = null, extra = null } = {}) {
  const now = Date.now(), span = Math.max(1, a.last - a.first);
  const det = h("div", { class: "ar-det", hidden: true });
  const row = h("div", { class: "ar-row", tabindex: 0, role: "button", "aria-expanded": "false" },
    h("div", { class: "who" },
      h("div", null, flag(a.country), " ", h("a", { class: "ip mono", href: "#/attacker/" + encodeURIComponent(a.ip), onclick: (e) => e.stopPropagation() }, a.ip)),
      h("div", { class: "w", title: where(a) }, where(a))),
    h("div", { class: "what" },
      h("div", { class: "l1" }, h("span", { class: "badge stufe" }, STUFE[a.stufe]), h("span", { class: "prof" }, a.profile), svcBadges(a), h("span", { class: "cnt" }, summary(a)),
        a.own ? h("span", { class: "badge" }, _("eigener Test")) : null,
        a.brute ? h("span", { class: "badge", title: BRUTE_TITLE }, _("Dauer-Brute-Force")) : null,
        groupBadge(a),
        a.scanner ? h("span", { class: "badge" }, _("Scanner: ") + a.scanner) : null,
        a.ai_replies && a.ai_replies.length ? h("span", { class: "badge ai" }, "KI") : null,
        tarpitBadge(a),
        a.seen > 1 ? h("span", { class: "badge" }, _`${a.seen}. Angriff`) : null, extra),
      h("div", { class: "l2", title: (a.commands || []).join("\n") }, kernLine(a)),
      (a.tags || []).length ? h("div", { class: "tagline" }, a.tags.map((t) => h("span", { class: "pill tag" }, t.label || t.key)), (a.mitre || []).map((m) => h("span", { class: "chip mitre" }, m))) : null),
    h("div", { class: "when" },
      h("span", { class: "num" }, h("b", null, fmtSpan(a.first, a.last)), " · ", fmtDur(span)),
      activeBadge(a.last, now) || h("span", { "data-rel": a.last }, relTime(a.last)),
      h("a", { class: "ar-prof", href: "#/attacker/" + encodeURIComponent(a.ip), title: _("Angreifer-Profil mit allen Angriffen, Bericht und Angriffskette"), onclick: (e) => e.stopPropagation() }, _("Profil →")),
      a.strip && a.strip.length > 1 ? h("span", { class: "mini" }, a.strip.map((e) => h("i", { style: { left: `calc(${((e.t - a.first) / span) * 100}% - 1px)`, background: TYPCOL[e.type] || "var(--other)" } }))) : null));
  const el = h("article", { class: "ar" + (fresh ? " fresh" : ""), style: { "--c": sevColor(a.stufe) } }, row, det);
  const toggle = (on) => {
    det.hidden = !on;
    row.setAttribute("aria-expanded", String(on));
    el.classList.toggle("open", on);
    if (open) on ? open.add(a.id) : open.delete(a.id);
    if (on && !det.firstChild) mount(det, attackCard(a, { open, brief: typeof brief === "function" ? brief() : brief, showIP: false, profileLink: true }));
  };
  row.addEventListener("click", (e) => { if (!e.target.closest("a")) toggle(det.hidden); });
  row.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === row) { e.preventDefault(); toggle(det.hidden); } });
  if (open && open.has(a.id)) toggle(true);
  return el;
}

// Verlauf (gestapelt nach Stufe, Ziehen wählt ein Zeitfenster) und Stufen-Trichter
function overviewCard(ov, f, reload) {
  const B = ov.hist.length, W = 960, H = 80;
  const tot = ov.hist.map((c) => c.reduce((p, q) => p + q, 0));
  const mx = Math.max(1, ...tot), bw = W / B, span = ov.step * B;
  const NS = "http://www.w3.org/2000/svg";
  const mk = (tag, at) => { const e = document.createElementNS(NS, tag); for (const k in at) e.setAttribute(k, at[k]); return e; };
  const svg = mk("svg", { viewBox: `0 0 ${W} ${H + 12}`, preserveAspectRatio: "none", role: "img", "aria-label": _("Verlauf der Angriffe nach Stufe") });
  // Uhrzeit; liegt der Zeitpunkt nicht auf dem heutigen Tag, steht das Datum davor
  const lbl = (ms) => fmtClockDay(ms);
  // Achsenbeschriftung: Uhrzeit, Datum nur beim ersten Wert und bei Tageswechsel (ab 2 Tagen Spanne immer)
  const axLbl = (ms, prev) => {
    const ref = span > 2 * 86400e3 ? 0 : prev == null ? Date.now() : prev; // 0: Datum immer
    return fmtClockDay(ms, ref);
  };
  ov.hist.forEach((col, i) => {
    let y = H;
    col.forEach((n, s) => {
      if (!n) return;
      const hh = Math.max(1.5, (n / mx) * (H - 4));
      y -= hh;
      const r = mk("rect", { x: i * bw + 0.5, y, width: Math.max(0.5, bw - 1), height: hh, fill: sevColor(s) });
      const t = mk("title", {});
      t.textContent = _`${lbl(ov.from + i * ov.step)}–${lbl(ov.from + (i + 1) * ov.step)}: ${fmtNum(tot[i])} Angriffe` + col.map((c, k) => (c ? `\n${STUFE[k]}: ${fmtNum(c)}` : "")).join("");
      r.append(t);
      svg.append(r);
    });
  });
  for (let k = 0; k <= 8; k++) {
    const t = mk("text", { x: Math.min(W - 2, Math.max(2, (k / 8) * W)), y: H + 11, class: "ax", "text-anchor": k === 0 ? "start" : k === 8 ? "end" : "middle" });
    t.textContent = k === 8 ? _("jetzt") : axLbl(ov.from + (k / 8) * span, k ? ov.from + ((k - 1) / 8) * span : null);
    svg.append(t);
  }
  if (f.win) svg.append(mk("rect", { class: "sel", x: ((f.win[0] - ov.from) / span) * W, y: 0, width: Math.max(2, ((f.win[1] - f.win[0]) / span) * W), height: H }));
  let start = null, sel = null;
  const xr = (ev) => { const r = svg.getBoundingClientRect(); return Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)); };
  svg.addEventListener("pointerdown", (ev) => { start = xr(ev); svg.setPointerCapture(ev.pointerId); sel = mk("rect", { class: "sel", x: start * W, y: 0, width: 1, height: H }); svg.append(sel); });
  svg.addEventListener("pointermove", (ev) => { if (start == null) return; const x = xr(ev); sel.setAttribute("x", Math.min(start, x) * W); sel.setAttribute("width", Math.max(1, Math.abs(x - start) * W)); });
  svg.addEventListener("pointerup", (ev) => {
    if (start == null) return;
    let a = start, b = xr(ev);
    start = null;
    if (Math.abs(b - a) < 0.006) { const i = Math.floor(a * B); a = i / B; b = (i + 1) / B; } // Klick = eine Säule
    f.win = [Math.round(ov.from + Math.min(a, b) * span), Math.round(ov.from + Math.max(a, b) * span)];
    reload();
  });
  const st = ov.stufen, all = st.reduce((p, q) => p + q, 0), ab = (s) => st.slice(s).reduce((p, q) => p + q, 0);
  const funnel = h("div", { class: "stz" }, STUFE.map((name, s) => h("button", { class: f.stufe.has(s) ? "on" : null, style: { "--c": sevColor(s) }, "aria-pressed": String(f.stufe.has(s)),
    title: s ? _`${fmtNum(ab(s))} von ${fmtNum(all)} Angriffen kamen mindestens so weit. Strg+Klick wählt mehrere Stufen.` : _("Strg+Klick wählt mehrere Stufen."),
    onclick: (ev) => { if (!ev.ctrlKey && !ev.metaKey && !f.stufe.has(s)) f.stufe.clear(); f.stufe.has(s) ? f.stufe.delete(s) : f.stufe.add(s); reload(); } },
  h("b", null, fmtNum(st[s])), h("span", null, name), h("small", null, s ? _`≥ hier: ${all ? Math.round((ab(s) / all) * 100) : 0} %` : _`${fmtNum(all)} gesamt`))));
  return h("section", { class: "card ov" },
    h("div", { class: "head" }, h("h2", null, _("Verlauf und Stufen")), h("span", { class: "hint" }, _("Farbe = wie weit der Angreifer kam · Ziehen oder Klick wählt einen Zeitabschnitt")), h("div", { class: "grow" }),
      f.win ? h("button", { class: "btn small", onclick: () => { f.win = null; reload(); } }, `${lbl(f.win[0])}–${lbl(f.win[1])} ✕`) : null),
    h("div", { class: "vl" }, svg, funnel));
}

// Feldstatistik: häufigste Werte im Zeitraum, Klick hängt den Suchbegriff an (oder nimmt ihn heraus)
function fieldStats(ov, f, setQ) {
  const has = (q) => f.q.split(/\s+(?=(?:[^"]*"[^"]*")*[^"]*$)/).includes(q);
  return h("div", { class: "fs" }, (ov.fields || []).map((fd) => {
    const top = fd.top[0]?.n || 1;
    return [h("h3", null, h("span", null, fd.title), h("span", { class: "muted" }, fmtNum(fd.distinct))),
      h("ol", null, fd.top.slice(0, 6).map((v) => h("li", { class: has(v.q) ? "on" : null, title: _`${v.l || v.v}\nKlick: Suche „${v.q}“`,
        onclick: () => setQ(has(v.q) ? f.q.replace(v.q, "").replace(/\s+/g, " ").trim() : [f.q, v.q].filter(Boolean).join(" ")) },
      h("span", { class: "k" + (["cred", "cmd", "host"].includes(fd.key) ? " mono" : "") },
        fd.key === "country" ? [flag(v.v), " ", v.l || countryName(v.v)] : fd.key === "service" ? svcName(v.v) : v.l || v.v),
      h("span", { class: "n" }, fmtNum(v.n)), h("span", { class: "bar" }, h("i", { style: { width: (v.n / top) * 100 + "%" } })))))];
  }));
}

// ---------- Seite "Angriffe" ----------

export async function viewAttacks(el, ctx, query = "") {
  const params = new URLSearchParams(query.replace(/^\?/, ""));
  // Filter aus dem Link übernehmen (z. B. von den Kennzahlen im Dashboard)
  const f = {
    range: rangeOK(params.get("range")) ? params.get("range") : rangeOK(store("attRange")) ? store("attRange") : "24h",
    stufe: new Set((params.get("stufe") || "").split(",").filter((x) => /^[0-4]$/.test(x)).map(Number)),
    service: params.get("service") || "", q: params.get("q") || "", success: params.get("success") === "1", paused: false,
    ai: params.get("ki") === "1",
    own: params.get("own") === "1",
    // Dauer-Brute-Forcer ausblenden (hive/bruteforce.go); gemerkt im Browser
    hideBrute: params.has("brute") ? params.get("brute") === "0" : store("attHideBrute") === "1",
    win: null, // Zeitfenster aus dem Verlauf [von, bis] (nur Lagebild)
    group: store("attGroup") === "1", // gleiche Abläufe bündeln (nur Lagebild)
  };
  const lage = attLayout() === "lagebild";
  let ov = null; // Übersicht des Hive (hive/attackoverview.go)
  let nBrute = 0;
  let nOwn = 0;
  const open = new Set();
  let list = [], matched = 0, stufen = [0, 0, 0, 0, 0], truncated = false, listLoaded = false;
  const briefs = {}; // KI-Kurzanalysen je Angriff (hive/aiplus.go)

  const rangeSeg = rangePicker(f.range, RANGES, (v) => { f.range = v; store("attRange", v); load(); });
  const pauseBtn = h("button", { class: "btn", onclick: () => { f.paused = !f.paused; pauseBtn.textContent = f.paused ? _("Fortsetzen") : _("Pausieren"); if (!f.paused) load(); } }, _("Pausieren"));
  header(_("Angriffe"), { extra: [viewSwitch("gruppen", () => sharedQS(f)), rangeSeg, pauseBtn] });

  let qTimer;
  const search = h("input", { type: "search", placeholder: _("Suchen, z. B. service:ssh stufe>=3"), title: _("Text oder Felder, z. B. service:ssh stufe>=3 cmd:*wget* -scanner:ja (mehr unter „Suchsprache“)"), value: f.q, "aria-label": _("Suche"),
    style: { minWidth: "320px", flex: "1" },
    oninput: (e) => { clearTimeout(qTimer); qTimer = setTimeout(() => { f.q = e.target.value.trim(); load(); }, 350); } });
  // Gespeicherte Suchen (hive/query.go): Klick setzt die Suche, × löscht (nur Admin)
  const saved = h("div", { class: "filters" });
  const setQ = (q) => { search.value = q; f.q = q; load(); };
  const renderSaved = (list) => mount(saved, list.map((s) => h("span", { class: "fchip" + (f.q === s.q ? " on" : ""), title: s.q },
    h("a", { href: "#", onclick: (e) => { e.preventDefault(); setQ(s.q); renderSaved(list); } }, s.name),
    h("button", { class: "linklike", title: _("Gespeicherte Suche löschen"), "aria-label": _("löschen"), onclick: async () => {
      try { renderSaved(await api("searches/" + encodeURIComponent(s.name), { method: "DELETE" })); } catch { /* Leserolle */ }
    } }, "×"))),
    h("button", { class: "btn small", title: _("Aktuelle Suche unter einem Namen speichern"), onclick: async () => {
      if (!f.q) { hinweis(_("Noch nichts gesucht"), _("Erst etwas suchen, dann speichern.")); return; }
      const name = await eingabe(_("Suche speichern"), _("Name für diese Suche"), { ja: _("Speichern"), maxlength: 60 });
      if (!name) return;
      try { renderSaved(await api("searches", { method: "POST", body: { name, q: f.q } })); } catch (e) { hinweis(_("Das hat nicht geklappt"), e.message); }
    } }, _("Suche speichern")),
    h("details", { class: "aw-small" }, h("summary", null, _("Suchsprache")),
      h("div", { class: "muted", style: { maxWidth: "640px" } },
        _("Mehrere Teile müssen alle zutreffen, „-“ davor kehrt um, Anführungszeichen halten Wörter zusammen. Felder: "),
        h("code", null, ("ip country asn org service port stufe events user pass cred cmd path url tag cve regel produkt client fp wallet art scanner login ki nachladen dauer")),
        _(". Zahlen mit = < > <= >= ("), h("code", null, "stufe>=3"), ", ", h("code", null, "port:5555"), _("), Stufe auch als Wort ("), h("code", null, "stufe:befehle"),
        _("), * als Platzhalter ("), h("code", null, "cmd:*xmrig*"), "), ", h("code", null, "scanner:ja"), " / ", h("code", null, "login:ja"), " / ", h("code", null, "ki:ja"), _(" (das Sprachmodell hat geantwortet) / "), h("code", null, "nachladen:ja"), _(" (wollte eine Datei nachladen) / "), h("code", null, "dauer:ja"), _(" (Dauer-Brute-Force)."))));
  api("searches").then(renderSaved).catch(() => {});
  const chips = h("div", { class: "filters" });
  const info = h("div", { class: "muted", style: { fontSize: "12.5px" } });
  const feed = h("div", { class: "feed" });
  const more = h("button", { class: "btn", hidden: true, onclick: () => load(true) }, _("Ältere laden"));
  const nAct = h("div", { class: "big num", title: ACTIVE_TITLE }, "–");
  const onLiveStat = () => { if (!nAct.isConnected) { liveStatFns.delete(onLiveStat); return; } renderSide(); };
  liveStatFns.add(onLiveStat);
  const sideTop = h("ul", { class: "toplist heat" });

  function renderChips() {
    const chip = (on, label, n, color, click) => h("button", { class: "fchip" + (on ? " on" : ""), onclick: click, "aria-pressed": String(on) },
      color ? h("i", { style: { background: color } }) : null, label, n != null ? h("b", null, fmtNum(n)) : null);
    mount(chips,
      f.success ? chip(true, _("Nur angenommene Logins ✕"), null, sevColor(2), () => { f.success = false; load(); }) : null,
      lage ? null : [STUFE.map((st, i) => chip(f.stufe.has(i), st, stufen[i], sevColor(i), () => { f.stufe.has(i) ? f.stufe.delete(i) : f.stufe.add(i); load(); })),
        h("span", { class: "fsep" })], // im Lagebild über den Trichter
      ["ssh", "telnet", "http", "https", "mysql", "redis", "rdp", "vnc", "ftp", "smtp"].map((sv) => chip(f.service === sv, svcName(sv), null, svcColor(sv), () => { f.service = f.service === sv ? "" : sv; load(); })),
      h("span", { class: "fsep" }),
      chip(f.ai, _("Beantwortet durch KI"), null, "var(--s7)", () => { f.ai = !f.ai; load(); }),
      nBrute || f.hideBrute ? [h("span", { class: "fsep" }), h("span", { title: BRUTE_TITLE },
        chip(f.hideBrute, _("Dauer-Brute-Force ausblenden"), nBrute, null, () => { f.hideBrute = !f.hideBrute; store("attHideBrute", f.hideBrute ? "1" : "0"); load(); }))] : null,
      nOwn || f.own ? [h("span", { class: "fsep" }), chip(f.own, _("Eigene Tests zeigen"), nOwn, null, () => { f.own = !f.own; load(); })] : null);
  }
  const ovBox = h("div");
  const actList = h("div", { class: "act-list" });
  const fsBox = h("div");
  // Knöpfe einmal bauen und nur umschalten: Ein Theme kann die Leiste als Auswahl mit gleitendem Glas führen
  const groupBtns = [[false, _("Einzeln")], [true, _("Gleiche Abläufe bündeln")]].map(([v, l]) => h("button", { "data-v": v ? "1" : "0",
    onclick: () => { if (f.group === v) return; f.group = v; store("attGroup", v ? "1" : "0"); load(); } }, l));
  const groupSeg = h("div", { class: "seg", role: "group", "aria-label": _("Bündelung") }, groupBtns);
  function renderOverview() {
    if (!lage) return;
    mount(ovBox, ov ? overviewCard(ov, f, () => load()) : null);
    mount(fsBox, ov && (ov.fields || []).length ? fieldStats(ov, f, setQ) : h("div", { class: "empty" }, "–"));
    for (const b of groupBtns) { const on = (b.dataset.v === "1") === f.group; b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on)); }
  }
  function renderSide() {
    const now = Date.now();
    if (lage) {
      const act = list.filter((a) => now - a.last < ACTIVE_MS);
      mount(actList, act.length ? act.slice(0, 8).map((a) => h("a", { class: "act-row", href: "#/attacker/" + encodeURIComponent(a.ip), style: { "--c": sevColor(a.stufe) } },
        h("i"), flag(a.country), h("span", { class: "mono" }, a.ip), h("span", { class: "muted p" }, a.profile), h("span", { class: "muted", "data-rel": a.last }, relTime(a.last)))) : h("div", { class: "empty" }, listLoaded ? _("Gerade niemand.") : _("Lade …")));
    }
    // dieselbe Zahl wie in der Kopfzeile (vom Hive gezählt, unabhängig von Filtern und geladener Liste)
    const live = liveActiveCount();
    nAct.textContent = fmtNum(live != null ? live : list.filter((a) => now - a.last < ACTIVE_MS).length);
    const by = new Map();
    for (const a of list) if (a.country) by.set(a.country, (by.get(a.country) || 0) + 1);
    const top = [...by].sort((x, y) => y[1] - x[1]).slice(0, 6), max = top[0]?.[1] || 1;
    mount(sideTop, top.length ? top.map(([cc, n]) => h("li", null, h("span", { class: "k" }, flag(cc), " ", countryName(cc)), h("span", { class: "n" }, fmtNum(n)),
      h("span", { class: "bar" }, h("i", { style: { width: (n / max) * 100 + "%" } })))) : h("li", { class: "muted" }, "–"));
  }
  const seenCount = () => {
    // wievielter Angriff einer IP in der Liste (älteste zuerst gezählt)
    const by = new Map();
    for (const a of [...list].sort((x, y) => x.first - y.first)) { by.set(a.ip, (by.get(a.ip) || 0) + 1); a.seen = by.get(a.ip); }
  };
  const els = new Map(); // Angriff -> Element, damit Live-Updates nur die geänderte Karte ersetzen
  const setInfo = () => { info.textContent = _`${fmtNum(list.length)} von ${plural(matched, "Angriff", "Angriffen")} angezeigt` + (truncated ? _(" · sehr viele Daten: nur die neuesten 500.000 Ereignisse ausgewertet") : ""); };
  const make = (a, o) => (lage ? attackLine(a, { ...o, brief: () => briefs[a.id] }) : attackCard(a, o));
  const groupOpen = new Set();
  function renderFeed() {
    els.clear();
    if (!list.length) { mount(feed, h("div", { class: "card empty" }, _("Keine Angriffe für diese Auswahl."))); return; }
    if (!(lage && f.group)) { mount(feed, list.map((a) => { const e = make(a, { open, brief: briefs[a.id] }); els.set(a.id, e); return e; })); return; }
    // gleiche Abläufe: der neueste Angriff steht für alle, die übrigen auf Klick
    const g = new Map();
    for (const a of list) { const k = ablaufKey(a); if (!g.has(k)) g.set(k, []); g.get(k).push(a); }
    mount(feed, [...g].map(([k, items]) => {
      const auf = groupOpen.has(k), ips = new Set(items.map((a) => a.ip)).size;
      const chip = items.length > 1 ? h("button", { class: "grp-same", "aria-expanded": String(auf), onclick: (e) => { e.stopPropagation(); auf ? groupOpen.delete(k) : groupOpen.add(k); renderFeed(); } },
        _`${auf ? "▾" : "▸"} +${fmtNum(items.length - 1)} gleiche · ${plural(ips, "IP", "IPs")}`) : null;
      return h("div", { class: "grp" }, attackLine(items[0], { open, brief: () => briefs[items[0].id], extra: chip }), auf ? items.slice(1).map((a) => attackLine(a, { open, brief: () => briefs[a.id] })) : null);
    }));
  }
  function render() {
    seenCount();
    renderChips();
    setInfo();
    renderFeed();
    renderSide();
    renderOverview();
  }
  // Hält den Inhalt an der Stelle, die man gerade liest: Ist man heruntergescrollt, wird
  // nach dem Einfügen um die Höhenänderung oberhalb des Ankers nachgescrollt.
  function keepAnchor(change) {
    const cards = [...feed.children];
    const anchor = window.scrollY > feed.offsetTop ? cards.find((c) => c.getBoundingClientRect().bottom > 70) : null;
    const before = anchor ? anchor.getBoundingClientRect().top : 0;
    change();
    if (anchor && anchor.isConnected) {
      const diff = anchor.getBoundingClientRect().top - before;
      if (diff) window.scrollBy(0, diff);
    }
  }
  function upsert(a) {
    seenCount();
    if (lage && f.group) { keepAnchor(renderFeed); return; }
    const old = els.get(a.id), el = make(a, { fresh: true, open, brief: briefs[a.id] });
    keepAnchor(() => {
      els.set(a.id, el);
      if (old) old.remove();
      if (!list.length || feed.querySelector(".empty")) feed.replaceChildren();
      feed.prepend(el);
    });
  }
  const qs = (before) => {
    const p = new URLSearchParams({ range: f.range, limit: lage ? (f.group ? "300" : "60") : "40" });
    if (lage) {
      if (!before) p.set("overview", "1");
      if (f.win) { p.set("from", String(f.win[0])); p.set("to", String(f.win[1])); }
    }
    if (f.stufe.size) p.set("stufe", [...f.stufe].join(","));
    if (f.service) p.set("service", f.service);
    if (f.success) p.set("success", "1");
    if (f.own) p.set("own", "1");
    if (f.hideBrute) p.set("brute", "0");
    const q = [f.q, f.ai ? "ki:ja" : ""].filter(Boolean).join(" ");
    if (q) p.set("q", q);
    if (before) p.set("before", String(before));
    return p.toString();
  };
  async function load(older = false) {
    const d = await api("attacks?" + qs(older && list.length ? list[list.length - 1].last : 0));
    noteBrute(d);
    if (!ctx.current()) return;
    list = older ? [...list, ...d.attacks] : d.attacks;
    listLoaded = true;
    matched = d.matched; stufen = d.stufen; truncated = d.truncated; nOwn = d.own || 0; nBrute = d.brute || 0;
    if (d.overview) ov = d.overview;
    more.hidden = list.length >= matched;
    render();
    fillBriefs(d.attacks);
  }
  // Kurzanalysen nachladen und nur die betroffenen Karten ersetzen
  async function fillBriefs(items) {
    const ids = items.filter((a) => (a.stufe >= 3 || (a.tags || []).length) && !briefs[a.id]).map((a) => a.id);
    if (!ids.length) return;
    const got = await loadBriefs(ids);
    if (!ctx.current()) return;
    for (const [id, b] of Object.entries(got)) {
      briefs[id] = b;
      const a = list.find((x) => x.id === id), old = els.get(id);
      if (!a || !old || lage) continue; // Lagebild: Kurzanalyse erst in der aufgeklappten Karte
      const el = attackCard(a, { open, brief: b });
      old.replaceWith(el);
      els.set(id, el);
    }
  }

  if (lage) mount(el, h("div", { class: "stack" },
    h("div", { class: "filters" }, search, info),
    aiSearch((q, range) => { location.hash = "#/attacks?" + new URLSearchParams({ range, q }); }, RANGES),
    saved, chips, ovBox,
    h("div", { class: "angriffe" },
      h("div", { class: "stack" }, h("div", { class: "filters" }, groupSeg), h("div", { class: "al" }, feed), more),
      h("aside", { class: "side" },
        card(_("Aktiv (15 Min)"), nAct, actList),
        card(_("Im gewählten Zeitraum"), h("div", { class: "note-box", style: { marginBottom: "8px" } }, _("Häufigste Werte; Klick filtert, nochmal Klick hebt auf.")), fsBox)))));
  else mount(el, h("div", { class: "angriffe" },
    h("div", { class: "stack" },
      h("div", { class: "filters" }, search, info),
      aiSearch((q, range) => { location.hash = "#/attacks?" + new URLSearchParams({ range, q }); }, RANGES), // Suche in Alltagssprache (hive/aiplus.go)
      saved, chips, feed, more),
    h("aside", { class: "side" },
      card(_("Aktiv (15 Min)"), nAct, h("div", { class: "note-box" }, _("Angreifer mit Aktivität in den letzten 15 Minuten (Zahl wie in der Kopfzeile)"))),
      card(_("Herkunft (angezeigte Angriffe)"), sideTop),
      card(_("So ist die Liste aufgebaut"), h("div", { class: "note-box" },
        _("Alle Ereignisse einer IP gehören zu einem Angriff, solange zwischen ihnen weniger als 15 Minuten liegen. "),
        _("Die Farbe zeigt, wie weit der Angreifer kam: "),
        STUFE.map((s, i) => [h("span", { style: { color: sevColor(i), fontWeight: 600 } }, s), i < 4 ? " → " : ""]),
        _(". Die Art (z. B. „SSH-Brute-Force“) ist aus dem Verhalten geschätzt."))))));
  await load();

  const matchesFilter = (a) => (!f.stufe.size || f.stufe.has(a.stufe)) && (!f.service || a.services.includes(f.service)) && (!f.success || a.success) && (!f.ai || (a.ai_replies || []).length > 0) && (!f.hideBrute || !a.brute) && !f.q;
  liveAttacks(ctx, (updated) => {
    if (f.paused) return;
    if (!f.own) updated = updated.filter((a) => !a.own);
    for (const a of updated.sort((x, y) => x.last - y.last)) {
      const i = list.findIndex((x) => x.id === a.id);
      if (i < 0 && !matchesFilter(a)) continue;
      if (i >= 0) list.splice(i, 1); else matched++;
      list.unshift(a);
      upsert(a);
    }
    setInfo();
  });
  ctx.every(30000, () => { if (!f.paused && !document.hidden) renderSide(); });
  // Lagebild: Verlauf und Feldstatistik jede Minute neu, solange man oben liest
  if (lage) ctx.every(60000, () => { if (!f.paused && !document.hidden && window.scrollY < 300 && !open.size) load(); });
}

// Umschalter der Seite "Angriffe": gebündelt, einzelne Ereignisse, Sitzungen (drei Routen).
// qs: liefert die gemeinsamen Filter als Adressteil; sie gelten in der neuen Ansicht weiter.
export function viewSwitch(cur, qs) {
  return h("div", { class: "seg", role: "group", "aria-label": _("Ansicht") },
    [["gruppen", "#/attacks", _("Gebündelt")], ["einzeln", "#/feed", _("Einzelne Ereignisse")], ["sitzungen", "#/sessions", _("Sitzungen")]].map(([k, href, label]) =>
      h("button", { class: cur === k ? "on" : "", "aria-pressed": String(cur === k), onclick: () => { const q = qs ? qs() : ""; location.hash = href + (q ? "?" + q : ""); } }, label)));
}

// ---------- Gemeinsame Filter der drei Ansichten (hive/attackfilter.go) ----------
// Zeitraum, Suche (Suchsprache), Stufe und Dienst; Sitzungen und Ereignisse filtert der Hive
// über die passenden Angriffe.
export function sharedFromQuery(params) {
  return {
    range: rangeOK(params.get("range")) ? params.get("range") : rangeOK(store("attRange")) ? store("attRange") : "24h",
    q: params.get("q") || "",
    stufe: new Set((params.get("stufe") || "").split(",").filter((x) => /^[0-4]$/.test(x)).map(Number)),
    service: params.get("service") || "",
    own: params.get("own") === "1", // eigene Tests zeigen: derselbe Schalter in beiden Ansichten
  };
}
export function sharedQS(f) {
  const p = new URLSearchParams();
  if (f.range && f.range !== "24h") p.set("range", f.range);
  if (f.q) p.set("q", f.q);
  if (f.stufe && f.stufe.size) p.set("stufe", [...f.stufe].join(","));
  if (f.service) p.set("service", f.service);
  if (f.own) p.set("own", "1");
  return p.toString();
}
// Parameter für /api/sessions und /api/events (Suche heißt dort aq, weil q die Textsuche ist)
export function sharedParams(f, p = new URLSearchParams()) {
  p.set("range", f.range);
  if (f.q) p.set("aq", f.q);
  if (f.stufe.size) p.set("stufe", [...f.stufe].join(","));
  if (f.service) p.set("service", f.service);
  if (f.own) p.set("own", "1");
  return p;
}
export const sharedRange = (f, onChange) => rangePicker(f.range, RANGES, (v) => { f.range = v; store("attRange", v); onChange(); });
const CHIP_SERVICES = ["ssh", "telnet", "http", "https", "mysql", "redis", "rdp", "vnc", "ftp", "smtp"];
export function sharedBar(f, onChange, extra = null, allServices = []) {
  let t;
  const search = h("input", { type: "search", value: f.q, placeholder: _("Suchen, z. B. service:ssh stufe>=3"), title: _("Text oder Felder, z. B. service:ssh stufe>=3 cmd:*wget* -scanner:ja (mehr unter „Suchsprache“)"), "aria-label": _("Suche"),
    style: { minWidth: "320px", flex: "1" }, oninput: (e) => { clearTimeout(t); t = setTimeout(() => { f.q = e.target.value.trim(); onChange(); }, 350); } });
  const chips = h("div", { class: "filters" });
  const render = () => mount(chips,
    STUFE.map((st, i) => h("button", { class: "fchip" + (f.stufe.has(i) ? " on" : ""), "aria-pressed": String(f.stufe.has(i)), onclick: () => { f.stufe.has(i) ? f.stufe.delete(i) : f.stufe.add(i); render(); onChange(); } },
      h("i", { style: { background: sevColor(i) } }), st)),
    h("span", { class: "fsep" }),
    CHIP_SERVICES.map((sv) => h("button", { class: "fchip" + (f.service === sv ? " on" : ""), "aria-pressed": String(f.service === sv),
      onclick: () => { f.service = f.service === sv ? "" : sv; render(); onChange(); } }, h("i", { style: { background: svcColor(sv) } }), svcName(sv))),
    allServices.length ? h("select", { "aria-label": _("Weitere Dienste"), onchange: (e) => { f.service = e.target.value; render(); onChange(); } },
      h("option", { value: "" }, _("Weitere Dienste …")), allServices.filter((sv) => !CHIP_SERVICES.includes(sv)).map((sv) => h("option", { value: sv, selected: f.service === sv }, svcName(sv)))) : null);
  render();
  return h("div", { class: "stack" }, h("div", { class: "filters" }, search, extra), chips);
}


// ---------- Angreiferseite: viele Angriffe einer IP ("Zusammenfassung zuerst") ----------
// Ab dem 4. Angriff: oben eine Auswertung über ALLE Angriffe (hive/history.go, über die ganze
// Aufbewahrung), darunter die letzten 3 als volle Karten, ältere auf Knopfdruck als kompakte
// Zeilen, die sich zur vollen Karte aufklappen. Bis 3 Angriffe bleibt die Liste wie bisher.
export const HISTORY_FROM = 4;

const fmtDayTime = (ms) => new Date(ms).toLocaleString(LOCALE, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const fmtGap = (ms) => (ms >= 48 * 3600e3 ? _`${Math.round(ms / 86400e3)} Tage` : fmtDur(ms).replace(/ \d+ s$/, ""));

function historyTiles(hs) {
  const t = (label, value, hint) => h("div", { class: "card tile" }, h("div", { class: "label" }, label), h("div", { class: "value num" }, value), h("div", { class: "hint" }, hint));
  return h("div", { class: "grid kpi" },
    t(_("Angriffe"), fmtNum(hs.attacks), `an ${plural(hs.days, "Tag", "Tagen")}`),
    t(_("Rhythmus"), hs.median_gap_ms ? "≈ " + fmtGap(hs.median_gap_ms) : "–", _("Abstand zwischen Angriffen (Median)")),
    t(_("Mit angenommenem Login"), fmtNum(hs.logins_ok), _`Angriffe, bei ${fmtNum(hs.logins)} Login-Versuchen`),
    t(_("Zuletzt"), relTime(hs.last), fmtDayTime(hs.last)));
}

// Zeitstreifen: ein Punkt je Angriff, Farbe = Stufe, groß = Befehle ausgeführt, dunkel = Nacht (0–6 Uhr, Browser-Zeit)
function historyStrip(hs) {
  const pts = hs.points || [];
  if (!pts.length) return null;
  const from = pts[0].t - 3600e3, to = Math.max(Date.now(), hs.last) + 3600e3, span = Math.max(1, to - from);
  const x = (ms) => Math.min(100, Math.max(0, ((ms - from) / span) * 100));
  const nights = [];
  for (let d = new Date(from); d.getTime() < to && nights.length < 400; d = new Date(d.getTime() + 86400e3)) {
    const n0 = new Date(d); n0.setHours(0, 0, 0, 0);
    const a = x(n0.getTime()), b = x(n0.getTime() + 6 * 3600e3);
    if (b > a) nights.push(h("div", { class: "hs-night", style: { left: a + "%", width: (b - a) + "%" } }));
  }
  const dots = pts.map((p) => h("span", {
    class: "hs-dot" + (p.commands ? " big" : ""), style: { left: x(p.t) + "%", "--c": sevColor(p.stufe) },
    title: _`${fmtDayTime(p.t)} · ${STUFE[p.stufe]} · ${p.kind || ""}\n${fmtNum(p.logins)} Logins${p.commands ? _` · ${fmtNum(p.commands)} Befehle` : ""}${p.success ? _(" · Login angenommen") : ""}`,
  }));
  return h("div", null, h("div", { class: "hs-strip" }, nights, dots),
    h("div", { class: "hs-axis" }, h("span", null, fmtDayTime(pts[0].t)), h("span", null, _("dunkel = Nacht (0–6 Uhr)")), h("span", null, _("jetzt"))));
}

function historyStages(hs) {
  const total = hs.by_stufe.reduce((a, b) => a + b, 0) || 1;
  return h("div", null,
    h("div", { class: "hs-stbar" }, hs.by_stufe.map((n, s) => (n ? h("i", { style: { width: (n / total) * 100 + "%", background: sevColor(s) }, title: _`${STUFE[s]}: ${fmtNum(n)} Angriffe` }) : null))),
    h("div", { class: "hs-legend" }, hs.by_stufe.map((n, s) => (n ? h("span", null, h("i", { class: "dot", style: { background: sevColor(s) } }), `${STUFE[s]} ${fmtNum(n)}`) : null))));
}

// Kompakte Zeilen älterer Angriffe; Klick klappt die volle Karte auf. cache hält die Zeilen,
// damit aufgeklappte beim Nachladen weiterer Zeilen offen bleiben.
function olderRows(list, open, cache) {
  return h("div", { class: "hs-rows" }, list.map((a) => {
    if (cache.has(a.id)) return cache.get(a.id);
    const box = h("div", { class: "hs-x", hidden: true });
    let built = false;
    const row = h("div", {
      class: "hs-row", tabindex: 0, role: "button", "aria-expanded": "false",
      onclick: () => {
        const on = box.hidden;
        if (on && !built) { mount(box, attackCard(a, { showIP: false, open })); built = true; }
        box.hidden = !on;
        row.classList.toggle("open", on);
        row.setAttribute("aria-expanded", on ? "true" : "false");
      },
      onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); row.click(); } },
    },
    h("span", { class: "w num" }, fmtDayTime(a.first)),
    h("span", { class: "k" }, h("i", { class: "dot", style: { background: sevColor(a.stufe) } }), STUFE[a.stufe] + " · " + a.profile),
    h("span", { class: "n num" }, a.counts && a.counts.login ? _`${fmtNum(a.counts.login)} Logins` : ""),
    h("span", { class: "n num" }, a.commands && a.commands.length ? _`${fmtNum(a.commands.length)} Befehle` : ""),
    h("span", { class: "n num" }, fmtDur(Math.max(0, a.last - a.first)).replace(/ \d+ s$/, "")));
    const el = h("div", null, row, box);
    cache.set(a.id, el);
    return el;
  }));
}

// historyView: Zusammenfassung, letzte 3 Karten und ältere Angriffe. attacks: neueste zuerst.
export function historyView(hs, attacks, { open = null } = {}) {
  let shown = 3;
  const older = h("div"), more = h("div", { class: "hs-more" }), cache = new Map();
  const draw = () => {
    mount(older, shown > 3 ? [h("h3", { class: "hs-h3" }, _("Ältere Angriffe"), h("span", { class: "r" }, _("anklicken zum Aufklappen"))), olderRows(attacks.slice(3, shown), open, cache)] : []);
    const rest = attacks.length - shown;
    mount(more, rest > 0
      ? [h("button", { class: "btn", onclick: () => { shown = Math.min(attacks.length, shown + 10); draw(); } }, _`${Math.min(10, rest)} ältere anzeigen`),
        rest > 10 ? h("button", { class: "linklike", onclick: () => { shown = attacks.length; draw(); } }, _`alle ${fmtNum(rest)}`) : null]
      : shown > 3 ? h("button", { class: "linklike", onclick: () => { shown = 3; draw(); } }, _("wieder einklappen")) : []);
  };
  draw();
  const notLoaded = hs.attacks - attacks.length;
  const nCmds = hs.commands.length + (hs.commands_more || 0);
  return h("div", { class: "hs" },
    historyTiles(hs),
    h("h3", { class: "hs-h3" }, _("Verlauf"), h("span", { class: "r" }, _("jeder Punkt ein Angriff, groß = Befehle ausgeführt"))),
    historyStrip(hs),
    h("h3", { class: "hs-h3" }, _("Wie weit er kam")),
    historyStages(hs),
    h("h3", { class: "hs-h3" }, _("Was er gemacht hat")),
    h("ul", { class: "hs-story" }, (hs.story || []).map((s) => h("li", null, s))),
    h("div", { class: "grid two" },
      h("div", null, h("h3", { class: "hs-h3" }, _("Häufigste Zugangsdaten"), h("span", { class: "r" }, _`${fmtNum(hs.creds_distinct)} verschiedene`)),
        hs.creds.length ? h("div", { class: "chips" }, hs.creds.map((c) => h("span", { class: "chip mono", title: c.key }, credText(c.key) + " ", h("b", null, fmtNum(c.n)))))
          : h("div", { class: "empty" }, _("Keine Logins."))),
      h("div", null, h("h3", { class: "hs-h3" }, _("Alle Befehle"), h("span", { class: "r" }, _`${fmtNum(nCmds)}, in Reihenfolge`)),
        hs.commands.length ? h("div", { class: "hs-term mono" }, hs.commands.map((c) => h("div", null, c)),
          hs.commands_more ? h("div", { class: "muted" }, _`… und ${fmtNum(hs.commands_more)} weitere`) : null)
          : h("div", { class: "empty" }, _("Keine Befehle ausgeführt.")))),
    hs.truncated ? h("p", { class: "muted" }, _("Sehr viele Ereignisse: Die ältesten Angriffe fehlen in der Auswertung.")) : null,
    h("h3", { class: "hs-h3" }, _("Letzte 3 Angriffe")),
    h("div", { class: "feed" }, attacks.slice(0, 3).map((a, k) => { a.seen = Math.max(hs.attacks, attacks.length) - k; return attackCard(a, { showIP: false, open }); })),
    older, more,
    notLoaded > 0 ? h("p", { class: "muted" }, _`Geladen sind die neuesten ${fmtNum(attacks.length)} Angriffe; die Zusammenfassung oben umfasst alle ${fmtNum(hs.attacks)}.`) : null);
}

// tarpitBadge: Haltezeit eines Angriffs. Bei mehreren Verbindungen ist sie die Summe;
// die Verbindungen liefen oft gleichzeitig, daher Anzahl und längste dazu.
function tarpitBadge(a) {
  if (!(a.tarpit_ms > 1000)) return null;
  const n = a.tarpit_conns || 0;
  if (n < 2) return h("span", { class: "badge tarpit" }, _`festgehalten ${fmtDur(a.tarpit_ms)}`);
  return h("span", { class: "badge tarpit", title: _`Summe der Haltezeiten aller ${n} festgehaltenen Verbindungen; sie liefen teils gleichzeitig. Längste einzelne: ${fmtDur(a.tarpit_max_ms)}.` },
    _`${fmtNum(n)}× festgehalten, zusammen ${fmtDur(a.tarpit_ms)}`);
}
