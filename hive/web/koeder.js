// Seite „Gestohlene Köder“ (hive/loot.go): Welche Datei mit erfundenen Zugangsdaten hat wer wann geholt,
// und wer hat die Daten daraus später an welchem Dienst ausprobiert. Jede Zeile zeigt diese Spur.
//
// Pfade und User-Agents kommen vom Angreifer: nur als Text über h().
import { _ } from "./i18n.js";
import { h, mount, api, fmtNum, fmtDateTime, fmtDur, relTime, toMs, plural } from "./dom.js";
import { state, header, tile, cc, ipLink, svcBadge } from "./app.js";

const DATEI = {
  env: ".env", php: "config.php", git: ".git/config", aws: ".aws/credentials", ssh: _("SSH-Schlüssel"), compose: "docker-compose.yml", backup: _("Datensicherung"),
};
const WAS = { login: _("Anmeldung"), request: _("Anfrage oder Befehl"), admin: _("Verwaltungsseite geöffnet"), ssh_key: _("SSH-Schlüssel angeboten") };
let nurBenutzt = false;

function spur(x) {
  const quelle = h("div", { class: "kd-wer" },
    h("div", { class: "kd-was" }, h("span", { class: "chip" }, DATEI[x.file] || x.file), h("span", { class: "mono kd-pfad", title: x.path }, x.path)),
    h("div", { class: "kd-ip" }, h("span", { class: "mono" }, ipLink(x.ip)), " ", cc(x.country), x.own ? h("span", { class: "badge" }, _("eigener Test")) : null),
    h("div", { class: "muted small" }, _`Gestohlen ${fmtDateTime(x.ts)}`, x.n > 1 ? _` · ${plural(x.n, "Abruf", "Abrufe")}` : ""),
    x.as_org || x.user_agent ? h("div", { class: "muted small kd-ua", title: x.user_agent || "" }, [x.as_org, x.user_agent].filter(Boolean).join(" · ")) : null);
  const uses = x.uses.map((u) => h("li", { class: "kd-use" + (u.same ? "" : " fremd") },
    h("div", { class: "kd-ip" }, h("span", { class: "mono" }, ipLink(u.ip)), " ", cc(u.country), " ", svcBadge(u.service, u.port), u.same ? null : h("span", { class: "badge err" }, _("andere Adresse"))),
    h("div", { class: "muted small" }, `${WAS[u.what] || WAS.request} · ${fmtDateTime(u.first)} · `, _`${fmtDur(Math.max(0, toMs(u.first) - toMs(x.ts)))} nach dem Diebstahl`, u.n > 1 ? ` · ${fmtNum(u.n)}×` : "")));
  return h("article", { class: "kd-spur" + (x.uses.length ? " benutzt" : "") }, quelle,
    x.uses.length ? h("ol", { class: "kd-uses", "aria-label": _("Benutzt von") }, uses) : h("div", { class: "kd-leer muted small" }, _("Bisher nicht benutzt")));
}

export async function viewKoeder(el, ctx) {
  let d = null, items = [];
  const kopf = h("div", { class: "grid kpi" }), liste = h("div", { class: "kd-liste" }), mehr = h("div", { class: "kd-mehr" });
  const knopf = (wert, text) => h("button", { type: "button", "aria-pressed": String(nurBenutzt === wert), onclick: () => { nurBenutzt = wert; malen(); laden(); } }, text);
  const wahl = h("div", { class: "seg", role: "group", "aria-label": _("Auswahl") });
  function malen() { mount(wahl, knopf(false, _("Alle")), knopf(true, _("Nur benutzte"))); }
  function zeigen() {
    mount(kopf,
      tile(_("Gestohlen"), fmtNum(d.thefts), _`von ${plural(d.ips, "Adresse", "Adressen")}`),
      tile(_("Davon benutzt"), fmtNum(d.used), _("Zugangsdaten hier wieder aufgetaucht")),
      tile(_("Weitergegeben"), fmtNum(d.other_ip), _("von einer anderen Adresse benutzt")),
      tile(_("Datensicherungen"), fmtNum(d.files.backup || 0), _("Abrufe, die nie fertig werden")));
    mount(liste, items.length ? items.map((x) => spur(x)) : h("div", { class: "empty" }, nurBenutzt
      ? _("Noch hat niemand gestohlene Daten benutzt. Manche kommen erst nach Tagen oder Wochen zurück.")
      : _("Noch hat niemand eine Köderdatei geholt. Zum Ausprobieren im Browser /.env am Honeypot-Port öffnen.")));
    mount(mehr, d.more ? h("button", { type: "button", class: "btn", onclick: () => laden(true) }, _("Ältere anzeigen")) : null);
  }
  async function laden(weiter = false) {
    const q = new URLSearchParams();
    if (nurBenutzt) q.set("used", "1");
    if (weiter && items.length) q.set("before", String(toMs(items.at(-1).ts)));
    const fuer = nurBenutzt, neu = await api("koeder?" + q);
    if (!ctx.current() || fuer !== nurBenutzt) return;
    d = neu;
    items = weiter ? [...items, ...neu.items] : neu.items;
    zeigen();
  }
  malen();
  mount(el, header(_("Gestohlene Köder"), { extra: [wahl] }),
    h("p", { class: "muted kd-text" }, _("Der Honeypot gibt Bots, was sie suchen: Dateien wie .env mit erfundenen Zugangsdaten. Jeder Abruf bekommt eigene Werte. Tauchen sie später am Honeypot auf, siehst du hier, wer sie gestohlen und wer sie benutzt hat. Werden sie nur woanders ausprobiert, erfährt Hivornet davon nichts."),
      state.user.role === "admin" ? [" ", h("a", { href: "#/settings/honeypot" }, _("Köder einstellen"))] : null),
    kopf, h("section", { class: "card" }, liste, mehr));
  await laden();
  ctx.every(30000, () => { if (!document.hidden && items.length <= 100) laden().catch(() => {}); });
}
