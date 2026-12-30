// Seite „Hilfe“ (#/hilfe): Checkliste für den Start mit echtem Zustand, was auf welcher Seite steht,
// Begriffe und häufige Fragen. Der Rundgang (rundgang.js) endet hier.
import { h, mount, api, fmtNum } from "./dom.js";
import { state, header, card } from "./app.js";
import { STUFE, sevColor } from "./attacks.js";
import { starteRundgang } from "./rundgang.js";
import { _ } from "./i18n.js";

// Zustand: "ok" erledigt, "offen" noch zu tun, "kann" freiwillig, "warte" lässt sich gerade nicht feststellen.
// Er steht als Zeichen und als Wort da, nie nur als Farbe.
const ZUSTAND = { ok: ["✓", _("erledigt")], offen: ["!", _("noch offen")], kann: ["+", _("freiwillig")], warte: ["…", _("unklar")] };

async function checkliste() {
  const admin = state.user.role === "admin";
  const [sys, x] = await Promise.all([api("system").catch(() => null), admin ? api("extras").catch(() => null) : null]);
  const sensoren = sys?.sensors || [], frisch = sensoren.filter((s) => Date.now() - Date.parse(s.seen) < 120000);
  const sperre = frisch.map((s) => s.egress), ex = x?.extras || x || {}, n = ex.notify || {};
  const besucher = sys?.hive?.attackers || 0;
  const punkt = (z, titel, text, ...mehr) => h("li", { class: "es-punkt es-" + z },
    h("span", { class: "es-zeichen", "aria-hidden": "true" }, ZUSTAND[z][0]),
    h("div", null, h("b", null, titel), " ", h("span", { class: "badge" + (z === "ok" ? " ok" : z === "offen" ? " err" : "") }, ZUSTAND[z][1]), h("p", null, text), mehr.filter(Boolean)));
  const zu = (href, text) => h("a", { class: "btn small", href }, text);
  return h("ol", { class: "erste-schritte" },
    punkt(!sys ? "warte" : frisch.length ? "ok" : "offen", _("Honeypot verbunden"),
      frisch.length ? _("Der Honeypot meldet sich beim Hive. Seine Dienste laufen.") : _("Der Honeypot hat sich noch nicht gemeldet. Nach dem Start dauert das bis zu einer Minute. Bleibt es dabei, prüfe unter System, ob er läuft."),
      zu("#/system", _("System öffnen"))),
    punkt(!frisch.length || sperre.every((e) => e !== "gesperrt" && e !== "offen") ? "warte" : sperre.every((e) => e === "gesperrt") ? "ok" : "offen", _("Netzsperre aktiv"),
      _("Sie verhindert, dass jemand vom Honeypot aus in dein Heimnetz oder ins Internet kommt. Auf dem fertigen Raspberry-Pi-Image ist sie schon eingerichtet, bei Docker setzt sie „sudo sh tools/firewall.sh“.")),
    punkt(besucher ? "ok" : "offen", _("Ports im Router weitergeleitet"),
      besucher ? _`Es sind schon Verbindungen angekommen (${fmtNum(besucher)} Adressen bisher).` : _("Erst mit einer Portweiterleitung erreichen Angreifer den Honeypot. Leite im Router zum Beispiel 22, 23, 80 und 443 auf das Gerät weiter. Die Oberfläche selbst (Port 8088) gehört nie ins Internet."),
      zu("#/settings/honeypot", _("Welche Ports es gibt")), h("a", { class: "btn small", href: "https://github.com/MrLuigi938/hivornet#router-portweiterleitung", target: "_blank", rel: "noopener noreferrer" }, _("Anleitung"))),
    admin ? punkt(n.ntfy_url || n.telegram_chat || n.webhook_url || n.email_to ? "ok" : "kann", _("Benachrichtigungen"),
      _("Lass dir Bescheid geben, wenn jemand einbricht oder etwas nicht mehr läuft: per E-Mail, ntfy, Telegram oder Webhook."), zu("#/settings/weitergabe", _("Einrichten"))) : null,
    punkt(state.user.totp ? "ok" : "kann", _("Zweiter Faktor"),
      _("Schützt dein Konto zusätzlich mit einem Code aus einer Authenticator-App."), zu("#/settings/zugang", _("Einrichten"))),
    admin ? punkt(ex.abuse_report?.enabled ? "ok" : "kann", _("Angreifer melden"),
      _("Hivornet kann Angreifer automatisch an AbuseIPDB und andere melden und so anderen helfen. Dafür brauchst du dort ein kostenloses Konto."), zu("#/settings/weitergabe", _("Einrichten"))) : null);
}

const SEITEN = () => [
  ["#/", _("Dashboard"), _("Kennzahlen, Weltkarte, gerade aktive Angreifer und Top-Listen.")],
  ["#/attacks", _("Angriffe"), _("Alles, was eine Adresse in einem Zug getan hat, mit Stufe, vermuteter Art und Zusammenfassung. Ein Klick öffnet die ganze Akte.")],
  ["#/analysis", _("Analyse"), _("Erkannte Muster, ausgenutzte Lücken, Werkzeuge der Angreifer und zusammengehörige Kampagnen.")],
  ["#/insights", _("Erkenntnisse"), _("Was neu, ungewöhnlich oder wiederkehrend ist, und wie viel Zeit Angreifer verloren haben.")],
  ["#/funde", _("Funde"), _("Adressen und Dateien, die Angreifer nachladen wollten: untersucht, nie ausgeführt.")],
  ["#/koeder", _("Gestohlene Köder"), _("Wer eine Datei mit erfundenen Zugangsdaten geholt hat und wer sie später benutzt.")],
  ["#/creds", _("Zugangsdaten"), _("Welche Benutzernamen und Passwörter ausprobiert werden. Nutzt du eines davon selbst, ändere es.")],
  ["#/tarpit", _("Tarpit"), _("Wer gerade festgehalten wird und wie lange.")],
  ["#/system", _("System"), _("Zustand von Hive, Honeypot, Speicher und Updates.")],
];

const BEGRIFFE = () => [
  [_("Honeypot"), _("Eine Attrappe. Sie sieht aus wie ein echter Dienst, enthält aber nichts Echtes und zeichnet alles auf.")],
  [_("Hive"), _("Die Auswertung: Sie sammelt, was der Honeypot meldet, und zeigt es hier an.")],
  [_("Sensor"), _("Ein Honeypot, der an den Hive meldet. Du kannst mehrere betreiben, auch an verschiedenen Orten.")],
  [_("Tarpit"), _("Eine Teergrube: Die Verbindung bleibt offen, liefert aber nur winzige Häppchen. Das hält Angreifer auf und kostet dich fast nichts.")],
  [_("Köder"), _("Nachgebaute Seiten oft angegriffener Produkte, etwa Router, Kameras oder Verwaltungsoberflächen.")],
  [_("Nachladen"), _("Der Angreifer versucht, ein Programm aus dem Netz zu holen und zu starten.")],
  [_("CVE"), _("Die weltweit eindeutige Nummer einer bekannten Sicherheitslücke.")],
  [_("Kampagne"), _("Mehrere Adressen, die dasselbe tun und deshalb wahrscheinlich zusammengehören.")],
];

const FRAGEN = () => [
  [_("Ist das gefährlich für mein Netz?"), _("Die Dienste sind Attrappen und führen nichts aus. Trotzdem gehört ein Honeypot am besten in ein eigenes Netz, und die Netzsperre sollte immer aktiv sein.")],
  [_("Jemand hat sich angemeldet. Muss ich etwas tun?"), _("Nein. „Login angenommen“ heißt, dass der Honeypot so getan hat, als ob. Genau dafür ist er da.")],
  [_("Ich sehe keine Angriffe. Woran liegt das?"), _("Meist fehlt die Portweiterleitung im Router, oder dein Anbieter gibt dir keine eigene öffentliche Adresse. Nach dem Weiterleiten dauert es oft nur Minuten bis zum ersten Besuch.")],
  [_("Sollte ich mich wehren oder zurückangreifen?"), _("Nein. Das ist fast überall verboten und trifft oft Unbeteiligte, deren Geräte selbst übernommen wurden. Melden hilft mehr.")],
  [_("Werden meine Daten irgendwohin geschickt?"), _("Nur, wenn du es einschaltest: Meldungen, Nachschlagen bei Dritten und Sprachmodelle sind zunächst aus.")],
];

export async function viewHilfe(el, ctx) {
  const start = () => starteRundgang({ admin: state.user.role === "admin" });
  header(_("Hilfe"), { extra: h("button", { type: "button", class: "btn primary", onclick: start }, _("Rundgang starten")) });
  const liste = h("div", null, await checkliste());
  mount(el, h("div", { class: "hilfe" },
    card(_("Erste Schritte"), liste),
    card(_("Was du wo findest"), h("dl", { class: "hilfe-liste" }, SEITEN().map(([href, name, text]) => h("div", null, h("dt", null, h("a", { href }, name)), h("dd", null, text))))),
    card(_("Wie weit kam der Angreifer?"), h("p", { class: "sub" }, _("Jeder Angriff bekommt eine Stufe von 0 bis 4:")),
      h("ol", { class: "stufen-liste", start: 0 }, [
        _("Jemand hat nur nachgesehen, ob ein Dienst antwortet."),
        _("Jemand hat Zugangsdaten probiert oder nach Schwachstellen gesucht."),
        _("Der Honeypot hat eine Anmeldung zum Schein angenommen."),
        _("Der Angreifer hat Befehle eingegeben. Ausgeführt wurde nichts."),
        _("Der Angreifer wollte ein Programm nachladen, meist Schadsoftware."),
      ].map((text, i) => h("li", null, h("i", { class: "dot", style: { background: sevColor(i) }, "aria-hidden": "true" }), h("b", null, `${i} · ${STUFE[i]}`), h("span", null, text))))),
    card(_("Begriffe"), h("dl", { class: "hilfe-liste" }, BEGRIFFE().map(([wort, text]) => h("div", null, h("dt", null, wort), h("dd", null, text))))),
    card(_("Häufige Fragen"), FRAGEN().map(([frage, text]) => h("details", null, h("summary", null, frage), h("p", null, text))))));
  ctx.every(20000, async () => { const neu = await checkliste(); if (ctx.current()) mount(liste, neu); });
}
