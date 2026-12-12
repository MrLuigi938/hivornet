// Rasterglas: Verhalten ohne Framework. Braucht werte.css und rasterglas.css.
//   Rasterglas.start(element)          richtet alles in einem Bereich ein, beliebig oft aufrufbar
//   Rasterglas.hinweis(text, {knopf, aktion})
//   Rasterglas.menue(x, y, element)    zeigt ein .rg-menue an einer Stelle
//   Rasterglas.erledige(knopf, versprechen, {laeuft, fertig})  zeigt Laden und danach den Haken
//   Rasterglas.blende(element)         öffnet ein Bild durch wachsende Punkte
//   Rasterglas.tausche(element, tun, richtung)  wechselt den Inhalt, eine Punktfront zieht nach rechts (1) oder links (-1)
//   Rasterglas.ordne(liste, tun)       lässt Kacheln an ihren neuen Platz gleiten, auch beim Löschen
//   Rasterglas.zahl(element, wert)     zählt auf einen neuen Wert
//   Rasterglas.zeichne()               zeichnet alle Punktraster neu, etwa nach einem Farbwechsel
// Ereignisse: rg-wahl (detail: gewähltes Element), rg-schalter (detail: true/false)
window.Rasterglas = (() => {
  const raster = new Set();
  const eingerichtet = new WeakSet();

  // ---- Zeiten und Kurven kommen aus werte.css, auch hier
  const wert = n => getComputedStyle(document.documentElement).getPropertyValue(`--rg-${n}`).trim();
  const zeit = n => { const w = wert('t-' + n); return parseFloat(w) * (w.endsWith('ms') ? 1 : 1000); };
  const spiele = (el, bilder, t, kurve, mehr) => el.animate(bilder, { duration: zeit(t), easing: wert('k-' + kurve), ...mehr }).finished.catch(() => {});

  // ---- Auswahlleiste: das Glas liegt auf [aria-current], [aria-selected=true] oder [aria-pressed=true]
  const GEWAEHLT = '[aria-current]:not([aria-current="false"]),[aria-selected="true"],[aria-pressed="true"]';
  const lege = wahl => {
    const ziel = wahl.querySelector(GEWAEHLT), glas = wahl.querySelector('.rg-glas');
    const weg = !ziel || !ziel.offsetWidth;
    if (glas.hidden !== weg) glas.hidden = weg; // nur bei Änderung, sonst löst der Beobachter sich selbst aus
    if (weg) return;
    glas.style.width = ziel.offsetWidth + 'px';
    glas.style.height = ziel.offsetHeight + 8 + 'px';
    glas.style.transform = `translate(${ziel.offsetLeft}px,${ziel.offsetTop - 4}px)`;
  };
  const wahlStart = wahl => {
    const glas = document.createElement('span');
    glas.className = 'rg-glas';
    wahl.prepend(glas);
    new ResizeObserver(() => lege(wahl)).observe(wahl);
    new MutationObserver(() => lege(wahl)).observe(wahl, { subtree: true, attributes: true, attributeFilter: ['aria-current', 'aria-selected', 'aria-pressed', 'hidden'] });
    lege(wahl);
    requestAnimationFrame(() => requestAnimationFrame(() => wahl.classList.add('bereit')));
    wahl.addEventListener('click', e => {
      // Links navigieren selbst, Knöpfe melden rg-wahl. data-selbst: das Programm setzt die Auswahl selbst
      const b = e.target.closest('button, a');
      if (!b || b.disabled || wahl.dataset.selbst !== undefined) return;
      const art = ['aria-current', 'aria-selected', 'aria-pressed'].find(a => wahl.querySelector(`[${a}]`)) || 'aria-current';
      wahl.querySelectorAll(`[${art}]`).forEach(x => art === 'aria-current' ? x.removeAttribute(art) : x.setAttribute(art, 'false'));
      b.setAttribute(art, 'true');
      wahl.dispatchEvent(new CustomEvent('rg-wahl', { bubbles: true, detail: b }));
    });
  };

  // ---- Punktraster. Zeichnet nur bei Änderungen und steht sonst still.
  const weich = (a, b, x) => { x = Math.max(0, Math.min(1, (x - a) / (b - a))); return x * x * (3 - 2 * x); };
  const misch = (a, b, t) => a.map((v, i) => v + (b[i] - v) * t);
  const glocke = (u, v, p, q, a, b) => Math.exp(-(((u - p) / a) ** 2 + ((v - q) / b) ** 2));
  const probe = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const farbe = (el, name) => {
    const s = document.createElement('i');
    s.style.cssText = `display:none;color:var(--rg-${name})`;
    el.parentNode.append(s);
    const wert = getComputedStyle(s).color;
    s.remove();
    probe.clearRect(0, 0, 1, 1); probe.fillStyle = wert; probe.fillRect(0, 0, 1, 1);
    return [...probe.getImageData(0, 0, 1, 1).data].slice(0, 3);
  };
  // Motive liefern an der Stelle u,v (0 bis 1): Stärke von Akzent, Übergang und Warnung, Sichtbarkeit, Grundstärke
  const MOTIVE = {
    zustand: (u, v, w, schmal) => [.95 * glocke(u, v, .93, .55, .2, .5) + .55 * glocke(u, v, .72, 1, .16, .4), .6 * glocke(u, v, .8, 0, .16, .35), w * .85 * glocke(u, v, .66, .28, .1, .34), (schmal ? weich(.25, .7, u) * (1 - weich(.5, .8, v)) : weich(.36, .6, u)) * (1 - weich(.62, 1, v)), .16],
    ecken: (u, v, w) => [1.1 * glocke(u, v, 1, 0, .3, .8), .6 * glocke(u, v, .86, .1, .12, .4), w * .85 * glocke(u, v, .72, .1, .1, .4), 1 - weich(.6, 1, v), 0],
    aus: () => [0, 0, 0, 0, 0]
  };
  const zeichneEins = c => {
    const b = c.clientWidth, h = c.clientHeight;
    if (!b || !h) return;
    const d = Math.min(devicePixelRatio || 1, 2), x2 = c.getContext('2d');
    c.width = Math.round(b * d); c.height = Math.round(h * d);
    x2.setTransform(d, 0, 0, d, 0, 0);
    const motiv = MOTIVE[c.dataset.rgRaster] || MOTIVE.zustand, w = c.rgWarnung ?? +(c.dataset.warnung || 0);
    const P = +(c.dataset.abstand || 17), k = P / 17;
    const F = Object.fromEntries(['akzent', 'uebergang', 'warnung', 'rille', 'grund'].map(n => [n, farbe(c, n)]));
    for (let y = P / 2; y < h; y += P) for (let x = b - P / 2; x > 0; x -= P) {
      const [a, s, o, sicht, basis] = motiv(x / b, y / h, w, b < 640 && P === 17), summe = a + s + o + .001, warm = weich(.25, .75, o / summe);
      const r = Math.min(Math.min(1, basis + summe) * sicht * 4.6, 4.1) * (1 - .16 * warm) * k;
      if (r < .35) continue;
      const ton = misch(misch(F.rille, misch(misch(F.akzent, F.uebergang, s / summe), F.warnung, warm), weich(.08, .4, summe)), F.grund, .1 + .3 * warm);
      x2.fillStyle = `rgb(${ton.map(Math.round)})`;
      x2.beginPath(); x2.arc(x, y, r, 0, 7); x2.fill();
    }
  };
  const still = () => zeit('punkte') < 5;
  const rasterStart = c => {
    raster.add(c);
    c.rgWarnung = +(c.dataset.warnung || 0);
    new ResizeObserver(() => zeichneEins(c)).observe(c);
    new MutationObserver(() => {
      const von = c.rgWarnung, nach = +(c.dataset.warnung || 0), t0 = performance.now();
      cancelAnimationFrame(c.rgLauf);
      const schritt = t => {
        const p = still(c) || von === nach ? 1 : Math.min(1, Math.max(0, (t - t0) / zeit('punkte')));
        c.rgWarnung = von + (nach - von) * weich(0, 1, p);
        zeichneEins(c);
        if (p < 1) c.rgLauf = requestAnimationFrame(schritt);
      };
      schritt(t0);
    }).observe(c, { attributes: true, attributeFilter: ['data-warnung', 'data-rg-raster'] });
  };
  const zeichne = () => raster.forEach(c => c.isConnected ? zeichneEins(c) : raster.delete(c));

  // ---- Schalter und Regler
  const schalterStart = b => b.addEventListener('click', () => {
    const an = b.getAttribute('aria-checked') !== 'true';
    b.setAttribute('aria-checked', an);
    b.dispatchEvent(new CustomEvent('rg-schalter', { bubbles: true, detail: an }));
  });
  const reglerStart = r => {
    const e = r.querySelector('input'), min = +(e.min || 0), max = +(e.max || 100);
    const zeige = () => r.style.setProperty('--v', (e.value - min) / (max - min));
    e.addEventListener('input', zeige);
    zeige();
  };

  // ---- Kurzhinweis und Menü
  const hinweis = (text, { knopf, aktion, dauer = 4000 } = {}) => {
    let kiste = document.querySelector('.rg-hinweise');
    if (!kiste) {
      kiste = document.createElement('div');
      kiste.className = 'rg rg-hinweise';
      kiste.style.background = 'none';
      kiste.setAttribute('role', 'status');
      document.body.append(kiste);
    }
    const h = document.createElement('div');
    h.className = 'rg-hinweis';
    h.append(Object.assign(document.createElement('span'), { textContent: text }));
    if (knopf) h.append(Object.assign(document.createElement('button'), { type: 'button', textContent: knopf, onclick: () => { h.remove(); aktion?.(); } }));
    kiste.replaceChildren(h);
    setTimeout(async () => { if (h.isConnected) await spiele(h, { opacity: [1, 0], transform: ['none', 'translateY(8px)'] }, 'kurz', 'weg', { fill: 'forwards' }); h.remove(); }, knopf ? Math.max(dauer, 8000) : dauer);
  };
  const menue = (x, y, m) => {
    if (!m.matches(':popover-open')) m.showPopover();
    m.style.left = Math.max(8, Math.min(x, innerWidth - m.offsetWidth - 8)) + 'px';
    m.style.top = Math.max(8, Math.min(y, innerHeight - m.offsetHeight - 8)) + 'px';
    m.querySelector('button')?.focus({ preventScroll: true });
  };
  const menueStart = m => {
    m.addEventListener('keydown', e => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      e.preventDefault();
      const b = [...m.querySelectorAll('button:not(:disabled)')], i = b.indexOf(document.activeElement);
      b[(i + (e.key === 'ArrowDown' ? 1 : -1) + b.length) % b.length].focus();
    });
    m.addEventListener('click', e => { if (e.target.closest('button') && m.matches(':popover-open')) m.hidePopover(); });
  };

  // ---- Aufklappliste: eigenes Aussehen, volle Tastaturbedienung, das <select> bleibt die Quelle
  let nr = 0;
  const auswahlStart = s => {
    const id = 'rg-l' + ++nr, b = document.createElement('button'), l = document.createElement('div'), text = document.createElement('span');
    const label = s.labels?.[0];
    if (label && !label.id) label.id = id + '-n';
    Object.assign(b, { type: 'button', className: 'rg-eingabe rg-klappe', id: id + '-b', disabled: s.disabled });
    for (const [k, v] of Object.entries({ role: 'combobox', 'aria-haspopup': 'listbox', 'aria-expanded': 'false', 'aria-controls': id })) b.setAttribute(k, v);
    if (label) b.setAttribute('aria-labelledby', `${label.id} ${id}-b`); else b.setAttribute('aria-label', s.getAttribute('aria-label') || '');
    for (const a of ['aria-invalid', 'aria-describedby']) if (s.hasAttribute(a)) b.setAttribute(a, s.getAttribute(a));
    Object.assign(l, { id, className: 'rg-menue rg-liste', popover: 'auto' });
    l.setAttribute('role', 'listbox');
    b.append(text);
    s.classList.add('ersetzt'); s.tabIndex = -1; s.setAttribute('aria-hidden', 'true');
    s.after(b, l);
    b.popoverTargetElement = l;
    let aktiv = -1, getippt = '', uhr;
    const o = () => [...l.querySelectorAll('[role="option"]')];
    const zeige = i => { const a = o(); a[aktiv]?.classList.remove('aktiv'); aktiv = i; a[i]?.classList.add('aktiv'); a[i]?.scrollIntoView({ block: 'nearest' }); if (a[i]) b.setAttribute('aria-activedescendant', a[i].id); };
    const baue = () => {
      l.replaceChildren();
      let gruppe = null;
      [...s.options].forEach((x, i) => {
        const g = x.parentNode.tagName === 'OPTGROUP' ? x.parentNode : null;
        if (g && g !== gruppe) l.append(Object.assign(document.createElement('div'), { className: 'gruppe', textContent: g.label }));
        gruppe = g;
        const d = document.createElement('div');
        d.id = `${id}-${i}`; d.setAttribute('role', 'option'); d.setAttribute('aria-selected', i === s.selectedIndex);
        if (x.disabled) d.setAttribute('aria-disabled', 'true');
        d.innerHTML = RasterglasSymbole.linie('haken');
        d.prepend(x.textContent);
        l.append(d);
      });
    };
    const stand = () => { text.textContent = s.options[s.selectedIndex]?.textContent || ''; };
    const nimm = i => { if (!s.options[i] || s.options[i].disabled) return; s.selectedIndex = i; stand(); l.hidePopover(); s.dispatchEvent(new Event('input', { bubbles: true })); s.dispatchEvent(new Event('change', { bubbles: true })); };
    const schritt = r => { let i = aktiv; do i += r; while (s.options[i]?.disabled); if (s.options[i]) zeige(i); };
    l.addEventListener('beforetoggle', e => {
      if (e.newState !== 'open') return;
      baue();
      const r = b.getBoundingClientRect(), hoch = Math.min(320, innerHeight / 2, s.options.length * 44 + 14), ueber = r.bottom + hoch + 14 > innerHeight && r.top > innerHeight - r.bottom;
      l.style.cssText = `width:${r.width}px;max-width:none;left:${r.left}px;${ueber ? `bottom:${innerHeight - r.top + 6}px;--rg-ursprung:bottom;--rg-weg:6px` : `top:${r.bottom + 6}px;--rg-ursprung:top`}`;
    });
    // Beim Rollen der Seite schließt die Liste. Der Beobachter hängt nur, solange sie offen ist, sonst bliebe für jede
    // Liste einer am Fenster zurück, auch wenn sie längst entfernt ist (etwa beim Neuaufbau der Einstellungen)
    const rollt = e => { if (!l.contains(e.target)) l.hidePopover(); };
    l.addEventListener('toggle', e => {
      const auf = e.newState === 'open';
      b.setAttribute('aria-expanded', auf);
      if (auf) { zeige(s.selectedIndex); addEventListener('scroll', rollt, { capture: true, passive: true }); }
      else { b.removeAttribute('aria-activedescendant'); removeEventListener('scroll', rollt, { capture: true }); }
    });
    l.addEventListener('pointermove', e => { const i = o().indexOf(e.target.closest('[role="option"]')); if (i >= 0 && i !== aktiv && !s.options[i].disabled) zeige(i); });
    l.addEventListener('click', e => { const i = o().indexOf(e.target.closest('[role="option"]')); if (i >= 0) { nimm(i); b.focus(); } });
    b.addEventListener('keydown', e => {
      const auf = l.matches(':popover-open');
      if (['ArrowDown', 'ArrowUp'].includes(e.key)) { e.preventDefault(); auf ? schritt(e.key === 'ArrowDown' ? 1 : -1) : l.showPopover(); }
      else if (auf && ['Home', 'End'].includes(e.key)) { e.preventDefault(); aktiv = e.key === 'Home' ? -1 : s.options.length; schritt(e.key === 'Home' ? 1 : -1); }
      else if (auf && ['Enter', ' ', 'Tab'].includes(e.key) && !(e.key === ' ' && getippt)) { if (e.key !== 'Tab') e.preventDefault(); nimm(aktiv); }
      else if (e.key.length === 1 && e.key !== ' ' && !e.ctrlKey && !e.metaKey) {
        clearTimeout(uhr); getippt += e.key.toLowerCase(); uhr = setTimeout(() => { getippt = ''; }, 600);
        const i = [...s.options].findIndex(x => !x.disabled && x.textContent.toLowerCase().startsWith(getippt));
        if (i >= 0) auf ? zeige(i) : nimm(i);
      }
    });
    s.addEventListener('focus', () => b.focus());
    s.addEventListener('change', stand);
    s.form?.addEventListener('reset', () => setTimeout(stand));
    new MutationObserver(() => { b.disabled = s.disabled; stand(); }).observe(s, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled'] });
    stand();
  };
  const zahlfeldStart = z => {
    const e = z.querySelector('input');
    const [weniger, mehr] = [['minus', 'Weniger', 'stepDown'], ['plus', 'Mehr', 'stepUp']].map(([sym, name, tu]) => {
      const k = Object.assign(document.createElement('button'), { type: 'button', innerHTML: RasterglasSymbole.linie(sym), disabled: e.disabled });
      k.setAttribute('aria-label', name);
      k.addEventListener('click', () => { e[tu](); e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); });
      return k;
    });
    e.before(weniger); e.after(mehr);
  };

  // ---- Bewegung, die CSS allein nicht kann
  const erledige = async (knopf, versprechen, { laeuft = 'Speichert', fertig = 'Gespeichert' } = {}) => {
    if (knopf.getAttribute('aria-busy') === 'true') return;
    const vorher = [...knopf.childNodes], breite = knopf.offsetWidth;
    const setze = (bild, t) => { knopf.innerHTML = bild; knopf.append(t); };
    knopf.style.minWidth = breite + 'px';
    knopf.setAttribute('aria-busy', 'true');
    setze('<i class="rg-laden"></i>', laeuft);
    const zurueck = () => { knopf.replaceChildren(...vorher); knopf.style.minWidth = ''; };
    try {
      const ergebnis = await versprechen;
      knopf.removeAttribute('aria-busy');
      setze(RasterglasSymbole.punkte('haken', 'welle'), fertig);
      setTimeout(zurueck, 1600);
      return ergebnis;
    } catch (f) { knopf.removeAttribute('aria-busy'); zurueck(); throw f; }
  };
  const blende = el => { el.classList.remove('rg-blende'); if (still()) return; void el.offsetWidth; el.classList.add('rg-blende'); el.addEventListener('animationend', () => el.classList.remove('rg-blende'), { once: true }); };
  const tausche = async (el, tun, richtung = 1) => {
    if (still()) { tun(); return; }
    el.parentNode.querySelectorAll('.rg-geht').forEach(x => x.remove());
    const alt = el.cloneNode(true);
    alt.classList.remove('rg-wechsel'); alt.classList.add('rg-geht');
    alt.removeAttribute('id'); alt.querySelectorAll('[id]').forEach(x => x.removeAttribute('id'));
    alt.inert = true; alt.setAttribute('aria-hidden', 'true');
    alt.style.cssText += `;position:absolute;margin:0;left:${el.offsetLeft}px;top:${el.offsetTop}px;width:${el.offsetWidth}px;pointer-events:none`;
    el.after(alt);
    // Höhe gleitet von alt zu neu, sonst springt alles darunter (etwa die Fußzeile) mitten in der Blende an seinen Platz.
    // Stand man weiter unten, rollt die Seite weich an den Anfang des Bereichs, statt am Ende hart abgeschnitten zu werden
    const hoeheAlt = el.offsetHeight;
    tun();
    const hoeheNeu = el.offsetHeight, oben = el.getBoundingClientRect().top + scrollY - 16;
    if (hoeheNeu < hoeheAlt) spiele(el, { minHeight: [hoeheAlt + 'px', hoeheNeu + 'px'] }, 'lang', 'sanft');
    if (scrollY > oben) scrollTo({ top: Math.max(0, oben), behavior: 'smooth' });
    el.style.setProperty('--richtung', richtung);
    el.classList.remove('rg-wechsel'); void el.offsetWidth; el.classList.add('rg-wechsel');
    el.addEventListener('animationend', e => { if (e.target === el) el.classList.remove('rg-wechsel'); }, { once: true });
    await spiele(alt, { opacity: [1, 0], transform: ['none', `translateX(${-26 * richtung}px)`] }, 'mittel', 'sanft', { fill: 'forwards' });
    alt.remove();
  };
  const ordne = (liste, tun) => {
    const vorher = new Map([...liste.children].map(k => [k, k.getBoundingClientRect()]));
    tun();
    for (const k of liste.children) {
      const a = vorher.get(k), n = k.getBoundingClientRect();
      if (!a) spiele(k, { opacity: [0, 1], transform: ['scale(.96)', 'none'] }, 'mittel', 'an');
      else if (a.left !== n.left || a.top !== n.top) spiele(k, { transform: [`translate(${a.left - n.left}px,${a.top - n.top}px)`, 'none'] }, 'lang', 'an');
    }
  };
  const zahl = (el, ziel) => {
    const lies = t => parseFloat(t.replace(/\./g, '').replace(',', '.')) || 0;
    const von = lies(el.textContent), stellen = (String(ziel).split('.')[1] || '').length, t0 = performance.now(), d = zeit('auftritt') * 1.2;
    cancelAnimationFrame(el.rgZahl);
    const schritt = t => {
      const p = Math.min(1, Math.max(0, (t - t0) / d)), q = p * p * (3 - 2 * p);
      el.textContent = (von + (ziel - von) * q).toLocaleString('de-DE', { minimumFractionDigits: stellen, maximumFractionDigits: stellen });
      if (p < 1) el.rgZahl = requestAnimationFrame(schritt);
    };
    schritt(t0);
  };

  // data-rg-stand="72" statt style="--stand:72%", für Programme mit strenger Sicherheitsregel (CSP)
  const standStart = el => {
    const setze = () => el.style.setProperty('--stand', (parseFloat(el.dataset.rgStand) || 0) + '%');
    new MutationObserver(setze).observe(el, { attributes: true, attributeFilter: ['data-rg-stand'] });
    setze();
  };

  const TEILE = [['[data-rg-stand]', standStart], ['.rg-auswahl > select', auswahlStart], ['.rg-zahlfeld', zahlfeldStart], ['.rg-wahl', wahlStart], ['canvas[data-rg-raster]', rasterStart], ['.rg-schalter', schalterStart], ['.rg-regler', reglerStart], ['.rg-menue[popover]', menueStart]];
  const start = (wurzel = document) => TEILE.forEach(([q, f]) => wurzel.querySelectorAll(q).forEach(el => { if (!eingerichtet.has(el)) { eingerichtet.add(el); f(el); } }));

  new MutationObserver(zeichne).observe(document.documentElement, { attributes: true, attributeFilter: ['data-programm', 'data-modus', 'data-akzent', 'style'] });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', zeichne);
  return { start, hinweis, menue, zeichne, erledige, blende, tausche, ordne, zahl };
})();
