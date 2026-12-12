// Rasterglas-Personalisierung: merkt sich, was der Nutzer einstellt, und wendet es an. Pflicht in jedem Programm.
// Im <head> laden, damit beim Öffnen nichts umspringt:
//   <script src="personal.js" data-schluessel="heimdeck"></script>
// Danach, wenn die Seite steht (nach grund.js):
//   RasterglasPersonal.start(optionen)     wendet alles an, auch auf den Grund. optionen siehe unten, alle freiwillig
//   RasterglasPersonal.baue(element)       setzt die fertigen Einstellungen in ein Element (Abschnitte Farben, Hintergrund, Form)
//   RasterglasPersonal.werte()             aktuelle Werte als Objekt
//   RasterglasPersonal.setze({ton: 235})   ändert, speichert und wendet an. Ungültiges wird verworfen
//   RasterglasPersonal.zuruecksetzen()     nur das Aussehen. Bilder, Bildauswahl, Hintergrund Bild/Raster und Wechsel bleiben
//   RasterglasPersonal.stop()              hält den zeitgesteuerten Bildwechsel an (Oberfläche abgebaut, Theme gewechselt).
//                                          Ohne Grund auf der Seite ruht er von selbst, start() oder setze() startet ihn neu
//   RasterglasPersonal.farbton('#7fb0ff')  Farbton (0 bis 360) einer alten Farbe, zum Übernehmen alter Einstellungen
// Eigene Zeilen des Programms mit data-eigen markieren und in [data-teil="…"] anhängen. Sie bleiben beim Neuaufbau erhalten.
// optionen:
//   bilder: [{id: 'bifroest', name: 'Bifröst', url: '/bg/bifroest.svg'}]   Bilder, die das Programm mitbringt
//   ablage: {liste, lade, lege, weg}       eigene Bilder auf dem Server statt im Browser (siehe KONZEPT.md, Abschnitt 8)
//   werte:  {...}                          gespeicherte Werte vom Server, gehen vor dem Browser
// Jede Änderung meldet das Ereignis "rg-personal" am document (detail = alle Werte), etwa zum Speichern auf dem Server.
window.RasterglasPersonal = (() => {
  const AUSWAHL = {
    modus: ['dunkel', 'hell', 'system'],
    hintergrund: ['raster', 'bild'],
    grund: ['licht', 'puls', 'atem', 'still'],
    punktlicht: ['an', 'aus'],
    motiv: ['zustand', 'ecken', 'formen', 'aus'],
    wechsel: ['seite', '60', '300', '900', '3600', '86400'],
    ecken: ['rund', 'normal', 'eckig'],
    dichte: ['normal', 'kompakt'],
    bewegung: ['an', 'aus']
  };
  const BEREICH = { farbton: [0, 360], ton: [0, 360], satt: [0, 1.4], licht: [-.03, .03], tiefe: [0, 1], ausbreitung: [0, 1], dimmen: [.35, .9], weich: [0, 24] };
  // farbton und ton null heißen: Farbe des Programms (der Grundton folgt dann dem Akzent). bilder: gewählte Bilder, mehrere wechseln sich ab
  const VORGABE = { modus: 'dunkel', hintergrund: 'raster', grund: 'licht', punktlicht: 'an', ausbreitung: .3, motiv: 'zustand', bilder: [], wechsel: 'seite', dimmen: .6, weich: 0, ecken: 'rund', dichte: 'normal', bewegung: 'an', farbton: null, ton: null, satt: 1, licht: 0, tiefe: .6 };
  const W = document.documentElement;
  const schluessel = 'rasterglas:' + (document.currentScript?.dataset.schluessel || W.dataset.programm || 'allgemein');
  const ID = /^[\w-]{1,64}$/;

  const gueltig = teil => Object.fromEntries(Object.entries(teil || {}).filter(([k, v]) => {
    if ((k === 'farbton' || k === 'ton') && v === null) return true;
    if (k === 'bilder') return Array.isArray(v) && v.length <= 40 && v.every(x => typeof x === 'string' && ID.test(x));
    // Nur eigene Schlüssel: Sonst wären toString, constructor oder __proto__ Funktionen vom Prototyp und alles bräche ab
    if (Object.hasOwn(AUSWAHL, k)) return AUSWAHL[k].includes(v);
    return Object.hasOwn(BEREICH, k) && typeof v === 'number' && v >= BEREICH[k][0] && v <= BEREICH[k][1];
  }));
  // stand 2: Grundton folgt dem Programm. Ältere Speicherstände hatten immer 165 (den alten Standard) gespeichert,
  // das wird einmalig als „wie das Programm“ gelesen, sonst bliebe jedes Programm grün
  const lies = () => { try { const roh = JSON.parse(localStorage.getItem(schluessel)); if (roh && roh.stand !== 2 && roh.ton === 165) roh.ton = null; return gueltig(roh); } catch { return {}; } };
  let werte = { ...VORGABE, ...lies() };

  // ---- Bilder: mitgelieferte vom Programm, eigene in der Ablage (Standard: im Browser, IndexedDB)
  let programmBilder = [];
  const browserAblage = (() => {
    let db;
    const offen = () => db ??= new Promise((ok, nein) => {
      const r = indexedDB.open('rasterglas-bilder', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('bilder', { keyPath: 'id' });
      r.onsuccess = () => ok(r.result); r.onerror = () => nein(r.error);
    });
    const tu = async (art, f) => { const t = (await offen()).transaction('bilder', art); const r = f(t.objectStore('bilder')); return new Promise((ok, nein) => { t.oncomplete = () => ok(r.result); t.onerror = () => nein(t.error); }); };
    return {
      liste: async () => ((await tu('readonly', s => s.getAll())) || []).filter(b => b.schluessel === schluessel).map(b => ({ id: b.id, name: b.name })),
      lade: async id => (await tu('readonly', s => s.get(id)))?.blob,
      lege: async (blob, name) => { const id = 'e' + crypto.getRandomValues(new Uint32Array(2)).join(''); await tu('readwrite', s => s.put({ id, name, blob, schluessel })); return { id, name }; },
      weg: id => tu('readwrite', s => s.delete(id))
    };
  })();
  let ablage = browserAblage, eigeneBilder = [];
  const alleBilder = () => [...programmBilder.map(b => ({ ...b, mitgeliefert: true })), ...eigeneBilder];
  const geladen = new Map();
  // Liefert etwas, das sich zeichnen lässt. URLs vom eigenen Server gehen auch bei strenger Sicherheitsregel (img-src 'self'),
  // eigene Bilder kommen als Blob über createImageBitmap und brauchen deshalb keine blob:-Adresse
  const quelle = id => {
    if (geladen.has(id)) return geladen.get(id);
    const b = alleBilder().find(x => x.id === id);
    const p = !b ? Promise.resolve(null) : (async () => {
      const inhalt = b.url ?? await ablage.lade(id);
      if (!inhalt) return null;
      if (typeof inhalt === 'string') { const i = new Image(); i.src = inhalt; await i.decode(); return i; }
      return createImageBitmap(inhalt);
    })().catch(() => null);
    geladen.set(id, p);
    return p;
  };
  // Verkleinert ein hochgeladenes Bild auf höchstens 2560 px und speichert es als JPEG
  const verkleinere = async datei => {
    const bild = await createImageBitmap(datei), f = Math.min(1, 2560 / Math.max(bild.width, bild.height));
    const c = document.createElement('canvas'); c.width = Math.round(bild.width * f); c.height = Math.round(bild.height * f);
    c.getContext('2d').drawImage(bild, 0, 0, c.width, c.height);
    return new Promise(ok => c.toBlob(ok, 'image/jpeg', .86));
  };

  // Welches der gewählten Bilder gerade dran ist
  // ruht: Der Zeitgeber für den Bildwechsel steht, weil kein Grund auf der Seite ist oder stop() gerufen wurde
  let uhr, gezeigt, ruht = false;
  const grundDa = () => !!document.querySelector('canvas[data-rg-grund]');
  const waehleBild = () => {
    clearTimeout(uhr);
    const da = werte.bilder.filter(id => alleBilder().some(b => b.id === id));
    if (werte.hintergrund !== 'bild' || !da.length) return null;
    if (da.length === 1) return da[0];
    if (werte.wechsel === 'seite') {
      if (da.includes(gezeigt)) return gezeigt;
      let letztes; try { letztes = localStorage.getItem(schluessel + ':bild'); } catch { /* egal */ }
      const rest = da.filter(id => id !== letztes), neu = rest[Math.floor(Math.random() * rest.length)];
      try { localStorage.setItem(schluessel + ':bild', neu); } catch { /* egal */ }
      return neu;
    }
    const ms = +werte.wechsel * 1000, jetzt = Date.now();
    // Nur weiterzählen, solange ein Grund da ist. Kommt er wieder, startet wendeAn() den Zeitgeber neu
    if (grundDa()) uhr = setTimeout(zeigeBild, ms - jetzt % ms + 50); else ruht = true;
    return da[Math.floor(jetzt / ms) % da.length];
  };
  const zeigeBild = async () => {
    ruht = false;
    const id = waehleBild();
    gezeigt = id;
    const q = id ? await quelle(id) : null;
    if (id === gezeigt) window.RasterglasGrund?.bild(q);
  };

  const attribut = (n, v) => { if (v === null) delete W.dataset[n]; else if (W.dataset[n] !== v) W.dataset[n] = v; };
  let alteBildwahl = '';
  const wendeAn = () => {
    attribut('modus', werte.modus === 'system' ? null : werte.modus);
    attribut('dichte', werte.dichte === 'kompakt' ? 'kompakt' : null);
    attribut('bewegung', werte.bewegung === 'aus' ? 'aus' : null);
    attribut('ecken', werte.ecken === 'rund' ? null : werte.ecken);
    for (const n of ['satt', 'licht']) W.style.setProperty('--rg-' + n, werte[n]);
    if (werte.ton === null) W.style.removeProperty('--rg-ton'); else W.style.setProperty('--rg-ton', werte.ton);
    if (werte.farbton === null) W.style.removeProperty('--rg-farbton'); else W.style.setProperty('--rg-farbton', werte.farbton);
    document.querySelectorAll('canvas[data-rg-grund]').forEach(c => {
      // Nur schreiben, was sich ändert: Jede Änderung an data-weich lädt das Hintergrundbild neu
      const d = (k, v) => { v = String(v); if (c.dataset[k] !== v) c.dataset[k] = v; };
      d('bewegt', werte.grund); d('motiv', werte.motiv);
      d('punktlicht', werte.punktlicht); d('ausbreitung', werte.ausbreitung);
      // data-tiefe-faktor: Seiten mit viel Text ohne Kacheln dämpfen die Prägung, etwa mit .6
      d('tiefe', werte.tiefe * +(c.dataset.tiefeFaktor || 1));
      d('dimmen', werte.dimmen); d('weich', werte.weich);
    });
    const wahl = [werte.hintergrund, werte.wechsel, ...werte.bilder].join();
    if (wahl !== alteBildwahl) { alteBildwahl = wahl; if (werte.wechsel !== 'seite' || !werte.bilder.includes(gezeigt)) gezeigt = null; zeigeBild(); }
    else if (ruht && grundDa()) zeigeBild();
  };
  const setze = teil => {
    werte = { ...werte, ...gueltig(teil) };
    try { localStorage.setItem(schluessel, JSON.stringify({ ...werte, stand: 2 })); } catch { /* ohne Speicher gilt die Wahl nur für diesen Besuch */ }
    wendeAn();
    document.dispatchEvent(new CustomEvent('rg-personal', { detail: { ...werte } }));
  };
  const start = async (o = {}) => {
    if (o.werte) werte = { ...werte, ...gueltig(o.werte) };
    if (o.bilder) programmBilder = o.bilder.filter(b => ID.test(b.id) && b.url);
    if (o.ablage) ablage = o.ablage;
    alteBildwahl = '';
    wendeAn();
    try { eigeneBilder = await ablage.liste(); } catch { eigeneBilder = []; }
    alteBildwahl = ''; wendeAn();
    gebaut.forEach(el => el.isConnected ? neueGalerie(el) : gebaut.delete(el)); // falls baue() schon vorher lief
  };

  // ---- Fertige Einstellungen
  const esc = s => String(s).replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  const zeile = (name, hilfe, teil, art = '', extra = '') => `<div class="rg-zeile ${art}" ${extra}><div><b>${name}</b>${hilfe ? `<small>${hilfe}</small>` : ''}</div>${teil}</div>`;
  const wahl = (k, name, texte) => `<div class="rg-wahl" role="group" aria-label="${name}" data-p="${k}">${AUSWAHL[k].map((w, i) => `<button type="button" data-wert="${w}" aria-pressed="${werte[k] === w}">${texte[i]}</button>`).join('')}</div>`;
  const regler = (k, name, v, min, max, art = '') => `<span class="rg-regler ${art}"><i class="rg-leiste"></i><b></b><input type="range" data-p="${k}" min="${min}" max="${max}" step="any" value="${v}" aria-label="${name}"></span>`;
  const auswahl = (k, name, texte) => `<span class="rg-auswahl"><select data-p="${k}" aria-label="${name}">${AUSWAHL[k].map((w, i) => `<option value="${w}" ${werte[k] === w ? 'selected' : ''}>${texte[i]}</option>`).join('')}</select></span>`;
  const schalter = (k, name) => `<button type="button" class="rg-schalter" role="switch" aria-checked="${werte[k] === 'an'}" aria-label="${name}" data-p="${k}"><i></i></button>`;
  const sym = (n, s = '') => window.RasterglasSymbole ? RasterglasSymbole.linie(n) : s;
  const TOENE = [['Grün', 168], ['Blau', 245], ['Violett', 305], ['Petrol', 212], ['Moos', 125], ['Beere', 5]];
  // Ohne eigene Wahl steht der Regler auf der Farbe des Programms
  const programmTon = () => parseFloat(getComputedStyle(W).getPropertyValue('--rg-farbton')) || 0;
  const programmGrund = () => parseFloat(getComputedStyle(W).getPropertyValue('--rg-ton')) || programmTon();
  const galerie = () => alleBilder().map(b => `<div class="bild"><button type="button" class="waehlen" data-bild="${b.id}" aria-pressed="${werte.bilder.includes(b.id)}" aria-label="${esc(b.name || 'Eigenes Bild')}"><canvas width="224" height="140"></canvas><i class="haken">${sym('haken', '✓')}</i></button>${b.mitgeliefert ? '' : `<button type="button" class="weg" data-weg="${b.id}" aria-label="${esc(b.name || 'Bild')} löschen">${sym('tonne', '×')}</button>`}</div>`).join('') +
    `<label class="neu">${sym('plus', '+')}<span>Bild hinzufügen</span><input type="file" accept="image/jpeg,image/png,image/webp,image/avif" multiple data-neu hidden></label>`;
  const vorschau = el => el.querySelectorAll('.rg-bilder [data-bild]').forEach(async b => {
    const q = await quelle(b.dataset.bild), c = b.querySelector('canvas');
    if (!q || !c) return;
    const x = c.getContext('2d'), w = q.width || q.naturalWidth, h = q.height || q.naturalHeight, f = Math.max(c.width / w, c.height / h);
    x.drawImage(q, (c.width - w * f) / 2, (c.height - h * f) / 2, w * f, h * f);
  });
  const sichtbar = el => {
    const bild = werte.hintergrund === 'bild';
    el.querySelectorAll('[data-nur-bild]').forEach(z => { z.hidden = !bild; });
    el.querySelectorAll('[data-nur-licht]').forEach(z => { z.hidden = werte.punktlicht !== 'an'; });
    const w = el.querySelector('[data-nur-mehrere]');
    if (w) w.hidden = !bild || werte.bilder.filter(id => alleBilder().some(b => b.id === id)).length < 2;
  };
  const gebaut = new Set();
  const neueGalerie = el => { const g = el.querySelector('.rg-bilder'); if (g) { g.innerHTML = galerie(); vorschau(el); } sichtbar(el); };
  const baue = el => {
    // Eigene Zeilen des Programms (data-eigen) merken und nach dem Neuaufbau wieder in ihren Abschnitt setzen
    const eigen = [...el.querySelectorAll('[data-eigen]')].map(z => [z, z.closest('[data-teil]')?.dataset.teil]);
    gebaut.add(el);
    el.innerHTML =
      `<section class="rg-personal-teil" data-teil="farben"><h3 class="rg-gross">Farben</h3>` +
      zeile('Modus', '', wahl('modus', 'Modus', ['Nacht', 'Tag', 'System'])) +
      zeile('Akzentfarbe', 'Voreingestellt ist die Farbe des Programms.', `<div class="rg-reihe">${TOENE.map(t => `<button type="button" class="rg-tupfer" data-ton="${t[1]}" aria-label="${t[0]}" aria-pressed="${werte.farbton === t[1]}"></button>`).join('')}<button type="button" class="rg-knopf leise niedrig" data-ton="">Standard</button></div>`) +
      zeile('Eigener Farbton', 'Jeder Ton bleibt lesbar.', regler('farbton', 'Eigener Farbton', werte.farbton ?? programmTon(), 0, 360, 'ton')) +
      zeile('Grundton', 'Farbe von Hintergrund und Flächen. Voreingestellt folgt sie der Akzentfarbe.', regler('ton', 'Grundton', werte.ton ?? programmGrund(), 0, 360, 'ton')) +
      zeile('Farbigkeit', '', regler('satt', 'Farbigkeit', werte.satt, 0, 1.4)) +
      zeile('Helligkeit', '', regler('licht', 'Helligkeit', werte.licht, -.03, .03)) +
      `</section><section class="rg-personal-teil" data-teil="hintergrund"><h3 class="rg-gross">Hintergrund</h3>` +
      zeile('Hintergrund', 'Bei einem Bild liegt das Punktraster darüber.', wahl('hintergrund', 'Hintergrund', ['Raster', 'Bild'])) +
      zeile('Bilder', 'Wähle eins oder mehrere. Mehrere wechseln sich ab.', `<div class="rg-bilder">${galerie()}</div>`, 'voll', 'data-nur-bild') +
      zeile('Wechsel', 'Wann das nächste Bild kommt.', auswahl('wechsel', 'Wechsel', ['Bei jedem Öffnen', 'Jede Minute', 'Alle 5 Minuten', 'Alle 15 Minuten', 'Jede Stunde', 'Jeden Tag']), '', 'data-nur-bild data-nur-mehrere') +
      zeile('Abdunkeln', 'Ganz aus geht nicht, damit Schrift lesbar bleibt.', regler('dimmen', 'Abdunkeln', werte.dimmen, .35, .9), '', 'data-nur-bild') +
      zeile('Weichzeichnen', '', regler('weich', 'Weichzeichnen', werte.weich, 0, 24), '', 'data-nur-bild') +
      zeile('Bewegung im Hintergrund', '', wahl('grund', 'Bewegung im Hintergrund', ['Licht', 'Puls', 'Atem', 'Still'])) +
      zeile('Lichtfelder', 'Weiche Lichter treiben langsam durch die Punkte.', schalter('punktlicht', 'Lichtfelder'), 'kurz') +
      zeile('Ausbreitung', 'Wie weit Farbe und Lichtfelder in die Fläche reichen.', regler('ausbreitung', 'Ausbreitung', werte.ausbreitung, 0, 1)) +
      zeile('Motiv', 'Wo das Punktraster Farbe trägt.', wahl('motiv', 'Motiv', ['Zustand', 'Ecken', 'Formen', 'Aus'])) +
      zeile('Tiefe', 'Wie stark die Punkte eingedrückt sind.', regler('tiefe', 'Tiefe', werte.tiefe, 0, 1)) +
      `</section><section class="rg-personal-teil" data-teil="form"><h3 class="rg-gross">Form und Bewegung</h3>` +
      zeile('Ecken', '', wahl('ecken', 'Ecken', ['Rund', 'Normal', 'Eckig'])) +
      zeile('Dichte', 'Kompakt zeigt mehr auf einmal.', wahl('dichte', 'Dichte', ['Normal', 'Kompakt'])) +
      zeile('Animationen', 'Aus heißt: Alles wechselt sofort, auch der Hintergrund steht.', schalter('bewegung', 'Animationen'), 'kurz') +
      zeile('Zurücksetzen', 'Setzt nur das Aussehen zurück. Deine Bilder bleiben.', '<button type="button" class="rg-knopf leise" data-zurueck>Zurücksetzen</button>') +
      `</section>`;
    // Über JavaScript statt als style im HTML, damit es auch bei strenger Sicherheitsregel (CSP) geht
    el.querySelectorAll('.rg-tupfer').forEach(b => b.style.setProperty('--farbton', b.dataset.ton));
    for (const [z, teil] of eigen) (el.querySelector(`[data-teil="${teil}"]`) || el).append(z);
    sichtbar(el); vorschau(el);
    if (window.Rasterglas) Rasterglas.start(el);
    if (el.rgPersonal) return;
    el.rgPersonal = true;
    const tupfer = () => el.querySelectorAll('.rg-tupfer').forEach(b => b.setAttribute('aria-pressed', werte.farbton === +b.dataset.ton));
    el.addEventListener('rg-wahl', e => { const k = e.target.dataset.p; if (k) { setze({ [k]: e.detail.dataset.wert }); sichtbar(el); } });
    el.addEventListener('rg-schalter', e => { const k = e.target.dataset.p; if (k === 'bewegung' || k === 'punktlicht') { setze({ [k]: e.detail ? 'an' : 'aus' }); sichtbar(el); } });
    el.addEventListener('input', e => { const k = e.target.dataset.p; if (k && e.target.type === 'range') { setze({ [k]: +e.target.value }); tupfer(); } });
    el.addEventListener('change', async e => {
      const k = e.target.dataset.p;
      if (k && e.target.tagName === 'SELECT') setze({ [k]: e.target.value });
      if (e.target.dataset.neu === undefined) return;
      const neu = [];
      for (const datei of e.target.files) {
        try { const b = await ablage.lege(await verkleinere(datei), datei.name.replace(/\.\w+$/, '').slice(0, 60)); eigeneBilder.push(b); neu.push(b.id); }
        catch { window.Rasterglas?.hinweis?.('Das Bild ließ sich nicht laden.'); }
      }
      e.target.value = '';
      if (neu.length) setze({ hintergrund: 'bild', bilder: [...werte.bilder, ...neu].slice(-40) });
      neueGalerie(el);
    });
    el.addEventListener('click', async e => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.ton !== undefined) { setze({ farbton: b.dataset.ton === '' ? null : +b.dataset.ton }); tupfer(); }
      if (b.dataset.zurueck !== undefined) { zuruecksetzen(); baue(el); }
      if (b.dataset.bild) {
        const an = !werte.bilder.includes(b.dataset.bild);
        b.setAttribute('aria-pressed', an);
        setze({ bilder: an ? [...werte.bilder, b.dataset.bild] : werte.bilder.filter(x => x !== b.dataset.bild) });
        sichtbar(el);
      }
      if (b.dataset.weg) {
        // Erst ausblenden, endgültig gelöscht wird nach dem Hinweis. So lässt es sich zurücknehmen
        const id = b.dataset.weg, bild = eigeneBilder.find(x => x.id === id), war = werte.bilder.includes(id);
        eigeneBilder = eigeneBilder.filter(x => x.id !== id);
        setze({ bilder: werte.bilder.filter(x => x !== id) });
        gebaut.forEach(neueGalerie);
        let zurueck = false;
        const weg = async () => { if (zurueck) return; try { await ablage.weg(id); geladen.delete(id); } catch { /* bleibt dann in der Ablage */ } };
        if (window.Rasterglas?.hinweis) Rasterglas.hinweis('Bild gelöscht.', { knopf: 'Rückgängig', aktion: () => { zurueck = true; eigeneBilder.push(bild); if (war) setze({ bilder: [...werte.bilder, id] }); gebaut.forEach(neueGalerie); } });
        setTimeout(weg, 6000);
      }
    });
  };
  // Nur das Aussehen. Die Bilder, ihre Auswahl, ob ein Bild gezeigt wird und wie oft es wechselt, bleiben
  const zuruecksetzen = () => setze({ ...VORGABE, hintergrund: werte.hintergrund, bilder: werte.bilder, wechsel: werte.wechsel });
  // Farbton einer beliebigen CSS-Farbe in OKLCH, etwa um alte Hex-Farben zu übernehmen
  const farbton = farbe => {
    const c = document.createElement('canvas').getContext('2d', { willReadFrequently: true }); c.fillStyle = farbe; c.fillRect(0, 0, 1, 1);
    const [r, g, b] = [...c.getImageData(0, 0, 1, 1).data].slice(0, 3).map(v => (v /= 255) <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    const l = Math.cbrt(.4122214708 * r + .5363325363 * g + .0514459929 * b), m = Math.cbrt(.2119034982 * r + .6806995451 * g + .1073969566 * b), s = Math.cbrt(.0883024619 * r + .2817188376 * g + .6299787005 * b);
    const A = 1.9779984951 * l - 2.428592205 * m + .4505937099 * s, B = .0259040371 * l + .7827717662 * m - .808675766 * s;
    return Math.round((Math.atan2(B, A) * 180 / Math.PI + 360) % 360);
  };

  wendeAn(); // sofort, noch vor dem ersten Bild
  // Für Programme, die ihre Oberfläche abbauen oder das Theme wechseln: hält den Bildwechsel an. start() oder setze() startet ihn neu
  const stop = () => { clearTimeout(uhr); ruht = true; };
  return { start, stop, baue, setze, zuruecksetzen, farbton, werte: () => ({ ...werte, bilder: [...werte.bilder] }) };
})();
