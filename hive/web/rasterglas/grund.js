// Rasterglas-Grund: geprägtes Punktraster mit Tiefe. Farbige Punkte liegen in denselben Vertiefungen wie die ungefärbten.
// <canvas class="rg-grund" data-rg-grund aria-hidden="true"></canvas>, danach RasterglasGrund.start()
//   data-warnung="0|1"                     Zustand, wechselt weich
//   data-motiv="zustand|ecken|formen|aus"   wo das Raster Farbe trägt
//   data-bewegt="licht|puls|atem|still"    vom Nutzer gewählt, Standard licht
//   data-tiefe="0..1"                      Stärke der Prägung, Standard .6
//   data-punktlicht="an|aus"               Lichtfelder in den Punkten, Standard an
//   data-ausbreitung="0..1"                wie weit die Farbe des Motivs und die Lichtfelder reichen, Standard .3
//   data-dimmen=".35...9", data-weich="0...24" nur mit Bild: wie stark es abgedunkelt und weichgezeichnet wird
//   data-rollt (ohne Wert)                 Raster rollt mit der Seite, Motive und Kachelsaum hängen dann an der Seite
//   data-hoehe="330"                       Höhe des farbigen Bereichs beim Motiv zustand, Pixel
//   data-tiefe-faktor=".6"                 dämpft die Tiefe auf Textseiten, wird von personal.js eingerechnet
// RasterglasGrund.bild(quelle)             Hintergrundbild (Image, ImageBitmap oder Canvas), null = keins. Setzt personal.js
// RasterglasGrund.puls(canvas)             ein einzelner Puls, etwa bei einer neuen Meldung
// Ohne WebGL bleibt der Grund glatt und einfarbig. Alles andere funktioniert weiter.
// Wie das alles innen zusammenspielt (Maske, Motiv, Gleiten, Rollen): docs/grund.md
window.RasterglasGrund = (() => {
  const VS = 'attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}';
  const FS = `precision highp float;
uniform sampler2D Z,I,J;uniform vec2 R,IG,JG;uniform float BI,BJ,UB,DIM,L,AU,AE,SB;uniform float D,S,H,t,T,W,M,B,hell;uniform vec3 G,A,U,X,ring;
const float P=20.;
float welle(vec2 p){return sin(p.x*.0041+1.3*sin(p.y*.0032+.6))+.6*sin(p.y*.0056-p.x*.0021+2.)+.35*sin((p.x+p.y)*.0034+4.);}
float gl(vec2 u,vec2 m,vec2 s){vec2 d=(u-m)/s;return exp(-dot(d,d));}
vec2 deckt(vec2 p,vec2 ig){vec2 s=p/R;float ra=R.x/R.y,ia=ig.x/ig.y;if(ra>ia)s.y=(s.y-.5)*ia/ra+.5;else s.x=(s.x-.5)*ra/ia+.5;return s;}
vec3 rgb(vec3 c){float l=c.x+.3963377774*c.y+.2158037573*c.z,m=c.x-.1055613458*c.y-.0638541728*c.z,s=c.x-.0894841775*c.y-1.291485548*c.z;l*=l*l;m*=m*m;s*=s*s;
 vec3 v=clamp(vec3(4.0767416621*l-3.3077115913*m+.2309699292*s,-1.2684380046*l+2.6097574011*m-.3413193965*s,-.0041960863*l-.7034186147*m+1.707614701*s),0.,1.);
 return mix(12.92*v,1.055*pow(v,vec3(1./2.4))-.055,step(.0031308,v));}
float hz(vec2 v){return fract(sin(dot(v,vec2(127.1,311.7)))*43758.5453);}
// Eine Form aus Punkten. dv = Abstand zur Mitte, gr = Größe, art 0..5, dreh = Drehung. Liefert die Abdeckung 0..1
float gestalt(vec2 dv,float gr,float art,float dreh){
 float c=cos(dreh),sn=sin(dreh);dv=mat2(c,sn,-sn,c)*dv;
 float r=length(dv),w=atan(dv.y,dv.x),d=r;
 if(art<.5)d=r;                                                    // Kreis
 else if(art<1.5){d=min(min(length(dv-gr*vec2(-.42,.12))/.62,length(dv-gr*vec2(.05,-.18))/.72),    // Wolke: vier Bäusche
   min(length(dv-gr*vec2(.48,.1))/.55,length(dv-gr*vec2(0.,.28))/.6));}
 else if(art<2.5)d=r/(1.+.32*cos(5.*w));                           // Blüte mit fünf Blättern
 else if(art<3.5)d=(abs(dv.x)+abs(dv.y))*.8;                       // Raute
 else if(art<4.5)return smoothstep(gr,gr-50.,r)*smoothstep(gr*.62,gr*.82,length(dv-gr*vec2(.42,-.24))); // Sichel
 else d=max(abs(dv.x)*.75,abs(dv.y-gr*.22*sin(dv.x/gr*4.))*3.2);   // Welle
 return smoothstep(gr,gr-50.,d);}
// Formen: Je Seitenstreifen (1,1 Bildschirmhöhen) erscheinen vier Formen aus Punkten an zufälligen Stellen, breiten sich
// langsam aus und vergehen wieder, jede auf ihrem eigenen Takt (52 bis 79 s): Kreis, Wolke, Blüte, Raute, Sichel oder Welle.
// Der Zustand kommt zuerst: In jedem Streifen oben rechts liegt ein fester Fleck, sofort da und ohne Lebenszyklus, der die
// Warnfarbe trägt, solange W > 0. So ist er beim Öffnen der Seite gleich sichtbar und auch weiter unten immer in der Nähe.
// Alles hängt an der Seite, beim Rollen wandert nichts
vec4 formen(vec2 m){
 float zh=R.y*1.1,reihe=floor(m.y/zh),s=0.,schmal=step(R.x,640.);vec3 f=vec3(0.);
 for(int j=-1;j<=1;j++){float rw=reihe+float(j);
  vec2 zc=vec2(mix(.84,.78,schmal)*R.x,(rw+.22)*zh);float zr=mix(150.,250.,AE)*(1.+.04*sin(t*.35));
  float zf=W*smoothstep(zr,zr-60.,length(m-zc)+28.*welle(m*3.+rw*40.));
  f.z=max(f.z,zf);s=max(s,zf);
  for(int i=0;i<4;i++){float fi=float(i);
   float ph=t/(52.+9.*fi)+hz(vec2(rw,fi))*3.,k=floor(ph),a=fract(ph);
   vec2 c=vec2(mix(.08,.92,hz(vec2(k,fi+rw*7.)))*R.x,(rw+mix(.12,.88,hz(vec2(fi+3.,k+rw*5.))))*zh);
   // Nicht über dem Zustandsfleck, damit er immer lesbar bleibt
   if(W>.01&&length(c-zc)<zr*1.6)continue;
   float gr=mix(120.,340.,AE)*(.7+.6*hz(vec2(k,rw+fi*9.)))*(.35+.65*smoothstep(0.,.45,a));
   float form=gestalt(m-c,gr,floor(hz(vec2(rw*3.+fi,k*1.7))*6.),hz(vec2(k,fi))*6.283)*smoothstep(0.,.12,a)*(1.-smoothstep(.7,1.,a));
   if(hz(vec2(k+fi,rw))<.65)f.x=max(f.x,form);else f.y=max(f.y,form*.9);
   s=max(s,form);}}
 return vec4(f,s);}
// Motiv: wo das Raster Farbe trägt. xyz = Anteile Akzent, Übergang, Warnung, w = Abdeckung.
// Der Rand lebt: Die Lage wird von zwei langsamen Wellen verbogen, so ragt die Farbe in Zungen hinein und verändert sich
vec4 motiv(vec2 m){
 float schmal=step(R.x,640.),a=mix(50.,140.,AE);
 vec2 mw=m+a*vec2(welle(m*2.2+vec2(t*4.,0.)),welle(m.yx*2.+vec2(320.,-t*3.)))*.5;
 vec2 u=vec2(mw.x/R.x,mw.y/H);
 vec3 f=vec3(0.);float s=0.;
 if(M<.5){f=vec3(.95*gl(u,vec2(.93,.55),vec2(.2,.5))+.55*gl(u,vec2(.72,1.),vec2(.16,.4)),.6*gl(u,vec2(.8,0.),vec2(.16,.35)),W*.9*gl(u,vec2(.66,.28),vec2(.1,.34)));
  s=mix(smoothstep(.4,.64,u.x),smoothstep(.3,.75,u.x)*(1.-smoothstep(.35,.6,u.y)),schmal)*(1.-smoothstep(.62,1.05,u.y));}
 else if(M<1.5){f=vec3(1.1*gl(u,vec2(1.,0.),vec2(.26,.8)),.6*gl(u,vec2(.86,.1),vec2(.12,.4)),W*.9*gl(u,vec2(.74,.1),vec2(.1,.4)));s=1.-smoothstep(.6,1.1,u.y);}
 else if(M<2.5)return formen(mw);
 return vec4(f,s);}
// Ausbreitung: Exponent für die Abdeckung. AE .3 = wie entworfen, 0 = nur der Kern, 1 = weit in die Fläche.
// An Kacheln (k) reicht die Farbe weiter, so legt sie sich um sie herum
float breit(vec4 mo,float k){return pow(mo.w*min(1.,mo.x+mo.y+mo.z),exp2((.3-AE)*3.2)*mix(1.,.4,k));}
void main(){
 vec2 p=vec2(gl_FragCoord.x,R.y*D-gl_FragCoord.y)/D,q=p+vec2(0.,S),m=(floor(q/P)+.5)*P,g=(q-m)/P;
 float d=length(g);
 vec3 zm=texture2D(Z,clamp((m-vec2(0.,S))/R,0.,1.)).rgb;
 // Der Kachelsaum hängt an der Seite: gemessen bei Rollstand SB, so wandert er beim Rollen mit den Punkten
 // Außerhalb der Maske gibt es keinen Saum. Sonst erbt, was neu ins Bild rollt, den Wert vom Rand und springt beim Neuzeichnen
 vec2 mb=(m-vec2(0.,SB))/R;float zb=texture2D(Z,clamp(mb,0.,1.)).b*step(0.,mb.y)*step(mb.y,1.);
 vec4 mo=motiv(m);vec3 f=mo.xyz;float s=mo.w;
 float n=welle(m*.9+vec2(0.,500.)),hub=0.,lampe=0.,w=0.;
 // Punktlicht (Felder): drei weiche Lichtfelder treiben langsam umher. Darin werden die Punkte etwas größer und heller,
 // danach gehen sie zurück. Die Punkte selbst bleiben, wo sie sind. AU = Ausbreitung 0..1, also wie groß die Felder sind.
 // Das hellste Feld zählt, nicht die Summe: Sonst füllen große Felder alles gleichmäßig und die Ausbreitung ist nicht mehr zu sehen
 float glanz=0.;
 if(L>.5){vec2 o=m-vec2(0.,S);float gr=mix(120.,620.,AU);for(int i=0;i<3;i++){float fi=float(i);vec2 z=R*vec2(.5+.42*sin(t*(.05+.013*fi)+fi*2.1),.5+.4*cos(t*(.04+.011*fi)+fi*1.3));vec2 e=(o-z)/gr;glanz=max(glanz,exp(-dot(e,e)));}}
 if(B>.5&&B<1.5)hub=sin(dot(m,vec2(.0058,.0034))-t*.55+n*.7);
 if(B>1.5&&B<2.5){w=1.25*sin(t*.16);vec2 z=R*vec2(.5+.46*sin(t*.17),.34+.3*cos(t*.11));vec2 e=(p-z)/mix(430.,380.,hell);lampe=exp(-dot(e,e));}
 if(ring.z>=0.){float a=length(m-ring.xy),e=(a-ring.z*210.)/85.;hub+=1.35*exp(-e*e)*exp(-ring.z*.42)*smoothstep(0.,.5,ring.z);}
 // Einzelne Punkte am Rand gehen früher an oder später aus, so löst sich der Rand in Punkte auf statt in einer Linie zu enden
 float zuf=fract(sin(dot(floor(q/P),vec2(127.1,311.7)))*43758.5453);
 float farbe=breit(mo,zb);farbe=farbe*smoothstep(0.,.35,farbe+.3*(zuf-.5));
 // Schrift liegt frei auf dem Grund: Das Raster läuft unter ihr weiter, nur etwas leiser. Kein Hof, kein Abdunkeln
 float text=smoothstep(0.,1.,zm.r*.3);
 // Zum Text hin werden die Punkte kleiner und flacher. Ganz leise bleiben sie bis unter die Schrift, so gibt es keine Kante
 // Farbe und Lichtfelder verschwinden unter Schrift ganz, nur die farblose Prägung bleibt leise
 // Unter Schrift werden farbige Punkte zu farblosen. Das Raster selbst bleibt, so entsteht kein Hof, die Schrift steht aber ruhig
 farbe*=1.-smoothstep(.05,.85,zm.r);glanz*=1.-smoothstep(.05,.7,zm.r);
 text=min(text,.9);
 float schrumpf=mix(1.,.4,text);
 float ruhig=1.-.8*text;
 float r=min(mix(.125+.04*smoothstep(-.9,1.3,n),.2,farbe)*(1.+.26*hub+.5*glanz),.25)*schrumpf,k=T*1.7*(1.+.65*hub+.6*glanz+mix(1.2,1.9,hell)*lampe)*ruhig;
 float c=cos(w),sn=sin(w);vec2 l=mat2(c,sn,-sn,c)*vec2(.7071);
 float b=1.1/(P*D),innen=1.-smoothstep(r-b,r+b,d),e=(d-r)/.05,rand=exp(-e*e)*dot(g/max(d,.01),l);
 // Am Tag fällt mehr Licht allein kaum auf, deshalb liegt die Umgebung leicht im Schatten.
 // So wenig, dass Text auch dort gut lesbar bleibt. Nicht um Text herum aussparen, das ergibt sichtbare Kästen
 float schein=0.;
 if(B>1.5&&B<2.5)schein=mix(lampe*.028,lampe*.105-.03,hell);
 vec3 lab=G+vec3(T*.022*welle(q)+schein+rand*mix(.05,.078,hell)*k-innen*.022*k+innen*mix(.09,.06,hell)*glanz*T,0.,0.);
 vec3 col=rgb(lab);
 // Mit Bild: Es füllt die Fläche wie ein Foto (cover), der Grundton liegt abdunkelnd darüber, die Prägung bleibt sichtbar.
 float dm=DIM;vec3 flach=col;
 if(BI>.5)col=clamp(mix(texture2D(I,deckt(p,IG)).rgb,rgb(G),dm)+(lab.x-G.x)*1.15,0.,1.);
 // Bildwechsel wie die Punktblende: Das neue Bild öffnet sich durch wachsende Punkte über dem alten. UB läuft von 0 bis 1
 if(UB<1.){vec3 alt=flach;if(BJ>.5)alt=clamp(mix(texture2D(J,deckt(p,JG)).rgb,rgb(G),dm)+(lab.x-G.x)*1.15,0.,1.);
  float rr=UB*.8,loch=1.-smoothstep(rr-b-.04,rr+b+.04,d);col=mix(alt,col,loch*mix(.2,1.,UB));}
 float z=f.x+f.y+f.z+.001,warm=smoothstep(.25,.75,f.z/z);
 vec3 ton=mix(mix(A,U,f.y/z),X,warm);
 ton=mix(ton,rgb(G),.06+.14*warm)*(1.+dot(g,l)/max(r,.05)*.16*min(k,1.6));
 col=mix(col,ton,innen*smoothstep(.04,.4,farbe));
 col+=(fract(sin(dot(gl_FragCoord.xy,vec2(12.9898,78.233)))*43758.5453)-.5)*.006;
 gl_FragColor=vec4(col,1.);}`;
  const NAMEN = ['Z', 'I', 'J', 'IG', 'JG', 'BI', 'BJ', 'UB', 'AE', 'SB', 'DIM', 'L', 'AU', 'R', 'D', 'S', 'H', 't', 'T', 'W', 'M', 'B', 'hell', 'G', 'A', 'U', 'X', 'ring'];
  const MOTIVE = ['zustand', 'ecken', 'formen', 'aus'], BEWEGT = ['still', 'atem', 'licht', 'puls'];
  const probe = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const farbe = name => {
    const i = document.createElement('i');
    i.style.cssText = `display:none;color:var(--rg-${name})`;
    document.body.append(i);
    probe.fillStyle = getComputedStyle(i).color; probe.fillRect(0, 0, 1, 1);
    i.remove();
    return [...probe.getImageData(0, 0, 1, 1).data].slice(0, 3).map(v => v / 255);
  };
  const oklab = c => {
    const [r, g, b] = c.map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    const l = Math.cbrt(.4122214708 * r + .5363325363 * g + .0514459929 * b), m = Math.cbrt(.2119034982 * r + .6806995451 * g + .1073969566 * b), s = Math.cbrt(.0883024619 * r + .2817188376 * g + .6299787005 * b);
    return [.2104542553 * l + .793617785 * m - .0040720468 * s, 1.9779984951 * l - 2.428592205 * m + .4505937099 * s, .0259040371 * l + .7827717662 * m - .808675766 * s];
  };
  const tempo = () => parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--rg-tempo')) || 1;
  const alle = new Map();
  let bildQuelle = null;

  const bereite = c => {
    const gl = c.getContext('webgl', { alpha: false, antialias: false, powerPreference: 'low-power' });
    if (!gl) return flach(c);
    const teil = (art, q) => { const x = gl.createShader(art); gl.shaderSource(x, q); gl.compileShader(x); if (!gl.getShaderParameter(x, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(x)); return x; };
    const u = {}, tex = [];
    const baue = () => {
      const pr = gl.createProgram();
      gl.attachShader(pr, teil(gl.VERTEX_SHADER, VS)); gl.attachShader(pr, teil(gl.FRAGMENT_SHADER, FS));
      gl.bindAttribLocation(pr, 0, 'a'); gl.linkProgram(pr); gl.useProgram(pr);
      gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
      gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
      // Einheit 0: Schriftmaske, Einheit 1: Hintergrundbild, Einheit 2: das vorige Bild während eines Wechsels
      for (const i of [2, 1, 0]) {
        gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, tex[i] = gl.createTexture());
        for (const [n, v] of [['MIN_FILTER', 'LINEAR'], ['MAG_FILTER', 'LINEAR'], ['WRAP_S', 'CLAMP_TO_EDGE'], ['WRAP_T', 'CLAMP_TO_EDGE']]) gl.texParameteri(gl.TEXTURE_2D, gl['TEXTURE_' + n], gl[v]);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, 1, 1, 0, gl.RGB, gl.UNSIGNED_BYTE, new Uint8Array(3));
      }
      NAMEN.forEach(n => { u[n] = gl.getUniformLocation(pr, n); });
    };
    try { baue(); } catch (f) { console.warn('Rasterglas-Grund: WebGL nicht nutzbar, Grund bleibt glatt.', f); return flach(c); }
    // Schriftzonen: aller Text, der direkt auf dem Grund steht. Text auf Kacheln, Knöpfen und Leisten zählt nicht.
    let texte = [], kacheln = [], messen = true, sammler;
    const deckt = e => { for (let x = e; x && x !== document.body; x = x.parentElement) { const s = getComputedStyle(x); if (s.backgroundImage !== 'none' || !/^(transparent|rgba\(0, 0, 0, 0\))$/.test(s.backgroundColor)) return true; } return false; };
    const sammle = () => {
      const gesehen = new Map(), knoten = [], lauf = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, { acceptNode: n => n.data.trim() ? 1 : 2 });
      while (lauf.nextNode()) {
        const n = lauf.currentNode, e = n.parentElement;
        if (!e || /^(SCRIPT|STYLE|OPTION)$/.test(e.tagName)) continue;
        if (!gesehen.has(e)) gesehen.set(e, !deckt(e));
        if (gesehen.get(e)) knoten.push(n);
      }
      texte = [...gesehen].filter(([, frei]) => frei).map(([e]) => { const r = document.createRange(); r.selectNodeContents(e); return r; });
      // Kacheln: Elemente mit eigener Fläche auf dem Grund, nur die äußersten, keine bildschirmfüllenden
      const grenze = innerWidth * innerHeight * .5;
      kacheln = []; const fest = [];
      for (const e of document.body.querySelectorAll('*')) {
        if (e === c || kacheln.some(x => x.contains(e)) || fest.some(x => x.contains(e))) continue;
        const st = getComputedStyle(e);
        if (st.display === 'none') continue;
        // Feste und klebende Leisten rollen nicht mit der Seite: weder sie noch ihr Inhalt bekommen einen Saum
        if (st.position === 'fixed' || st.position === 'sticky') { fest.push(e); continue; }
        const eigen = st.backgroundImage !== 'none' || !/^(transparent|rgba\(0, 0, 0, 0\))$/.test(st.backgroundColor) || (st.backdropFilter && st.backdropFilter !== 'none');
        if (!eigen) continue;
        const r = e.getBoundingClientRect(), a = r.width * r.height;
        if (a > 2500 && a < grenze) kacheln.push(e);
        if (kacheln.length > 200) break;
      }
      messen = true; los();
    };
    const sammleBald = () => { clearTimeout(sammler); sammler = setTimeout(sammle, 120); };
    // Zeichnet die Zonen klein in eine Maske, außen schwach, innen voll. Dadurch beliebig viele Textstellen.
    const maske = document.createElement('canvas'), m2 = maske.getContext('2d', { willReadFrequently: true });
    // Rot: Zeilen mit weichem Rand, Blau: Kacheln mit weichem Saum, an ihnen entlang fließt die Farbe.
    // Nichts springt: Ändert sich der Inhalt (Bereichswechsel, neue Kacheln, Größe), gleiten beide Kanäle in gut einer Sekunde
    // zur neuen Lage. Beim Rollen folgt Rot der Schrift sofort. Blau hängt an der Seite (Rollstand sb) und wird nur neu gezeichnet,
    // wenn sich Kacheln wirklich ändern (Vergleich in Seitenkoordinaten) oder nach dem Rollen neue ins Bild gekommen sind
    let roh = null, ziel = null, jetzt = null, mw = 0, mh = 0, rollt = 0, rollEnde = 0, laeuft = false, kSig = '', sb = 0;
    const lade = () => gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, mw, mh, 0, gl.RGBA, gl.UNSIGNED_BYTE, roh);
    const schreibe = () => { for (let i = 0; i < mw * mh; i++) { roh[i * 4] = jetzt[i * 2]; roh[i * 4 + 2] = jetzt[i * 2 + 1]; } };
    const feder = (x, y, w, h, rund) => { m2.beginPath(); if (m2.roundRect) m2.roundRect(x, y, w, h, Math.max(0, Math.min(rund, w / 2, h / 2))); else m2.rect(x, y, w, h); m2.fill(); };
    const miss = () => {
      messen = false;
      const k = c.getBoundingClientRect(), q = 1 / 8, sicht = r => r.width && r.bottom > k.top - 80 && r.top < k.bottom + 80;
      const w = Math.max(1, Math.ceil(k.width * q)), h = Math.max(1, Math.ceil(k.height * q)), groesse = w !== mw || h !== mh;
      const rollen = performance.now() - rollt < 200;
      const sig = kacheln.map(e => { const r = e.getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(v => Math.round(v / 8)).join(); }).join('|');
      // Nach dem Rollen werden neu sichtbare Kacheln nachgetragen. Der alte Saum wird dafür in den neuen Rollstand verschoben,
      // so bleibt er für schon gesehene Kacheln genau gleich und nur der neue Teil blendet weich ein
      const sJetzt = c.dataset.rollt === undefined ? 0 : scrollY;
      const neuB = groesse || !ziel || sig !== kSig || (!rollen && Math.abs(sJetzt - sb) > 40);
      if (neuB && jetzt && !groesse && sJetzt !== sb) {
        const dy = Math.round((sJetzt - sb) * q), alt = jetzt.slice();
        for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const y2 = y + dy; jetzt[(y * w + x) * 2 + 1] = y2 >= 0 && y2 < h ? alt[(y2 * w + x) * 2 + 1] : 0; }
      }
      if (neuB) sb = sJetzt;
      maske.width = w; maske.height = h;
      m2.fillStyle = '#000'; m2.fillRect(0, 0, w, h);
      // Jede Lage wird mehrfach mit wachsendem Rand addiert. So fällt die Maske gleichmäßig ab und hat keine Kante,
      // auch in Browsern ohne ctx.filter. Der Weichzeichner glättet danach nur noch die Stufen
      const N = 8;
      m2.globalCompositeOperation = 'lighter'; m2.globalAlpha = 1 / N;
      if ('filter' in m2) m2.filter = `blur(${8 * q}px)`;
      m2.fillStyle = '#f00';
      for (const r of texte.flatMap(t => [...t.getClientRects()]).filter(sicht)) for (let i = 0; i < N; i++) {
        const e = 6 + 46 * i / (N - 1);
        feder((r.left - k.left - e) * q, (r.top - k.top - e * .8) * q, (r.width + 2 * e) * q, (r.height + 1.6 * e) * q, (r.height + 1.6 * e) * q / 2);
      }
      if (neuB) {
        m2.fillStyle = '#00f';
        for (const e of kacheln) { const r = e.getBoundingClientRect(); if (!sicht(r)) continue;
          for (let i = 0; i < N; i++) { const a = 90 * (1 - i / (N - 1)); feder((r.left - k.left - a) * q, (r.top - k.top - a) * q, (r.width + 2 * a) * q, (r.height + 2 * a) * q, (24 + a) * q); } }
      }
      if ('filter' in m2) m2.filter = 'none';
      m2.globalCompositeOperation = 'source-over'; m2.globalAlpha = 1;
      roh = m2.getImageData(0, 0, w, h).data; mw = w; mh = h;
      const alt = ziel; ziel = new Uint8Array(w * h * 2);
      for (let i = 0; i < w * h; i++) { ziel[i * 2] = roh[i * 4]; ziel[i * 2 + 1] = neuB ? roh[i * 4 + 2] : alt[i * 2 + 1]; }
      if (neuB) kSig = sig;
      if (groesse || !jetzt || tempo() < .01) jetzt = Float32Array.from(ziel);
      else if (rollen) for (let i = 0; i < w * h; i++) jetzt[i * 2] = ziel[i * 2];
      laeuft = jetzt.some((v, i) => Math.abs(v - ziel[i]) > .5);
      schreibe(); lade();
    };
    // Ein Schritt des Gleitens je Bild. Zeitkonstante etwa 0,45 s, nach gut einer Sekunde ist es da
    const gleite = dt => {
      const a = tempo() < .01 ? 1 : 1 - Math.exp(-dt * 2.2 / tempo());
      let fertig = true;
      for (let i = 0; i < jetzt.length; i++) { const d = ziel[i] - jetzt[i]; if (Math.abs(d) > .5) { jetzt[i] += d * a; fertig = false; } else jetzt[i] = ziel[i]; }
      laeuft = !fertig; schreibe(); lade();
    };
    // Bild vorbereiten: verkleinern, weichzeichnen, als Textur auf Einheit 1 laden
    const flaeche = document.createElement('canvas'), f2 = flaeche.getContext('2d');
    // Neue Quelle: Das bisherige Bild wandert auf Einheit 2 und das neue öffnet sich durch Punkte darüber.
    // Dieselbe Quelle (etwa nach Weichzeichnen oder Größenänderung) wird ohne Übergang neu geladen
    const ladeBild = () => {
      z.bildNeu = false;
      const q = bildQuelle;
      if (q !== z.quelle) {
        // Beim Laden der Seite erscheint das erste Bild ohne Übergang, damit nicht jeder Seitenaufruf mit einer Blende beginnt
        if (z.gezeichnet && tempo() >= .01 && (z.quelle || performance.now() - z.erstes > 1500)) {
          [tex[1], tex[2]] = [tex[2], tex[1]];
          gl.activeTexture(gl.TEXTURE2); gl.bindTexture(gl.TEXTURE_2D, tex[2]);
          gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, tex[1]); gl.activeTexture(gl.TEXTURE0);
          z.igAlt = z.ig; z.ub = 0;
        }
        z.quelle = q;
      }
      z.ig = null;
      if (!q) return;
      const w = q.width || q.naturalWidth || 1, h = q.height || q.naturalHeight || 1, f = Math.min(1, 1920 / Math.max(w, h));
      flaeche.width = Math.max(1, Math.round(w * f)); flaeche.height = Math.max(1, Math.round(h * f));
      const zeigt = Math.max(c.clientWidth / w, c.clientHeight / h) * w, weich = +(c.dataset.weich || 0) * flaeche.width / Math.max(1, zeigt);
      f2.filter = weich > .3 ? `blur(${weich}px)` : 'none';
      f2.drawImage(q, -2 * weich, -2 * weich, flaeche.width + 4 * weich, flaeche.height + 4 * weich);
      gl.activeTexture(gl.TEXTURE1); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, flaeche); gl.activeTexture(gl.TEXTURE0);
      z.ig = [flaeche.width, flaeche.height];
    };
    const z = { bildNeu: !!bildQuelle, ig: null, igAlt: null, ub: 1, quelle: null, gezeichnet: false, warn: +(c.dataset.warnung || 0), ring: -1, ringOrt: [0, 0], naechster: 2.5, uhr: 0, letzte: 0, sichtbar: true, lauf: 0, farben: null };
    const wachs = () => art() === 'still' || tempo() < .01 ? 1 : 1 - (1 - Math.min(1, z.uhr / 180)) ** 2;
    const art = () => BEWEGT.includes(c.dataset.bewegt) ? c.dataset.bewegt : 'licht';
    const roll = () => c.dataset.rollt === undefined ? 0 : scrollY;
    const zeichne = () => {
      const b = c.clientWidth, h = c.clientHeight, d = Math.min(devicePixelRatio || 1, 2);
      if (!b || !h || gl.isContextLost()) return;
      const bw = Math.round(b * d), bh = Math.round(h * d);
      if (c.width !== bw || c.height !== bh) { c.width = bw; c.height = bh; gl.viewport(0, 0, bw, bh); }
      z.farben ??= { G: oklab(farbe('grund')), A: farbe('akzent'), U: farbe('uebergang'), X: farbe('warnung') };
      if (messen) miss(); else if (laeuft) gleite(z.dt || 0);
      if (z.bildNeu) ladeBild();
      gl.uniform1i(u.Z, 0); gl.uniform1i(u.I, 1); gl.uniform1i(u.J, 2);
      gl.uniform1f(u.BI, z.ig ? 1 : 0); gl.uniform1f(u.DIM, +(c.dataset.dimmen || .6)); gl.uniform2f(u.IG, ...(z.ig || [1, 1]));
      gl.uniform1f(u.BJ, z.igAlt ? 1 : 0); gl.uniform2f(u.JG, ...(z.igAlt || [1, 1])); gl.uniform1f(u.UB, z.ub);
      gl.uniform2f(u.R, b, h);
      const au = +(c.dataset.ausbreitung ?? .3);
      const eins = { D: d, S: roll(), H: +(c.dataset.hoehe || 330), t: z.uhr, T: +(c.dataset.tiefe || .6), W: z.warn, M: Math.max(0, MOTIVE.indexOf(c.dataset.motiv || 'zustand')), B: BEWEGT.indexOf(art()), L: c.dataset.punktlicht === 'aus' ? 0 : 1, AU: au, SB: sb, AE: Math.min(1, Math.max(0, au - .25 + .35 * wachs())), hell: +(z.farben.G[0] > .5) };
      for (const [n, v] of Object.entries(eins)) gl.uniform1f(u[n], v);
      for (const n of ['G', 'A', 'U', 'X']) gl.uniform3fv(u[n], z.farben[n]);
      gl.uniform3f(u.ring, z.ringOrt[0], z.ringOrt[1], z.ring);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      if (!z.gezeichnet) { z.gezeichnet = true; z.erstes = performance.now(); }
    };
    // Läuft nur, solange sich etwas bewegt, sichtbar ist und Bewegung erlaubt ist. Höchstens 30 Bilder je Sekunde.
    const schritt = jetzt => {
      z.lauf = 0;
      const aus = tempo() < .01, bewegt = !aus && (art() !== 'still' || c.dataset.punktlicht !== 'aus'), soll = +(c.dataset.warnung || 0);
      const dt = Math.min(.1, (jetzt - (z.letzte || jetzt)) / 1000);
      // Beim Rollen mit data-rollt jedes Bild zeichnen, sonst hinken die Punkte der Schrift hinterher
      const mitRollen = c.dataset.rollt !== undefined && performance.now() - rollt < 250;
      if (dt < .03 && z.letzte && !mitRollen) { z.lauf = requestAnimationFrame(schritt); return; }
      z.letzte = jetzt; z.dt = dt;
      if (bewegt) z.uhr += dt / Math.max(1, tempo());
      z.warn = aus || Math.abs(soll - z.warn) < .01 ? soll : z.warn + (soll - z.warn) * Math.min(1, dt * 5);
      if (aus) { z.ring = -1; z.ub = 1; }
      if (z.ub < 1) { z.ub = Math.min(1, z.ub + dt / (1.5 * tempo())); if (z.ub >= 1) z.igAlt = null; }
      if (z.ring >= 0) { z.ring += dt; if (z.ring > 9) z.ring = -1; }
      if (bewegt && art() === 'puls' && z.uhr > z.naechster && z.ring < 0) { puls(); z.naechster = z.uhr + 11; }
      zeichne();
      if (z.sichtbar && !document.hidden && (bewegt || z.ring >= 0 || z.warn !== soll || z.ub < 1 || laeuft || mitRollen)) z.lauf = requestAnimationFrame(schritt); else z.letzte = 0;
    };
    const los = () => { if (!z.lauf) z.lauf = requestAnimationFrame(schritt); };
    const puls = () => { if (tempo() < .01) return; z.ring = 0; z.ringOrt = [c.clientWidth * .66, +(c.dataset.hoehe || 330) * .3]; los(); };
    const neu = () => { z.farben = null; sammleBald(); los(); };
    const neuMessen = () => { messen = true; los(); };
    // Alles, was am Dokument hängt, wird gemerkt und beim Entfernen des Canvas wieder gelöst (stop)
    const halte = [];
    const beob = (o, ziel, opt) => { o.observe(ziel, opt); halte.push(() => o.disconnect()); };
    const hoere = (ziel, art, f, opt) => { ziel.addEventListener(art, f, opt); halte.push(() => ziel.removeEventListener(art, f, opt)); };
    const stop = () => { halte.splice(0).forEach(f => f()); cancelAnimationFrame(z.lauf); z.lauf = -1; clearTimeout(sammler); clearTimeout(rollEnde); alle.delete(c); };
    beob(new ResizeObserver(neuMessen), c);
    beob(new ResizeObserver(neuMessen), document.body);
    beob(new MutationObserver(() => { if (!c.isConnected) return stop(); sammleBald(); }), document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['class', 'hidden', 'open'] });
    for (const e of ['animationend', 'transitionend']) hoere(document, e, neuMessen, { passive: true });
    document.fonts?.ready.then(neuMessen);
    beob(new IntersectionObserver(e => { z.sichtbar = e[0].isIntersecting; if (z.sichtbar) los(); }), c);
    beob(new MutationObserver(m => { if (m.some(x => x.attributeName === 'data-weich')) z.bildNeu = true; if (m.some(x => x.attributeName === 'data-rollt')) messen = true; los(); }), c, { attributes: true, attributeFilter: ['data-warnung', 'data-motiv', 'data-bewegt', 'data-tiefe', 'data-dimmen', 'data-weich', 'data-punktlicht', 'data-ausbreitung', 'data-rollt', 'data-hoehe'] });
    hoere(document, 'visibilitychange', los);
    hoere(window, 'scroll', () => { rollt = performance.now(); neuMessen(); clearTimeout(rollEnde); rollEnde = setTimeout(neuMessen, 400); }, { capture: true, passive: true });
    // Während eines Kontextverlusts wäre das Canvas schwarz: ausblenden, dann sieht man den Grundton aus CSS
    c.addEventListener('webglcontextlost', e => { e.preventDefault(); c.style.visibility = 'hidden'; });
    c.addEventListener('webglcontextrestored', () => { try { baue(); } catch { return; } c.style.visibility = ''; mw = 0; jetzt = null; messen = true; z.quelle = null; z.gezeichnet = false; z.igAlt = null; z.ub = 1; z.bildNeu = !!bildQuelle; neu(); });
    let groesse = 0;
    beob(new ResizeObserver(() => { const g = Math.round(c.clientWidth / 200) + 'x' + Math.round(c.clientHeight / 200); if (bildQuelle && g !== groesse) { groesse = g; z.bildNeu = true; los(); } }), c);
    sammle();
    return { neu, puls, stop, bild: () => { z.bildNeu = true; los(); } };
  };
  // Ohne WebGL: Bild mit Abdunkelung, ohne Prägung. Ohne Bild bleibt der Grund einfarbig
  const flach = c => {
    const x = c.getContext('2d');
    const male = () => {
      c.hidden = !bildQuelle || !x;
      if (c.hidden) return;
      const d = Math.min(devicePixelRatio || 1, 2), b = c.clientWidth * d, h = c.clientHeight * d, q = bildQuelle;
      c.width = b; c.height = h;
      const w = q.width || q.naturalWidth, hh = q.height || q.naturalHeight, f = Math.max(b / w, h / hh);
      x.drawImage(q, (b - w * f) / 2, (h - hh * f) / 2, w * f, hh * f);
      x.globalAlpha = +(c.dataset.dimmen || .6); x.fillStyle = getComputedStyle(document.body).backgroundColor; x.fillRect(0, 0, b, h); x.globalAlpha = 1;
    };
    new ResizeObserver(male).observe(c);
    new MutationObserver(male).observe(c, { attributes: true, attributeFilter: ['data-dimmen'] });
    male();
    return { neu: male, puls() {}, bild: male };
  };
  const bild = q => { bildQuelle = q || null; alle.forEach((g, c) => c.isConnected && g?.bild()); };
  const start = (wurzel = document) => wurzel.querySelectorAll('canvas[data-rg-grund]').forEach(c => { if (!alle.has(c)) alle.set(c, bereite(c)); });
  const alleNeu = () => alle.forEach((g, c) => { if (c.isConnected) g?.neu(); else { g?.stop?.(); alle.delete(c); } });
  new MutationObserver(alleNeu).observe(document.documentElement, { attributes: true, attributeFilter: ['data-programm', 'data-modus', 'data-bewegung', 'style'] });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', alleNeu);
  return { start, bild, puls: c => alle.get(c)?.puls() };
})();
