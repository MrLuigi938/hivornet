// vncpreview zeigt den falschen VNC-Desktop im Browser, ohne VNC-Programm. Er benutzt
// denselben Code wie der Honeypot (Paket vncdesk) und spielt einen VNC-Client nach:
// Der Browser sieht nur, was ein Client bisher empfangen hätte. Im Modus „tarpit“ baut
// sich das Bild deshalb wie beim Desktop-Tarpit langsam in Streifen auf.
//
//	cd honeypot && go run ./cmd/vncpreview          # http://127.0.0.1:8790
//
// Nur zum Entwickeln: lauscht ausschließlich auf der Loopback-Adresse.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"image"
	"image/draw"
	"image/png"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"hivornet/honeypot/vncdesk"
)

type preview struct {
	mu     sync.Mutex
	host   string
	slow   bool
	d      *vncdesk.Desktop
	fb     *image.RGBA // was ein VNC-Client bisher bekommen hätte
	events []string
}

func (p *preview) reset(slow bool) {
	p.slow = slow
	p.d = vncdesk.New(vncdesk.Options{Host: p.host, BaitUser: "backup", BaitPass: "Beispiel-Koeder"}, time.Now())
	p.fb = image.NewRGBA(image.Rect(0, 0, vncdesk.W, vncdesk.H))
	p.events = nil
	p.log("login (jedes Passwort angenommen)")
}

func (p *preview) log(s string) {
	p.events = append(p.events, time.Now().Format("15:04:05")+"  "+s)
	if len(p.events) > 30 {
		p.events = p.events[len(p.events)-30:]
	}
}

// tick überträgt geänderte Bereiche in den Client-Puffer: sofort alles, im Tarpit nur
// einen Streifen von 8 Zeilen.
func (p *preview) tick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.d.SetTime(time.Now())
	for {
		rows := 0
		if p.slow {
			rows = 8
		}
		r, ok := p.d.TakeDirty(rows)
		if !ok {
			return
		}
		draw.Draw(p.fb, r, p.d.Render(r), r.Min, draw.Src)
		if p.slow {
			return
		}
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8790", "Adresse (nur Loopback)")
	host := flag.String("host", "nas-backup01", "Hostname des falschen Rechners")
	tick := flag.Duration("tarpit-tick", 400*time.Millisecond, "Takt im Modus Tarpit")
	flag.Parse()
	h, _, err := net.SplitHostPort(*addr)
	if ip := net.ParseIP(h); err != nil || ip == nil || !ip.IsLoopback() {
		log.Fatalf("Die Vorschau lauscht nur auf 127.0.0.1 oder ::1, nicht auf %q", *addr)
	}
	if err := vncdesk.Load(); err != nil {
		log.Fatal(err)
	}
	p := &preview{host: *host}
	p.reset(false)
	go func() {
		for {
			p.tick()
			p.mu.Lock()
			d := 50 * time.Millisecond
			if p.slow {
				d = *tick
			}
			p.mu.Unlock()
			time.Sleep(d)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page(html.EscapeString(*host)))
	})
	mux.HandleFunc("GET /screen.png", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		var buf bytes.Buffer
		png.Encode(&buf, p.fb)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(buf.Bytes())
	})
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"slow": p.slow, "events": p.events})
	})
	mux.HandleFunc("POST /click", func(w http.ResponseWriter, r *http.Request) {
		x, err1 := strconv.Atoi(r.FormValue("x"))
		y, err2 := strconv.Atoi(r.FormValue("y"))
		if err1 != nil || err2 != nil {
			http.Error(w, "x und y fehlen", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.log(fmt.Sprintf("click  %s (%d, %d)", p.d.Click(x, y), x, y))
		p.mu.Unlock()
	})
	mux.HandleFunc("POST /key", func(w http.ResponseWriter, r *http.Request) {
		sym, err := strconv.ParseUint(r.FormValue("sym"), 10, 32)
		if err != nil {
			http.Error(w, "sym fehlt", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		if line, ok := p.d.Key(uint32(sym)); ok {
			p.log("command  " + line)
		}
		p.mu.Unlock()
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reset(r.FormValue("mode") == "tarpit")
		p.mu.Unlock()
	})
	log.Printf("Vorschau des VNC-Desktops: http://%s", *addr)
	srv := &http.Server{Addr: *addr, Handler: http.MaxBytesHandler(localOnly(mux), 4096), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// localOnly lässt nur Anfragen an localhost, 127.0.0.1 oder [::1] zu (gegen DNS-Rebinding)
// und POST nur von der eigenen Seite (gegen fremde Webseiten, die Klicks auslösen).
func localOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "nur über localhost", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
				http.Error(w, "nur von dieser Seite", http.StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func page(host string) string {
	return `<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"><title>VNC-Desktop – Vorschau</title>
<style>
body{font:14px system-ui,sans-serif;margin:16px;background:#f4f4f4;color:#222;display:flex;gap:16px;flex-wrap:wrap}
#scr{width:800px;height:600px;cursor:default;border:1px solid #999;background:#000;outline:none}
#scr:focus{border-color:#e95420}
aside{width:380px} pre{background:#fff;border:1px solid #ccc;padding:8px;height:420px;overflow:auto;font-size:12px;margin:0}
button{font:inherit;padding:4px 10px;margin-right:6px} .on{background:#e95420;color:#fff;border:1px solid #c34113}
p{margin:6px 0}
</style></head><body>
<div><img id="scr" tabindex="0" alt="Falscher VNC-Desktop" draggable="false"></div>
<aside>
<p><b>VNC-Desktop</b> von ` + host + ` – Vorschau ohne VNC-Programm</p>
<p><button id="m-desk">Desktop</button><button id="m-slow">Desktop-Tarpit</button></p>
<p>Klicken wie bei VNC. Zum Tippen ins Bild klicken (Terminal muss vorn sein).</p>
<p><b>Würde aufgezeichnet:</b></p>
<pre id="log"></pre>
</aside>
<script>
const scr = document.getElementById("scr"), logEl = document.getElementById("log");
let busy = false;
async function refresh() {
  if (busy) return; busy = true;
  try {
    const b = await (await fetch("screen.png", {cache: "no-store"})).blob();
    const old = scr.src; scr.src = URL.createObjectURL(b); if (old) URL.revokeObjectURL(old);
    const st = await (await fetch("state")).json();
    document.getElementById("m-desk").className = st.slow ? "" : "on";
    document.getElementById("m-slow").className = st.slow ? "on" : "";
    logEl.textContent = (st.events || []).slice().reverse().join("\n");
  } finally { busy = false; }
}
function post(path, data) { return fetch(path, {method: "POST", body: new URLSearchParams(data)}).then(refresh); }
scr.addEventListener("mousedown", (e) => {
  const r = scr.getBoundingClientRect();
  const x = (e.clientX - r.left - scr.clientLeft) * 800 / scr.clientWidth, y = (e.clientY - r.top - scr.clientTop) * 600 / scr.clientHeight;
  post("click", {x: Math.floor(x), y: Math.floor(y)});
  scr.focus();
});
scr.addEventListener("keydown", (e) => {
  let sym = 0;
  if (e.key === "Enter") sym = 0xff0d; else if (e.key === "Backspace") sym = 0xff08;
  else if (e.key.length === 1 && e.key.charCodeAt(0) < 256) sym = e.key.charCodeAt(0);
  if (!sym) return;
  e.preventDefault(); post("key", {sym});
});
document.getElementById("m-desk").onclick = () => post("reset", {mode: "desktop"});
document.getElementById("m-slow").onclick = () => post("reset", {mode: "tarpit"});
setInterval(refresh, 400); refresh();
</script></body></html>`
}
