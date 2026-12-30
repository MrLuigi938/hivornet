package main

// Köder "nextjs": eine Next.js-Anwendung (App Router, 15.5.4) mit der Lücke React2Shell
// (CVE-2025-55182, bei Next.js auch als CVE-2025-66478 geführt). Der Angriff ist ein POST mit
// der Kopfzeile Next-Action und einem multipart-Körper, dessen Verweise ("$1:__proto__:then")
// beim Einlesen JavaScript ausführen.
//
// Scanner erkennen die Lücke an zwei Antworten; beide spielt der Köder:
//   - harmlose Probe (Verweis auf eine fehlende Eigenschaft): Status 500 und E{"digest":"…"}
//   - Befehl mit Rechenaufgabe, dessen Ergebnis in einer Umleitung steht: 303 mit
//     X-Action-Redirect: /login?a=11111;push
// Manche Skripte legen die Ausgabe in das Feld digest; auch das kommt zurück.
//
// Der Code wird nie ausgeführt: codeCommands holt die Befehle heraus, simShell liefert feste
// Ausgaben. In Kopfzeilen landet nur ein eigener Pfad aus erlaubten Zeichen.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	nextVersion  = "15.5.4"
	nextMaxParts = 32
	nextVary     = "rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding"
	nextCVE      = "CVE-2025-55182"
	ctRSC        = "text/x-component"
)

// nextSite: Der Köder stellt auch Startseite und 404-Seiten, sofern nicht IIS mitläuft (beides
// auf einem Server passt nicht zusammen; dann bleiben nur die typischen Anfragen).
func (m *Manager) nextSite() bool {
	on := m.lureOn()
	return on["nextjs"] && !on["iis"]
}

func matchNext(s *Session, r *http.Request) bool {
	p := r.URL.Path
	if len(r.Header.Values("Next-Action")) > 0 || r.Header.Get("RSC") == "1" || strings.HasPrefix(p, "/_next/") {
		return true
	}
	if _, ok := lureRecall(s.SrcIP, "next:"+p); ok {
		return true
	}
	if !s.m.nextSite() {
		return false
	}
	_, _, isBait := baitFile(p, s.m.Hostname()) // Köderdateien (/.env usw.) bleiben erreichbar
	return !isBait
}

// nextID: feste Kennungen je Installation (Build, Dateinamen), wie ein einzelner Build sie hätte.
func nextID(what string, n int) string {
	h := sha256.Sum256([]byte("next:" + what + ":" + bait().APIKey))
	var b strings.Builder
	for _, c := range h {
		b.WriteByte(alnum[int(c)%len(alnum)])
	}
	return b.String()[:n]
}

func nextHex(what string) string {
	h := sha256.Sum256([]byte("next:" + what + ":" + bait().APIKey))
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range h[:16] {
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

func nextHdr(extra ...string) map[string]string {
	h := map[string]string{"X-Powered-By": "Next.js", "Vary": nextVary}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = extra[i+1]
	}
	return h
}

func serveNext(s *Session, req *http.Request, body []byte) lureResp {
	p := req.URL.Path
	if len(req.Header.Values("Next-Action")) > 0 && req.Method == "POST" {
		return nextAction(s, req, body)
	}
	if _, ok := lureRecall(s.SrcIP, "next:"+p); ok { // "installierte" Webshell im Speicher
		q := req.URL.Query()
		for _, k := range []string{"cmd", "c", "command", "exec", "q"} {
			if cmd := q.Get(k); cmd != "" {
				s.Command(pr(cmd, budgetCommand), map[string]any{"lure": "nextjs", "webshell": pr(p, budgetShort)})
				out, _ := simShell(s, cmd)
				return lureResp{200, ctText, out, map[string]string{}}
			}
		}
		return lureResp{200, ctText, "", map[string]string{}}
	}
	if strings.HasPrefix(p, "/_next/static/") {
		return nextStatic(p)
	}
	if req.Method != "GET" && req.Method != "HEAD" {
		if p == "/" {
			return lureResp{405, ctText, "Method Not Allowed", nextHdr("Allow", "GET, HEAD")}
		}
		return lureResp{404, ctHTML, nextNotFound(), nextHdr("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")}
	}
	if p == "/" || p == "" {
		h := nextHdr("Cache-Control", "s-maxage=31536000", "x-nextjs-cache", "HIT", "x-nextjs-prerender", "1", "x-nextjs-stale-time", "300")
		if req.Header.Get("RSC") == "1" {
			return lureResp{200, ctRSC, nextRSC(), h}
		}
		h["ETag"] = `"` + nextID("etag", 13) + `"`
		return lureResp{200, ctHTML, nextHome(), h}
	}
	h := nextHdr("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")
	if req.Header.Get("RSC") == "1" {
		return lureResp{404, ctRSC, nextRSC(), h}
	}
	return lureResp{404, ctHTML, nextNotFound(), h}
}

// nextParts zerlegt den multipart-Körper von Hand und nachsichtig (Skripte lassen gern
// Zeilenenden oder den Abschluss weg): höchstens nextMaxParts Teile, keine Zwischenkopien.
func nextParts(ctype string, body []byte) [][]byte {
	_, par, _ := mime.ParseMediaType(ctype)
	b := par["boundary"]
	if b == "" || len(b) > 200 {
		return nil
	}
	var out [][]byte
	for i, part := range bytes.SplitN(body, []byte("--"+b), nextMaxParts+2) {
		if i == 0 {
			continue
		}
		_, val, ok := bytes.Cut(part, []byte("\r\n\r\n"))
		if !ok {
			if _, val, ok = bytes.Cut(part, []byte("\n\n")); !ok {
				continue
			}
		}
		out = append(out, bytes.TrimRight(val, "\r\n"))
	}
	return out
}

// nextRef: Verweis auf eine Eigenschaft eines anderen Teils ("$1:aa:aa"), der Auslöser der Lücke.
func nextRef(s string) bool {
	if len(s) < 4 || s[0] != '$' {
		return false
	}
	i := 1
	if s[i] == '@' || s[i] == 'B' {
		i++
	}
	j := i
	for j < len(s) && j-i < 8 && (s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'f') {
		j++
	}
	return j > i && j+1 < len(s) && s[j] == ':'
}

// nextPayload: Ist der Körper ein Angriff, und welchen Code bringt er mit?
func nextPayload(ctype string, body []byte) (hit bool, code string) {
	if bytes.Count(body, []byte{0}) > len(body)/3 { // utf16le, ein bekannter Weg an Filtern vorbei
		body = bytes.ReplaceAll(body, []byte{0}, nil)
	}
	parts := nextParts(ctype, body)
	if parts == nil {
		parts = [][]byte{body}
	}
	for _, p := range parts {
		var v any
		if json.Unmarshal(p, &v) != nil {
			if bytes.Contains(p, []byte(":__proto__:")) || bytes.Contains(p, []byte(":constructor:")) {
				hit = true
				if len(code) == 0 {
					code = clip(string(p), codeMax)
				}
			}
			continue
		}
		var strs []string
		jsonStrings(v, 0, 200, &strs)
		for _, t := range strs {
			if nextRef(t) {
				hit = true
			} else if len(t) > len(code) && strings.ContainsAny(t, "(;") {
				code = t
			}
		}
	}
	if !hit {
		return false, ""
	}
	return true, code
}

func nextAction(s *Session, req *http.Request, body []byte) lureResp {
	h := nextHdr("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate")
	hit, code := nextPayload(req.Header.Get("Content-Type"), body)
	if !hit {
		h["x-nextjs-action-not-found"] = "1"
		return lureResp{404, "text/plain", "Server action not found.", h}
	}
	out, failed := "", false
	if code != "" {
		s.Emit(Event{Type: "payload", Data: map[string]any{"text": pr(code, budgetText), "lure": "nextjs", "cve": nextCVE}})
		for i, cmd := range codeCommands(code, true) {
			s.Command(pr(cmd, budgetCommand), map[string]any{"lure": "nextjs", "cve": nextCVE})
			o, known := simShell(s, cmd)
			if i == 0 {
				out, failed = o, !known // execSync wirft bei unbekannten Programmen (Status 127)
			}
		}
		if sh := nextShellPath(code); sh != "" {
			lureRemember(s.SrcIP, "next:"+sh, "1")
		}
		lureDelay(80*time.Millisecond, 400*time.Millisecond)
	}
	if !failed {
		if loc, kind, ok := nextRedirect(code, strings.TrimSpace(out)); ok {
			h["X-Action-Redirect"] = loc + ";" + kind
			h["x-action-revalidated"] = "[[],0,0]"
			return lureResp{303, ctRSC, "", h}
		}
	}
	digest := nextDigest(code)
	if !failed && out != "" && strings.Contains(code, "digest") {
		digest = strings.TrimSpace(out)
	}
	return lureResp{500, ctRSC, `0:{"a":"$@1","f":"","b":` + jstr(nextID("build", 21)) + "}\n1:E{\"digest\":" + jstr(digest) + "}\n", h}
}

// nextDigest: Prüfsumme der Fehlermeldung, bei gleicher Eingabe gleich (wie im Original eine Zahl).
func nextDigest(code string) string {
	h := uint32(5381)
	for i := len(code) - 1; i >= 0; i-- {
		h = h*33 ^ uint32(code[i])
	}
	return strconv.FormatUint(uint64(h)%4000000000+200000000, 10)
}

// nextRedirect baut aus "NEXT_REDIRECT;push;/login?a=${res};307;" das Ziel mit der Ausgabe.
func nextRedirect(code, out string) (loc, kind string, ok bool) {
	i := strings.Index(code, "NEXT_REDIRECT;")
	if i < 0 {
		return "", "", false
	}
	f := strings.SplitN(clip(code[i:], 1024), ";", 4)
	if len(f) < 4 || !strings.HasPrefix(f[2], "/") || strings.HasPrefix(f[2], "//") {
		return "", "", false
	}
	kind = "push"
	if f[1] == "replace" {
		kind = "replace"
	}
	t := f[2]
	if a := strings.Index(t, "${"); a >= 0 {
		if e := strings.LastIndexByte(t, '}'); e > a {
			t = t[:a] + out + t[e+1:]
		}
	}
	// nur unbedenkliche Zeichen in die Kopfzeile, alles andere maskiert
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for j := 0; j < len(t) && b.Len() < 2048; j++ {
		c := t[j]
		if isIdent(c) || strings.IndexByte("/?=&.-+~%,:@", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.Write([]byte{'%', hexd[c>>4], hexd[c&15]})
		}
	}
	// "/${x}" mit einer Ausgabe, die selbst mit "/" beginnt: "//wort" wäre für einen Browser eine
	// fremde Adresse. Der Köder verweist nie nach außen.
	loc = b.String()
	if strings.HasPrefix(loc, "//") {
		loc = "/%2F" + loc[2:]
	}
	return loc, kind, true
}

// nextShellPath: Pfad einer Webshell, die der Code in den Server einhängt (pathname === '/x').
func nextShellPath(code string) string {
	i := strings.Index(code, "pathname")
	if i < 0 {
		return ""
	}
	rest := clip(code[i+len("pathname"):], 256)
	k := skipSpace(rest, 0)
	n := k
	for n < len(rest) && rest[n] == '=' {
		n++
	}
	if n == k {
		return ""
	}
	v, _, ok := codeLit(rest, skipSpace(rest, n))
	if !ok || len(v) < 2 || len(v) > 100 || v[0] != '/' {
		return ""
	}
	return v
}

// ---- Seiten ----

func nextFiles() map[string]string {
	return map[string]string{
		"/_next/static/chunks/webpack-" + nextHex("webpack") + ".js":  `(()=>{"use strict";var e={},t={};function r(o){var n=t[o];if(void 0!==n)return n.exports;var i=t[o]={exports:{}},a=!0;try{e[o](i,i.exports,r),a=!1}finally{a&&delete t[o]}return i.exports}r.m=e,r.p="/_next/",(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push=()=>{}})();`,
		"/_next/static/chunks/main-app-" + nextHex("main") + ".js":    `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[358],{9393:()=>{},4977:(e,s,n)=>{Promise.resolve().then(n.t.bind(n,894,23))}},e=>{var s=s=>e(e.s=s);e.O(0,[441,684],()=>(s(5415),s(4977))),_N_E=e.O()}]);window.next={version:"` + nextVersion + `",appDir:!0};`,
		"/_next/static/css/" + nextHex("css") + ".css":                nextCSS,
		"/_next/static/" + nextID("build", 21) + "/_buildManifest.js": `self.__BUILD_MANIFEST={__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},sortedPages:["/_app","/_error"]},self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();`,
		"/_next/static/" + nextID("build", 21) + "/_ssgManifest.js":   `self.__SSG_MANIFEST=new Set([]);self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB()`,
	}
}

func nextStatic(p string) lureResp {
	if b, ok := nextFiles()[p]; ok {
		ct := "application/javascript; charset=UTF-8"
		if strings.HasSuffix(p, ".css") {
			ct = "text/css; charset=UTF-8"
		}
		return lureResp{200, ct, b, map[string]string{"Cache-Control": "public, max-age=31536000, immutable", "Accept-Ranges": "bytes", "Vary": "Accept-Encoding"}}
	}
	return lureResp{404, ctHTML, nextNotFound(), nextHdr("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")}
}

const nextCSS = `*,:after,:before{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,sans-serif;background:#f8fafc;color:#0f172a}main{max-width:28rem;margin:12vh auto;padding:2rem;background:#fff;border:1px solid #e2e8f0;border-radius:.75rem}h1{font-size:1.25rem;margin:0 0 .25rem}p{color:#64748b;font-size:.875rem}input{width:100%;padding:.5rem .75rem;margin:.25rem 0 1rem;border:1px solid #cbd5e1;border-radius:.375rem}button{width:100%;padding:.6rem;border:0;border-radius:.375rem;background:#0f172a;color:#fff}`

func nextRSC() string {
	css := "/_next/static/css/" + nextHex("css") + ".css"
	return `1:"$Sreact.fragment"` + "\n" + `2:I[7555,[],""]` + "\n" + `3:I[1295,[],""]` + "\n" + `:HL["` + css + `","style"]` + "\n" +
		`0:{"P":null,"b":"` + nextID("build", 21) + `","p":"","c":["",""],"i":false,"f":[[["",{"children":["__PAGE__",{}]},"$undefined","$undefined",true],["",["$","$1","c",{"children":[null,["$","html",null,{"lang":"en","children":["$","body",null,{"children":["$","$L2",null,{"parallelRouterKey":"children"}]}]}]]}],{},null,false]]],"m":"$undefined","G":["$3",[]],"s":false,"S":true}` + "\n"
}

func nextPage(title, robots, inner string) string {
	flight := strings.ReplaceAll(jstr(nextRSC()), "/", `\/`)
	return `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/css/` + nextHex("css") + `.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/webpack-` + nextHex("webpack") + `.js"/><script src="/_next/static/chunks/main-app-` + nextHex("main") + `.js" async=""></script>` + robots +
		`<title>` + title + `</title></head><body>` + inner + `<script src="/_next/static/chunks/webpack-` + nextHex("webpack") + `.js" id="_R_" async=""></script><script>(self.__next_f=self.__next_f||[]).push([0])</script><script>self.__next_f.push([1,` + flight + `])</script></body></html>`
}

func nextHome() string {
	return nextPage("Customer Portal", `<meta name="description" content="Orders, invoices and support"/>`,
		`<main><h1>Customer Portal</h1><p>Sign in to view orders, invoices and support tickets.</p><form action="" method="POST"><label for="email">Email</label><input id="email" type="email" name="email" autoComplete="email" required=""/><label for="password">Password</label><input id="password" type="password" name="password" required=""/><button type="submit">Sign in</button></form></main>`)
}

func nextNotFound() string {
	return nextPage("404: This page could not be found.", `<meta name="robots" content="noindex"/>`,
		`<div style="font-family:system-ui,&quot;Segoe UI&quot;,Roboto,Helvetica,Arial,sans-serif,&quot;Apple Color Emoji&quot;,&quot;Segoe UI Emoji&quot;;height:100vh;text-align:center;display:flex;flex-direction:column;align-items:center;justify-content:center"><div><style>body{color:#000;background:#fff;margin:0}.next-error-h1{border-right:1px solid rgba(0,0,0,.3)}</style><h1 class="next-error-h1" style="display:inline-block;margin:0 20px 0 0;padding:0 23px 0 0;font-size:24px;font-weight:500;vertical-align:top;line-height:49px">404</h1><div style="display:inline-block"><h2 style="font-size:14px;font-weight:400;line-height:49px;margin:0">This page could not be found.</h2></div></div></div>`)
}
