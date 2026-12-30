package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func lootTest(t *testing.T) (*Manager, func() []time.Duration) {
	t.Helper()
	setLootSecret("test-token")
	var mu sync.Mutex
	var slept []time.Duration
	old := lureSleep
	lureSleep = func(d time.Duration) { mu.Lock(); slept = append(slept, d); mu.Unlock() }
	t.Cleanup(func() { lureSleep = old; lootSecret.Store(nil) })
	lootMem.Lock()
	lootMem.m = map[string]*lootClient{}
	lootMem.Unlock()
	return testManager(), func() []time.Duration { mu.Lock(); defer mu.Unlock(); return append([]time.Duration(nil), slept...) }
}

func lootReq(method, path, extra string) string {
	return method + " " + path + " HTTP/1.1\r\nHost: 203.0.113.5:8080\r\nConnection: close\r\n" + extra + "\r\n"
}

// Hive und Honeypot müssen dieselben Codes bilden und lesen.
func TestLootCodeInSync(t *testing.T) {
	a, _ := os.ReadFile("lootcode.go")
	b, err := os.ReadFile("../hive/lootcode.go")
	if err != nil {
		t.Skipf("Hive-Quellen nicht lesbar: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Error("lootcode.go unterscheidet sich zwischen honeypot und hive")
	}
}

func TestLootCode(t *testing.T) {
	setLootSecret("a")
	defer lootSecret.Store(nil)
	id := lootID{0xde, 0xad, 0xbe, 0xef}
	seen := map[string]bool{}
	for _, p := range lootPurposes {
		c := lootCode(id, p)
		if len(c) != lootCodeLen || seen[c] {
			t.Errorf("%s: %q", p, c)
		}
		seen[c] = true
		if got, ok := lootDecode("vorneweg" + strings.ToUpper(c)); !ok || got != id {
			t.Errorf("%s nicht gelesen", p)
		}
	}
	for _, p := range []string{lootJWT, lootWallet} {
		if got, ok := lootDecode(lootHex(id, p)); !ok || got != id {
			t.Errorf("%s nicht gelesen", p)
		}
	}
	c := lootCode(id, lootPass)
	setLootSecret("b")
	if _, ok := lootDecode(c); ok {
		t.Error("Code einer anderen Installation angenommen")
	}
}

// Jeder Abruf von einer anderen Adresse bekommt eigene Werte; jeder Wert führt zur Kennung im Ereignis.
func TestLootEnv(t *testing.T) {
	m, slept := lootTest(t)
	resp, body := httpDoWith(t, m, "http", lootReq("GET", "/.env", ""))
	if resp.StatusCode != 200 || len(slept()) != 0 {
		t.Fatalf("%d, gewartet %v", resp.StatusCode, slept())
	}
	var ref string
	for _, e := range events(m) {
		if e.Type == "request" {
			ref = dataStr(e, "bait_id")
			if dataStr(e, "bait_file") != "env" || dataStr(e, "lure") != "loot" {
				t.Errorf("Ereignis: %v", e.Data)
			}
		}
	}
	vals := map[string]string{}
	for _, l := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			vals[k] = v
		}
	}
	for _, k := range []string{"DB_USERNAME", "DB_PASSWORD", "ADMIN_PASSWORD", "JWT_SECRET", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "WALLET_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "API_KEY", "DATABASE_URL"} {
		ids := lootFindAll(vals[k])
		if len(ids) == 0 || ids[0].String() != ref {
			t.Errorf("%s=%q führt nicht zu %s: %v", k, vals[k], ref, ids)
		}
	}
	u, err := url.Parse(vals["DATABASE_URL"])
	if err != nil || u.Hostname() != "203.0.113.5" || u.User.Username() != vals["DB_USERNAME"] {
		t.Errorf("DATABASE_URL %q: %v", vals["DATABASE_URL"], err)
	}
	if len(vals["AWS_ACCESS_KEY_ID"]) != 20 || len(vals["AWS_SECRET_ACCESS_KEY"]) != 40 || !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(vals["AWS_ACCESS_KEY_ID"]) {
		t.Errorf("AWS: %q %q", vals["AWS_ACCESS_KEY_ID"], vals["AWS_SECRET_ACCESS_KEY"])
	}
	if a, b := strings.ToLower(vals["DB_PASSWORD"]), strings.ToLower(vals["ADMIN_PASSWORD"]); a == b || strings.Contains(strings.ToLower(vals["DB_USERNAME"]), a) {
		t.Error("Werte ähneln sich")
	}
	if _, again := httpDoWith(t, m, "http", lootReq("GET", "/.env", "")); again != body {
		t.Error("gleiche Adresse bekam eine andere Datei")
	}
	a, _ := lootIssue("198.51.100.1", "/.env")
	if b, _ := lootIssue("198.51.100.2", "/.env"); a == b {
		t.Error("zwei Adressen mit derselben Kennung")
	}
}

func TestLootKind(t *testing.T) {
	for p, want := range map[string]string{
		"/.env": "env", "/api/.env.production": "env", "/laravel/.env.bak": "env", "/prod.env": "env", "/wp-config.php.bak": "php", "/config.php~": "php",
		"/app/.git/config": "git", "/.aws/credentials": "aws", "/.ssh/id_rsa": "ssh", "/docker-compose.yml": "compose", "/compose.prod.yaml": "compose",
		"/backup.sql": "backup", "/db.sql.gz": "backup", "/www.example.com.zip": "backup", "/database.bak": "backup", "/site.tar.gz": "backup",
		"/": "", "/index.php": "", "/wp-config.php": "", "/.git/HEAD": "", "/environment": "", "/backup/": "", "/app.js": "", "/remote/login": "", "/manager/html": "",
		// erfundene Namen gibt es nicht, sonst verriete ein Abruf den Honeypot
		"/qwerty123.zip": "", "/qwerty123.env": "", "/qwerty123/.env": "", "/.env.qwerty123": "", "/qwerty/.git/config": "", "/example.tar.gz": "backup", "/a/b/c/d/e/f/.env": "",
	} {
		if got := lootKind(p, "www.example.com:8080"); got != want {
			t.Errorf("%s: %q statt %q", p, got, want)
		}
	}
}

// Drei Ordner bis zur .env, jeder mit 7 bis 12 Sekunden Wartezeit.
func TestLootFolders(t *testing.T) {
	m, slept := lootTest(t)
	p := "/backup/"
	for _, next := range []string{"prod/", "config/", ".env"} {
		resp, body := httpDoWith(t, m, "http", lootReq("GET", p, ""))
		if resp.StatusCode != 200 || !strings.Contains(body, `<a href="`+next+`">`) || int64(len(body)) != resp.ContentLength {
			t.Fatalf("%s: %d %q", p, resp.StatusCode, body)
		}
		p += next
	}
	if resp, body := httpDoWith(t, m, "http", lootReq("GET", p, "")); resp.StatusCode != 200 || !strings.Contains(body, "DATABASE_URL=") {
		t.Fatalf("%s: %d", p, resp.StatusCode)
	}
	d := slept()
	if len(d) != 3 {
		t.Fatalf("Wartezeiten: %v", d)
	}
	for _, x := range d {
		if x < 7*time.Second || x > 12*time.Second {
			t.Errorf("Wartezeit %v", x)
		}
	}
	if resp, _ := httpDoWith(t, m, "http", lootReq("GET", "/backup", "")); resp.StatusCode != 301 || resp.Header.Get("Location") != "/backup/" {
		t.Errorf("ohne Schrägstrich: %d", resp.StatusCode)
	}
}

// Das Backup kündigt mehrere GB an, schickt aber nur Tröpfchen; der Anfang ist eine lesbare Datei mit Köderdaten.
func TestLootBackup(t *testing.T) {
	m, _ := lootTest(t)
	old := lootTick
	lootTick = 20 * time.Millisecond
	t.Cleanup(func() { lootTick = old })
	for path, open := range map[string]func(io.Reader) (io.Reader, error){
		"/backup.sql":    func(r io.Reader) (io.Reader, error) { return r, nil },
		"/backup.sql.gz": func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) },
		"/backup.tar.gz": func(r io.Reader) (io.Reader, error) {
			z, err := gzip.NewReader(r)
			if err != nil {
				return nil, err
			}
			tr := tar.NewReader(z)
			h, err := tr.Next()
			if err == nil && h.Size < 1<<30 {
				err = fmt.Errorf("Größe im TAR: %d", h.Size)
			}
			return tr, err
		},
	} {
		c, done := run(t, m, "http", "emulate")
		go c.Write([]byte(lootReq("GET", path, "")))
		c.SetDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 200 || resp.ContentLength < 2e9 {
			t.Fatalf("%s: %v %v", path, err, resp)
		}
		r, err := open(resp.Body)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		buf := make([]byte, 2200)
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !strings.Contains(string(buf), "CREATE TABLE `customers`") || len(lootFindAll(string(buf))) == 0 {
			t.Errorf("%s: %q", path, buf)
		}
		if _, n := m.limits.Counts(); n != 1 {
			t.Errorf("%s: %d festgehalten", path, n)
		}
		c.Close()
		waitDone(t, done, 5*time.Second)
		if _, n := m.limits.Counts(); n != 0 {
			t.Errorf("%s: Platz nicht freigegeben", path)
		}
	}
	held := false
	for _, e := range events(m) {
		held = held || e.Type == "disconnect" && e.Tarpit
	}
	if !held {
		t.Error("Haltezeit fehlt in der Statistik")
	}
	if resp, body := httpDoWith(t, m, "http", lootReq("HEAD", "/backup.sql", "")); resp.StatusCode != 200 || resp.Header.Get("Content-Length") == "" || body != "" {
		t.Errorf("HEAD: %v", resp)
	}
}

// Die Verwaltung öffnet sich nur mit gestohlenem Passwort und zeichnet jeden Schritt mit der Kennung auf.
func TestLootAdmin(t *testing.T) {
	m, _ := lootTest(t)
	id := lootID{1, 2, 3, 4}
	post := func(path, form, cookie string) (*http.Response, string) {
		if cookie != "" {
			cookie = "Cookie: " + cookie + "\r\n"
		}
		return httpDoWith(t, m, "http", fmt.Sprintf("POST %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n%sContent-Length: %d\r\n\r\n%s", path, cookie, len(form), form))
	}
	if resp, body := post("/admin/login", "username=admin&password=admin", ""); resp.StatusCode != 200 || !strings.Contains(body, "Invalid username") || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("falsches Passwort: %d %q", resp.StatusCode, body)
	}
	resp, _ := post("/admin/login", "username=admin&password="+lootMix(lootCode(id, lootAdminP), id, "admin"), "")
	if resp.StatusCode != 302 || len(resp.Cookies()) != 1 {
		t.Fatalf("Anmeldung: %d", resp.StatusCode)
	}
	ck := resp.Cookies()[0].Name + "=" + resp.Cookies()[0].Value
	events(m)
	if resp, body := httpDoWith(t, m, "http", lootReq("GET", "/admin/settings", "Cookie: "+ck+"\r\n")); resp.StatusCode != 200 || !strings.Contains(body, "Notification command") {
		t.Fatalf("Einstellungen: %d %q", resp.StatusCode, body)
	}
	post("/admin/settings", "hook=curl+evil", ck)
	n := 0
	for _, e := range events(m) {
		if e.Type == "command" && dataStr(e, "bait_ref") == id.String() && dataStr(e, "lure") == "loot" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d Schritte aufgezeichnet", n)
	}
	if _, body := httpDoWith(t, m, "http", lootReq("GET", "/admin/<script>", "Cookie: "+ck+"\r\n")); strings.Contains(body, "<script>") {
		t.Error("Pfad ungefiltert in der Seite")
	}
	for range 600 {
		lootAdminLogin("192.0.2.1", id)
	}
	if len(lootAdmin.m) > 500 {
		t.Errorf("%d Sitzungen", len(lootAdmin.m))
	}
}

func TestLootSSHFile(t *testing.T) {
	setLootSecret("a")
	defer lootSecret.Store(nil)
	f := lootSSHFile(lootValues{id: lootID{1, 2, 3, 4}, app: "shop"})
	if !strings.HasPrefix(f, "-----BEGIN OPENSSH PRIVATE KEY-----\n") {
		t.Fatal(f)
	}
	if p := os.Getenv("LOOT_SSH_OUT"); p != "" { // von Hand mit ssh-keygen -y -f prüfen
		os.WriteFile(p, []byte(f), 0o600)
	}
}

// Ein unsinniger Host in der Anfrage landet nicht in der Datei.
func TestLootHost(t *testing.T) {
	m, _ := lootTest(t)
	s := &Session{m: m, SrcIP: "192.0.2.1"}
	for in, want := range map[string]string{"203.0.113.5": "203.0.113.5", "a.example:80": "a.example", "[2001:db8::1]:80": "2001:db8::1", "x\ny": m.Hostname() + ".local", "": m.Hostname() + ".local", "<b>": m.Hostname() + ".local"} {
		if got := lootHost(s, &http.Request{Host: in}); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// Zwei Dateien verraten sich nicht durch einen gemeinsamen Unterschied ihrer Codes.
func TestLootMaskNotConstant(t *testing.T) {
	setLootSecret("a")
	defer lootSecret.Store(nil)
	a, b := lootID{1, 2, 3, 4}, lootID{9, 8, 7, 6}
	seen := map[string]bool{}
	for _, p := range lootPurposes {
		x, _ := lootEnc.DecodeString(strings.ToUpper(lootCode(a, p)))
		y, _ := lootEnc.DecodeString(strings.ToUpper(lootCode(b, p)))
		d := fmt.Sprintf("%x", []byte{x[0] ^ y[0], x[1] ^ y[1], x[2] ^ y[2], x[3] ^ y[3]})
		if seen[d] {
			t.Fatalf("Unterschied %s wiederholt sich", d)
		}
		seen[d] = true
	}
}

// Auch mit leerer Drossel meldet der Sensor jede neue Kennung, aber je Adresse höchstens lootPerIP.
func TestLootThrottled(t *testing.T) {
	m, _ := lootTest(t)
	m.rate = NewRateLimiter(0.0001, 1)
	m.rate.Allow("127.0.0.1")
	ids, src := map[string]bool{}, ""
	for i := range lootPerIP + 10 {
		httpDoWith(t, m, "http", lootReq("GET", fmt.Sprintf("/v%d/.env.%d", i%10, i/10), ""))
	}
	for _, e := range events(m) {
		if e.Type == "request" {
			ids[dataStr(e, "bait_id")], src = true, e.SrcIP
		}
	}
	if len(ids) != lootPerIP {
		t.Errorf("%d Kennungen gemeldet", len(ids))
	}
	if _, fresh := lootIssue(src, "/noch/eine"); fresh {
		t.Error("Grenze je Adresse greift nicht")
	}
}

// Ohne Köderschlüssel vom Hive gelten die festen Dateien, und andere Köder unter /admin bleiben erreichbar.
func TestLootScope(t *testing.T) {
	m, _ := lootTest(t)
	if _, body := httpDoWith(t, m, "http", lootReq("GET", "/admin/master/console/", "")); strings.Contains(body, "shop admin") {
		t.Error("Keycloak verdeckt")
	}
	if _, body := httpDoWith(t, m, "http", lootReq("GET", "/admin", "")); !strings.Contains(body, "shop admin") {
		t.Error("Anmeldung fehlt")
	}
	lootSecret.Store(nil)
	if _, body := httpDoWith(t, m, "http", lootReq("GET", "/.env", "")); strings.Contains(body, "WALLET_KEY") {
		t.Error("Köderdaten ohne Schlüssel ausgegeben")
	}
}

// Die Ordnerliste nennt die Größe, die der Abruf dann liefert.
func TestLootDirSizes(t *testing.T) {
	m, _ := lootTest(t)
	_, list := httpDoWith(t, m, "http", lootReq("GET", "/backup/prod/config/", ""))
	for _, f := range []string{".env", "docker-compose.yml", "id_ed25519"} {
		_, body := httpDoWith(t, m, "http", lootReq("GET", "/backup/prod/config/"+f, ""))
		if !regexp.MustCompile(regexp.QuoteMeta(f) + `</a>.*\s` + fmt.Sprint(len(body)) + `\r\n`).MatchString(list) {
			t.Errorf("%s: %d Bytes, Liste %q", f, len(body), list)
		}
	}
}

func TestFetchConfigBaitKey(t *testing.T) {
	defer func() { lootSecret.Store(nil); setBaitSecret("") }()
	key := strings.Repeat("ab", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Hivornet-Koeder", key)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	h := &HiveClient{URL: srv.URL, Token: "t", Sensor: "s", HTTP: srv.Client()}
	if c, err := h.FetchConfig(); c != nil || err != nil {
		t.Fatal(c, err)
	}
	if lootSecret.Load() == nil || bait() != deriveBait(key) {
		t.Error("Köderschlüssel nicht übernommen")
	}
}

func TestRedisConsistent(t *testing.T) {
	m, _ := lootTest(t)
	id := lootID{1, 2, 3, 4}
	c, done := run(t, m, "redis", "emulate")
	br := bufio.NewReader(c)
	ask := func(cmd string) string {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte(cmd + "\r\n"))
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if l[0] == '$' && l != "$-1\r\n" {
			var n int
			fmt.Sscanf(l, "$%d", &n)
			b := make([]byte, n+2)
			io.ReadFull(br, b)
			return string(b)
		}
		return l
	}
	for _, x := range [][2]string{
		{"AUTH falsch", "-ERR AUTH"}, {"SET a 1 EX 100", "+OK"}, {"TTL a", ":100"}, {"EXPIRE a 50", ":1"}, {"TTL a", ":50"}, {"SET a 2", "+OK"}, {"TTL a", ":-1"}, {"TTL b", ":-2"},
		{"INFO keyspace", fmt.Sprintf("# Keyspace\r\ndb0:keys=%d,", redisKeys+1)}, {"SELECT 3", "+OK"}, {"GET a", "$-1"}, {"DBSIZE", ":0"}, {"SELECT 16", "-ERR DB index"},
		{"SET x y", "+OK"}, {"SELECT 0", "+OK"}, {"GET a", "2"}, {"FLUSHALL", "+OK"}, {"INFO keyspace", "# Keyspace\r\n\r\n"}, {"AUTH " + lootCode(id, lootPass), "+OK"},
	} {
		if got := ask(x[0]); !strings.HasPrefix(got, x[1]) {
			t.Errorf("%s: %q statt %q", x[0], got, x[1])
		}
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
}
