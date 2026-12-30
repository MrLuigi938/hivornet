package main

// Köder "loot": Dateien mit Zugangsdaten, wie Bots sie massenhaft suchen (/.env, wp-config.php.bak,
// .aws/credentials …), ein Ordner /backup/ mit Wartezeit, Datensicherungen, deren Herunterladen
// nie fertig wird, und eine Verwaltungsseite, die nur die gestohlenen Passwörter annimmt.
//
// Jeder Abruf bekommt eigene Werte (lootcode.go). Direkte Anfragen nach einer Datei beantwortet
// der Honeypot sofort: Die meisten Bots warten nur wenige Sekunden, und ohne die Datei gäbe es
// nichts zu verfolgen. Wer sich durch die Ordner klickt, wartet je Ordner 7 bis 12 Sekunden.
//
// Die Datensicherungen schaden niemandem: Der Server kündigt mehrere GB an, schickt aber nur
// wenige Bytes je Sekunde. Bewusst keine „Bombe“, die fremde Datenträger füllt: Viele Angriffe
// kommen von gekaperten Geräten Unbeteiligter.

import (
	"bytes"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"hash/maphash"
	"html"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// ---- Kennungen je Abruf ----

const (
	lootMemMax = 5000      // Adressen
	lootMemTTL = time.Hour // so lange bekommt dieselbe IP unter demselben Pfad dieselbe Datei
	lootPerIP  = 20        // Kennungen je Adresse in dieser Zeit; danach gibt es eine schon ausgegebene
)

type lootClient struct {
	ids   map[uint64]lootID // Prüfsumme des Pfads → Kennung
	last  lootID
	until time.Time
}

var lootMem = struct {
	sync.Mutex
	m    map[string]*lootClient
	seed maphash.Seed
}{m: map[string]*lootClient{}, seed: maphash.MakeSeed()}

// lootIssue liefert die Kennung für einen Abruf; fresh = eben erst vergeben. Die Grenze je Adresse
// verhindert, dass jemand mit /1.env, /2.env … den Hive mit Diebstählen füllt.
func lootIssue(ip, p string) (id lootID, fresh bool) {
	key, path := limitKey(ip), maphash.String(lootMem.seed, p)
	now := time.Now()
	lootMem.Lock()
	defer lootMem.Unlock()
	c := lootMem.m[key]
	if c != nil && now.After(c.until) {
		c = nil
	}
	if c == nil {
		if len(lootMem.m) >= lootMemMax {
			n := 0
			for k, e := range lootMem.m { // erst Abgelaufenes, sonst irgendwelche
				if now.After(e.until) || n < lootMemMax/10 {
					delete(lootMem.m, k)
					n++
				}
			}
		}
		c = &lootClient{ids: map[uint64]lootID{}, until: now.Add(lootMemTTL)}
		lootMem.m[key] = c
	}
	if id, ok := c.ids[path]; ok {
		return id, false
	}
	if len(c.ids) >= lootPerIP {
		return c.last, false
	}
	crand.Read(id[:])
	c.ids[path], c.last = id, id
	return id, true
}

// ---- Welche Pfade ----

// Es gibt nur Namen, die Scanner wirklich ausprobieren. Käme zu jedem erfundenen Namen eine Datei,
// verriete schon ein Abruf von /qwerty123/.env den Honeypot.
const (
	lootStage = `prod|production|dev|development|local|test|testing|stage|staging|live|release`
	lootTopic = `backups?|bak|db|database|dump|mysql|sql|data|site|web|website|www|html|htdocs|public|public_html|wwwroot|wordpress|wp|app|api|server|config|admin|shop|store|docker|laravel|users?|customers|old|full|home|archive|latest|project|code|src|source`
)

var lootDirRe = regexp.MustCompile(`(?i)^(` + lootStage + `|` + lootTopic + `|v[0-9]|core|system|lib|vendor|storage|private|apps|application|backend|frontend|client|node|react|vue|next|nuxt|django|flask|php|symfony|joomla|drupal|magento|cms|crm|blog|portal|panel|service|services|m|en|new|demo|beta|cgi-bin|conf|etc|root|ubuntu|\.(git|aws|ssh|docker|config))$`)

var (
	lootEnvRe    = regexp.MustCompile(`(?i)^(\.env([._-](` + lootStage + `|bak|backup|old|save|orig|copy|example|sample|dist|swp|txt|php|[0-9]))*|(` + lootStage + `|` + lootTopic + `)\.env)$`)
	lootWPRe     = regexp.MustCompile(`(?i)^(wp-config|config|configuration|settings|database)\.(php|inc)([._-](bak|old|save|orig|txt|backup|swp)|~)$`)
	lootBackupRe = regexp.MustCompile(`(?i)^(.*[._-])?(` + lootStage + `|` + lootTopic + `)([._-].*)?\.(sql|sql\.gz|sql\.zip|dump|tar|tar\.gz|tgz|zip|7z|rar|gz)$`)
	lootBakRe    = regexp.MustCompile(`(?i)^[a-z0-9._-]*(backup|dump|database|db|sql)[a-z0-9._-]*\.(bak|old|backup)$`)
)

// lootKind: Art der Datei zu einem Pfad ("" = nicht zuständig).
func lootKind(p, host string) string {
	base := path.Base(p)
	low := strings.ToLower(p)
	if strings.HasSuffix(p, "/") || len(p) > 256 {
		return ""
	}
	dirs := strings.FieldsFunc(path.Dir(p), func(r rune) bool { return r == '/' })
	if len(dirs) > 5 || slices.ContainsFunc(dirs, func(d string) bool { return !lootDirRe.MatchString(d) }) {
		return ""
	}
	switch {
	case lootEnvRe.MatchString(base):
		return "env"
	case lootWPRe.MatchString(base):
		return "php"
	case strings.HasSuffix(low, "/.git/config"):
		return "git"
	case strings.HasSuffix(low, "/.aws/credentials"):
		return "aws"
	case strings.HasSuffix(low, "/.ssh/id_rsa") || strings.HasSuffix(low, "/id_rsa") || strings.HasSuffix(low, "/id_ed25519"):
		return "ssh"
	case regexpCompose.MatchString(base):
		return "compose"
	case lootBackupRe.MatchString(base) || lootBakRe.MatchString(base) || lootHostArchive(low, host):
		return "backup"
	}
	return ""
}

var regexpCompose = regexp.MustCompile(`(?i)^(docker-)?compose([._-][a-z]{1,12})?\.ya?ml$`)

// lootHostArchive: Archiv mit dem Namen der Seite, z. B. /example.com.zip oder /example.tar.gz.
func lootHostArchive(p, host string) bool {
	host = strings.TrimPrefix(strings.ToLower(lootHostName(host)), "www.")
	name, _, _ := strings.Cut(host, ".")
	base := strings.TrimPrefix(path.Base(p), "www.")
	for _, ext := range []string{".zip", ".sql", ".tar.gz", ".tgz", ".sql.gz", ".rar", ".tar", ".7z"} {
		if len(host) > 2 && (base == host+ext || len(name) > 2 && base == name+ext) {
			return true
		}
	}
	return false
}

// lootAdminPath: die Anmeldung unter /admin. Tiefere Seiten gehören ihr nur nach der Anmeldung,
// sonst verdeckte sie andere Köder (Keycloak liegt unter /admin/master/console/).
func lootAdminPath(r *http.Request) bool {
	switch p := r.URL.Path; p {
	case "/admin", "/admin/", "/admin/login":
		return r.Header.Get("Next-Action") == ""
	default:
		if !strings.HasPrefix(p, "/admin/") {
			return false
		}
		_, in := lootAdminSession(r)
		return in
	}
}

func matchLoot(s *Session, r *http.Request) bool {
	p := r.URL.Path
	if lootSecret.Load() == nil { // noch kein Köderschlüssel vom Hive: dann gelten die festen Dateien (bait.go)
		return false
	}
	if lootAdminPath(r) {
		return r.Method == "GET" || r.Method == "HEAD" || r.Method == "POST"
	}
	return (r.Method == "GET" || r.Method == "HEAD") && (lootKind(p, r.Host) != "" || lootDir(s, p) != nil || lootDir(s, p+"/") != nil)
}

// lootInfo ergänzt das Ereignis "request" um Kennung und Datei; der Hive trägt den Diebstahl ein.
// fresh: Diese Kennung ist neu und muss den Hive erreichen, auch wenn die Drossel greift; sonst
// bliebe eine spätere Benutzung unerkannt.
func lootInfo(s *Session, r *http.Request, info map[string]any) (fresh bool) {
	if r.Method != "GET" {
		return false
	}
	if k := lootKind(r.URL.Path, r.Host); k != "" {
		var id lootID
		id, fresh = lootIssue(s.SrcIP, r.URL.Path)
		info["bait_id"], info["bait_file"] = id.String(), k
	}
	return fresh
}

func serveLoot(s *Session, r *http.Request, body []byte) lureResp {
	p := r.URL.Path
	if lootAdminPath(r) {
		return serveLootAdmin(s, r, body)
	}
	if k := lootKind(p, r.Host); k != "" {
		id := lootID{}
		if r.Method != "HEAD" {
			id, _ = lootIssue(s.SrcIP, p)
		}
		v := lootVals(s, r, id)
		if k == "backup" {
			if r.Method == "HEAD" {
				size, ctype := lootBackupSize(s.m.Hostname(), p), lootBackupType(p)
				s.WriteString(lootHead(s, 200, ctype, size))
				return lureResp{}
			}
			serveLootBackup(s, p, v)
			return lureResp{}
		}
		return lureResp{200, "application/octet-stream", lootFile(k, v), nil}
	}
	if lootDir(s, p) == nil { // Ordner ohne Schrägstrich
		return lureResp{301, "text/html", errorPage(301, s.m.prof().HTTPServer, p), map[string]string{"Location": p + "/"}}
	}
	return serveLootDir(s, r)
}

// ---- Inhalte ----

type lootValues struct {
	id                               lootID
	host, app, db                    string
	user, pass, adminPass            string
	stripe, stripeHook, awsID, awsSK string
	jwt, wallet, api                 string
	dbURL, dbDriver                  string
	dbPort                           int
}

// lootMix: Groß- und Kleinbuchstaben mischen, damit es nach einem erzeugten Passwort aussieht.
func lootMix(s string, id lootID, salt string) string {
	h := lootMAC("case", salt, string(id[:]))
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && h[i%len(h)]&1 == 1 {
			b[i] -= 32
		}
	}
	return string(b)
}

func lootFill(id lootID, salt string, n int) string {
	const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789"
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		for _, c := range lootMAC("fill", salt, fmt.Sprint(i), string(id[:])) {
			if b.Len() < n {
				b.WriteByte(abc[int(c)%len(abc)])
			}
		}
	}
	return b.String()
}

var lootHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$|^[0-9a-fA-F:]{2,45}$`)

// lootHost: die Adresse, unter der der Angreifer den Honeypot erreicht hat. Sie steht in
// DATABASE_URL, damit er mit den gestohlenen Daten hierher zurückkommt.
func lootHost(s *Session, r *http.Request) string { // aus der Anfrage, sonst der Gerätename
	h := lootHostName(r.Host)
	if !lootHostRe.MatchString(h) {
		return s.m.Hostname() + ".local"
	}
	return h
}

func lootHostName(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.Trim(h, "[]")
}

func lootVals(s *Session, r *http.Request, id lootID) lootValues {
	v := lootValues{
		id: id, host: lootHost(s, r), app: "shop", db: bait().DBName,
		user:      "app_" + lootCode(id, lootUser),
		pass:      lootMix(lootCode(id, lootPass), id, "db"),
		adminPass: lootMix(lootCode(id, lootAdminP), id, "admin"),
		// zusammengesetzt, damit Scanner von Quelltext-Diensten hier keinen echten Schlüssel vermuten
		stripe:     "sk_" + "live_51" + lootFill(id, "sk", 85) + lootMix(lootCode(id, lootKey), id, "sk"),
		stripeHook: "wh" + "sec_" + lootFill(id, "wh", 20) + lootMix(lootCode(id, lootHook), id, "wh"),
		awsID:      "AK" + "IA" + strings.ToUpper(strings.NewReplacer("0", "Q", "1", "R", "8", "S", "9", "T").Replace(lootFill(id, "ak", 4))+lootCode(id, lootAWSID)),
		awsSK:      lootFill(id, "as", 28) + lootMix(lootCode(id, lootAWSKey), id, "as"),
		jwt:        lootHex(id, lootJWT),
		wallet:     lootHex(id, lootWallet),
		api:        lootFill(id, "api", 20) + lootCode(id, lootAPI),
		dbDriver:   "mysql", dbPort: 3306,
	}
	if !s.m.serviceUp("mysql") && s.m.serviceUp("postgres") {
		v.dbDriver, v.dbPort = "postgresql", 5432
	}
	v.dbURL = fmt.Sprintf("%s://%s:%s@%s/%s", v.dbDriver, v.user, v.pass, net.JoinHostPort(v.host, fmt.Sprint(v.dbPort)), v.db)
	return v
}

// serviceUp: läuft der Dienst auf irgendeinem Port?
func (m *Manager) serviceUp(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rl := range m.running {
		if c := rl.cfg.Load(); c != nil && c.Service == name {
			return true
		}
	}
	return false
}

func lootURL(v lootValues) string {
	if strings.Contains(v.host, ":") {
		return "http://[" + v.host + "]"
	}
	return "http://" + v.host
}

func lootFile(kind string, v lootValues) string {
	switch kind {
	case "php":
		return "<?php\n/** Database settings */\ndefine( 'DB_NAME', '" + v.db + "' );\ndefine( 'DB_USER', '" + v.user + "' );\ndefine( 'DB_PASSWORD', '" + v.pass +
			"' );\ndefine( 'DB_HOST', '" + net.JoinHostPort(v.host, fmt.Sprint(v.dbPort)) + "' );\ndefine( 'DB_CHARSET', 'utf8mb4' );\n\ndefine( 'AUTH_KEY', '" + v.jwt + "' );\n" +
			"define( 'WP_HOME', '" + lootURL(v) + "' );\ndefine( 'WP_DEBUG', false );\n\n$table_prefix = 'wp_';\n// admin login: admin / " + v.adminPass + "\n"
	case "git":
		return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = " +
			strings.Replace(lootURL(v), "http://", "http://"+v.user+":"+v.pass+"@", 1) + "/git/shop.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
	case "aws":
		return "[default]\naws_access_key_id = " + v.awsID + "\naws_secret_access_key = " + v.awsSK + "\nregion = eu-central-1\n"
	case "ssh":
		return lootSSHFile(v)
	case "compose":
		return "services:\n  app:\n    image: registry.local/shop:2.8.1\n    restart: always\n    ports: [\"80:8080\"]\n    environment:\n      DATABASE_URL: " + v.dbURL +
			"\n      ADMIN_PASSWORD: " + v.adminPass + "\n      JWT_SECRET: " + v.jwt + "\n      STRIPE_SECRET_KEY: " + v.stripe +
			"\n    depends_on: [redis]\n  redis:\n    image: redis:7\n    command: redis-server --requirepass " + v.pass + "\n    ports: [\"6379:6379\"]\n"
	}
	return "NODE_ENV=production\nAPP_NAME=" + v.app + "\nAPP_URL=" + lootURL(v) + "\nPORT=8080\n\n# database\nDATABASE_URL=" + v.dbURL +
		"\nDB_HOST=" + v.host + "\nDB_PORT=" + fmt.Sprint(v.dbPort) + "\nDB_DATABASE=" + v.db + "\nDB_USERNAME=" + v.user + "\nDB_PASSWORD=" + v.pass +
		"\nREDIS_URL=redis://:" + v.pass + "@" + net.JoinHostPort(v.host, "6379") + "/0\n\n# admin panel (/admin)\nADMIN_USER=admin\nADMIN_PASSWORD=" + v.adminPass +
		"\nJWT_SECRET=" + v.jwt + "\nAPI_KEY=" + v.api + "\n\n# payments\nSTRIPE_SECRET_KEY=" + v.stripe + "\nSTRIPE_WEBHOOK_SECRET=" + v.stripeHook +
		"\nWALLET_KEY=0x" + v.wallet + "\n\n# storage\nAWS_ACCESS_KEY_ID=" + v.awsID + "\nAWS_SECRET_ACCESS_KEY=" + v.awsSK +
		"\nAWS_DEFAULT_REGION=eu-central-1\nAWS_BUCKET=shop-backups\n\n# mail\nMAIL_HOST=" + v.host + "\nMAIL_PORT=25\nMAIL_USERNAME=" + v.user + "\nMAIL_PASSWORD=" + v.pass + "\n"
}

// lootSSHFile: privater Schlüssel im OpenSSH-Format, ohne Passwort.
func lootSSHFile(v lootValues) string {
	k := lootSSHKey(v.id)
	pub := lootSSHPublic(k)
	var priv bytes.Buffer
	check := lootMAC("check", string(v.id[:]))[:4]
	priv.Write(check)
	priv.Write(check)
	priv.Write(pub)
	sshString(&priv, k)
	sshString(&priv, []byte("deploy@"+v.app))
	for i := byte(1); priv.Len()%8 != 0; i++ {
		priv.WriteByte(i)
	}
	var b bytes.Buffer
	b.WriteString("openssh-key-v1\x00")
	sshString(&b, []byte("none"))
	sshString(&b, []byte("none"))
	sshString(&b, nil)
	b.Write([]byte{0, 0, 0, 1})
	sshString(&b, pub)
	sshString(&b, priv.Bytes())
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b.Bytes()}))
}

// ---- Ordner mit Wartezeit ----

type lootEntry struct {
	name string // mit "/" am Ende: Ordner
	size int64
	day  int // vor so vielen Tagen geändert
}

const lootDirMin, lootDirMax = 7 * time.Second, 12 * time.Second

// lootDir: Inhalt eines Ordners; nil = gibt es nicht. Die .env liegt drei Ordner tief.
func lootDir(s *Session, p string) []lootEntry {
	host := s.m.Hostname()
	file := func(n string, day int) lootEntry { return lootEntry{n, lootBackupSize(host, p+n), day} }
	switch p {
	case "/backup/", "/backups/":
		return []lootEntry{{"archive/", 0, 41}, {"prod/", 0, 1}, file("db-"+bait().DBName+".sql.gz", 1), file("www-full.tar.gz", 8)}
	case "/backup/archive/", "/backups/archive/":
		return []lootEntry{file("2025-full.zip", 210), file("customers_old.sql", 173)}
	case "/backup/prod/", "/backups/prod/":
		return []lootEntry{{"config/", 0, 3}, {"db/", 0, 1}}
	case "/backup/prod/db/", "/backups/prod/db/":
		return []lootEntry{file("shop_prod.sql", 1), file("shop_prod.sql.gz", 2)}
	case "/backup/prod/config/", "/backups/prod/config/":
		return []lootEntry{{".env", 1, 3}, {"docker-compose.yml", 1, 3}, {"id_ed25519", 1, 96}} // Größe: serveLootDir
	}
	return nil
}

func serveLootDir(s *Session, r *http.Request) lureResp {
	p := r.URL.Path
	var b strings.Builder
	first := "<html>\r\n<head><title>Index of " + html.EscapeString(p) + "</title></head>\r\n<body>\r\n<h1>Index of " + html.EscapeString(p) + "</h1><hr><pre><a href=\"../\">../</a>\r\n"
	for _, e := range lootDir(s, p) {
		size := "-"
		if k := lootKind(p+e.name, r.Host); k != "" && k != "backup" {
			e.size = int64(len(lootFile(k, lootVals(s, r, lootID{}))))
		}
		if e.size > 0 {
			size = fmt.Sprint(e.size)
		}
		day := time.Now().UTC().AddDate(0, 0, -e.day).Format("02-Jan-2006") + fmt.Sprintf(" 02:%02d", 10+e.day%40)
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%s %s %19s\r\n", e.name, e.name, strings.Repeat(" ", max(1, 50-len(e.name))), day, size)
	}
	b.WriteString("</pre><hr></body>\r\n</html>\r\n")
	head := lootHead(s, 200, "text/html", int64(len(first)+b.Len()))
	if r.Method == "HEAD" {
		s.WriteString(head)
		return lureResp{}
	}
	// Kopf und Anfang sofort, die Liste erst nach der Wartezeit: So läuft beim Angreifer die
	// Frist bis zur ersten Antwort nicht ab, und er wartet.
	if s.WriteString(head+first) != nil {
		return lureResp{}
	}
	lureDelay(lootDirMin, lootDirMax)
	s.WriteString(b.String())
	return lureResp{}
}

func lootHead(s *Session, status int, ctype string, size int64) string {
	sv := s.m.prof().HTTPServer
	if sv != "" {
		sv = "Server: " + sv + "\r\n"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\n%sDate: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status, http.StatusText(status), sv, time.Now().UTC().Format(http.TimeFormat), ctype, size)
}

// ---- Datensicherung ohne Ende ----

// lootBackupSize: angekündigte Größe, je Datei gleich bleibend (2,1 bis 4,1 GB: passt noch in ZIP).
func lootBackupSize(host, p string) int64 {
	h := fnv.New64a()
	h.Write([]byte(host + "\x00" + path.Base(p)))
	return 2_100_000_000 + int64(h.Sum64()%2_000_000_000)
}

func lootBackupType(p string) string {
	switch low := strings.ToLower(p); {
	case strings.HasSuffix(low, ".zip"):
		return "application/zip"
	case strings.HasSuffix(low, "gz"):
		return "application/gzip"
	}
	return "application/octet-stream"
}

// lootSQLStart: Anfang des Dumps mit Köderdaten; er kommt sofort, damit er sicher gelesen wird.
func lootSQLStart(v lootValues) string {
	return "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: " + v.host + "    Database: " + v.db +
		"\n-- ------------------------------------------------------\nSET NAMES utf8mb4;\nDROP TABLE IF EXISTS `settings`;\n" +
		"CREATE TABLE `settings` (`k` varchar(64) NOT NULL, `v` text, PRIMARY KEY (`k`)) ENGINE=InnoDB;\nINSERT INTO `settings` VALUES " +
		"('database_url','" + v.dbURL + "'),('admin_user','admin'),('admin_password','" + v.adminPass + "'),('stripe_secret_key','" + v.stripe +
		"'),('jwt_secret','" + v.jwt + "'),('api_key','" + v.api + "');\nDROP TABLE IF EXISTS `customers`;\n" +
		"CREATE TABLE `customers` (`id` int NOT NULL, `email` varchar(190), `password` char(60), `created` date, PRIMARY KEY (`id`)) ENGINE=InnoDB;\nINSERT INTO `customers` VALUES\n"
}

// lootSQLRow: erfundener Kunde. example.net gehört niemandem (RFC 2606), der Hash ist Zufall.
func lootSQLRow(i int) string {
	hash := make([]byte, 40)
	crand.Read(hash)
	return fmt.Sprintf("(%d,'%s%d@example.net','$2y$10$%s','%d-%02d-%02d'),\n", i, strings.ToLower(randWord(4, 9)), rand.IntN(99),
		strings.ReplaceAll(base64.StdEncoding.EncodeToString(hash), "+", ".")[:53], 2019+rand.IntN(7), 1+rand.IntN(12), 1+rand.IntN(28))
}

// deflateStored: unkomprimierter Deflate-Block. Es wird nichts aufgebläht, und es braucht keinen
// Kompressor mit eigenem Speicher je Verbindung. Der leere Block am Ende (wie Z_SYNC_FLUSH)
// lässt Entpacker den Inhalt sofort zeigen.
func deflateStored(p string) string {
	n := len(p)
	return string([]byte{0, byte(n), byte(n >> 8), ^byte(n), ^byte(n >> 8)}) + p + "\x00\x00\x00\xff\xff"
}

func tarHeader(name string, size int64) string {
	b := make([]byte, 512)
	copy(b, name)
	copy(b[100:], "0000640\x000000041\x000000041\x00")
	copy(b[124:], fmt.Sprintf("%011o\x00%011o\x00", size, time.Now().Add(-26*time.Hour).Unix()))
	copy(b[148:], "        ")
	b[156] = '0'
	copy(b[257:], "ustar\x0000www-data")
	copy(b[297:], "www-data")
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
	return string(b)
}

// lootStream: Anfang und Verpackung je Dateiart.
func lootStream(p string, size int64, v lootValues) (start string, wrap func(string) string) {
	low, sql := strings.ToLower(p), lootSQLStart(v)
	plain := func(x string) string { return x }
	gz := "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
	random := func(x string) string {
		b := make([]byte, len(x)/2)
		crand.Read(b)
		return string(b)
	}
	switch {
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		return gz + deflateStored(tarHeader("backup/shop_prod.sql", size-4096)+sql), deflateStored
	case strings.HasSuffix(low, "gz"):
		return gz + deflateStored(sql), deflateStored
	case strings.HasSuffix(low, ".tar"):
		return tarHeader("backup/shop_prod.sql", size-4096) + sql, plain
	case strings.HasSuffix(low, ".zip"):
		name := "shop_prod.sql"
		h := []byte{'P', 'K', 3, 4, 10, 0, 0, 0, 0, 0, 0x55, 0x11, 0x7a, 0x5b}
		crc, _ := hex.DecodeString(randHex(4))
		h = append(h, crc...)
		n := uint32(size - 200)
		for range 2 {
			h = append(h, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
		}
		return string(append(h, byte(len(name)), 0, 0, 0)) + name + sql, plain
	case strings.HasSuffix(low, ".7z"):
		return "7z\xbc\xaf\x27\x1c\x00\x04" + random(sql), random
	case strings.HasSuffix(low, ".rar"):
		return "Rar!\x1a\x07\x01\x00" + random(sql), random
	}
	return sql, plain
}

// Takt des Tröpfelns: etwa 25 Byte je Sekunde, also rund 2 MB am Tag. Kurz genug, dass die
// Programme der Angreifer die Verbindung für lebendig halten.
var lootTick = 2 * time.Second

func serveLootBackup(s *Session, p string, v lootValues) {
	size := lootBackupSize(s.m.Hostname(), p)
	start, wrap := lootStream(p, size, v)
	if s.WriteString(lootHead(s, 200, lootBackupType(p), size)+start) != nil {
		return
	}
	// Erst nach dem HTTP-Handler tröpfeln: Dessen Lesepuffer und die Kopfzeilen der Anfrage blieben
	// sonst stundenlang im Speicher.
	s.after = func() { lootDrip(s, wrap) }
}

func lootDrip(s *Session, wrap func(string) string) {
	leave, ok := s.enterTarpit()
	if !ok {
		return
	}
	defer leave()
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		s.Conn.SetReadDeadline(time.Time{})
		buf := make([]byte, 64)
		for {
			if _, err := s.Conn.Read(buf); err != nil {
				return
			}
		}
	}()
	until := s.tarpitUntil()
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	row, id := "", 1
	for {
		t.Reset(lootTick*3/4 + time.Duration(rand.Int64N(int64(lootTick/2)+1)))
		select {
		case <-gone:
			return
		case <-t.C:
		}
		if !until.IsZero() && time.Now().After(until) {
			return
		}
		if row == "" {
			row = lootSQLRow(id)
			id++
		}
		n := min(len(row), 32+rand.IntN(33))
		if s.WriteString(wrap(row[:n])) != nil {
			return
		}
		row = row[n:]
	}
}

// ---- Verwaltungsseite, die nur gestohlene Passwörter annimmt ----

type lootSession struct {
	id    lootID
	ip    string
	until time.Time
}

var lootAdmin = struct {
	sync.Mutex
	m map[string]lootSession
}{m: map[string]lootSession{}}

func lootAdminLogin(ip string, id lootID) string {
	lootAdmin.Lock()
	defer lootAdmin.Unlock()
	now := time.Now()
	for k, x := range lootAdmin.m {
		if now.After(x.until) || len(lootAdmin.m) >= 500 {
			delete(lootAdmin.m, k)
		}
	}
	sid := randHex(16)
	lootAdmin.m[sid] = lootSession{id, ip, now.Add(2 * time.Hour)}
	return sid
}

func lootAdminSession(r *http.Request) (lootSession, bool) {
	c, err := r.Cookie("shop_admin")
	if err != nil {
		return lootSession{}, false
	}
	lootAdmin.Lock()
	defer lootAdmin.Unlock()
	x, ok := lootAdmin.m[c.Value]
	return x, ok && time.Now().Before(x.until)
}

const lootAdminCSS = `body{font:14px/1.5 system-ui,Arial,sans-serif;margin:0;background:#f4f5f7;color:#1f2933}header{background:#1f2937;color:#fff;padding:12px 24px}
header a{color:#cbd5e1;margin-left:18px;text-decoration:none}main{padding:24px;max-width:900px}table{border-collapse:collapse;width:100%;background:#fff}
td,th{padding:8px 12px;border:1px solid #e2e8f0;text-align:left}form.l{width:300px;margin:12vh auto;background:#fff;padding:28px;border-radius:6px}
input{width:100%;box-sizing:border-box;padding:8px;margin:4px 0 14px}button{padding:8px 14px}.e{color:#b91c1c}`

func lootAdminPage(title, main string) lureResp {
	return lureResp{200, "text/html; charset=utf-8", `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>` + title + ` - shop admin</title><style>` + lootAdminCSS +
		`</style></head><body><header><b>shop admin</b><a href="/admin/">Dashboard</a><a href="/admin/customers">Customers</a><a href="/admin/users">Users</a><a href="/admin/backups">Backups</a><a href="/admin/settings">Settings</a></header><main><h1>` +
		title + `</h1>` + main + `</main></body></html>`, map[string]string{"Cache-Control": "no-store"}}
}

func lootAdminForm(msg string) lureResp {
	if msg != "" {
		msg = `<p class="e">` + msg + `</p>`
	}
	return lureResp{200, "text/html; charset=utf-8", `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign in - shop admin</title><style>` + lootAdminCSS +
		`</style></head><body><form class="l" method="post" action="/admin/login"><h2>shop admin</h2>` + msg +
		`<label>Username<input name="username" autocomplete="username"></label><label>Password<input name="password" type="password"></label><button>Sign in</button></form></body></html>`, nil}
}

func serveLootAdmin(s *Session, r *http.Request, body []byte) lureResp {
	sess, in := lootAdminSession(r)
	if !in {
		if r.Method != "POST" {
			return lootAdminForm("")
		}
		_, pass, _ := extractCreds(r, body)
		id, ok := lootDecode(pass)
		lureDelay(400*time.Millisecond, 1200*time.Millisecond)
		if !ok {
			return lootAdminForm("Invalid username or password.")
		}
		return lureResp{302, "text/html", "", map[string]string{"Location": "/admin/", "Set-Cookie": "shop_admin=" + lootAdminLogin(s.SrcIP, id) + "; Path=/admin; HttpOnly"}}
	}
	// Alles, was er in der Verwaltung tut, wird als Befehl aufgezeichnet.
	page := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin"), "/")
	what := "admin " + r.Method + " /" + page
	if q := r.URL.RawQuery; q != "" {
		what += "?" + q
	}
	if len(body) > 0 {
		what += " " + string(body)
	}
	s.Command(printable([]byte(what), budgetCommand), map[string]any{"lure": "loot", "bait_ref": sess.id.String()})
	lureDelay(300*time.Millisecond, 1500*time.Millisecond)
	v := lootVals(s, r, sess.id)
	if r.Method == "POST" {
		return lootAdminPage("Saved", `<p>Your changes were queued and will be active in a few minutes.</p>`)
	}
	switch page {
	case "", "dashboard":
		return lootAdminPage("Dashboard", `<table><tr><th>Orders today</th><td>37</td></tr><tr><th>Customers</th><td>18,204</td></tr><tr><th>Last backup</th><td><a href="/admin/backups">`+
			time.Now().UTC().Add(-9*time.Hour).Format("2006-01-02")+` 02:15</a></td></tr><tr><th>Version</th><td>2.8.1</td></tr></table>`)
	case "customers":
		return lootAdminPage("Customers", `<p>18,204 records. <a href="/backup/prod/db/customers_export.sql">Export all (SQL)</a></p><form method="get"><input name="q" placeholder="Search by e-mail"><button>Search</button></form><p>No results.</p>`)
	case "users":
		return lootAdminPage("Users", `<table><tr><th>User</th><th>Role</th><th>Last login</th></tr><tr><td>admin</td><td>owner</td><td>today</td></tr><tr><td>deploy</td><td>service</td><td>never</td></tr></table>
<h3>Add user</h3><form method="post"><label>Username<input name="new_user"></label><label>Initial value<input name="new_value"></label><button>Add</button></form>`)
	case "backups":
		return lootAdminPage("Backups", `<p><a href="/backup/prod/db/shop_prod.sql.gz">shop_prod.sql.gz</a></p><p><a href="/backup/www-full.tar.gz">www-full.tar.gz</a></p><p><a href="/backup/">All files</a></p>`)
	case "settings":
		return lootAdminPage("Settings", `<form method="post"><label>Database<input name="database_url" value="`+html.EscapeString(v.dbURL)+`"></label><label>Stripe key<input name="stripe" value="sk_l&bull;&bull;&bull;&bull;`+v.stripe[len(v.stripe)-4:]+
			`"></label><label>Notification command<input name="hook" value="/usr/local/bin/notify.sh"></label><button>Save</button></form>`)
	case "logout":
		c, _ := r.Cookie("shop_admin")
		lootAdmin.Lock()
		delete(lootAdmin.m, c.Value)
		lootAdmin.Unlock()
		return lureResp{302, "text/html", "", map[string]string{"Location": "/admin"}}
	}
	return lootAdminPage("Not found", `<p>The page `+html.EscapeString(clip(url.PathEscape(page), 80))+` does not exist.</p>`)
}
