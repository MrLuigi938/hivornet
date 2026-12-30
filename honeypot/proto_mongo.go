package main

// MongoDB (Port 27017), Version 4.4.18 ohne Zugangsschutz: das Ziel der Erpresser-Bots. Sie
// listen die Datenbanken auf, löschen sie und legen eine Notiz mit Geldforderung ab. Alles wird
// aufgezeichnet. Gelöschtes und Eingefügtes merkt sich der Honeypot je Absender eine Stunde im
// Speicher (mongoStore), damit der Angreifer sein Ergebnis wiedersieht; auf der Platte landet nichts.
//
// Protokoll: OP_MSG (2013), OP_QUERY (2004, alte Treiber und der erste Gruß), OP_COMPRESSED
// (2012, nur zlib). MongoBleed (CVE-2025-14847) kündigt in OP_COMPRESSED mehr Daten an, als die
// entpackte Nachricht hat. Das wird nur gemeldet; die Antwort ist ein fester Fehlertext, der nie
// Speicherinhalt oder Eingaben enthält.
//
// Eine Anmeldung gelingt nie (wie an einem Server ohne passenden Benutzer). SCRAM wird bis zum
// Beweis geführt; stimmt er mit dem Köder-Passwort überein, meldet das der Login.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mongoVersion = "4.4.18"
	mongoMaxMsg  = 64 << 10 // echte Server: 48 MB; Bots bleiben weit darunter (Speicher je Verbindung, wie pgMaxMessage)
	mongoMaxCmds = 500      // je Verbindung
	mongoMaxAuth = 5        // Anmeldungen je Verbindung (jede kostet Rechenzeit)

	mongoStoreIPs   = 100      // Absender mit eigenem Zustand
	mongoStoreBytes = 32 << 10 // eingefügte Daten je Absender
	mongoStoreDocs  = 100
	mongoStoreColls = 40 // Datenbanken und Sammlungen je Absender
	mongoStoreTTL   = time.Hour

	mongoNoteMax = 4096 // Aufzeichnung einer Erpressernotiz
)

// mongoSleep: Wartezeit der Statusabfrage mit maxAwaitTimeMS (in Tests ersetzt).
var mongoSleep = time.Sleep

type mongoRaw []byte // ein fertig kodiertes Dokument, wird nie verändert

type mongoColl struct {
	name string
	docs []mongoRaw
}

type mongoDB struct {
	name  string
	colls []mongoColl
}

// ---- Zustand je Absender ----

type mongoState struct {
	dbs   []mongoDB
	bytes int
	docs  int
	until time.Time
}

var mongoStore = struct {
	sync.Mutex
	m map[string]*mongoState
}{m: map[string]*mongoState{}}

// mongoView ruft f mit den Datenbanken dieses Absenders auf (gesperrt). f darf st ändern; bei
// write wird der Zustand angelegt und gespeichert.
func mongoView(ip string, write bool, f func(st *mongoState)) {
	ip = limitKey(ip)
	now := time.Now()
	mongoStore.Lock()
	defer mongoStore.Unlock()
	st := mongoStore.m[ip]
	if st != nil && now.After(st.until) {
		delete(mongoStore.m, ip)
		st = nil
	}
	if st == nil {
		st = &mongoState{dbs: mongoBase()}
		if write {
			if len(mongoStore.m) >= mongoStoreIPs { // den ältesten Zustand verdrängen
				old := ""
				for k, e := range mongoStore.m {
					if old == "" || e.until.Before(mongoStore.m[old].until) {
						old = k
					}
				}
				delete(mongoStore.m, old)
			}
			mongoStore.m[ip] = st
		}
	}
	if write {
		st.until = now.Add(mongoStoreTTL)
	}
	f(st)
}

func (st *mongoState) db(name string) *mongoDB {
	for i := range st.dbs {
		if st.dbs[i].name == name {
			return &st.dbs[i]
		}
	}
	return nil
}

func (st *mongoState) coll(db, name string) *mongoColl {
	if d := st.db(db); d != nil {
		for i := range d.colls {
			if d.colls[i].name == name {
				return &d.colls[i]
			}
		}
	}
	return nil
}

// create legt eine Sammlung an (nil, wenn die Grenze erreicht ist).
func (st *mongoState) create(db, name string) *mongoColl {
	if c := st.coll(db, name); c != nil {
		return c
	}
	n := len(st.dbs)
	for _, d := range st.dbs {
		n += len(d.colls)
	}
	if n >= mongoStoreColls || db == "" || name == "" || len(db) > 64 || len(name) > 128 {
		return nil
	}
	d := st.db(db)
	if d == nil {
		st.dbs = append(st.dbs, mongoDB{name: db})
		d = &st.dbs[len(st.dbs)-1]
	}
	d.colls = append(d.colls, mongoColl{name: name})
	return &d.colls[len(d.colls)-1]
}

func (st *mongoState) dropDB(name string) bool {
	for i := range st.dbs {
		if st.dbs[i].name == name {
			st.dbs = append(st.dbs[:i], st.dbs[i+1:]...)
			return true
		}
	}
	return false
}

func (st *mongoState) dropColl(db, name string) bool {
	d := st.db(db)
	if d == nil {
		return false
	}
	for i := range d.colls {
		if d.colls[i].name == name {
			d.colls = append(d.colls[:i], d.colls[i+1:]...)
			if len(d.colls) == 0 {
				st.dropDB(db)
			}
			return true
		}
	}
	return false
}

// add speichert ein Dokument, solange die Grenzen es erlauben.
func (st *mongoState) add(c *mongoColl, d bDoc) {
	if c == nil {
		return
	}
	raw := bsonEnc(nil, d)
	if st.bytes+len(raw) > mongoStoreBytes || st.docs >= mongoStoreDocs {
		return
	}
	st.bytes += len(raw)
	st.docs++
	c.docs = append(c.docs[:len(c.docs):len(c.docs)], raw)
}

// mongoData: die Köder-Datenbanken, einmal erzeugt; die Dokumente teilen sich alle Absender.
var mongoData = struct {
	sync.Mutex
	key string
	dbs []mongoDB
}{}

func mongoBase() []mongoDB {
	b := bait()
	mongoData.Lock()
	defer mongoData.Unlock()
	if mongoData.dbs == nil || mongoData.key != b.APIKey {
		mongoData.key, mongoData.dbs = b.APIKey, mongoBuild(b)
	}
	out := make([]mongoDB, len(mongoData.dbs))
	for i, d := range mongoData.dbs {
		out[i] = mongoDB{d.name, append([]mongoColl(nil), d.colls...)}
	}
	return out
}

func mongoOID(what string, i int) bOID {
	h := sha256.Sum256([]byte("mongo:" + what + strconv.Itoa(i) + bait().APIKey))
	var o bOID
	binary.BigEndian.PutUint32(o[:], uint32(1718000000+i*86400))
	copy(o[4:], h[:8])
	copy(o[4:9], mongoProc())
	return o
}

func mongoProc() []byte {
	h := sha256.Sum256([]byte("mongo-proc" + bait().APIKey))
	return h[:5]
}

func mongoBuild(b baitCreds) []mongoDB {
	first := []string{"Anna", "Lukas", "Maria", "Jonas", "Laura", "Felix", "Sophie", "Paul", "Julia", "Max", "Lena", "Tim"}
	last := []string{"Keller", "Wagner", "Schmitt", "Braun", "Hoffmann", "Becker", "Krause", "Vogel", "Winter", "Lang", "Berger"}
	raw := func(d bDoc) mongoRaw { return bsonEnc(nil, d) }
	var users, orders, backups []mongoRaw
	for i := 0; i < 36; i++ {
		f, l := first[i%len(first)], last[(i*7+3)%len(last)]
		h := sha256.Sum256([]byte("pw" + strconv.Itoa(i) + b.APIKey))
		users = append(users, raw(bDoc{{"_id", mongoOID("user", i)}, {"email", strings.ToLower(f+"."+l) + "@example.com"}, {"name", f + " " + l},
			{"password", "$2b$10$" + base64.RawStdEncoding.EncodeToString(h[:])[:43] + "0123456789"[i%10:i%10+1] + "uKeTqYb2n"}, {"role", map[bool]string{true: "admin", false: "customer"}[i == 0]},
			{"createdAt", bDate(1718000000000 + int64(i)*86400000)}}))
		orders = append(orders, raw(bDoc{{"_id", mongoOID("order", i)}, {"user", mongoOID("user", i*5%36)}, {"number", int32(20240 + i)},
			{"total", float64(1990+i*735%24000) / 100}, {"currency", "EUR"}, {"status", []string{"paid", "shipped", "open"}[i%3]}}))
	}
	for i := 0; i < 6; i++ {
		backups = append(backups, raw(bDoc{{"_id", mongoOID("job", i)}, {"target", "/srv/backup/db-" + b.DBName + "-" + strconv.Itoa(i+1) + ".gz"}, {"ok", true}}))
	}
	return []mongoDB{
		{"admin", []mongoColl{{"system.version", []mongoRaw{raw(bDoc{{"_id", "featureCompatibilityVersion"}, {"version", "4.4"}})}}}},
		{"config", []mongoColl{{"system.sessions", nil}}},
		{"customers", []mongoColl{{"orders", orders}, {"users", users}}},
		{"local", []mongoColl{{"startup_log", nil}}},
		{b.DBName + "_prod", []mongoColl{{"jobs", backups}, {"settings", []mongoRaw{raw(bDoc{{"_id", "mysql"}, {"host", "127.0.0.1"}, {"user", b.User}, {"password", b.Pass}, {"apiKey", b.APIKey}})}}}},
	}
}

// ---- Nachrichten ----

const (
	opReply      = 1
	opInsert     = 2002
	opQuery      = 2004
	opGetMore    = 2005
	opCompressed = 2012
	opMsg        = 2013
)

type mongoMsg struct {
	id     uint32
	op     uint32
	noRep  bool // moreToCome: der Client erwartet keine Antwort
	cmd    bDoc
	legacy string // OP_QUERY an eine Sammlung: "db.sammlung"
}

type mongoBleed struct {
	claimed, actual, wire int
	compressor            byte
}

// mongoParse zerlegt eine Nachricht (ohne den 16-Byte-Kopf). bleed ist gesetzt, wenn
// OP_COMPRESSED eine falsche Länge ankündigt.
func mongoParse(op uint32, b []byte) (m mongoMsg, bleed *mongoBleed, err error) {
	if op == opCompressed {
		if len(b) < 9 {
			return m, nil, errBSON
		}
		inner, claimed, comp := binary.LittleEndian.Uint32(b), int(int32(binary.LittleEndian.Uint32(b[4:]))), b[8]
		var plain []byte
		switch comp {
		case 0:
			plain = b[9:]
		case 2:
			zr, e := zlib.NewReader(bytes.NewReader(b[9:]))
			if e != nil {
				return m, nil, errBSON
			}
			plain, _ = io.ReadAll(io.LimitReader(zr, mongoMaxMsg+1)) // Abbruch mitten im Strom: das Gelesene genügt
		default:
			return m, nil, errBSON
		}
		if len(plain) > mongoMaxMsg {
			return m, nil, errBSON
		}
		if claimed != len(plain) {
			return m, &mongoBleed{claimed, len(plain), len(b) - 9, comp}, nil
		}
		if inner == opCompressed {
			return m, nil, errBSON
		}
		return mongoParse(inner, plain)
	}
	m.op = op
	r := bsonReader{}
	switch op {
	case opMsg:
		if len(b) < 9 {
			return m, nil, errBSON
		}
		flags := binary.LittleEndian.Uint32(b)
		if flags&0xffff&^3 != 0 { // unbekannte Pflicht-Kennungen
			return m, nil, errBSON
		}
		m.noRep = flags&2 != 0
		b = b[4:]
		if flags&1 != 0 {
			if len(b) < 9 {
				return m, nil, errBSON
			}
			b = b[:len(b)-4] // die Prüfsumme kontrolliert mongoRead
		}
		var seqs bDoc
		for len(b) > 0 {
			kind := b[0]
			b = b[1:]
			switch kind {
			case 0:
				if m.cmd != nil {
					return m, nil, errBSON
				}
				if m.cmd, b, err = r.parse(b); err != nil {
					return m, nil, err
				}
			case 1:
				if len(b) < 5 {
					return m, nil, errBSON
				}
				n := binary.LittleEndian.Uint32(b)
				if n < 5 || uint64(n) > uint64(len(b)) {
					return m, nil, errBSON
				}
				sec := b[4:n]
				b = b[n:]
				name, rest, ok := bytes.Cut(sec, []byte{0})
				if !ok || len(seqs) >= 4 {
					return m, nil, errBSON
				}
				docs := bArr{}
				for len(rest) > 0 {
					var d bDoc
					if d, rest, err = r.parse(rest); err != nil {
						return m, nil, err
					}
					docs = append(docs, d)
				}
				seqs = append(seqs, bElem{string(name), docs})
			default:
				return m, nil, errBSON
			}
		}
		if len(m.cmd) == 0 {
			return m, nil, errBSON
		}
		m.cmd = append(m.cmd, seqs...)
		return m, nil, nil
	case opQuery, opInsert, opGetMore:
		if len(b) < 5 {
			return m, nil, errBSON
		}
		ns, rest, ok := bytes.Cut(b[4:], []byte{0})
		if !ok {
			return m, nil, errBSON
		}
		db, coll, _ := strings.Cut(string(ns), ".")
		switch op {
		case opGetMore:
			return m, nil, nil
		case opInsert:
			docs := bArr{}
			for len(rest) > 0 {
				var d bDoc
				if d, rest, err = r.parse(rest); err != nil {
					return m, nil, err
				}
				docs = append(docs, d)
			}
			m.noRep = true
			m.cmd = bDoc{{"insert", coll}, {"documents", docs}, {"$db", db}}
			return m, nil, nil
		}
		if len(rest) < 8 {
			return m, nil, errBSON
		}
		limit := int32(binary.LittleEndian.Uint32(rest[4:]))
		q, _, err := r.parse(rest[8:])
		if err != nil {
			return m, nil, err
		}
		if coll != "$cmd" {
			m.legacy = string(ns)
			if in := q.doc("$query"); in != nil {
				q = in
			}
			if limit < 0 {
				limit = -limit
			}
			m.cmd = bDoc{{"find", coll}, {"filter", q}, {"limit", limit}, {"$db", db}}
			return m, nil, nil
		}
		if in := q.doc("$query"); len(in) > 0 { // alte Treiber verpacken den Befehl
			q = in
		}
		if len(q) == 0 {
			return m, nil, errBSON
		}
		m.cmd = append(q, bElem{"$db", db})
		return m, nil, nil
	}
	return m, nil, errBSON
}

func mongoHeader(op, respTo uint32, body []byte) []byte {
	b := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(b, uint32(16+len(body)))
	copy(b[4:], mongoReqID())
	binary.LittleEndian.PutUint32(b[8:], respTo)
	binary.LittleEndian.PutUint32(b[12:], op)
	return append(b, body...)
}

func mongoReqID() []byte {
	b, _ := hex.DecodeString(randHex(4))
	b[3] &= 0x0f
	return b
}

func mongoReply(m mongoMsg, d bDoc) []byte {
	if m.op == opMsg {
		return mongoHeader(opMsg, m.id, bsonEnc([]byte{0, 0, 0, 0, 0}, d))
	}
	head := make([]byte, 20)
	head[0] = 8 // AwaitCapable
	if m.legacy != "" || m.op == opGetMore {
		batch := d.doc("cursor").arr("firstBatch")
		binary.LittleEndian.PutUint32(head[16:], uint32(len(batch)))
		for _, e := range batch {
			if r, ok := e.(mongoRaw); ok {
				head = append(head, r...)
			}
		}
	} else {
		head[16] = 1
		head = bsonEnc(head, d)
	}
	return mongoHeader(opReply, m.id, head)
}

// ---- Verbindung ----

const mongoHTTP = "It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n"

type mongoConn struct {
	s      *Session
	connID int32
	seen   bool // client_version gemeldet
	auth   *mongoAuth
	auths  int
	users  bArr // in dieser Sitzung angelegt, für usersInfo
}

func handleMongo(s *Session) {
	drip := func() []byte { return []byte{0} }
	// Kopf einer sehr großen Antwort, deren Inhalt nie fertig wird
	huge := []byte{0, 0, 0x80, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0xdd, 7, 0, 0}
	if s.Mode == "tarpit" {
		s.Tarpit(huge, drip)
		return
	}
	id, _ := strconv.ParseInt(randHex(2), 16, 32)
	c := &mongoConn{s: s, connID: int32(id%9000 + 20)}
	br := bufio.NewReader(s.Conn)
	for i := 0; i < mongoMaxCmds; i++ {
		s.ReadDeadline(2 * time.Minute)
		if i == 0 {
			s.ReadDeadline(30 * time.Second)
			switch kind, _ := s.sniffForeign(br, false); kind {
			case "http":
				s.WriteString("HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: " + strconv.Itoa(len(mongoHTTP)) + "\r\n\r\n" + mongoHTTP)
				return
			case "tls":
				return
			}
		}
		id, op, body, ok := mongoRead(s, br)
		if !ok {
			return
		}
		m, bleed, err := mongoParse(op, body)
		m.id = id
		switch {
		case bleed != nil:
			s.Emit(Event{Type: "payload", Data: map[string]any{"text": mongoBleedText(bleed, body), "bytes": len(body), "cve": "CVE-2025-14847",
				"claimed_size": bleed.claimed, "actual_size": bleed.actual, "compressor": int(bleed.compressor)}})
			m.op = opMsg
			if s.Write(mongoReply(m, mongoError(22, "InvalidBSON", "BSONObj size: 0 (0x0) is invalid. Size must be between 0 and 16793600(16MB) First element: EOO"))) != nil {
				return
			}
			continue
		case err != nil:
			s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable(body[:min(len(body), 1024)], budgetText), "bytes": len(body), "opcode": int64(op)}})
			return
		case op == opGetMore:
			if s.Write(mongoReply(m, nil)) != nil {
				return
			}
			continue
		}
		out := c.run(m.cmd)
		if s.Mode == "hybrid" && !mongoHandshake[strings.ToLower(m.cmd[0].k)] {
			s.Tarpit(huge, drip)
			return
		}
		if m.noRep {
			continue
		}
		if s.Write(mongoReply(m, out)) != nil {
			return
		}
	}
}

// mongoRead liest eine Nachricht. Was nicht nach MongoDB aussieht, wird gemeldet.
func mongoRead(s *Session, br *bufio.Reader) (id, op uint32, body []byte, ok bool) {
	var h [16]byte
	if n, err := io.ReadFull(br, h[:]); err != nil {
		if n > 0 {
			s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable(h[:n], budgetText), "bytes": n}})
		}
		return 0, 0, nil, false
	}
	le := binary.LittleEndian
	n, id, op := le.Uint32(h[:]), le.Uint32(h[4:]), le.Uint32(h[12:])
	if n < 16 || n > mongoMaxMsg || op > 3000 {
		ev := map[string]any{"text": printable(h[:], budgetText), "bytes": int64(n)}
		if op == opMsg || op == opCompressed || op == opQuery || op == opInsert {
			ev["truncated"] = true
		}
		s.Emit(Event{Type: "payload", Data: ev})
		return 0, 0, nil, false
	}
	body, err := readN(br, int(n-16))
	if err != nil {
		return 0, 0, nil, false
	}
	if op == opMsg && len(body) >= 8 && body[0]&1 != 0 { // CRC-32C über die ganze Nachricht
		t := crc32.MakeTable(crc32.Castagnoli)
		if crc32.Update(crc32.Checksum(h[:], t), t, body[:len(body)-4]) != le.Uint32(body[len(body)-4:]) {
			return 0, 0, nil, false
		}
	}
	return id, op, body, true
}

// ---- Befehle ----

func mongoError(code int32, name, msg string) bDoc {
	return bDoc{{"ok", 0.0}, {"errmsg", msg}, {"code", code}, {"codeName", name}}
}

func mongoOK(e ...bElem) bDoc { return append(bDoc(e), bElem{"ok", 1.0}) }

// mongoHandshake: Verbindungsaufbau der Treiber, kein eigener Befehl im Ereignis.
var mongoHandshake = map[string]bool{"hello": true, "ismaster": true, "ping": true, "endsessions": true, "saslstart": true, "saslcontinue": true, "killcursors": true}

// mongoHide: Felder, die jeder Treiber anhängt; im Ereignis nur Ballast.
var mongoHide = map[string]bool{"lsid": true, "$clusterTime": true, "$readPreference": true, "txnNumber": true, "apiVersion": true, "ordered": true}

func (c *mongoConn) run(cmd bDoc) bDoc {
	s := c.s
	name := cmd[0].k
	low := strings.ToLower(name)
	db := cmd.str("$db")
	coll, _ := cmd[0].v.(string)
	if !mongoHandshake[low] {
		show := make(bDoc, 0, len(cmd))
		for _, e := range cmd {
			if !mongoHide[e.k] {
				show = append(show, e)
			}
		}
		s.Command(bsonJSON(show, budgetCommand), map[string]any{"database": pr(db, budgetShort), "command": pr(name, budgetShort)})
	}
	switch low {
	case "hello", "ismaster":
		return c.hello(cmd, low == "hello")
	case "ping", "endsessions", "logout", "refreshsessions", "fsync", "setparameter", "setfeaturecompatibilityversion":
		return mongoOK()
	case "saslstart", "saslcontinue":
		return c.sasl(cmd, low == "saslstart")
	case "buildinfo":
		return mongoBuildInfo(s.m.prof().Arch)
	case "whatsmyuri":
		return mongoOK(bElem{"you", s.SrcIP + ":" + strconv.Itoa(s.SrcPort)})
	case "connectionstatus":
		return mongoOK(bElem{"authInfo", bDoc{{"authenticatedUsers", bArr{}}, {"authenticatedUserRoles", bArr{}}}})
	case "getlog":
		return mongoGetLog(coll)
	case "hostinfo":
		return c.hostInfo()
	case "serverstatus":
		return c.serverStatus()
	case "getparameter":
		if coll == "*" || cmd.get("featureCompatibilityVersion") != nil {
			return mongoOK(bElem{"featureCompatibilityVersion", bDoc{{"version", "4.4"}}})
		}
		return mongoError(72, "InvalidOptions", "no option found to get")
	case "getcmdlineopts":
		return mongoOK(bElem{"argv", bArr{"/usr/bin/mongod", "--config", "/etc/mongod.conf"}},
			bElem{"parsed", bDoc{{"config", "/etc/mongod.conf"}, {"net", bDoc{{"bindIp", "0.0.0.0"}, {"port", int32(27017)}}},
				{"storage", bDoc{{"dbPath", "/var/lib/mongodb"}, {"journal", bDoc{{"enabled", true}}}}}, {"systemLog", bDoc{{"destination", "file"}, {"logAppend", true}, {"path", "/var/log/mongodb/mongod.log"}}}}})
	case "getfreemonitoringstatus":
		return mongoOK(bElem{"state", "undecided"})
	case "replsetgetstatus", "replsetgetconfig":
		return mongoError(76, "NoReplicationEnabled", "not running with --replSet")
	case "rolesinfo":
		return mongoOK(bElem{"roles", bArr{}})
	case "usersinfo":
		return mongoOK(bElem{"users", append(bArr{}, c.users...)})
	case "createuser":
		if db, _ := cmd.get("$db").(string); coll != "" && len(c.users) < 8 {
			name := clip(coll, 64)
			c.users = append(c.users, bDoc{{"_id", clip(db, 64) + "." + name}, {"user", name}, {"db", clip(db, 64)}, {"mechanisms", bArr{"SCRAM-SHA-1", "SCRAM-SHA-256"}}})
		}
		return mongoOK()
	case "grantrolestouser", "dropuser", "updateuser":
		return mongoOK()
	case "listdatabases":
		return c.listDatabases(cmd)
	case "listcollections":
		return c.listCollections(cmd, db)
	case "listindexes":
		found := false
		mongoView(s.SrcIP, false, func(st *mongoState) { found = st.coll(db, coll) != nil })
		if !found {
			return mongoError(26, "NamespaceNotFound", "ns does not exist: "+clip(db+"."+coll, 200))
		}
		return mongoCursor(db, coll, bArr{bDoc{{"v", int32(2)}, {"key", bDoc{{"_id", int32(1)}}}, {"name", "_id_"}}})
	case "createindexes":
		return mongoOK(bElem{"numIndexesBefore", int32(1)}, bElem{"numIndexesAfter", int32(2)}, bElem{"createdCollectionAutomatically", false})
	case "count":
		docs := c.docs(db, coll, cmd.doc("query"))
		return mongoOK(bElem{"n", mongoClamp(len(docs), cmd.num("skip"), cmd.num("limit"))})
	case "distinct":
		return mongoOK(bElem{"values", bArr{}})
	case "find":
		docs := c.docs(db, coll, cmd.doc("filter"))
		docs = docs[min(len(docs), max(0, cmd.num("skip"))):]
		if l := cmd.num("limit"); l != 0 {
			docs = docs[:min(len(docs), max(l, -l))]
		}
		return mongoCursor(db, coll, docs)
	case "aggregate":
		return c.aggregate(cmd, db, coll)
	case "getmore":
		return mongoError(43, "CursorNotFound", "cursor id not found")
	case "killcursors":
		return mongoOK(bElem{"cursorsKilled", bArr{}}, bElem{"cursorsNotFound", bArr{}}, bElem{"cursorsAlive", bArr{}}, bElem{"cursorsUnknown", bArr{}})
	case "dbstats", "collstats":
		n := 0
		mongoView(s.SrcIP, false, func(st *mongoState) {
			if d := st.db(db); d != nil {
				for _, x := range d.colls {
					if low == "dbstats" || x.name == coll {
						n += len(x.docs)
					}
				}
			}
		})
		return mongoOK(bElem{"db", clip(db, 64)}, bElem{"objects", int32(n)}, bElem{"count", int32(n)}, bElem{"avgObjSize", 187.0}, bElem{"dataSize", float64(n * 187)}, bElem{"storageSize", 36864.0}, bElem{"indexes", int32(1)})
	case "insert":
		return c.insert(cmd, db, coll)
	case "update":
		return c.update(cmd, db, coll)
	case "delete":
		return c.delete(cmd, db, coll)
	case "drop":
		found, n := false, 0
		mongoView(s.SrcIP, true, func(st *mongoState) {
			found = st.dropColl(db, coll)
			n = 1
		})
		if !found {
			return mongoError(26, "NamespaceNotFound", "ns not found")
		}
		return mongoOK(bElem{"nIndexesWas", int32(n)}, bElem{"ns", clip(db+"."+coll, 200)})
	case "dropdatabase":
		found := false
		mongoView(s.SrcIP, true, func(st *mongoState) { found = db != "admin" && db != "config" && db != "local" && st.dropDB(db) })
		if !found {
			return mongoOK()
		}
		return mongoOK(bElem{"dropped", clip(db, 64)})
	case "create":
		exists := false
		mongoView(s.SrcIP, true, func(st *mongoState) {
			if exists = st.coll(db, coll) != nil; !exists {
				st.create(db, coll)
			}
		})
		if exists {
			return mongoError(48, "NamespaceExists", "Collection already exists. NS: "+clip(db+"."+coll, 200))
		}
		return mongoOK()
	case "shutdown":
		return mongoError(13, "Unauthorized", "shutdown must run from localhost when running db without auth")
	}
	return mongoError(59, "CommandNotFound", "no such command: '"+clip(name, 64)+"'")
}

func mongoClamp(n, skip, limit int) int32 {
	n = max(0, n-max(0, skip))
	if limit != 0 {
		n = min(n, max(limit, -limit))
	}
	return int32(n)
}

func mongoCursor(db, coll string, docs bArr) bDoc {
	if docs == nil {
		docs = bArr{}
	}
	return mongoOK(bElem{"cursor", bDoc{{"firstBatch", docs}, {"id", int64(0)}, {"ns", clip(db+"."+coll, 200)}}})
}

func (c *mongoConn) hello(cmd bDoc, hello bool) bDoc {
	s := c.s
	if cl := cmd.doc("client"); cl != nil && !c.seen {
		c.seen = true
		dr, osd := cl.doc("driver"), cl.doc("os")
		d := map[string]any{"version": pr(strings.TrimSpace(dr.str("name")+" "+dr.str("version")), budgetShort)}
		for k, v := range map[string]string{"application": cl.doc("application").str("name"), "platform": cl.str("platform"),
			"os": strings.TrimSpace(osd.str("name") + " " + osd.str("version") + " " + osd.str("architecture"))} {
			if v != "" {
				d[k] = pr(v, budgetShort)
			}
		}
		s.Emit(Event{Type: "client_version", Data: d})
	}
	if w := cmd.num("maxAwaitTimeMS"); w > 0 && cmd.doc("topologyVersion") != nil {
		mongoSleep(time.Duration(min(w, 10000)) * time.Millisecond) // sonst fragt der Treiber ohne Pause
	}
	first := "ismaster"
	if hello {
		first = "isWritablePrimary"
	}
	var proc bOID
	binary.BigEndian.PutUint32(proc[:], uint32(mongoStart.Unix()))
	copy(proc[4:], mongoProc())
	out := bDoc{}
	if cmd.get("helloOk") == true {
		out = append(out, bElem{"helloOk", true})
	}
	out = append(out, bElem{first, true}, bElem{"topologyVersion", bDoc{{"processId", proc}, {"counter", int64(0)}}},
		bElem{"maxBsonObjectSize", int32(16777216)}, bElem{"maxMessageSizeBytes", int32(48000000)}, bElem{"maxWriteBatchSize", int32(100000)},
		bElem{"localTime", bDate(time.Now().UnixMilli())}, bElem{"logicalSessionTimeoutMinutes", int32(30)}, bElem{"connectionId", c.connID},
		bElem{"minWireVersion", int32(0)}, bElem{"maxWireVersion", int32(9)}, bElem{"readOnly", false})
	for _, x := range cmd.arr("compression") {
		if x == "zlib" { // snappy und zstd kann der Honeypot nicht entpacken
			out = append(out, bElem{"compression", bArr{"zlib"}})
			break
		}
	}
	if cmd.str("saslSupportedMechs") != "" {
		out = append(out, bElem{"saslSupportedMechs", bArr{"SCRAM-SHA-1", "SCRAM-SHA-256"}})
	}
	if sp := cmd.doc("speculativeAuthenticate"); sp.get("saslStart") != nil {
		if r := c.sasl(sp, true); r.get("payload") != nil {
			out = append(out, bElem{"speculativeAuthenticate", r[:len(r)-1]})
		}
	}
	return mongoOK(out...)
}

var mongoStart = time.Now().Add(-37*24*time.Hour - 5*time.Hour) // so lange läuft der Server scheinbar

func mongoBuildInfo(arch string) bDoc {
	if arch != "aarch64" { // für andere gibt es MongoDB 4.4 nicht
		arch = "x86_64"
	}
	return mongoOK(bElem{"version", mongoVersion}, bElem{"gitVersion", "8ed32b5c2c68ebe7f8ae2ebe8d23f36037a17dea"}, bElem{"modules", bArr{}}, bElem{"allocator", "tcmalloc"},
		bElem{"javascriptEngine", "mozjs"}, bElem{"sysInfo", "deprecated"}, bElem{"versionArray", bArr{int32(4), int32(4), int32(18), int32(0)}},
		bElem{"openssl", bDoc{{"running", "OpenSSL 1.1.1f  31 Mar 2020"}, {"compiled", "OpenSSL 1.1.1f  31 Mar 2020"}}},
		bElem{"buildEnvironment", bDoc{{"distmod", "ubuntu2004"}, {"distarch", arch}, {"target_arch", arch}, {"target_os", "linux"}}},
		bElem{"bits", int32(64)}, bElem{"debug", false}, bElem{"maxBsonObjectSize", int32(16777216)}, bElem{"storageEngines", bArr{"biggie", "devnull", "ephemeralForTest", "wiredTiger"}})
}

func mongoGetLog(what string) bDoc {
	switch what {
	case "*":
		return mongoOK(bElem{"names", bArr{"global", "startupWarnings"}})
	case "startupWarnings", "global":
		ts := mongoStart.UTC().Format("2006-01-02T15:04:05.000+00:00")
		return mongoOK(bElem{"totalLinesWritten", int32(1)}, bElem{"log", bArr{
			`{"t":{"$date":"` + ts + `"},"s":"W",  "c":"CONTROL",  "id":22120,   "ctx":"initandlisten","msg":"Access control is not enabled for the database. Read and write access to data and configuration is unrestricted","tags":["startupWarnings"]}`}})
	}
	return mongoError(96, "OperationFailed", "no RamLog named: "+clip(what, 64))
}

func (c *mongoConn) hostInfo() bDoc {
	p := c.s.m.prof()
	mem := int32(p.MemTotal >> 20)
	return mongoOK(bElem{"system", bDoc{{"currentTime", bDate(time.Now().UnixMilli())}, {"hostname", c.s.m.Hostname()}, {"cpuAddrSize", int32(p.archBits())},
		{"memSizeMB", mem}, {"memLimitMB", mem}, {"numCores", int32(p.nCPU())}, {"cpuArch", p.Arch}, {"numaEnabled", false}}},
		bElem{"os", bDoc{{"type", "Linux"}, {"name", p.OSName}, {"version", "Kernel " + p.Kernel}}}, bElem{"extra", bDoc{{"versionString", "Linux version " + p.Kernel}, {"kernelVersion", p.Kernel}}})
}

func (c *mongoConn) serverStatus() bDoc {
	up := time.Since(mongoStart)
	return mongoOK(bElem{"host", c.s.m.Hostname()}, bElem{"version", mongoVersion}, bElem{"process", "mongod"}, bElem{"pid", int64(812)},
		bElem{"uptime", up.Truncate(time.Second).Seconds()}, bElem{"uptimeMillis", up.Milliseconds()}, bElem{"localTime", bDate(time.Now().UnixMilli())},
		bElem{"connections", bDoc{{"current", int32(4)}, {"available", int32(51196)}, {"totalCreated", c.connID}, {"active", int32(1)}}},
		bElem{"storageEngine", bDoc{{"name", "wiredTiger"}, {"supportsCommittedReads", true}, {"readOnly", false}, {"persistent", true}}},
		bElem{"mem", bDoc{{"bits", int32(64)}, {"resident", int32(143)}, {"virtual", int32(1541)}, {"supported", true}}})
}

func (c *mongoConn) listDatabases(cmd bDoc) bDoc {
	only := cmd.num("nameOnly") != 0
	list, total := bArr{}, 0
	mongoView(c.s.SrcIP, false, func(st *mongoState) {
		for _, d := range st.dbs {
			size := 8192
			for _, x := range d.colls {
				size += 32768
				for _, r := range x.docs {
					size += len(r)
				}
			}
			size = size / 4096 * 4096
			total += size
			e := bDoc{{"name", d.name}}
			if !only {
				e = append(e, bElem{"sizeOnDisk", float64(size)}, bElem{"empty", false})
			}
			list = append(list, e)
		}
	})
	if only {
		return mongoOK(bElem{"databases", list})
	}
	return mongoOK(bElem{"databases", list}, bElem{"totalSize", float64(total)})
}

func (c *mongoConn) listCollections(cmd bDoc, db string) bDoc {
	want := cmd.doc("filter").str("name")
	list := bArr{}
	mongoView(c.s.SrcIP, false, func(st *mongoState) {
		if d := st.db(db); d != nil {
			for _, x := range d.colls {
				if want == "" || want == x.name {
					list = append(list, bDoc{{"name", x.name}, {"type", "collection"}, {"options", bDoc{}}, {"info", bDoc{{"readOnly", false}}},
						{"idIndex", bDoc{{"v", int32(2)}, {"key", bDoc{{"_id", int32(1)}}}, {"name", "_id_"}}}})
				}
			}
		}
	})
	return mongoCursor(db, "$cmd.listCollections", list)
}

// mongoMatch vergleicht nur einfache Gleichheit; Operatoren ($gt, $where …) gelten als erfüllt.
func mongoMatch(raw mongoRaw, filter bDoc) bool {
	if len(filter) == 0 {
		return true
	}
	r := bsonReader{}
	d, _, err := r.parse(raw)
	if err != nil {
		return false
	}
	for _, f := range filter {
		if strings.HasPrefix(f.k, "$") {
			continue
		}
		if _, isDoc := f.v.(bDoc); isDoc {
			continue
		}
		if !bytes.Equal(bsonElem(nil, "", d.get(f.k)), bsonElem(nil, "", f.v)) {
			return false
		}
	}
	return true
}

func (c *mongoConn) docs(db, coll string, filter bDoc) bArr {
	var docs []mongoRaw
	mongoView(c.s.SrcIP, false, func(st *mongoState) {
		if x := st.coll(db, coll); x != nil {
			docs = x.docs // die Liste wird nie an Ort und Stelle verändert
		}
	})
	var out bArr
	for _, r := range docs {
		if mongoMatch(r, filter) {
			out = append(out, r)
		}
	}
	return out
}

func (c *mongoConn) aggregate(cmd bDoc, db, coll string) bDoc {
	docs := c.docs(db, coll, nil)
	for i, st := range cmd.arr("pipeline") {
		d, _ := st.(bDoc)
		if len(d) == 0 || i > 20 {
			continue
		}
		switch d[0].k {
		case "$match":
			if i == 0 {
				f, _ := d[0].v.(bDoc)
				docs = c.docs(db, coll, f)
			}
		case "$limit":
			docs = docs[:min(len(docs), max(0, d.num("$limit")))]
		case "$count":
			name, _ := d[0].v.(string)
			return mongoCursor(db, coll, bArr{bDoc{{clip(name, 64), int32(len(docs))}}})
		case "$group": // countDocuments der Treiber
			if len(docs) == 0 {
				return mongoCursor(db, coll, nil)
			}
			return mongoCursor(db, coll, bArr{bDoc{{"_id", int32(1)}, {"n", int32(len(docs))}}})
		case "$out", "$merge":
			return mongoCursor(db, coll, nil)
		}
	}
	return mongoCursor(db, coll, docs)
}

func (c *mongoConn) insert(cmd bDoc, db, coll string) bDoc {
	docs := cmd.arr("documents")
	if coll == "" || len(docs) == 0 {
		return mongoError(16, "InvalidLength", "Write batch sizes must be between 1 and 100000. Got 0 operations.")
	}
	notes := 0
	for _, x := range docs {
		d, _ := x.(bDoc)
		if notes < 5 && ransomNote(d) {
			notes++
			c.s.Emit(Event{Type: "payload", Data: map[string]any{"text": "ransom note in " + pr(db, 64) + "." + pr(coll, 64) + ": " + clip(bsonJSON(d, mongoNoteMax), mongoNoteMax), "ransom_note": true,
				"database": pr(db, budgetShort), "collection": pr(coll, budgetShort)}})
		}
	}
	mongoView(c.s.SrcIP, true, func(st *mongoState) {
		cl := st.create(db, coll)
		for i, x := range docs {
			d, ok := x.(bDoc)
			if !ok || i >= mongoStoreDocs {
				continue
			}
			if d.get("_id") == nil {
				d = append(bDoc{{"_id", mongoNewID()}}, d...)
			}
			st.add(cl, d)
		}
	})
	return mongoOK(bElem{"n", int32(len(docs))})
}

func mongoNewID() bOID {
	var o bOID
	b, _ := hex.DecodeString(randHex(8))
	binary.BigEndian.PutUint32(o[:], uint32(time.Now().Unix()))
	copy(o[4:], b)
	return o
}

func (c *mongoConn) update(cmd bDoc, db, coll string) bDoc {
	n, mod := 0, 0
	var ups bArr
	mongoView(c.s.SrcIP, true, func(st *mongoState) {
		for i, x := range cmd.arr("updates") {
			u, _ := x.(bDoc)
			if i >= 20 {
				break
			}
			set := u.doc("u").doc("$set")
			repl := u.doc("u")
			if len(repl) > 0 && strings.HasPrefix(repl[0].k, "$") {
				repl = nil
			}
			cl := st.coll(db, coll)
			hit := 0
			if cl != nil {
				next := make([]mongoRaw, 0, len(cl.docs))
				for _, r := range cl.docs {
					if hit > 0 && u.num("multi") == 0 || !mongoMatch(r, u.doc("q")) {
						next = append(next, r)
						continue
					}
					hit++
					nr := mongoApply(r, set, repl)
					if st.bytes+len(nr) > mongoStoreBytes {
						nr = r
					} else {
						st.bytes += len(nr)
						mod++
					}
					next = append(next, nr)
				}
				cl.docs = next
			}
			if hit == 0 && u.num("upsert") != 0 {
				id := mongoNewID()
				d := append(bDoc{{"_id", id}}, repl...)
				if repl == nil {
					d = append(d, set...)
				}
				st.add(st.create(db, coll), d)
				ups = append(ups, bDoc{{"index", int32(i)}, {"_id", id}})
				hit = 1
			}
			n += hit
		}
	})
	out := bDoc{{"n", int32(n)}, {"nModified", int32(mod)}}
	if ups != nil {
		out = append(out, bElem{"upserted", ups})
	}
	return mongoOK(out...)
}

// mongoApply ersetzt ein Dokument oder setzt einzelne Felder der obersten Ebene.
func mongoApply(raw mongoRaw, set, repl bDoc) mongoRaw {
	r := bsonReader{}
	d, _, err := r.parse(raw)
	if err != nil {
		return raw
	}
	if repl != nil {
		return bsonEnc(nil, append(bDoc{{"_id", d.get("_id")}}, repl...))
	}
	for i, e := range set {
		if i >= 50 {
			break
		}
		done := false
		for j := range d {
			if d[j].k == e.k {
				d[j].v, done = e.v, true
			}
		}
		if !done {
			d = append(d, e)
		}
	}
	return bsonEnc(nil, d)
}

func (c *mongoConn) delete(cmd bDoc, db, coll string) bDoc {
	n := 0
	mongoView(c.s.SrcIP, true, func(st *mongoState) {
		for i, x := range cmd.arr("deletes") {
			d, _ := x.(bDoc)
			cl := st.coll(db, coll)
			if cl == nil || i >= 20 {
				break
			}
			next, hit := make([]mongoRaw, 0, len(cl.docs)), 0
			for _, r := range cl.docs {
				if (d.num("limit") == 0 || hit == 0) && mongoMatch(r, d.doc("q")) {
					hit++
				} else {
					next = append(next, r)
				}
			}
			cl.docs = next
			n += hit
		}
	})
	return mongoOK(bElem{"n", int32(n)})
}

// mongoBleedText beschreibt die Anfrage in Worten; an diesem Anfang erkennt der Hive die Lücke
// (hive/cverules.go, mongobleed), ebenso Erpressernotizen an "ransom note in" (mongodb-ransom).
func mongoBleedText(b *mongoBleed, body []byte) string {
	return fmt.Sprintf("OP_COMPRESSED (compressor %d), claimed uncompressedSize %d, actual %d: ", b.compressor, b.claimed, b.actual) +
		printable(body[:min(len(body), 512)], budgetText)
}

// ransomNote erkennt die Nachricht eines Erpressers: Text mit mindestens zwei von drei
// Merkmalen (Geld, Kontakt, Daten).
func ransomNote(d bDoc) bool {
	var b strings.Builder
	for i, e := range d {
		if t, ok := e.v.(string); ok && i < 40 {
			b.WriteString(strings.ToLower(clip(t, 4096)) + "\n")
		}
	}
	t := b.String()
	if len(t) < 40 {
		return false
	}
	has := func(words ...string) int {
		for _, w := range words {
			if strings.Contains(t, w) {
				return 1
			}
		}
		return 0
	}
	return has("btc", "bitcoin", "monero", "xmr", "usdt", "ransom", " pay ", "payment")+
		has("@", ".onion", "http://", "https://", "telegram", "contact")+
		has("your data", "your database", "backed up", "backup", "recover", "restore", "leak", "gdpr", "deleted") >= 2
}

// ---- Anmeldung ----

type mongoAuth struct {
	mech, user, db string
	first, server  string // client-first-bare und server-first
	nonce          string
}

const (
	mongoIter1   = 10000 // SCRAM-SHA-1, Vorgabe des Servers
	mongoIter256 = 15000
)

func mongoAuthFailed() bDoc {
	return mongoError(18, "AuthenticationFailed", "Authentication failed.")
}

func mongoPayload(v any) string {
	switch x := v.(type) {
	case bBin:
		return clip(string(x.b), 2048)
	case string:
		return clip(x, 2048)
	}
	return ""
}

func (c *mongoConn) sasl(cmd bDoc, start bool) bDoc {
	pay := mongoPayload(cmd.get("payload"))
	if start {
		c.auth = nil
		if c.auths++; c.auths > mongoMaxAuth {
			return mongoAuthFailed()
		}
		a := &mongoAuth{mech: cmd.str("mechanism"), db: cmd.str("db")}
		if a.db == "" {
			a.db = cmd.str("$db")
		}
		switch a.mech {
		case "PLAIN": // Klartext: \0Benutzer\0Passwort
			if f := strings.Split(pay, "\x00"); len(f) == 3 {
				c.s.Login(f[1], f[2], map[string]any{"success": false, "mech": "PLAIN", "database": pr(a.db, budgetShort)})
			}
			return mongoAuthFailed()
		case "SCRAM-SHA-1", "SCRAM-SHA-256":
		default:
			return mongoError(334, "MechanismUnavailable", "Received authentication for mechanism "+clip(a.mech, 64)+" which is not enabled")
		}
		_, bare, ok := strings.Cut(pay, ",,")
		if !ok {
			return mongoAuthFailed()
		}
		a.first = bare
		a.user = strings.NewReplacer("=2C", ",", "=3D", "=").Replace(scramAttr(bare, "n"))
		a.nonce = scramAttr(bare, "r") + base64.StdEncoding.EncodeToString([]byte(randHex(12)))
		salt, iter := mongoSalt(a)
		a.server = "r=" + a.nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.Itoa(iter)
		c.auth = a
		return mongoOK(bElem{"conversationId", int32(1)}, bElem{"done", false}, bElem{"payload", bBin{0, []byte(a.server)}})
	}
	a := c.auth
	c.auth = nil
	if a == nil {
		return mongoError(17, "ProtocolError", "No SASL session state found")
	}
	info := map[string]any{"success": false, "mech": a.mech, "database": pr(a.db, budgetShort), "password_hashed": true,
		"challenge": pr(a.first+","+a.server, 512), "response": pr(pay, 512)}
	pass := ""
	if a.baitProof(pay) {
		pass = bait().Pass // Login meldet damit "Köder benutzt"
	}
	c.s.Login(a.user, pass, info)
	return mongoAuthFailed()
}

func scramAttr(msg, k string) string {
	for _, f := range strings.Split(msg, ",") {
		if strings.HasPrefix(f, k+"=") {
			return f[len(k)+1:]
		}
	}
	return ""
}

// mongoSalt: je Benutzer und Installation gleich, wie bei einem echten Konto.
func mongoSalt(a *mongoAuth) ([]byte, int) {
	h := sha256.Sum256([]byte("scram" + a.mech + "\x00" + a.user + "\x00" + bait().APIKey))
	if a.mech == "SCRAM-SHA-1" {
		return h[:16], mongoIter1
	}
	return h[:28], mongoIter256
}

// baitProof prüft den Beweis des Clients gegen das Köder-Passwort.
func (a *mongoAuth) baitProof(final string) bool {
	noProof, p64, ok := strings.Cut(final, ",p=")
	proof, err := base64.StdEncoding.DecodeString(p64)
	if !ok || err != nil || scramAttr(noProof, "r") != a.nonce {
		return false
	}
	b := bait()
	if a.user != b.User { // spart die Rechenzeit bei allen anderen Namen
		return false
	}
	salt, iter := mongoSalt(a)
	var newHash func() hash.Hash = sha256.New
	pw := b.Pass
	if a.mech == "SCRAM-SHA-1" {
		newHash = sha1.New
		h := md5.Sum([]byte(a.user + ":mongo:" + pw))
		pw = hex.EncodeToString(h[:])
	}
	size := newHash().Size()
	salted, err := pbkdf2.Key(newHash, pw, salt, iter, size)
	if err != nil || len(proof) != size {
		return false
	}
	mac := func(key []byte, msg string) []byte {
		m := hmac.New(newHash, key)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	h := newHash()
	h.Write(clientKey)
	sig := mac(h.Sum(nil), a.first+","+a.server+","+noProof)
	for i := range sig {
		sig[i] ^= clientKey[i]
	}
	return subtle.ConstantTimeCompare(sig, proof) == 1
}
