package main

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func mongoFrame(op uint32, body []byte) []byte {
	b := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(b, uint32(16+len(body)))
	binary.LittleEndian.PutUint32(b[4:], 77)
	binary.LittleEndian.PutUint32(b[12:], op)
	return append(b, body...)
}

func mongoMsgBody(d bDoc) []byte { return bsonEnc([]byte{0, 0, 0, 0, 0}, d) }

func mongoRecv(t *testing.T, c net.Conn) bDoc {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [16]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	b := make([]byte, le.Uint32(h[:])-16)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	if le.Uint32(h[8:]) != 77 {
		t.Fatalf("responseTo %d", le.Uint32(h[8:]))
	}
	skip := 5
	if le.Uint32(h[12:]) == opReply {
		skip = 20
	}
	r := bsonReader{}
	d, rest, err := r.parse(b[skip:])
	if err != nil || len(rest) != 0 && skip == 5 {
		t.Fatalf("Antwort: %v, Rest %d", err, len(rest))
	}
	return d
}

func mongoAsk(t *testing.T, c net.Conn, d bDoc) bDoc {
	t.Helper()
	go c.Write(mongoFrame(opMsg, mongoMsgBody(d)))
	return mongoRecv(t, c)
}

func mongoReset(t *testing.T) *Manager {
	mongoStore.Lock()
	clear(mongoStore.m)
	mongoStore.Unlock()
	return testManager()
}

func mongoNames(d bDoc) string {
	var out []string
	for _, x := range d.arr("databases") {
		out = append(out, x.(bDoc).str("name"))
	}
	return strings.Join(out, ",")
}

func TestMongoRansom(t *testing.T) {
	m := mongoReset(t)
	c, done := run(t, m, "mongodb", "emulate")
	// erster Gruß der Treiber als OP_QUERY
	q := append([]byte{0, 0, 0, 0}, "admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"...)
	go c.Write(mongoFrame(opQuery, bsonEnc(q, bDoc{{"isMaster", int32(1)}, {"client", bDoc{{"driver", bDoc{{"name", "PyMongo"}, {"version", "4.6.1"}}}, {"application", bDoc{{"name", "x"}}}}},
		{"compression", bArr{"snappy", "zlib"}}})))
	if d := mongoRecv(t, c); d.get("ismaster") != true || d.num("maxWireVersion") != 9 || len(d.arr("compression")) != 1 {
		t.Errorf("isMaster: %v", d)
	}
	db := bait().DBName + "_prod"
	if n := mongoNames(mongoAsk(t, c, bDoc{{"listDatabases", int32(1)}, {"$db", "admin"}})); n != "admin,config,customers,local,"+db {
		t.Fatalf("Datenbanken: %s", n)
	}
	users := mongoAsk(t, c, bDoc{{"find", "users"}, {"filter", bDoc{}}, {"$db", "customers"}}).doc("cursor").arr("firstBatch")
	if len(users) != 36 || !strings.Contains(users[0].(bDoc).str("email"), "@example.com") {
		t.Fatalf("users: %d", len(users))
	}
	if d := mongoAsk(t, c, bDoc{{"aggregate", "users"}, {"pipeline", bArr{bDoc{{"$match", bDoc{{"role", "admin"}}}}, bDoc{{"$group", bDoc{}}}}}, {"cursor", bDoc{}}, {"$db", "customers"}}); d.doc("cursor").arr("firstBatch")[0].(bDoc).num("n") != 1 {
		t.Errorf("countDocuments: %v", d)
	}
	mongoAsk(t, c, bDoc{{"dropDatabase", int32(1)}, {"$db", "customers"}})
	note := "All your data is backed up. You must pay 0.0051 BTC to bc1qexample and contact recover@example.com"
	// Einfügen als Abschnitt der Art 1, mit Prüfsumme
	sec := append([]byte("documents\x00"), bsonEnc(nil, bDoc{{"content", note}})...)
	body := bsonEnc([]byte{1, 0, 0, 0, 0}, bDoc{{"insert", "README"}, {"$db", "READ_ME_TO_RECOVER_YOUR_DATA"}})
	body = append(binary.LittleEndian.AppendUint32(append(body, 1), uint32(len(sec)+4)), sec...)
	f := mongoFrame(opMsg, append(body, 0, 0, 0, 0))
	binary.LittleEndian.PutUint32(f[len(f)-4:], crc32.Checksum(f[:len(f)-4], crc32.MakeTable(crc32.Castagnoli)))
	go c.Write(f)
	if d := mongoRecv(t, c); d.num("n") != 1 {
		t.Errorf("insert: %v", d)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	if p := findEv(evs, "payload"); len(p) != 1 || p[0].Data["ransom_note"] != true || !strings.Contains(dataStr(p[0], "text"), note) {
		t.Errorf("Notiz: %v", p)
	}
	if v := findEv(evs, "client_version"); len(v) != 1 || dataStr(v[0], "version") != "PyMongo 4.6.1" {
		t.Errorf("Client: %v", v)
	}
	if in := inputs(evs); len(in) != 5 || in[3] != `{"dropDatabase": 1, "$db": "customers"}` {
		t.Errorf("Befehle: %q", in)
	}

	// neue Verbindung desselben Absenders sieht das Ergebnis, ein anderer nicht
	c, _ = run(t, m, "mongodb", "emulate")
	if n := mongoNames(mongoAsk(t, c, bDoc{{"listDatabases", int32(1)}, {"$db", "admin"}})); n != "admin,config,local,"+db+",READ_ME_TO_RECOVER_YOUR_DATA" {
		t.Errorf("danach: %s", n)
	}
	if d := mongoAsk(t, c, bDoc{{"find", "README"}, {"$db", "READ_ME_TO_RECOVER_YOUR_DATA"}}).doc("cursor").arr("firstBatch"); len(d) != 1 || d[0].(bDoc).str("content") != note || d[0].(bDoc).get("_id") == nil {
		t.Errorf("Notiz lesen: %v", d)
	}
	mongoView("198.51.100.9", false, func(st *mongoState) {
		if st.db("customers") == nil || st.db("READ_ME_TO_RECOVER_YOUR_DATA") != nil {
			t.Error("Zustand gilt für fremde Absender")
		}
	})
}

func TestMongoWrites(t *testing.T) {
	m := mongoReset(t)
	c, _ := run(t, m, "mongodb", "emulate")
	ask := func(d bDoc) bDoc { t.Helper(); return mongoAsk(t, c, append(d, bElem{"$db", "customers"})) }
	if d := ask(bDoc{{"update", "users"}, {"updates", bArr{bDoc{{"q", bDoc{{"role", "admin"}}}, {"u", bDoc{{"$set", bDoc{{"password", "x"}}}}}}}}}); d.num("nModified") != 1 {
		t.Errorf("update: %v", d)
	}
	if d := ask(bDoc{{"find", "users"}, {"filter", bDoc{{"password", "x"}}}}); len(d.doc("cursor").arr("firstBatch")) != 1 {
		t.Errorf("nach update: %v", d)
	}
	if d := ask(bDoc{{"delete", "users"}, {"deletes", bArr{bDoc{{"q", bDoc{}}, {"limit", int32(0)}}}}}); d.num("n") != 36 {
		t.Errorf("delete: %v", d)
	}
	if d := ask(bDoc{{"count", "users"}}); d.num("n") != 0 {
		t.Errorf("count: %v", d)
	}
	if d := ask(bDoc{{"drop", "gibtsnicht"}}); d.num("code") != 26 {
		t.Errorf("drop: %v", d)
	}
	if d := ask(bDoc{{"gibtsnicht", int32(1)}}); d.num("code") != 59 {
		t.Errorf("unbekannt: %v", d)
	}
	for _, name := range []string{"buildInfo", "hostInfo", "serverStatus", "getCmdLineOpts", "whatsmyuri", "connectionStatus", "listCollections", "ping"} {
		if d := ask(bDoc{{name, int32(1)}}); d.num("ok") != 1 {
			t.Errorf("%s: %v", name, d)
		}
	}
	// Grenzen des Speichers je Absender
	big := bDoc{{"t", strings.Repeat("x", 3000)}}
	for i := 0; i < 20; i++ {
		ask(bDoc{{"insert", "c" + itoa(i)}, {"documents", bArr{big, big}}})
	}
	mongoStore.Lock()
	defer mongoStore.Unlock()
	for _, st := range mongoStore.m {
		if st.bytes > mongoStoreBytes || st.docs > mongoStoreDocs {
			t.Errorf("Speicher: %d Bytes, %d Dokumente", st.bytes, st.docs)
		}
	}
}

func TestMongoStoreLimit(t *testing.T) {
	mongoReset(t)
	for i := 0; i < mongoStoreIPs+20; i++ {
		mongoView("10.0."+itoa(i/250)+"."+itoa(i%250), true, func(st *mongoState) { st.dropDB("customers") })
	}
	mongoStore.Lock()
	defer mongoStore.Unlock()
	if len(mongoStore.m) != mongoStoreIPs {
		t.Errorf("%d Absender gespeichert", len(mongoStore.m))
	}
}

func mongoZip(plain []byte, claimed int) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(plain)
	w.Close()
	b := binary.LittleEndian.AppendUint32(nil, opMsg)
	b = binary.LittleEndian.AppendUint32(b, uint32(claimed))
	return append(append(b, 2), z.Bytes()...)
}

func TestMongoBleed(t *testing.T) {
	m := mongoReset(t)
	c, done := run(t, m, "mongodb", "emulate")
	plain := mongoMsgBody(bDoc{{"buildInfo", int32(1)}, {"$db", "admin"}})
	go c.Write(mongoFrame(opCompressed, mongoZip(plain, len(plain))))
	if d := mongoRecv(t, c); d.str("version") != mongoVersion {
		t.Errorf("komprimiert: %v", d)
	}
	go c.Write(mongoFrame(opCompressed, mongoZip(plain, len(plain)+2000)))
	if d := mongoRecv(t, c); d.num("code") != 22 || strings.Contains(d.str("errmsg"), "field name") {
		t.Errorf("Antwort: %v", d)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	p := findEv(events(m), "payload")
	if len(p) != 1 || dataStr(p[0], "cve") != "CVE-2025-14847" || p[0].Data["claimed_size"] != float64(len(plain)+2000) || p[0].Data["actual_size"] != float64(len(plain)) {
		t.Errorf("Meldung: %v", p)
	}
}

func TestMongoSCRAM(t *testing.T) {
	m := mongoReset(t)
	b := bait()
	for _, pass := range []string{b.Pass, "falsch"} {
		c, done := run(t, m, "mongodb", "emulate")
		first := "n=" + b.User + ",r=abc"
		r := mongoAsk(t, c, bDoc{{"saslStart", int32(1)}, {"mechanism", "SCRAM-SHA-256"}, {"payload", bBin{0, []byte("n,," + first)}}, {"$db", "admin"}})
		server := mongoPayload(r.get("payload"))
		salt, _ := base64.StdEncoding.DecodeString(scramAttr(server, "s"))
		key, _ := pbkdf2.Key(sha256.New, pass, salt, mongoIter256, 32)
		mac := func(k []byte, s string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(s)); return h.Sum(nil) }
		ck := mac(key, "Client Key")
		sk := sha256.Sum256(ck)
		final := "c=biws,r=" + scramAttr(server, "r")
		proof := mac(sk[:], first+","+server+","+final)
		for i := range proof {
			proof[i] ^= ck[i]
		}
		if d := mongoAsk(t, c, bDoc{{"saslContinue", int32(1)}, {"payload", bBin{0, []byte(final + ",p=" + base64.StdEncoding.EncodeToString(proof))}}, {"$db", "admin"}}); d.num("code") != 18 {
			t.Errorf("Anmeldung: %v", d)
		}
		c.Close()
		waitDone(t, done, 5*time.Second)
		l := findEv(events(m), "login")
		if len(l) != 1 || l[0].Username != b.User || (l[0].Data["bait"] == true) != (pass == b.Pass) {
			t.Errorf("Login mit %q: %v", pass, l)
		}
	}
}

func TestMongoForeign(t *testing.T) {
	m := mongoReset(t)
	c, done := run(t, m, "mongodb", "emulate")
	go c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(c); !strings.HasSuffix(string(b), mongoHTTP) || !strings.Contains(string(b), "Content-Length: 85\r\n") {
		t.Errorf("HTTP: %q", b)
	}
	waitDone(t, done, 5*time.Second)
	// unvollständige und unsinnige Nachrichten beenden die Verbindung ohne Absturz
	for _, raw := range [][]byte{mongoFrame(opMsg, []byte{0, 0, 0, 0, 9}), mongoFrame(9999, nil), mongoFrame(opMsg, mongoMsgBody(bDoc{}))} {
		c, done = run(t, m, "mongodb", "emulate")
		go c.Write(raw)
		go io.Copy(io.Discard, c)
		waitDone(t, done, 5*time.Second)
	}
}

func TestRansomNote(t *testing.T) {
	for text, want := range map[string]bool{
		"All your data is backed up. Pay 0.01 BTC to restore it.":                     true,
		"Your database was leaked. Write to help@example.com within 48 hours please.": true,
		"Bestellung 4711 wurde an kunde@example.com verschickt, vielen Dank":          false,
		"kurz btc @": false,
	} {
		if ransomNote(bDoc{{"content", text}}) != want {
			t.Errorf("%q: erwartet %v", text, want)
		}
	}
}

func FuzzMongo(f *testing.F) {
	plain := mongoMsgBody(bDoc{{"find", "users"}, {"filter", bDoc{{"a", bArr{int32(1), 2.5, nil, bOID{}, bDate(1), bBin{0, []byte("x")}}}}}, {"$db", "customers"}})
	f.Add(uint32(opMsg), plain)
	f.Add(uint32(opMsg), mongoMsgBody(bDoc{{"insert", "x"}, {"documents", bArr{bDoc{{"a", "b"}}}}, {"$db", "y"}}))
	f.Add(uint32(opMsg), mongoMsgBody(bDoc{{"update", "users"}, {"updates", bArr{bDoc{{"q", bDoc{}}, {"u", bDoc{{"$set", bDoc{{"a", 1.0}}}}}, {"upsert", true}}}}, {"$db", "customers"}}))
	f.Add(uint32(opMsg), mongoMsgBody(bDoc{{"saslStart", int32(1)}, {"mechanism", "SCRAM-SHA-1"}, {"payload", bBin{0, []byte("n,,n=a,r=b")}}}))
	f.Add(uint32(opCompressed), mongoZip(plain, len(plain)))
	f.Add(uint32(opQuery), bsonEnc(append([]byte{0, 0, 0, 0}, "admin.$cmd\x00\x00\x00\x00\x00\x01\x00\x00\x00"...), bDoc{{"isMaster", int32(1)}}))
	f.Add(uint32(opInsert), bsonEnc([]byte("\x00\x00\x00\x00a.b\x00"), bDoc{{"a", bRaw{0x0B, []byte("x\x00i\x00")}}}))
	old := mongoSleep
	mongoSleep = func(time.Duration) {}
	f.Cleanup(func() { mongoSleep = old })
	m := testManager()
	f.Fuzz(func(t *testing.T, op uint32, b []byte) {
		if len(b) > mongoMaxMsg {
			return
		}
		msg, bleed, err := mongoParse(op, b)
		if err != nil || bleed != nil || msg.op == opGetMore {
			return
		}
		c := &mongoConn{s: &Session{m: m, SrcIP: "192.0.2.8", Service: "mongodb"}}
		out := mongoReply(msg, c.run(msg.cmd))
		if int(binary.LittleEndian.Uint32(out)) != len(out) || len(out) > 1<<20 {
			t.Fatalf("Länge der Antwort: %d", len(out))
		}
		if msg.op == opMsg {
			r := bsonReader{elems: -1 << 20}
			if _, rest, err := r.parse(out[21:]); err != nil || len(rest) != 0 {
				t.Fatalf("Antwort ist kein BSON: %v", err)
			}
		}
		// Schreiben und Lesen ergeben dasselbe
		enc := bsonEnc(nil, msg.cmd)
		r := bsonReader{elems: -10}
		if d, _, err := r.parse(enc); err != nil || !bytes.Equal(bsonEnc(nil, d), enc) {
			t.Fatalf("Rundlauf: %v", err)
		}
		events(m)
	})
}

func TestMongoEventSize(t *testing.T) {
	bad := strings.Repeat(`\"`+"\x01<", 5000)
	m := mongoReset(t)
	c, done := runProtoDirect(t, m, "mongodb", "emulate", 27017, handleMongo)
	mongoAsk(t, c, bDoc{{"insert", bad[:200]}, {"documents", bArr{bDoc{{"content", "pay bitcoin contact@example.com recover " + bad}}}}, {"$db", bad[:200]}})
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	if len(findEv(evs, "payload")) != 1 {
		t.Errorf("Notiz fehlt: %d Ereignisse", len(evs))
	}
	eventSizes(t, evs)
}
