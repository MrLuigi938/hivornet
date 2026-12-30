package main

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// redisDBs: der Datenbestand, den eine Redis-Sitzung sieht. Prüfprogramme schreiben einen
// Schlüssel und lesen ihn wieder; antwortete GET dann mit „nichts“ oder nannte DBSIZE
// Schlüssel, die KEYS nicht kennt, war der Honeypot erkannt. Gilt nur für die Sitzung.
type redisDBs struct {
	cur int
	m   map[int]*redisDB
}

const redisMaxDBs = 4 // je Sitzung mit eigenem Speicher; darüber fällt eine andere weg

func (d *redisDBs) db() *redisDB {
	if d.m == nil {
		d.m = map[int]*redisDB{}
	}
	if d.m[d.cur] == nil {
		for n := range d.m {
			if n != 0 && len(d.m) >= redisMaxDBs {
				delete(d.m, n)
			}
		}
		d.m[d.cur] = &redisDB{empty: d.cur != 0}
	}
	return d.m[d.cur]
}

func (d *redisDBs) reply(cmd string, args []string) (string, bool) {
	switch cmd {
	case "SELECT":
		if len(args) != 2 {
			return "-ERR wrong number of arguments for 'select' command\r\n", true
		}
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return "-ERR value is not an integer or out of range\r\n", true
		}
		if n < 0 || n > 15 {
			return "-ERR DB index is out of range\r\n", true
		}
		d.cur = n
		return "+OK\r\n", true
	case "FLUSHALL":
		d.m = map[int]*redisDB{0: {empty: true}}
		return "+OK\r\n", true
	}
	return d.db().reply(cmd, args)
}

// keyspace: Abschnitt „Keyspace“ von INFO; leere Datenbanken fehlen dort wie bei Redis.
func (d *redisDBs) keyspace() string {
	if d.m[0] == nil && d.cur != 0 {
		cur := d.cur
		d.cur = 0
		d.db()
		d.cur = cur
	}
	d.db()
	var b strings.Builder
	for n := range 16 {
		x := d.m[n]
		if x == nil {
			continue
		}
		x.expire()
		if k := len(x.keys("*")); k > 0 {
			ttl := int64(0)
			for _, t := range x.exp {
				ttl += time.Until(t).Milliseconds() / int64(len(x.exp))
			}
			fmt.Fprintf(&b, "db%d:keys=%d,expires=%d,avg_ttl=%d\r\n", n, k, len(x.exp), ttl)
		}
	}
	return b.String()
}

// redisDB: eine der 16 Datenbanken; nur Nummer 0 hat einen Grundbestand.
type redisDB struct {
	set   map[string]string
	size  int
	empty bool                 // nach FLUSHALL: auch der Grundbestand ist weg
	gone  map[string]bool      // gelöschte Schlüssel des Grundbestands
	exp   map[string]time.Time // nur für vorhandene Schlüssel
}

const (
	redisMaxKeys  = 32
	redisMaxBytes = 32 << 10 // je Sitzung
)

// redisBase: Grundbestand (Sitzungen einer Webanwendung), je Programmstart gewürfelt.
var redisBase = func() map[string]string {
	m := map[string]string{}
	for range redisKeys {
		m["session:"+randHex(12)] = fmt.Sprintf(`{"uid":%d,"csrf":"%s"}`, 100+len(m)*7, randHex(8))
	}
	return m
}()

func (d *redisDB) expire() {
	for k, t := range d.exp {
		if !time.Now().Before(t) {
			d.del(k)
		}
	}
}

func (d *redisDB) setTTL(k string, ttl time.Duration) {
	if ttl <= 0 {
		d.del(k)
		return
	}
	if d.exp == nil {
		d.exp = map[string]time.Time{}
	}
	d.exp[k] = time.Now().Add(ttl)
}

func (d *redisDB) get(k string) (string, bool) {
	if v, ok := d.set[k]; ok {
		return v, true
	}
	if d.empty || d.gone[k] {
		return "", false
	}
	v, ok := redisBase[k]
	return v, ok
}

func (d *redisDB) put(k, v string) {
	if d.set == nil {
		d.set = map[string]string{}
	}
	old, had := d.set[k]
	if n := d.size - len(old) + len(v); (had || len(d.set) < redisMaxKeys) && n+len(k) <= redisMaxBytes {
		d.set[k] = v
		d.size = n
		if !had {
			d.size += len(k)
		}
	}
}

func (d *redisDB) del(k string) bool {
	if _, ok := d.get(k); !ok {
		return false
	}
	delete(d.exp, k)
	if v, ok := d.set[k]; ok {
		d.size -= len(k) + len(v)
		delete(d.set, k)
	}
	if _, ok := redisBase[k]; ok {
		if d.gone == nil {
			d.gone = map[string]bool{}
		}
		d.gone[k] = true
	}
	return true
}

func (d *redisDB) flush() { *d = redisDB{empty: true} }

func (d *redisDB) keys(pattern string) []string {
	var out []string
	add := func(k string) {
		if ok, err := path.Match(pattern, k); ok && err == nil || pattern == "*" {
			out = append(out, k)
		}
	}
	for k := range d.set {
		add(k)
	}
	if !d.empty {
		for k := range redisBase {
			if _, dup := d.set[k]; !dup && !d.gone[k] {
				add(k)
			}
		}
	}
	sort.Strings(out)
	return out
}

func redisArray(items []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(items))
	for _, k := range items {
		b.WriteString(bulk(k))
	}
	return b.String()
}

// reply beantwortet die Befehle rund um Schlüssel; ok = false für alle anderen.
func (d *redisDB) reply(cmd string, args []string) (string, bool) {
	need := func(n int) (string, bool) {
		return fmt.Sprintf("-ERR wrong number of arguments for '%s' command\r\n", strings.ToLower(cmd)), len(args) < n
	}
	n := 0
	d.expire()
	switch cmd {
	case "SET":
		if e, bad := need(3); bad {
			return e, true
		}
		d.put(args[1], args[2])
		delete(d.exp, args[1])
		if len(args) == 5 {
			unit := map[string]time.Duration{"EX": time.Second, "PX": time.Millisecond}[strings.ToUpper(args[3])]
			if v, err := strconv.ParseInt(args[4], 10, 32); err == nil && unit > 0 && v > 0 {
				if _, ok := d.get(args[1]); ok {
					d.setTTL(args[1], time.Duration(v)*unit)
				}
			}
		}
		return "+OK\r\n", true
	case "GET":
		if e, bad := need(2); bad {
			return e, true
		}
		if v, ok := d.get(args[1]); ok {
			return bulk(v), true
		}
		return "$-1\r\n", true
	case "DEL", "UNLINK", "EXISTS":
		if e, bad := need(2); bad {
			return e, true
		}
		for _, k := range args[1:] {
			if _, ok := d.get(k); ok {
				n++
				if cmd != "EXISTS" {
					d.del(k)
				}
			}
		}
		return fmt.Sprintf(":%d\r\n", n), true
	case "EXPIRE":
		if e, bad := need(3); bad {
			return e, true
		}
		v, err := strconv.ParseInt(args[2], 10, 32)
		if err != nil {
			return "-ERR value is not an integer or out of range\r\n", true
		}
		if _, ok := d.get(args[1]); !ok {
			return ":0\r\n", true
		}
		d.setTTL(args[1], time.Duration(v)*time.Second)
		return ":1\r\n", true
	case "TYPE", "TTL":
		if e, bad := need(2); bad {
			return e, true
		}
		_, ok := d.get(args[1])
		switch {
		case cmd == "TYPE" && ok:
			return "+string\r\n", true
		case cmd == "TYPE":
			return "+none\r\n", true
		case ok:
			if t, has := d.exp[args[1]]; has {
				return fmt.Sprintf(":%d\r\n", (time.Until(t)+time.Second/2)/time.Second), true
			}
			return ":-1\r\n", true
		}
		return ":-2\r\n", true
	case "KEYS":
		if e, bad := need(2); bad {
			return e, true
		}
		return redisArray(d.keys(clip(args[1], 128))), true
	case "SCAN":
		return "*2\r\n$1\r\n0\r\n" + redisArray(d.keys("*")), true
	case "DBSIZE":
		return fmt.Sprintf(":%d\r\n", len(d.keys("*"))), true
	case "FLUSHDB":
		d.flush()
		return "+OK\r\n", true
	}
	return "", false
}
