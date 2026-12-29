package main

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// redisDB: der Datenbestand, den eine Redis-Sitzung sieht. Prüfprogramme schreiben einen
// Schlüssel und lesen ihn wieder; antwortete GET dann mit „nichts“ oder nannte DBSIZE
// Schlüssel, die KEYS nicht kennt, war der Honeypot erkannt. Gilt nur für die Sitzung.
type redisDB struct {
	set   map[string]string
	size  int
	empty bool            // nach FLUSHALL: auch der Grundbestand ist weg
	gone  map[string]bool // gelöschte Schlüssel des Grundbestands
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

func (d *redisDB) flush() { d.set, d.size, d.gone, d.empty = nil, 0, nil, true }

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
	switch cmd {
	case "SET":
		if e, bad := need(3); bad {
			return e, true
		}
		d.put(args[1], args[2])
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
	case "EXPIRE", "TYPE", "TTL":
		if e, bad := need(2); bad {
			return e, true
		}
		_, ok := d.get(args[1])
		switch {
		case cmd == "TYPE" && ok:
			return "+string\r\n", true
		case cmd == "TYPE":
			return "+none\r\n", true
		case cmd == "TTL" && ok:
			return ":-1\r\n", true
		case cmd == "TTL":
			return ":-2\r\n", true
		case ok:
			return ":1\r\n", true
		}
		return ":0\r\n", true
	case "KEYS":
		if e, bad := need(2); bad {
			return e, true
		}
		return redisArray(d.keys(clip(args[1], 128))), true
	case "SCAN":
		return "*2\r\n$1\r\n0\r\n" + redisArray(d.keys("*")), true
	case "DBSIZE":
		return fmt.Sprintf(":%d\r\n", len(d.keys("*"))), true
	case "FLUSHALL", "FLUSHDB":
		d.flush()
		return "+OK\r\n", true
	}
	return "", false
}
