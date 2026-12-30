package main

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Zwischenspeicher für teure Auswertungen (Erkenntnisse, Erstmals gesehen, Verweildauer).
//
// Live-Check vor 1.0.0 auf einem Pi mit einer Million Ereignissen: Die Seite Erkenntnisse brauchte
// 25 bis 60 Sekunden, und wer sie vorher verließ, brach die Berechnung ab; der nächste Aufruf begann
// von vorn. Jetzt läuft eine Berechnung im Hintergrund zu Ende, gleiche Anfragen teilen sie sich,
// und ein abgelaufenes Ergebnis wird sofort gezeigt, während das neue entsteht.
type resCache struct {
	mu sync.Mutex
	m  map[string]*resEntry
}

type resEntry struct {
	val any
	at  time.Time     // null: noch nie fertig
	run chan struct{} // läuft gerade; wird geschlossen, wenn fertig
	err error         // Ergebnis des letzten Laufs
}

const (
	resMaxStale = time.Hour // älter wird nicht mehr gezeigt, sondern auf das neue gewartet
	resTimeout  = 5 * time.Minute
	resMaxKeys  = 12
)

var errSlow = errors.New("Berechnung dauerte zu lange")

// get liefert den Wert zu key. ctx begrenzt nur das Warten, nicht die Berechnung.
func (c *resCache) get(ctx context.Context, key string, ttl time.Duration, compute func(context.Context) (any, error)) (any, error) {
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*resEntry{}
	}
	e := c.m[key]
	if e == nil {
		if len(c.m) >= resMaxKeys {
			c.evict()
		}
		e = &resEntry{}
		c.m[key] = e
	}
	age := time.Since(e.at)
	if !e.at.IsZero() && age < ttl {
		defer c.mu.Unlock()
		return e.val, nil
	}
	if e.run == nil {
		run := make(chan struct{})
		e.run = run
		go func() {
			bg, cancel := context.WithTimeout(context.Background(), resTimeout)
			defer cancel()
			v, err := compute(bg)
			c.mu.Lock()
			if e.err = err; err == nil {
				e.val, e.at = v, time.Now()
			}
			e.run = nil
			c.mu.Unlock()
			close(run)
		}()
	}
	run := e.run
	if !e.at.IsZero() && age < resMaxStale {
		defer c.mu.Unlock()
		return e.val, nil
	}
	c.mu.Unlock()
	select {
	case <-run:
	case <-ctx.Done():
		return nil, errSlow
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.err != nil {
		return nil, e.err
	}
	return e.val, nil
}

// evict entfernt den ältesten Eintrag, an dem gerade niemand rechnet. Aufrufer hält c.mu.
func (c *resCache) evict() {
	old := ""
	for k, e := range c.m {
		if e.run == nil && (old == "" || e.at.Before(c.m[old].at)) {
			old = k
		}
	}
	if old != "" {
		delete(c.m, old)
	}
}

func (c *resCache) clear() {
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
}
