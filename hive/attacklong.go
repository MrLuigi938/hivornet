package main

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Angriffe über mehr als sieben Tage.
//
// Früher las jede Anfrage alle Ereignisse des Zeitraums selbst. Auf einem Pi mit einer Million
// Ereignissen dauerte das über eine Minute; die Seite Angriffe gab nach 30 Sekunden mit einem Fehler
// auf, und der nächste Versuch begann von vorn (Live-Check vor 1.0.0).
//
// Jetzt läuft der Aufbau im Hintergrund zu Ende. Behalten werden nur die Angriffe, die älter sind als
// der Schnappschuss: An ihnen ändert sich nichts mehr. Die neuesten sieben Tage kommen aus dem
// Schnappschuss (attacksnap.go) und sind damit aktuell.

const (
	longFresh = time.Hour        // danach neu lesen: Der Schnappschuss ist weitergewandert
	longIdle  = 10 * time.Minute // so lange nach dem letzten Zugriff freigeben
)

type attackLong struct {
	mu        sync.Mutex
	list      []*Attack
	from, at  time.Time
	truncated bool
	gen       int64 // analysisGen beim Aufbau
	run       *snapRun
	free      *time.Timer
}

func (l *attackLong) clear() {
	l.mu.Lock()
	l.list, l.at = nil, time.Time{}
	l.mu.Unlock()
}

// usable: Der Bestand reicht bis since zurück und ist frisch. Aufrufer hält l.mu.
func (l *attackLong) usable(since time.Time) bool {
	return !l.at.IsZero() && time.Since(l.at) < longFresh && !l.from.After(since) && l.gen == analysisGen.Load()
}

func (h *Hive) attacksLong(ctx context.Context, since time.Time) ([]*Attack, bool, error) {
	l := &h.snap.long
	var old []*Attack
	var truncated bool
	for ok := false; !ok; {
		l.mu.Lock()
		if ok = l.usable(since); ok {
			old, truncated = l.list, l.truncated
			if l.free != nil {
				l.free.Stop()
			}
			l.free = time.AfterFunc(longIdle, l.clear)
			l.mu.Unlock()
			break
		}
		run := l.run
		if run == nil {
			run = &snapRun{done: make(chan struct{})}
			l.run = run
			l.list, l.at = nil, time.Time{} // nie zwei Fassungen zugleich im Speicher
			go h.buildLong(run, since)
		}
		l.mu.Unlock()
		select {
		case <-run.done:
			if run.err != nil {
				return nil, false, run.err
			}
		case <-ctx.Done():
			return nil, false, errBusy
		}
	}
	recent, _, err := h.attacksSince(ctx, time.Now().Add(-snapWindow))
	if err != nil {
		return nil, false, err
	}
	return mergeLong(old, recent, since.UnixMilli()), truncated, nil
}

func (h *Hive) buildLong(run *snapRun, since time.Time) {
	l := &h.snap.long
	now, gen := time.Now(), analysisGen.Load()
	ctx, cancel := context.WithTimeout(context.Background(), snapBuild)
	defer cancel()
	list, truncated, err := h.loadAttacks(ctx, since, nil)
	var keep []*Attack
	cut := now.Add(-snapWindow + 2*longFresh).UnixMilli() // Vorrat, solange der Schnappschuss weiterwandert
	for _, a := range list {
		if a.First < cut {
			keep = append(keep, a)
		}
	}
	l.mu.Lock()
	run.err, l.run = err, nil
	if err == nil {
		l.list, l.from, l.at, l.truncated, l.gen = keep, since, time.Now(), truncated, gen
	}
	l.mu.Unlock()
	close(run.done)
}

// mergeLong setzt ältere Angriffe und Schnappschuss zusammen. Doppelte (gleiche IP, überlappende Zeit):
// Es gilt die Fassung mit dem früheren Beginn, denn der Schnappschuss schneidet Angriffe an seinem Rand ab.
// Beginnen beide gleich, gilt der Schnappschuss, er ist aktueller.
func mergeLong(old, recent []*Attack, cut int64) []*Attack {
	byIP := map[string][]*Attack{}
	for _, a := range recent {
		byIP[a.IP] = append(byIP[a.IP], a)
	}
	drop := map[*Attack]bool{}
	out := make([]*Attack, 0, len(old)+len(recent))
	for _, a := range old {
		keep := a.Last >= cut
		for _, b := range byIP[a.IP] {
			if a.First <= b.Last && b.First <= a.Last {
				if a.First < b.First {
					drop[b] = true
				} else {
					keep = false
				}
			}
		}
		if keep {
			out = append(out, a)
		}
	}
	for _, b := range recent {
		if !drop[b] {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}
