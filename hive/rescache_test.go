package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestResCache(t *testing.T) {
	var c resCache
	var n atomic.Int32
	gate := make(chan struct{})
	slow := func(context.Context) (any, error) { <-gate; return int(n.Add(1)), nil }
	// Wer aufgibt, bricht die Berechnung nicht ab, und gleiche Anfragen teilen sie sich.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.get(ctx, "a", time.Minute, slow); !errors.Is(err, errSlow) {
		t.Fatalf("err %v", err)
	}
	close(gate)
	if v, err := c.get(context.Background(), "a", time.Minute, slow); err != nil || v != 1 {
		t.Fatalf("%v %v", v, err)
	}
	// Abgelaufen: altes Ergebnis sofort, das neue entsteht im Hintergrund.
	if v, _ := c.get(context.Background(), "a", 0, slow); v != 1 {
		t.Fatalf("alt: %v", v)
	}
	for i := 0; n.Load() < 2 && i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if n.Load() != 2 {
		t.Fatal("nicht erneuert")
	}
	// Ein Fehler wird gemeldet und nicht gespeichert.
	bad := errors.New("kaputt")
	if _, err := c.get(context.Background(), "b", time.Minute, func(context.Context) (any, error) { return nil, bad }); !errors.Is(err, bad) {
		t.Fatalf("err %v", err)
	}
	if v, err := c.get(context.Background(), "b", time.Minute, slow); err != nil || v == nil {
		t.Fatalf("%v %v", v, err)
	}
	for i := range 40 {
		c.get(context.Background(), string(rune('A'+i)), time.Minute, slow)
	}
	if len(c.m) > resMaxKeys {
		t.Errorf("%d Einträge", len(c.m))
	}
}
