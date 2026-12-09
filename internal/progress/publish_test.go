package progress

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublishedRunIsShownAsItRan(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	c := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	run := New(nil, 5, c.now, nil)
	run.Publish(path, "r1", "schedule")
	run.Step(1, "Inventory")
	c.t = c.t.Add(3 * time.Second)
	run.End("ok")
	run.Write([]byte("tripcoil: a warning\n"))
	run.Step(2, "Audit")
	run.Count(2, 8, "origins")

	s, ok, err := Read(path)
	if !ok || err != nil || s.RunID != "r1" || s.Trigger != "schedule" || s.Finished {
		t.Fatalf("read %+v, %v, %v", s, ok, err)
	}
	var b bytes.Buffer
	Show(&b, s, c.now)
	want := "✓ 1/5 Inventory  3s\ntripcoil: a warning\n⠋ 2/5 Audit  [█████░░░░░░░░░░░░░░░] 2/8 origins · 3s\n"
	if b.String() != want {
		t.Fatalf("shown %q, want %q", b.String(), want)
	}

	var f bytes.Buffer
	l := New(&f, 0, c.now, func() int { return 200 })
	polls := 0
	busy := func() bool {
		if polls++; polls == 2 {
			run.End("partial")
			run.Finish()
		}
		return true
	}
	got := Follow(context.Background(), l, path, busy, time.Millisecond)
	if !got.Finished || got.RunID != "r1" {
		t.Fatalf("followed %+v", got)
	}
	if out := f.String(); !strings.HasPrefix(out, "\r\x1b[K✓ 1/5 Inventory  3s\ntripcoil: a warning\n") || !strings.HasSuffix(out, "\r\x1b[K! 2/5 Audit  0s  partial\n") {
		t.Fatalf("followed output %q", out)
	}
}

func TestFollowSkipsTheRunBefore(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	c := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	old := New(nil, 5, c.now, nil)
	old.Publish(path, "old", "manual")
	old.Step(1, "Inventory")
	old.End("ok")
	old.Finish()

	var b bytes.Buffer
	polls := 0
	busy := func() bool {
		polls++
		if polls == 3 {
			next := New(nil, 5, c.now, nil)
			next.Publish(path, "new", "schedule")
			next.Step(1, "Inventory")
		}
		return polls < 5
	}
	got := Follow(context.Background(), New(&b, 0, c.now, func() int { return 200 }), path, busy, time.Millisecond)
	if got.RunID != "new" || got.Finished || strings.Contains(b.String(), "✓") {
		t.Fatalf("followed %+v, output %q", got, b.String())
	}
	if !strings.HasSuffix(b.String(), "⠋ 1/5 Inventory · 0s") {
		t.Fatalf("output %q", b.String())
	}
}

func TestNoRunPublished(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	if _, ok, err := Read(path); ok || err != nil {
		t.Fatalf("read %v, %v", ok, err)
	}
	got := Follow(context.Background(), New(&bytes.Buffer{}, 0, time.Now, func() int { return 80 }), path, func() bool { return false }, time.Millisecond)
	if got.RunID != "" {
		t.Fatalf("followed %+v", got)
	}
}
