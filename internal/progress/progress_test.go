package progress

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTest(width int) (*Line, *bytes.Buffer, *fakeClock) {
	var b bytes.Buffer
	c := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	return New(&b, 5, c.now, func() int { return width }), &b, c
}

// last is what the terminal shows on the line now: the text after the last line reset.
func last(b *bytes.Buffer) string {
	s := b.String()
	return s[strings.LastIndex(s, "\x1b[K")+3:]
}

func TestStepDetailAndElapsed(t *testing.T) {
	l, b, c := newTest(200)
	l.Step(1, "Inventory")
	if got := last(b); got != "⠋ 1/5 Inventory · 0s" {
		t.Fatalf("line = %q", got)
	}
	c.t = c.t.Add(75 * time.Second)
	l.Detail("vulnerability database")
	if got := last(b); got != "⠋ 1/5 Inventory · vulnerability database · 1m15s" {
		t.Fatalf("line = %q", got)
	}
}

func TestEndLeavesALine(t *testing.T) {
	l, b, c := newTest(200)
	l.Step(4, "AI review")
	c.t = c.t.Add(2 * time.Second)
	l.End("skipped")
	if got := b.String(); !strings.HasSuffix(got, "\r\x1b[K– 4/5 AI review  2s  skipped\n") {
		t.Fatalf("output = %q", got)
	}
	n := b.Len()
	l.Detail("nothing")
	if b.Len() != n {
		t.Fatal("a line was drawn after the step ended")
	}
}

func TestCountEstimatesFromTheFirstCount(t *testing.T) {
	l, b, c := newTest(200)
	l.Step(2, "Audit")
	l.Count(80, 100, "origins") // the package batch: the rate starts here
	if got := last(b); got != "⠋ 2/5 Audit  [████████████████░░░░] 80/100 origins · 0s" {
		t.Fatalf("line = %q", got)
	}
	c.t = c.t.Add(10 * time.Second)
	l.Count(85, 100, "origins")
	if got := last(b); got != "⠋ 2/5 Audit  [█████████████████░░░] 85/100 origins · about 30s left · 10s" {
		t.Fatalf("line = %q", got)
	}
	l.Detail("upgrades")
	l.Count(1, 4, "x")
	c.t = c.t.Add(time.Second)
	l.Count(2, 4, "x")
	if strings.Contains(last(b), "left") {
		t.Fatalf("an estimate after 1s: %q", last(b))
	}
}

func TestWritePutsTextAboveTheLine(t *testing.T) {
	l, b, _ := newTest(200)
	l.Step(1, "Facts")
	b.Reset()
	l.Write([]byte("warning\n"))
	if got := b.String(); got != "\r\x1b[Kwarning\n\r\x1b[K⠋ 1/5 Facts · 0s" {
		t.Fatalf("output = %q", got)
	}
}

func TestFitsTheTerminal(t *testing.T) {
	l, b, _ := newTest(12)
	l.Step(1, "Inventory")
	if got := last(b); got != "⠋ 1/5 Inven" {
		t.Fatalf("line = %q", got)
	}
}

func TestStopClearsTheLine(t *testing.T) {
	l, b, _ := newTest(200)
	l.Step(3, "Facts")
	l.Stop()
	l.Stop()
	if !strings.HasSuffix(b.String(), "\r\x1b[K") {
		t.Fatalf("output = %q", b.String())
	}
}

func TestNilLineAndContext(t *testing.T) {
	var l *Line
	l.Step(1, "x")
	l.Detail("y")
	l.Count(1, 2, "z")
	l.End("ok")
	l.Stop()
	if From(context.Background()) != nil {
		t.Fatal("From of a bare context is not nil")
	}
	m, _, _ := newTest(80)
	if From(With(context.Background(), m)) != m {
		t.Fatal("From does not return the line With carried")
	}
}

func TestClock(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "0s", 59 * time.Second: "59s", 61 * time.Second: "1m01s", 3725 * time.Second: "1h02m"} {
		if got := clock(d); got != want {
			t.Errorf("clock(%v) = %q, want %q", d, got, want)
		}
	}
}
