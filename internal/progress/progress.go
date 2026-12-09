// Package progress draws the one line on a terminal that shows how far a manual run is, and
// publishes it to a file so tripcoil status can show any run the same way.
package progress

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const barWidth = 20

// Line is the progress line. All its methods do nothing on a nil Line. A Line without a writer
// draws nothing and only publishes. Its Write puts text above the line, so other output does not tear it.
type Line struct {
	mu    sync.Mutex
	w     io.Writer
	now   func() time.Time
	width func() int
	stop  chan struct{}
	done  chan struct{}

	steps, step  int
	name, detail string
	start        time.Time
	stageStart   time.Time
	frame        int

	count, total int
	unit         string
	// base is the first count of the stage and when it came: the rate for the estimate starts there,
	// so a batch done at once at the start does not make it look fast.
	base   int
	baseAt time.Time

	// out is what the run printed above the line; file, runID, trigger and finished are published.
	out            strings.Builder
	file           string
	runID, trigger string
	finished       bool
}

// Terminal is the file as a terminal, nil when it is none.
func Terminal(w io.Writer) *os.File {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("TERM") == "dumb" {
		return nil
	}
	if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err != nil {
		return nil
	}
	return f
}

// Start draws the line on the terminal f and keeps it moving until Stop.
func Start(f *os.File, steps int) *Line {
	width := func() int {
		ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
		if err != nil || ws.Col == 0 {
			return 80
		}
		return int(ws.Col)
	}
	l := New(f, steps, time.Now, width)
	l.done = make(chan struct{})
	go l.tick(100 * time.Millisecond)
	return l
}

// New is a Line that draws only when its state changes.
func New(w io.Writer, steps int, now func() time.Time, width func() int) *Line {
	t := now()
	return &Line{w: w, now: now, width: width, steps: steps, start: t, stageStart: t, stop: make(chan struct{})}
}

func (l *Line) tick(every time.Duration) {
	defer close(l.done)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
			l.mu.Lock()
			l.frame++
			l.draw()
			l.mu.Unlock()
		}
	}
}

// Step starts step n of the run.
func (l *Line) Step(n int, name string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.step, l.name, l.stageStart = n, name, l.now()
	l.clearState()
	l.draw()
	l.save()
}

// End ends the current step with its stage status and leaves a line for it.
func (l *Line) End(status string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.name == "" {
		return
	}
	mark := map[string]string{"partial": "!", "failed": "✗", "skipped": "–"}[status]
	if mark == "" {
		mark = "✓"
	}
	text := fmt.Sprintf("%s %d/%d %s  %s", mark, l.step, l.steps, l.name, clock(l.now().Sub(l.stageStart)))
	if status == "skipped" || status == "partial" || status == "failed" {
		text += "  " + status
	}
	if l.w != nil {
		fmt.Fprintf(l.w, "\r\x1b[K%s\n", l.fit(text))
	}
	l.out.WriteString(text + "\n")
	l.name = ""
	l.clearState()
	l.save()
}

// Detail says what the step is doing now; it replaces a count.
func (l *Line) Detail(s string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearState()
	l.detail = s
	l.draw()
	l.save()
}

// Count shows a bar: done of total units.
func (l *Line) Count(done, total int, unit string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total == 0 {
		l.base, l.baseAt = done, l.now()
	}
	l.detail, l.count, l.total, l.unit = "", done, total, unit
	l.draw()
	l.save()
}

func (l *Line) clearState() {
	l.detail, l.count, l.total, l.unit, l.base, l.baseAt = "", 0, 0, "", 0, time.Time{}
}

// Write puts p above the line.
func (l *Line) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out.Write(p)
	l.save()
	if l.w == nil {
		return len(p), nil
	}
	fmt.Fprint(l.w, "\r\x1b[K")
	n, err := l.w.Write(p)
	l.draw()
	return n, err
}

// Stop removes the line; what End left stays.
func (l *Line) Stop() {
	if l == nil {
		return
	}
	select {
	case <-l.stop:
		return
	default:
	}
	close(l.stop)
	if l.done != nil {
		<-l.done
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w != nil {
		fmt.Fprint(l.w, "\r\x1b[K")
	}
	l.name = ""
}

func (l *Line) draw() {
	if l.name == "" || l.w == nil {
		return
	}
	fmt.Fprintf(l.w, "\r\x1b[K%s", l.fit(l.text()))
}

func (l *Line) text() string {
	now := l.now()
	s := fmt.Sprintf("%s %d/%d %s", spinner[l.frame%len(spinner)], l.step, l.steps, l.name)
	switch {
	case l.total > 0:
		s += fmt.Sprintf("  %s %d/%d %s", bar(l.count, l.total), l.count, l.total, l.unit)
		if left, ok := l.left(now); ok {
			s += " · about " + clock(left) + " left"
		}
	case l.detail != "":
		s += " · " + l.detail
	}
	return s + " · " + clock(now.Sub(l.start))
}

// left estimates the rest of the count from its rate since the first count of the stage.
func (l *Line) left(now time.Time) (time.Duration, bool) {
	n, took := l.count-l.base, now.Sub(l.baseAt)
	if n <= 0 || l.count >= l.total || took < 3*time.Second {
		return 0, false
	}
	return time.Duration(float64(took) / float64(n) * float64(l.total-l.count)), true
}

func (l *Line) fit(s string) string {
	w := l.width()
	if w <= 1 || utf8.RuneCountInString(s) < w {
		return s
	}
	return string([]rune(s)[:w-1])
}

func bar(done, total int) string {
	full := min(barWidth, done*barWidth/total)
	return "[" + strings.Repeat("█", full) + strings.Repeat("░", barWidth-full) + "]"
}

func clock(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

type key struct{}

// With carries the line in ctx to the stages of the run.
func With(ctx context.Context, l *Line) context.Context {
	return context.WithValue(ctx, key{}, l)
}

// From is the line ctx carries, nil when it carries none.
func From(ctx context.Context) *Line {
	l, _ := ctx.Value(key{}).(*Line)
	return l
}
