package progress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// File is the name of the published line in the state folder.
const File = "progress.json"

// Snapshot is the line as a run publishes it.
type Snapshot struct {
	RunID      string    `json:"runId"`
	Trigger    string    `json:"trigger"`
	Finished   bool      `json:"finished"`
	Out        string    `json:"out"`
	Steps      int       `json:"steps"`
	Step       int       `json:"step"`
	Name       string    `json:"name,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Start      time.Time `json:"start"`
	StageStart time.Time `json:"stageStart"`
	Count      int       `json:"count,omitempty"`
	Total      int       `json:"total,omitempty"`
	Unit       string    `json:"unit,omitempty"`
	Base       int       `json:"base,omitempty"`
	BaseAt     time.Time `json:"baseAt,omitzero"`
}

// Publish writes the line to path from now on, as the run runID, until Finish.
func (l *Line) Publish(path, runID, trigger string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.file, l.runID, l.trigger = path, runID, trigger
	l.save()
}

// Finish publishes that the run has ended.
func (l *Line) Finish() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finished = true
	l.save()
}

// save publishes the line. It is not synced: after a crash the run lock is free, so nobody reads it.
func (l *Line) save() {
	if l.file == "" {
		return
	}
	data, err := json.Marshal(Snapshot{
		RunID: l.runID, Trigger: l.trigger, Finished: l.finished, Out: l.out.String(),
		Steps: l.steps, Step: l.step, Name: l.name, Detail: l.detail, Start: l.start, StageStart: l.stageStart,
		Count: l.count, Total: l.total, Unit: l.unit, Base: l.base, BaseAt: l.baseAt,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.file), ".progress-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err != nil || cerr != nil {
		return
	}
	os.Rename(tmp.Name(), l.file)
}

func (l *Line) apply(s Snapshot) {
	l.steps, l.step, l.name, l.detail, l.start, l.stageStart = s.Steps, s.Step, s.Name, s.Detail, s.Start, s.StageStart
	l.count, l.total, l.unit, l.base, l.baseAt = s.Count, s.Total, s.Unit, s.Base, s.BaseAt
}

// Read reads the line a run published at path; ok is false when there is none.
func Read(path string) (s Snapshot, ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, false, err
	}
	return s, true, nil
}

// Follow shows on l what the run publishing at path shows, from its start, until the run finishes,
// busy says the run lock is free, or ctx is done. It returns the last snapshot of the run it
// followed, whose RunID is empty when no run published.
func Follow(ctx context.Context, l *Line, path string, busy func() bool, every time.Duration) Snapshot {
	var s Snapshot
	shown := 0
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		running := busy()
		if n, ok, _ := Read(path); ok && (s.RunID == "" && !n.Finished || n.RunID == s.RunID && s.RunID != "") {
			s = n
		}
		if s.RunID != "" {
			l.mu.Lock()
			l.apply(s)
			l.mu.Unlock()
			if len(s.Out) > shown {
				l.Write([]byte(s.Out[shown:]))
				shown = len(s.Out)
			} else {
				l.mu.Lock()
				l.draw()
				l.mu.Unlock()
			}
		}
		if !running || s.Finished {
			return s
		}
		select {
		case <-ctx.Done():
			return s
		case <-t.C:
		}
	}
}

// Show prints s once, where nothing can redraw: what the run printed and its line as it is now.
func Show(w io.Writer, s Snapshot, now func() time.Time) {
	l := New(w, s.Steps, now, func() int { return 0 })
	l.apply(s)
	fmt.Fprint(w, s.Out)
	if s.Name != "" {
		fmt.Fprintln(w, l.text())
	}
}
