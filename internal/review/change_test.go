package review

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klar-web-services/tripcoil/internal/run"
)

func init() { run.AgentGID = func() (int, bool) { return 0, false } }

func reviewedRun(t *testing.T, state, id, fp string, at time.Time, withReview bool) {
	t.Helper()
	dir := filepath.Join(state, "runs", id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec := run.NewRecord(id, at, "schedule", map[string]string{})
	rec.Reviewed, rec.Fingerprint, rec.ReviewedAt = true, fp, at
	if err := run.WriteJSON(filepath.Join(dir, "run.json"), rec, 0o640); err != nil {
		t.Fatal(err)
	}
	if withReview {
		if err := run.WriteJSON(filepath.Join(dir, "review.json"), &Review{SchemaVersion: "1", Summary: "s", Findings: []Entry{}, CoverageNotes: []string{}, NotReviewed: []string{}}, 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLastReviewed(t *testing.T) {
	state := t.TempDir()
	if LastReviewed(state) != nil {
		t.Fatal("a review without runs")
	}
	at := time.Date(2026, 11, 14, 6, 0, 0, 0, time.UTC)
	reviewedRun(t, state, "20261114T060000Z-0001", "fp1", at, true)
	if err := run.UpdateLatest(state, "latest-reviewed", "20261114T060000Z-0001"); err != nil {
		t.Fatal(err)
	}
	prev := LastReviewed(state)
	if prev == nil || prev.RunID != "20261114T060000Z-0001" || prev.Review.Summary != "s" {
		t.Fatalf("%+v", prev)
	}
	reviewedRun(t, state, "20261115T060000Z-0002", "fp1", at, false)
	run.UpdateLatest(state, "latest-reviewed", "20261115T060000Z-0002")
	if LastReviewed(state) != nil {
		t.Error("a run without review.json was carried")
	}
	os.Remove(filepath.Join(state, "runs", "latest-reviewed"))
	os.Symlink("../../etc", filepath.Join(state, "runs", "latest-reviewed"))
	if LastReviewed(state) != nil {
		t.Error("a link out of runs/ was followed")
	}
}
