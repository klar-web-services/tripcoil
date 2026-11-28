package review

import (
	"os"
	"path/filepath"

	"github.com/klar-web-services/tripcoil/internal/run"
)

type Previous struct {
	RunID  string
	Record *run.Record
	Review *Review
}

func LastReviewed(stateDir string) *Previous {
	runs := filepath.Join(stateDir, "runs")
	target, err := os.Readlink(filepath.Join(runs, "latest-reviewed"))
	if err != nil || filepath.Base(target) != target {
		return nil
	}
	dir := filepath.Join(runs, target)
	rec, err := run.ReadRecord(dir)
	if err != nil || !rec.Reviewed || rec.Fingerprint == "" {
		return nil
	}
	rev, err := Load(dir)
	if err != nil {
		return nil
	}
	return &Previous{RunID: target, Record: rec, Review: rev}
}
