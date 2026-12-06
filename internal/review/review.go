package review

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"

	"github.com/klar-web-services/tripcoil/internal/audit"
	"github.com/klar-web-services/tripcoil/internal/inventory"
)

// PromptVersion names the set of the questions' prompts, for people: `tripcoil --version` and the
// report show it. Raise it with any change to a prompt or a schema, beside the question's own
// version in StepVersions.
const PromptVersion = "14"

// Schema is the JSON Schema of the assembled review, of whose parts the questions' schemas are
// made (stepSchemas); both CLIs enforce a schema. Every property is
// required and objects allow no others, as OpenAI's strict structured outputs demand; optional
// values are nullable instead.
//
//go:embed schema.json
var Schema []byte

const (
	Confirmed     = "confirmed"
	Corrected     = "corrected"
	FalsePositive = "false_positive"
	Added         = "added"

	Exploitable    = "exploitable"
	Conditional    = "conditional"
	NotExploitable = "not_exploitable"
	Unknown        = "unknown"
)

var (
	verdicts       = []string{Confirmed, Corrected, FalsePositive, Added}
	exploitability = []string{Exploitable, Conditional, NotExploitable, Unknown}
	priorities     = []string{"now", "soon", "scheduled", "none"}
)

type Review struct {
	SchemaVersion string  `json:"schemaVersion"`
	Summary       string  `json:"summary"`
	Findings      []Entry `json:"findings"`
	// Actions are the reviewer's texts for the audit's actions and for findings it added. A
	// review from before prompt 4 has none.
	Actions []ActionEntry `json:"actions"`
	// Reach is what the reviewer found out about who can reach each item, as it wrote it. A review
	// from before prompt 5 has none.
	Reach         []ReachEntry `json:"reach"`
	CoverageNotes []string     `json:"coverageNotes"`
	NotReviewed   []string     `json:"notReviewed"`
	// Groups hold what the reviewer wrote once for all findings of a group (2.3.0 on): an entry with
	// a group takes its reasoning, evidence and sources from it.
	Groups []GroupText `json:"groups,omitempty"`
}

type GroupText struct {
	ID        string   `json:"id"`
	Reasoning string   `json:"reasoning"`
	Evidence  []string `json:"evidence"`
	Sources   []string `json:"sources"`
}

type Entry struct {
	FindingID      string       `json:"findingId"`
	Verdict        string       `json:"verdict"`
	Exploitability string       `json:"exploitability,omitempty"`
	Priority       string       `json:"priority,omitempty"`
	Reasoning      string       `json:"reasoning"`
	Evidence       []string     `json:"evidence,omitempty"`
	Fix            []string     `json:"fix,omitempty"`
	Sources        []string     `json:"sources,omitempty"`
	Corrections    []Correction `json:"corrections,omitempty"`
	Item           string       `json:"item,omitempty"`
	Vulnerability  string       `json:"vulnerability,omitempty"`
	// Vector says how the finding is attacked; empty when the reviewer did not say.
	Vector string `json:"vector,omitempty"`
	// Reach is set when the vulnerable part can be reached from fewer places than its item.
	Reach string `json:"reach,omitempty"`
	// Adjusted is set when ApplyReach lowered the finding.
	Adjusted *Adjusted `json:"adjusted,omitempty"`
	// Group names the review's GroupText whose reasoning, evidence and sources are the entry's.
	Group string `json:"group,omitempty"`
}

// MarshalJSON leaves out what the entry's group holds.
func (e Entry) MarshalJSON() ([]byte, error) {
	type plain Entry
	if e.Group == "" {
		return json.Marshal(plain(e))
	}
	return json.Marshal(struct {
		plain
		Reasoning string   `json:"reasoning,omitempty"`
		Evidence  []string `json:"evidence,omitempty"`
		Sources   []string `json:"sources,omitempty"`
	}{plain: plain(e)})
}

// expand gives each entry with a group its group's texts.
func (r *Review) expand() {
	texts := map[string]GroupText{}
	for _, g := range r.Groups {
		texts[g.ID] = g
	}
	for i, e := range r.Findings {
		if g, ok := texts[e.Group]; ok {
			r.Findings[i].Reasoning, r.Findings[i].Evidence, r.Findings[i].Sources = g.Reasoning, g.Evidence, g.Sources
		}
	}
}

type Correction struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
	Why   string `json:"why"`
}

func Load(runDir string) (*Review, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "review.json"))
	if err != nil {
		return nil, err
	}
	var r Review
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	r.expand()
	return &r, nil
}

func findingIDs(aud *audit.Audit) map[string]bool {
	out := map[string]bool{}
	if aud != nil {
		for _, f := range aud.Findings {
			out[f.ID] = true
		}
	}
	return out
}

func itemIDs(inv *inventory.Inventory) map[string]bool {
	out := map[string]bool{}
	if inv != nil {
		for _, it := range inv.Items {
			out[it.ID] = true
		}
	}
	return out
}

func notReviewed(aud *audit.Audit, entries []Entry) []string {
	done := map[string]bool{}
	for _, e := range entries {
		done[e.FindingID] = true
	}
	out := []string{}
	if aud != nil {
		for _, f := range aud.Findings {
			if !done[f.ID] {
				out = append(out, f.ID)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (r *Review) Index() map[string]Entry {
	out := map[string]Entry{}
	if r != nil {
		for _, e := range r.Findings {
			out[e.FindingID] = e
		}
	}
	return out
}
