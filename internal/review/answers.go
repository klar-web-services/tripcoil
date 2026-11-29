package review

import (
	"encoding/json"
	"os"
	"time"

	"github.com/klar-web-services/tripcoil/internal/run"
)

// AnswersFile is the file of the state folder that keeps the answers.
const AnswersFile = "review-answers.json"

// Answers are the answers of a guided review's questions that are kept across runs, each under the
// key of what it was based on. A question whose key is known is not asked again.
type Answers struct {
	path string
	kept map[string]Answer
	used map[string]Answer
}

type Answer struct {
	Kind  string          `json:"kind"`
	About string          `json:"about"`
	At    time.Time       `json:"at"`
	Data  json.RawMessage `json:"data"`
	// Notes are what limited the answer, as the agent said with it.
	Notes []string `json:"notes,omitempty"`
}

// LoadAnswers reads the kept answers; a file that is missing or unreadable holds none.
func LoadAnswers(path string) *Answers {
	a := &Answers{path: path, kept: map[string]Answer{}, used: map[string]Answer{}}
	if data, err := os.ReadFile(path); err == nil {
		json.Unmarshal(data, &a.kept)
	}
	if a.kept == nil {
		a.kept = map[string]Answer{}
	}
	return a
}

func (a *Answers) get(key string) (Answer, bool) {
	if ans, ok := a.used[key]; ok {
		return ans, true
	}
	ans, ok := a.kept[key]
	if ok {
		a.used[key] = ans
	}
	return ans, ok
}

func (a *Answers) put(key string, ans Answer) { a.used[key] = ans }

// Save keeps the answers this run used or got, and forgets the others: what they were based on is
// gone.
func (a *Answers) Save() error {
	if a.path == "" {
		return nil
	}
	return run.WritePrivate(a.path, a.used)
}
