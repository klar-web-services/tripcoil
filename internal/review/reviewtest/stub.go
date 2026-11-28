// Package reviewtest answers the questions of a guided review without a model, for tests.
package reviewtest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var dataFile = regexp.MustCompile("DATA is the file `([^`]+)`")

// Answer answers the question of a prompt from a whole review in the format of review.Validate
// (nil: nothing is exploitable). dir is the run folder, where the prompt's data file is.
func Answer(dir, prompt string, whole []byte) ([]byte, error) {
	m := dataFile.FindStringSubmatch(prompt)
	if m == nil {
		return nil, fmt.Errorf("the prompt names no data file")
	}
	data, err := os.ReadFile(filepath.Join(dir, m[1]))
	if err != nil {
		return nil, err
	}
	kind, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(m[1]), ".json"), "-")
	return AnswerData(kind, data, whole)
}

type obj = map[string]any

func AnswerData(kind string, data, whole []byte) ([]byte, error) {
	var in struct {
		Items []struct {
			ID    string `json:"id"`
			Reach struct {
				Default string `json:"default"`
				Via     string `json:"via"`
			} `json:"reach"`
		} `json:"items"`
		Action obj `json:"action"`
		Groups []struct {
			ID       string `json:"id"`
			Findings []struct {
				ID string `json:"id"`
			} `json:"findings"`
		} `json:"groups"`
	}
	if kind != "judge" && kind != "reach" {
		in.Items = nil
	}
	var w struct {
		Summary  string `json:"summary"`
		Findings []obj  `json:"findings"`
		Actions  []obj  `json:"actions"`
		Reach    []obj  `json:"reach"`
	}
	if kind == "judge" || kind == "reach" {
		if err := json.Unmarshal(data, &in); err != nil {
			return nil, err
		}
	} else if err := json.Unmarshal(data, &struct {
		Action *obj `json:"action"`
	}{&in.Action}); err != nil && kind == "card" {
		return nil, err
	}
	if whole != nil {
		if err := json.Unmarshal(whole, &w); err != nil {
			return nil, err
		}
	}
	out := obj{"notes": []string{}}
	switch kind {
	case "reach":
		items := []obj{}
		for _, it := range in.Items {
			e := obj{"item": it.ID, "from": it.Reach.Default, "via": it.Reach.Via, "evidence": []string{"facts/reach.json: the default"}}
			if it.Reach.Via == "" || it.Reach.Default == "none" {
				e["via"] = nil
			}
			for _, r := range w.Reach {
				if r["item"] == it.ID {
					e = r
				}
			}
			items = append(items, e)
		}
		out["items"] = items
	case "judge":
		byID := map[string]obj{}
		for _, f := range w.Findings {
			byID[fmt.Sprint(f["findingId"])] = f
		}
		judgement := func(e obj, keys ...string) obj {
			j := obj{"verdict": "confirmed", "exploitability": "not_exploitable", "priority": "none", "vector": "local", "reach": nil,
				"reasoning": "Nothing here uses it.", "evidence": []string{"inventory.json"}, "sources": []string{}, "corrections": []any{}}
			for k := range j {
				if v, ok := e[k]; ok {
					j[k] = v
				}
			}
			for _, k := range keys {
				delete(j, k)
			}
			return j
		}
		groups := []obj{}
		for _, g := range in.Groups {
			var first obj
			exceptions := []obj{}
			for i, f := range g.Findings {
				j := judgement(byID[f.ID])
				if i == 0 && j["verdict"] != "corrected" {
					first = j
					continue
				}
				if i == 0 {
					first = judgement(nil)
				}
				a, _ := json.Marshal(j)
				b, _ := json.Marshal(first)
				if string(a) != string(b) {
					j["findingId"] = f.ID
					exceptions = append(exceptions, j)
				}
			}
			delete(first, "corrections")
			first["group"], first["exceptions"] = g.ID, exceptions
			groups = append(groups, first)
		}
		added := []obj{}
		for _, f := range w.Findings {
			for _, it := range in.Items {
				if f["verdict"] == "added" && f["item"] == it.ID && len(in.Groups) > 0 {
					a := judgement(f, "verdict", "corrections")
					a["item"], a["vulnerability"], a["fix"] = f["item"], f["vulnerability"], f["fix"]
					added = append(added, a)
				}
			}
		}
		out["groups"], out["added"] = groups, added
	case "card":
		card := obj{"title": "Update " + fmt.Sprint(in.Action["name"]), "changes": []any{}, "also": []string{},
			"steps": []obj{{"text": "Update it.", "command": nil}}, "upstream": obj{"state": "unknown", "note": "not checked", "source": nil}, "why": "A finding can be exploited."}
		for _, a := range w.Actions {
			if a["action"] == in.Action["id"] {
				card = obj{}
				for k, v := range a {
					if k != "action" {
						card[k] = v
					}
				}
			}
		}
		card["notes"] = []string{}
		out = card
	case "summary":
		out["summary"] = w.Summary
		if w.Summary == "" {
			out["summary"] = "Nothing to do."
		}
	default:
		return nil, fmt.Errorf("unknown question %q", kind)
	}
	return json.Marshal(out)
}
