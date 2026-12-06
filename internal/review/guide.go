package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klar-web-services/tripcoil/internal/audit"
	"github.com/klar-web-services/tripcoil/internal/facts"
	"github.com/klar-web-services/tripcoil/internal/inventory"
	"github.com/klar-web-services/tripcoil/internal/problem"
	"github.com/klar-web-services/tripcoil/internal/progress"
	"github.com/klar-web-services/tripcoil/internal/run"
)

// A guided review asks the agent one question at a time, each in a fresh context with the data it is
// about, and keeps every answer until what it was based on changes. The kinds of question, in order:
const (
	StepReach   = "reach"   // who can reach an item
	StepJudge   = "judge"   // how the groups of findings of one action are to be judged
	StepCard    = "card"    // what the admin does about an action
	StepSummary = "summary" // what the owner reads first
)

// StepVersions are the versions of the questions' prompts and schemas. Change one with any change
// to its prompt or schema: its answers are then asked again, and only its.
var StepVersions = map[string]string{StepReach: "1", StepJudge: "2", StepCard: "1", StepSummary: "1"}

var (
	//go:embed prompt/intro.md
	introText string
	//go:embed prompt/rules.md
	rulesText string
	//go:embed prompt/reach.md
	reachText string
	//go:embed prompt/judge.md
	judgeText string
	//go:embed prompt/card.md
	cardText string
	//go:embed prompt/summary.md
	summaryText string
)

// StepsFolder is the folder of the run folder that holds each question's data.
const StepsFolder = "steps"

// StepPrompt is the fixed text of a question; it holds no untrusted text. The data is in a file.
func StepPrompt(kind, name string) string {
	body := map[string]string{StepReach: reachText, StepJudge: judgeText, StepCard: cardText, StepSummary: summaryText}[kind]
	return introText + "\n" + body + "\n" + rulesText + "\nDATA is the file `" + StepsFolder + "/" + name + ".json`.\n"
}

const (
	maxReachItems = 12       // items in one reach question
	maxJudgeData  = 64 << 10 // bytes of data in one judge question: the agent reads it in two or three parts
	maxJudgeGroup = 80       // groups in one judge question
	maxFailures   = 3        // questions that fail in a row before the review gives up
	missingText   = "The review is not complete yet: the rest follows with the next run."
	maxNotes      = 30
)

// Asker puts one question to the agent: name is the question's, for the sandbox and its files.
type Asker func(name, prompt string, schema []byte) ([]byte, error)

type Guide struct {
	// Dir is the run folder.
	Dir       string
	Audit     *audit.Audit
	Inventory *inventory.Inventory
	Groups    Groups
	// Reach and Routes are the facts of those names; nil when they were not collected.
	Reach  *facts.Reach
	Routes *facts.Routes
	// Firewall is the firewall as the change check sees it, "" when it was not collected.
	Firewall string
	// Context names, as a hash, what else of the machine a judgement about these items rests on.
	Context      func(items []string) string
	Agent, Model string
	Answers      *Answers
	// Force asks every question again.
	Force bool
	Now   func() time.Time
	// MaxAge is how old a card may get before upstream is looked at again.
	MaxAge time.Duration
	// Deadline is when the review's time is up: questions that are left then wait for the next run.
	Deadline time.Time

	asked, left, failed int
	problems            []problem.Problem
	notes               []string
	// groups are the texts the entries of whole groups share.
	groups []GroupText
	// pending are the notes of the last answer, until a part of it is kept: they stay with that part.
	pending []string
	// err ends the review; last is the failure of the last question that got no answer.
	err, last error
}

type Outcome struct {
	// Data is the review as Validate reads it.
	Data []byte
	// Asked is how many questions the agent got; Left how many answers are still missing.
	Asked, Left int
	Problems    []problem.Problem
}

func (g *Guide) key(kind string, parts ...any) string {
	data, _ := json.Marshal([]any{kind, StepVersions[kind], g.Agent, g.Model, parts})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (g *Guide) cached(key string, maxAge time.Duration) (json.RawMessage, bool) {
	if g.Force {
		return nil, false
	}
	a, ok := g.Answers.get(key)
	if !ok || maxAge > 0 && g.Now().Sub(a.At) >= maxAge {
		return nil, false
	}
	g.notes = append(g.notes, a.Notes...)
	return a.Data, true
}

// keep stores an answer, or a part of one, for the runs to come, with the notes that came with it.
func (g *Guide) keep(key string, a Answer) {
	a.At, a.Notes, g.pending = g.Now().UTC(), g.pending, nil
	g.notes = append(g.notes, a.Notes...)
	g.Answers.put(key, a)
}

// fatal: a failure that the next question would meet as well.
func fatal(err error) bool {
	var f *Failure
	if !errors.As(err, &f) {
		return true
	}
	return !slices.Contains([]string{problem.AgentFailed, problem.AgentTimeout, problem.AgentOutputInvalid, problem.AgentRefused}, f.Code)
}

// ask puts a question and returns its answer's top-level fields; nil when the question could not be
// asked or answered, which is counted and, when it would meet the next question too, ends the review.
func (g *Guide) ask(ctx context.Context, ask Asker, kind, name, about string, data any, schema []byte) map[string]json.RawMessage {
	if g.err != nil || !g.Now().Before(g.Deadline) {
		return nil
	}
	dir, err := run.CreateSubfolder(g.Dir, StepsFolder)
	if err == nil {
		err = run.WriteFile(filepath.Join(dir, name+".json"), layout(data), 0o640)
	}
	if err != nil {
		g.err = &Failure{Code: problem.RunFolderUnwritable, Message: err.Error()}
		return nil
	}
	g.asked++
	g.pending = nil
	progress.From(ctx).Detail(fmt.Sprintf("question %d (%s)", g.asked, kind))
	out, err := ask(name, StepPrompt(kind, name), schema)
	var top map[string]json.RawMessage
	if err == nil {
		if err = json.Unmarshal(out, &top); err != nil || top == nil {
			err = &Failure{Code: problem.AgentOutputInvalid, Message: "the answer is no JSON object"}
		}
	}
	switch {
	case err == nil:
		g.failed = 0
		var notes []string
		if json.Unmarshal(top["notes"], &notes) == nil {
			for _, n := range notes { // a note says what it is about: the notes of all questions end up in one list
				g.pending = append(g.pending, about+": "+n)
			}
		}
		return top
	case ctx.Err() != nil:
		g.err = ctx.Err()
	case fatal(err):
		g.err = err
	default:
		g.failed, g.last = g.failed+1, err
		g.problems = append(g.problems, problem.New(problem.Warning, problem.ReviewStepFailed, "review", "the question %s got no usable answer and is asked again in the next run: %v", name, err))
		if g.failed == maxFailures {
			g.err = err
		}
	}
	return nil
}

// reject notes an answer, or a part of one, that cannot be used.
func (g *Guide) reject(name, what, why string) {
	g.problems = append(g.problems, problem.New(problem.Warning, problem.ReviewStepFailed, "review", "the answer to %s is not used for %s (%s); it is asked again in the next run", name, what, why))
}

type brief struct {
	ID    string           `json:"id"`
	Kind  string           `json:"kind"`
	Name  string           `json:"name"`
	Exe   string           `json:"exe,omitempty"`
	Image string           `json:"image,omitempty"`
	Units []string         `json:"units,omitempty"`
	Reach *json.RawMessage `json:"reach"`
}

func (g *Guide) brief(id string, reach map[string]json.RawMessage) brief {
	b := brief{ID: id}
	if g.Inventory != nil {
		for _, it := range g.Inventory.Items {
			if it.ID == id {
				b.Kind, b.Name, b.Exe, b.Image, b.Units = it.Kind, it.Name, it.Exe, it.Image, it.Units
			}
		}
	}
	if r, ok := reach[id]; ok {
		b.Reach = &r
	}
	return b
}

// routesTo are the routes of the machine's proxies and tunnels that lead to the item.
func (g *Guide) routesTo(item string) []map[string]any {
	out := []map[string]any{}
	if g.Routes == nil {
		return out
	}
	for _, p := range g.Routes.Programs {
		for _, t := range p.Targets {
			if t.Item == item {
				out = append(out, map[string]any{"program": p.Program, "programItem": p.Item, "kind": p.Kind, "complete": p.Complete, "target": t.Target, "routes": t.Routes})
			}
		}
	}
	return out
}

// Run asks what is not answered yet and assembles the review from all answers.
func (g *Guide) Run(ctx context.Context, ask Asker) (Outcome, error) {
	reach := g.reach(ctx, ask)
	entries, judged := g.judge(ctx, ask, reach)
	cards := g.cards(ctx, ask, reach, judged)
	summary := g.summary(ctx, ask, reach, judged, cards, entries)
	if g.err == nil && len(entries) == 0 && g.last != nil {
		g.err = g.last // no finding has an answer: the review failed, as its last question did
	}
	if g.err != nil {
		return Outcome{Asked: g.asked, Left: g.left, Problems: g.problems}, g.err
	}
	if g.left > 0 {
		g.problems = append(g.problems, problem.New(problem.Notice, problem.ReviewIncomplete, "review", "%d answers of the review are still missing; they are asked for in the next run", g.left))
	}
	reachList := []json.RawMessage{}
	for _, id := range sortedKeys(reach) {
		reachList = append(reachList, reach[id])
	}
	slices.Sort(g.notes)
	notes := slices.Compact(g.notes)
	if len(notes) > maxNotes {
		notes = notes[:maxNotes]
	}
	if notes == nil {
		notes = []string{}
	}
	groups := g.groups
	if groups == nil {
		groups = []GroupText{}
	}
	data, err := json.Marshal(map[string]any{"summary": summary, "coverageNotes": notes, "reach": reachList, "actions": cards, "findings": entries, "groups": groups})
	return Outcome{Data: data, Asked: g.asked, Left: g.left, Problems: g.problems}, err
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// reach returns each item's reach entry as the agent wrote it, by item.
func (g *Guide) reach(ctx context.Context, ask Asker) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	if g.Reach == nil {
		return out
	}
	type open struct {
		key  string
		data map[string]any
	}
	todo := map[string]open{}
	var order []string
	for _, r := range g.Reach.Items {
		routes := g.routesTo(r.Item)
		parts := []any{r, routes, g.Reach.Routers}
		if facts.ReachRank(r.Default) != facts.ReachRank(facts.ReachLocalhost) && facts.ReachRank(r.Default) != facts.ReachRank(facts.ReachNone) || r.Unsure != "" {
			parts = append(parts, g.Firewall)
		}
		key := g.key(StepReach, parts...)
		if data, ok := g.cached(key, 0); ok {
			out[r.Item] = data
			continue
		}
		b := g.brief(r.Item, nil)
		todo[r.Item] = open{key, map[string]any{"id": r.Item, "kind": b.Kind, "name": b.Name, "exe": b.Exe, "image": b.Image, "units": b.Units, "reach": r, "routes": routes}}
		order = append(order, r.Item)
	}
	for n := 1; len(order) > 0; n++ {
		chunk := order[:min(len(order), maxReachItems)]
		order = order[len(chunk):]
		var items []any
		for _, id := range chunk {
			items = append(items, todo[id].data)
		}
		name := fmt.Sprintf("%s-%d", StepReach, n)
		top := g.ask(ctx, ask, StepReach, name, "Reach", map[string]any{"items": items, "routers": g.Reach.Routers}, stepSchemas[StepReach])
		var answers []json.RawMessage
		json.Unmarshal(top["items"], &answers)
		for _, raw := range answers {
			e, err := decodeReach(raw)
			why := ""
			switch _, asked := todo[e.Item]; {
			case err != nil:
				why = err.Error()
			case !asked || !slices.Contains(chunk, e.Item) || out[e.Item] != nil:
				why = "the item was not asked about, or is answered twice"
			default:
				why = e.tidy()
			}
			if why != "" {
				if top != nil {
					g.reject(name, "an item", why)
				}
				continue
			}
			out[e.Item] = raw
			g.keep(todo[e.Item].key, Answer{Kind: StepReach, About: e.Item, Data: raw})
		}
		for _, id := range chunk {
			if out[id] == nil {
				g.left++
			}
		}
	}
	return out
}

// judgedGroup is a group's answer as it is kept: the judgement, and what the question it came with
// added beside the groups.
type judgedGroup struct {
	Answer json.RawMessage   `json:"answer"`
	Added  []json.RawMessage `json:"added,omitempty"`
}

type groupAnswer struct {
	Group          string            `json:"group"`
	Verdict        string            `json:"verdict"`
	Exploitability *string           `json:"exploitability"`
	Priority       *string           `json:"priority"`
	Vector         *string           `json:"vector"`
	Reach          *string           `json:"reach"`
	Reasoning      string            `json:"reasoning"`
	Evidence       []string          `json:"evidence"`
	Sources        []string          `json:"sources"`
	Exceptions     []json.RawMessage `json:"exceptions"`
}

// judgedAction is what the judge questions found for one action: its groups with a finding that is
// exploitable or conditional, for the card.
type judgedAction struct {
	action audit.Action
	groups []map[string]any
	// worst is the gravest exploitability and the most urgent priority among its findings.
	worst, urgent string
}

// judge returns the entry of every finding that has an answer, and per action what matters for its card.
func (g *Guide) judge(ctx context.Context, ask Asker, reach map[string]json.RawMessage) ([]json.RawMessage, []judgedAction) {
	entries := []json.RawMessage{}
	var judged []judgedAction
	if g.Audit == nil {
		return entries, nil
	}
	byID := map[string]*audit.Finding{}
	for i := range g.Audit.Findings {
		byID[g.Audit.Findings[i].ID] = &g.Audit.Findings[i]
	}
	type part struct {
		group    Group
		findings []*audit.Finding
		key      string
		data     map[string]any
		answer   *judgedGroup
	}
	n, added := 0, 0
	known := map[string]bool{}
	for _, a := range g.Audit.Actions {
		known[a.ID] = true
	}
	// The findings that belong to no action are judged last, as one lot without a card.
	for _, action := range append(slices.Clone(g.Audit.Actions), audit.Action{}) {
		var parts []*part
		for _, grp := range g.Groups.Groups {
			p := &part{group: grp}
			for _, id := range grp.Findings {
				if f := byID[id]; f != nil && (f.Action == action.ID || action.ID == "" && !known[f.Action]) {
					p.findings = append(p.findings, f)
				}
			}
			if len(p.findings) == 0 {
				continue
			}
			canon, list, items := []string{}, []any{}, []string{}
			pkg := p.findings[0].Package.Name + " " + p.findings[0].Package.Version
			for _, f := range p.findings {
				canon = append(canon, f.ID+" "+f.Risk+" "+f.Fix.State+fmt.Sprint(" ", f.Vulnerability.KnownExploited))
				row := map[string]any{"id": f.ID, "vulnerability": f.Vulnerability.ID, "severity": f.Vulnerability.Severity, "risk": f.Risk, "fix": f.Fix.State}
				if f.Vulnerability.KnownExploited {
					row["knownExploited"] = true
				}
				if f.Package.Name+" "+f.Package.Version != pkg {
					pkg = ""
				}
				list = append(list, row)
				for _, it := range f.Items {
					if !slices.Contains(items, it) {
						items = append(items, it)
					}
				}
			}
			slices.Sort(items)
			var reached []any
			for _, it := range items {
				var e ReachEntry
				json.Unmarshal(reach[it], &e)
				reached = append(reached, []string{it, e.From, e.Via})
			}
			context := ""
			if g.Context != nil {
				context = g.Context(items)
			}
			p.key = g.key(StepJudge, action.Kind, grp.ID, canon, reached, context)
			p.data = map[string]any{"id": grp.ID, "label": grp.Label, "package": pkg, "fixedIn": grp.FixedIn, "items": items, "findings": list}
			if data, ok := g.cached(p.key, 0); ok {
				var a judgedGroup
				if json.Unmarshal(data, &a) == nil {
					p.answer = &a
				}
			}
			parts = append(parts, p)
		}
		var todo []*part
		for _, p := range parts {
			if p.answer == nil {
				todo = append(todo, p)
			}
		}
		for len(todo) > 0 {
			var chunk []*part
			var groups []any
			items, size := []string{}, 0
			for len(todo) > 0 && len(chunk) < maxJudgeGroup {
				d, _ := json.Marshal(todo[0].data)
				if size += len(d); len(chunk) > 0 && size > maxJudgeData {
					break
				}
				chunk, groups = append(chunk, todo[0]), append(groups, todo[0].data)
				for _, it := range todo[0].data["items"].([]string) {
					if !slices.Contains(items, it) {
						items = append(items, it)
					}
				}
				todo = todo[1:]
			}
			n++
			name := fmt.Sprintf("%s-%d", StepJudge, n)
			var briefs []any
			for _, it := range items {
				briefs = append(briefs, g.brief(it, reach))
			}
			about := action.Name
			if action.ID == "" {
				about = "Findings without an action"
			}
			top := g.ask(ctx, ask, StepJudge, name, about, map[string]any{
				"action": map[string]any{"id": action.ID, "kind": action.Kind, "name": action.Name, "target": action.Target, "update": action.Update},
				"items":  briefs, "groups": groups}, stepSchemas[StepJudge])
			var answers, extra []json.RawMessage
			json.Unmarshal(top["groups"], &answers)
			json.Unmarshal(top["added"], &extra)
			for _, raw := range answers {
				var a groupAnswer
				json.Unmarshal(raw, &a)
				i := slices.IndexFunc(chunk, func(p *part) bool { return p.group.ID == a.Group && p.answer == nil })
				if i < 0 {
					g.reject(name, "a group", "the group was not asked about, or is answered twice")
					continue
				}
				p := chunk[i]
				if _, why := groupEntries(raw, p.findings); why != "" {
					g.reject(name, "the group "+shorten(a.Group), why)
					continue
				}
				p.answer = &judgedGroup{Answer: raw, Added: extra}
				extra = nil
				data, _ := json.Marshal(p.answer)
				g.keep(p.key, Answer{Kind: StepJudge, About: action.Name + ": " + p.group.Label, Data: data})
			}
		}
		j := judgedAction{action: action}
		for _, p := range parts {
			if p.answer == nil {
				g.left++
				continue
			}
			list, _ := groupEntries(p.answer.Answer, p.findings)
			matter := 0
			group := ""
			for _, e := range list {
				raw := e.raw
				if e.whole {
					if group == "" {
						group = fmt.Sprintf("g%d", len(g.groups)+1)
						g.groups = append(g.groups, GroupText{ID: group, Reasoning: e.Reasoning, Evidence: nonNil(e.Evidence), Sources: nonNil(e.Sources)})
					}
					raw = sharing(raw, group)
				}
				entries = append(entries, raw)
				if e.Exploitability == Exploitable || e.Exploitability == Conditional {
					matter++
					if j.worst != Exploitable {
						j.worst = e.Exploitability
					}
					if i := slices.Index(priorities, e.Priority); i >= 0 && (j.urgent == "" || i < slices.Index(priorities, j.urgent)) {
						j.urgent = e.Priority
					}
				}
			}
			if matter > 0 {
				var a groupAnswer
				json.Unmarshal(p.answer.Answer, &a)
				j.groups = append(j.groups, map[string]any{"group": p.group.ID, "label": p.group.Label, "findings": matter, "exploitability": a.Exploitability,
					"priority": a.Priority, "vector": a.Vector, "reach": a.Reach, "reasoning": a.Reasoning, "exceptions": a.Exceptions})
			}
			for _, raw := range p.answer.Added {
				var e map[string]json.RawMessage
				if json.Unmarshal(raw, &e) != nil {
					continue
				}
				added++
				e["findingId"], _ = json.Marshal(fmt.Sprintf("added:%d", added))
				e["verdict"], e["corrections"] = json.RawMessage(`"added"`), json.RawMessage(`[]`)
				data, _ := json.Marshal(e)
				entries = append(entries, data)
			}
		}
		judged = append(judged, j)
	}
	return entries, judged
}

type judgedEntry struct {
	Entry
	raw json.RawMessage
	// whole: the entry is the group's answer, not an exception.
	whole bool
}

// sharing is the entry of a finding of a whole group without the texts the group holds once.
func sharing(raw json.RawMessage, group string) json.RawMessage {
	var keys map[string]json.RawMessage
	json.Unmarshal(raw, &keys)
	for _, k := range []string{"reasoning", "evidence", "sources", "fix", "corrections", "item", "vulnerability"} {
		delete(keys, k)
	}
	keys["group"], _ = json.Marshal(group)
	data, _ := json.Marshal(keys)
	return data
}

// groupEntries writes the entry of every finding of a group from the group's answer, and says why
// when the answer cannot be used.
func groupEntries(raw json.RawMessage, findings []*audit.Finding) ([]judgedEntry, string) {
	var a groupAnswer
	if err := strict(raw, &a); err != nil {
		return nil, err.Error()
	}
	if a.Verdict != Confirmed && a.Verdict != FalsePositive {
		return nil, "a group's verdict is confirmed or false_positive"
	}
	own := map[string]json.RawMessage{}
	for _, ex := range a.Exceptions {
		var e struct {
			FindingID string `json:"findingId"`
		}
		json.Unmarshal(ex, &e)
		if !slices.ContainsFunc(findings, func(f *audit.Finding) bool { return f.ID == e.FindingID }) || own[e.FindingID] != nil {
			return nil, "an exception names a finding that is not in the group, or names one twice"
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(ex, &fields) != nil {
			return nil, "an exception is no object"
		}
		fields["fix"], fields["item"], fields["vulnerability"] = json.RawMessage(`[]`), json.RawMessage(`null`), json.RawMessage(`null`)
		own[e.FindingID], _ = json.Marshal(fields)
	}
	whole := map[string]any{"verdict": a.Verdict, "exploitability": a.Exploitability, "priority": a.Priority, "vector": a.Vector, "reach": a.Reach,
		"reasoning": a.Reasoning, "evidence": a.Evidence, "sources": a.Sources, "fix": []string{}, "corrections": []string{}, "item": nil, "vulnerability": nil}
	var out []judgedEntry
	for _, f := range findings {
		data := own[f.ID]
		shared := data == nil
		if shared {
			whole["findingId"] = f.ID
			data, _ = json.Marshal(whole)
		}
		e, err := decodeEntry(data)
		if err == nil {
			if why := e.broken(); why != "" {
				err = errors.New(why)
			}
		}
		if err != nil {
			return nil, strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")
		}
		out = append(out, judgedEntry{e, data, shared})
	}
	return out, ""
}

// cards returns the action entries of the actions that have something to do.
func (g *Guide) cards(ctx context.Context, ask Asker, reach map[string]json.RawMessage, judged []judgedAction) []json.RawMessage {
	out := []json.RawMessage{}
	packages := map[string]map[string]bool{}
	if g.Audit != nil {
		packages = actionPackages(g.Audit)
	}
	n := 0
	for _, j := range judged {
		if len(j.groups) == 0 || j.action.ID == "" {
			continue
		}
		a := j.action
		canon := a
		canon.Counts, canon.Waiting = audit.ActionCounts{}, nil
		key := g.key(StepCard, canon, a.Waiting != nil && a.Waiting.Overdue, j.groups)
		data, ok := g.cached(key, g.MaxAge)
		if !ok {
			n++
			name := fmt.Sprintf("%s-%d", StepCard, n)
			var about []any
			for _, it := range a.Items {
				about = append(about, g.brief(it, reach))
			}
			top := g.ask(ctx, ask, StepCard, name, a.Name, map[string]any{"action": a, "items": about, "judged": j.groups}, stepSchemas[StepCard])
			if top == nil {
				g.left++
				continue
			}
			delete(top, "notes")
			top["action"], _ = json.Marshal(a.ID)
			data, _ = json.Marshal(top)
			entry, err := decodeAction(data)
			why := ""
			if err != nil {
				why = strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")
			} else {
				why = entry.tidy(packages[a.ID])
			}
			if why != "" {
				g.reject(name, "the card of "+a.Name, why)
				g.left++
				continue
			}
			g.keep(key, Answer{Kind: StepCard, About: a.Name, Data: data})
		}
		out = append(out, data)
	}
	return out
}

func (g *Guide) summary(ctx context.Context, ask Asker, reach map[string]json.RawMessage, judged []judgedAction, cards, entries []json.RawMessage) string {
	counts := map[string]int{}
	for _, raw := range entries {
		var e struct {
			Verdict        string  `json:"verdict"`
			Exploitability *string `json:"exploitability"`
		}
		json.Unmarshal(raw, &e)
		if e.Exploitability != nil {
			counts[*e.Exploitability]++
		} else {
			counts[e.Verdict]++
		}
	}
	if g.Audit != nil {
		counts["notReviewed"] = max(0, len(g.Audit.Findings)-len(entries))
	}
	var actions, items []any
	seen := map[string]bool{}
	for _, raw := range cards {
		var c ActionEntry
		json.Unmarshal(raw, &c)
		for _, j := range judged {
			if j.action.ID != c.Action {
				continue
			}
			actions = append(actions, map[string]any{"name": j.action.Name, "title": c.Title, "why": c.Why, "steps": len(c.Steps), "upstream": c.Upstream.State,
				"exploitability": j.worst, "priority": j.urgent})
			for _, it := range j.action.Items {
				if !seen[it] {
					seen[it] = true
					items = append(items, map[string]any{"item": g.brief(it, reach), "routes": g.routesTo(it)})
				}
			}
		}
	}
	slices.SortStableFunc(actions, func(a, b any) int {
		return slices.Index(priorities, a.(map[string]any)["priority"].(string)) - slices.Index(priorities, b.(map[string]any)["priority"].(string))
	})
	data := map[string]any{"actions": actions, "counts": counts, "items": items}
	key := g.key(StepSummary, data)
	if kept, ok := g.cached(key, 0); ok {
		var s string
		if json.Unmarshal(kept, &s) == nil {
			return s
		}
	}
	top := g.ask(ctx, ask, StepSummary, StepSummary, "Summary", data, stepSchemas[StepSummary])
	var s string
	if top == nil || json.Unmarshal(top["summary"], &s) != nil || strings.TrimSpace(s) == "" {
		g.left++
		return missingText
	}
	kept, _ := json.Marshal(s)
	g.keep(key, Answer{Kind: StepSummary, Data: kept})
	return s
}

// layout writes a question's data as JSON whose lines stay short: a value of up to 300 bytes is one
// line, a longer list or object has one line per element. An agent's file tool cuts long lines.
func layout(v any) []byte {
	var raw any
	data, _ := json.Marshal(v)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	dec.Decode(&raw)
	var b bytes.Buffer
	var write func(v any, indent string)
	write = func(v any, indent string) {
		line, _ := json.Marshal(v)
		list, isList := v.([]any)
		obj, isObj := v.(map[string]any)
		if len(line) <= 300 || !isList && !isObj {
			b.Write(line)
			return
		}
		if isList {
			b.WriteString("[\n")
			for i, e := range list {
				b.WriteString(indent + " ")
				write(e, indent+" ")
				if i < len(list)-1 {
					b.WriteString(",")
				}
				b.WriteString("\n")
			}
			b.WriteString(indent + "]")
			return
		}
		b.WriteString("{\n")
		keys := sortedKeys(obj)
		for i, k := range keys {
			name, _ := json.Marshal(k)
			b.WriteString(indent + " " + string(name) + ": ")
			write(obj[k], indent+" ")
			if i < len(keys)-1 {
				b.WriteString(",")
			}
			b.WriteString("\n")
		}
		b.WriteString(indent + "}")
	}
	write(raw, "")
	b.WriteString("\n")
	return b.Bytes()
}
