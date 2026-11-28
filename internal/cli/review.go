package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klar-web-services/tripcoil/internal/audit"
	"github.com/klar-web-services/tripcoil/internal/config"
	"github.com/klar-web-services/tripcoil/internal/facts"
	"github.com/klar-web-services/tripcoil/internal/fingerprint"
	"github.com/klar-web-services/tripcoil/internal/inventory"
	"github.com/klar-web-services/tripcoil/internal/problem"
	"github.com/klar-web-services/tripcoil/internal/review"
	"github.com/klar-web-services/tripcoil/internal/run"
)

const notInBuild = "the AI review is not part of this build"

type reviewRun struct {
	d        deps
	cfg      config.Config
	rec      *run.Record
	dir      string
	inv      *inventory.Inventory
	aud      *audit.Audit
	idx      *facts.Index
	noReview bool
	force    bool
	cli      string
	reach    *facts.Reach
}

func (r *reviewRun) run(ctx context.Context) (*review.Review, string) {
	rec := r.rec
	r.rec.Versions["prompt"] = review.PromptVersion
	switch {
	case rec.Status == run.Interrupted:
		return nil, ""
	case r.aud == nil || rec.Stages["audit"] == run.StageFailed:
		rec.Stages["review"] = run.StageSkipped
		return nil, ""
	}
	in := fingerprint.Input{Inventory: r.inv, Audit: r.aud, Firewall: r.text("firewall.txt"), SSHD: r.text("sshd.txt"),
		PromptVersion: review.PromptVersion, Agent: r.cfg.Review.Agent, Model: r.cfg.Review.Model}
	var network facts.Network
	if r.fact("network.json", &network) {
		in.Network = &network
	}
	var users []facts.User
	if r.fact("users.json", &users) {
		in.Users = &users
	}
	var containers []facts.Container
	if r.fact("containers.json", &containers) {
		in.Containers = &containers
	}
	var kernel facts.Kernel
	if r.fact("kernel.json", &kernel) {
		in.Kernel = &kernel
	}
	var reach facts.Reach
	if r.fact("reach.json", &reach) {
		in.Reach, r.reach = &reach, &reach
	}
	rec.Fingerprint = fingerprint.Compute(in)
	switch {
	case r.cfg.Review.Agent == "none":
		rec.Stages["review"] = run.StageSkipped
		return nil, "review.agent is none"
	case r.noReview:
		rec.Stages["review"] = run.StageSkipped
		return nil, "--no-review"
	}
	agent := r.d.agent(r.cfg)
	if agent == nil {
		rec.Stages["review"] = run.StageSkipped
		return nil, notInBuild
	}
	groups := review.GroupFindings(r.aud, r.inv)
	if err := run.WriteJSON(filepath.Join(r.dir, "groups.json"), groups, 0o640); err != nil {
		rec.Add(problem.New(problem.Error, problem.RunFolderUnwritable, "", "cannot write groups.json: %v", err))
	}
	// The review is a row of questions (review.Guide). The answers of earlier runs are kept, so only
	// what changed is asked, and the sandbox starts with the first question that is.
	answers := review.LoadAnswers(filepath.Join(r.d.stateDir, review.AnswersFile))
	guide := &review.Guide{Dir: r.dir, Audit: r.aud, Inventory: r.inv, Groups: groups, Reach: r.reach, Firewall: "missing", Context: r.context(in),
		Agent: r.cfg.Review.Agent, Model: r.cfg.Review.Model, Answers: answers, Force: r.force, Now: r.d.now,
		MaxAge: time.Duration(r.cfg.Review.MaxAge), Deadline: r.d.now().Add(time.Duration(r.cfg.Review.Timeout))}
	if in.Firewall != nil {
		guide.Firewall = fingerprint.NormalizeFirewall(*in.Firewall)
	}
	var routes facts.Routes
	if r.fact("routes.json", &routes) {
		guide.Routes = &routes
	}
	var session review.Session
	out, err := guide.Run(ctx, func(name, prompt string, schema []byte) ([]byte, error) {
		if session == nil {
			s, err := agent.Start(ctx, r.dir)
			if s != nil {
				session = s
				if v := s.Version(); v != "" {
					rec.Versions["agentCli"], r.cli = v, v
				}
			}
			if err != nil {
				return nil, err
			}
		}
		return session.Ask(name, prompt, schema)
	})
	if session != nil {
		rec.Add(session.Close()...)
	}
	rec.Add(out.Problems...)
	if serr := answers.Save(); serr != nil {
		rec.Add(problem.New(problem.Warning, problem.RunFolderUnwritable, "review", "cannot keep the review's answers for the next run: %v", serr))
	}
	if ctx.Err() != nil {
		rec.Interrupt(r.d.now(), "review")
		return nil, ""
	}
	var unsupported *review.Failure
	if errors.As(err, &unsupported) && unsupported.Code == problem.ReviewUnsupported {
		rec.Add(problem.New(problem.Notice, problem.ReviewUnsupported, "review", "%s", unsupported.Message))
		rec.Stages["review"] = run.StageSkipped
		return nil, "no AI review: " + unsupported.Message
	}
	prev := review.LastReviewed(r.d.stateDir)
	if out.Asked == 0 && prev != nil {
		r.cli = prev.Record.Versions["agentCli"]
		for _, k := range []string{"agentCli", "model"} {
			if v := prev.Record.Versions[k]; v != "" {
				rec.Versions[k] = v
			}
		}
	} else if r.cfg.Review.Model != "" {
		rec.Versions["model"] = r.cfg.Review.Model
	}
	var rev *review.Review
	if err == nil {
		var warns []problem.Problem
		rev, warns, err = review.Validate(out.Data, nil, r.aud, r.inv)
		rec.Add(warns...)
		if errors.Is(err, review.ErrInvalid) {
			err = &review.Failure{Code: problem.AgentOutputInvalid, Message: err.Error()}
		}
	}
	if err != nil {
		code := problem.AgentFailed
		var f *review.Failure
		if errors.As(err, &f) {
			code = f.Code
		}
		rec.Add(problem.New(problem.Error, code, "review", "%s", err.Error()))
		rec.Stages["review"] = run.StageFailed
		return nil, "AI review failed: " + code
	}
	r.applyReach(rev)
	if err := run.WriteJSON(filepath.Join(r.dir, "review.json"), rev, 0o640); err != nil {
		rec.Add(problem.New(problem.Error, problem.RunFolderUnwritable, "", "cannot write review.json: %v", err))
		rec.Stages["review"] = run.StageFailed
		return nil, "review.json could not be written"
	}
	if out.Asked == 0 && prev != nil {
		rec.CarriedFrom, rec.ReviewedAt = prev.RunID, prev.Record.ReviewedAt
	} else {
		rec.Reviewed, rec.ReviewedAt = true, r.d.now().UTC()
	}
	rec.Stages["review"] = run.StageOK
	countReview(rec, rev)
	return rev, ""
}

// context names, as a hash, what else of the machine a judgement about some items rests on: the
// accounts, sshd, the kernel's settings, and the items' own sockets, ports and container settings.
func (r *reviewRun) context(in fingerprint.Input) func(items []string) string {
	known := map[string]string{}
	return func(items []string) string {
		id := strings.Join(items, "\x00")
		if sum, ok := known[id]; ok {
			return sum
		}
		part := fingerprint.Input{SSHD: in.SSHD, Users: in.Users, Kernel: in.Kernel}
		if in.Inventory != nil {
			inv := inventory.Inventory{}
			for _, it := range in.Inventory.Items {
				if slices.Contains(items, it.ID) {
					inv.Items = append(inv.Items, it)
				}
			}
			part.Inventory = &inv
		}
		if in.Network != nil {
			net := facts.Network{LocalPortRangeStart: in.Network.LocalPortRangeStart}
			for _, s := range in.Network.Sockets {
				if slices.ContainsFunc(s.Items, func(it string) bool { return slices.Contains(items, it) }) {
					net.Sockets = append(net.Sockets, s)
				}
			}
			part.Network = &net
		}
		if in.Containers != nil {
			var conts []facts.Container
			for _, c := range *in.Containers {
				if slices.Contains(items, c.Item) {
					conts = append(conts, c)
				}
			}
			part.Containers = &conts
		}
		known[id] = fingerprint.Compute(part)
		return known[id]
	}
}

// applyReach lowers the findings that need a connection nobody outside can make (review.ApplyReach)
// and notes how many: the report says which.
func (r *reviewRun) applyReach(rev *review.Review) {
	if n := review.ApplyReach(rev, r.aud, r.reach, r.cfg.Exposure.LAN); n > 0 {
		r.rec.Add(problem.New(problem.Notice, problem.ReviewReachApplied, "review",
			"%d findings were lowered because the items they affect cannot be reached from the internet", n))
	}
}

func countReview(rec *run.Record, rev *review.Review) {
	for _, k := range []string{"reviewExploitable", "reviewConditional", "reviewConditionalLowerPriority", "reviewNotExploitable", "reviewUnknown", "reviewFalsePositive", "reviewAdded"} {
		rec.Counts[k] = 0
	}
	for _, e := range rev.Findings {
		switch {
		case e.Verdict == review.FalsePositive:
			rec.Counts["reviewFalsePositive"]++
		case e.Exploitability == review.Exploitable:
			rec.Counts["reviewExploitable"]++
		case e.Exploitability == review.Conditional:
			rec.Counts["reviewConditional"]++
			if e.Priority != "now" && e.Priority != "soon" {
				rec.Counts["reviewConditionalLowerPriority"]++
			}
		case e.Exploitability == review.NotExploitable:
			rec.Counts["reviewNotExploitable"]++
		default:
			rec.Counts["reviewUnknown"]++
		}
		if e.Verdict == review.Added {
			rec.Counts["reviewAdded"]++
		}
	}
	rec.Counts["notReviewed"] = len(rev.NotReviewed)
}

func (r *reviewRun) agentName() string {
	if r.cli == "" {
		return ""
	}
	if r.cfg.Review.Model != "" {
		return r.cli + ", model " + r.cfg.Review.Model
	}
	return r.cli
}

func (r *reviewRun) collected(name string) bool {
	if r.idx == nil {
		return false
	}
	for _, c := range r.idx.Collected {
		if c == name {
			return true
		}
	}
	return false
}

func (r *reviewRun) fact(name string, v any) bool {
	if !r.collected(name) {
		return false
	}
	data, err := os.ReadFile(filepath.Join(r.dir, "facts", name))
	return err == nil && json.Unmarshal(data, v) == nil
}

func (r *reviewRun) text(name string) *string {
	if !r.collected(name) {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(r.dir, "facts", name))
	if err != nil {
		return nil
	}
	s := string(data)
	return &s
}
