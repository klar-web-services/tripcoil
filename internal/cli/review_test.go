package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klar-web-services/tripcoil/internal/audit"
	"github.com/klar-web-services/tripcoil/internal/config"
	"github.com/klar-web-services/tripcoil/internal/facts"
	"github.com/klar-web-services/tripcoil/internal/inventory"
	"github.com/klar-web-services/tripcoil/internal/problem"
	"github.com/klar-web-services/tripcoil/internal/review"
	"github.com/klar-web-services/tripcoil/internal/review/reviewtest"
	"github.com/klar-web-services/tripcoil/internal/run"
)

const validReview = `{"summary":"The kernel CVE needs a local user.","coverageNotes":[],"reach":[],"actions":[],"findings":[
{"findingId":"f:0000000000000001","verdict":"confirmed","exploitability":"conditional","priority":"soon","reasoning":"Needs a local user.",
 "evidence":["facts/users.json: alice can log in"],"fix":["pacman -Syu","reboot"],"sources":[],"corrections":[],"item":null,"vulnerability":null}]}`

type fakeAgent struct {
	out    string
	err    error
	calls  *int
	dirs   *[]string
	groups *review.Groups
}

// Start counts a review that asks the agent something. The questions are answered from the whole
// review in out, as a reviewer would answer them one by one.
func (a fakeAgent) Start(_ context.Context, dir string) (review.Session, error) {
	*a.calls++
	if a.dirs != nil {
		*a.dirs = append(*a.dirs, dir)
	}
	if a.groups != nil {
		data, _ := os.ReadFile(filepath.Join(dir, "groups.json"))
		json.Unmarshal(data, a.groups)
	}
	return fakeSession{dir: dir, out: a.out, err: a.err, cli: "claude 2.1.309"}, nil
}

type fakeSession struct {
	dir, out, cli string
	err           error
	warnings      []problem.Problem
}

func (s fakeSession) Ask(_, prompt string, _ []byte) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	if !strings.Contains(s.out, `"findings"`) { // no review to answer from: the CLI's words as they are
		return []byte(s.out), nil
	}
	return reviewtest.Answer(s.dir, prompt, []byte(s.out))
}
func (s fakeSession) Version() string          { return s.cli }
func (s fakeSession) Close() []problem.Problem { return s.warnings }

func reviewDeps(t *testing.T, agent fakeAgent) *deps {
	d := testDeps(t, sampleInventory(), nil)
	d.random = bytes.NewReader([]byte{0, 1, 0, 2, 0, 3, 0, 4})
	clock := time.Date(2026, 11, 14, 6, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }
	d.agent = func(config.Config) review.Agent { return agent }
	return &d
}

func runOnce(t *testing.T, d *deps, args ...string) (int, *run.Record, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := dispatch(append([]string{"run"}, args...), &out, &errb, *d)
	entries, _ := os.ReadDir(filepath.Join(d.stateDir, "runs"))
	var last string
	for _, e := range entries {
		if e.IsDir() && e.Name() > last {
			last = e.Name()
		}
	}
	rec, err := run.ReadRecord(filepath.Join(d.stateDir, "runs", last))
	if err != nil {
		t.Fatalf("%v (stderr %q)", err, errb.String())
	}
	md, _ := os.ReadFile(filepath.Join(d.stateDir, "runs", last, "report.md"))
	advance := d.now().Add(time.Hour)
	d.now = func() time.Time { return advance }
	return code, rec, string(md)
}

func TestRunWithReviewThenCarryForward(t *testing.T) {
	calls := 0
	var groups review.Groups
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls, groups: &groups})
	code, rec, md := runOnce(t, d)
	if len(groups.Groups) != 1 || groups.Groups[0].ID != "kernel:other" || len(groups.Groups[0].Findings) != 1 {
		t.Errorf("groups.json: %+v", groups)
	}
	if code != 0 || !rec.Reviewed || rec.CarriedFrom != "" || rec.Stages["review"] != run.StageOK || rec.Stages["facts"] != run.StageOK || calls != 1 {
		t.Fatalf("exit %d, run.json %+v", code, rec)
	}
	if rec.Fingerprint == "" || rec.Versions["prompt"] != review.PromptVersion || rec.Versions["agentCli"] != "claude 2.1.309" ||
		rec.Counts["reviewConditional"] != 1 || rec.Counts["reviewConditionalLowerPriority"] != 0 || rec.Counts["notReviewed"] != 0 || !rec.ReviewedAt.Equal(time.Date(2026, 11, 14, 6, 0, 0, 0, time.UTC)) {
		t.Errorf("run.json %+v", rec)
	}
	if !strings.HasPrefix(md, "🟠 No issue exploitable now; 1 exploitable under conditions") || !strings.Contains(md, "reviewed by claude 2.1.309") {
		t.Errorf("report:\n%s", md)
	}
	first := rec.RunID
	if target, _ := os.Readlink(filepath.Join(d.stateDir, "runs", "latest-reviewed")); target != first {
		t.Errorf("latest-reviewed -> %q", target)
	}

	code, rec, md = runOnce(t, d)
	if code != 0 || rec.Reviewed || rec.CarriedFrom != first || calls != 1 || rec.Stages["review"] != run.StageOK {
		t.Fatalf("exit %d, calls %d, run.json %+v", code, calls, rec)
	}
	if rec.Versions["agentCli"] != "claude 2.1.309" {
		t.Errorf("a carried review's CLI: %v", rec.Versions)
	}
	if !strings.Contains(md, "review carried forward from 2026-11-14 06:00 UTC (run "+first+")") || !strings.Contains(md, "reviewed by claude 2.1.309") {
		t.Errorf("report:\n%s", md)
	}
	if _, err := review.Load(filepath.Join(d.stateDir, "runs", rec.RunID)); err != nil {
		t.Errorf("the carried review.json: %v", err)
	}
	if target, _ := os.Readlink(filepath.Join(d.stateDir, "runs", "latest-reviewed")); target != first {
		t.Errorf("a carried review moved latest-reviewed to %q", target)
	}

	_, rec, _ = runOnce(t, d, "--force-review")
	if calls != 2 || !rec.Reviewed {
		t.Errorf("--force-review: calls %d, %+v", calls, rec)
	}
}

func TestRunReviewsAgainWhenSomethingChanged(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	runOnce(t, d)
	d.audit = func(context.Context, *inventory.Inventory, string, string, config.Config) *audit.Audit {
		a := sampleAudit(audit.Complete)
		a.Findings[0].Risk = audit.RiskCritical
		return a
	}
	_, rec, _ := runOnce(t, d)
	if calls != 2 || !rec.Reviewed || rec.CarriedFrom != "" {
		t.Errorf("calls %d, %+v", calls, rec)
	}
}

func TestRunNoReview(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	code, rec, md := runOnce(t, d, "--no-review")
	if code != 0 || calls != 0 || rec.Stages["review"] != run.StageSkipped || rec.Fingerprint == "" || !strings.HasPrefix(md, "⚠️ Audit only (--no-review)") {
		t.Errorf("exit %d calls %d %+v\n%s", code, calls, rec, md)
	}
	var out, errb bytes.Buffer
	if code := dispatch([]string{"run", "--no-review", "--force-review"}, &out, &errb, *d); code != 2 {
		t.Errorf("both flags: exit %d", code)
	}
}

func TestRunAgentNone(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	if err := os.WriteFile(d.configPath, []byte("version: 1\nreview:\n  agent: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, rec, md := runOnce(t, d)
	if code != 0 || calls != 0 || rec.Status != run.Complete || !strings.HasPrefix(md, "⚠️ Audit only (review.agent is none)") {
		t.Errorf("exit %d calls %d %+v\n%s", code, calls, rec, md)
	}
}

func TestRunWithoutAgentInThisBuild(t *testing.T) {
	d := testDeps(t, sampleInventory(), nil)
	var out, errb bytes.Buffer
	if code := dispatch([]string{"run"}, &out, &errb, d); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rec := readRecord(t, d.stateDir)
	md, _ := os.ReadFile(filepath.Join(d.stateDir, "runs", runID, "report.md"))
	if rec.Stages["review"] != run.StageSkipped || rec.Status != run.Complete || !strings.HasPrefix(string(md), "⚠️ Audit only (the AI review is not part of this build)") {
		t.Errorf("%+v\n%s", rec, md)
	}
}

func TestRunReviewFailures(t *testing.T) {
	for name, c := range map[string]struct {
		agent fakeAgent
		code  string
	}{
		"timeout":        {fakeAgent{err: &review.Failure{Code: problem.AgentTimeout, Message: "the review ran past review.timeout (1h0m0s)"}}, problem.AgentTimeout},
		"plain error":    {fakeAgent{err: errors.New("exit status 3")}, problem.AgentFailed},
		"invalid output": {fakeAgent{out: `{"summary":"s"}`}, problem.AgentOutputInvalid},
		"not JSON":       {fakeAgent{out: "I cannot help with that."}, problem.AgentOutputInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			c.agent.calls = &calls
			d := reviewDeps(t, c.agent)
			code, rec, md := runOnce(t, d)
			if code != 1 || rec.Status != run.Partial || rec.Stages["review"] != run.StageFailed || len(rec.Errors) != 1 || rec.Errors[0].Code != c.code || rec.Reviewed {
				t.Fatalf("exit %d, %+v", code, rec)
			}
			if !strings.HasPrefix(md, "⚠️ Audit only (AI review failed: "+c.code+"): ") {
				t.Errorf("report:\n%s", md)
			}
			if _, err := os.Lstat(filepath.Join(d.stateDir, "runs", "latest-reviewed")); err == nil {
				t.Error("a failed review set latest-reviewed")
			}
			runOnce(t, d)
			if calls != 2 {
				t.Errorf("calls %d", calls)
			}
		})
	}
}

func TestRunInterruptedDuringReview(t *testing.T) {
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	d.interrupts = func() (context.Context, context.CancelFunc) { return ctx, func() {} }
	d.agent = func(config.Config) review.Agent {
		cancel()
		return fakeAgent{err: errors.New("signal: terminated"), calls: &calls}
	}
	code, rec, _ := runOnce(t, d)
	if code != 2 || rec.Status != run.Interrupted || rec.Stages["review"] != run.StageFailed || rec.Errors[0].Code != problem.Interrupted {
		t.Errorf("exit %d %+v", code, rec)
	}
}

func TestRunFactsWriteFailed(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	d.facts = func(context.Context, *inventory.Inventory, string, config.Config) (*facts.Index, error) {
		return nil, errors.New("no space left on device")
	}
	code, rec, md := runOnce(t, d)
	if code != 2 || rec.Status != run.Failed || rec.Stages["facts"] != run.StageFailed || rec.Errors[0].Code != problem.RunFolderUnwritable {
		t.Errorf("exit %d %+v", code, rec)
	}
	if !strings.Contains(md, "(run failed: RUN_FOLDER_UNWRITABLE)") {
		t.Errorf("report:\n%s", md)
	}
}

type agentFunc func(ctx context.Context, dir string) (output, error)

func (f agentFunc) Start(ctx context.Context, dir string) (review.Session, error) {
	out, err := f(ctx, dir)
	return fakeSession{dir: dir, out: string(out.Data), err: err, cli: out.CLI, warnings: out.Warnings}, nil
}

func TestRunReviewWriteFailed(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{calls: &calls})
	d.agent = func(config.Config) review.Agent {
		return agentFunc(func(_ context.Context, dir string) (output, error) {
			if err := os.MkdirAll(filepath.Join(dir, "review.json", "x"), 0o750); err != nil {
				t.Fatal(err)
			}
			return output{Data: []byte(validReview), CLI: "claude 2.1.309"}, nil
		})
	}
	code, rec, md := runOnce(t, d)
	if code != 2 || rec.Status != run.Failed || rec.Stages["review"] != run.StageFailed || rec.Reviewed ||
		len(rec.Errors) != 1 || rec.Errors[0].Code != problem.RunFolderUnwritable {
		t.Errorf("exit %d %+v", code, rec)
	}
	if !strings.Contains(md, "(run failed: RUN_FOLDER_UNWRITABLE)") {
		t.Errorf("report:\n%s", md)
	}
}

func TestRunCountsMissingFacts(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	d.facts = func(context.Context, *inventory.Inventory, string, config.Config) (*facts.Index, error) {
		return &facts.Index{Collected: []string{}, Missing: []facts.Missing{{Fact: "firewall.txt", Reason: "nft: not permitted"}}}, nil
	}
	code, rec, md := runOnce(t, d)
	if code != 0 || rec.Counts["coverageGaps"] != 1 || !strings.Contains(md, "`FACT_MISSING` facts/firewall.txt: nft: not permitted") {
		t.Errorf("exit %d %+v\n%s", code, rec.Counts, md)
	}
}

func TestRunReviewsAgainWhenUsersChange(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	users := `[{"name":"root","uid":0,"home":"/root","shell":"/bin/bash","password":"none","authorizedKeys":1,"keyFiles":[]}]`
	d.facts = func(_ context.Context, _ *inventory.Inventory, dir string, _ config.Config) (*facts.Index, error) {
		if err := os.MkdirAll(filepath.Join(dir, "facts"), 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "facts", "users.json"), []byte(users), 0o640); err != nil {
			return nil, err
		}
		return &facts.Index{Collected: []string{"users.json"}, Missing: []facts.Missing{}}, nil
	}
	runOnce(t, d)
	_, rec, _ := runOnce(t, d)
	if calls != 1 || rec.CarriedFrom == "" {
		t.Fatalf("unchanged users: calls %d, %+v", calls, rec)
	}
	users = strings.Replace(users, "]", `,{"name":"bob","uid":1001,"home":"/home/bob","shell":"/bin/sh","password":"empty","authorizedKeys":0,"keyFiles":[]}]`, 1)
	_, rec, _ = runOnce(t, d)
	if calls != 2 || !rec.Reviewed {
		t.Errorf("a new user with an empty password: calls %d, %+v", calls, rec)
	}
}

func TestReportJSON(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{out: validReview, calls: &calls})
	var out, errb bytes.Buffer
	if code := dispatch([]string{"report", "--json"}, &out, &errb, *d); code != 2 || !strings.Contains(errb.String(), "No run has finished yet") {
		t.Fatalf("before any run: exit %d %q", code, errb.String())
	}
	_, rec, _ := runOnce(t, d)
	out.Reset()
	if code := dispatch([]string{"report", "--json"}, &out, &errb, *d); code != 0 {
		t.Fatalf("exit %d %q", code, errb.String())
	}
	var got struct {
		Run      run.Record       `json:"run"`
		Summary  string           `json:"summary"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Run.RunID != rec.RunID || got.Summary != "The kernel CVE needs a local user." || len(got.Findings) != 1 ||
		got.Findings[0]["review"].(map[string]any)["exploitability"] != "conditional" {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	if code := dispatch([]string{"report", "--json", "--run", rec.RunID}, &out, &errb, *d); code != 0 || !strings.Contains(out.String(), rec.RunID) {
		t.Errorf("--run: exit %d", code)
	}
	errb.Reset()
	if code := dispatch([]string{"report", "--json", "--run", "20261114T061500Z-0000"}, &out, &errb, *d); code != 2 || !strings.Contains(errb.String(), "has no run.json") {
		t.Errorf("unknown run: exit %d %q", code, errb.String())
	}
}

func TestRunReviewUnsupported(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{calls: &calls})
	d.agent = func(config.Config) review.Agent {
		return agentFunc(func(context.Context, string) (output, error) {
			return output{}, &review.Failure{Code: problem.ReviewUnsupported, Message: "systemd 245 is older than 247, which the review's sandbox needs"}
		})
	}
	code, rec, md := runOnce(t, d)
	if code != 0 || rec.Status != run.Complete || rec.Stages["review"] != run.StageSkipped || len(rec.Errors) != 0 ||
		len(rec.Notices) == 0 || rec.Notices[len(rec.Notices)-1].Code != problem.ReviewUnsupported {
		t.Fatalf("exit %d %+v", code, rec)
	}
	if !strings.HasPrefix(md, "⚠️ Audit only (no AI review: systemd 245 is older than 247, which the review's sandbox needs)") {
		t.Errorf("report:\n%s", md)
	}
}

func TestRunReviewWarningsOnFailure(t *testing.T) {
	calls := 0
	d := reviewDeps(t, fakeAgent{calls: &calls})
	restored := problem.New(problem.Warning, problem.AgentNetworkRestored, "review", "restored")
	d.agent = func(config.Config) review.Agent {
		return agentFunc(func(context.Context, string) (output, error) {
			return output{CLI: "claude 2.1.309", Warnings: []problem.Problem{restored}},
				&review.Failure{Code: problem.AgentTimeout, Message: "the review ran longer than review.timeout (1h0m0s) and was stopped"}
		})
	}
	code, rec, md := runOnce(t, d)
	if code != 1 || rec.Status != run.Partial || !slices.Contains(rec.Warnings, restored) ||
		rec.Errors[0].Code != problem.AgentTimeout || rec.Versions["agentCli"] != "claude 2.1.309" {
		t.Fatalf("exit %d %+v", code, rec)
	}
	if !strings.HasPrefix(md, "⚠️ Audit only (AI review failed: AGENT_TIMEOUT)") {
		t.Errorf("report:\n%s", md)
	}
}

func TestSandboxProbeCommand(t *testing.T) {
	var out, errb bytes.Buffer
	d := testDeps(t, sampleInventory(), nil)
	d.euid = func() int { return 990 }
	missing := filepath.Join(t.TempDir(), "missing")
	if code := dispatch([]string{"sandbox-probe", `{"reads":["` + missing + `"]}`}, &out, &errb, d); code != 0 {
		t.Fatalf("exit %d %q", code, errb.String())
	}
	if !strings.Contains(out.String(), `"blocked":true`) {
		t.Errorf("got %q", out.String())
	}
}

func TestCountReviewLowerPriorityConditional(t *testing.T) {
	rec := &run.Record{Counts: map[string]int{}}
	rev := &review.Review{Findings: []review.Entry{
		{FindingID: "a", Verdict: review.Confirmed, Exploitability: review.Conditional, Priority: "soon"},
		{FindingID: "b", Verdict: review.Confirmed, Exploitability: review.Conditional, Priority: "scheduled"},
		{FindingID: "c", Verdict: review.Confirmed, Exploitability: review.Conditional, Priority: "none"},
		{FindingID: "d", Verdict: review.Confirmed, Exploitability: review.Exploitable, Priority: "none"},
	}}
	countReview(rec, rev)
	if rec.Counts["reviewConditional"] != 3 || rec.Counts["reviewConditionalLowerPriority"] != 2 || rec.Counts["reviewExploitable"] != 1 {
		t.Errorf("%v", rec.Counts)
	}
}

// The reach rule is applied to a fresh review and again to a carried one, so the owner's
// exposure.lan takes effect without a new review.
func TestRunAppliesReach(t *testing.T) {
	calls := 0
	out := strings.Replace(validReview, `"reach":[]`, `"reach":[{"item":"proc:web","from":"lan","via":"direct","evidence":["facts/firewall.txt: no rule for 8080"]}]`, 1)
	out = strings.Replace(out, `"vulnerability":null}`, `"vulnerability":null,"vector":"inbound","reach":null}`, 1)
	d := reviewDeps(t, fakeAgent{out: out, calls: &calls})
	inv := sampleInventory()
	inv.Items = append(inv.Items, inventory.Item{ID: "proc:web", Kind: inventory.KindProcess, Name: "web"})
	d.collect = func(context.Context, string) (*inventory.Inventory, error) { return inv, nil }
	d.audit = func(context.Context, *inventory.Inventory, string, string, config.Config) *audit.Audit {
		a := sampleAudit(audit.Complete)
		a.Findings[0].Items, a.Findings[0].Source = []string{"proc:web"}, ""
		return a
	}
	d.facts = func(_ context.Context, _ *inventory.Inventory, dir string, _ config.Config) (*facts.Index, error) {
		if err := os.MkdirAll(filepath.Join(dir, "facts"), 0o750); err != nil {
			return nil, err
		}
		reach := `{"items":[{"item":"proc:web","default":"lan","via":"direct","sockets":[]}]}`
		if err := os.WriteFile(filepath.Join(dir, "facts", "reach.json"), []byte(reach), 0o640); err != nil {
			return nil, err
		}
		return &facts.Index{Collected: []string{"reach.json"}, Missing: []facts.Missing{}}, nil
	}
	check := func(what string, rec *run.Record, exploitability, priority string) {
		t.Helper()
		rev, err := review.Load(filepath.Join(d.stateDir, "runs", rec.RunID))
		if err != nil {
			t.Fatal(err)
		}
		e := rev.Findings[0]
		noticed := false
		for _, n := range rec.Notices {
			noticed = noticed || n.Code == problem.ReviewReachApplied
		}
		if e.Exploitability != exploitability || e.Priority != priority || e.Adjusted == nil ||
			*e.Adjusted != (review.Adjusted{Exploitability: "conditional", Priority: "soon", Rule: "lan"}) || !noticed || len(rev.Reach) != 1 {
			t.Errorf("%s: %+v, adjusted %+v, noticed %v, reach %+v", what, e, e.Adjusted, noticed, rev.Reach)
		}
	}
	_, rec, _ := runOnce(t, d)
	check("a fresh review", rec, "conditional", "scheduled")
	if rec.Counts["reviewConditionalLowerPriority"] != 1 {
		t.Errorf("counts follow the rule: %+v", rec.Counts)
	}
	_, rec, _ = runOnce(t, d)
	if calls != 1 || rec.CarriedFrom == "" {
		t.Fatalf("the second run carries the review: calls %d", calls)
	}
	check("a carried review", rec, "conditional", "scheduled")
	if err := os.WriteFile(d.configPath, []byte("version: 1\nexposure:\n  lan: trusted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, rec, _ = runOnce(t, d)
	if calls != 1 || rec.CarriedFrom == "" || rec.Counts["reviewNotExploitable"] != 1 {
		t.Fatalf("exposure.lan needs no new review: calls %d, %+v", calls, rec.Counts)
	}
	check("with a trusted LAN", rec, "not_exploitable", "none")
}

// output is what a fake agent function returns: the whole review its questions are answered from.
type output struct {
	Data     []byte
	CLI      string
	Warnings []problem.Problem
}
