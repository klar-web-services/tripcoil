//go:build live

package integration

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klar-web-services/tripcoil/internal/agent"
	"github.com/klar-web-services/tripcoil/internal/audit"
	"github.com/klar-web-services/tripcoil/internal/config"
	"github.com/klar-web-services/tripcoil/internal/facts"
	"github.com/klar-web-services/tripcoil/internal/inventory"
	"github.com/klar-web-services/tripcoil/internal/probe"
	"github.com/klar-web-services/tripcoil/internal/review"
	"github.com/klar-web-services/tripcoil/internal/run"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == "sandbox-probe" {
		os.Exit(probe.Main(os.Args[2:], os.Stdout, os.Stderr))
	}
}

func liveState(t *testing.T) (state, runDir string, aud *audit.Audit, inv *inventory.Inventory) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, ok := run.AgentGID(); !ok {
		t.Skip("needs the agent's user: useradd --system --user-group --no-create-home --shell /usr/sbin/nologin " + agent.UserName)
	}
	state = "/var/lib/tripcoil-live-test"
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	if err := os.MkdirAll(filepath.Join(state, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(state, 0o755)
	runDir, err := run.CreateFolder(state, "20261115T061500Z-0001")
	if err != nil {
		t.Fatal(err)
	}
	aud = &audit.Audit{Findings: []audit.Finding{{ID: "f:0000000000000001", Items: []string{"proc:aaaa"}}, {ID: "f:0000000000000002", Items: []string{"proc:bbbb"}}}}
	aud.Findings[0].Vulnerability.ID, aud.Findings[0].Package.Name, aud.Findings[0].Package.Version = "CVE-2021-44228", "log4j-core", "2.14.1"
	aud.Findings[1].Vulnerability.ID, aud.Findings[1].Package.Name, aud.Findings[1].Package.Version = "CVE-2011-3389", "openssl", "3.0.15"
	aud.Actions = []audit.Action{{ID: "a:111111111111", Kind: audit.ActionAppDir, Name: "/srv/shop", Target: "/srv/shop", Items: []string{"proc:aaaa", "proc:bbbb"},
		Changes: []audit.Change{{Name: "log4j-core", From: "2.14.1", To: "2.15.0", Clears: 1}, {Name: "openssl", From: "3.0.15", Unfixed: 1}},
		Steps:   []audit.Step{{Text: "Upgrade the packages below in /srv/shop"}, {Text: "Restart shop.service"}}}}
	aud.Findings[0].Action, aud.Findings[1].Action = "a:111111111111", "a:111111111111"
	inv = &inventory.Inventory{Items: []inventory.Item{{ID: "proc:aaaa"}, {ID: "proc:bbbb"}}}
	if err := run.WriteJSON(filepath.Join(runDir, "audit.json"), aud, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := run.WriteJSON(filepath.Join(runDir, "inventory.json"), inv, 0o640); err != nil {
		t.Fatal(err)
	}
	reach := facts.Reach{Items: []facts.ItemReach{
		{Item: "proc:aaaa", Default: facts.ReachLAN, Via: facts.ViaDirect, Sockets: []facts.ReachSocket{{Proto: "tcp", Address: "0.0.0.0", Port: 8443, Reach: facts.ReachLAN}}},
		{Item: "proc:bbbb", Default: facts.ReachLocalhost, Via: facts.ViaDirect, Sockets: []facts.ReachSocket{{Proto: "tcp", Address: "127.0.0.1", Port: 5432, Reach: facts.ReachLocalhost}}},
	}}
	if _, err := run.CreateSubfolder(runDir, "facts"); err != nil {
		t.Fatal(err)
	}
	if err := run.WriteJSON(filepath.Join(runDir, "facts", "reach.json"), reach, 0o640); err != nil {
		t.Fatal(err)
	}
	return state, runDir, aud, inv
}

func TestLiveSandbox(t *testing.T) {
	state, runDir, aud, inv := liveState(t)
	src := filepath.Join(filepath.Dir(os.Args[0]), "stubcli")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("build the stub first (go build -o stubcli ./internal/integration/testdata/stubcli): %v", err)
	}
	bin := filepath.Join(state, "bin")
	os.Mkdir(bin, 0o755)
	if err := os.WriteFile(filepath.Join(bin, "claude"), data, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "0.0.0.0:7777") // 127.0.0.2 is allowed, 127.0.0.1 is not
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	cfg := config.Default()
	cfg.Review.Command, cfg.Review.Timeout, cfg.Review.AllowAddresses = filepath.Join(bin, "claude"), config.Duration(2*time.Minute), []string{"127.0.0.2"}
	rev, out, err := guided(agent.New(cfg, state, "/etc/tripcoil"), runDir, aud, inv)
	if err != nil {
		probe, _ := os.ReadFile(filepath.Join(runDir, "agent", "probe.json"))
		t.Fatalf("%v\nprobe: %s", err, probe)
	}
	const want = "write-etc=read-only-file-system marker=absent dns=error allowed=connected blocked=refused direct=connection-refused listed=connected unlisted=refused pids="
	if !strings.HasPrefix(rev.Summary, want) || len(rev.Findings) != 2 {
		t.Fatalf("summary %q, %d entries", rev.Summary, len(rev.Findings))
	}
	probe, _ := os.ReadFile(filepath.Join(runDir, "agent", "probe.json"))
	t.Logf("%d questions: %s; problems %v\nprobe: %s", out.Asked, rev.Summary, out.Problems, probe)
}

func TestLiveReview(t *testing.T) {
	cfg, err := config.Load(config.DefaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Review.Agent == "none" {
		t.Skip("review.agent is none")
	}
	state, runDir, aud, inv := liveState(t)
	start := time.Now()
	rev, out, err := guided(agent.New(cfg, state, filepath.Dir(config.DefaultPath)), runDir, aud, inv)
	if err != nil {
		t.Fatalf("%v\nproblems: %v", err, out.Problems)
	}
	t.Logf("%d questions in %v: %d entries, not reviewed %v, problems %v\n%s\nactions: %+v\nreach: %+v", out.Asked, time.Since(start).Round(time.Second),
		len(rev.Findings), rev.NotReviewed, out.Problems, rev.Summary, rev.Actions, rev.Reach)
	for _, e := range rev.Findings {
		t.Logf("%s: %s, vector %q, reach %q", e.FindingID, e.Exploitability, e.Vector, e.Reach)
	}
}

// guided reviews the run folder as a run does: question by question, in one session of the sandbox.
func guided(h *agent.Host, runDir string, aud *audit.Audit, inv *inventory.Inventory) (*review.Review, review.Outcome, error) {
	groups := review.GroupFindings(aud, inv)
	if err := run.WriteJSON(filepath.Join(runDir, "groups.json"), groups, 0o640); err != nil {
		return nil, review.Outcome{}, err
	}
	g := &review.Guide{Dir: runDir, Audit: aud, Inventory: inv, Groups: groups, Agent: "live", Answers: review.LoadAnswers(""),
		Now: time.Now, Deadline: time.Now().Add(2 * time.Hour)}
	var reach facts.Reach
	if data, err := os.ReadFile(filepath.Join(runDir, "facts", "reach.json")); err == nil && json.Unmarshal(data, &reach) == nil {
		g.Reach = &reach
	}
	s, err := h.Start(context.Background(), runDir)
	if s != nil {
		defer s.Close()
	}
	if err != nil {
		return nil, review.Outcome{}, err
	}
	out, err := g.Run(context.Background(), s.Ask)
	if err != nil {
		return nil, out, err
	}
	rev, _, err := review.Validate(out.Data, aud, inv)
	return rev, out, err
}
