package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/klar-web-services/tripcoil/internal/agentnet"
	"github.com/klar-web-services/tripcoil/internal/config"
	"github.com/klar-web-services/tripcoil/internal/inventory"
	"github.com/klar-web-services/tripcoil/internal/probe"
	"github.com/klar-web-services/tripcoil/internal/problem"
	"github.com/klar-web-services/tripcoil/internal/review"
	"github.com/klar-web-services/tripcoil/internal/run"
	"github.com/klar-web-services/tripcoil/internal/sandbox"
)

const UserName = "tripcoil-agent"

type Host struct {
	cfg       config.Config
	stateDir  string
	configDir string
	d         deps
}

type deps struct {
	platform func() (sandbox.Sandbox, func() error, error)
	user     func() (sandbox.User, error)
	findCLI  func(command, name string) (string, error)
	apply    func(agentnet.Policy) error
	present  func() (bool, error)
	remove   func() error
	own      func() ([]netip.Addr, error)
	resolv   string
	exe      func() (string, error)
	watch    time.Duration
	now      func() time.Time
	mount    func(home string, size int64, uid, gid uint32) error
	unmount  func(home string)
	kernel   func() (running string, installed []string)
}

func New(cfg config.Config, stateDir, configDir string) *Host {
	return &Host{cfg: cfg, stateDir: stateDir, configDir: configDir, d: deps{
		platform: hostPlatform, user: LookupUser, findCLI: FindCLI,
		apply: agentnet.Apply, present: agentnet.Present, remove: agentnet.Delete, own: agentnet.OwnAddrs,
		resolv: "/etc/resolv.conf", exe: os.Executable, watch: 5 * time.Second, now: time.Now, mount: mountHome, unmount: unmountHome,
		kernel: func() (string, []string) { return inventory.ReplacedKernel("/") },
	}}
}

const probeTimeout = 2 * time.Minute

// Start opens the session of a run's review.
func (h *Host) Start(ctx context.Context, runDir string) (review.Session, error) {
	s, err := h.Open(ctx, runDir, filepath.Base(runDir))
	if s == nil {
		return nil, err
	}
	return s, err
}

func (s *Session) Version() string { return s.CLI }

// Ask puts one question of a guided review to the agent, in the sandbox of a review that Open
// prepared for this run folder.
func (s *Session) Ask(name, prompt string, schema []byte) ([]byte, error) {
	data, _, err := s.ask(name, prompt, schema)
	return data, err
}

const (
	checkPrompt = "This is a connectivity check. Do not use any tools. Reply with ok set to true."
	checkSchema = `{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}`
)

func (h *Host) Check(ctx context.Context, runDir string) (string, error) {
	s, err := h.Open(ctx, runDir, "doctor")
	if s == nil {
		return "", err
	}
	defer s.Close()
	if err != nil {
		return s.CLI, err
	}
	data, _, err := s.ask("agent", checkPrompt, []byte(checkSchema))
	if err != nil {
		return s.CLI, err
	}
	var r struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(data, &r) != nil || !r.OK {
		return s.CLI, fail(problem.AgentOutputInvalid, "the CLI answered the check with %q instead of {\"ok\":true}", lastLine(data))
	}
	return s.CLI, nil
}

// Session is the sandbox prepared for one review: the agent's user, its network table, and the
// probe that showed the sandbox holds. Each question runs the CLI anew in an emptied home, so no
// question sees what an earlier one left. Close it, whatever Open returned.
type Session struct {
	h        *Host
	ad       Adapter
	sb       sandbox.Sandbox
	base     sandbox.Spec
	cli, id  string
	agentDir string
	home     string
	size     int64
	parent   context.Context
	ctx      context.Context
	// until is when the review's time (review.timeout) is up: no question runs past it.
	until    time.Time
	closers  []func()
	warnings func() []problem.Problem
	left     []problem.Problem
	asked    bool
	// CLI is the agent CLI and its version.
	CLI string
}

// Close ends the review's sandbox and returns what went wrong beside the answers.
func (s *Session) Close() []problem.Problem {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
	s.closers = nil
	var out []problem.Problem
	if s.warnings != nil {
		out = s.warnings()
	}
	return append(out, s.left...)
}

func (s *Session) stopped(err error) error {
	if s.parent.Err() != nil {
		return s.parent.Err()
	}
	if c := context.Cause(s.ctx); c != nil {
		return c
	}
	return err
}

// Open returns a nil session only when nothing was started.
func (h *Host) Open(ctx context.Context, runDir, name string) (*Session, error) {
	ad := For(h.cfg.Review.Agent)
	sb, stopLeftovers, err := h.d.platform()
	if err != nil {
		return nil, err
	}
	cli, err := h.d.findCLI(h.cfg.Review.Command, h.cfg.Review.Agent)
	if err != nil {
		return nil, fail(problem.AgentMissing, "%v", err)
	}
	u, err := h.d.user()
	if err != nil {
		return nil, fail(problem.AgentSandbox, "%v", err)
	}
	if stopLeftovers != nil {
		if err := stopLeftovers(); err != nil {
			return nil, fail(problem.AgentSandbox, "%v", err)
		}
	}
	agentDir := filepath.Join(runDir, "agent")
	if err := os.Mkdir(agentDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, &review.Failure{Code: problem.RunFolderUnwritable, Message: err.Error()}
	}
	base := sandbox.Spec{StateDir: h.stateDir, ConfigDir: h.configDir, RunDir: runDir, User: u, EnvFile: h.cfg.Review.EnvFile,
		MemoryMax: h.cfg.Review.MemoryMax, CPUQuota: h.cfg.Review.CPUQuota}
	// The home is a tmpfs of at most review.memoryMax, whose pages count against the agent's
	// memory cap: on the state folder's disk, the agent could fill the host's disk.
	size, err := sandbox.Bytes(h.cfg.Review.MemoryMax)
	if err != nil {
		return nil, fail(problem.AgentSandbox, "%v", err)
	}
	s := &Session{h: h, ad: ad, sb: sb, base: base, cli: cli, id: name, agentDir: agentDir, home: base.Home(), size: size, parent: ctx, ctx: ctx,
		until: h.d.now().Add(time.Duration(h.cfg.Review.Timeout))}
	if err := s.resetHome(); err != nil {
		h.d.unmount(s.home)
		return nil, err
	}
	s.closers = append(s.closers, func() {
		h.d.unmount(s.home)
		os.RemoveAll(s.home)
	})

	policy, err := h.policy(u)
	if err != nil {
		return s, fail(problem.AgentSandbox, "%v", err)
	}
	if err := h.d.apply(policy); err != nil {
		// The kernel answers ENOENT for an expression whose module it cannot load.
		if running, installed := h.d.kernel(); errors.Is(err, syscall.ENOENT) && len(installed) > 0 {
			return s, fail(problem.KernelRebootRequired, "the running kernel %s was replaced by an update (installed: %s), so the modules the agent's network table needs cannot load: reboot the machine",
				running, strings.Join(installed, ", "))
		}
		return s, fail(problem.AgentSandbox, "cannot write the agent's network table (nftables): %v", err)
	}
	s.closers = append(s.closers, func() {
		// No unit of this review may outlive its network table: one that cannot be stopped keeps it.
		if stopLeftovers != nil {
			if err := stopLeftovers(); err != nil {
				s.left = append(s.left, problem.New(problem.Warning, problem.AgentUnitLeft, "review",
					"a unit of the review could not be stopped, so the agent's network table stays in place: %v", err))
				return
			}
		}
		h.d.remove()
	})
	rctx, cancel := context.WithCancelCause(ctx)
	s.ctx = rctx
	s.warnings = h.watchNetwork(rctx, cancel, policy)
	s.closers = append(s.closers, func() { cancel(nil) })

	if err := h.probe(rctx, sb, base, name, agentDir, policy); err != nil {
		return s, s.stopped(err)
	}
	var ver, verErr tail
	vs := base
	vs.Name, vs.Command, vs.Timeout, vs.Env, vs.Stdout, vs.Stderr = name+"-version", []string{cli, "--version"}, probeTimeout, ad.Env(), &ver, &verErr
	vres, err := sb.Run(rctx, vs)
	switch {
	case err != nil:
		return s, s.stopped(fail(problem.AgentFailed, "cannot run %s --version: %v", cli, err))
	case vres.TimedOut || vres.ExitCode != 0:
		return s, fail(problem.AgentFailed, "%s --version failed (exit %d): %s", cli, vres.ExitCode, lastLine(append(verErr.b, ver.b...)))
	}
	s.CLI = ad.Version(ver.b)
	return s, nil
}

func (s *Session) resetHome() error {
	h := s.h
	h.d.unmount(s.home)
	mount := func(dir string) error { return h.d.mount(dir, s.size, s.base.User.UID, s.base.User.GID) }
	if err := ResetHome(s.home, filepath.Join(h.configDir, "agent-home"), int(s.base.User.UID), int(s.base.User.GID), mount); err != nil {
		return fail(problem.AgentSandbox, "cannot prepare the agent's home %s: %v", s.home, err)
	}
	return nil
}

// ask runs the CLI on one prompt. ran says that the CLI ran to its end, whatever it answered.
func (s *Session) ask(name, prompt string, schema []byte) (_ []byte, ran bool, _ error) {
	h, ad := s.h, s.ad
	left := s.until.Sub(h.d.now())
	if left <= 0 {
		return nil, false, fail(problem.AgentTimeout, "the review ran longer than review.timeout (%s) and was stopped", h.cfg.Review.Timeout.Std())
	}
	if s.asked {
		if err := s.resetHome(); err != nil {
			return nil, false, err
		}
	}
	s.asked = true
	// The adapter's files go in before anything runs as the agent, so no link or pipe it made
	// can be in their way.
	in := Inputs{Prompt: prompt, Schema: schema, Home: s.home, Model: h.cfg.Review.Model, Extra: h.cfg.Review.ExtraArgs}
	for file, data := range ad.Files(in) {
		if err := writeNew(filepath.Join(s.home, file), data); err != nil {
			return nil, false, fail(problem.AgentSandbox, "cannot prepare the agent's home: %v", err)
		}
	}
	prefix := ""
	if name != "agent" {
		prefix = name + "."
	}
	stdout, err := os.OpenFile(filepath.Join(s.agentDir, prefix+"stdout"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, false, &review.Failure{Code: problem.RunFolderUnwritable, Message: err.Error()}
	}
	defer stdout.Close()
	stderr, err := os.OpenFile(filepath.Join(s.agentDir, prefix+"stderr"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, false, &review.Failure{Code: problem.RunFolderUnwritable, Message: err.Error()}
	}
	defer stderr.Close()
	var outBuf bytes.Buffer
	var errTail tail
	outCap := &capped{w: io.MultiWriter(stdout, &outBuf), left: review.MaxOutput}
	rs := s.base
	unit := s.id + "-agent"
	if name != "agent" {
		unit = s.id + "-" + name + "-agent"
	}
	rs.Name, rs.Command, rs.Timeout, rs.Env = unit, append([]string{s.cli}, ad.Args(in)...), left, ad.Env()
	rs.Stdout, rs.Stderr = outCap, io.MultiWriter(&capped{w: stderr, left: review.MaxOutput}, &errTail)
	if context.Cause(s.ctx) != nil {
		return nil, false, s.stopped(nil)
	}
	res, err := s.sb.Run(s.ctx, rs)
	switch {
	case err != nil:
		return nil, false, s.stopped(fail(problem.AgentFailed, "cannot run %s: %v", s.cli, err))
	case context.Cause(s.ctx) != nil:
		return nil, true, s.stopped(nil)
	case res.TimedOut:
		return nil, true, fail(problem.AgentTimeout, "the review ran longer than review.timeout (%s) and was stopped", h.cfg.Review.Timeout.Std())
	case outCap.over:
		return nil, true, fail(problem.AgentOutputInvalid, "%s printed more than %d MiB", s.cli, review.MaxOutput>>20)
	}
	data, err := ad.Parse(outBuf.Bytes(), errTail.b, res.ExitCode)
	return data, true, err
}

func (h *Host) policy(u sandbox.User) (agentnet.Policy, error) {
	own, err := h.d.own()
	if err != nil {
		return agentnet.Policy{}, fmt.Errorf("cannot list the host's addresses: %v", err)
	}
	conf, err := os.ReadFile(h.d.resolv)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return agentnet.Policy{}, err
	}
	return agentnet.Policy{UID: u.UID, Nameservers: agentnet.Nameservers(conf), Allow: agentnet.ParseAllow(h.cfg.Review.AllowAddresses), Own: own}, nil
}

func (h *Host) probe(ctx context.Context, sb sandbox.Sandbox, base sandbox.Spec, id, agentDir string, policy agentnet.Policy) error {
	exe, err := h.d.exe()
	if err != nil {
		return fail(problem.AgentSandbox, "cannot find Tripcoil's own binary for the probe: %v", err)
	}
	// A copy in the state folder, which the sandbox shows: Tripcoil may run from a folder it hides.
	bin := filepath.Join(h.stateDir, "sandbox-probe")
	if err := copyBinary(exe, bin); err != nil {
		return fail(problem.AgentSandbox, "cannot copy Tripcoil's binary for the probe: %v", err)
	}
	defer os.Remove(bin)
	setup, err := probe.Prepare(h.stateDir, h.configDir, base.RunDir, base.Home(), int(base.User.UID), int(base.User.GID), policy.Own, policy.Nameservers)
	if err != nil {
		return fail(problem.AgentSandbox, "cannot prepare the sandbox probe: %v", err)
	}
	defer setup.Close()
	args, _ := json.Marshal(setup.Args)
	var stdout, stderr tail
	s := base
	s.Name, s.Command, s.Timeout, s.Stdout, s.Stderr = id+"-probe", []string{bin, "sandbox-probe", string(args)}, probeTimeout, &stdout, &stderr
	res, err := sb.Run(ctx, s)
	os.WriteFile(filepath.Join(agentDir, "probe.json"), stdout.b, 0o600)
	if err != nil {
		return fail(problem.AgentSandbox, "cannot start the sandbox: %v", err)
	}
	fails := append(probe.Failures(setup.Args, stdout.b), setup.Leaked()...)
	if len(fails) > 0 {
		msg := "the sandbox does not hold: " + strings.Join(fails, "; ")
		if res.ExitCode != 0 || res.TimedOut {
			msg += fmt.Sprintf(" (the probe exited with %d: %s)", res.ExitCode, lastLine(stderr.b))
		}
		return fail(problem.AgentSandbox, "%s", msg)
	}
	return nil
}

func (h *Host) watchNetwork(ctx context.Context, stop context.CancelCauseFunc, p agentnet.Policy) func() []problem.Problem {
	wctx, wcancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var warns []problem.Problem
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(h.d.watch)
		defer t.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-t.C:
			}
			if ok, err := h.d.present(); err == nil && ok {
				continue
			}
			if err := h.d.apply(p); err != nil {
				stop(fail(problem.AgentSandbox, "the agent's network table was removed and could not be restored: %v", err))
				return
			}
			mu.Lock()
			warns = append(warns, problem.New(problem.Warning, problem.AgentNetworkRestored, "review",
				"the agent's network table was removed during the review (by a firewall reload?) and was restored"))
			mu.Unlock()
		}
	}()
	return func() []problem.Problem {
		wcancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		return warns
	}
}

// hostPlatform picks the sandbox: a transient unit when systemd is the init system (247 or
// later), bubblewrap with cgroup v2 otherwise.
func hostPlatform() (sandbox.Sandbox, func() error, error) {
	if sandbox.Booted() {
		systemctl, err1 := LookPath("systemctl")
		systemdRun, err2 := LookPath("systemd-run")
		if err := errors.Join(err1, err2); err != nil {
			return nil, nil, fail(problem.AgentSandbox, "%v", err)
		}
		vout, err := exec.Command(systemctl, "--version").Output()
		if err != nil {
			return nil, nil, fail(problem.AgentSandbox, "systemctl --version: %v", err)
		}
		v, err := sandbox.SystemdVersion(vout)
		if err != nil {
			return nil, nil, fail(problem.AgentSandbox, "%v", err)
		}
		if v < sandbox.MinSystemd {
			return nil, nil, fail(problem.ReviewUnsupported, "systemd %d is older than %d, which the review's sandbox needs", v, sandbox.MinSystemd)
		}
		s := sandbox.Systemd{SystemdRun: systemdRun, Systemctl: systemctl}
		return s, s.StopLeftovers, nil
	}
	bwrap, err := LookPath("bwrap")
	if err != nil {
		return nil, nil, fail(problem.AgentSandbox, "bubblewrap is not installed (on Alpine: apk add bubblewrap)")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return nil, nil, fail(problem.AgentSandbox, "the review's sandbox needs cgroup v2 mounted at /sys/fs/cgroup")
	}
	return sandbox.Bwrap{Bwrap: bwrap, CgroupRoot: "/sys/fs/cgroup"}, nil, nil
}

func mountHome(home string, size int64, uid, gid uint32) error {
	return unix.Mount("tmpfs", home, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV,
		fmt.Sprintf("size=%d,mode=0700,uid=%d,gid=%d", size, uid, gid))
}

func unmountHome(home string) {
	for range 10 {
		if unix.Unmount(home, unix.MNT_DETACH) != nil {
			return
		}
	}
}

func LookPath(name string) (string, error) {
	for _, dir := range filepath.SplitList(sandbox.Path) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed on %s", name, sandbox.Path)
}

func LookupUser() (sandbox.User, error) {
	hint := "create it with: useradd --system --user-group --no-create-home --shell /usr/sbin/nologin " + UserName
	u, err := user.Lookup(UserName)
	if err != nil {
		return sandbox.User{}, fmt.Errorf("the user %s does not exist; %s", UserName, hint)
	}
	gid, ok := run.AgentGID()
	if !ok {
		return sandbox.User{}, fmt.Errorf("the group %s does not exist; %s", run.AgentGroup, hint)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil || uid == 0 {
		return sandbox.User{}, fmt.Errorf("the user %s has the unusable UID %s", UserName, u.Uid)
	}
	return sandbox.User{Name: UserName, UID: uint32(uid), GID: uint32(gid)}, nil
}

func copyBinary(src, dst string) error {
	os.Remove(dst)
	if err := copyFile(src, dst, 0o755); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type capped struct {
	w    io.Writer
	left int64
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if int64(len(p)) > c.left {
		p, c.over = p[:c.left], true
	}
	c.left -= int64(len(p))
	if len(p) > 0 {
		if _, err := c.w.Write(p); err != nil {
			return 0, err
		}
	}
	return n, nil
}

type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 64<<10 {
		t.b = t.b[len(t.b)-64<<10:]
	}
	return len(p), nil
}
