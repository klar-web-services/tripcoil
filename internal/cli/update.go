package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/klar-web-services/tripcoil"
	"github.com/klar-web-services/tripcoil/internal/buildinfo"
	"github.com/klar-web-services/tripcoil/internal/selfupdate"
	"github.com/klar-web-services/tripcoil/internal/setup"
)

const updateUsage = `Usage: tripcoil update

Update tripcoil to the latest release, as root, in the folder it is installed in. It checks the
release's signature, then runs the installer that came with this version, which checks the
download's SHA-256 checksum. A running service is then restarted; when a run is in progress,
update asks before it interrupts it.
`

// updatedEnv is set for the new version that a run or the daemon starts after an update, so it
// does not look for an update again.
const updatedEnv = "TRIPCOIL_UPDATED"

func runUpdate(args []string, stdout, stderr io.Writer, d deps) int {
	fs := flag.NewFlagSet("tripcoil update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, updateUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tripcoil update: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if d.euid() != 0 {
		fmt.Fprintf(stderr, "tripcoil update must run as root (try: sudo tripcoil update)\n")
		return 2
	}
	if err := d.update(stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "tripcoil update: %v\n", err)
		return 1
	}
	return 0
}

func updateHost(stdout, stderr io.Writer) error {
	exe, err := ownBinary()
	if err != nil {
		return err
	}
	c := releaseClient()
	ctx := context.Background()
	latest, err := c.Latest(ctx)
	if err != nil {
		return err
	}
	if msg := updateSkip(buildinfo.Version, latest); msg != "" {
		fmt.Fprintln(stdout, msg)
		return nil
	}
	rel, err := c.Signed(ctx, latest, selfupdate.Asset())
	if err != nil {
		return err
	}
	changed, err := installLatest(tripcoil.InstallScript, exe, buildinfo.Version, rel, stdout, stderr)
	if err != nil || !changed {
		return err
	}
	return setup.NewHost(exe, os.Stdin, stdout).RestartUpdated(StateDir)
}

// autoUpdateHost installs a newer signed release of the same major version before a run and
// reports whether it replaced the binary. Every failure only warns: the run goes on.
func autoUpdateHost(ctx context.Context, stdout, stderr io.Writer) bool {
	warn := func(err error) bool {
		fmt.Fprintf(stderr, "tripcoil: no update, this run uses %s: %v\n", buildinfo.Version, err)
		return false
	}
	exe, err := ownBinary()
	if err != nil {
		return warn(err)
	}
	c := releaseClient()
	latest, err := c.Latest(ctx)
	if err != nil {
		return warn(err)
	}
	switch d, _ := selfupdate.Decide(buildinfo.Version, latest); d {
	case selfupdate.Current:
		return false
	case selfupdate.NewMajor:
		fmt.Fprintf(stderr, "tripcoil: %s is out; a new major version is not installed automatically: tripcoil update\n", latest)
		return false
	}
	rel, err := c.Signed(ctx, latest, selfupdate.Asset())
	if err != nil {
		return warn(err)
	}
	changed, err := installLatest(tripcoil.InstallScript, exe, buildinfo.Version, rel, stdout, stderr)
	if err != nil {
		return warn(err)
	}
	return changed
}

// updateSkip says why update leaves the binary alone: it is the latest release, or newer, so
// a latest pointing back at an older release cannot downgrade it. A development build is replaced.
func updateSkip(current, latest string) string {
	if latest == current {
		return fmt.Sprintf("tripcoil %s is already up to date.", latest)
	}
	if d, _ := selfupdate.Decide(current, latest); d == selfupdate.Current && selfupdate.IsRelease(current) {
		return fmt.Sprintf("tripcoil %s is newer than the latest release, %s, so nothing changed.", current, latest)
	}
	return ""
}

// latestHost reads the latest release's version, which a run records so status can say an update is out.
func latestHost(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return releaseClient().Latest(ctx)
}

// updateNote says that a newer release is out, or nothing.
func updateNote(current, latest, sudo string) string {
	switch d, _ := selfupdate.Decide(current, latest); d {
	case selfupdate.Update:
		return fmt.Sprintf("tripcoil %s is out (this is %s): %stripcoil update", latest, current, sudo)
	case selfupdate.NewMajor:
		return fmt.Sprintf("tripcoil %s, a new major version, is out (this is %s): %stripcoil update", latest, current, sudo)
	}
	return ""
}

// reexec replaces this process with the binary now installed, with the same arguments.
func reexec() error {
	exe, err := ownBinary()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, append(os.Environ(), updatedEnv+"=1"))
}

func ownBinary() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("cannot find Tripcoil's own binary: %v", err)
	}
	return exe, nil
}

func releaseClient() selfupdate.Client {
	return selfupdate.Client{HTTP: &http.Client{Timeout: 30 * time.Second}, Base: selfupdate.Base(), Key: selfupdate.PublicKey()}
}

func installLatest(script []byte, exe, version string, rel selfupdate.Release, stdout, stderr io.Writer) (changed bool, err error) {
	if filepath.Base(exe) != "tripcoil" {
		return false, fmt.Errorf("%s is not named tripcoil, so the installer cannot replace it", exe)
	}
	before, err := os.Stat(exe)
	if err != nil {
		return false, err
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = bytes.NewReader(script)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = append(os.Environ(), "TRIPCOIL_INSTALL_DIR="+filepath.Dir(exe), "TRIPCOIL_UPDATE_FROM="+version,
		"TRIPCOIL_VERSION="+rel.Version, "TRIPCOIL_SHA256="+rel.SHA256)
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return false, errors.New("nothing was updated")
		}
		return false, err
	}
	after, err := os.Stat(exe)
	if err != nil {
		return false, err
	}
	return !os.SameFile(before, after), nil
}
