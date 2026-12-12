package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klar-web-services/tripcoil/internal/selfupdate"
)

func TestUpdateCommand(t *testing.T) {
	d := testDeps(t, nil, nil)
	d.update = func(stdout, stderr io.Writer) error { io.WriteString(stdout, "Installed tripcoil 9.8.7\n"); return nil }
	var out, errb bytes.Buffer
	if code := dispatch([]string{"update"}, &out, &errb, d); code != 0 || out.String() != "Installed tripcoil 9.8.7\n" || errb.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
	d.update = func(io.Writer, io.Writer) error { return errors.New("nothing was updated") }
	if code := dispatch([]string{"update"}, &out, &errb, d); code != 1 || errb.String() != "tripcoil update: nothing was updated\n" {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestUpdateRefusals(t *testing.T) {
	d := testDeps(t, nil, nil)
	d.update = func(io.Writer, io.Writer) error { t.Fatal("update must not run"); return nil }
	for _, c := range []struct {
		args []string
		euid int
		msg  string
	}{
		{[]string{"update", "now"}, 0, `unexpected argument "now"`},
		{[]string{"update"}, 1000, "tripcoil update must run as root (try: sudo tripcoil update)"},
		{[]string{"update", "-h"}, 0, "Usage: tripcoil update\n"},
	} {
		d.euid = func() int { return c.euid }
		var out, errb bytes.Buffer
		want := 2
		if c.args[len(c.args)-1] == "-h" {
			want = 0
		}
		if code := dispatch(c.args, &out, &errb, d); code != want || !strings.Contains(errb.String(), c.msg) {
			t.Errorf("%q: exit %d, stderr %q", c.args, code, errb.String())
		}
	}
	var out bytes.Buffer
	dispatch([]string{"help"}, &out, &out, d)
	if !strings.Contains(out.String(), "\n  tripcoil update          Update to the latest release and restart the service (as root)\n") {
		t.Errorf("usage:\n%s", out.String())
	}
}

func TestInstallLatest(t *testing.T) {
	const replace = `printf 'dir=%s from=%s version=%s sha=%s\n' "$TRIPCOIL_INSTALL_DIR" "$TRIPCOIL_UPDATE_FROM" "$TRIPCOIL_VERSION" "$TRIPCOIL_SHA256"
printf new > "$TRIPCOIL_INSTALL_DIR/.new" && mv "$TRIPCOIL_INSTALL_DIR/.new" "$TRIPCOIL_INSTALL_DIR/tripcoil"`
	t.Setenv("TRIPCOIL_INSTALL_DIR", "/elsewhere")
	for _, c := range []struct {
		name, base, script string
		changed            bool
		err, out, errOut   string
	}{
		{"replaced", "tripcoil", replace, true, "", "dir=%s from=1.0.3 version=1.0.4 sha=abc\n", ""},
		{"up to date", "tripcoil", "echo same", false, "", "same\n", ""},
		{"installer fails", "tripcoil", "echo broken >&2; exit 1", false, "nothing was updated", "", "broken\n"},
		{"renamed binary", "tc", replace, false, "is not named tripcoil, so the installer cannot replace it", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, c.base)
			if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
				t.Fatal(err)
			}
			var out, errb bytes.Buffer
			changed, err := installLatest([]byte(c.script), exe, "1.0.3", selfupdate.Release{Version: "1.0.4", SHA256: "abc"}, &out, &errb)
			if changed != c.changed || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
				t.Fatalf("changed %v, error %v", changed, err)
			}
			if want := strings.ReplaceAll(c.out, "%s", dir); out.String() != want || errb.String() != c.errOut {
				t.Errorf("stdout %q, want %q; stderr %q, want %q", out.String(), want, errb.String(), c.errOut)
			}
			want := "old"
			if c.changed {
				want = "new"
			}
			if got, _ := os.ReadFile(exe); string(got) != want {
				t.Errorf("binary holds %q, want %q", got, want)
			}
		})
	}
}

func TestRunUpdatesFirst(t *testing.T) {
	for _, c := range []struct {
		name, config, env string
		check, reexec     bool
	}{
		{"updated", "version: 1\nautoUpdate: true\n", "", true, true},
		{"up to date", "version: 1\nautoUpdate: true\n", "", true, false},
		{"off by default", "version: 1\n", "", false, false},
		{"turned off", "version: 1\nautoUpdate: false\n", "", false, false},
		{"the new version", "version: 1\nautoUpdate: true\n", updatedEnv, false, false},
		{"in the scope", "version: 1\nautoUpdate: true\n", scopeEnv, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := testDeps(t, sampleInventory(), nil)
			if err := os.WriteFile(d.configPath, []byte(c.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if c.env != "" {
				t.Setenv(c.env, "1")
			}
			checked, reexeced := false, false
			d.autoUpdate = func(context.Context, io.Writer, io.Writer) bool { checked = true; return c.reexec }
			d.reexec = func() error { reexeced = true; return errors.New("exec failed") }
			var out, errb bytes.Buffer
			if code := dispatch([]string{"run", "--no-review"}, &out, &errb, d); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errb.String())
			}
			if checked != c.check || reexeced != c.reexec {
				t.Fatalf("checked %v, reexec %v", checked, reexeced)
			}
			if c.reexec && !strings.Contains(errb.String(), "cannot start the new version, so this run uses") {
				t.Errorf("stderr %q", errb.String())
			}
			if os.Getenv(updatedEnv) != "" {
				t.Errorf("%s stays set for what the run starts", updatedEnv)
			}
		})
	}
}

func TestDaemonUpdatesBeforeEachRun(t *testing.T) {
	d, runs := daemonDeps(t, 3)
	if err := os.WriteFile(d.configPath, []byte("version: 1\ninterval: 2h\nautoUpdate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(updatedEnv, "1")
	var checks []int
	d.autoUpdate = func(context.Context, io.Writer, io.Writer) bool {
		checks = append(checks, len(*runs))
		return len(*runs) == 2
	}
	reexecs := 0
	d.reexec = func() error { reexecs++; return errors.New("exec failed") }
	var out, errb bytes.Buffer
	if code := dispatch([]string{"daemon"}, &out, &errb, d); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	// The first run is the new version's, just started after an update: it does not look again.
	if len(*runs) != 3 || len(checks) != 2 || checks[0] != 1 || checks[1] != 2 || reexecs != 1 {
		t.Fatalf("runs %d, checks before runs %v, reexecs %d", len(*runs), checks, reexecs)
	}
}

func TestUpdateSkip(t *testing.T) {
	for _, c := range []struct{ current, latest, want string }{
		{"2.5.1", "2.5.1", "tripcoil 2.5.1 is already up to date."},
		{"2.6.0", "2.5.1", "tripcoil 2.6.0 is newer than the latest release, 2.5.1, so nothing changed."},
		{"2.5.1", "2.6.0", ""},
		{"2.5.1", "3.0.0", ""},
		{"dev", "2.5.1", ""},
	} {
		if got := updateSkip(c.current, c.latest); got != c.want {
			t.Errorf("%s → %s: %q, want %q", c.current, c.latest, got, c.want)
		}
	}
}

func TestUpdateNote(t *testing.T) {
	for _, c := range []struct{ current, latest, want string }{
		{"2.5.1", "2.6.0", "tripcoil 2.6.0 is out (this is 2.5.1): sudo tripcoil update"},
		{"2.5.1", "3.0.0", "tripcoil 3.0.0, a new major version, is out (this is 2.5.1): sudo tripcoil update"},
		{"2.6.0", "2.6.0", ""},
		{"2.6.0", "2.5.1", ""},
		{"2.6.0", "", ""},
		{"dev", "2.6.0", ""},
	} {
		if got := updateNote(c.current, c.latest, "sudo "); got != c.want {
			t.Errorf("%s → %s: %q, want %q", c.current, c.latest, got, c.want)
		}
	}
}

func TestRunRecordsTheLatestRelease(t *testing.T) {
	d := testDeps(t, sampleInventory(), nil)
	d.latest = func(context.Context) (string, error) { return "9.9.9", nil }
	var out, errb bytes.Buffer
	if code := dispatch([]string{"run", "--no-review", "--json"}, &out, &errb, d); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if !strings.Contains(out.String(), `"tripcoilLatest": "9.9.9"`) {
		t.Fatalf("record:\n%s", out.String())
	}
}
