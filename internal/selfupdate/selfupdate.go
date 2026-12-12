// Package selfupdate finds a newer Tripcoil release on tools.klar.ws and checks its signature.
//
// A release's checksums.txt holds a line per archive, then the line of checksums.txt.sig. That
// file is the base64 Ed25519 signature, by the release key, of "tripcoil v<version>\n" followed by
// the archive lines, so a release cannot be served under another version.
package selfupdate

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
)

//go:embed release.pub
var releaseKey string

// testKey replaces the release key in the integration tests' builds (-ldflags -X).
var testKey string

const (
	DefaultBase = "https://tools.klar.ws/tripcoil"
	sigName     = "checksums.txt.sig"
)

func PublicKey() ed25519.PublicKey {
	text := releaseKey
	if testKey != "" {
		text = testKey
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("release.pub is not a base64 Ed25519 public key")
	}
	return k
}

// Base is where releases come from: TRIPCOIL_BASE_URL, as for the installer, or tools.klar.ws.
func Base() string {
	if b := os.Getenv("TRIPCOIL_BASE_URL"); b != "" {
		return strings.TrimSuffix(b, "/")
	}
	return DefaultBase
}

func Asset() string {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	return "tripcoil-" + arch + "-unknown-linux-gnu.tar.gz"
}

type Release struct {
	Version string
	SHA256  string
}

type Client struct {
	HTTP *http.Client
	Base string
	Key  ed25519.PublicKey
}

func (c Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", req.URL, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func (c Client) Latest(ctx context.Context) (string, error) {
	b, err := c.get(ctx, "latest")
	if err != nil {
		return "", err
	}
	v := strings.TrimPrefix(strings.TrimSpace(string(b)), "v")
	if _, err := parse(v); err != nil {
		return "", fmt.Errorf("latest: %v", err)
	}
	return v, nil
}

// Signed fetches version's checksums and their signature, and returns the asset's checksum
// only when the signature is valid.
func (c Client) Signed(ctx context.Context, version, asset string) (Release, error) {
	sums, err := c.get(ctx, "v"+version+"/checksums.txt")
	if err != nil {
		return Release{}, err
	}
	sig, err := c.get(ctx, "v"+version+"/"+sigName)
	if err != nil {
		return Release{}, fmt.Errorf("tripcoil %s is not signed: %v", version, err)
	}
	sum, err := Verify(c.Key, version, sums, sig, asset)
	if err != nil {
		return Release{}, err
	}
	return Release{Version: version, SHA256: sum}, nil
}

func Verify(key ed25519.PublicKey, version string, sums, sig []byte, asset string) (string, error) {
	var signed []string
	for _, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == sigName {
			continue
		}
		signed = append(signed, line)
	}
	msg := "tripcoil v" + version + "\n" + strings.Join(signed, "\n") + "\n"
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, []byte(msg), s) {
		return "", fmt.Errorf("the signature of tripcoil %s is not valid", version)
	}
	for _, line := range signed {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset && isSHA256(f[0]) {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("tripcoil %s has no build %s", version, asset)
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

type Decision int

const (
	Current  Decision = iota // nothing newer, or a build that is not a release
	Update                   // a newer release of the same major version
	NewMajor                 // only a newer major version, which is not installed automatically
)

// Decide compares the running version with the latest release. A build that is not a plain
// X.Y.Z release (a development build) is never replaced automatically.
func Decide(current, latest string) (Decision, error) {
	l, err := parse(latest)
	if err != nil {
		return Current, err
	}
	c, err := parse(current)
	if err != nil {
		return Current, nil
	}
	switch {
	case l[0] > c[0]:
		return NewMajor, nil
	case l[0] == c[0] && (l[1] > c[1] || l[1] == c[1] && l[2] > c[2]):
		return Update, nil
	}
	return Current, nil
}

// IsRelease reports whether v is a plain X.Y.Z release, not a development build.
func IsRelease(v string) bool {
	_, err := parse(v)
	return err == nil
}

func parse(v string) ([3]int, error) {
	var n [3]int
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return n, errors.New("not a version of the form X.Y.Z")
	}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 || p != strconv.Itoa(x) {
			return n, errors.New("not a version of the form X.Y.Z")
		}
		n[i] = x
	}
	return n, nil
}
