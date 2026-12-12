//go:build integration

package integration

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testPrivateKey signs the test releases; buildBinary's builds trust it instead of the release key.
var testPrivateKey = ed25519.NewKeyFromSeed([]byte("tripcoil integration test key 32"))

func testPublicKey() string {
	return base64.StdEncoding.EncodeToString(testPrivateKey.Public().(ed25519.PublicKey))
}

func release(t *testing.T, bin, version string, bad bool) string {
	t.Helper()
	site := t.TempDir()
	dir := filepath.Join(site, "v"+version)
	os.MkdirAll(dir, 0o755)
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	name := "tripcoil-x86_64-unknown-linux-gnu.tar.gz"
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "tripcoil", Mode: 0o755, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	gz.Close()
	f.Close()
	archive, _ := os.ReadFile(filepath.Join(dir, name))
	sum := sha256.Sum256(archive)
	if bad {
		sum[0] ^= 1
	}
	sums := hex.EncodeToString(sum[:]) + "  " + name + "\n"
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(testPrivateKey, []byte("tripcoil v"+version+"\n"+sums)))
	os.WriteFile(filepath.Join(dir, "checksums.txt.sig"), []byte(sig), 0o644)
	sigSum := sha256.Sum256([]byte(sig))
	os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(sums+hex.EncodeToString(sigSum[:])+"  checksums.txt.sig\n"), 0o644)
	os.WriteFile(filepath.Join(site, "latest"), []byte(version+"\n"), 0o644)
	return site
}

// testInstaller is install.sh with the test key in place of the release key.
func testInstaller(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(testPublicKey())
	der := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, raw...)
	re := regexp.MustCompile(`(?m)^MCowBQYDK2VwAyEA[A-Za-z0-9+/=]+$`)
	if !re.Match(data) {
		t.Fatal("install.sh holds no Ed25519 release key")
	}
	path := filepath.Join(t.TempDir(), "install.sh")
	os.WriteFile(path, re.ReplaceAll(data, []byte(base64.StdEncoding.EncodeToString(der))), 0o644)
	return path
}

func TestInstall(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	bin := buildBinary(t)
	script := testInstaller(t)
	serve := func(site string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.FileServer(http.Dir(site))}
		go srv.Serve(l)
		t.Cleanup(func() { srv.Close() })
		return "http://" + l.Addr().String()
	}
	goodSite := release(t, bin, "9.8.7", false)
	good := serve(goodSite)
	sums, _ := os.ReadFile(filepath.Join(goodSite, "v9.8.7", "checksums.txt"))
	goodSum := strings.Fields(string(sums))[0]
	bad := serve(release(t, bin, "9.8.7", true))
	forgedSite := release(t, bin, "9.8.7", false)
	forgedSums := filepath.Join(forgedSite, "v9.8.7", "checksums.txt")
	data, _ := os.ReadFile(forgedSums)
	os.WriteFile(forgedSums, append([]byte(strings.Repeat("0", 64)+"  tripcoil-aarch64-unknown-linux-gnu.tar.gz\n"), data...), 0o644)
	forged := serve(forgedSite)
	unsignedSite := release(t, bin, "9.8.7", false)
	os.Remove(filepath.Join(unsignedSite, "v9.8.7", "checksums.txt.sig"))
	unsigned := serve(unsignedSite)
	const openssl = "apk add -q openssl >/dev/null;"
	for _, c := range []struct {
		name, setup, env, user string
		code                   int
		out                    string
	}{
		{"wget", openssl, "TRIPCOIL_BASE_URL=" + good, "root", 0, "Installed tripcoil 9.8.7 to /usr/local/bin/tripcoil\nNext: tripcoil setup\nok tripcoil "},
		{"curl", openssl + "apk add -q curl >/dev/null && mkdir -p /etc/init.d && touch /etc/init.d/tripcoil;", "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_VERSION=v9.8.7", "root", 0,
			"Installed tripcoil 9.8.7 to /usr/local/bin/tripcoil\nRestart the service to use it: rc-service tripcoil restart\nok"},
		{"update from another version", openssl + "mkdir -p /etc/init.d && touch /etc/init.d/tripcoil;", "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_UPDATE_FROM=1.0.0", "root", 0,
			"Installed tripcoil 9.8.7 to /usr/local/bin/tripcoil\nok tripcoil "},
		{"update from the same version", openssl + `printf '#!/bin/sh\necho old\n' >/usr/local/bin/tripcoil && chmod 755 /usr/local/bin/tripcoil;`, "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_UPDATE_FROM=9.8.7", "root", 0,
			"tripcoil 9.8.7 is already up to date.\nok old 0:0 755\n"},
		{"signed checksum", "", "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_VERSION=9.8.7 TRIPCOIL_SHA256=" + goodSum, "root", 0, "Installed tripcoil 9.8.7 to /usr/local/bin/tripcoil\n"},
		{"another signed checksum", "", "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_VERSION=9.8.7 TRIPCOIL_SHA256=" + strings.Repeat("0", 64), "root", 1,
			"tripcoil-x86_64-unknown-linux-gnu.tar.gz does not match the signed checksum; nothing was installed"},
		{"not root", "", "TRIPCOIL_BASE_URL=" + good, "nobody", 1, "tripcoil installer: run it as root"},
		{"bad checksum", openssl, "TRIPCOIL_BASE_URL=" + bad, "root", 1, "checksum verification failed for tripcoil-x86_64-unknown-linux-gnu.tar.gz; nothing was installed"},
		{"forged checksums", openssl, "TRIPCOIL_BASE_URL=" + forged, "root", 1, "the signature of tripcoil 9.8.7 is not valid; nothing was installed"},
		{"unsigned", openssl, "TRIPCOIL_BASE_URL=" + unsigned, "root", 1, "tripcoil 9.8.7 is not signed: " + unsigned + "/v9.8.7/checksums.txt.sig is missing; nothing was installed"},
		{"no openssl", "", "TRIPCOIL_BASE_URL=" + good, "root", 1, "openssl is required to check the release's signature"},
		{"missing version", openssl, "TRIPCOIL_BASE_URL=" + good + " TRIPCOIL_VERSION=1.0.0", "root", 1, "tripcoil 1.0.0 not found at " + good + "/v1.0.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			check := `test -e /usr/local/bin/tripcoil && echo "ok $(/usr/local/bin/tripcoil version | head -1) $(stat -c '%u:%g %a' /usr/local/bin/tripcoil)"`
			sh := fmt.Sprintf(`%s su -s /bin/sh %s -c "env %s sh /install.sh" 2>&1; code=$?; %s; exit $code`, c.setup, c.user, c.env, check)
			out, err := exec.CommandContext(interrupt, "docker", "run", "--rm", "--network", "host", "-v", script+":/install.sh:ro", "alpine:3.21", "sh", "-c", sh).CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.code || !strings.Contains(string(out), c.out) {
				t.Fatalf("exit %d, want %d; output:\n%s\nwant it to contain:\n%s", code, c.code, out, c.out)
			}
			if c.code != 0 && strings.Contains(string(out), "ok tripcoil") {
				t.Fatalf("a failed install left a binary:\n%s", out)
			}
			if c.code == 0 && !strings.Contains(string(out), " 0:0 755\n") {
				t.Fatalf("the binary must be root's, mode 755:\n%s", out)
			}
		})
	}
}
