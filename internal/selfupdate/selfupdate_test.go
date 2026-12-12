package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	sumX86 = "1111111111111111111111111111111111111111111111111111111111111111"
	sumArm = "2222222222222222222222222222222222222222222222222222222222222222"
	asset  = "tripcoil-x86_64-unknown-linux-gnu.tar.gz"
)

var archives = sumArm + "  tripcoil-aarch64-unknown-linux-gnu.tar.gz\n" + sumX86 + "  " + asset + "\n"

// release signs as the release workflow does and appends the signature's line to checksums.txt.
func release(t *testing.T, priv ed25519.PrivateKey, version string) (sums, sig []byte) {
	t.Helper()
	s := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("tripcoil v"+version+"\n"+archives)))
	return []byte(archives + "3333333333333333333333333333333333333333333333333333333333333333  checksums.txt.sig\n"), []byte(s)
}

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestVerify(t *testing.T) {
	pub, priv := key(t)
	sums, sig := release(t, priv, "2.5.0")
	got, err := Verify(pub, "2.5.0", sums, sig, asset)
	if err != nil || got != sumX86 {
		t.Fatalf("Verify = %q, %v; want %s", got, err, sumX86)
	}
	if _, err := Verify(pub, "2.6.0", sums, sig, asset); err == nil {
		t.Error("a release served under another version verified")
	}
	tampered := []byte(strings.Replace(string(sums), sumX86, strings.Repeat("4", 64), 1))
	if _, err := Verify(pub, "2.5.0", tampered, sig, asset); err == nil {
		t.Error("a changed checksum verified")
	}
	other, _ := key(t)
	if _, err := Verify(other, "2.5.0", sums, sig, asset); err == nil {
		t.Error("another key verified")
	}
	if _, err := Verify(pub, "2.5.0", sums, []byte("not base64"), asset); err == nil {
		t.Error("a garbled signature verified")
	}
	if _, err := Verify(pub, "2.5.0", sums, sig, "tripcoil-riscv64-unknown-linux-gnu.tar.gz"); err == nil {
		t.Error("a missing build was found")
	}
}

// The release workflow signs with openssl; Verify must accept what it writes.
func TestVerifyOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	keyFile, msg := filepath.Join(dir, "key.pem"), filepath.Join(dir, "msg")
	run := func(name string, args ...string) []byte {
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return out
	}
	run("openssl", "genpkey", "-algorithm", "ed25519", "-out", keyFile)
	der := run("openssl", "pkey", "-in", keyFile, "-pubout", "-outform", "DER")
	pub := ed25519.PublicKey(der[len(der)-ed25519.PublicKeySize:])
	if err := os.WriteFile(msg, []byte("tripcoil v2.5.0\n"+archives), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(run("openssl", "pkeyutl", "-sign", "-inkey", keyFile, "-rawin", "-in", msg))
	sums := archives + "3333333333333333333333333333333333333333333333333333333333333333  checksums.txt.sig\n"
	if got, err := Verify(pub, "2.5.0", []byte(sums), []byte(sig+"\n"), asset); err != nil || got != sumX86 {
		t.Fatalf("Verify = %q, %v", got, err)
	}
}

func TestReleaseKey(t *testing.T) {
	if len(PublicKey()) != ed25519.PublicKeySize {
		t.Fatal("release.pub")
	}
}

func TestDecide(t *testing.T) {
	for _, c := range []struct {
		current, latest string
		want            Decision
	}{
		{"2.4.3", "2.5.0", Update},
		{"2.4.3", "2.4.10", Update},
		{"2.4.3", "2.4.3", Current},
		{"2.5.0", "2.4.3", Current},
		{"2.4.3", "3.0.0", NewMajor},
		{"dev", "2.5.0", Current},
		{"0.0.0-dryrun.7", "2.5.0", Current},
	} {
		got, err := Decide(c.current, c.latest)
		if err != nil || got != c.want {
			t.Errorf("Decide(%s, %s) = %v, %v; want %v", c.current, c.latest, got, err, c.want)
		}
	}
	if _, err := Decide("2.4.3", "2.5"); err == nil {
		t.Error("a malformed latest was accepted")
	}
}

func TestClient(t *testing.T) {
	pub, priv := key(t)
	sums, sig := release(t, priv, "2.5.0")
	files := map[string][]byte{"/latest": []byte("2.5.0\n"), "/v2.5.0/checksums.txt": sums, "/v2.5.0/checksums.txt.sig": sig,
		"/v2.4.0/checksums.txt": sums}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	c := Client{HTTP: srv.Client(), Base: srv.URL, Key: pub}
	ctx := context.Background()
	if v, err := c.Latest(ctx); err != nil || v != "2.5.0" {
		t.Fatalf("Latest = %q, %v", v, err)
	}
	if r, err := c.Signed(ctx, "2.5.0", asset); err != nil || r != (Release{"2.5.0", sumX86}) {
		t.Fatalf("Signed = %+v, %v", r, err)
	}
	if _, err := c.Signed(ctx, "2.4.0", asset); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an unsigned release: %v", err)
	}
}

func TestInstallerHoldsTheReleaseKey(t *testing.T) {
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	der := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, PublicKey()...)
	if !strings.Contains(string(data), "\n"+base64.StdEncoding.EncodeToString(der)+"\n") {
		t.Fatal("install.sh does not hold release.pub as its release key")
	}
}
