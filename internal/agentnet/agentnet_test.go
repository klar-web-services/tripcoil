package agentnet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestNameservers(t *testing.T) {
	conf := "# generated\nsearch example.org\nnameserver 127.0.0.53\nnameserver  fe80::1%eth0\nnameserver ::ffff:192.0.2.1\nnameserver not-an-address\noptions edns0\n"
	got := Nameservers([]byte(conf))
	want := []netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.1")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseAllow(t *testing.T) {
	got := ParseAllow([]string{"10.9.9.9", "192.168.10.7/24", "fd00::1"})
	want := prefixes("10.9.9.9/32", "192.168.10.0/24", "fd00::1/128")
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBlocked(t *testing.T) {
	p := Policy{Own: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("::ffff:198.51.100.2")}}
	b := p.Blocked()
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "168.63.129.16", "203.0.113.7", "198.51.100.2", "::1", "fd00::5", "fe80::1"} {
		if !inside(b, netip.MustParseAddr(a)) {
			t.Errorf("%s is not blocked", a)
		}
	}
	for _, a := range []string{"203.0.113.8", "1.1.1.1", "2606:4700::1111"} {
		if inside(b, netip.MustParseAddr(a)) {
			t.Errorf("%s is blocked", a)
		}
	}
}

func TestRegistry(t *testing.T) {
	for ref, want := range map[string]string{
		"nginx:1.27": "registry-1.docker.io", "library/nginx": "registry-1.docker.io", "linuxserver/sonarr:latest": "registry-1.docker.io",
		"docker.io/library/redis:7": "registry-1.docker.io", "ghcr.io/owner/app:v1": "ghcr.io", "Registry.Example.org:5000/team/app": "registry.example.org",
		"localhost/app": "localhost", "lscr.io/linuxserver/radarr": "lscr.io",
	} {
		if got := Registry(ref); got != want {
			t.Errorf("Registry(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	ps := []string{"api.anthropic.com", "*.debian.org"}
	for host, want := range map[string]bool{"api.anthropic.com": true, "API.Anthropic.com.": true, "evil-api.anthropic.com": false,
		"security-tracker.debian.org": true, "debian.org": false, "debian.org.evil.com": false, "xdebian.org": false} {
		if Match(ps, host) != want {
			t.Errorf("Match(%q) = %v", host, !want)
		}
	}
}

// echo answers each connection with what it read, after a greeting naming the address it was
// dialled at.
func echo(t *testing.T) (dial func(ctx context.Context, network, addr string) (net.Conn, error), dialled func() []string) {
	var mu sync.Mutex
	var addrs []string
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				req, err := http.ReadRequest(r)
				if err != nil {
					return
				}
				body := fmt.Sprintf("%s %s", req.Method, req.URL)
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			addrs = append(addrs, addr)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
		}, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(addrs)
		}
}

func serve(t *testing.T, p *Proxy) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

// through sends a CONNECT for target and then a GET inside the tunnel, and returns the status
// line and the body.
func through(t *testing.T, proxy, target string) (string, string) {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return resp.Status, strings.TrimSpace(string(body))
	}
	fmt.Fprintf(c, "GET /inside HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	in, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(in.Body)
	return resp.Status, string(body)
}

func TestProxy(t *testing.T) {
	dial, dialled := echo(t)
	var log bytes.Buffer
	p := NewProxy(Policy{Hosts: []string{"api.anthropic.com", "*.debian.org", "gateway.lan"}, Allow: prefixes("10.9.9.0/24", "192.0.2.80/32"),
		Own: []netip.Addr{netip.MustParseAddr("203.0.113.7")}}, &log)
	p.Dial = dial
	p.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "api.anthropic.com":
			return []netip.Addr{netip.MustParseAddr("160.79.104.10")}, nil
		case "security-tracker.debian.org":
			return []netip.Addr{netip.MustParseAddr("10.1.1.1"), netip.MustParseAddr("::ffff:203.0.113.7"), netip.MustParseAddr("2001:db8::5")}, nil
		case "gateway.lan":
			return []netip.Addr{netip.MustParseAddr("10.9.9.4")}, nil
		}
		return nil, errors.New("no such host")
	}
	addr := serve(t, p)
	cases := []struct{ target, status, body string }{
		{"api.anthropic.com:443", "200 Connection established", "GET /inside"},
		{"security-tracker.debian.org:443", "200 Connection established", "GET /inside"},
		{"gateway.lan:4000", "200 Connection established", "GET /inside"},
		{"192.0.2.80:8080", "200 Connection established", "GET /inside"},
		{"evil.example:443", "403 Forbidden", "evil.example is not on the list of hosts the agent may reach"},
		{"anthropic.com.evil.example:443", "403 Forbidden", "anthropic.com.evil.example is not on the list of hosts the agent may reach"},
		{"127.0.0.1:22", "403 Forbidden", "127.0.0.1 is not in review.allowAddresses"},
		{"169.254.169.254:80", "403 Forbidden", "169.254.169.254 is not in review.allowAddresses"},
		{"[::ffff:10.0.0.1]:80", "403 Forbidden", "10.0.0.1 is not in review.allowAddresses"},
		{"api.anthropic.com:99999", "403 Forbidden", "not a port: 99999"},
	}
	for _, tc := range cases {
		status, body := through(t, addr, tc.target)
		if status != tc.status || body != tc.body {
			t.Errorf("%s: %s %q, want %s %q", tc.target, status, body, tc.status, tc.body)
		}
	}
	want := []string{"160.79.104.10:443", "[2001:db8::5]:443", "10.9.9.4:4000", "192.0.2.80:8080"}
	if got := dialled(); !slices.Equal(got, want) {
		t.Errorf("dialled %v, want %v", got, want)
	}
	p.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.1.1")}, nil
	}
	if status, body := through(t, addr, "deb.debian.org:443"); status != "403 Forbidden" ||
		body != "deb.debian.org resolves only to private or local addresses that review.allowAddresses does not name" {
		t.Errorf("private only: %s %q", status, body)
	}

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, "http://"+addr))}}
	p.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("151.101.2.132")}, nil
	}
	resp, err := client.Get("http://deb.debian.org/debian/dists/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "GET /debian/dists/" {
		t.Errorf("plain http: %d %q", resp.StatusCode, body)
	}
	if resp, err := client.Get("http://evil.example/x"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("plain http to an unlisted host: %v %v", resp, err)
	}

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != len(cases)+3 || !strings.HasSuffix(lines[0], " api.anthropic.com:443 allowed") ||
		!strings.HasSuffix(lines[4], " evil.example:443 refused: evil.example is not on the list of hosts the agent may reach") {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestIsolate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, or: unshare -r go test -run TestIsolate ./internal/agentnet")
	}
	host, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	go func() {
		for {
			c, err := host.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	var log bytes.Buffer
	i, err := Isolate(Policy{Allow: prefixes("127.0.0.0/8")}, &log)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	if !strings.HasPrefix(i.Addr(), "127.0.0.1:") || !strings.HasSuffix(i.Path(), "/ns/net") || !slices.Contains(i.Env(), "HTTPS_PROXY=http://"+i.Addr()) {
		t.Fatalf("proxy %s path %s env %v", i.Addr(), i.Path(), i.Env())
	}
	inside := func(f func()) {
		done := make(chan struct{})
		i.calls <- func() { f(); close(done) }
		<-done
	}
	var direct, ifaces error
	var names []string
	var tunnel string
	inside(func() {
		if c, err := net.DialTimeout("tcp4", host.Addr().String(), time.Second); err == nil {
			c.Close()
		} else {
			direct = err
		}
		is, err := net.Interfaces()
		ifaces = err
		for _, n := range is {
			names = append(names, n.Name)
		}
		c, err := net.Dial("tcp4", i.Addr())
		if err != nil {
			tunnel = err.Error()
			return
		}
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\n\r\n", host.Addr())
		line, _ := bufio.NewReader(c).ReadString('\n')
		tunnel = strings.TrimSpace(line)
	})
	if direct == nil || ifaces != nil || !slices.Equal(names, []string{"lo"}) || tunnel != "HTTP/1.1 200 Connection established" {
		t.Fatalf("direct %v, interfaces %v %v, tunnel %q", direct, names, ifaces, tunnel)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestReadmeListsTheHosts(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.Join(strings.Fields(string(data)), " ")
	var sources []string
	for _, h := range Sources {
		sources = append(sources, "`"+h+"`")
	}
	if !strings.Contains(readme, strings.Join(sources, ", ")+".") {
		t.Error("the README's list of sites differs from Sources")
	}
	for agent, hosts := range providers {
		for _, h := range hosts {
			if !strings.Contains(readme, "`"+h+"`") {
				t.Errorf("the README does not name %s's host %s", agent, h)
			}
		}
	}
}
