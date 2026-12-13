package agentnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Proxy is the agent's only way out of its network namespace: an HTTP proxy that tunnels CONNECT
// and forwards plain http:// requests, to what the Policy allows. It resolves names itself, so the
// agent sends no DNS query anywhere, and it writes one line per connection it opens or refuses.
type Proxy struct {
	Policy  Policy
	Log     io.Writer
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	mu      sync.Mutex
	plain   *httputil.ReverseProxy
	once    sync.Once
}

type refused struct{ reason string }

func (r refused) Error() string { return r.reason }

func NewProxy(p Policy, log io.Writer) *Proxy {
	d := &net.Dialer{Timeout: 30 * time.Second}
	return &Proxy{Policy: p, Log: log, Dial: d.DialContext,
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.tunnel(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		p.once.Do(func() {
			p.plain = &httputil.ReverseProxy{
				Rewrite:   func(*httputil.ProxyRequest) {},
				Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return p.Connect(ctx, addr) }},
				ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
					http.Error(w, err.Error(), status(err))
				},
			}
		})
		p.plain.ServeHTTP(w, r)
	default:
		http.Error(w, "this proxy takes CONNECT and http:// requests", http.StatusBadRequest)
	}
}

func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	up, err := p.Connect(r.Context(), r.Host)
	if err != nil {
		http.Error(w, err.Error(), status(err))
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	c, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	if n := buf.Reader.Buffered(); n > 0 {
		early, _ := buf.Reader.Peek(n)
		if _, err := up.Write(early); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func status(err error) int {
	if errors.As(err, new(refused)) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

// Connect opens a connection to hostport when the Policy allows it, and logs the attempt.
func (p *Proxy) Connect(ctx context.Context, hostport string) (net.Conn, error) {
	c, err := p.connect(ctx, hostport)
	line := "allowed"
	if err != nil {
		line = "refused: " + err.Error()
		if !errors.As(err, new(refused)) {
			line = "failed: " + err.Error()
		}
	}
	p.mu.Lock()
	fmt.Fprintf(p.Log, "%s %s %s\n", time.Now().UTC().Format(time.RFC3339), hostport, line)
	p.mu.Unlock()
	return c, err
}

func (p *Proxy) connect(ctx context.Context, hostport string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, refused{"not host:port"}
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, refused{"not a port: " + portText}
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.WithZone("").Unmap()
		if !inside(p.Policy.Allow, a) {
			return nil, refused{a.String() + " is not in review.allowAddresses"}
		}
		addrs = []netip.Addr{a}
	} else {
		if !Match(p.Policy.Hosts, host) {
			return nil, refused{host + " is not on the list of hosts the agent may reach"}
		}
		if addrs, err = p.Resolve(ctx, host); err != nil {
			return nil, err
		}
	}
	blocked := p.Policy.Blocked()
	var last error = refused{host + " resolves only to private or local addresses that review.allowAddresses does not name"}
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if inside(blocked, a) && !inside(p.Policy.Allow, a) {
			continue
		}
		c, err := p.Dial(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func inside(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
