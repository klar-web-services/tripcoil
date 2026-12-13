package agentnet

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Isolation is the review's network: a namespace of its own whose only interface is loopback, and
// in it the address of a Proxy that Tripcoil serves from the host's namespace. The sandbox joins
// the namespace, so whatever the agent connects to goes through the proxy or nowhere.
type Isolation struct {
	path  string
	calls chan func()
	done  chan struct{}
	srv   *http.Server
	addr  string
}

func Isolate(p Policy, log io.Writer) (*Isolation, error) {
	i := &Isolation{calls: make(chan func()), done: make(chan struct{})}
	type started struct {
		l   net.Listener
		err error
	}
	ready := make(chan started, 1)
	go func() {
		defer close(i.done)
		// Never unlocked: a thread that left the host's namespace must end with this goroutine.
		runtime.LockOSThread()
		l, err := enter()
		if err == nil {
			i.path = fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
		}
		ready <- started{l, err}
		if err != nil {
			return
		}
		for f := range i.calls {
			f()
		}
	}()
	s := <-ready
	if s.err != nil {
		<-i.done
		return nil, s.err
	}
	i.addr = s.l.Addr().String()
	i.srv = &http.Server{Handler: NewProxy(p, log), ReadHeaderTimeout: time.Minute, ErrorLog: discard}
	go i.srv.Serve(s.l)
	return i, nil
}

var discard = log.New(io.Discard, "", 0)

// enter moves the calling thread into a new network namespace, brings its loopback up and listens
// there.
func enter() (net.Listener, error) {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return nil, fmt.Errorf("unshare the network namespace: %w", err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return nil, fmt.Errorf("loopback: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return nil, fmt.Errorf("loopback up: %w", err)
	}
	return net.Listen("tcp4", "127.0.0.1:0")
}

// Path is the namespace's file, for systemd's NetworkNamespacePath.
func (i *Isolation) Path() string { return i.path }

// Start starts cmd from the namespace's thread, so it begins inside the namespace. A Pdeathsig
// of cmd fires when that thread ends, at Close.
func (i *Isolation) Start(cmd *exec.Cmd) error {
	err := make(chan error, 1)
	i.calls <- func() { err <- cmd.Start() }
	return <-err
}

// Addr is the proxy's address inside the namespace.
func (i *Isolation) Addr() string { return i.addr }

// Env points the agent's HTTP clients at the proxy.
func (i *Isolation) Env() []string {
	u := "http://" + i.addr
	return []string{"HTTPS_PROXY=" + u, "https_proxy=" + u, "HTTP_PROXY=" + u, "http_proxy=" + u, "NO_PROXY=", "no_proxy="}
}

// Close stops the proxy and ends the namespace's thread. A process still in the namespace keeps
// it, with nothing to reach.
func (i *Isolation) Close() {
	i.srv.Close()
	close(i.calls)
	<-i.done
}
