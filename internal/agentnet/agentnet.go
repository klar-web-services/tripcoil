package agentnet

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"strings"
)

// blocked are the ranges the proxy never connects to unless review.allowAddresses names them,
// besides the host's own addresses: loopback, link-local, private, shared and multicast space,
// "this network" (0.0.0.0/8), the reserved 240.0.0.0/4, which holds the limited broadcast
// 255.255.255.255, and Azure's platform address 168.63.129.16, a public address that serves the
// VM's configuration like a metadata service.
var blocked = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"224.0.0.0/4", "240.0.0.0/4", "168.63.129.16/32", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8"}

// Policy is what the agent's proxy connects to: the named hosts ("*.example.org" also names its
// subdomains), on addresses outside the blocked ranges or inside Allow, and the addresses in Allow.
type Policy struct {
	Hosts []string
	Allow []netip.Prefix
	Own   []netip.Addr
}

func (p Policy) Blocked() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range blocked {
		out = append(out, netip.MustParsePrefix(s))
	}
	return append(out, hosts(p.Own)...)
}

func OwnAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ad, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ad.Unmap())
			}
		}
	}
	return out, nil
}

func Nameservers(resolvConf []byte) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(bytes.NewReader(resolvConf))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out = append(out, a.WithZone("").Unmap())
		}
	}
	return out
}

func ParseAllow(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, hosts([]netip.Addr{a})...)
		}
	}
	return out
}

func hosts(as []netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range as {
		a = a.WithZone("").Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
