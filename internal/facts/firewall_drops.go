package facts

import (
	"slices"
	"strconv"
	"strings"
)

// nftRuleset is the nftables ruleset of firewall.txt, read far enough to say that a new connection
// to a port is certainly dropped on an interface. It never says so on a guess: a rule it cannot
// read may match and may accept, and a ruleset with statements it cannot follow says nothing.
type nftRuleset struct {
	tables []*nftTable
	// rewrites: a dnat or redirect that is not Docker's own may lead to a container past the port's
	// own rule, so a published port is not judged.
	rewrites bool
	// legacy: iptables-legacy holds rules beside nftables. What it accepts nftables still drops, but
	// it may set a packet's mark.
	legacy bool
}

type nftTable struct {
	family string
	chains []*nftChain
}

type nftChain struct {
	name               string
	kind, hook, policy string // of a base chain
	rules              []nftRule
}

type nftRule []string

// nftPacket is the first packet of a connection to port.
type nftPacket struct {
	iif   string
	v6    bool
	proto string
	port  int
	// forwarded: Docker rewrote it to a container, so its port and address are the container's and
	// it leaves through one of bridges.
	forwarded bool
	bridges   []string
	anyPort   bool // the port it carries at this point is not known
	anyMark   bool // a rule may have set its mark
}

const nftSection = "### nft -s list ruleset\n"

// nftUnsafe are statements that take a packet out of the path this reading follows.
var nftUnsafe = []string{"notrack", "tproxy", "synproxy", "queue", "dup", "fwd"}

// parseNft returns nil when there is no nftables ruleset or it is not one this reading follows.
func parseNft(text string) *nftRuleset {
	_, body, found := strings.Cut("\n"+text, "\n"+nftSection)
	if !found {
		return nil
	}
	rest := ""
	if i := strings.Index("\n"+body, "\n### "); i >= 0 {
		body, rest = body[:i], body[i:]
	}
	r := &nftRuleset{legacy: strings.Contains(rest, "tables-legacy-save\n")}
	var table *nftTable
	var chain *nftChain
	skip := 0
	for _, line := range strings.Split(body, "\n") {
		tok := nftTokens(line)
		depth := 0
		for _, t := range tok {
			switch t {
			case "{":
				depth++
			case "}":
				depth--
			}
		}
		switch {
		case len(tok) == 0:
		case skip > 0:
			skip += depth
		case table == nil:
			if len(tok) != 4 || tok[0] != "table" || tok[3] != "{" {
				return nil
			}
			table = &nftTable{family: tok[1]}
			r.tables = append(r.tables, table)
		case chain == nil && len(tok) == 1 && tok[0] == "}":
			table = nil
		case chain == nil && len(tok) == 3 && tok[0] == "chain" && tok[2] == "{":
			chain = &nftChain{name: tok[1], policy: "accept"}
			table.chains = append(table.chains, chain)
		case chain == nil && depth == 1 && tok[len(tok)-1] == "{": // a set, a map, a flowtable
			skip = 1
		case chain == nil:
			return nil
		case len(tok) == 1 && tok[0] == "}":
			chain = nil
		case depth != 0:
			return nil
		case tok[0] == "type":
			for i := 0; i+1 < len(tok); i++ {
				switch tok[i] {
				case "type":
					chain.kind = tok[i+1]
				case "hook":
					chain.hook = tok[i+1]
				case "policy":
					chain.policy = tok[i+1]
				}
			}
			if chain.policy != "accept" && chain.policy != "drop" {
				return nil
			}
		case tok[0] == "comment":
		default:
			for i, t := range tok {
				switch {
				case slices.Contains(nftUnsafe, t), t == "set" && (i == 0 || tok[i-1] != "mark"):
					return nil
				case (t == "dnat" || t == "redirect") && chain.name != "DOCKER" && chain.name != "DOCKER-INGRESS":
					r.rewrites = true
				}
			}
			chain.rules = append(chain.rules, tok)
		}
	}
	if table != nil || skip != 0 {
		return nil
	}
	return r
}

// nftTokens splits a line at spaces; a quoted string is one token, and braces, commas and
// semicolons are tokens of their own.
func nftTokens(line string) []string {
	var out []string
	for i := 0; i < len(line); {
		switch c := line[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '"':
			end := i + 1
			for end < len(line) && line[end] != '"' {
				if line[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(line))
			out = append(out, line[i:end])
			i = end
		case strings.IndexByte("{},;", c) >= 0:
			out = append(out, string(c))
			i++
		default:
			end := i
			for end < len(line) && strings.IndexByte(" \t\"{},;", line[end]) < 0 {
				end++
			}
			out = append(out, line[i:end])
			i = end
		}
	}
	return out
}

// drops reports whether the firewall certainly drops a new connection that arrives on iface for
// the port. A published port is reached past the host's input rules when Docker rewrites the
// connection to the container, and through them when it does not, so both ways must be closed.
func (r *nftRuleset) drops(iface string, v6 bool, proto string, port int, published bool, bridges []string) bool {
	if r == nil || proto != "tcp" && proto != "udp" {
		return false
	}
	p := nftPacket{iif: iface, v6: v6, proto: proto, port: port}
	if !r.dropsAt("input", p) {
		return false
	}
	if !published {
		return true
	}
	p.forwarded, p.bridges = true, bridges
	return !r.rewrites && len(bridges) > 0 && r.dropsAt("forward", p)
}

// dropsAt: one filter chain at the hook that drops is enough, whatever the others accept.
func (r *nftRuleset) dropsAt(hook string, p nftPacket) bool {
	p.anyMark = r.legacy || r.setsMark(p)
	for _, t := range r.tables {
		if t.family != "inet" && t.family != map[bool]string{false: "ip", true: "ip6"}[p.v6] {
			continue
		}
		for _, c := range t.chains {
			if c.kind != "filter" || c.hook != hook {
				continue
			}
			if res := t.walk(c, p, 0); res == fwDrop || res == fwNext && c.policy == "drop" {
				return true
			}
		}
	}
	return false
}

// setsMark reports whether any rule, at any hook, may set the mark of the packet. Without one the
// mark is zero.
func (r *nftRuleset) setsMark(p nftPacket) bool {
	p.anyPort, p.anyMark = true, true
	for _, t := range r.tables {
		if t.family == "ip" && p.v6 || t.family == "ip6" && !p.v6 {
			continue
		}
		for _, c := range t.chains {
			for _, rule := range c.rules {
				for i := 0; i+1 < len(rule); i++ {
					if rule[i] != "mark" || rule[i+1] != "set" || i > 0 && rule[i-1] == "ct" {
						continue
					}
					before := rule[:i]
					if i > 0 && rule[i-1] == "meta" {
						before = rule[:i-1]
					}
					// Statements run in order: only a match before the statement keeps it from running.
					if m, _, _ := before.eval(p); m != no {
						return true
					}
				}
			}
		}
	}
	return false
}

const (
	fwNext   = iota // the chain ended or returned without a verdict
	fwAccept        // accepted by this base chain
	fwDrop
	fwUnsure
)

func (t *nftTable) walk(c *nftChain, p nftPacket, depth int) int {
	if depth > 16 {
		return fwUnsure
	}
	// left: a rule that may match returned or went elsewhere, so the rules after it may not run.
	left := false
	for _, rule := range c.rules {
		match, verdict, target := rule.eval(p)
		if match == no {
			continue
		}
		res := fwNext
		switch verdict {
		case vNone:
			continue
		case vOpaque:
			return fwUnsure
		case vAccept:
			res = fwAccept
		case vDrop:
			res = fwDrop
		case vJump, vGoto:
			i := slices.IndexFunc(t.chains, func(o *nftChain) bool { return o.name == target })
			if i < 0 {
				return fwUnsure
			}
			res = t.walk(t.chains[i], p, depth+1)
			if verdict == vJump && res == fwNext {
				continue
			}
		}
		if match == yes {
			if left && res != fwNext {
				return fwUnsure
			}
			return res
		}
		switch res {
		case fwAccept, fwUnsure:
			return fwUnsure
		case fwNext:
			left = true
		}
	}
	return fwNext
}

type tri int

const (
	no tri = iota
	maybe
	yes
)

const (
	vNone = iota
	vAccept
	vDrop
	vReturn
	vJump
	vGoto
	vOpaque // the rule holds something this reading does not know: it may do anything
)

// eval reads a rule from the left: whether it matches the packet, and its verdict. A match that
// fails ends the rule; anything unknown before that makes the rule opaque.
func (r nftRule) eval(p nftPacket) (match tri, verdict int, target string) {
	match = yes
	for i := 0; i < len(r); {
		if t, n := nftTerm(r[i:], p); n > 0 {
			if t == no {
				return no, vNone, ""
			}
			match = min(match, t)
			i += n
			continue
		}
		rest := r[i+1:]
		switch r[i] {
		case "counter":
			i++
			if len(rest) >= 4 && rest[0] == "packets" && rest[2] == "bytes" {
				i += 4
			}
		case "log":
			i++
			for i+1 < len(r) && slices.Contains([]string{"prefix", "level", "group", "snaplen", "queue-threshold", "flags"}, r[i]) {
				i += 2
			}
		case "meta", "ct":
			if len(rest) < 2 || rest[0] != "mark" || rest[1] != "set" {
				return match, vOpaque, ""
			}
			i += 3
			for i < len(r) && (slices.Contains([]string{"mark", "ct", "meta", "and", "or", "xor", "&", "|", "^"}, r[i]) || isNumber(r[i])) {
				i++
			}
		case "accept", "drop", "return", "continue":
			if !onlyComment(rest) {
				return match, vOpaque, ""
			}
			return match, map[string]int{"accept": vAccept, "drop": vDrop, "return": vReturn, "continue": vNone}[r[i]], ""
		case "reject":
			return match, vDrop, ""
		case "jump", "goto":
			if len(rest) == 0 || !onlyComment(rest[1:]) {
				return match, vOpaque, ""
			}
			return match, map[string]int{"jump": vJump, "goto": vGoto}[r[i]], rest[0]
		case "comment":
			if !onlyComment(r[i:]) {
				return match, vOpaque, ""
			}
			return match, vNone, ""
		default:
			return match, vOpaque, ""
		}
	}
	return match, vNone, ""
}

func onlyComment(r []string) bool {
	return len(r) == 0 || len(r) == 2 && r[0] == "comment"
}

func isNumber(s string) bool {
	_, err := strconv.ParseUint(s, 0, 32)
	return err == nil
}

// otherProtocols are matches on a protocol that is neither TCP nor UDP.
var otherProtocols = []string{"icmp", "icmpv6", "igmp", "sctp", "dccp", "esp", "ah", "comp", "gre", "udplite", "arp"}

// nftTerm reads the match r starts with: whether it holds for the packet, and how many tokens it
// is. No tokens: r does not start with a match this reading knows.
func nftTerm(r []string, p nftPacket) (tri, int) {
	at := func(i int) string {
		if i < len(r) {
			return r[i]
		}
		return ""
	}
	is := func(b bool) tri {
		if b {
			return yes
		}
		return no
	}
	switch r[0] {
	case "iifname", "iif":
		names, negated, n := nftValues(r[1:], nftName)
		if n == 0 {
			return no, 0
		}
		return is(nftNamed(names, p.iif) != negated), 1 + n
	case "oifname", "oif":
		names, negated, n := nftValues(r[1:], nftName)
		if n == 0 {
			return no, 0
		}
		if !p.forwarded || len(p.bridges) == 0 {
			return maybe, 1 + n
		}
		hits := 0
		for _, b := range p.bridges {
			if nftNamed(names, b) != negated {
				hits++
			}
		}
		if hits != 0 && hits != len(p.bridges) {
			return maybe, 1 + n
		}
		return is(hits != 0), 1 + n
	case "ip", "ip6":
		if (r[0] == "ip6") != p.v6 {
			return no, 1
		}
		switch at(1) {
		case "saddr", "daddr":
			if _, _, n := nftValues(r[2:], nftNumber); n > 0 {
				return maybe, 2 + n
			}
		case "protocol", "nexthdr":
			if t, n := nftProtocol(r[2:], p); n > 0 {
				if r[0] == "ip6" && t == yes { // extension headers come before the protocol's own
					t = maybe
				}
				return t, 2 + n
			}
		}
	case "meta":
		switch at(1) {
		case "l4proto":
			if t, n := nftProtocol(r[2:], p); n > 0 {
				return t, 2 + n
			}
		case "nfproto":
			if v := at(2); v == "ipv4" || v == "ipv6" {
				return is((v == "ipv6") == p.v6), 3
			}
		case "mark":
			i, mask := 2, uint64(1<<32-1)
			if at(i) == "&" || at(i) == "and" {
				m, err := strconv.ParseUint(at(i+1), 0, 32)
				if err != nil {
					return no, 0
				}
				mask, i = m, i+2
			}
			negated := at(i) == "!="
			if negated || at(i) == "==" {
				i++
			}
			value, err := strconv.ParseUint(at(i), 0, 32)
			if err != nil {
				return no, 0
			}
			if p.anyMark {
				return maybe, i + 1
			}
			return is((0&mask == value) != negated), i + 1
		}
	case "tcp", "udp", "th":
		if r[0] != "th" && r[0] != p.proto {
			return no, 1
		}
		if at(1) == "dport" {
			ports, negated, n := nftValues(r[2:], nftNumber)
			hit, ok := nftPort(ports, p.port)
			switch {
			case n == 0 || !ok:
			case p.forwarded || p.anyPort:
				return maybe, 2 + n
			default:
				return is(hit != negated), 2 + n
			}
		}
	case "ct":
		switch {
		case at(1) == "state":
			// The first packet of a connection is new. (A ruleset with notrack is not read at all.)
			states, negated, n := nftValues(r[2:], nftState)
			if n > 0 {
				return is(slices.Contains(states, "new") != negated), 2 + n
			}
		case at(1) == "original" && at(2) == "proto-dst":
			ports, negated, n := nftValues(r[3:], nftNumber)
			hit, ok := nftPort(ports, p.port)
			switch {
			case n == 0 || !ok:
			case !p.forwarded:
				return maybe, 3 + n
			default:
				return is(hit != negated), 3 + n
			}
		}
	default:
		if slices.Contains(otherProtocols, r[0]) {
			return no, 1
		}
	}
	return no, 0
}

// nftValues reads what a match compares with: one value, a list (a,b) or a set ({ a, b }), with
// == or != before it. No tokens: this is not such a value.
func nftValues(r []string, value func(string) bool) (values []string, negated bool, n int) {
	if len(r) > 0 && (r[0] == "==" || r[0] == "!=") {
		negated, n = r[0] == "!=", 1
	}
	add := func(s string) {
		values = append(values, strings.Trim(s, `"`))
	}
	if n < len(r) && r[n] == "{" {
		for n++; ; n += 2 {
			if n+1 >= len(r) || !value(r[n]) {
				return nil, false, 0
			}
			add(r[n])
			if r[n+1] == "}" {
				return values, negated, n + 2
			}
			if r[n+1] != "," {
				return nil, false, 0
			}
		}
	}
	for ; n < len(r) && value(r[n]); n += 2 {
		add(r[n])
		if n+1 >= len(r) || r[n+1] != "," {
			return values, negated, n + 1
		}
	}
	return nil, false, 0
}

func nftName(s string) bool { return len(s) > 2 && s[0] == '"' && s[len(s)-1] == '"' }

// nftNumber: a number, a range, an address, a prefix or a set's name.
func nftNumber(s string) bool {
	return s != "" && (strings.IndexByte("0123456789:@", s[0]) >= 0 || strings.Contains(s, ":") && strings.Trim(s, "0123456789abcdefABCDEF:/-") == "")
}

func nftState(s string) bool {
	return slices.Contains([]string{"new", "established", "related", "invalid", "untracked"}, s)
}

func nftProtocolName(s string) bool {
	return s == "tcp" || s == "udp" || s == "ipv6-icmp" || slices.Contains(otherProtocols, s) || s != "" && strings.Trim(s, "0123456789") == ""
}

func nftNamed(names []string, iface string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		if prefix, wild := strings.CutSuffix(n, "*"); wild {
			return strings.HasPrefix(iface, prefix)
		}
		return n == iface
	})
}

// nftPort reports whether the port is among ports (numbers and ranges); ok is false when one of
// them is neither.
func nftPort(ports []string, port int) (hit, ok bool) {
	for _, s := range ports {
		from, to, ranged := strings.Cut(s, "-")
		if !ranged {
			to = from
		}
		a, errA := strconv.Atoi(from)
		b, errB := strconv.Atoi(to)
		if errA != nil || errB != nil {
			return false, false
		}
		hit = hit || a <= port && port <= b
	}
	return hit, len(ports) > 0
}

func nftProtocol(r []string, p nftPacket) (tri, int) {
	values, negated, n := nftValues(r, nftProtocolName)
	if n == 0 {
		return no, 0
	}
	number := map[string]string{"tcp": "6", "udp": "17"}[p.proto]
	hit := slices.Contains(values, p.proto) || slices.Contains(values, number)
	if hit != negated {
		return yes, n
	}
	return no, n
}
