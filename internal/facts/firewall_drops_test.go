package facts

import (
	"os"
	"strings"
	"testing"
)

// A server with Docker and Tailscale whose owner closed the panel's port 3000 on both network cards,
// for the host's own socket (INPUT) and for the published port (DOCKER-USER).
func dockerTailscaleFirewall(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/firewall-docker-tailscale.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

var bridges = []string{"docker0", "docker_gwbridge"}

func TestFirewallDropsOnAServer(t *testing.T) {
	fw := parseNft(dockerTailscaleFirewall(t))
	for _, c := range []struct {
		iface     string
		v6        bool
		proto     string
		port      int
		published bool
		want      bool
	}{
		{"eth0", false, "tcp", 3000, false, true},
		{"eth0", false, "tcp", 3000, true, true},
		{"eth0", true, "tcp", 3000, false, true},
		{"eth0", true, "tcp", 3000, true, true},
		{"enp7s0", false, "tcp", 3000, true, true},
		{"enp7s0", true, "tcp", 3000, true, true},
		{"tailscale0", false, "tcp", 3000, true, false},
		{"tailscale0", true, "tcp", 3000, false, false},
		{"lo", false, "tcp", 3000, false, false},
		{"eth0", false, "udp", 3000, false, false}, // the rules name TCP
		{"eth0", false, "tcp", 80, true, false},
		{"eth0", false, "tcp", 443, true, false},
		{"eth0", false, "tcp", 22, false, false},
	} {
		if got := fw.drops(c.iface, c.v6, c.proto, c.port, c.published, bridges); got != c.want {
			t.Errorf("%s v6=%v %s/%d published=%v: dropped %v, want %v", c.iface, c.v6, c.proto, c.port, c.published, got, c.want)
		}
	}
}

func nft(tables ...string) string {
	return "### nft -s list ruleset\n" + strings.Join(tables, "\n") + "\n"
}

func filter(family, input string) string {
	return "table " + family + " filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n" + input + "\t}\n}"
}

const closed = "\t\tiifname \"eth0\" tcp dport 3000 counter drop\n"

// Whatever could let the connection through before the drop, or that this reading cannot follow,
// leaves the port as open as its addresses say.
func TestFirewallDropsOnlyWhenCertain(t *testing.T) {
	for name, c := range map[string]struct {
		rules string
		want  bool
	}{
		"the drop alone":                                   {filter("ip", closed), true},
		"reject":                                           {filter("ip", "\t\tiifname \"eth0\" tcp dport 3000 counter reject with tcp reset\n"), true},
		"another interface":                                {filter("ip", "\t\tiifname \"eth1\" tcp dport 3000 drop\n"), false},
		"every interface but the tailnet":                  {filter("ip", "\t\tiifname != \"tailscale0\" tcp dport 3000 drop\n"), true},
		"a set of interfaces":                              {filter("ip", "\t\tiifname { \"eth0\", \"eth1\" } tcp dport { 22, 3000-3010 } drop\n"), true},
		"interfaces by prefix":                             {filter("ip", "\t\tiifname \"eth*\" tcp dport 3000 drop\n"), true},
		"another port":                                     {filter("ip", "\t\tiifname \"eth0\" tcp dport 3001 drop\n"), false},
		"accepted before":                                  {filter("ip", "\t\ttcp dport 3000 accept\n"+closed), false},
		"perhaps accepted before":                          {filter("ip", "\t\tip saddr 198.51.100.0/24 accept\n"+closed), false},
		"perhaps dropped only":                             {filter("ip", "\t\tip saddr 198.51.100.0/24 iifname \"eth0\" tcp dport 3000 drop\n"), false},
		"a rule this cannot read before":                   {filter("ip", "\t\tmeta skuid 0 accept\n"+closed), false},
		"a rule this cannot read, elsewhere":               {filter("ip", "\t\tiifname \"lo\" meta skuid 0 accept\n"+closed), true},
		"other traffic accepted before":                    {filter("ip", "\t\tct state established,related accept\n\t\ticmp type echo-request accept\n\t\tudp dport 53 accept\n\t\ttcp dport { 22, 443 } accept\n"+closed), true},
		"a new connection accepted before":                 {filter("ip", "\t\tct state new,established accept\n"+closed), false},
		"an IPv4 table and an IPv6 packet":                 {filter("ip", closed), false},
		"an inet table and an IPv6 packet":                 {filter("inet", closed), true},
		"an IPv6 table and an IPv4 packet":                 {filter("ip6", closed), false},
		"an IPv4 rule in an inet table and an IPv6 packet": {filter("inet", "\t\tiifname \"eth0\" ip protocol tcp tcp dport 3000 drop\n"), false},
		"the policy, past an allow list":                   {strings.Replace(filter("ip", "\t\tiifname \"lo\" accept\n\t\tct state established,related accept\n\t\ttcp dport 22 accept\n"), "policy accept", "policy drop", 1), true},
		"the policy, on the allow list":                    {strings.Replace(filter("ip", "\t\ttcp dport 3000 accept\n"), "policy accept", "policy drop", 1), false},
		"a chain that may accept before":                   {"table ip filter {\n\tchain allow {\n\t\tip saddr 198.51.100.7 accept\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump allow\n" + closed + "\t}\n}", false},
		"a chain that accepts others before":               {"table ip filter {\n\tchain allow {\n\t\tiifname \"tailscale0\" accept\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump allow\n" + closed + "\t}\n}", true},
		"a chain that drops":                               {"table ip filter {\n\tchain block {\n" + closed + "\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump block\n\t}\n}", true},
		"a chain that is not there":                        {filter("ip", "\t\tjump gone\n"+closed), false},
		"a chain that calls itself":                        {"table ip filter {\n\tchain loop {\n\t\tjump loop\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump loop\n" + closed + "\t}\n}", false},
		"a return that may skip the drop":                  {"table ip filter {\n\tchain block {\n\t\tip saddr 198.51.100.7 return\n" + closed + "\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump block\n\t}\n}", false},
		"a goto that leaves before the drop":               {"table ip filter {\n\tchain other {\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tgoto other\n" + closed + "\t}\n}", false},
		"a second chain at the hook drops":                 {filter("ip", "\t\ttcp dport 3000 accept\n") + "\n" + strings.Replace(filter("ip", closed), "filter {", "mine {", 1), true},
		"a chain at another hook":                          {strings.Replace(filter("ip", closed), "hook input", "hook output", 1), false},
		"a nat chain":                                      {strings.Replace(filter("ip", closed), "type filter", "type nat", 1), false},
		"a mark that nothing sets":                         {filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), true},
		"a mark that a rule may set":                       {"table ip mangle {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tip saddr 198.51.100.7 meta mark set 0x40000\n\t}\n}\n" + filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), false},
		"a mark set for other traffic":                     {"table ip mangle {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tiifname \"tailscale0\" counter meta mark set mark and 0xff00ffff xor 0x40000\n\t\tct state related,established counter meta mark set ct mark and 0xff0000\n\t}\n}\n" + filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), true},
		"a mark set before the rule's match":               {"table ip mangle {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tmeta mark set 0x40000 iifname \"tailscale0\" counter\n\t}\n}\n" + filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), false},
		"the conntrack mark set, not the packet's":         {"table ip mangle {\n\tchain OUTPUT {\n\t\ttype route hook output priority mangle; policy accept;\n\t\tct state new counter ct mark set mark and 0xff0000\n\t}\n}\n" + filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), true},
		"untracked packets":                                {"table ip raw {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\ttcp dport 3000 notrack\n\t}\n}\n" + filter("ip", closed), false},
		"a transparent proxy":                              {"table ip mangle {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\ttcp dport 8080 tproxy to :3000\n\t}\n}\n" + filter("ip", closed), false},
		"a rewritten port":                                 {"table ip raw {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\ttcp dport 8080 tcp dport set 3000\n\t}\n}\n" + filter("ip", closed), false},
		"a redirect to the port":                           {"table ip nat {\n\tchain PREROUTING {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\ttcp dport 8080 redirect to :3000\n\t}\n}\n" + filter("ip", closed), true},
		"a set in the table":                               {"table ip filter {\n\tset allowed {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.7,\n\t\t\t     198.51.100.8 }\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n" + closed + "\t}\n}", true},
		"a named set that may match":                       {filter("ip", "\t\tip saddr @allowed accept\n"+closed), false},
		"a rule over two lines":                            {filter("ip", "\t\tip saddr { 198.51.100.7,\n\t\t\t198.51.100.8 } accept\n"+closed), false},
		"an original port, not forwarded":                  {filter("ip", "\t\tiifname \"eth0\" ct original proto-dst 3000 drop\n"), false},
		"a rate limit":                                     {filter("ip", "\t\tiifname \"eth0\" tcp dport 3000 limit rate 10/second drop\n"), false},
		"a verdict map on the state":                       {filter("ip", "\t\tct state vmap { new : accept }\n"+closed), false},
		"a verdict map on the protocol":                    {filter("ip", "\t\tmeta l4proto vmap { tcp : accept }\n"+closed), false},
		"an address that is no address":                    {filter("ip", "\t\tip saddr accept\n"+closed), false},
		"a mark set at the rule's start":                   {"table ip mangle {\n\tchain PREROUTING {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tmark set 0x40000\n\t}\n}\n" + filter("ip", "\t\tmeta mark & 0x00ff0000 == 0x00040000 accept\n"+closed), false},
		"a table that is switched off":                     {strings.Replace(filter("ip", closed), "filter {\n", "filter {\n\tflags dormant\n", 1), false},
		"a verdict map":                                    {filter("ip", "\t\ttcp dport vmap { 3000 : accept }\n"+closed), false},
	} {
		v6 := strings.Contains(name, "IPv6 packet")
		if got := parseNft(nft(c.rules)).drops("eth0", v6, "tcp", 3000, false, nil); got != c.want {
			t.Errorf("%s: dropped %v, want %v", name, got, c.want)
		}
	}
}

func TestFirewallDropsNothingWithoutRulesItCanRead(t *testing.T) {
	for name, text := range map[string]string{
		"no rules":             "# No firewall rules are loaded.\n",
		"iptables-save":        "### iptables-save\n*filter\n:INPUT DROP [0:0]\n-A INPUT -i eth0 -p tcp --dport 3000 -j DROP\nCOMMIT\n",
		"nft failed":           "# nft -s list ruleset failed: permission denied\n",
		"a table left open":    "### nft -s list ruleset\ntable ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n" + closed,
		"a line outside":       nft("flush ruleset", filter("ip", closed)),
		"an unreadable policy": nft(strings.Replace(filter("ip", closed), "policy accept;", "policy maybe;", 1)),
	} {
		if parseNft(text).drops("eth0", false, "tcp", 3000, false, nil) {
			t.Errorf("%s: a port counts as dropped", name)
		}
	}
	// The old iptables beside nftables can set a packet's mark where nft does not show it.
	legacy := nft(filter("ip", "\t\tmeta mark 0x1 accept\n"+closed)) + "### iptables-legacy-save\n*mangle\n-A PREROUTING -j MARK --set-mark 1\nCOMMIT\n"
	if parseNft(legacy).drops("eth0", false, "tcp", 3000, false, nil) {
		t.Error("iptables-legacy may set the mark that a rule accepts")
	}
	if !parseNft(nft(filter("ip", closed))+"### iptables-legacy-save\n*filter\n-A INPUT -p tcp --dport 3000 -j ACCEPT\nCOMMIT\n").drops("eth0", false, "tcp", 3000, false, nil) {
		t.Error("what iptables-legacy accepts, nftables still drops")
	}
}

const forward = "\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\tjump DOCKER-USER\n\t\tjump DOCKER\n\t}\n\n\tchain DOCKER {\n\t\tip daddr 172.17.0.2 iifname != \"docker0\" oifname \"docker0\" tcp dport 3000 accept\n\t}\n"

func dockerHost(user, input, nat string) string {
	return nft("table ip nat {\n\tchain DOCKER {\n\t\tiifname != \"docker0\" tcp dport 3000 dnat to 172.17.0.2:3000\n\t}\n"+nat+"}",
		"table ip filter {\n"+forward+"\n\tchain DOCKER-USER {\n"+user+"\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n"+input+"\t}\n}")
}

// A published port is reached past the host's input rules, so both ways in must be closed.
func TestFirewallDropsAPublishedPort(t *testing.T) {
	original := "\t\tiifname \"eth0\" ip protocol tcp ct original proto-dst 3000 drop\n"
	for name, c := range map[string]struct {
		text string
		want bool
	}{
		"closed both ways":                  {dockerHost(original, closed, ""), true},
		"the input rules alone":             {dockerHost("", closed, ""), false},
		"the forward rules alone":           {dockerHost(original, "", ""), false},
		"by the port after the rewrite":     {dockerHost(closed, closed, ""), false},
		"out through the tailnet first":     {dockerHost("\t\toifname \"tailscale0\" accept\n"+original, closed, ""), true},
		"out through the bridge first":      {dockerHost("\t\toifname \"docker0\" accept\n"+original, closed, ""), false},
		"out through another bridge first":  {dockerHost("\t\toifname != \"docker0\" accept\n"+original, closed, ""), true},
		"a rewrite of the owner's own":      {dockerHost(original, closed, "\n\tchain PREROUTING {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\ttcp dport 8080 dnat to 172.17.0.2:3000\n\t}\n"), false},
		"IPv6 leaves the header's protocol": {strings.NewReplacer("table ip ", "table ip6 ", "ip protocol tcp", "ip6 nexthdr tcp", "ip daddr 172.17.0.2 ", "", "172.17.0.2:3000", "[fd00::2]:3000").Replace(dockerHost(original, closed, "")), false},
	} {
		v6 := strings.Contains(name, "IPv6")
		if got := parseNft(c.text).drops("eth0", v6, "tcp", 3000, true, []string{"docker0"}); got != c.want {
			t.Errorf("%s: dropped %v, want %v", name, got, c.want)
		}
	}
	if parseNft(dockerHost(original, closed, "")).drops("eth0", false, "sctp", 3000, false, nil) {
		t.Error("only TCP and UDP are read")
	}
	if parseNft(dockerHost(original, closed, "")).drops("eth0", false, "tcp", 3000, true, nil) {
		t.Error("without a known container bridge the way out is not known")
	}
	if !parseNft(dockerHost("\t\toifname != \"docker0\" accept\n"+original, closed, "")).drops("eth0", false, "tcp", 3000, true, []string{"docker0"}) || parseNft(dockerHost("\t\toifname != \"docker0\" accept\n"+original, closed, "")).drops("eth0", false, "tcp", 3000, true, bridges) {
		t.Error("with two bridges, a rule on one of them may match")
	}
}
