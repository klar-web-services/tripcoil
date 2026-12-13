package agentnet

import "strings"

// providers are the hosts each agent CLI needs for its model and its sign-in: Claude Code's
// documented list without the optional ones, which CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC turns
// off, and Codex's API and ChatGPT sign-in.
var providers = map[string][]string{
	"claude": {"api.anthropic.com", "claude.ai", "platform.claude.com"},
	"codex":  {"api.openai.com", "auth.openai.com", "chatgpt.com"},
}

// Sources are the sites the review reads upstream: vulnerability databases, the distributions'
// trackers and package indexes, the kernel, code hosts, language package indexes and container
// registries. The README lists them; a test keeps the two the same.
var Sources = []string{
	"nvd.nist.gov", "services.nvd.nist.gov", "www.cve.org", "cveawg.mitre.org", "osv.dev", "api.osv.dev",
	"www.cisa.gov", "api.first.org", "www.kb.cert.org", "euvd.enisa.europa.eu",
	"*.debian.org", "ubuntu.com", "*.ubuntu.com", "launchpad.net", "*.launchpad.net", "*.redhat.com", "*.fedoraproject.org",
	"*.centos.org", "*.rockylinux.org", "*.almalinux.org", "linux.oracle.com", "alas.aws.amazon.com", "*.alpinelinux.org",
	"archlinux.org", "*.archlinux.org", "*.suse.com", "*.opensuse.org", "*.kernel.org",
	"github.com", "api.github.com", "raw.githubusercontent.com", "gitlab.com", "codeberg.org",
	"registry.npmjs.org", "pypi.org", "proxy.golang.org", "pkg.go.dev", "vuln.go.dev", "crates.io", "rustsec.org",
	"rubygems.org", "repo1.maven.org", "api.nuget.org", "packagist.org",
	"registry-1.docker.io", "auth.docker.io", "hub.docker.com", "ghcr.io", "lscr.io", "quay.io", "gcr.io", "mcr.microsoft.com",
	"public.ecr.aws", "registry.gitlab.com",
}

// Hosts is what the agent may reach for agent: its provider and the Sources.
func Hosts(agent string) []string {
	return append(append([]string{}, providers[agent]...), Sources...)
}

// Registry is the host of the registry an image reference pulls from, as Docker reads it: the
// first part of the name when it holds a dot or a port or is localhost, Docker Hub otherwise.
func Registry(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || !strings.ContainsAny(first, ".:") && first != "localhost" {
		return "registry-1.docker.io"
	}
	if host, _, ok := strings.Cut(first, ":"); ok && !strings.HasPrefix(first, "[") {
		first = host
	}
	if first == "docker.io" || first == "index.docker.io" {
		return "registry-1.docker.io"
	}
	return strings.ToLower(first)
}

// Match says whether host is one of patterns: equal to one, or below one that starts with "*.".
func Match(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		p = strings.ToLower(p)
		if suffix, ok := strings.CutPrefix(p, "*"); ok {
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}
