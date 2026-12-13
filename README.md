<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tripcoil_logo_icon_dark_mode.svg">
  <img src="assets/tripcoil_logo_icon_light_mode.svg" alt="Tripcoil logo" height="72">
</picture>

# Tripcoil

Tripcoil watches a running Linux server: it finds what is running, audits the running versions for
known vulnerabilities, and has an AI agent judge which findings can be exploited on that machine.
It runs as a service (systemd, or OpenRC on Alpine) and writes an evidence folder per run.

## Install

As root, on Linux (amd64 or arm64):

```sh
curl -fsSL https://tools.klar.ws/tripcoil/install.sh | sudo sh
```

The installer puts the binary into `/usr/local/bin`. It checks the release's Ed25519 signature
with the key it holds (this needs `openssl`), then the download's checksum. Environment
variables: `TRIPCOIL_VERSION` (pin a version), `TRIPCOIL_INSTALL_DIR` (default `/usr/local/bin`),
`TRIPCOIL_BASE_URL`. Releases are also on GitHub.

To not trust tools.klar.ws with the installer, take it from this repository at a release tag. It
still downloads the release from tools.klar.ws, but refuses one that its key did not sign:

```sh
curl -fsSL https://raw.githubusercontent.com/klar-web-services/tripcoil/v2.7.0/install.sh | sudo TRIPCOIL_VERSION=2.7.0 sh
```

### Build it yourself

Releases are reproducible: building a release tag gives exactly that release's binary. With Go
(`build.sh` gets the version that `go.mod` names):

```sh
git clone https://github.com/klar-web-services/tripcoil.git && cd tripcoil
git checkout v2.7.0
./build.sh
sudo install -m 755 -o root -g root tripcoil /usr/local/bin/tripcoil
```

To check a release instead of installing your build, compare the SHA-256 that `build.sh` prints
with the release's binary (on arm64, `aarch64` in place of `x86_64` and `GOARCH=arm64 ./build.sh`):

```sh
curl -fsSL https://tools.klar.ws/tripcoil/v2.7.0/tripcoil-x86_64-unknown-linux-gnu.tar.gz | tar -xzO | sha256sum
```

## Use

```sh
sudo tripcoil setup     # the agent's user, /etc/tripcoil/tripcoil.yaml and the service
sudo tripcoil doctor    # checks the setup, the agent CLI and its sandbox, and the Zosia secret
sudo tripcoil run       # one run now; the service runs every 6 hours
sudo tripcoil report    # the latest report
sudo tripcoil status    # the service, the last and next run, a run in progress, the last report sent to Zosia
sudo tripcoil zosia connect # optional: send the reports to Zosia (see below)
sudo tripcoil update    # the latest release, then restarts the service
sudo tripcoil uninstall # removes Tripcoil; Node.js and Claude Code stay
```

As root, run the commands without `sudo`. `setup` asks which agent CLI reviews the runs (Claude
Code, Codex, or none). For Claude Code it offers to install Node.js 22 and Claude Code (with apt,
dnf, pacman or apk; on older Debian, Ubuntu and RHEL from NodeSource's repository), then runs
`claude setup-token`, saves the token it prints to `/etc/tripcoil/agent.env` and checks the host.
Claude Code reviews run on your Claude subscription (Pro or Max), not API billing. For Codex,
`setup` prints how to install it and give it an OpenAI API key, billed per use.
The review runs the CLI as the unprivileged user `tripcoil-agent` in an OS-enforced sandbox; on
systemd it needs systemd 247 or later.

### What the agent can reach

The sandbox has a network namespace of its own, with only loopback in it. Its one way out is a
proxy inside Tripcoil, which connects only to the agent's provider (Claude Code:
`api.anthropic.com`, `claude.ai`, `platform.claude.com`; Codex: `api.openai.com`,
`auth.openai.com`, `chatgpt.com`), to the registries of the images the run found, to
`review.allowHosts`, and to these sites, where the review checks advisories and upstream fixes
(`*.` includes subdomains): `nvd.nist.gov`, `services.nvd.nist.gov`, `www.cve.org`, `cveawg.mitre.org`, `osv.dev`, `api.osv.dev`, `www.cisa.gov`, `api.first.org`, `www.kb.cert.org`, `euvd.enisa.europa.eu`, `*.debian.org`, `ubuntu.com`, `*.ubuntu.com`, `launchpad.net`, `*.launchpad.net`, `*.redhat.com`, `*.fedoraproject.org`, `*.centos.org`, `*.rockylinux.org`, `*.almalinux.org`, `linux.oracle.com`, `alas.aws.amazon.com`, `*.alpinelinux.org`, `archlinux.org`, `*.archlinux.org`, `*.suse.com`, `*.opensuse.org`, `*.kernel.org`, `github.com`, `api.github.com`, `raw.githubusercontent.com`, `gitlab.com`, `codeberg.org`, `registry.npmjs.org`, `pypi.org`, `proxy.golang.org`, `pkg.go.dev`, `vuln.go.dev`, `crates.io`, `rustsec.org`, `rubygems.org`, `repo1.maven.org`, `api.nuget.org`, `packagist.org`, `registry-1.docker.io`, `auth.docker.io`, `hub.docker.com`, `ghcr.io`, `lscr.io`, `quay.io`, `gcr.io`, `mcr.microsoft.com`, `public.ecr.aws`, `registry.gitlab.com`.
It never connects to private or local addresses that `review.allowAddresses` does not name. The
agent makes no DNS query of its own, web search runs at the provider, and each run's
`agent/network.log` lists every connection the proxy opened or refused.

### Updates

Tripcoil does not update itself unless you turn that on; `setup` asks. With `autoUpdate: true`,
it installs a newer signed release of the same major version before each run, as root, so whoever
can sign a Tripcoil release can then run code as root on the machine. Without it, `tripcoil
status` and each run's summary say when a newer release is out. A new major version always needs
`update`.

`update` replaces the binary, in the folder it is installed in, with the latest release, or says
that it is already up to date. It checks the release's signature, runs the installer that came
with your version, checksum check included, and then restarts a running service. It never
installs a release older than the running one. When a run is in progress it asks before it
interrupts it; without an answer it leaves the service alone and prints the restart command.
Releases before 1.1.0 have no `update`: run the installer again instead.

## Configuration

`/etc/tripcoil/tripcoil.yaml` with the defaults. `setup` writes all of it except `newImages` and
the `zosia` part, whose defaults apply without them:

```yaml
version: 1
interval: 6h
autoUpdate: false        # true: before each run, install a newer signed release of the same major version, as root
review:
  agent: claude            # claude | codex | none
  command: ""              # path to the CLI; empty: look it up on the system path
  model: ""                # passed to the CLI when set
  extraArgs: []            # appended to the CLI's arguments
  timeout: 60m             # for a whole review; what did not fit is asked in the next run
  maxAge: 168h             # look upstream for fixes again after this long
  envFile: /etc/tripcoil/agent.env # root-only KEY=value lines for the CLI, such as its token
  memoryMax: 2G
  cpuQuota: 100%           # of one CPU
  allowHosts: []           # more hosts the agent may reach through Tripcoil's proxy, such as a model gateway; "*.example.org" includes subdomains
  allowAddresses: []       # private or local addresses it may reach, by name or address
audit:
  maxDatabaseAgeHours: 48
  newImages: true          # when an image's tag now points to a newer image, download and scan that one too
retention:
  keepRuns: 30             # the last reviewed run is always kept as well
zosia:
  secretFile: /etc/tripcoil/zosia.secret # reports go to Zosia when this file exists; "" turns sending off
  url: ""                  # for testing only: another Zosia
  key: ""                  # for testing only: that Zosia's report key
```

Unknown fields and invalid values are errors that name the line. `interval` is at least `15m`.
`review.envFile` and `zosia.secretFile` must be owned by root and readable by nobody else. After a change, reload the
service (`sudo systemctl reload tripcoil`, or `sudo rc-service tripcoil reload`).

## Zosia (optional)

[Zosia](https://zosiasec.com) is a dashboard for every machine Tripcoil watches and every repository Shearbolt gates. Tripcoil works the same without it.

When `/etc/tripcoil/zosia.secret` exists, Tripcoil sends each finished run's report (what `tripcoil report --json` prints, without the advisory texts) to Zosia after the run. It is encrypted to Zosia's public key and bound to your secret, so only Zosia can read it and only into your account. Sending never changes a run's result; `tripcoil status` shows the last send. Before a run,
Tripcoil reads which alerts you marked as waiting in Zosia, and the report's verdict counts them
as waiting.

`sudo tripcoil zosia connect` connects the machine: it shows a code, you approve it in your browser at https://zosiasec.com/app/connect, and Tripcoil stores the secret it receives. `sudo tripcoil setup` offers the same. On a host set up by a script, make a secret at https://zosiasec.com/app/secrets and write it yourself:

    sudo install -m 600 -o root -g root /dev/null /etc/tripcoil/zosia.secret
    echo 'zosia_…' | sudo tee /etc/tripcoil/zosia.secret >/dev/null

To disconnect, delete the file (or the secret in Zosia). Zosia names the machine by a key derived from `/etc/machine-id` without sending it; give cloned machines a new machine ID (`systemd-machine-id-setup` after removing `/etc/machine-id`), or they show up as one.

## License

MIT, see [LICENSE](LICENSE).
