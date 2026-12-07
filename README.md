# vps-audit

> [!IMPORTANT]
> **This repository has moved to [mylesagnew/host-audit](https://github.com/mylesagnew/host-audit)**
> (the `linux/` folder), together with the other host-audit auditors for Linux,
> Windows Server and macOS. It is archived and read-only. New releases, starting
> with [`linux-v4.1.1`](https://github.com/mylesagnew/host-audit/releases/tag/linux-v4.1.1), are
> published there; verify them with
> `gh attestation verify vps-audit.sh --repo mylesagnew/host-audit`.
> Existing releases below (v2.0.0-v4.1.0) and their attestations stay available
> here. Upgrade to linux-v4.1.1: it fixes a false `WARN` on `unattended-upgrades`.

[![Lint](https://github.com/mylesagnew/vps-audit/actions/workflows/lint.yml/badge.svg)](https://github.com/mylesagnew/vps-audit/actions/workflows/lint.yml)
[![Container tests](https://github.com/mylesagnew/vps-audit/actions/workflows/container-tests.yml/badge.svg)](https://github.com/mylesagnew/vps-audit/actions/workflows/container-tests.yml)
[![Release](https://img.shields.io/github/v/release/mylesagnew/vps-audit?sort=semver)](https://github.com/mylesagnew/vps-audit/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A single Bash script that tells you, in under a minute, whether a Linux server
has the basics right** — SSH, firewall, patching, brute-force protection, exposed
ports, SUID binaries — and gives you a result you can file as evidence or gate a
pipeline on.

- **Read-only and offline by default.** No network calls, no changes to the host,
  no dependencies beyond coreutils and the tools already on a server.
- **Verdicts you can trust.** Checks read *effective* state (`sshd -T`, firewall
  policy, package database), and anything the script cannot verify is reported
  as `WARN`/`N/A`, never a false `PASS`.
- **Built for operators and MSPs.** Stable check ids, JSON/SARIF/HTML output,
  per-role policies, drift detection against a baseline, and CI-friendly exit codes.

![Sample output](./docs/screenshot.png)

## Contents

- [Quick start](#quick-start)
- [What it checks](#what-it-checks)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Output and exit codes](#output-and-exit-codes)
- [Operating it at scale](#operating-it-at-scale)
- [Optional integrations](#optional-integrations)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Contributing](#contributing) · [Credits](#credits) · [License](#license)

## Quick start

```bash
VERSION=v4.1.0
curl -fsSLO "https://github.com/mylesagnew/vps-audit/releases/download/${VERSION}/vps-audit.sh"
curl -fsSLO "https://github.com/mylesagnew/vps-audit/releases/download/${VERSION}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing        # must print: vps-audit.sh: OK
chmod +x vps-audit.sh

sudo ./vps-audit.sh                              # coloured report + ./vps-audit-report-<ts>.txt
sudo ./vps-audit.sh --json --strict --no-report > audit.json   # CI gate
```

## What it checks

| Area | Check id(s) | What "good" looks like |
|------|-------------|------------------------|
| SSH | `ssh-root-login`, `ssh-password-auth`, `ssh-port` | Root login and password auth disabled in the **effective** config |
| Firewall | `firewall` | ufw/firewalld active, or nftables/iptables with a default-deny input policy |
| Patching | `system-updates`, `unattended-upgrades`, `system-restart` | No pending security updates; auto-updates installed **and enabled**; no pending reboot |
| Brute force | `intrusion-prevention`, `failed-logins` | Fail2ban or CrowdSec running; failed logins under threshold |
| Exposure | `port-security`, `running-services` | Few internet-facing ports (loopback excluded); a lean service list |
| Privilege | `suid-files`, `sudo-logging`, `password-policy` | Every SUID binary owned by a package; sudo logs to syslog; `minlen >= 12` |
| Health | `disk-usage`, `memory-usage`, `cpu-usage` | Below policy thresholds |

Per-check rationale, statuses and the indicative CIS mapping are in
[`docs/checks.md`](docs/checks.md). Run `./vps-audit.sh --list-checks` for the
ids, severities and remediations from the CLI.

## Requirements

- Linux with **Bash 4+**. Tested in CI on **Ubuntu 24.04, Debian 12 and Rocky
  Linux 9** (including a deliberately bare Rocky image).
- **Root** for a complete audit. Without root the script still runs, but SSH,
  auth-log, sudoers and SUID checks degrade and are marked unverified.
- Uses what is normally present: `coreutils`, `grep`, `awk`, `find`, plus
  `ss` (iproute2) or `netstat`, `free`/`sysctl` (procps), `systemctl`, and
  `dpkg`/`rpm`. Missing tools produce `N/A`, not errors.
- Debian/Ubuntu-specific checks (`unattended-upgrades`, apt `system-updates`)
  report `N/A` on other distributions.

## Installation

The script runs as **root**, so install a **tagged release** and verify it.
Do not pipe an unpinned script from `main` into a root shell.

```bash
VERSION=v4.1.0
curl -fsSLO "https://github.com/mylesagnew/vps-audit/releases/download/${VERSION}/vps-audit.sh"
curl -fsSLO "https://github.com/mylesagnew/vps-audit/releases/download/${VERSION}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing

# Recommended: verify the signed build provenance (keyless Sigstore, via GitHub CLI).
# This proves the file was built by this repository's release workflow.
gh attestation verify vps-audit.sh --repo mylesagnew/vps-audit
gh attestation verify SHA256SUMS   --repo mylesagnew/vps-audit

sudo install -m 0755 vps-audit.sh /usr/local/bin/vps-audit.sh
```

For development, clone the repo; the script lives at `scripts/vps-audit.sh`.

## Usage

```bash
sudo vps-audit.sh                                   # human-readable, writes a 0600 report file
sudo vps-audit.sh --no-report                       # console only
sudo vps-audit.sh -o /var/log/vps-audit/today.txt   # report to a specific path
sudo vps-audit.sh --json > audit.json               # machine-readable
sudo vps-audit.sh --policy config/roles/web.conf    # role-specific thresholds
sudo vps-audit.sh --strict --ignore ssh-port        # gate on WARN, but accept port 22
```

| Option | Description |
|--------|-------------|
| `--json` / `--jsonl` / `--sarif` / `--markdown` / `--html` | Output format on stdout (default: coloured text). |
| `-o, --output FILE` | Write the text report to `FILE`. Refuses symlinks, existing files and unsafe parent directories. |
| `--no-report` | Do not write a report file. |
| `--strict` | Exit `1` on `WARN` as well as `FAIL`. |
| `--ignore ID[,ID]` | Keep these checks in the output but out of the exit code. |
| `--fail-on ID[,ID]` | Exit `1` if these checks are `WARN` or `FAIL`, even without `--strict`. |
| `--baseline FILE` | Compare with a previous `--json`/`--jsonl` run and report drift. |
| `--fail-on-drift` | Exit `1` if any check got worse than the baseline (requires `--baseline`). |
| `--policy FILE` | Threshold overrides (`KEY=INTEGER`, never sourced). See [`config/`](config). |
| `--list-checks` | Print every check id, severity and remediation. |
| `--public-ip` | Look up the public IP via `api.ipify.org` (the only built-in network call). |
| `--webhook URL`, `--webhook-on always\|fail` | POST a minimal summary to an `https://` endpoint. |
| `--remediate`, `--remediate-apply`, `--remediate-only ID` | Dry-run or apply a small allowlist of fixes. |
| `-V, --version` / `-h, --help` | Version / full help. |

Unknown check ids in `--ignore`, `--fail-on` or `--remediate-only` are rejected,
so a typo cannot quietly switch off a CI gate. All validation happens before the
audit starts.

| Environment variable | Purpose |
|----------------------|---------|
| `VPS_AUDIT_WEBHOOK_URL` | Webhook URL when `--webhook` is not given; keeps a token out of `ps` and shell history. |
| `NO_COLOR` | Disable coloured output. |

## Output and exit codes

| Code | Meaning |
|------|---------|
| `0` | No `FAIL` (and no `WARN` under `--strict`). |
| `1` | Findings: any `FAIL`, any `WARN` under `--strict`, a `--fail-on` id, or drift under `--fail-on-drift`. |
| `2` | Usage or configuration error. Nothing was audited. |

`N/A` never affects the exit code. Every result carries a stable `id`, `status`
(`PASS`/`WARN`/`FAIL`/`NA`), `severity`, `message`, `remediation`, indicative
`cis` references, an `evidence` string with the observed value, and an `ignored`
flag. The JSON document validates against
[`docs/vps-audit.schema.json`](docs/vps-audit.schema.json) (checked in CI); see
[`docs/sample-report.md`](docs/sample-report.md) for an example.

| Format | Use it for |
|--------|------------|
| `--json` | Automation, dashboards, baselines |
| `--jsonl` | SIEM / log ingestion (one object per check, host + timestamp inlined) |
| `--sarif` | GitHub code scanning |
| `--markdown` | Tickets, PR comments |
| `--html` | A self-contained page to hand to a client (no external assets) |

## Operating it at scale

**Scheduling.** Ready-to-copy systemd service + timer and cron files are in
[`examples/`](examples); [`docs/deployment.md`](docs/deployment.md) walks through
them. Reports go to a root-only directory with mode `0600`.

**Per-role policies.** [`config/roles/`](config/roles) ships `web`, `database`
and `bastion` profiles; every key and default is documented in
[`config/vps-audit.example.conf`](config/vps-audit.example.conf). Policy files are
parsed (never sourced), must be root-owned and not world-writable when the audit
runs as root, and must keep each `*_WARN <= *_FAIL`.

**Drift detection.** Capture a known-good run, then report only what changed:

```bash
sudo vps-audit.sh --json --no-report > /etc/vps-audit/baseline.json
sudo vps-audit.sh --json --no-report --baseline /etc/vps-audit/baseline.json --fail-on-drift
```

The output gains a `drift` object with `regressed` and `improved` (`{id, from, to}`),
`new` and `removed`.

**Exceptions.** Accept a known deviation without losing visibility:
`--ignore ssh-port` keeps the result in the report (marked `ignored`) but out of
the exit code; `--fail-on firewall` hard-gates one control even without `--strict`.

## Optional integrations

Both are off unless you ask for them, and log only to stderr.

### Webhook

```bash
sudo VPS_AUDIT_WEBHOOK_URL='https://hooks.example.com/T0K3N' vps-audit.sh --webhook-on fail
```

- `https://` only. The URL is passed to `curl` through a config descriptor, not
  argv, so the token is not visible in the process list.
- The body is deliberately minimal: tool, hostname, summary and the `WARN`/`FAIL`
  findings (`id`, `status`, `severity`, `message`). Evidence strings, public IP,
  port lists and SUID paths are **not** sent.
- Delivery failures are reported on stderr and never change stdout or the exit code.

### Remediation

> ⚠️ `--remediate-apply` **modifies the system as root.** `--remediate` alone is
> a dry run that only prints the plan.

```bash
sudo vps-audit.sh --remediate                                  # plan only
sudo vps-audit.sh --remediate-apply --remediate-only ssh-password-auth
```

Only `FAIL`ed checks from a short allowlist are touched:

| Check id | Fix | Safeguards |
|----------|-----|-----------|
| `ssh-root-login` | `PermitRootLogin no` | Written to `sshd_config.d/00-vps-audit.conf` (or the top of `sshd_config`), validated with `sshd -t`, then **confirmed with `sshd -T`**; rolled back if the effective value did not change. Original file backed up. |
| `ssh-password-auth` | `PasswordAuthentication no` | Same. Beats cloud-init's `50-cloud-init.conf`. Make sure your SSH key works first. |
| `firewall` | Enable `ufw` | Only when ufw is the installed tool **and** the SSH port was read from `sshd -T`; the SSH port is allowed first, and enabling is aborted if that fails. |
| `unattended-upgrades` | Install the package | apt only, non-interactive. |

Remediation does not re-audit: run the audit again to confirm.

## Security model

vps-audit runs as root on machines you care about, so it is written to be
boring and auditable. In short:

- **No surprise side effects.** Read-only, no network, no host changes unless
  you pass `--public-ip`, `--webhook`/`VPS_AUDIT_WEBHOOK_URL` or `--remediate-apply`.
- **Hardened execution.** Fixed `PATH`, `IFS` and `LC_ALL=C` before any command
  runs; `umask 077`; the report is created atomically with `O_EXCL` (no symlink
  or clobber races) and mode `0600`.
- **Untrusted host data stays data.** File paths, hostnames and tool output are
  stripped of control characters before they reach your terminal, JSON, HTML or
  Markdown, so a hostile filename cannot inject terminal escapes or break parsers.
- **Inputs that steer the verdict are validated.** Policy and baseline files must
  be regular, not world-writable, and root-owned when running as root; check ids
  are validated; policy errors cite line numbers, not file contents.
- **Supply chain.** Releases ship a checksum and a Sigstore build-provenance
  attestation; CI actions are pinned by commit SHA and updated by Dependabot.

Do not grant a non-root user `sudo` rights to run this script with arbitrary
arguments: `--output` and `--remediate-apply` are root-level operations by design.
The full threat model, including what the tool does **not** defend against, is in
[`docs/threat-model.md`](docs/threat-model.md). Report vulnerabilities privately
via [SECURITY.md](SECURITY.md).

## Limitations

- A point-in-time configuration review, not an intrusion detector, vulnerability
  scanner or a substitute for a professional assessment.
- The SUID scan covers the root filesystem only (`find -xdev`); separately mounted
  `/home`, `/var` etc. are not scanned.
- Patch status is apt-only; on RPM distributions use `dnf check-update --security`.
- Thresholds (services, ports, resource usage) are heuristics: tune them per role
  with `--policy`.
- Container hosts: the audit sees the host, not each container's configuration.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for
the local toolchain (`make check` runs ShellCheck, shfmt and the Bats suite) and
the design rules every check follows.

## Credits

vps-audit started as [vernu/vps-audit](https://github.com/vernu/vps-audit) by
Israel Abebe (now [nuver-labs/vps-audit](https://github.com/nuver-labs/vps-audit)).
This fork is maintained by [@mylesagnew](https://github.com/mylesagnew) and adds
hardened output handling, JSON and schema output, role profiles, drift detection,
attested releases and container CI. To support the original author, see the
upstream repository.

## License

[MIT](LICENSE).
