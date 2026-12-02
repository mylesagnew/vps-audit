# Threat model

vps-audit is a root-privileged script that reads sensitive host state and, on
request, changes it. This document records what it protects against, what it
deliberately does not, and the design decisions behind each control, so that
operators and auditors can judge whether it is safe to run in their environment.

## Assets

| Asset | Why it matters |
|-------|----------------|
| The host itself | The script runs as root; a bug can become root code execution or a lock-out. |
| The verdict | A false `PASS` is worse than no audit: it creates false assurance in reports and CI gates. |
| The report | Hostname, open ports, service inventory, SUID paths and (optionally) public IP: reconnaissance-grade data. |
| Webhook secrets | Chat/automation webhook URLs usually embed a bearer token. |

## Trust boundaries and adversaries

| Adversary | Can influence | Assumed **not** able to |
|-----------|---------------|-------------------------|
| Unprivileged local user | File names (e.g. in `/tmp`, their home), world-writable directories, process listing (`ps`), files they own | Modify root-owned files or the script itself |
| Network observer | Traffic leaving the host | Break TLS |
| Compromised CI runner / mirror | The script you download | Forge a Sigstore attestation for this repository |
| The operator | Every flag and input file | — (trusted; see "Out of scope") |

## Controls

| Threat | Control | Where |
|--------|---------|-------|
| Poisoned `PATH`/`IFS` runs an attacker binary as root | `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `IFS` reset, set before any command | `main()` |
| Locale changes tool output and breaks parsing (silent wrong verdict) | `LC_ALL=C` | `main()` |
| Symlink / clobber attack on the report file | Atomic `O_CREAT\|O_EXCL` open (noclobber), refuses symlinks, existing files and world-writable non-sticky parents; `umask 077` gives `0600` with no post-open `chmod` | `safe_open_report` |
| Terminal escape injection via hostile file names or hostnames | Control characters replaced before output; console output via `printf '%s'`, never `echo -e` | `sanitize`, `say` |
| Breaking JSON/HTML/Markdown consumers | JSON strings escaped and stripped of control characters; HTML and Markdown escaping | `json_escape`, `html_escape`, `md_escape` |
| Policy file as a code-execution vector | Parsed as `KEY=INTEGER`, never sourced; unknown keys rejected | `load_policy` |
| Non-root user weakening a root audit via policy/baseline | File must be regular, not world-writable, and root-owned when running as root | `check_trusted_file` |
| `--policy` as a file-read primitive under a sudo rule | Errors cite line numbers only, never file contents | `load_policy` |
| FIFO / device as input hangs the audit | Only regular files accepted | `check_trusted_file` |
| A typo silently disabling a CI gate | Check ids in `--ignore`/`--fail-on`/`--remediate-only` are validated | `validate_ids` |
| False `PASS` from incomplete data | Unmeasurable values → `NA`; SSH verdicts without `sshd -T` → tagged unverified, `PASS` downgraded to `WARN`; missing log source → `NA` | `status_from_thresholds`, `downgrade_unverified` |
| Webhook token exposure | `https://` only (`--proto =https`); URL passed via a curl config descriptor, not argv; env var supported to keep it out of shell history; URL characters that could break the config line are rejected | `valid_webhook_url`, `send_webhook` |
| Over-sharing via webhook | Payload limited to summary + WARN/FAIL id/status/severity/message | `webhook_payload` |
| Remediation locks the operator out | ufw only enabled when ufw is the installed tool and the SSH port came from `sshd -T`; SSH port allowed first, abort if that fails | `remediation_blocker`, `enable_ufw` |
| Remediation reports success but changes nothing | sshd change validated with `sshd -t` **and** effective value confirmed with `sshd -T`; rolled back otherwise | `sshd_try_set` |
| Tampered download | SHA-256 manifest plus Sigstore build-provenance attestation for both the script and the manifest; release pre-flight checks tag == script version | `.github/workflows/release.yml` |
| Compromised CI dependency | Actions pinned by commit SHA, tool downloads checksum-verified, least-privilege `permissions`, `persist-credentials: false` | `.github/workflows/` |

## Out of scope / residual risk

- **The operator is trusted.** Anyone who can run the script as root can already
  do anything. Do **not** grant a non-root user a `sudo` rule for this script with
  arbitrary arguments: `--output` creates root-owned files at a chosen path and
  `--remediate-apply` changes system configuration by design.
- **A root-level compromise.** If an attacker already has root, they can fake any
  output this tool reads (`sshd`, `ss`, the package database). vps-audit is a
  configuration review, not a rootkit detector.
- **Report confidentiality after creation.** The report is `0600` and
  `.gitignore`d; where you copy it afterwards is up to you.
- **Webhook endpoint trust.** The receiving service sees the hostname and findings.
- **`--public-ip`** sends one HTTPS request to `api.ipify.org`, revealing that the
  host ran the tool.
- **Heuristic checks.** Thresholds (service count, open ports, resource usage) are
  judgement calls, tunable via `--policy`.
