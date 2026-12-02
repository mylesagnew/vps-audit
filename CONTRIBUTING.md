# Contributing

Thanks for helping. vps-audit runs as root on people's servers, so the bar is
"small, readable, and obviously correct" rather than "clever".

## Local setup

You need `bash` 4+, [ShellCheck](https://www.shellcheck.net/),
[shfmt](https://github.com/mvdan/sh) v3.10+, [Bats](https://github.com/bats-core/bats-core),
and `python3` (the JSON tests use it). Optional: [actionlint](https://github.com/rhysd/actionlint)
and Docker.

```bash
make check        # lint + format check + Bats suite
make fmt          # apply shfmt formatting
make container    # full audit inside an Ubuntu container (needs Docker)
```

The full audit is Linux-only. On macOS run `make lint` locally and rely on CI
(or `make container`) for the rest.

## Design rules

1. **Decision logic is pure.** Each check gathers host state in `main()` and
   hands it to a pure `eval_*` (or helper) function that returns `STATUS|message`.
   Pure functions get Bats tests in `tests/bats/` by sourcing the script.
2. **Never a false PASS.** If a value cannot be measured, report `NA` (or `WARN`
   if the operator must act). If the data source is incomplete, say so in the
   message.
3. **Stable ids.** A check's `id` never changes once released. New checks need an
   entry in `KNOWN_IDS`, `meta_for`, `docs/checks.md`, and, if applicable,
   `cis_for`.
4. **No new side effects by default.** Network calls and host changes must be
   opt-in flags, log to stderr, and never change stdout or the exit code.
5. **Treat host data as hostile.** Anything read from the system goes through
   `check_security` (which sanitises) or the matching `*_escape` helper.
6. **Fail fast.** Validate arguments before the audit starts and exit `2`.

## Pull requests

- One logical change per PR, with a `CHANGELOG.md` entry under `[Unreleased]`.
- `make check` must pass; CI also runs the audit on Ubuntu, Debian, Rocky Linux
  and a bare Rocky image, and validates JSON output against the schema.
- If you change the JSON shape, update `docs/vps-audit.schema.json` and say so in
  the changelog (consumers key on it).

## Releasing (maintainer)

1. Bump `VPS_AUDIT_VERSION` in `scripts/vps-audit.sh` and roll `[Unreleased]`
   into a dated `## [X.Y.Z]` section in `CHANGELOG.md`.
2. Update the `VERSION=` examples in `README.md`.
3. Tag `vX.Y.Z` on `main` and push the tag. The release workflow refuses to
   publish if the tag, script version and changelog disagree.

## Security issues

Please do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
