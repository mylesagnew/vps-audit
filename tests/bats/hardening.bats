#!/usr/bin/env bats
#
# v4.1 hardening: output sanitising, input validation, trusted files, and the
# fail-fast argument checks. Pure functions are tested by sourcing the script;
# the CLI checks all exit (code 2) before any host check runs, so they are fast
# and hermetic.

setup() {
    SCRIPT="${BATS_TEST_DIRNAME}/../../scripts/vps-audit.sh"
    TMP="$(mktemp -d)"
    cd "$TMP" || return 1
    source "$SCRIPT"
}

teardown() {
    rm -rf "$TMP"
}

# Bats ignores a failing `! cmd` (bash exempts negated commands from errexit),
# so assert "this must fail" explicitly.
refute() {
    if "$@"; then return 1; fi
}

# --- output sanitising -----------------------------------------------------

@test "sanitize replaces control characters (ANSI escape, CR) and flattens newlines" {
    out=$(sanitize $'/tmp/\033[2Jevil\rname\nnext')
    [[ "$out" != *$'\033'* ]]
    [[ "$out" != *$'\r'* ]]
    [[ "$out" != *$'\n'* ]]
    [[ "$out" == "/tmp/?[2Jevil?name next" ]]
}

@test "json_escape output never contains raw control characters" {
    out=$(json_escape $'a"b\\c\x01d\x1be')
    [ "$out" = 'a\"b\\c?d?e' ]
}

@test "say prints backslash sequences literally (no echo -e interpretation)" {
    JSON_OUTPUT=false
    out=$(say 'path\033[31m\n')
    [ "$out" = 'path\033[31m\n' ]
}

@test "check_security sanitises the stored message and evidence" {
    JSON_OUTPUT=true IGNORE_IDS=""
    PASS_COUNT=0 WARN_COUNT=0 FAIL_COUNT=0 NA_COUNT=0
    R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
    # FD 3 is the report file in the script but Bats' own TAP channel here.
    check_security suid-files "SUID Files" FAIL $'bad\033]0;owned\afile' $'ev\033x' 3>/dev/null
    [[ "${R_MSG[0]}" != *$'\033'* ]]
    [[ "${R_EVID[0]}" != *$'\033'* ]]
}

@test "html_escape also escapes single quotes" {
    [ "$(html_escape "a'b")" = "a&#39;b" ]
}

# --- port classification ----------------------------------------------------

@test "classify_listen_addr: whole 127/8, zone suffix and mapped loopback" {
    [ "$(classify_listen_addr '127.0.0.53%lo')" = loopback ] # systemd-resolved
    [ "$(classify_listen_addr 127.0.0.54)" = loopback ]
    [ "$(classify_listen_addr '[::ffff:127.0.0.1]')" = loopback ]
    [ "$(classify_listen_addr '[fe80::1%eth0]')" = public ]
    [ "$(classify_listen_addr 10.0.0.5)" = public ]
}

@test "ports_summary does not count systemd-resolved as internet-facing" {
    res=$(printf '%s\n' '127.0.0.53%lo:53' '127.0.0.54:53' '0.0.0.0:22' | ports_summary)
    [ "$res" = "2|1|22,53|22" ]
}

# --- evaluators ---------------------------------------------------------------

@test "eval_unattended: installed+enabled pass, installed-only warn, missing fail" {
    [ "$(eval_unattended 1 1 | cut -d'|' -f1)" = PASS ]
    [ "$(eval_unattended 1 0 | cut -d'|' -f1)" = WARN ]
    [ "$(eval_unattended 0 0 | cut -d'|' -f1)" = FAIL ]
}

@test "dpkg_status_installed rejects removed-but-not-purged packages" {
    dpkg_status_installed "install ok installed"
    refute dpkg_status_installed "deinstall ok config-files"
    refute dpkg_status_installed ""
}

@test "downgrade_unverified turns PASS into WARN and tags every verdict" {
    [[ "$(downgrade_unverified 'PASS|ok')" == "WARN|ok [unverified:"* ]]
    [[ "$(downgrade_unverified 'FAIL|bad')" == "FAIL|bad [unverified:"* ]]
}

@test "status_from_thresholds returns NA for an unmeasured value" {
    [ "$(status_from_thresholds '' 10 50)" = NA ]
    [ "$(status_from_thresholds 'n/a' 10 50)" = NA ]
}

@test "report_threshold records NA instead of a false FAIL" {
    JSON_OUTPUT=true IGNORE_IDS=""
    PASS_COUNT=0 WARN_COUNT=0 FAIL_COUNT=0 NA_COUNT=0
    R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
    report_threshold memory-usage "Memory Usage" "" 50 80 "" p w f 3>/dev/null
    [ "${R_STATUS[0]}" = NA ]
    [ "$FAIL_COUNT" -eq 0 ]
}

# --- validation helpers -------------------------------------------------------

@test "validate_ids accepts known ids and reports the first unknown one" {
    validate_ids "firewall ssh-port" "$KNOWN_IDS"
    run validate_ids "firewall firewal" "$KNOWN_IDS"
    [ "$status" -eq 1 ]
    [ "$output" = firewal ]
}

@test "every id meta_for knows is in KNOWN_IDS" {
    for id in $KNOWN_IDS; do
        [ -n "$(meta_for "$id")" ]
    done
    for id in $REMEDIABLE_IDS; do
        [ -n "$(remediation_for "$id")" ]
    done
}

@test "valid_webhook_url: https only, no injection characters" {
    valid_webhook_url "https://hooks.example.com/abc?token=x"
    refute valid_webhook_url "http://hooks.example.com/"
    refute valid_webhook_url "file:///etc/shadow"
    refute valid_webhook_url "https://"
    refute valid_webhook_url 'https://x/"
-o /tmp/p'
    refute valid_webhook_url 'https://x/a b'
    refute valid_webhook_url 'https://x/a\b'
}

@test "check_trusted_file rejects non-regular and world-writable files" {
    run check_trusted_file /dev/null "policy file"
    [ "$status" -eq 1 ]
    printf 'DISK_WARN=1\n' >"$TMP/ww.conf"
    chmod 0666 "$TMP/ww.conf"
    run check_trusted_file "$TMP/ww.conf" "policy file"
    [ "$status" -eq 1 ]
    [[ "$output" == *"world-writable"* ]]
    chmod 0644 "$TMP/ww.conf"
    if [ "$(id -u)" -ne 0 ]; then
        check_trusted_file "$TMP/ww.conf" "policy file"
    fi
}

@test "sshd_remediation_target prefers a 00- drop-in when sshd_config Includes one" {
    mkdir -p "$TMP/ssh/sshd_config.d"
    printf 'Include %s/ssh/sshd_config.d/*.conf\nPort 22\n' "$TMP" >"$TMP/ssh/sshd_config"
    [ "$(sshd_remediation_target "$TMP/ssh/sshd_config" "$TMP/ssh/sshd_config.d")" = "$TMP/ssh/sshd_config.d/00-vps-audit.conf" ]
    printf 'Port 22\n' >"$TMP/ssh/sshd_config"
    [ "$(sshd_remediation_target "$TMP/ssh/sshd_config" "$TMP/ssh/sshd_config.d")" = "$TMP/ssh/sshd_config" ]
}

# --- CLI: fail fast with exit 2, before any host check ------------------------

@test "--version prints the version" {
    run bash "$SCRIPT" --version
    [ "$status" -eq 0 ]
    [[ "$output" == "vps-audit $VPS_AUDIT_VERSION"* ]]
}

@test "--list-checks prints every known id" {
    run bash "$SCRIPT" --list-checks
    [ "$status" -eq 0 ]
    for id in $KNOWN_IDS; do
        [[ "$output" == *"$id"* ]]
    done
}

@test "a typo in --fail-on is rejected instead of silently never gating" {
    run bash "$SCRIPT" --fail-on firewal
    [ "$status" -eq 2 ]
    [[ "$output" == *"unknown check id 'firewal'"* ]]
    [ -z "$(ls vps-audit-report-* 2>/dev/null)" ]
}

@test "a typo in --ignore is rejected" {
    run bash "$SCRIPT" --ignore ssh-port,nope
    [ "$status" -eq 2 ]
    [[ "$output" == *"'nope'"* ]]
}

@test "--remediate-only rejects ids without an auto-remediation" {
    run bash "$SCRIPT" --remediate-only disk-usage
    [ "$status" -eq 2 ]
    [[ "$output" == *"no auto-remediation"* ]]
}

@test "--webhook rejects plain http" {
    run bash "$SCRIPT" --webhook http://example.com/hook
    [ "$status" -eq 2 ]
    [[ "$output" == *"https://"* ]]
}

@test "VPS_AUDIT_WEBHOOK_URL is validated too" {
    VPS_AUDIT_WEBHOOK_URL="ftp://example.com" run bash "$SCRIPT"
    [ "$status" -eq 2 ]
}

@test "--fail-on-drift without --baseline is a usage error" {
    run bash "$SCRIPT" --fail-on-drift
    [ "$status" -eq 2 ]
    [[ "$output" == *"requires --baseline"* ]]
}

@test "--baseline must be a regular file" {
    run bash "$SCRIPT" --baseline /dev/null
    [ "$status" -eq 2 ]
    run bash "$SCRIPT" --baseline "$TMP/missing.json"
    [ "$status" -eq 2 ]
}

@test "--no-report and --output are mutually exclusive" {
    run bash "$SCRIPT" --no-report -o "$TMP/r.txt"
    [ "$status" -eq 2 ]
    [ ! -e "$TMP/r.txt" ]
}

@test "--remediate-apply as non-root fails before auditing" {
    [ "$(id -u)" -eq 0 ] && skip "running as root"
    run bash "$SCRIPT" --remediate-apply
    [ "$status" -eq 2 ]
    [[ "$output" == *"must run as root"* ]]
}

# --- policy files ------------------------------------------------------------

@test "policy errors cite the line number, never the line content" {
    printf 'DISK_WARN=10\nSECRET_TOKEN=hunter2\n' >"$TMP/p.conf"
    run bash "$SCRIPT" --policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    [[ "$output" == *"line 2"* ]]
    [[ "$output" != *"hunter2"* ]]
    [[ "$output" != *"SECRET_TOKEN"* ]]
}

@test "policy lines that are not KEY=INTEGER are rejected" {
    printf 'root:x:0:0:root:/root:/bin/bash\n' >"$TMP/p.conf"
    run bash "$SCRIPT" --policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    [[ "$output" != *"root:x"* ]]
}

@test "policy with WARN above FAIL is rejected" {
    printf 'DISK_WARN=90\nDISK_FAIL=80\n' >"$TMP/p.conf"
    run bash "$SCRIPT" --policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    [[ "$output" == *"DISK_WARN"* ]]
}

@test "policy integers are bounded (no arithmetic overflow)" {
    printf 'DISK_WARN=99999999999999999999\n' >"$TMP/p.conf"
    run bash "$SCRIPT" --policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
}

@test "shipped role policies still load and validate" {
    for f in "${BATS_TEST_DIRNAME}"/../../config/roles/*.conf "${BATS_TEST_DIRNAME}"/../../config/vps-audit.example.conf; do
        # Copy so the permission/owner checks see a file we own.
        install -m 0644 "$f" "$TMP/role.conf"
        (
            load_policy "$TMP/role.conf"
            check_policy_order
        )
    done
}
