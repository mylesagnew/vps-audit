#!/usr/bin/env bash
#
# VPS Security Audit Tool
# Fork of https://github.com/vernu/vps-audit (MIT) — maintained by mylesagnew.
#
# Hardened revision. Fixes applied vs. upstream:
#   #1 journalctl failed-login check now actually executes (was a literal filename)
#   #2 iptables/nftables firewall check verifies policy/rules (no longer always PASS)
#   #3 SUID check: -xdev + package-baseline verification (no blanket path whitelist)
#   #4 Port check parses bind address to separate public from loopback
#   #5 Sudo logging: syslog treated as the secure default (no false FAIL)
#   #6 Password policy: comment-aware, >=12, checks pwquality.conf.d + PAM
#   #7 SSH parsed from `sshd -T` effective config (not brittle grep)
#   #8 Exit code + --json output so it can gate a CI/CD pipeline
#   #9 Hardened root execution: safe PATH/IFS, symlink/clobber-safe report FD
#  #10 External public-IP lookup is opt-in (--public-ip); off by default
#  #11 Race-free report open (atomic O_CREAT|O_EXCL; no chmod-by-name re-open)
#  #12 Stable, machine-readable check IDs in JSON output
#  #13 Decision logic factored into pure eval_* functions (unit-testable);
#      the script is sourceable (guarded main) so host state can be mocked
#  #14 Per-check severity + remediation, not_applicable status, tool version/
#      commit in JSON; thresholds configurable via a --policy file
#  #15 JSONL and SARIF output modes; --ignore/--fail-on policy exceptions;
#      port + SUID parsers extracted into unit-testable functions
#  #16 Markdown/HTML reports; per-check CIS mapping + evidence in JSON
#  #17 Baseline drift mode (--baseline/--fail-on-drift); multi-distro CI matrix
#  #18 Opt-in webhook output; gated, dry-run-by-default auto-remediation
#  #19 Output sanitising (no terminal-escape / JSON injection from host data),
#      LC_ALL=C parsing, loopback-aware port classification (127.0.0.0/8, %zone)
#  #20 Check-id validation for --ignore/--fail-on/--remediate-only (typos no
#      longer silently weaken a CI gate); trusted-file checks for --policy and
#      --baseline; https-only webhook with the URL kept out of the process list
#  #21 sshd remediation verifies the EFFECTIVE value (drop-in aware) and rolls
#      back otherwise; ufw remediation only when ufw is the active tool
#
# See CHANGELOG.md, docs/checks.md and docs/threat-model.md.
#

# Tool identity (COMMIT is stamped in released artifacts by the release workflow)
VPS_AUDIT_VERSION="4.1.0"
VPS_AUDIT_COMMIT="unknown"

# Every check id this script can emit. Used to reject typos in --ignore /
# --fail-on, which would otherwise silently weaken a CI gate.
KNOWN_IDS="system-restart ssh-config ssh-root-login ssh-password-auth ssh-port
firewall unattended-upgrades intrusion-prevention auth-log failed-logins
system-updates running-services port-security disk-usage memory-usage cpu-usage
sudo-logging password-policy suid-files"
# The subset with an allowlisted auto-remediation (see remediation_for).
REMEDIABLE_IDS="ssh-root-login ssh-password-auth firewall unattended-upgrades"

# ===========================================================================
# Pure evaluators: NO host access and NO side effects. Each returns a single
# line "STATUS|message" (or, for the threshold primitive, just "STATUS"), so
# they can be unit-tested against mocked host state. The live checks below feed
# them values gathered from the system.
# ===========================================================================

# status_from_thresholds VALUE WARN_AT FAIL_AT
#   VALUE < WARN_AT => PASS ; VALUE < FAIL_AT => WARN ; else FAIL
#   A non-integer VALUE (the measurement failed) yields NA instead of a bogus
#   FAIL, so a missing tool never masquerades as a finding.
status_from_thresholds() {
    local v="$1" warn_at="$2" fail_at="$3"
    if ! [[ "$v" =~ ^[0-9]+$ ]]; then
        echo NA
    elif [ "$v" -lt "$warn_at" ]; then
        echo PASS
    elif [ "$v" -lt "$fail_at" ]; then
        echo WARN
    else
        echo FAIL
    fi
}

eval_ssh_root_login() {
    case "$1" in
        no)
            echo "PASS|Root login is disabled (PermitRootLogin no)"
            ;;
        prohibit-password | forced-commands-only | without-password)
            echo "WARN|Root login restricted to keys only ($1) - set 'PermitRootLogin no' for full lockout"
            ;;
        *)
            echo "FAIL|Root login is allowed ($1) - set 'PermitRootLogin no' in /etc/ssh/sshd_config"
            ;;
    esac
}

eval_ssh_password() {
    if [ "$1" = "no" ]; then
        echo "PASS|Password authentication is disabled, key-based auth only"
    else
        echo "FAIL|Password authentication is enabled - use key-based authentication only"
    fi
}

# eval_ssh_port PORT UNPRIVILEGED_START
eval_ssh_port() {
    local port="$1" unpriv="$2"
    if [ "$port" = "22" ]; then
        echo "WARN|Using default port 22 - a non-standard port reduces automated scanning noise"
    elif [ "$port" -ge "$unpriv" ] 2>/dev/null; then
        echo "FAIL|Using unprivileged port $port - use a port below $unpriv so non-root users cannot bind it"
    else
        echo "PASS|Using non-default privileged port $port"
    fi
}

# eval_firewall_iptables POLICY RULE_COUNT
eval_firewall_iptables() {
    local policy="$1" rules="$2"
    if [ "$policy" = "DROP" ] || [ "$policy" = "REJECT" ]; then
        echo "PASS|INPUT chain default policy is $policy"
    elif [ "${rules:-0}" -gt 0 ]; then
        echo "WARN|INPUT policy is ACCEPT but $rules rules exist - verify they actually restrict traffic"
    else
        echo "FAIL|INPUT policy is ACCEPT with no rules - the host is not firewalled"
    fi
}

# eval_ips INSTALLED ACTIVE  (each 0/1)
eval_ips() {
    case "$1$2" in
        11) echo "PASS|Fail2ban or CrowdSec is installed and running" ;;
        10) echo "WARN|Fail2ban or CrowdSec is installed but not running" ;;
        *) echo "FAIL|No intrusion prevention system (Fail2ban or CrowdSec) is installed" ;;
    esac
}

# eval_updates SECURITY_COUNT TOTAL_COUNT
eval_updates() {
    local sec="$1" all="$2"
    if [ "$sec" -gt 0 ]; then
        echo "FAIL|$sec security update(s) pending (of $all total) - apply immediately (run 'apt update' first for accuracy)"
    elif [ "$all" -gt 0 ]; then
        echo "WARN|$all non-security package update(s) available - schedule maintenance"
    else
        echo "PASS|All apt packages are up to date (run 'apt update' first for accuracy)"
    fi
}

# eval_unattended INSTALLED ENABLED  (each 0/1)
#   "Installed" is not "on": the package does nothing unless APT::Periodic::
#   Unattended-Upgrade is "1" (normally set in /etc/apt/apt.conf.d/20auto-upgrades).
eval_unattended() {
    case "$1$2" in
        11) echo "PASS|unattended-upgrades is installed and enabled (APT::Periodic::Unattended-Upgrade=1)" ;;
        10) echo "WARN|unattended-upgrades is installed but not enabled - run 'dpkg-reconfigure -plow unattended-upgrades'" ;;
        *) echo "FAIL|unattended-upgrades not installed - system may miss critical security updates" ;;
    esac
}

# dpkg_status_installed STATUS_STRING
#   True only for a fully installed package. `dpkg -l | grep pkg` also matches
#   removed-but-not-purged packages ("rc", config files left behind), which made
#   a removed Fail2ban or unattended-upgrades look installed.
dpkg_status_installed() {
    [ "$1" = "install ok installed" ]
}

# downgrade_unverified "STATUS|message"
#   Used when the SSH verdict came from grepping sshd_config instead of the
#   daemon's effective config (`sshd -T`, needs root). The grep fallback cannot
#   resolve Include drop-ins or first-match-wins, so a PASS there is not proof:
#   report it as WARN rather than give false assurance.
downgrade_unverified() {
    local res="$1"
    case "${res%%|*}" in
        PASS) echo "WARN|${res#*|} [unverified: effective config unavailable, run as root]" ;;
        *) echo "$res [unverified: effective config unavailable, run as root]" ;;
    esac
}

# validate_ids "ID ID ..." "ALLOWED ..." -> prints the first unknown id and
# returns 1, or returns 0 if every id is allowed.
validate_ids() {
    local id allowed="${2//$'\n'/ }"
    for id in $1; do
        in_list "$id" "$allowed" || {
            printf '%s' "$id"
            return 1
        }
    done
    return 0
}

# valid_webhook_url URL -> 0 if acceptable.
#   https only (findings must not cross the network in clear text), and no
#   whitespace, quotes, backslashes or control characters, so the value can be
#   written safely into a curl config line.
valid_webhook_url() {
    local u="$1"
    case "$u" in https://?*) ;; *) return 1 ;; esac
    case "$u" in *[[:space:]]* | *\"* | *\\* | *[[:cntrl:]]*) return 1 ;; esac
    return 0
}

# check_trusted_file PATH LABEL
#   Policy and baseline files steer the verdict (thresholds / what counts as a
#   regression). Refuse non-regular files (a FIFO or /dev/zero would hang the
#   parser), world-writable files, and, when running as root, files owned by
#   another user - any of which would let a non-root user tune a root audit.
check_trusted_file() {
    local f="$1" label="$2" owner
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then
        printf 'error: %s must be a readable regular file: %s\n' "$label" "$f" >&2
        return 1
    fi
    if [ -n "$(find "$f" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then
        printf 'error: refusing world-writable %s: %s\n' "$label" "$f" >&2
        return 1
    fi
    if [ "$(id -u)" -eq 0 ]; then
        owner=$(stat -c '%u' -- "$f" 2>/dev/null || echo unknown)
        if [ "$owner" != 0 ]; then
            printf 'error: running as root but %s is not owned by root: %s\n' "$label" "$f" >&2
            return 1
        fi
    fi
    return 0
}

# meta_for ID -> "severity|remediation"
#   Static per-check metadata. severity is the control's inherent risk weight
#   (critical/high/medium/low/info) and applies regardless of PASS/WARN/FAIL;
#   combine it with the result status. Pure and unit-testable.
meta_for() {
    case "$1" in
        ssh-root-login) echo "high|Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd." ;;
        ssh-password-auth) echo "high|Set 'PasswordAuthentication no' and use key-based authentication." ;;
        ssh-port) echo "low|Optionally move SSH to a non-default privileged port to cut scan noise." ;;
        ssh-config) echo "info|Run as root with openssh-server installed so the effective config can be read." ;;
        firewall) echo "high|Enable a host firewall with a default-deny inbound policy (ufw/nftables/firewalld)." ;;
        unattended-upgrades) echo "medium|Install and enable unattended-upgrades (or your distro's auto-update)." ;;
        intrusion-prevention) echo "medium|Install and enable Fail2ban or CrowdSec." ;;
        auth-log) echo "info|Ensure auth logs or the systemd journal are readable (run as root)." ;;
        failed-logins) echo "medium|Investigate sources; enable Fail2ban/CrowdSec and key-only SSH." ;;
        system-updates) echo "high|Apply pending security updates: apt-get update && apt-get upgrade." ;;
        running-services) echo "low|Disable services you do not need to reduce attack surface." ;;
        port-security) echo "high|Firewall or unbind internet-facing services that need not be public." ;;
        disk-usage) echo "medium|Free or expand disk before it fills and disrupts services/logging." ;;
        memory-usage) echo "low|Investigate memory pressure; add RAM or tune workloads." ;;
        cpu-usage) echo "low|Investigate sustained CPU load; tune or scale the workload." ;;
        sudo-logging) echo "medium|Ensure sudo logs to syslog (do not set '!syslog')." ;;
        password-policy) echo "medium|Set pwquality minlen>=12 (and related complexity) in /etc/security/pwquality.conf." ;;
        suid-files) echo "high|Investigate unowned SUID-root binaries; remove or restrict them." ;;
        system-restart) echo "low|Reboot during a maintenance window to apply pending kernel/library updates." ;;
        *) echo "info|" ;;
    esac
}

# cis_for ID -> space-separated, INDICATIVE control references from the CIS
#   Distribution Independent Linux Benchmark. These are guidance, not a certified
#   mapping; verify against the exact benchmark version you must comply with.
cis_for() {
    case "$1" in
        ssh-root-login | ssh-password-auth) echo "5.2" ;;   # SSH server configuration
        firewall) echo "3.5" ;;                             # host-based firewall
        unattended-upgrades | system-updates) echo "1.9" ;; # patch management
        running-services | port-security) echo "2.2" ;;     # special-purpose / minimise services
        sudo-logging) echo "5.3 4.2" ;;                     # sudo + logging
        password-policy) echo "5.4.1" ;;                    # password creation requirements
        suid-files) echo "6.1" ;;                           # filesystem permissions / SUID audit
        *) echo "" ;;                                       # no direct CIS control
    esac
}

# load_policy FILE
#   Safely apply threshold overrides from a KEY=INT file (no `source`, so no
#   arbitrary code execution). Only known threshold keys are accepted.
#   Errors cite the line NUMBER, never the line content: if this runs under a
#   restricted sudo rule, echoing content would turn --policy into a way to read
#   root-only files.
load_policy() {
    local file="$1" line key val n=0
    check_trusted_file "$file" "policy file" || exit 2
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line=${line%%#*}                                # strip comments
        line=$(printf '%s' "$line" | tr -d '[:space:]') # drop all whitespace
        [ -z "$line" ] && continue
        case "$line" in
            *=*)
                key=${line%%=*}
                val=${line#*=}
                ;;
            *)
                echo "error: policy line $n is not KEY=INTEGER: $file" >&2
                exit 2
                ;;
        esac
        case "$key" in
            FAILED_LOGINS_WARN | FAILED_LOGINS_FAIL | SERVICES_WARN | SERVICES_FAIL | \
                PUBLIC_PORTS_WARN | PUBLIC_PORTS_FAIL | DISK_WARN | DISK_FAIL | \
                MEM_WARN | MEM_FAIL | CPU_WARN | CPU_FAIL) ;;
            *)
                echo "error: unknown policy key on line $n: $file" >&2
                exit 2
                ;;
        esac
        # Bounded length guards against arithmetic overflow in later comparisons.
        [[ "$val" =~ ^[0-9]{1,9}$ ]] || {
            echo "error: policy value for $key (line $n) must be an integer: $file" >&2
            exit 2
        }
        printf -v "$key" '%s' "$((10#$val))"
    done <"$file"
}

# check_policy_order: every *_WARN must be <= its *_FAIL, or the PASS/WARN/FAIL
# bands collapse in a way that is almost certainly a typo.
check_policy_order() {
    local p w f
    for p in FAILED_LOGINS SERVICES PUBLIC_PORTS DISK MEM CPU; do
        w="${p}_WARN" f="${p}_FAIL"
        if [ "${!w}" -gt "${!f}" ]; then
            echo "error: policy ${w} (${!w}) is greater than ${f} (${!f})" >&2
            return 1
        fi
    done
    return 0
}

# ===========================================================================
# Output helpers and result tracking
# ===========================================================================

# sanitize STRING: replace control characters (ESC, CR, NUL-adjacent bytes...)
#   with '?'. Messages embed host-derived data such as file paths and hostnames;
#   a SUID file named with ANSI escape sequences must not be able to rewrite the
#   operator's terminal or break JSON consumers.
sanitize() {
    local s="$1"
    s=${s//$'\n'/ }
    s=${s//$'\t'/ }
    s=${s//[[:cntrl:]]/?}
    printf '%s' "$s"
}

json_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    # JSON forbids raw control characters in strings; sanitise any that remain.
    s=$(sanitize "$s")
    printf '%s' "$s"
}

# json_array_from_list "a b c" -> ["a","b","c"]  (empty list -> [])
json_array_from_list() {
    local item first=1
    printf '['
    for item in $1; do
        [ "$first" -eq 1 ] || printf ','
        printf '"%s"' "$(json_escape "$item")"
        first=0
    done
    printf ']'
}

# html_escape / md_escape for the human report formats
html_escape() {
    local s="$1"
    s=${s//&/\&amp;}
    s=${s//</\&lt;}
    s=${s//>/\&gt;}
    s=${s//\"/\&quot;}
    s=${s//\'/\&#39;}
    printf '%s' "$s"
}
md_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//|/\\|}
    s=${s//$'\n'/ }
    printf '%s' "$s"
}

# safe_open_report PATH
#   Validate a (possibly user-supplied) report path and open it on FD 3.
#   Race-free: the friendly checks are advisory, but the actual creation uses a
#   single atomic O_CREAT|O_EXCL open (via noclobber) that fails without writing
#   if the path was swapped for a file or symlink after the checks (TOCTOU).
#   O_EXCL also refuses a symlink at the final path component, giving the same
#   protection as O_NOFOLLOW for the created file. umask 077 makes the new file
#   mode 0600, so there is no post-open chmod (which would re-open the path by
#   name and re-open the race).
safe_open_report() {
    local path="$1" parent
    parent=$(dirname -- "$path")

    if [ ! -d "$parent" ]; then
        printf 'error: output parent directory does not exist: %s\n' "$parent" >&2
        exit 2
    fi
    # Refuse a world-writable parent that lacks the sticky bit: another user
    # could create or swap the path out from under us. Sticky dirs (e.g. /tmp,
    # mode 1777) are fine because only the owner can rename/delete entries.
    if [ -n "$(find "$parent" -maxdepth 0 -type d -perm -0002 ! -perm -1000 2>/dev/null)" ]; then
        printf 'error: refusing to write into a world-writable directory without the sticky bit: %s\n' "$parent" >&2
        exit 2
    fi
    if [ -L "$path" ]; then
        printf 'error: refusing to write report through a symlink: %s\n' "$path" >&2
        exit 2
    fi
    if [ -e "$path" ] && [ ! -f "$path" ]; then
        printf 'error: refusing to write report to a non-regular file: %s\n' "$path" >&2
        exit 2
    fi
    if [ -f "$path" ]; then
        printf 'error: refusing to overwrite existing output file: %s\n' "$path" >&2
        exit 2
    fi

    # Atomic O_CREAT|O_EXCL open (noclobber). O_NOFOLLOW-equivalent: refuses a
    # symlink final component and never overwrites an existing file.
    if ! {
        set -o noclobber
        exec 3>"$path"
    } 2>/dev/null; then
        set +o noclobber
        printf 'error: refusing to create report (path exists or was swapped): %s\n' "$path" >&2
        exit 2
    fi
    set +o noclobber
}

# say(): human console output, suppressed in machine-output modes.
#   printf '%s' (not `echo -e`) so backslash sequences inside host-derived text
#   are printed literally instead of being interpreted. The colour variables
#   already hold real escape bytes.
say() { $JSON_OUTPUT || printf '%s\n' "$1"; }

print_header() {
    local header="$1"
    say ""
    say "${BLUE}${BOLD}$header${NC}"
    {
        echo ""
        echo "$header"
        echo "================================"
    } >&3
}

print_info() {
    local label="$1" value
    value=$(sanitize "$2")
    say "${BOLD}$label:${NC} $value"
    echo "$label: $value" >&3
}

# check_security ID NAME STATUS MESSAGE
#   ID is a stable, machine-readable identifier (kebab-case) that does not change
#   when the human NAME or MESSAGE wording changes. STATUS is PASS|WARN|FAIL|NA
#   (NA = not applicable to this host; never affects the exit code). Severity and
#   remediation are looked up from meta_for(ID). Results are stored in parallel
#   arrays so JSON / JSONL / SARIF all emit from one source.
check_security() {
    local id="$1" test_name="$2" status="$3" message evidence meta severity remediation
    local ignored=false suffix=""
    message=$(sanitize "$4")
    evidence=$(sanitize "${5:-}")
    meta=$(meta_for "$id")
    severity=${meta%%|*}
    remediation=${meta#*|}
    case " $IGNORE_IDS " in *" $id "*) ignored=true suffix=" ${GRAY}(ignored)${NC}" ;; esac
    case $status in
        PASS)
            PASS_COUNT=$((PASS_COUNT + 1))
            say "${GREEN}[PASS]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        WARN)
            WARN_COUNT=$((WARN_COUNT + 1))
            say "${YELLOW}[WARN]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        FAIL)
            FAIL_COUNT=$((FAIL_COUNT + 1))
            say "${RED}[FAIL]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        NA)
            NA_COUNT=$((NA_COUNT + 1))
            say "${GRAY}[N/A]${NC} $test_name ${GRAY}- $message${NC}"
            ;;
    esac
    {
        $ignored && echo "[$status] $test_name - $message (ignored)" || echo "[$status] $test_name - $message"
        echo ""
    } >&3
    R_ID+=("$id")
    R_NAME+=("$test_name")
    R_STATUS+=("$status")
    R_SEV+=("$severity")
    R_MSG+=("$message")
    R_REM+=("$remediation")
    R_IGN+=("$ignored")
    R_EVID+=("$evidence")
}

# report STATUS_MESSAGE ID NAME [EVIDENCE]
#   Split a "STATUS|message" evaluator result and record it under ID/NAME.
report() {
    local res="$1" id="$2" name="$3" evidence="${4:-}"
    check_security "$id" "$name" "${res%%|*}" "${res#*|}" "$evidence"
}

# report_threshold ID NAME VALUE WARN_AT FAIL_AT EVIDENCE PASS_MSG WARN_MSG FAIL_MSG
#   Shared path for every threshold-based check. If VALUE could not be measured
#   (empty / non-numeric) the check is recorded as NA rather than a false FAIL.
report_threshold() {
    local id="$1" name="$2" value="$3" warn_at="$4" fail_at="$5" evidence="$6"
    case "$(status_from_thresholds "$value" "$warn_at" "$fail_at")" in
        PASS) check_security "$id" "$name" PASS "$7" "$evidence" ;;
        WARN) check_security "$id" "$name" WARN "$8" "$evidence" ;;
        FAIL) check_security "$id" "$name" FAIL "$9" "$evidence" ;;
        *) check_security "$id" "$name" NA "Could not measure on this host (required tool missing or unreadable)" ;;
    esac
}

# host_name: hostname without depending on the `hostname` binary (absent on
# minimal images such as rockylinux:9).
host_name() {
    if [ -n "${HOST_NAME:-}" ]; then
        printf '%s' "$HOST_NAME"
    else
        hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n
    fi
}

# in_list ID SPACE_DELIMITED_LIST -> true/false membership
in_list() {
    case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# compute_exit_code -> 0/1, honouring --strict, --ignore, --fail-on, --fail-on-drift.
compute_exit_code() {
    local i id st ec=0
    for i in "${!R_ID[@]}"; do
        id=${R_ID[$i]}
        st=${R_STATUS[$i]}
        [ "${R_IGN[$i]}" = true ] && continue # ignored: never gates
        [ "$st" = FAIL ] && ec=1
        if $STRICT && [ "$st" = WARN ]; then ec=1; fi
        if in_list "$id" "$FAILON_IDS"; then
            case "$st" in FAIL | WARN) ec=1 ;; esac
        fi
    done
    if $FAIL_ON_DRIFT && [ "${#DRIFT_REG[@]}" -gt 0 ]; then ec=1; fi
    echo "$ec"
}

# --- pure result serialisers (operate on the R_* arrays) ------------------

result_json_object() {
    local i="$1"
    printf '{"id":"%s","test":"%s","status":"%s","severity":"%s","message":"%s","remediation":"%s","cis":%s,"evidence":"%s","ignored":%s}' \
        "$(json_escape "${R_ID[$i]}")" "$(json_escape "${R_NAME[$i]}")" "${R_STATUS[$i]}" \
        "$(json_escape "${R_SEV[$i]}")" "$(json_escape "${R_MSG[$i]}")" "$(json_escape "${R_REM[$i]}")" \
        "$(json_array_from_list "$(cis_for "${R_ID[$i]}")")" "$(json_escape "${R_EVID[$i]}")" \
        "${R_IGN[$i]}"
}

emit_json() {
    local exit_code="$1" i sep n=${#R_ID[@]}
    printf '{\n'
    printf '  "tool": { "name": "vps-audit", "version": "%s", "commit": "%s" },\n' \
        "$(json_escape "$VPS_AUDIT_VERSION")" "$(json_escape "$VPS_AUDIT_COMMIT")"
    printf '  "timestamp": "%s",\n' "$TIMESTAMP"
    printf '  "hostname": "%s",\n' "$(json_escape "$(host_name)")"
    printf '  "summary": { "pass": %d, "warn": %d, "fail": %d, "not_applicable": %d },\n' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '  "exit_code": %d,\n' "$exit_code"
    [ -n "$BASELINE_FILE" ] && printf '  "drift": %s,\n' "$(drift_json)"
    printf '  "results": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        printf '    %s%s\n' "$(result_json_object "$i")" "$sep"
    done
    printf '  ]\n}\n'
}

# JSONL: one self-contained JSON object per line (hostname/timestamp inlined).
emit_jsonl() {
    local i host obj
    host=$(json_escape "$(host_name)")
    for i in "${!R_ID[@]}"; do
        obj=$(result_json_object "$i")
        printf '{"hostname":"%s","timestamp":"%s",%s\n' "$host" "$TIMESTAMP" "${obj#\{}"
    done
}

# Markdown report (human-friendly, shareable).
# shellcheck disable=SC2016  # backticks in printf format strings are literal Markdown
emit_markdown() {
    local i cis
    printf '# VPS Security Audit\n\n'
    printf -- '- **Host:** %s\n' "$(md_escape "$(host_name)")"
    printf -- '- **Generated:** %s\n' "$TIMESTAMP"
    printf -- '- **Tool:** vps-audit %s (%s)\n' "$VPS_AUDIT_VERSION" "$VPS_AUDIT_COMMIT"
    printf -- '- **Summary:** PASS %d · WARN %d · FAIL %d · NA %d\n\n' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '| Status | Severity | Check | Finding | CIS | Remediation |\n'
    printf '|--------|----------|-------|---------|-----|-------------|\n'
    for i in "${!R_ID[@]}"; do
        cis=$(cis_for "${R_ID[$i]}")
        printf '| %s | %s | %s | %s | %s | %s |\n' \
            "${R_STATUS[$i]}$([ "${R_IGN[$i]}" = true ] && printf ' (ignored)')" \
            "$(md_escape "${R_SEV[$i]}")" "$(md_escape "${R_NAME[$i]}")" \
            "$(md_escape "${R_MSG[$i]}")" "$(md_escape "${cis:--}")" \
            "$(md_escape "${R_REM[$i]}")"
    done
    printf '\n'
    if [ -n "$BASELINE_FILE" ]; then
        local e
        printf '## Drift vs baseline\n\n'
        printf -- '- Baseline: `%s`\n' "$(md_escape "$BASELINE_FILE")"
        printf -- '- Regressed: %d · Improved: %d · New: %d · Removed: %d\n\n' \
            "${#DRIFT_REG[@]}" "${#DRIFT_IMP[@]}" "${#DRIFT_NEW[@]}" "${#DRIFT_REM[@]}"
        for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
            printf -- '- ⬆️ **regressed** `%s`: %s\n' "${e%%|*}" "$(md_escape "${e#*|}")"
        done
        for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
            printf -- '- ⬇️ improved `%s`: %s\n' "${e%%|*}" "$(md_escape "${e#*|}")"
        done
        printf '\n'
    fi
}

# Self-contained HTML report (inline CSS; no external assets).
emit_html() {
    local i cls cis
    printf '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    printf '<meta name="viewport" content="width=device-width,initial-scale=1">'
    printf '<title>VPS Security Audit — %s</title>' "$(html_escape "$(host_name)")"
    printf '<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}'
    printf 'table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}'
    printf 'th{background:#f4f4f4}.PASS{color:#137333}.WARN{color:#a56100}.FAIL{color:#b00020;font-weight:600}.NA{color:#666}'
    printf '.sev{text-transform:capitalize}.muted{color:#666}code{background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}</style></head><body>'
    printf '<h1>VPS Security Audit</h1>'
    printf '<p class="muted">Host <b>%s</b> · %s · vps-audit %s (%s)</p>' \
        "$(html_escape "$(host_name)")" "$TIMESTAMP" \
        "$(html_escape "$VPS_AUDIT_VERSION")" "$(html_escape "$VPS_AUDIT_COMMIT")"
    printf '<p>Summary: <span class="PASS">PASS %d</span> · <span class="WARN">WARN %d</span> · <span class="FAIL">FAIL %d</span> · <span class="NA">NA %d</span></p>' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '<table><thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Finding</th><th>CIS</th><th>Remediation</th></tr></thead><tbody>'
    for i in "${!R_ID[@]}"; do
        cls=${R_STATUS[$i]}
        cis=$(cis_for "${R_ID[$i]}")
        printf '<tr><td class="%s">%s%s</td><td class="sev">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' \
            "$cls" "$cls" "$([ "${R_IGN[$i]}" = true ] && printf ' (ignored)')" \
            "$(html_escape "${R_SEV[$i]}")" "$(html_escape "${R_NAME[$i]}")" \
            "$(html_escape "${R_MSG[$i]}")" "$(html_escape "${cis:--}")" \
            "$(html_escape "${R_REM[$i]}")"
    done
    printf '</tbody></table></body></html>\n'
}

# SARIF helpers (pure).
sarif_level() {
    case "$1" in
        FAIL) echo error ;;
        WARN) echo warning ;;
        PASS) echo note ;;
        *) echo none ;; # NA
    esac
}
sarif_security_severity() {
    case "$1" in
        critical) echo 9.5 ;;
        high) echo 8.0 ;;
        medium) echo 5.0 ;;
        low) echo 3.0 ;;
        *) echo 1.0 ;; # info
    esac
}

# SARIF 2.1.0 for GitHub code-scanning ingestion.
emit_sarif() {
    local i sep n=${#R_ID[@]}
    printf '{\n'
    # shellcheck disable=SC2016  # $schema is a literal SARIF key, not a variable
    printf '  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",\n'
    printf '  "version": "2.1.0",\n'
    printf '  "runs": [\n    {\n'
    printf '      "tool": { "driver": {\n'
    printf '        "name": "vps-audit",\n'
    printf '        "version": "%s",\n' "$(json_escape "$VPS_AUDIT_VERSION")"
    printf '        "informationUri": "https://github.com/mylesagnew/vps-audit",\n'
    printf '        "rules": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        printf '          {"id":"%s","name":"%s","shortDescription":{"text":"%s"},"helpUri":"https://github.com/mylesagnew/vps-audit","properties":{"severity":"%s","security-severity":"%s"}}%s\n' \
            "$(json_escape "${R_ID[$i]}")" "$(json_escape "${R_NAME[$i]}")" "$(json_escape "${R_REM[$i]}")" \
            "$(json_escape "${R_SEV[$i]}")" "$(sarif_security_severity "${R_SEV[$i]}")" "$sep"
    done
    printf '        ]\n      } },\n'
    printf '      "results": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        local supp=""
        [ "${R_IGN[$i]}" = true ] && supp=',"suppressions":[{"kind":"external"}]'
        printf '        {"ruleId":"%s","level":"%s","message":{"text":"%s"}%s}%s\n' \
            "$(json_escape "${R_ID[$i]}")" "$(sarif_level "${R_STATUS[$i]}")" \
            "$(json_escape "${R_MSG[$i]}")" "$supp" "$sep"
    done
    printf '      ]\n    }\n  ]\n}\n'
}

# --- extracted, unit-testable host-data parsers ---------------------------

# classify_listen_addr ADDR -> "loopback" | "public"
#   Strips IPv6 brackets and an interface zone suffix (`ss` prints systemd-
#   resolved's stub as 127.0.0.53%lo). The whole 127.0.0.0/8 block is loopback,
#   including IPv4-mapped ::ffff:127.x. Anything else, including wildcards
#   (0.0.0.0, ::, *), is treated as reachable from outside.
classify_listen_addr() {
    local addr="$1"
    addr=${addr#[}
    addr=${addr%]}
    addr=${addr%%%*}
    case "$addr" in
        127.* | ::ffff:127.* | ::1 | localhost) echo loopback ;;
        *) echo public ;;
    esac
}

# ports_summary: read "addr:port" lines on stdin, echo "TOTAL_N|PUB_N|TOTAL_CSV|PUB_CSV".
ports_summary() {
    local entry port addr all=() pub=() tc="" pc="" tn=0 pn=0
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        port=${entry##*:}
        addr=${entry%:*}
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        all+=("$port")
        [ "$(classify_listen_addr "$addr")" = public ] && pub+=("$port")
    done
    if [ ${#all[@]} -gt 0 ]; then
        tc=$(printf '%s\n' "${all[@]}" | sort -un | tr '\n' ',' | sed 's/,$//')
        tn=$(printf '%s\n' "${all[@]}" | sort -un | grep -c .)
    fi
    if [ ${#pub[@]} -gt 0 ]; then
        pc=$(printf '%s\n' "${pub[@]}" | sort -un | tr '\n' ',' | sed 's/,$//')
        pn=$(printf '%s\n' "${pub[@]}" | sort -un | grep -c .)
    fi
    printf '%s|%s|%s|%s\n' "$tn" "$pn" "$tc" "$pc"
}

# count_unowned VERIFIER...: read a newline file list on stdin; echo
# "COUNT|space-separated-list" of files for which VERIFIER exits non-zero.
count_unowned() {
    local n=0 list="" f
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if ! "$@" "$f" >/dev/null 2>&1; then
            n=$((n + 1))
            list="$list $f"
        fi
    done
    printf '%s|%s\n' "$n" "$list"
}

# --- webhook (opt-in; posts findings to a user-supplied endpoint) ---------

# webhook_payload: compact JSON with summary + WARN/FAIL findings ONLY.
#   Deliberately excludes evidence, remediation, public IP, ports, and SUID paths
#   to limit what leaves the host. hostname is included so the host is identifiable.
webhook_payload() {
    local i first=1
    printf '{"tool":{"name":"vps-audit","version":"%s"},"hostname":"%s","timestamp":"%s",' \
        "$(json_escape "$VPS_AUDIT_VERSION")" "$(json_escape "$(host_name)")" "$TIMESTAMP"
    printf '"summary":{"pass":%d,"warn":%d,"fail":%d,"not_applicable":%d},"findings":[' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    for i in "${!R_ID[@]}"; do
        case "${R_STATUS[$i]}" in WARN | FAIL) ;; *) continue ;; esac
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","status":"%s","severity":"%s","message":"%s"}' \
            "$(json_escape "${R_ID[$i]}")" "${R_STATUS[$i]}" \
            "$(json_escape "${R_SEV[$i]}")" "$(json_escape "${R_MSG[$i]}")"
        first=0
    done
    printf ']}'
}

# send_webhook URL: POST the payload. Honours --webhook-on fail. Logs to stderr;
# never affects the audit's stdout or exit code.
send_webhook() {
    local url="$1" code
    command -v curl >/dev/null 2>&1 || {
        echo "[webhook] curl not available; skipping" >&2
        return 0
    }
    if [ "$WEBHOOK_ON" = fail ] && [ "$FAIL_COUNT" -eq 0 ]; then
        echo "[webhook] no FAIL findings; skipping (--webhook-on fail)" >&2
        return 0
    fi
    # The URL often carries a secret token (Slack/Teams/n8n hooks). Hand it to
    # curl through a config file descriptor rather than argv so it does not show
    # up in `ps` / /proc/<pid>/cmdline for other local users. valid_webhook_url
    # has already rejected quotes, backslashes and whitespace, so the config
    # line cannot be broken out of. --proto pins https even across redirects
    # (which curl does not follow without -L anyway).
    code=$(webhook_payload | curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
        --proto '=https' --proto-redir '=https' \
        -X POST -H 'content-type: application/json' --data-binary @- \
        -K <(printf 'url = "%s"\n' "$url") 2>/dev/null || true)
    case "$code" in
        2??) echo "[webhook] POST -> HTTP $code" >&2 ;;
        *) echo "[webhook] delivery failed (HTTP ${code:-000}); audit result unaffected" >&2 ;;
    esac
}

# --- gated remediation (opt-in; dry-run by default; apply only as root) ----

# remediation_for ID [SSH_PORT] -> "description|command" for the allowlisted,
#   reversible fixes, or empty if the check has no auto-remediation. Pure.
remediation_for() {
    local id="$1" ssh_port="${2:-22}"
    case "$id" in
        ssh-root-login) echo "Set 'PermitRootLogin no' (backup + validate + verify effective + reload)|harden_sshd PermitRootLogin no" ;;
        ssh-password-auth) echo "Set 'PasswordAuthentication no' (backup + validate + verify effective + reload)|harden_sshd PasswordAuthentication no" ;;
        firewall) echo "Allow SSH $ssh_port then enable ufw|enable_ufw $ssh_port" ;;
        unattended-upgrades) echo "Install unattended-upgrades|install_pkg unattended-upgrades" ;;
        *) echo "" ;;
    esac
}

# sshd_remediation_target CFG DROPDIR -> the preferred file for a hardening
#   directive. sshd uses the FIRST value it reads for a keyword. Modern
#   Debian/Ubuntu put `Include /etc/ssh/sshd_config.d/*.conf` near the top of
#   sshd_config, so a drop-in such as cloud-init's 50-cloud-init.conf
#   (`PasswordAuthentication yes`) beats anything later in the main file. In that
#   layout we prefer 00-vps-audit.conf (sorts first, leaves the packaged
#   conffile untouched); otherwise the main file.
sshd_remediation_target() {
    local cfg="$1" dropdir="$2"
    if [ -d "$dropdir" ] && grep -qiE "^[[:space:]]*Include[[:space:]]+${dropdir}/\*\.conf" "$cfg" 2>/dev/null; then
        printf '%s/00-vps-audit.conf\n' "$dropdir"
    else
        printf '%s\n' "$cfg"
    fi
}

# sshd_effective KEY -> the daemon's effective value for KEY (lowercase match)
sshd_effective() {
    sshd -T 2>/dev/null | awk -v k="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" \
        'tolower($1)==k {print $2; exit}'
}

# sshd_try_set TARGET CFG KEY VAL: write KEY VAL into TARGET, then require that
# `sshd -t` passes AND `sshd -T` reports VAL. On any failure TARGET is restored
# exactly (or removed if we created it) and 1 is returned.
sshd_try_set() {
    local target="$1" cfg="$2" key="$3" val="$4" bak="" created=false now=""
    if [ -e "$target" ]; then
        bak="${target}.vps-audit.bak.$(date +%s)"
        cp -a "$target" "$bak" || return 1
    else
        created=true
    fi

    if [ "$target" = "$cfg" ]; then
        # Insert at line 1: always global scope (never inside a Match block,
        # which is what appending to the end of the file risks) and read first.
        sed -i "1i ${key} ${val}" "$cfg" || return 1
    elif {
        [ -f "$target" ] && grep -viE "^[[:space:]]*${key}[[:space:]]" "$target"
        printf '%s %s\n' "$key" "$val"
    } >"${target}.new"; then
        chmod 0644 "${target}.new"
        mv -f "${target}.new" "$target" || return 1
    else
        rm -f "${target}.new"
        return 1
    fi

    sshd -t 2>/dev/null && now=$(sshd_effective "$key")
    if [ "$now" != "$val" ]; then
        echo "[remediation] $key is '${now:-unknown}' after editing $target (config test failed or overridden); rolled back" >&2
        if $created; then rm -f "$target"; else cp -a "$bak" "$target" && rm -f "$bak"; fi
        return 1
    fi
    echo "[remediation] sshd hardened ($key $val) in $target${bak:+; backup at $bak}" >&2
}

# harden_sshd DIRECTIVE VALUE: set the directive where it actually takes
# effect - the 00- drop-in if the layout supports it, else (or if something
# earlier still wins) line 1 of sshd_config - then reload. Each attempt is
# verified against `sshd -T` and rolled back on failure, so a run either
# really hardens sshd or leaves it exactly as it was: never "reported fixed,
# still open".
harden_sshd() {
    local key="$1" val="$2" cfg=/etc/ssh/sshd_config target
    target=$(sshd_remediation_target "$cfg" /etc/ssh/sshd_config.d)
    if ! sshd_try_set "$target" "$cfg" "$key" "$val"; then
        [ "$target" != "$cfg" ] || return 1
        echo "[remediation] retrying $key at the top of $cfg" >&2
        sshd_try_set "$cfg" "$cfg" "$key" "$val" || return 1
    fi
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null \
        || service ssh reload 2>/dev/null || true
}

# enable_ufw SSH_PORT: allow SSH FIRST (so we cannot lock ourselves out), then
# enable the firewall. Aborts if the allow rule cannot be added.
enable_ufw() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] || {
        echo "[remediation] unknown SSH port; refusing to enable ufw" >&2
        return 1
    }
    ufw allow "${port}/tcp" >&2 || {
        echo "[remediation] could not allow SSH port $port; refusing to enable ufw" >&2
        return 1
    }
    ufw --force enable
}

install_pkg() {
    DEBIAN_FRONTEND=noninteractive apt-get update >/dev/null 2>&1 \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y "$1"
}

# remediation_blocker ID -> reason this fix must NOT run on this host (empty if
# it may). Keeps the allowlisted fixes from being applied where they would be
# wrong or dangerous.
remediation_blocker() {
    case "$1" in
        firewall)
            if ! command -v ufw >/dev/null 2>&1; then
                echo "ufw is not the firewall on this host; enable your firewall manually"
            elif [ -z "${SSHD_EFFECTIVE:-}" ]; then
                # Without the daemon's effective config we cannot be sure which
                # port SSH listens on; guessing 22 could lock the operator out.
                echo "SSH port not verified via 'sshd -T'; refusing to risk a lock-out"
            fi
            ;;
        unattended-upgrades)
            command -v apt-get >/dev/null 2>&1 || echo "apt-get not available"
            ;;
        ssh-root-login | ssh-password-auth)
            command -v sshd >/dev/null 2>&1 || echo "sshd not found"
            ;;
    esac
}

# run_remediation APPLY: iterate FAILed, allowlisted checks. Dry-run prints the
# plan; apply (root only) executes it. Logs to stderr; does not touch stdout.
run_remediation() {
    local apply="$1" i id st plan desc cmd blocker n=0
    printf '\n[remediation] %s\n' "$([ "$apply" = true ] && echo 'APPLY mode — modifying the system' || echo 'DRY-RUN — no changes will be made')" >&2
    if [ "$apply" = true ] && [ "$(id -u)" -ne 0 ]; then
        echo "[remediation] must run as root to apply; refusing" >&2
        return 1
    fi
    for i in "${!R_ID[@]}"; do
        id=${R_ID[$i]}
        st=${R_STATUS[$i]}
        [ "$st" = FAIL ] || continue
        [ -n "$REMEDIATE_ONLY" ] && ! in_list "$id" "$REMEDIATE_ONLY" && continue
        plan=$(remediation_for "$id" "${SSH_PORT:-22}")
        [ -z "$plan" ] && continue
        desc=${plan%%|*}
        cmd=${plan#*|}
        n=$((n + 1))
        blocker=$(remediation_blocker "$id")
        if [ -n "$blocker" ]; then
            printf '[remediation] skipping %s: %s\n' "$id" "$blocker" >&2
            continue
        fi
        if [ "$apply" = true ]; then
            printf '[remediation] fixing %s: %s\n' "$id" "$desc" >&2
            # cmd comes only from the static allowlist in remediation_for, so
            # word-splitting it into "function arg arg" is intentional and safe.
            $cmd >&2 || echo "[remediation] FAILED for $id" >&2
        else
            printf '[remediation] would fix %s: %s\n' "$id" "$desc" >&2
        fi
    done
    [ "$n" -eq 0 ] && echo "[remediation] nothing to remediate" >&2
    return 0
}

# --- baseline / drift (compare against a prior --json/--jsonl run) --------

# status_rank STATUS -> 0 (PASS/NA, non-finding) | 1 (WARN) | 2 (FAIL)
status_rank() {
    case "$1" in
        FAIL) echo 2 ;;
        WARN) echo 1 ;;
        *) echo 0 ;;
    esac
}

# baseline_status FILE ID -> the recorded status of ID (empty if absent)
baseline_status() {
    grep -oE "\"id\":\"$2\",\"test\":\"[^\"]*\",\"status\":\"[A-Z]+\"" "$1" 2>/dev/null \
        | head -1 | sed -E 's/.*"status":"([A-Z]+)".*/\1/'
}

# baseline_ids FILE -> unique check ids present in the baseline
baseline_ids() {
    grep -oE '"id":"[a-z0-9-]+"' "$1" 2>/dev/null \
        | sed -E 's/"id":"([a-z0-9-]+)"/\1/' | sort -u
}

# compute_drift: fill DRIFT_REG/IMP/NEW/REM by comparing R_* to BASELINE_FILE.
#   Entry formats: REG/IMP "id|from|to", NEW "id", REM "id|from".
compute_drift() {
    DRIFT_REG=() DRIFT_IMP=() DRIFT_NEW=() DRIFT_REM=()
    local i id cur base rc rb bid
    for i in "${!R_ID[@]}"; do
        id=${R_ID[$i]}
        cur=${R_STATUS[$i]}
        base=$(baseline_status "$BASELINE_FILE" "$id")
        if [ -z "$base" ]; then
            DRIFT_NEW+=("$id")
            continue
        fi
        rc=$(status_rank "$cur")
        rb=$(status_rank "$base")
        if [ "$rc" -gt "$rb" ]; then
            DRIFT_REG+=("$id|$base|$cur")
        elif [ "$rc" -lt "$rb" ]; then
            DRIFT_IMP+=("$id|$base|$cur")
        fi
    done
    while IFS= read -r bid; do
        [ -z "$bid" ] && continue
        in_list "$bid" "${R_ID[*]}" || DRIFT_REM+=("$bid|$(baseline_status "$BASELINE_FILE" "$bid")")
    done < <(baseline_ids "$BASELINE_FILE")
}

# drift_json: the "drift" object value (regressed/improved/new/removed).
drift_json() {
    local e id from to first
    printf '{ "baseline": "%s", "regressed": [' "$(json_escape "$BASELINE_FILE")"
    first=1
    for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
        id=${e%%|*} from=${e#*|} from=${from%%|*} to=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s","to":"%s"}' "$id" "$from" "$to"
        first=0
    done
    printf '], "improved": ['
    first=1
    for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
        id=${e%%|*} from=${e#*|} from=${from%%|*} to=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s","to":"%s"}' "$id" "$from" "$to"
        first=0
    done
    printf '], "new": %s, "removed": [' \
        "$(json_array_from_list "${DRIFT_NEW[*]+${DRIFT_NEW[*]}}")"
    first=1
    for e in ${DRIFT_REM[@]+"${DRIFT_REM[@]}"}; do
        id=${e%%|*} from=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s"}' "$id" "$from"
        first=0
    done
    printf '] }'
}

usage() {
    cat <<'EOF'
vps-audit - security and health audit for a single Linux server

Usage: sudo vps-audit.sh [options]

Runs read-only checks (SSH, firewall, updates, IPS, ports, SUID, ...) and
prints PASS/WARN/FAIL/N/A results. Makes no network calls and changes nothing
unless you ask (--public-ip, --webhook, --remediate-apply).

Output (pick one; default is coloured text):
  --json              Single JSON document (schema: docs/vps-audit.schema.json)
  --jsonl             One JSON object per result line (SIEM / log pipelines)
  --sarif             SARIF 2.1.0 (GitHub code scanning)
  --markdown, --md    Markdown report
  --html              Self-contained HTML report (no external assets)

Report file:
  -o, --output FILE   Write the text report to FILE
                      (default: ./vps-audit-report-<timestamp>.txt, mode 0600).
                      Refuses symlinks, existing files, unsafe parent dirs.
  --no-report         Do not write a report file (stdout only)

CI/CD gating:
  --strict            Exit 1 on WARN as well as FAIL
  --ignore ID[,ID]    Keep these checks in the output but out of the exit code
  --fail-on ID[,ID]   Exit 1 if these checks are WARN or FAIL, even without --strict
  --baseline FILE     Compare with a previous --json/--jsonl run and report drift
  --fail-on-drift     Exit 1 if any check got worse than the baseline
  --policy FILE       Threshold overrides (KEY=INTEGER); see config/roles/
  --list-checks       Print every check id with its severity, then exit

Opt-in side effects:
  --public-ip         Look up the public IP via api.ipify.org (one HTTPS call)
  --no-public-ip      Do not look it up (the default; kept for compatibility)
  --webhook URL       POST a minimal summary (WARN/FAIL only) to an https:// URL.
                      Prefer VPS_AUDIT_WEBHOOK_URL in the environment so a
                      token in the URL stays out of shell history and `ps`.
  --webhook-on WHEN   'always' (default) or 'fail' (only when there are FAILs)
  --remediate         Print the fix plan for FAILed checks (DRY-RUN, no changes)
  --remediate-apply   Apply the allowlisted fixes (root only; modifies the host)
  --remediate-only ID[,ID]  Limit remediation to these check ids

  -V, --version       Print the version and exit
  -h, --help          Show this help and exit

Environment:
  VPS_AUDIT_WEBHOOK_URL  Webhook URL (used when --webhook is not given)
  NO_COLOR               Disable coloured output

Exit codes:
  0  no FAIL findings (WARN allowed unless --strict)
  1  FAIL findings (or WARN with --strict / --fail-on, or drift with --fail-on-drift)
  2  usage or configuration error (nothing was audited)

Examples:
  sudo vps-audit.sh
  sudo vps-audit.sh --json --strict --no-report > audit.json
  sudo vps-audit.sh --json --baseline baseline.json --fail-on-drift
  sudo vps-audit.sh --policy /etc/vps-audit.conf --ignore ssh-port
EOF
}

# list_checks: id, severity and remediation for every check (pure).
list_checks() {
    local id meta
    printf '%-22s %-9s %s\n' "ID" "SEVERITY" "REMEDIATION"
    for id in $KNOWN_IDS; do
        meta=$(meta_for "$id")
        printf '%-22s %-9s %s\n' "$id" "${meta%%|*}" "${meta#*|}"
    done
}

# ===========================================================================
# main: all host access and side effects live here, so the file can be sourced
# (e.g. by the test suite) to reach the pure evaluators without running an audit.
# ===========================================================================
main() {
    set -uo pipefail
    umask 077

    # Harden the execution environment BEFORE running any command. This script
    # runs as root; a poisoned PATH/IFS could otherwise execute an attacker-
    # controlled binary named date/curl/find/etc. with root privileges.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    IFS=$' \t\n'
    # Every check parses command output (free, df, uptime, lscpu, apt-get -s).
    # Translated output under a non-English locale would silently break those
    # parsers, so pin the C locale.
    export LC_ALL=C

    OUTPUT_MODE=text # text | json | jsonl | sarif
    JSON_OUTPUT=false
    STRICT=false
    IGNORE_IDS=""    # space-delimited check ids excluded from the exit code
    FAILON_IDS=""    # space-delimited check ids that hard-gate the exit code
    BASELINE_FILE="" # prior --json/--jsonl run to compare against (drift mode)
    FAIL_ON_DRIFT=false
    DRIFT_REG=() DRIFT_IMP=() DRIFT_NEW=() DRIFT_REM=()
    WEBHOOK_URL=""      # opt-in: POST findings here on completion
    WEBHOOK_ON="always" # always | fail
    REMEDIATE=false REMEDIATE_APPLY=false REMEDIATE_ONLY=""
    # Off by default (no external calls) for compliance-sensitive environments;
    # enable with --public-ip. --no-public-ip is kept for backward compatibility.
    PUBLIC_IP_LOOKUP=false
    PASS_COUNT=0
    WARN_COUNT=0
    FAIL_COUNT=0
    NA_COUNT=0
    R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
    TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
    REPORT_FILE="vps-audit-report-${TIMESTAMP}.txt"
    REPORT_SET=false WRITE_REPORT=true
    HOST_NAME=$(host_name)

    # Default thresholds (override with --policy FILE; see config/ examples)
    FAILED_LOGINS_WARN=10 FAILED_LOGINS_FAIL=50
    SERVICES_WARN=35 SERVICES_FAIL=60
    PUBLIC_PORTS_WARN=3 PUBLIC_PORTS_FAIL=5
    DISK_WARN=50 DISK_FAIL=80
    MEM_WARN=50 MEM_FAIL=80
    CPU_WARN=50 CPU_FAIL=80

    while [ $# -gt 0 ]; do
        case "$1" in
            --json) OUTPUT_MODE=json ;;
            --jsonl) OUTPUT_MODE=jsonl ;;
            --sarif) OUTPUT_MODE=sarif ;;
            --markdown | --md) OUTPUT_MODE=markdown ;;
            --html) OUTPUT_MODE=html ;;
            --strict) STRICT=true ;;
            --public-ip) PUBLIC_IP_LOOKUP=true ;;
            --no-public-ip) PUBLIC_IP_LOOKUP=false ;; # kept for backward compat (now the default)
            --ignore)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --ignore needs an argument" >&2
                    exit 2
                }
                IGNORE_IDS="$IGNORE_IDS ${1//,/ }"
                ;;
            --baseline)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --baseline needs an argument" >&2
                    exit 2
                }
                BASELINE_FILE="$1"
                ;;
            --fail-on-drift) FAIL_ON_DRIFT=true ;;
            --webhook)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --webhook needs a URL" >&2
                    exit 2
                }
                WEBHOOK_URL="$1"
                ;;
            --webhook-on)
                shift
                case "${1:-}" in
                    always | fail) WEBHOOK_ON="$1" ;;
                    *)
                        echo "error: --webhook-on must be 'always' or 'fail'" >&2
                        exit 2
                        ;;
                esac
                ;;
            --remediate) REMEDIATE=true ;;
            --remediate-apply)
                REMEDIATE=true
                REMEDIATE_APPLY=true
                ;;
            --remediate-only)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --remediate-only needs an argument" >&2
                    exit 2
                }
                REMEDIATE=true
                REMEDIATE_ONLY="$REMEDIATE_ONLY ${1//,/ }"
                ;;
            --fail-on)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --fail-on needs an argument" >&2
                    exit 2
                }
                FAILON_IDS="$FAILON_IDS ${1//,/ }"
                ;;
            --policy)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --policy needs an argument" >&2
                    exit 2
                }
                load_policy "$1"
                ;;
            -o | --output)
                shift
                [ $# -gt 0 ] || {
                    echo "error: --output needs an argument" >&2
                    exit 2
                }
                REPORT_FILE="$1"
                REPORT_SET=true
                ;;
            --no-report) WRITE_REPORT=false ;;
            --list-checks)
                list_checks
                exit 0
                ;;
            -V | --version)
                echo "vps-audit $VPS_AUDIT_VERSION ($VPS_AUDIT_COMMIT)"
                exit 0
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                echo "error: unknown option '$1'" >&2
                usage >&2
                exit 2
                ;;
        esac
        shift
    done

    # -----------------------------------------------------------------------
    # Validate everything up front (exit 2) so a bad invocation fails in
    # milliseconds instead of after a full audit, and never half-runs.
    # -----------------------------------------------------------------------
    local bad
    if bad=$(validate_ids "$IGNORE_IDS $FAILON_IDS" "$KNOWN_IDS"); then :; else
        echo "error: unknown check id '$bad' (see --list-checks)" >&2
        exit 2
    fi
    if bad=$(validate_ids "$REMEDIATE_ONLY" "$REMEDIABLE_IDS"); then :; else
        echo "error: '$bad' has no auto-remediation (supported: $REMEDIABLE_IDS)" >&2
        exit 2
    fi
    check_policy_order || exit 2
    if [ -n "$BASELINE_FILE" ]; then
        check_trusted_file "$BASELINE_FILE" "baseline file" || exit 2
    fi
    $FAIL_ON_DRIFT && [ -z "$BASELINE_FILE" ] && {
        echo "error: --fail-on-drift requires --baseline FILE" >&2
        exit 2
    }
    [ -z "$WEBHOOK_URL" ] && WEBHOOK_URL="${VPS_AUDIT_WEBHOOK_URL:-}"
    if [ -n "$WEBHOOK_URL" ] && ! valid_webhook_url "$WEBHOOK_URL"; then
        echo "error: webhook URL must be https:// with no spaces, quotes or backslashes" >&2
        exit 2
    fi
    if $REMEDIATE_APPLY && [ "$(id -u)" -ne 0 ]; then
        echo "error: --remediate-apply must run as root (use --remediate for a dry run)" >&2
        exit 2
    fi
    if ! $WRITE_REPORT && $REPORT_SET; then
        echo "error: --no-report and --output are mutually exclusive" >&2
        exit 2
    fi

    # Machine-output modes suppress the coloured console UI.
    [ "$OUTPUT_MODE" = text ] || JSON_OUTPUT=true

    # Colours: only on a TTY, in text mode, and when NO_COLOR is unset
    # (https://no-color.org). Real escape bytes, so say() never needs echo -e.
    if [ -t 1 ] && ! $JSON_OUTPUT && [ -z "${NO_COLOR:-}" ]; then
        GREEN=$'\033[0;32m'
        RED=$'\033[0;31m'
        YELLOW=$'\033[1;33m'
        GRAY=$'\033[0;90m'
        BLUE=$'\033[0;34m'
        BOLD=$'\033[1m'
        NC=$'\033[0m'
    else
        GREEN='' RED='' YELLOW='' GRAY='' BLUE='' BOLD='' NC=''
    fi

    # Not root: many checks degrade (sshd -T, auth logs, sudoers). Say so loudly
    # so a partial audit is never mistaken for a clean one. Text mode only:
    # machine-output consumers often merge stderr, and there the affected checks
    # already carry "[unverified ...]" / WARN results.
    if [ "$(id -u)" -ne 0 ] && ! $JSON_OUTPUT; then
        echo "warning: not running as root - SSH, auth-log, sudo and SUID checks will be incomplete; results may be unverified" >&2
    fi

    # -----------------------------------------------------------------------
    # Report header
    # -----------------------------------------------------------------------
    say "${BLUE}${BOLD}VPS Security Audit Tool${NC}"
    say "${GRAY}https://github.com/mylesagnew/vps-audit${NC}"
    say "${GRAY}Starting audit at $(date)${NC}"
    say ""

    if $WRITE_REPORT; then
        safe_open_report "$REPORT_FILE"
    else
        exec 3>/dev/null
    fi

    {
        echo "VPS Security Audit Tool"
        echo "https://github.com/mylesagnew/vps-audit"
        echo "Starting audit at $(date)"
        echo "================================"
    } >&3

    # -----------------------------------------------------------------------
    # System Information
    # -----------------------------------------------------------------------
    print_header "System Information"

    OS_INFO=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2)
    KERNEL_VERSION=$(uname -r)
    UPTIME=$(uptime -p 2>/dev/null || echo unknown)
    UPTIME_SINCE=$(uptime -s 2>/dev/null || echo unknown)
    CPU_INFO=$(lscpu 2>/dev/null | grep "Model name" | cut -d':' -f2 | xargs)
    CPU_CORES=$(nproc 2>/dev/null)
    TOTAL_MEM=$(free -h 2>/dev/null | awk '/^Mem:/ {print $2}')
    TOTAL_DISK=$(df -hP / 2>/dev/null | awk 'NR==2 {print $2}')
    if $PUBLIC_IP_LOOKUP; then
        PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || echo "unavailable")
    else
        PUBLIC_IP="not checked (pass --public-ip to enable)"
    fi
    LOAD_AVERAGE=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)

    print_info "Hostname" "$(host_name)"
    print_info "Operating System" "$OS_INFO"
    print_info "Kernel Version" "$KERNEL_VERSION"
    print_info "Uptime" "$UPTIME (since $UPTIME_SINCE)"
    print_info "CPU Model" "$CPU_INFO"
    print_info "CPU Cores" "$CPU_CORES"
    print_info "Total Memory" "$TOTAL_MEM"
    print_info "Total Disk Space" "$TOTAL_DISK"
    print_info "Public IP" "$PUBLIC_IP"
    print_info "Load Average" "$LOAD_AVERAGE"
    echo "" >&3

    # -----------------------------------------------------------------------
    # Security Audit
    # -----------------------------------------------------------------------
    print_header "Security Audit Results"

    # System restart required
    if [ -f /var/run/reboot-required ]; then
        check_security "system-restart" "System Restart" "WARN" "System requires a restart to apply updates"
    else
        check_security "system-restart" "System Restart" "PASS" "No restart required"
    fi

    # SSH: read the daemon's EFFECTIVE configuration via `sshd -T` (#7).
    SSHD_EFFECTIVE=""
    if command -v sshd >/dev/null 2>&1; then
        SSHD_EFFECTIVE=$(sshd -T 2>/dev/null)
    fi

    if [ -z "$SSHD_EFFECTIVE" ] && [ ! -r /etc/ssh/sshd_config ]; then
        check_security "ssh-config" "SSH Configuration" "WARN" "Could not read effective SSH config (run as root; is openssh-server installed?)"
    else
        SSH_SRC=$([ -n "$SSHD_EFFECTIVE" ] && echo "sshd -T" || echo "sshd_config (fallback)")

        SSH_ROOT=$(sshd_get "permitrootlogin")
        SSH_ROOT=${SSH_ROOT:-prohibit-password}
        report "$(ssh_verdict "$(eval_ssh_root_login "$SSH_ROOT")")" "ssh-root-login" "SSH Root Login" "PermitRootLogin=$SSH_ROOT src=$SSH_SRC"

        SSH_PASSWORD=$(sshd_get "passwordauthentication")
        SSH_PASSWORD=${SSH_PASSWORD:-yes}
        report "$(ssh_verdict "$(eval_ssh_password "$SSH_PASSWORD")")" "ssh-password-auth" "SSH Password Auth" "PasswordAuthentication=$SSH_PASSWORD src=$SSH_SRC"

        UNPRIV_START=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null || echo 1024)
        SSH_PORT=$(sshd_get "port")
        SSH_PORT=${SSH_PORT:-22}
        report "$(eval_ssh_port "$SSH_PORT" "$UNPRIV_START")" "ssh-port" "SSH Port" "Port=$SSH_PORT src=$SSH_SRC"
    fi

    # Firewall — verify it actually filters (#2).
    check_firewall_status

    # Unattended upgrades (Debian/Ubuntu): installed AND enabled.
    if command -v dpkg-query >/dev/null 2>&1; then
        UU_INSTALLED=0 UU_ENABLED=0
        pkg_installed unattended-upgrades && UU_INSTALLED=1
        apt-config dump 2>/dev/null | grep -qE '^APT::Periodic::Unattended-Upgrade "1"' && UU_ENABLED=1
        report "$(eval_unattended "$UU_INSTALLED" "$UU_ENABLED")" "unattended-upgrades" "Unattended Upgrades" "installed=$UU_INSTALLED enabled=$UU_ENABLED"
    else
        check_security "unattended-upgrades" "Unattended Upgrades" "NA" "Non-Debian system - unattended-upgrades check does not apply"
    fi

    # Intrusion prevention (Fail2ban / CrowdSec, host or container)
    IPS_INSTALLED=0
    IPS_ACTIVE=0
    for ips in fail2ban crowdsec; do
        if pkg_installed "$ips"; then
            IPS_INSTALLED=1
            systemctl is-active --quiet "$ips" 2>/dev/null && IPS_ACTIVE=1
        fi
    done
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
        if docker ps -a --format '{{.Image}} {{.Names}}' 2>/dev/null | grep -qiE 'fail2ban|crowdsec'; then
            IPS_INSTALLED=1
            docker ps --format '{{.Image}} {{.Names}}' 2>/dev/null | grep -qiE 'fail2ban|crowdsec' && IPS_ACTIVE=1
        fi
    fi
    report "$(eval_ips "$IPS_INSTALLED" "$IPS_ACTIVE")" "intrusion-prevention" "Intrusion Prevention" "installed=$IPS_INSTALLED active=$IPS_ACTIVE"

    # Failed logins — execute the log source correctly; include rotation (#1).
    FAILED_LOGINS=0
    LOGIN_SRC="unknown"
    if [ -r /var/log/auth.log ]; then
        # grep -h across rotated files then count lines (grep -c would emit per-file counts)
        # shellcheck disable=SC2126
        FAILED_LOGINS=$(grep -h "Failed password" /var/log/auth.log /var/log/auth.log.1 2>/dev/null | wc -l)
        LOGIN_SRC="/var/log/auth.log"
    elif [ -r /var/log/secure ]; then
        # shellcheck disable=SC2126
        FAILED_LOGINS=$(grep -h "Failed password" /var/log/secure /var/log/secure.1 2>/dev/null | wc -l)
        LOGIN_SRC="/var/log/secure"
    elif command -v journalctl >/dev/null 2>&1; then
        FAILED_LOGINS=$(journalctl _COMM=sshd --since "24 hours ago" 2>/dev/null | grep -c "Failed password")
        LOGIN_SRC="journalctl (last 24h)"
    else
        check_security "auth-log" "Auth Log" "WARN" "No readable auth log or journal - cannot assess failed logins (run as root?)"
    fi
    FAILED_LOGINS=$(printf '%s' "$FAILED_LOGINS" | tr -cd '0-9')
    FAILED_LOGINS=${FAILED_LOGINS:-0}
    FAILED_LOGINS=$((10#$FAILED_LOGINS))
    # No log source means "unknown", not "zero attempts": never a PASS.
    [ "$LOGIN_SRC" = unknown ] && FAILED_LOGINS=""
    report_threshold "failed-logins" "Failed Logins" "$FAILED_LOGINS" "$FAILED_LOGINS_WARN" "$FAILED_LOGINS_FAIL" \
        "count=$FAILED_LOGINS src=$LOGIN_SRC" \
        "$FAILED_LOGINS failed login attempts ($LOGIN_SRC) - within normal range" \
        "$FAILED_LOGINS failed login attempts ($LOGIN_SRC) - possible probing" \
        "$FAILED_LOGINS failed login attempts ($LOGIN_SRC) - possible brute-force attack"

    # System updates — distinguish security from non-security.
    if command -v apt-get >/dev/null 2>&1; then
        APT_SIM=$(apt-get -s upgrade 2>/dev/null)
        ALL_UPDATES=$(echo "$APT_SIM" | grep -cE '^Inst ')
        SEC_UPDATES=$(echo "$APT_SIM" | grep -E '^Inst ' | grep -ciE '\-security|Debian-Security')
        report "$(eval_updates "$SEC_UPDATES" "$ALL_UPDATES")" "system-updates" "System Updates" "security=$SEC_UPDATES total=$ALL_UPDATES"
    else
        check_security "system-updates" "System Updates" "NA" "apt not present - use your distro's package manager to check updates"
    fi

    # Running services
    # /run/systemd/system exists only when systemd is PID 1; inside containers
    # systemctl answers with an error and a count of 0 would be a false PASS.
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        SERVICES=$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | grep -c "loaded active running")
        report_threshold "running-services" "Running Services" "$SERVICES" "$SERVICES_WARN" "$SERVICES_FAIL" "count=$SERVICES" \
            "$SERVICES services running - reasonable for a typical server" \
            "$SERVICES services running - review whether all are needed" \
            "Too many services running ($SERVICES) - increases attack surface"
    else
        check_security "running-services" "Running Services" "NA" "systemd is not running - cannot count running services"
    fi

    # Ports — parse the bind address to separate public from loopback (#4).
    if command -v ss >/dev/null 2>&1; then
        LISTEN_RAW=$(ss -tuln 2>/dev/null | awk 'NR>1 {print $5}')
    elif command -v netstat >/dev/null 2>&1; then
        LISTEN_RAW=$(netstat -tuln 2>/dev/null | awk '/LISTEN|udp/ {print $4}')
    else
        LISTEN_RAW="none"
        check_security "port-security" "Port Security" "WARN" "Neither 'ss' nor 'netstat' available - cannot enumerate listening ports"
    fi

    # An empty listing is a real result (nothing listening = PASS), not a skip.
    if [ "$LISTEN_RAW" != none ]; then
        IFS='|' read -r TOTAL_N PUB_N TOTAL_UNIQ PUB_UNIQ \
            < <(printf '%s\n' "$LISTEN_RAW" | ports_summary)
        report_threshold "port-security" "Port Security" "$PUB_N" "$PUBLIC_PORTS_WARN" "$PUBLIC_PORTS_FAIL" \
            "public=$PUB_UNIQ total=$TOTAL_UNIQ" \
            "$PUB_N internet-facing ports [$PUB_UNIQ] (total listening: $TOTAL_N [$TOTAL_UNIQ])" \
            "$PUB_N internet-facing ports [$PUB_UNIQ] - review exposure (total: $TOTAL_N)" \
            "$PUB_N internet-facing ports [$PUB_UNIQ] - high exposure, firewall unneeded ones (total: $TOTAL_N)"
    fi

    # Disk usage (one df call; -P keeps each filesystem on one line)
    read -r DISK_TOTAL DISK_USED DISK_AVAIL DISK_USAGE < <(df -hP / 2>/dev/null | awk 'NR==2 {print $2, $3, $4, int($5)}')
    DISK_DETAIL="${DISK_USAGE:-?}% used - ${DISK_USED:-?} of ${DISK_TOTAL:-?}, ${DISK_AVAIL:-?} free"
    report_threshold "disk-usage" "Disk Usage" "${DISK_USAGE:-}" "$DISK_WARN" "$DISK_FAIL" "usage=${DISK_USAGE:-}%" \
        "Healthy disk space ($DISK_DETAIL)" \
        "Moderate disk usage ($DISK_DETAIL)" \
        "Critical disk usage ($DISK_DETAIL)"

    # Memory usage
    read -r MEM_TOTAL MEM_USED MEM_AVAIL < <(free -h 2>/dev/null | awk '/^Mem:/ {print $2, $3, $7}')
    MEM_USAGE=$(free 2>/dev/null | awk '/^Mem:/ && $2 > 0 {printf "%.0f", $3/$2 * 100}')
    MEM_DETAIL="${MEM_USAGE:-?}% used - ${MEM_USED:-?} of ${MEM_TOTAL:-?}, ${MEM_AVAIL:-?} available"
    report_threshold "memory-usage" "Memory Usage" "$MEM_USAGE" "$MEM_WARN" "$MEM_FAIL" "usage=${MEM_USAGE}%" \
        "Healthy memory usage ($MEM_DETAIL)" \
        "Moderate memory usage ($MEM_DETAIL)" \
        "Critical memory usage ($MEM_DETAIL)"

    # CPU usage — sample /proc/stat over 1s (accurate, locale-independent).
    CPU_CORES=$(nproc 2>/dev/null || echo "?")
    CPU_LOAD=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo "?")
    CPU_USAGE="" CPU_IDLE="?"
    if [ -r /proc/stat ]; then
        read -r _ u1 n1 s1 i1 w1 x1 y1 z1 _ </proc/stat
        sleep 1
        read -r _ u2 n2 s2 i2 w2 x2 y2 z2 _ </proc/stat
        IDLE1=$((i1 + w1))
        IDLE2=$((i2 + w2))
        TOT1=$((u1 + n1 + s1 + i1 + w1 + x1 + y1 + z1))
        TOT2=$((u2 + n2 + s2 + i2 + w2 + x2 + y2 + z2))
        DTOT=$((TOT2 - TOT1))
        DIDLE=$((IDLE2 - IDLE1))
        if [ "$DTOT" -gt 0 ]; then
            CPU_USAGE=$((100 * (DTOT - DIDLE) / DTOT))
            CPU_IDLE=$((100 * DIDLE / DTOT))
        else
            CPU_USAGE=0
            CPU_IDLE=100
        fi
    fi
    CPU_DETAIL="${CPU_USAGE:-?}% - Idle: ${CPU_IDLE}%, Load: ${CPU_LOAD}, Cores: ${CPU_CORES}"
    report_threshold "cpu-usage" "CPU Usage" "$CPU_USAGE" "$CPU_WARN" "$CPU_FAIL" "usage=${CPU_USAGE}%" \
        "Healthy CPU usage ($CPU_DETAIL)" \
        "Moderate CPU usage ($CPU_DETAIL)" \
        "Critical CPU usage ($CPU_DETAIL)"

    # Sudo logging — syslog is the secure DEFAULT; only FAIL if disabled (#5).
    if [ ! -e /etc/sudoers ] && ! command -v sudo >/dev/null 2>&1; then
        check_security "sudo-logging" "Sudo Logging" "NA" "sudo is not installed"
    elif [ -r /etc/sudoers ]; then
        if grep -rqE '^[[:space:]]*Defaults[[:space:]!,=]*!syslog' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
            check_security "sudo-logging" "Sudo Logging" "FAIL" "Sudo syslog logging is explicitly disabled (!syslog) - re-enable audit logging"
        elif grep -rqE '^[[:space:]]*Defaults.*(logfile|syslog)' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
            check_security "sudo-logging" "Sudo Logging" "PASS" "Sudo logging is explicitly configured (logfile/syslog)"
        else
            check_security "sudo-logging" "Sudo Logging" "PASS" "Sudo logs to syslog by default (auth.log) - logging is in effect"
        fi
    else
        check_security "sudo-logging" "Sudo Logging" "WARN" "Cannot read /etc/sudoers (run as root) - unable to verify sudo logging"
    fi

    # Password policy — comment-aware, >=12, checks .d overrides and PAM (#6).
    PWQ_MINLEN=$(grep -rhE '^[[:space:]]*minlen[[:space:]]*=' \
        /etc/security/pwquality.conf /etc/security/pwquality.conf.d/ 2>/dev/null \
        | tail -1 | grep -oE '[0-9]+' | head -1)

    if [ -n "$PWQ_MINLEN" ]; then
        if [ "$PWQ_MINLEN" -ge 12 ]; then
            check_security "password-policy" "Password Policy" "PASS" "Strong password policy enforced (pwquality minlen=$PWQ_MINLEN)" "minlen=$PWQ_MINLEN"
        else
            check_security "password-policy" "Password Policy" "FAIL" "Weak password policy (pwquality minlen=$PWQ_MINLEN) - set minlen >= 12" "minlen=$PWQ_MINLEN"
        fi
    elif grep -rqE 'pam_(pwquality|cracklib)\.so' /etc/pam.d/ 2>/dev/null; then
        check_security "password-policy" "Password Policy" "WARN" "A PAM password-quality module is active but no explicit minlen>=12 was found - verify strength rules"
    else
        check_security "password-policy" "Password Policy" "FAIL" "No password quality policy configured - system accepts weak passwords"
    fi

    # SUID files — bounded scan (-xdev), verified against the package DB (#3).
    SUID_LIST=$(find / -xdev -type f -perm -4000 \
        ! -path '/proc/*' ! -path '/sys/*' ! -path '/run/*' 2>/dev/null)
    SUID_TOTAL=$(printf '%s\n' "$SUID_LIST" | grep -c .)

    if command -v dpkg >/dev/null 2>&1; then
        PKG_VERIFY="dpkg -S"
    elif command -v rpm >/dev/null 2>&1; then PKG_VERIFY="rpm -qf"; else PKG_VERIFY=""; fi

    if [ -z "$SUID_LIST" ]; then
        check_security "suid-files" "SUID Files" "PASS" "No SUID-root files found"
    elif [ -n "$PKG_VERIFY" ]; then
        # shellcheck disable=SC2086  # PKG_VERIFY ("dpkg -S"/"rpm -qf") must word-split into command + arg
        SUID_RES=$(printf '%s\n' "$SUID_LIST" | count_unowned $PKG_VERIFY)
        UNOWNED=${SUID_RES%%|*}
        UNOWNED_LIST=${SUID_RES#*|}
        if [ "$UNOWNED" -eq 0 ]; then
            check_security "suid-files" "SUID Files" "PASS" "$SUID_TOTAL SUID files, all owned by installed packages"
        else
            check_security "suid-files" "SUID Files" "FAIL" "$UNOWNED of $SUID_TOTAL SUID-root files are NOT owned by any package - investigate:${UNOWNED_LIST}" "unowned=${UNOWNED_LIST}"
        fi
    else
        check_security "suid-files" "SUID Files" "WARN" "$SUID_TOTAL SUID-root files found; no package manager to verify them - review manually: $(printf '%s' "$SUID_LIST" | tr '\n' ' ')"
    fi

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    {
        echo "================================"
        echo "Summary: PASS=$PASS_COUNT WARN=$WARN_COUNT FAIL=$FAIL_COUNT NA=$NA_COUNT"
        echo "System: $(host_name) | $(uname -r) | $OS_INFO"
        echo "vps-audit $VPS_AUDIT_VERSION ($VPS_AUDIT_COMMIT)"
        echo "================================"
        echo "End of VPS Audit Report"
    } >&3
    exec 3>&-

    # (The baseline was validated before the audit started.)
    [ -n "$BASELINE_FILE" ] && compute_drift

    local exit_code
    exit_code=$(compute_exit_code)

    case "$OUTPUT_MODE" in
        json) emit_json "$exit_code" ;;
        jsonl) emit_jsonl ;;
        sarif) emit_sarif ;;
        markdown) emit_markdown ;;
        html) emit_html ;;
        *)
            say ""
            say "${BOLD}Summary:${NC} ${GREEN}PASS=$PASS_COUNT${NC} ${YELLOW}WARN=$WARN_COUNT${NC} ${RED}FAIL=$FAIL_COUNT${NC} ${GRAY}NA=$NA_COUNT${NC}"
            [ -n "$BASELINE_FILE" ] && say_drift
            if $WRITE_REPORT; then
                say "VPS audit complete. Full report saved to $REPORT_FILE"
            else
                say "VPS audit complete. (No report file written: --no-report)"
            fi
            ;;
    esac

    # Side channels (opt-in). These log to stderr and never change stdout output.
    [ -n "$WEBHOOK_URL" ] && send_webhook "$WEBHOOK_URL"
    $REMEDIATE && run_remediation "$REMEDIATE_APPLY"

    exit "$exit_code"
}

# say_drift: human console drift summary (text mode).
say_drift() {
    local e
    say "${BOLD}Drift vs baseline${NC} ${GRAY}($BASELINE_FILE)${NC}: ${RED}regressed=${#DRIFT_REG[@]}${NC} ${GREEN}improved=${#DRIFT_IMP[@]}${NC} new=${#DRIFT_NEW[@]} removed=${#DRIFT_REM[@]}"
    for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
        say "  ${RED}▲${NC} ${e%%|*}: ${e#*|}"
    done
    for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
        say "  ${GREEN}▼${NC} ${e%%|*}: ${e#*|}"
    done
}

# ssh_verdict "STATUS|message": pass through when the effective config was read
# via `sshd -T`; otherwise mark it unverified (see downgrade_unverified).
ssh_verdict() {
    if [ -n "${SSHD_EFFECTIVE:-}" ]; then
        echo "$1"
    else
        downgrade_unverified "$1"
    fi
}

# pkg_installed NAME: true if the package is fully installed (dpkg or rpm).
pkg_installed() {
    if command -v dpkg-query >/dev/null 2>&1; then
        # shellcheck disable=SC2016  # ${Status} is a dpkg-query format field, not a shell variable
        dpkg_status_installed "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)"
    elif command -v rpm >/dev/null 2>&1; then
        rpm -q --quiet "$1" 2>/dev/null
    else
        return 1
    fi
}

# sshd_get DIRECTIVE — first value of an effective sshd directive (lowercase key)
sshd_get() {
    local key="$1"
    if [ -n "$SSHD_EFFECTIVE" ]; then
        echo "$SSHD_EFFECTIVE" | awk -v k="$key" 'tolower($1)==k {print $2; exit}'
    else
        # Best-effort fallback: main config only (drop-ins not resolved here)
        grep -iE "^[[:space:]]*${key}[[:space:]]" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}'
    fi
}

# Firewall — verify it actually filters, not merely that a tool exists (#2).
check_firewall_status() {
    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -qw "active"; then
            check_security "firewall" "Firewall Status (UFW)" "PASS" "UFW is active and enforcing rules"
        else
            check_security "firewall" "Firewall Status (UFW)" "FAIL" "UFW is installed but inactive - run 'ufw enable'"
        fi
    elif command -v firewall-cmd >/dev/null 2>&1; then
        if firewall-cmd --state 2>/dev/null | grep -q "running"; then
            check_security "firewall" "Firewall Status (firewalld)" "PASS" "firewalld is running"
        else
            check_security "firewall" "Firewall Status (firewalld)" "FAIL" "firewalld is installed but not running"
        fi
    elif command -v nft >/dev/null 2>&1 && [ -n "$(nft list ruleset 2>/dev/null)" ]; then
        if nft list ruleset 2>/dev/null | grep -qE 'hook[[:space:]]+input' \
            && nft list ruleset 2>/dev/null | grep -qE 'policy[[:space:]]+drop|(drop|reject)$'; then
            check_security "firewall" "Firewall Status (nftables)" "PASS" "nftables has an input chain with a drop/reject policy"
        else
            check_security "firewall" "Firewall Status (nftables)" "WARN" "nftables ruleset present but no restrictive input policy detected"
        fi
    elif command -v iptables >/dev/null 2>&1; then
        local ipt policy rules
        ipt=$(iptables -S INPUT 2>/dev/null)
        policy=$(echo "$ipt" | awk '/^-P INPUT/ {print $3}')
        rules=$(echo "$ipt" | grep -vcE '^(-P|-N)')
        report "$(eval_firewall_iptables "$policy" "$rules")" "firewall" "Firewall Status (iptables)" "policy=$policy rules=$rules"
    else
        check_security "firewall" "Firewall Status" "FAIL" "No recognised firewall tool (ufw/firewalld/nft/iptables) is installed"
    fi
}

# Run the audit only when executed directly, not when sourced (e.g. by tests).
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
