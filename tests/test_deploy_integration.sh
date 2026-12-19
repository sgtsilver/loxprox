#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# LoxProx — Portable Unit Tests for deploy.sh Functions
# ═══════════════════════════════════════════════════════════════════════════════
# These tests validate deploy.sh logic WITHOUT requiring a live VM.
# They mock system commands and verify generated configuration files.
#
# Run: bash tests/test_deploy_integration.sh
# ═══════════════════════════════════════════════════════════════════════════════

set -uo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; NC='\033[0m'
TESTS_PASSED=0
TESTS_FAILED=0

pass() { echo -e "  ${GREEN}✓${NC} $1"; TESTS_PASSED=$((TESTS_PASSED + 1)); }
fail() { echo -e "  ${RED}✗${NC} $1"; TESTS_FAILED=$((TESTS_FAILED + 1)); }

# ── Setup ────────────────────────────────────────────────────────────────────

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$TEST_DIR")"
MOCK_ROOT="$(mktemp -d /tmp/loxprox-test-deploy.XXXXXXXXXX)"

export LOXONE_IP="192.168.1.100"
export LOXONE_PORT="80"
export GATEWAY_IP="192.168.1.50"
export LAN_SUBNET="192.168.1.0/24"
export SSH_ALLOWED_SUBNETS=("192.168.1.0/24" "10.0.0.0/24")
export RATE_LIMIT_REQ_PER_SEC="10"
export RATE_LIMIT_BURST="100"
export RATE_LIMIT_CONN_PER_IP="20"
export PROXY_CONNECT_TIMEOUT="10"
export PROXY_SEND_TIMEOUT="15"
export PROXY_READ_TIMEOUT="15"
export CLIENT_BODY_TIMEOUT="10"
export CLIENT_HEADER_TIMEOUT="10"
export ENABLE_APPSEC="true"
export APPSEC_MODE="enforce"
export CROWDSEC_WHITELIST_IPS=("192.168.1.0/24" "10.0.0.0/24")
export DISCORD_WEBHOOK_URL=""
export ALERT_EMAIL=""
export AUTOREBOOT_TIME="03:00"
export ENABLE_GUI="true"
export GUI_PORT="1081"
export GUI_PASSWORD=""
# 2026-10 breach hardening: TLS mode needs a name to gate on.
export TLS_DOMAIN="loxprox.example.com"

# Override paths to use mock root
export LOG_FILE="$MOCK_ROOT/var/log/loxprox-deploy.log"
export BACKUP_DIR="$MOCK_ROOT/root/loxprox-backup-test"
export NGINX_SITE="$MOCK_ROOT/etc/nginx/sites-available/loxone"
export NGINX_ENABLED="$MOCK_ROOT/etc/nginx/sites-enabled/loxone"
export CROWDSEC_NGINX_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/nginx.yaml"
export CROWDSEC_SSH_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/ssh.yaml"
export CROWDSEC_APPSEC_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/appsec.yaml"
export SYSCTL_CONF="$MOCK_ROOT/etc/sysctl.d/99-security-gateway.conf"
export NGINX_APPSEC_INCLUDE="$MOCK_ROOT/etc/nginx/crowdsec-appsec.conf"
export NGINX_APPSEC_AUDIT_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-appsec.conf"
export NGINX_ACME_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-acme.conf"
export NFTABLES_CONF="$MOCK_ROOT/etc/nftables.conf"
export LOGROTATE_CONF="$MOCK_ROOT/etc/logrotate.d/loxone-nginx"
export GATEWAY_CONFIG_DIR="$MOCK_ROOT/etc/loxprox"
export GATEWAY_CONFIG_FILE="$GATEWAY_CONFIG_DIR/config.env"
export LOXPROX_DEPLOY_CONF="$MOCK_ROOT/etc/loxprox/deploy.conf"
export GUI_UNIT="$MOCK_ROOT/etc/systemd/system/loxprox-gui.service"
export GUI_APP="$MOCK_ROOT/opt/loxprox/loxprox-gui.py"
# 2026-10 health-audit fixes
export LOXPROX_LOGROTATE_CONF="$MOCK_ROOT/etc/logrotate.d/loxprox"
export NGINX_STOCK_LOGROTATE="$MOCK_ROOT/etc/logrotate.d/nginx"
export JOURNALD_DROPIN="$MOCK_ROOT/etc/systemd/journald.conf.d/50-loxprox.conf"
export AUDIT_RULES_FILE="$MOCK_ROOT/etc/audit/rules.d/99-gateway.rules"
export LOXPROX_CRON_FILE="$MOCK_ROOT/etc/cron.d/loxprox"
export LOXPROX_ALERT_CRON_FILE="$MOCK_ROOT/etc/cron.d/loxprox-alert"
export LOXPROX_DEPLOY_DIR="$MOCK_ROOT/opt/loxprox/deploy"
# 2026-10 deploy follow-ups
export LOXPROX_INSTALL_DIR="$MOCK_ROOT/opt/loxprox"
export SYSTEMD_UNIT_DIR="$MOCK_ROOT/etc/systemd/system"
export LOXPROX_STRAY_ACME_HOME="$MOCK_ROOT/stray-acme-home"
# 2026-12 (ADR 0007): CrowdSec apt source, pin and bouncer config
export CROWDSEC_APT_LIST="$MOCK_ROOT/etc/apt/sources.list.d/crowdsec.list"
export CROWDSEC_APT_KEYRING="$MOCK_ROOT/etc/apt/keyrings/crowdsec-archive-keyring.gpg"
export CROWDSEC_APT_PIN="$MOCK_ROOT/etc/apt/preferences.d/loxprox-crowdsec"
export CROWDSEC_BOUNCER_CONF="$MOCK_ROOT/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"

mkdir -p "$MOCK_ROOT"/{etc/nginx/sites-available,etc/nginx/sites-enabled,etc/nginx/conf.d,etc/crowdsec/acquis.d,etc/crowdsec/parsers/s02-enrich,etc/sysctl.d,etc/logrotate.d,etc/loxprox,etc/systemd/system,etc/cron.d,opt/loxprox,var/log,root}

# Mock system commands
systemctl() { true; }
apt-get() { true; }
dpkg() { true; }
# _loxprox_pkg_installed asks dpkg-query; "not installed" → the apt-get mock.
dpkg-query() { return 1; }
# v2.3: configure_nginx now ACTS on a failing `nginx -t` (restores the backup
# and returns 1) instead of ignoring it, so an unmocked/absent nginx binary
# would silently revert every regeneration under test.
nginx() { true; }
# `hostname -I` is Linux-only; macOS rejects it. Provide a deterministic mock
# so _loxprox_extract_config_from_live_state can test cleanly on either OS.
hostname() {
    case "$1" in
        -I) echo "192.168.42.99 fe80::1" ;;
        *) command hostname "$@" ;;
    esac
}
# `ip route` is also Linux-only — return a representative kernel-proto route.
ip() {
    case "$1" in
        route) echo "192.168.42.0/24 dev eth0 proto kernel scope link src 192.168.42.99" ;;
        *) command ip "$@" 2>/dev/null || true ;;
    esac
}
export -f systemctl apt-get dpkg dpkg-query nginx hostname ip
# 2026-10: the TLS block creates a self-signed trap certificate with openssl.
# Containers without the openssl binary (CI's Debian 12 job) get a stand-in
# that writes the two files; real openssl is used wherever it exists.
if ! command -v openssl >/dev/null 2>&1; then
    openssl() {
        local key="" out=""
        case "$1" in
            req)
                while (( $# )); do
                    case "$1" in -keyout) key="$2"; shift ;; -out) out="$2"; shift ;; esac
                    shift
                done
                printf 'MOCK KEY\n' > "$key" && printf 'MOCK CERT CN=invalid\n' > "$out" ;;
            x509)
                [[ " $* " == *" -subject "* ]] && echo "subject=CN = invalid"
                return 0 ;;
        esac
    }
fi

# Source deploy.sh functions (skip main via BASH_SOURCE guard)
# shellcheck source=../deploy.sh
source "$PROJECT_DIR/deploy.sh"

# deploy.sh sets 'set -e' which breaks ((0++)) in pass/fail — disable it here
set +e

# Override paths AFTER sourcing so deploy.sh defaults don't clobber us
LOG_FILE="$MOCK_ROOT/var/log/loxprox-deploy.log"
BACKUP_DIR="$MOCK_ROOT/root/loxprox-backup-test"
NGINX_SITE="$MOCK_ROOT/etc/nginx/sites-available/loxone"
NGINX_ENABLED="$MOCK_ROOT/etc/nginx/sites-enabled/loxone"
CROWDSEC_NGINX_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/nginx.yaml"
CROWDSEC_SSH_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/ssh.yaml"
CROWDSEC_APPSEC_ACQUIS="$MOCK_ROOT/etc/crowdsec/acquis.d/appsec.yaml"
SYSCTL_CONF="$MOCK_ROOT/etc/sysctl.d/99-security-gateway.conf"
NGINX_APPSEC_INCLUDE="$MOCK_ROOT/etc/nginx/crowdsec-appsec.conf"
NGINX_APPSEC_AUDIT_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-appsec.conf"
NGINX_ACME_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-acme.conf"
NFTABLES_CONF="$MOCK_ROOT/etc/nftables.conf"
LOGROTATE_CONF="$MOCK_ROOT/etc/logrotate.d/loxone-nginx"
GATEWAY_CONFIG_DIR="$MOCK_ROOT/etc/loxprox"
GATEWAY_CONFIG_FILE="$GATEWAY_CONFIG_DIR/config.env"
LOXPROX_DEPLOY_CONF="$MOCK_ROOT/etc/loxprox/deploy.conf"
GUI_UNIT="$MOCK_ROOT/etc/systemd/system/loxprox-gui.service"
GUI_APP="$MOCK_ROOT/opt/loxprox/loxprox-gui.py"
LOXPROX_LOGROTATE_CONF="$MOCK_ROOT/etc/logrotate.d/loxprox"
NGINX_STOCK_LOGROTATE="$MOCK_ROOT/etc/logrotate.d/nginx"
JOURNALD_DROPIN="$MOCK_ROOT/etc/systemd/journald.conf.d/50-loxprox.conf"
AUDIT_RULES_FILE="$MOCK_ROOT/etc/audit/rules.d/99-gateway.rules"
LOXPROX_CRON_FILE="$MOCK_ROOT/etc/cron.d/loxprox"
LOXPROX_ALERT_CRON_FILE="$MOCK_ROOT/etc/cron.d/loxprox-alert"
LOXPROX_DEPLOY_DIR="$MOCK_ROOT/opt/loxprox/deploy"
LOXPROX_INSTALL_DIR="$MOCK_ROOT/opt/loxprox"
SYSTEMD_UNIT_DIR="$MOCK_ROOT/etc/systemd/system"
LOXPROX_STRAY_ACME_HOME="$MOCK_ROOT/stray-acme-home"
# 2026-10 breach hardening
NGINX_MAIN_CONF="$MOCK_ROOT/etc/nginx/nginx.conf"
NFTABLES_D_DIR="$MOCK_ROOT/etc/nftables.d"
SSHD_DROPIN="$MOCK_ROOT/etc/ssh/sshd_config.d/99-loxprox.conf"
UNATTENDED_UPGRADES_CONF="$MOCK_ROOT/etc/apt/apt.conf.d/50unattended-upgrades"
CROWDSEC_DIR="$MOCK_ROOT/etc/crowdsec"
CROWDSEC_LOXPROX_ACQUIS="$CROWDSEC_DIR/acquis.d/loxprox.yaml"
CROWDSEC_SCENARIO_DIR="$CROWDSEC_DIR/scenarios"
CROWDSEC_PROFILES="$CROWDSEC_DIR/profiles.yaml"
CROWDSEC_CONFIG_LOCAL="$CROWDSEC_DIR/config.yaml.local"
CROWDSEC_TRAP_EXEMPT_WHITELIST="$CROWDSEC_DIR/parsers/s02-enrich/whitelist-loxprox-trap-exempt.yaml"
LOXPROX_TLS_DIR="$MOCK_ROOT/etc/loxprox/tls"
ACME_WEBROOT="$MOCK_ROOT/var/www/acme"

# ── Tests ────────────────────────────────────────────────────────────────────

test_validate_ip() {
    echo ""
    echo "━━━ validate_ip() ━━━"

    if validate_ip "192.168.1.1"; then pass "valid IP accepted"; else fail "valid IP rejected"; fi
    if validate_ip "10.0.0.1"; then pass "10.x IP accepted"; else fail "10.x IP rejected"; fi
    if validate_ip "255.255.255.255"; then pass "max octet accepted"; else fail "max octet rejected"; fi
    if validate_ip "0.0.0.0"; then pass "zero IP accepted"; else fail "zero IP rejected"; fi

    if ! validate_ip "999.999.999.999" 2>/dev/null; then pass "invalid IP rejected"; else fail "invalid IP accepted"; fi
    if ! validate_ip "192.168.1" 2>/dev/null; then pass "short IP rejected"; else fail "short IP accepted"; fi
    if ! validate_ip "abc.def.ghi.jkl" 2>/dev/null; then pass "alpha IP rejected"; else fail "alpha IP accepted"; fi
    if ! validate_ip "192.168.1.1.1" 2>/dev/null; then pass "5-octet IP rejected"; else fail "5-octet IP accepted"; fi
}

test_validate_network() {
    echo ""
    echo "━━━ validate_network() ━━━"

    if validate_network "192.168.1.0/24"; then pass "valid CIDR accepted"; else fail "valid CIDR rejected"; fi
    if validate_network "10.0.0.0/8"; then pass "10/8 accepted"; else fail "10/8 rejected"; fi
    if validate_network "0.0.0.0/0"; then pass "0/0 accepted"; else fail "0/0 rejected"; fi
    if ! validate_network "192.168.1.0" 2>/dev/null; then pass "missing prefix rejected"; else fail "missing prefix accepted"; fi
    if ! validate_network "192.168.1.0/33" 2>/dev/null; then pass "prefix >32 rejected"; else fail "prefix >32 accepted"; fi

    # Octet validation (audit HIGH): impossible networks must be rejected.
    if ! validate_network "999.999.1.0/24" 2>/dev/null; then pass "999.999.1.0/24 rejected (octet >255)"; else fail "999.999.1.0/24 accepted (octet >255)"; fi
    if ! validate_network "192.168.256.0/24" 2>/dev/null; then pass "256 octet rejected"; else fail "256 octet accepted"; fi
    if ! validate_network "192.168.1/24" 2>/dev/null; then pass "3-octet CIDR rejected"; else fail "3-octet CIDR accepted"; fi
    if ! validate_network "abc.def.ghi.jkl/24" 2>/dev/null; then pass "alpha CIDR rejected"; else fail "alpha CIDR accepted"; fi
}

test_apply_sysctls() {
    echo ""
    echo "━━━ apply_sysctls() ━━━"

    apply_sysctls

    if [[ -f "$SYSCTL_CONF" ]]; then pass "sysctl.conf created"; else fail "sysctl.conf missing"; fi
    if grep -q "tcp_syncookies = 1" "$SYSCTL_CONF"; then pass "syncookies present"; else fail "syncookies missing"; fi
    if grep -q "rp_filter = 1" "$SYSCTL_CONF"; then pass "rp_filter present"; else fail "rp_filter missing"; fi
    if grep -q "dmesg_restrict = 1" "$SYSCTL_CONF"; then pass "dmesg_restrict present"; else fail "dmesg_restrict missing"; fi
    if grep -q "protected_hardlinks = 1" "$SYSCTL_CONF"; then pass "protected_hardlinks present"; else fail "protected_hardlinks missing"; fi
    # v1.3.4: Fragnesia (CVE-2026-46300) mitigation
    if grep -q "unprivileged_userns_clone = 0" "$SYSCTL_CONF"; then pass "unprivileged_userns_clone=0 present (Fragnesia mitigation)"; else fail "unprivileged_userns_clone setting missing"; fi
}

test_gpg_verifier() {
    echo ""
    echo "━━━ verify_crowdsec_key() ━━━"

    # Function must be defined after sourcing deploy.sh
    if declare -F verify_crowdsec_key &>/dev/null; then pass "verify_crowdsec_key function defined"; else fail "verify_crowdsec_key function missing"; fi

    # Must reference all three independent keyserver hosts (string match in script)
    if grep -q "keys.openpgp.org" "$PROJECT_DIR/deploy.sh"; then pass "keys.openpgp.org source listed"; else fail "keys.openpgp.org source missing"; fi
    if grep -q "keyserver.ubuntu.com" "$PROJECT_DIR/deploy.sh"; then pass "keyserver.ubuntu.com source listed"; else fail "keyserver.ubuntu.com source missing"; fi
    if grep -q "pgp.surf.nl" "$PROJECT_DIR/deploy.sh"; then pass "pgp.surf.nl source listed"; else fail "pgp.surf.nl source missing"; fi

    # CONFLICT must always abort (positive attack signal)
    if grep -q "conflict > 0" "$PROJECT_DIR/deploy.sh"; then pass "conflict path is hard-fail"; else fail "conflict path not hard-fail"; fi

    # Soft-fail mode env var documented
    if grep -q "LOXPROX_GPG_VERIFY_MODE" "$PROJECT_DIR/deploy.sh"; then pass "LOXPROX_GPG_VERIFY_MODE env var honoured"; else fail "LOXPROX_GPG_VERIFY_MODE env var missing"; fi

    # No hardcoded fingerprint — verifier must extract dynamically (audit guard
    # against future regressions where someone pastes in a 40-char hex literal).
    if grep -E "^[[:space:]]*[A-Fa-f0-9]{40}[[:space:]]*$" "$PROJECT_DIR/deploy.sh" >/dev/null; then
        fail "hardcoded 40-char hex fingerprint found in deploy.sh — verifier should be dynamic"
    else
        pass "no hardcoded fingerprint in deploy.sh"
    fi
}

# 2026-12: the key sanity check ran `gpg --dry-run --import`, which gnupg 2.4
# fails with rc 2 when root has no ~/.gnupg yet — every fresh Debian 13
# install aborted with "GPG key is invalid". The checks now run in a
# throwaway GNUPGHOME; here with an empty HOME and no GNUPGHOME at all.
test_gpg_isolated_home() {
    echo ""
    echo "━━━ CrowdSec key check — fresh host without ~/.gnupg (2026-12) ━━━"
    if ! command -v gpg >/dev/null 2>&1; then
        pass "(gpg not installed here — runs in the Debian container jobs)"
        return 0
    fi
    local d gen_home key fpr got out
    d=$(mktemp -d)
    gen_home="$d/gen"
    mkdir -m 700 "$gen_home"
    # A real key, generated in its own home (no network in the test).
    GNUPGHOME="$gen_home" gpg --batch --no-tty --passphrase '' \
        --pinentry-mode loopback --quick-gen-key 'LoxProx CI <ci@example.invalid>' ed25519 sign never >/dev/null 2>&1
    key="$d/key.asc"
    GNUPGHOME="$gen_home" gpg --batch --armor --export > "$key" 2>/dev/null
    out=$(GNUPGHOME="$gen_home" gpg --batch --with-colons --list-keys 2>/dev/null) || true
    fpr=$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"$out")
    gpgconf --homedir "$gen_home" --kill all >/dev/null 2>&1 || true
    if [[ ! -s "$key" || -z "$fpr" ]]; then
        fail "could not generate a test key"
        rm -rf "$d"
        return 0
    fi
    mkdir -m 700 "$d/home"
    printf 'not a key\n' > "$d/garbage"
    : > "$d/empty"

    # The old check, for the record: on gnupg 2.4 it fails here.
    if (unset GNUPGHOME; HOME="$d/home" gpg --dry-run --import "$key") >/dev/null 2>&1; then
        pass "(this gnupg accepts --dry-run --import without ~/.gnupg)"
    else
        pass "(this gnupg fails --dry-run --import without ~/.gnupg — the bug the isolated home fixes)"
    fi
    rm -rf "$d/home/.gnupg"

    (unset GNUPGHOME; HOME="$d/home" _loxprox_gpg_key_valid "$key") \
        && pass "valid key accepted with an empty HOME and no GNUPGHOME" || fail "valid key rejected on a fresh host"
    got=$(unset GNUPGHOME; HOME="$d/home" _loxprox_gpg_primary_fpr "$key")
    [[ "$got" == "$fpr" ]] && pass "primary fingerprint read in the throwaway home ($fpr)" || fail "fingerprint '$got', expected '$fpr'"
    (unset GNUPGHOME; HOME="$d/home" _loxprox_gpg_key_valid "$d/garbage") \
        && fail "garbage accepted as a key" || pass "garbage rejected"
    (unset GNUPGHOME; HOME="$d/home" _loxprox_gpg_key_valid "$d/empty") \
        && fail "empty file accepted as a key" || pass "empty file rejected"
    (unset GNUPGHOME; HOME="$d/home" _loxprox_gpg_isolated --dearmor < "$key" > "$d/keyring.gpg") \
        && [[ -s "$d/keyring.gpg" ]] && pass "dearmor into the apt keyring works in the throwaway home" || fail "dearmor failed"
    [[ ! -e "$d/home/.gnupg" ]] && pass "the operator's \$HOME/.gnupg is neither read nor created" || fail "\$HOME/.gnupg was created"
    # No throwaway homes left behind.
    out=$(find "${TMPDIR:-/tmp}" -maxdepth 1 -newer "$key" -type d -name 'tmp.*' ! -path "$d" 2>/dev/null) || true
    [[ -z "$out" ]] && pass "throwaway GNUPGHOMEs removed" || fail "left behind: $out"
    rm -rf "$d"
}

# 2026-12: Debian 12/13 ship apparmor but not apparmor-utils. setup_apparmor
# installed the utils only together with a missing apparmor, so aa-complain
# was "command not found", the failure was ignored and the deploy printed
# OK with no profile loaded. Each case runs in a subshell (scoped mocks).
test_apparmor_utils_missing() {
    echo ""
    echo "━━━ setup_apparmor() — apparmor installed, apparmor-utils missing (2026-12) ━━━"
    local d calls out
    d=$(mktemp -d)
    calls="$d/apt.calls"
    mkdir -p "$d/emptybin" "$d/toolbin" "$d/apparmor.d"
    printf '#!/bin/sh\nexit 0\n' > "$d/toolbin/aa-complain"
    cp "$d/toolbin/aa-complain" "$d/toolbin/aa-enforce"
    chmod +x "$d/toolbin/aa-complain" "$d/toolbin/aa-enforce"

    # The package step: utils missing → apparmor-utils installed (only it).
    (
        # shellcheck disable=SC2123  # deliberately hides aa-complain / aa-enforce
        PATH="$d/emptybin"
        apt-get() { printf '%s\n' "$*" >> "$calls"; return 0; }
        dpkg-query() { [[ "${*: -1}" == "apparmor" ]] && printf 'install ok installed'; return 0; }
        _loxprox_apparmor_tools >/dev/null 2>&1
    )
    [[ "$(cat "$calls" 2>/dev/null)" == "-o DPkg::Lock::Timeout=300 install -y apparmor-utils" ]] \
        && pass "apparmor present, aa-complain missing → apt-get install apparmor-utils" \
        || fail "tool install calls: $(tr '\n' ';' < "$calls" 2>/dev/null)"
    : > "$calls"
    (
        # shellcheck disable=SC2123  # deliberately hides aa-complain / aa-enforce
        PATH="$d/toolbin"
        apt-get() { printf '%s\n' "$*" >> "$calls"; return 0; }
        dpkg-query() { [[ "${*: -1}" == "apparmor" ]] && printf 'install ok installed'; return 0; }
        _loxprox_apparmor_tools >/dev/null 2>&1
    )
    [[ ! -s "$calls" ]] && pass "both present → nothing installed" || fail "installed although present: $(tr '\n' ';' < "$calls")"

    # The profile step, with the kernel's profile list as a fixture.
    _aa_run() {   # $1 = aa-complain/aa-enforce rc, $2 = kernel list line, $3 = mode
        (
            APPARMOR_NGINX_PROFILE="$d/apparmor.d/usr.sbin.nginx"
            APPARMOR_PROFILES_FILE="$d/profiles"
            APPARMOR_NGINX_MODE="$3"
            LOG_FILE="$d/log"
            SCRIPT_DIR="$PROJECT_DIR"
            printf '%s\n' "/usr/bin/man (enforce)" "$2" > "$APPARMOR_PROFILES_FILE"
            _loxprox_apparmor_tools() { return 0; }
            install() { cp "${@: -2:1}" "${@: -1}"; }
            aa-complain() { return "$AA_RC"; }
            aa-enforce() { return "$AA_RC"; }
            AA_RC="$1"
            setup_apparmor 2>&1
        )
    }
    out=$(_aa_run 127 "" complain)
    grep -q 'aa-complain failed (rc=127) — the nginx profile is NOT loaded' <<<"$out" \
        && pass "aa-complain missing/failing → visible warning" || fail "no warning on aa-complain failure: $out"
    grep -q '\[OK\].*COMPLAIN mode' <<<"$out" && fail "OK printed although aa-complain failed" || pass "no OK line on failure"
    [[ ! -e "$d/apparmor.d/usr.sbin.nginx" ]] && pass "flag-less profile removed — a reboot cannot load it in enforce mode" \
                                             || fail "profile left in apparmor.d without a mode flag"
    out=$(_aa_run 0 "/usr/sbin/nginx (complain)" complain)
    grep -q '\[OK\].*nginx profile loaded in COMPLAIN mode' <<<"$out" \
        && pass "aa-complain ok + kernel lists /usr/sbin/nginx (complain) → OK" || fail "no OK for a verified complain load: $out"
    out=$(_aa_run 0 "" complain)
    grep -q 'kernel lists no /usr/sbin/nginx profile' <<<"$out" && ! grep -q '\[OK\]' <<<"$out" \
        && pass "aa-complain rc 0 but the profile is not in the kernel → warning, no OK" || fail "unverified load reported: $out"
    out=$(_aa_run 0 "/usr/sbin/nginx (complain)" enforce)
    grep -q "loaded in 'complain' mode, expected 'enforce'" <<<"$out" && ! grep -q '\[OK\]' <<<"$out" \
        && pass "enforce requested, kernel still complain → warning, no OK" || fail "mode mismatch not reported: $out"
    out=$(_aa_run 0 "/usr/sbin/nginx (enforce)" enforce)
    grep -q '\[OK\].*ENFORCED' <<<"$out" && pass "enforce verified → OK" || fail "no OK for a verified enforce: $out"
    unset -f _aa_run
    rm -rf "$d"
}

test_setup_firewall() {
    echo ""
    echo "━━━ setup_firewall() ━━━"

    setup_firewall

    if [[ -f "$NFTABLES_CONF" ]]; then pass "nftables.conf created"; else fail "nftables.conf missing"; fi
    if grep -q "policy drop" "$NFTABLES_CONF"; then pass "input policy is DROP"; else fail "input policy not DROP"; fi
    if grep -q "tcp dport 1080 accept" "$NFTABLES_CONF"; then pass "port 1080 allowed"; else fail "port 1080 not allowed"; fi
    if grep -q "tcp dport 22" "$NFTABLES_CONF"; then pass "SSH restricted"; else fail "SSH not restricted"; fi
    if grep -q "192.168.1.0/24" "$NFTABLES_CONF"; then pass "LAN subnet in SSH rule"; else fail "LAN subnet missing from SSH rule"; fi
    if grep -q "10.0.0.0/24" "$NFTABLES_CONF"; then pass "site-to-site subnet in SSH rule"; else fail "site-to-site subnet missing"; fi
    # INFO-001: verify comment about CIDR in anonymous sets
    if grep -q "nftables >= 1.0.6" "$NFTABLES_CONF"; then pass "CIDR compatibility comment present"; else fail "CIDR compatibility comment missing"; fi
}

test_configure_nginx() {
    echo ""
    echo "━━━ configure_nginx() ━━━"

    configure_nginx

    if [[ -f "$NGINX_SITE" ]]; then pass "nginx site created"; else fail "nginx site missing"; fi
    if grep -q "listen 1080" "$NGINX_SITE"; then pass "listen 1080 present"; else fail "listen 1080 missing"; fi
    if grep -q "proxy_pass http://loxone_backend" "$NGINX_SITE"; then pass "proxy_pass present"; else fail "proxy_pass missing"; fi
    if grep -q "limit_req_zone" "$NGINX_SITE"; then pass "rate limit zone present"; else fail "rate limit zone missing"; fi
    if grep -q "limit_conn_zone" "$NGINX_SITE"; then pass "conn limit zone present"; else fail "conn limit zone missing"; fi

    # HIGH-002: CSP and Permissions-Policy
    if grep -q "Content-Security-Policy" "$NGINX_SITE"; then pass "CSP header present"; else fail "CSP header missing"; fi
    if grep -q "Permissions-Policy" "$NGINX_SITE"; then pass "Permissions-Policy header present"; else fail "Permissions-Policy header missing"; fi
    # The gateway must not SEND X-XSS-Protection; since template v4 the name
    # legitimately appears once more, in proxy_hide_header (dropping the
    # Miniserver's own copy).
    if grep -qE '^[[:space:]]*add_header[[:space:]]+X-XSS-Protection' "$NGINX_SITE"; then fail "X-XSS-Protection still added (should be removed)"; else pass "X-XSS-Protection correctly not added"; fi

    # LOW-007: proxy_hide_header
    if grep -q "proxy_hide_header Server" "$NGINX_SITE"; then pass "proxy_hide_header Server present"; else fail "proxy_hide_header Server missing"; fi
    if grep -q "proxy_hide_header X-Powered-By" "$NGINX_SITE"; then pass "proxy_hide_header X-Powered-By present"; else fail "proxy_hide_header X-Powered-By missing"; fi

    # 2026-10 (template v4): every security header nginx adds itself — and the
    # TLS block's HSTS, and the deprecated X-XSS-Protection — is hidden from
    # the upstream response, so the Miniserver's copy is never sent alongside.
    local hdr added
    for hdr in X-Frame-Options X-Content-Type-Options Referrer-Policy Content-Security-Policy Permissions-Policy Strict-Transport-Security X-XSS-Protection; do
        if grep -qE "^[[:space:]]*proxy_hide_header[[:space:]]+${hdr};" "$NGINX_SITE"; then
            pass "proxy_hide_header $hdr present"
        else
            fail "proxy_hide_header $hdr missing (upstream copy would be duplicated)"
        fi
    done
    # Derived check: no add_header in the template without a matching hide.
    while read -r added; do
        grep -qE "^[[:space:]]*proxy_hide_header[[:space:]]+${added};" "$NGINX_SITE" \
            || fail "add_header $added has no proxy_hide_header counterpart"
    done < <(awk '$1 == "add_header" {print $2}' "$NGINX_SITE")
    # proxy_hide_header is only inherited by locations that define none of
    # their own — the template's locations must not declare any.
    if awk '/^[[:space:]]*location /{inloc=1} inloc && /proxy_hide_header/{found=1} /^[[:space:]]*}/{inloc=0} END{exit !found}' "$NGINX_SITE"; then
        fail "a location block declares proxy_hide_header — it would drop the server-level hides"
    else
        pass "server-level proxy_hide_header is inherited (no location overrides it)"
    fi
    grep -q "^# LOXPROX-SITE-TEMPLATE-VERSION: ${_LOXPROX_SITE_TEMPLATE_VERSION}$" "$NGINX_SITE" && [[ "$_LOXPROX_SITE_TEMPLATE_VERSION" -ge 5 ]] \
        && pass "site template stamped v${_LOXPROX_SITE_TEMPLATE_VERSION} (≥ 5)" || fail "site template stamp wrong"

    # AppSec placeholder
    if [[ -f "$MOCK_ROOT/etc/nginx/crowdsec-appsec.conf" ]]; then pass "AppSec placeholder created"; else fail "AppSec placeholder missing"; fi
}

test_configure_crowdsec() {
    echo ""
    echo "━━━ configure_crowdsec() ━━━"

    configure_crowdsec

    if [[ -f "$CROWDSEC_NGINX_ACQUIS" ]]; then pass "nginx acquis created"; else fail "nginx acquis missing"; fi
    if [[ -f "$CROWDSEC_SSH_ACQUIS" ]]; then pass "ssh acquis created"; else fail "ssh acquis missing"; fi
    if [[ -f "$CROWDSEC_APPSEC_ACQUIS" ]]; then pass "appsec acquis created"; else fail "appsec acquis missing"; fi
    if grep -q "loxone-access.log" "$CROWDSEC_NGINX_ACQUIS"; then pass "access log in acquis"; else fail "access log missing from acquis"; fi
    # 2026-10-21: nginx.yaml also owns nginx's own logs (the :80 ACME server's),
    # never the trap-hosts log; ssh.yaml reads sshd's journal, not auth.log.
    local want got
    want=$'/var/log/nginx/loxone-access.log\n/var/log/nginx/loxone-error.log\n/var/log/nginx/access.log\n/var/log/nginx/error.log'
    got=$(sed -nE 's/^  - (.+)$/\1/p' "$CROWDSEC_NGINX_ACQUIS")
    [[ "$got" == "$want" ]] && pass "nginx.yaml: loxone-access, loxone-error, access, error — nothing else" || fail "nginx.yaml lists: $(tr '\n' ' ' <<<"$got")"
    grep -qx '  type: nginx' "$CROWDSEC_NGINX_ACQUIS" && pass "nginx.yaml keeps label type: nginx" || fail "nginx.yaml label"
    if grep -qx 'source: journalctl' "$CROWDSEC_SSH_ACQUIS" && grep -qx '  - _SYSTEMD_UNIT=ssh.service' "$CROWDSEC_SSH_ACQUIS" \
            && grep -qx '  type: syslog' "$CROWDSEC_SSH_ACQUIS" && ! grep -q 'auth.log' "$CROWDSEC_SSH_ACQUIS"; then
        pass "ssh.yaml: sshd's journal (ssh.service), type syslog, no auth.log"
    else
        fail "ssh.yaml: $(tr '\n' ' ' < "$CROWDSEC_SSH_ACQUIS")"
    fi
}

# 2026-10-21: cscli setup's duplicates of deploy.sh's acquisition are disabled
# (renamed, backed up, restorable); anything else is left alone and reported.
test_crowdsec_acquisition_dedupe() {
    echo ""
    echo "━━━ _loxprox_dedupe_crowdsec_acquisition (2026-10-21) ━━━"
    local saved_backup="$BACKUP_DIR" acq out f hdr
    acq=$(dirname "$CROWDSEC_NGINX_ACQUIS")
    BACKUP_DIR="$MOCK_ROOT/root/loxprox-backup-acq"
    rm -rf "$BACKUP_DIR" "$acq" "$CROWDSEC_DIR/acquis.yaml"
    mkdir -p "$BACKUP_DIR" "$acq"
    hdr=$'#\n# Configuration generated by "cscli setup".\n# cscli-checksum: 0123456789abcdef0123456789abcdef\n'
    printf '%s\nfilenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx\nsource: file\n' "$hdr" > "$acq/setup.nginx.yaml"
    printf '%s\njournalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog\nsource: journalctl\n' "$hdr" > "$acq/setup.sshd.yaml"
    printf '%s\nfilenames:\n  - /var/log/syslog\nlabels:\n  type: syslog\nsource: file\n' "$hdr" > "$acq/setup.linux.yaml"
    printf 'filenames:\n  - /var/log/nginx/loxone-access.log\nlabels:\n  type: nginx\n' > "$CROWDSEC_NGINX_ACQUIS"
    printf 'source: journalctl\njournalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog\n' > "$CROWDSEC_SSH_ACQUIS"
    cp "$PROJECT_DIR/crowdsec/acquis.d/loxprox.yaml" "$CROWDSEC_LOXPROX_ACQUIS"
    cp -a "$acq/setup.nginx.yaml" "$MOCK_ROOT/setup.nginx.orig"
    _LOXPROX_CROWDSEC_BAN_FILES=()

    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1; printf 'files=%s' "${_LOXPROX_CROWDSEC_BAN_FILES[*]}")
    for f in setup.nginx.yaml setup.sshd.yaml; do
        if [[ ! -e "$acq/$f" ]] && [[ -f "$acq/$f.loxprox-disabled" ]] && [[ -f "$BACKUP_DIR/files$acq/$f" ]]; then
            pass "$f → $f.loxprox-disabled, backed up"
        else
            fail "$f not disabled: $(ls "$acq" | tr '\n' ' ')"
        fi
    done
    cmp -s "$MOCK_ROOT/setup.nginx.orig" "$acq/setup.nginx.yaml.loxprox-disabled" && pass "the disabled copy is the generated file, unchanged" || fail "disabled copy differs"
    [[ -f "$acq/setup.linux.yaml" ]] && pass "setup.linux.yaml (nothing deploy.sh reads) stays" || fail "setup.linux.yaml removed"
    grep -q "files=.*setup.nginx.yaml.*setup.sshd.yaml" <<<"$out" && pass "both are on the list CrowdSec's start-failure rollback restores" || fail "rollback list: $out"
    grep -q 'Also reading' <<<"$out" && fail "warned although only deploy.sh's files read nginx logs: $out" || pass "no other nginx acquisition → no warning"

    # The rollback after a CrowdSec start failure puts them back.
    _LOXPROX_CROWDSEC_BAN_FILES=("$acq/setup.nginx.yaml" "$acq/setup.sshd.yaml")
    _loxprox_crowdsec_rollback_bans
    [[ -f "$acq/setup.nginx.yaml" && -f "$acq/setup.sshd.yaml" ]] && cmp -s "$MOCK_ROOT/setup.nginx.orig" "$acq/setup.nginx.yaml" \
        && pass "rollback restores both from the deploy backup" || fail "rollback: $(ls "$acq" | tr '\n' ' ')"

    # Idempotent: a second run after a successful one changes nothing.
    rm -f "$acq/setup.nginx.yaml" "$acq/setup.sshd.yaml"
    _LOXPROX_CROWDSEC_BAN_FILES=()
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1; printf 'files=%s' "${_LOXPROX_CROWDSEC_BAN_FILES[*]}")
    [[ "$out" == "files=" ]] && pass "second run: nothing to do, nothing said" || fail "second run: $out"

    # Not cscli's file (no marker) → left alone, with a warning.
    printf 'filenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx\n' > "$acq/setup.nginx.yaml"
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1)
    [[ -f "$acq/setup.nginx.yaml" ]] && grep -q 'was not written by cscli setup' <<<"$out" && grep -q "Also reading /var/log/nginx/ logs: $acq/setup.nginx.yaml" <<<"$out" \
        && pass "an operator's setup.nginx.yaml (no cscli marker) stays, and the duplicate is reported" || fail "operator file: $out"

    # deploy.sh's coverage incomplete → the generated file stays.
    printf '%s\nfilenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx\nsource: file\n' "$hdr" > "$acq/setup.nginx.yaml"
    rm -f "$CROWDSEC_LOXPROX_ACQUIS"
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1)
    [[ -f "$acq/setup.nginx.yaml" ]] && grep -q 'left in place: deploy.sh' <<<"$out" \
        && pass "loxprox.yaml missing → setup.nginx.yaml stays (it still reads the trap and unknown logs)" || fail "incomplete coverage: $out"
    cp "$PROJECT_DIR/crowdsec/acquis.d/loxprox.yaml" "$CROWDSEC_LOXPROX_ACQUIS"
    printf '%s\njournalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog\nsource: journalctl\n' "$hdr" > "$acq/setup.sshd.yaml"
    printf 'filenames:\n  - /var/log/auth.log\nlabels:\n  type: syslog\n' > "$CROWDSEC_SSH_ACQUIS"
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1)
    [[ -f "$acq/setup.sshd.yaml" ]] && pass "ssh.yaml not on the journal → setup.sshd.yaml stays (the only working SSH source)" || fail "sshd: $out"

    # An acquis.yaml of the operator's that reads all of /var/log/nginx.
    rm -f "$acq/setup.nginx.yaml"
    printf 'filenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx\n---\nfilenames:\n  - /var/log/syslog\nlabels:\n  type: syslog\n' > "$CROWDSEC_DIR/acquis.yaml"
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1)
    grep -q "Also reading /var/log/nginx/ logs: $CROWDSEC_DIR/acquis.yaml" <<<"$out" && pass "acquis.yaml reading /var/log/nginx/* is reported" || fail "acquis.yaml: $out"
    rm -f "$CROWDSEC_DIR/acquis.yaml"
    BACKUP_DIR="$saved_backup"
}

# 2026-10-21: test-gateway.sh's view of CrowdSec's acquisition — the files it
# loads, the patterns expanded as CrowdSec's glob would.
test_gateway_acquisition_checks() {
    echo ""
    echo "━━━ test-gateway.sh acquisition checks (2026-10-21) ━━━"
    local cs="$MOCK_ROOT/tg-cs" ng="$MOCK_ROOT/tg-nginx" auth="$MOCK_ROOT/tg-auth.log" out f
    rm -rf "$cs" "$ng"; mkdir -p "$cs/acquis.d" "$ng"
    for f in loxone-access loxone-error loxprox-trap loxprox-unknown loxprox-trap-hosts appsec-detections access error; do : > "$ng/$f.log"; done
    : > "$auth"
    tg() { (source "$PROJECT_DIR/test-gateway.sh"; "$@") 2>&1; }

    # Production before 2026-10-21.
    printf '#\n# Configuration generated by "cscli setup".\n\nfilenames:\n  - %s/*.log\nlabels:\n  type: nginx\nsource: file\n' "$ng" > "$cs/acquis.d/setup.nginx.yaml"
    printf 'journalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog\nsource: journalctl\n' > "$cs/acquis.d/setup.sshd.yaml"
    printf '# Nginx log acquisition\nfilenames:\n  - %s/loxone-access.log\n  - %s/loxone-error.log\nlabels:\n  type: nginx\n' "$ng" "$ng" > "$cs/acquis.d/nginx.yaml"
    printf '# trap/unknown\nfilenames:\n  - %s/loxprox-trap.log   # trap\n  - "%s/loxprox-unknown.log"\nlabels:\n  type: nginx\n' "$ng" "$ng" > "$cs/acquis.d/loxprox.yaml"
    printf 'filenames:\n  - %s\nlabels:\n  type: syslog\n' "$auth" > "$cs/acquis.d/ssh.yaml"
    out=$(tg _cs_acquisition_problems "$cs" "$ng" "$auth")
    local want
    want="dup $ng/loxone-access.log 2 $cs/acquis.d/nginx.yaml $cs/acquis.d/setup.nginx.yaml
dup $ng/loxone-error.log 2 $cs/acquis.d/nginx.yaml $cs/acquis.d/setup.nginx.yaml
dup $ng/loxprox-trap.log 2 $cs/acquis.d/loxprox.yaml $cs/acquis.d/setup.nginx.yaml
dup $ng/loxprox-unknown.log 2 $cs/acquis.d/loxprox.yaml $cs/acquis.d/setup.nginx.yaml
ssh 2 $cs/acquis.d/setup.sshd.yaml $cs/acquis.d/ssh.yaml
traphosts $cs/acquis.d/setup.nginx.yaml"
    [[ "$out" == "$want" ]] && pass "production's layout: the four LoxProx logs twice, trap-hosts read, sshd twice (journal + auth.log)" \
                            || fail "production's layout:"$'\n'"$out"$'\n'"want:"$'\n'"$want"

    # After deploy.sh.
    mv "$cs/acquis.d/setup.nginx.yaml" "$cs/acquis.d/setup.nginx.yaml.loxprox-disabled"
    mv "$cs/acquis.d/setup.sshd.yaml" "$cs/acquis.d/setup.sshd.yaml.loxprox-disabled"
    printf 'filenames:\n  - %s/loxone-access.log\n  - %s/loxone-error.log\n  - %s/access.log\n  - %s/error.log\nlabels:\n  type: nginx\n' "$ng" "$ng" "$ng" "$ng" > "$cs/acquis.d/nginx.yaml"
    printf 'source: journalctl\njournalctl_filter:\n  - _SYSTEMD_UNIT=ssh.service\nlabels:\n  type: syslog\n' > "$cs/acquis.d/ssh.yaml"
    out=$(tg _cs_acquisition_problems "$cs" "$ng" "$auth")
    [[ -z "$out" ]] && pass "deploy.sh's layout: no problem (.loxprox-disabled not loaded)" || fail "deploy.sh's layout: $out"
    out=$(tg _cs_acquired_paths "$cs" | cut -f1 | LC_ALL=C sort | tr '\n' ' ')
    [[ "$out" == "$ng/access.log $ng/error.log $ng/loxone-access.log $ng/loxone-error.log $ng/loxprox-trap.log $ng/loxprox-unknown.log journalctl:_SYSTEMD_UNIT=ssh.service " ]] \
        && pass "acquired: six nginx logs + sshd's journal (comments and quotes stripped)" || fail "acquired: $out"

    # Forms CrowdSec also accepts; a missing file reads nothing; sshd not at all.
    rm -f "$cs/acquis.d/ssh.yaml"
    printf 'filename: %s/access.log\nlabels:\n  type: nginx\n' "$ng" > "$cs/acquis.d/extra.yml"
    printf 'filenames: [%s/loxprox-trap-hosts.log, %s/missing.log]\nlabels:\n  type: nginx\n' "$ng" "$ng" > "$cs/acquis.yaml"
    out=$(tg _cs_acquisition_problems "$cs" "$ng" "$auth")
    want="dup $ng/access.log 2 $cs/acquis.d/nginx.yaml $cs/acquis.d/extra.yml
ssh 0
traphosts $cs/acquis.yaml"
    [[ "$out" == "$want" ]] && pass "filename:, inline [lists], *.yml and acquis.yaml are read; sshd missing is reported" \
                            || fail "other forms:"$'\n'"$out"$'\n'"want:"$'\n'"$want"

    # Reader deaths since crowdsec's start.
    printf '%s\n' \
        'time="2026-10-20T00:00:01+02:00" level=warning msg="file reader died : Failed to detect creation of /var/log/nginx/loxone-error.log: inotify watcher has been closed" module=acquisition.file tail=/var/log/nginx/loxone-error.log type=file' \
        'time="2026-10-21T15:34:13+02:00" level=info msg="Starting tail (offset: 0, whence: 2)" file=/var/log/nginx/loxprox-trap.log module=acquisition.file type=file' \
        'time="2026-10-22T00:00:03+02:00" level=warning msg="file reader died : Failed to detect creation of /var/log/nginx/loxprox-unknown.log: inotify watcher has been closed" module=acquisition.file tail=/var/log/nginx/loxprox-unknown.log type=file' \
        > "$MOCK_ROOT/tg-crowdsec.log"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"
            systemctl() { echo 'Wed 2026-10-21 13:34:12 UTC'; }
            _cs_reader_deaths_since_start "$MOCK_ROOT/tg-crowdsec.log"; echo "rc=$?") 2>&1)
    [[ "$out" == $'2026-10-22T00:00:03+02:00 /var/log/nginx/loxprox-unknown.log\nrc=0' ]] \
        && pass "reader deaths: only the one after crowdsec's start, with its file" || fail "deaths: $out"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; systemctl() { echo 'Wed 2026-10-21 13:34:12 UTC'; }
            _cs_reader_deaths_since_start "$MOCK_ROOT/absent.log"; echo "rc=$?") 2>&1)
    [[ "$out" == "rc=2" ]] && pass "no crowdsec.log → 'cannot tell' (2), never 'fine'" || fail "absent log: $out"
}

test_setup_logrotate() {
    echo ""
    echo "━━━ setup_logrotate() ━━━"

    setup_logrotate

    if [[ -f "$LOGROTATE_CONF" ]]; then pass "logrotate config created"; else fail "logrotate config missing"; fi
    # LOW-005: appsec-detections.log in logrotate
    if grep -q "appsec-detections.log" "$LOGROTATE_CONF"; then pass "appsec log in logrotate"; else fail "appsec log missing from logrotate"; fi
    # 2026-10: access + trap + trap-hosts + unknown logs 90 days, error + AppSec
    # 14 days; every file named once (no loxone-*.log glob claiming access.log twice).
    # 2026-12: the TLS handshake log (loxprox-tls.log) joins the 14-day stanza.
    local stanzas
    stanzas=$(awk '
        /^[^ \t{}].*\.log/ { files = files " " $1; next }
        /\{/               { if (files == "") files = " " $1; next }
        /rotate [0-9]+/    { rot = $2 }
        /^\}/              { print rot ":" files; files = ""; rot = "" }' "$LOGROTATE_CONF")
    grep -qx '90: /var/log/nginx/loxone-access.log /var/log/nginx/loxprox-trap.log /var/log/nginx/loxprox-trap-hosts.log /var/log/nginx/loxprox-unknown.log' <<<"$stanzas" \
        && pass "access + trap + trap-hosts + unknown logs rotated daily, kept 90 days" || fail "90-day stanza wrong: $stanzas"
    grep -qx '14: /var/log/nginx/loxone-error.log /var/log/nginx/appsec-detections.log /var/log/nginx/loxprox-tls.log' <<<"$stanzas" \
        && pass "error + AppSec detection + TLS handshake logs kept 14 days" || fail "14-day stanza wrong: $stanzas"
    grep -q 'loxone-\*\.log' "$LOGROTATE_CONF" && fail "loxone-*.log glob still present (double claim)" || pass "no overlapping loxone-*.log glob"
    [[ "$(grep -c 'compress$' "$LOGROTATE_CONF")" -ge 2 ]] && pass "both stanzas compress" || fail "a stanza does not compress"
}

test_write_runtime_config() {
    echo ""
    echo "━━━ write_runtime_config() ━━━"

    write_runtime_config

    if [[ -f "$GATEWAY_CONFIG_FILE" ]]; then pass "runtime config created"; else fail "runtime config missing"; fi
    if grep -q "LOXONE_IP=" "$GATEWAY_CONFIG_FILE"; then pass "LOXONE_IP in config"; else fail "LOXONE_IP missing"; fi
    if grep -q "GATEWAY_IP=" "$GATEWAY_CONFIG_FILE"; then pass "GATEWAY_IP in config"; else fail "GATEWAY_IP missing"; fi
    if grep -q "LAN_SUBNET=" "$GATEWAY_CONFIG_FILE"; then pass "LAN_SUBNET in config"; else fail "LAN_SUBNET missing"; fi
    # v2.1 — panel inputs: test-gateway.sh gates on ENABLE_GUI/GUI_PORT, the
    # panel itself runs LOXPROX_DEPLOY_SH for its apply/renew jobs.
    if grep -q '^ENABLE_GUI=' "$GATEWAY_CONFIG_FILE"; then pass "ENABLE_GUI in config"; else fail "ENABLE_GUI missing"; fi
    if grep -q '^GUI_PORT="1081"' "$GATEWAY_CONFIG_FILE"; then pass "GUI_PORT in config"; else fail "GUI_PORT missing"; fi
    if grep -qE '^LOXPROX_DEPLOY_SH="/.*deploy\.sh"$' "$GATEWAY_CONFIG_FILE"; then
        pass "LOXPROX_DEPLOY_SH is an absolute deploy.sh path"
    else
        fail "LOXPROX_DEPLOY_SH missing or not absolute"
    fi
}

test_rollback_validation() {
    echo ""
    echo "━━━ rollback validation ━━━"

    # H6: rollback must restore each file to its ORIGINAL path (manifest-based),
    # validate the BACKED-UP config (not the live one), and restart everything it
    # stopped. We verify the path-preserving restore + service restart are present.
    if grep -q "manifest.txt" "$PROJECT_DIR/deploy.sh"; then
        pass "rollback path-preserving restore (manifest) present in deploy.sh"
    else
        fail "rollback path-preserving restore missing from deploy.sh"
    fi
    if grep -q "systemctl start crowdsec crowdsec-firewall-bouncer" "$PROJECT_DIR/deploy.sh"; then
        pass "rollback restarts all stopped services (H6.3)"
    else
        fail "rollback does not restart all stopped services"
    fi
    if grep -q "pre-rollback snapshot" "$PROJECT_DIR/deploy.sh"; then
        pass "pre-rollback snapshot code present"
    else
        fail "pre-rollback snapshot code missing"
    fi
    if grep -q "nft -c" "$PROJECT_DIR/deploy.sh"; then
        pass "nft -c validation present in rollback"
    else
        fail "nft -c validation missing from rollback"
    fi
}

test_crowdsec_install_no_curl_pipe() {
    echo ""
    echo "━━━ CrowdSec install (CRIT-001) ━━━"

    # Look for actual pipe-to-shell pattern, not just mentions in comments
    if grep -E 'curl .*\|.*bash' "$PROJECT_DIR/deploy.sh" >/dev/null 2>&1; then
        fail "deploy.sh still contains curl|bash"
    else
        pass "deploy.sh is free of curl|bash"
    fi
    if grep -q "gpgkey" "$PROJECT_DIR/deploy.sh"; then
        pass "GPG key pinning present in deploy.sh"
    else
        fail "GPG key pinning missing from deploy.sh"
    fi
    if grep -q "signed-by=" "$PROJECT_DIR/deploy.sh"; then
        pass "apt signed-by present in deploy.sh"
    else
        fail "apt signed-by missing from deploy.sh"
    fi
    if grep -q "/etc/apt/keyrings" "$PROJECT_DIR/deploy.sh"; then
        pass "GPG key in /etc/apt/keyrings (Debian 12 standard)"
    else
        fail "GPG key not in /etc/apt/keyrings"
    fi
    # cscli does not support @version tags in collections install — verify we didn't add them
    if grep -E 'cscli collections install.*@v' "$PROJECT_DIR/deploy.sh" >/dev/null 2>&1; then
        fail "cscli collections install uses unsupported @version syntax"
    else
        pass "cscli collections install uses plain names (no unsupported @version tags)"
    fi

    if grep -E 'curl .*\|.*bash' "$PROJECT_DIR/phase2-gateway/install-gateway.sh" >/dev/null 2>&1; then
        fail "install-gateway.sh still contains curl|bash"
    else
        pass "install-gateway.sh is free of curl|bash"
    fi
}

# ── v1.5.0 — config file separation + bootstrap ──────────────────────────────

test_load_config_sources_values() {
    echo ""
    echo "━━━ _loxprox_load_config() ━━━"

    local conf="$MOCK_ROOT/etc/loxprox/deploy.conf.unit-test"
    cat > "$conf" <<'EOF'
LOXONE_IP="192.168.42.99"
LOXONE_PORT="80"
GATEWAY_IP="192.168.42.10"
LAN_SUBNET="192.168.42.0/24"
SSH_ALLOWED_SUBNETS=("192.168.42.0/24" "10.99.0.0/24")
ENABLE_APPSEC="false"
EOF

    LOXPROX_DEPLOY_CONF="$conf" _loxprox_load_config && pass "load_config returns 0 when file exists" || fail "load_config returned non-zero"

    # Source it for assertions
    # shellcheck disable=SC1090
    source "$conf"
    [[ "$LOXONE_IP" == "192.168.42.99" ]]            && pass "LOXONE_IP sourced"           || fail "LOXONE_IP wrong: $LOXONE_IP"
    [[ "$GATEWAY_IP" == "192.168.42.10" ]]           && pass "GATEWAY_IP sourced"          || fail "GATEWAY_IP wrong: $GATEWAY_IP"
    [[ "${SSH_ALLOWED_SUBNETS[1]}" == "10.99.0.0/24" ]] && pass "SSH_ALLOWED_SUBNETS array sourced" || fail "SSH array wrong"
    [[ "$ENABLE_APPSEC" == "false" ]]                && pass "ENABLE_APPSEC sourced"       || fail "ENABLE_APPSEC wrong"

    # Reset for downstream tests
    LOXONE_IP="192.168.1.100"; LOXONE_PORT="80"
    GATEWAY_IP="192.168.1.50"; LAN_SUBNET="192.168.1.0/24"
    SSH_ALLOWED_SUBNETS=("192.168.1.0/24" "10.0.0.0/24")
    ENABLE_APPSEC="true"

    # Negative — file missing
    LOXPROX_DEPLOY_CONF="$MOCK_ROOT/etc/loxprox/does-not-exist.conf" _loxprox_load_config
    [[ $? -eq 1 ]] && pass "load_config returns 1 when file absent" || fail "load_config should return 1 when file missing"
}

test_detect_live_install() {
    echo ""
    echo "━━━ _loxprox_detect_live_install() ━━━"

    # Fresh mock — no install artifacts
    rm -f "$NGINX_SITE"
    _loxprox_detect_live_install && fail "detect should return 1 on empty mock root" || pass "detect returns 1 on fresh state"

    # With nginx site present
    mkdir -p "$(dirname "$NGINX_SITE")"
    touch "$NGINX_SITE"
    _loxprox_detect_live_install && pass "detect returns 0 when nginx site exists" || fail "detect should return 0 when NGINX_SITE exists"
    rm -f "$NGINX_SITE"
}

test_extract_config_from_live_state() {
    echo ""
    echo "━━━ _loxprox_extract_config_from_live_state() ━━━"

    # Fixture: representative live state.
    mkdir -p "$(dirname "$NGINX_SITE")" "$(dirname "$NFTABLES_CONF")" \
             "$MOCK_ROOT/etc/crowdsec/acquis.d" "$MOCK_ROOT/etc/crowdsec/parsers/s02-enrich"

    # Note the aligned-column whitespace in `auth_request      /crowdsec-appsec;`
    # — that's how real hand-edited nginx configs look. v1.5.0 shipped a
    # literal-single-space match here and the maintainer's own upgrade
    # from v1.4.0 misread the site as ENABLE_APPSEC=false. v1.5.1 makes the
    # extractor whitespace-tolerant; this fixture pins the behaviour.
    cat > "$NGINX_SITE" <<'NGINX_FIXTURE'
geo $loxprox_lan {
    default                  0;
    127.0.0.0/8              1;
    192.168.42.0/24          1;
    198.51.100.22            1;
}
upstream loxone_backend {
    server 192.168.42.20:80;
    keepalive 32;
}
server {
    listen 1080;
    location /crowdsec-appsec { internal; }
    location / {
        auth_request      /crowdsec-appsec;
        proxy_pass http://loxone_backend;
    }
}
NGINX_FIXTURE

    cat > "$NFTABLES_CONF" <<'NFT_FIXTURE'
table inet filter {
    chain input {
        tcp dport 22 ip saddr { 192.168.42.0/24, 10.99.0.0/24 } accept
        tcp dport 1080 accept
    }
}
NFT_FIXTURE

    cat > "$MOCK_ROOT/etc/crowdsec/acquis.d/appsec.yaml" <<'APPSEC_FIXTURE'
appsec_config: crowdsecurity/appsec-default
mode: enforce
APPSEC_FIXTURE

    cat > "$MOCK_ROOT/etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml" <<'WL_FIXTURE'
name: whitelist-loxone
whitelist:
  ip:
    - "192.168.42.99"
  cidr:
    - "192.168.42.0/24"
    - "10.99.0.0/24"
WL_FIXTURE

    # Override the hardcoded paths the extractor reads.
    local out
    out=$(mktemp -t loxprox-extract.XXXXXX)
    _loxprox_extract_config_from_live_state "$out" >/dev/null 2>&1
    local rc=$?

    [[ $rc -eq 0 ]] && pass "extract returns 0 on complete fixture" || fail "extract returned $rc (expected 0)"
    grep -q 'LOXONE_IP="192.168.42.20"' "$out"      && pass "extracted LOXONE_IP"      || fail "LOXONE_IP not extracted"
    grep -q 'LOXONE_PORT="80"' "$out"                && pass "extracted LOXONE_PORT"    || fail "LOXONE_PORT not extracted"
    grep -q '"192.168.42.0/24"' "$out"              && pass "extracted SSH subnet 1"   || fail "SSH subnet 1 missing"
    grep -q '"10.99.0.0/24"' "$out"                  && pass "extracted SSH subnet 2"   || fail "SSH subnet 2 missing"
    grep -q 'ENABLE_APPSEC="true"' "$out"            && pass "detected ENABLE_APPSEC"   || fail "ENABLE_APPSEC not detected"
    grep -q 'APPSEC_MODE="enforce"' "$out"           && pass "extracted APPSEC_MODE"    || fail "APPSEC_MODE not extracted"
    # 2026-10-21: nginx trust is never read back from the live geo (an older
    # site lists the whitelist there, 198.51.100.22 in the fixture).
    grep -qx 'TRUSTED_SOURCES=( )' "$out" && pass "no deploy.conf: TRUSTED_SOURCES=( ) — the live geo is not read back" \
                                          || fail "TRUSTED_SOURCES without deploy.conf: $(grep '^TRUSTED_SOURCES=' "$out")"
    grep -qx 'TRUSTED_SOURCES_ALLOW_WIDE="false"' "$out" && pass "TRUSTED_SOURCES_ALLOW_WIDE defaults to false" || fail "TRUSTED_SOURCES_ALLOW_WIDE not emitted"
    rm -f "$out"
    # …but an existing deploy.conf's TRUSTED_SOURCES is carried over, address-shaped entries only.
    local conf back
    conf=$(mktemp -t loxprox-extract-conf.XXXXXX)
    printf '%s\n' 'TRUSTED_SOURCES=("203.0.113.10" "192.168.2.0/24" "bad;entry")' 'TRUSTED_SOURCES_ALLOW_WIDE="true"' \
        'GUI_HOSTS="panel.home.example bad;entry 2001:db8::5"' > "$conf"
    out=$(mktemp -t loxprox-extract.XXXXXX)
    LOXPROX_DEPLOY_CONF="$conf" _loxprox_extract_config_from_live_state "$out" >/dev/null 2>&1
    grep -qx 'TRUSTED_SOURCES=( "203.0.113.10" "192.168.2.0/24" )' "$out" && pass "deploy.conf's TRUSTED_SOURCES carried over (malformed entry dropped)" \
                                                                          || fail "carried TRUSTED_SOURCES: $(grep '^TRUSTED_SOURCES=' "$out")"
    grep -qx 'TRUSTED_SOURCES_ALLOW_WIDE="true"' "$out" && pass "TRUSTED_SOURCES_ALLOW_WIDE carried over" || fail "TRUSTED_SOURCES_ALLOW_WIDE not carried"
    grep -qx 'GUI_HOSTS="panel.home.example 2001:db8::5"' "$out" && pass "GUI_HOSTS carried over (malformed entry dropped)" \
                                                               || fail "carried GUI_HOSTS: $(grep '^GUI_HOSTS=' "$out")"
    # shellcheck disable=SC1090
    back=$(set +u; source "$out" >/dev/null 2>&1; printf '%s|' "${TRUSTED_SOURCES[@]}")
    [[ "$back" == "203.0.113.10|192.168.2.0/24|" ]] && pass "the candidate sources back to the same array" || fail "candidate TRUSTED_SOURCES sources as '$back'"
    rm -f "$out" "$conf"

    # Negative — empty fixture
    rm -f "$NGINX_SITE" "$NFTABLES_CONF"
    out=$(mktemp -t loxprox-extract.XXXXXX)
    _loxprox_extract_config_from_live_state "$out" >/dev/null 2>&1
    [[ $? -eq 1 ]] && pass "extract returns 1 on empty fixture" || fail "extract should return 1 when nothing readable"
    rm -f "$out"
}

test_configure_nginx_preserves_existing_site() {
    echo ""
    echo "━━━ configure_nginx() — versioned regeneration (v2.3/H2) ━━━"

    mkdir -p "$(dirname "$NGINX_SITE")"
    local sentinel='# OPERATOR-EDITED-SENTINEL-DO-NOT-REMOVE'
    local backup_path="$BACKUP_DIR/files$NGINX_SITE"
    rm -f "$NGINX_SITE" "$backup_path"

    # ── (a) unstamped site (pre-v2.3, or hand-written) → regenerated ─────────
    # The site is no longer write-once: a file with no template-version stamp
    # is treated as stale and rewritten from the current template, with the
    # pre-regen content backed up first.
    cat > "$NGINX_SITE" <<EOF
$sentinel
server {
    listen 1080;
    location /ws/ {
        # custom WebSocket block — hand-edited, pre-v2.3
        proxy_pass http://loxone_backend;
    }
}
EOF

    configure_nginx >/dev/null 2>&1

    grep -q "$sentinel" "$NGINX_SITE" && fail "unstamped (pre-v2.3) site was NOT regenerated" \
                                       || pass "unstamped (pre-v2.3) site is regenerated"
    [[ -f "$backup_path" ]] && grep -q "$sentinel" "$backup_path" \
        && pass "pre-regen file backed up under BACKUP_DIR/files<path>, sentinel intact there" \
        || fail "backup of the pre-regen site missing, or does not carry the sentinel"
    grep -q "${_LOXPROX_SITE_VERSION_MARKER} ${_LOXPROX_SITE_TEMPLATE_VERSION}" "$NGINX_SITE" \
        && pass "regenerated site carries the current template version marker" \
        || fail "regenerated site missing the template version marker"
    # v1.5.0 final shape: NO conf.d split — map + log_format stay inline in
    # the site config (nginx -t rejects the split because `auth_request_set`
    # registers $appsec_status (v1.5: $appsec_action) at parse time, and it must be
    # registered before any `if=$var` access_log reference). The conf.d file
    # must be cleaned up if it lingered from an earlier dev iteration.
    [[ ! -f "$NGINX_APPSEC_AUDIT_CONF" ]] && pass "conf.d/loxprox-appsec.conf is NOT written" \
                                          || fail "conf.d/loxprox-appsec.conf should not exist"
    grep -q 'log_format appsec_evt' "$NGINX_SITE"     && pass "log_format appsec_evt in regenerated site"    || fail "log_format missing from regenerated site"
    grep -q 'map \$appsec_status \$appsec_blocked' "$NGINX_SITE" && pass "map \$appsec_status in regenerated site" || fail "map missing from regenerated site"
    # 2026-10 (v5): the verdict is the AppSec subrequest's status — CrowdSec
    # never sends the X-Crowdsec-Action header the v1.5 map waited for.
    grep -qE 'auth_request_set +\$appsec_status \$upstream_status;' "$NGINX_SITE" \
        && pass "AppSec verdict taken from the subrequest status" || fail "auth_request_set does not capture \$upstream_status"
    grep -q 'x_crowdsec_action' "$NGINX_SITE" && fail "site still waits for the X-Crowdsec-Action header" || pass "no dependency on an X-Crowdsec-Action header"
    grep -qE '"403" +1;' "$NGINX_SITE" && pass "HTTP 403 from AppSec counts as blocked" || fail "403 not mapped to blocked"
    grep -q '\$request_method \$loxone_log_uri \$server_protocol" '"'"'' "$NGINX_SITE" && ! grep -q 'appsec_evt .*"\$request"' "$NGINX_SITE" \
        && pass "detection log uses the F3-scrubbed path (no raw request line)" || fail "detection log format logs the raw request"
    grep -q 'if=\$appsec_blocked' "$NGINX_SITE"       && pass "conditional access_log in regenerated site" || fail "conditional access_log missing"
    # F3 — access log scrubbed of query string (combined-shaped for CrowdSec)
    grep -q 'log_format loxone_scrubbed' "$NGINX_SITE" && pass "F3: scrubbed log_format defined"          || fail "F3: scrubbed log_format missing"
    grep -qE 'access_log /var/log/nginx/loxone-access\.log +loxone_scrubbed;' "$NGINX_SITE" && pass "F3: main access_log uses scrubbed format" || fail "F3: main access_log not scrubbed (query string still logged)"
    grep -q '\$request_method \$loxone_log_uri \$server_protocol' "$NGINX_SITE" && pass "F3: request line uses redacted \$loxone_log_uri (not raw \$request)" || fail "F3: scrubbed format does not use \$loxone_log_uri"
    grep -q 'map \$uri \$loxone_log_uri' "$NGINX_SITE" && pass "F3: path-redaction map present"        || fail "F3: redaction map missing"
    grep -qE 'fenc\|enc\|gettoken\|getjwt\|keyexchange\|getkey2' "$NGINX_SITE" && pass "F3: redaction covers fenc/enc/gettoken/keyexchange path forms" || fail "F3: redaction map does not cover the sensitive Loxone endpoints"
    # F7 — WebSocket transparency (additive; non-WS behaviour unchanged)
    grep -q 'map \$http_upgrade \$connection_upgrade' "$NGINX_SITE" && pass "F7: WebSocket upgrade map present"        || fail "F7: WebSocket map missing"
    grep -qE 'proxy_set_header Upgrade +\$http_upgrade' "$NGINX_SITE" && pass "F7: Upgrade header forwarded"          || fail "F7: Upgrade header missing"
    grep -qE 'proxy_set_header Connection +\$connection_upgrade' "$NGINX_SITE" && pass "F7: Connection is WS-aware"   || fail "F7: Connection header not WS-aware"

    # ── (b) LOXPROX_KEEP_NGINX_SITE=1 → hand-maintained site is frozen ───────
    cat > "$NGINX_SITE" <<EOF
$sentinel
server {
    listen 1080;
}
EOF
    LOXPROX_KEEP_NGINX_SITE=1 configure_nginx >/dev/null 2>&1
    grep -q "$sentinel" "$NGINX_SITE" && pass "LOXPROX_KEEP_NGINX_SITE=1 freezes the site (sentinel survives)" \
                                       || fail "LOXPROX_KEEP_NGINX_SITE=1 did not freeze the site"

    # ── (c) unchanged re-run does not rewrite; a changed deploy.conf value does ─
    rm -f "$NGINX_SITE" "$backup_path"
    configure_nginx >/dev/null 2>&1   # fresh, current-version, current-fingerprint site
    local before_hash after_hash
    before_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    configure_nginx >/dev/null 2>&1
    after_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$before_hash" == "$after_hash" ]] && pass "unchanged re-run does not rewrite the site (version+fingerprint match)" \
                                            || fail "unchanged re-run rewrote the site"

    local saved_rate="$RATE_LIMIT_REQ_PER_SEC"
    RATE_LIMIT_REQ_PER_SEC="42"
    configure_nginx >/dev/null 2>&1
    after_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$before_hash" != "$after_hash" ]] && pass "changed RATE_LIMIT_REQ_PER_SEC regenerates the site (fingerprint mismatch)" \
                                            || fail "changed RATE_LIMIT_REQ_PER_SEC did not regenerate the site"
    grep -q 'rate=42r/s' "$NGINX_SITE" && pass "regenerated site carries the new rate limit" || fail "new rate limit not applied"
    RATE_LIMIT_REQ_PER_SEC="$saved_rate"

    rm -f "$NGINX_SITE" "$backup_path"
}

# ── v1.5.0 — optional TLS via acme.sh ────────────────────────────────────────

test_tls_validate_config() {
    echo ""
    echo "━━━ _loxprox_tls_validate_config() ━━━"

    local saved_domain="$TLS_DOMAIN"

    TLS_DOMAIN="" _loxprox_tls_validate_config 2>/dev/null
    [[ $? -eq 1 ]] && pass "refuses empty TLS_DOMAIN" || fail "should refuse empty TLS_DOMAIN"

    TLS_DOMAIN="bare-hostname" _loxprox_tls_validate_config 2>/dev/null
    [[ $? -eq 1 ]] && pass "refuses non-FQDN (no dots)" || fail "should refuse non-FQDN"

    TLS_DOMAIN="loxprox.example.com" _loxprox_tls_validate_config 2>/dev/null
    [[ $? -eq 0 ]] && pass "accepts valid FQDN" || fail "should accept FQDN"

    TLS_DOMAIN="$saved_domain"
}

test_tls_site_mutation_round_trip() {
    echo ""
    echo "━━━ TLS site mutation — enable/disable/idempotency ━━━"

    mkdir -p "$(dirname "$NGINX_SITE")"
    # Fresh "v1.5.0-shaped" site config — what configure_nginx writes.
    cat > "$NGINX_SITE" <<'EOF'
upstream loxone_backend {
    server 192.168.42.20:80;
}
server {
    listen 1080;
    server_name _;
    location / {
        proxy_pass http://loxone_backend;
    }
}
EOF

    # State 0: not in TLS mode
    _loxprox_site_in_tls_mode && fail "fresh site should NOT report in_tls_mode" || pass "fresh site is plain HTTP"

    # Enable → markers + ssl listen
    _loxprox_site_enable_tls >/dev/null 2>&1
    [[ $? -eq 0 ]] && pass "enable returns 0 on canonical site" || fail "enable failed on canonical site"
    grep -q '^[[:space:]]*listen 1080 ssl;' "$NGINX_SITE" && pass "listen line swapped to 'listen 1080 ssl;'" || fail "listen line not swapped"
    grep -q '# LOXPROX-TLS-BEGIN' "$NGINX_SITE" && pass "TLS-BEGIN marker present" || fail "TLS-BEGIN marker missing"
    grep -q '# LOXPROX-TLS-END' "$NGINX_SITE" && pass "TLS-END marker present" || fail "TLS-END marker missing"
    grep -qF "ssl_certificate     ${LOXPROX_TLS_DIR}/fullchain.pem;" "$NGINX_SITE" && pass "ssl_certificate path present" || fail "ssl_certificate missing"
    grep -q 'Strict-Transport-Security' "$NGINX_SITE" && pass "HSTS header present" || fail "HSTS header missing"
    # F6 — TLS forward-secrecy hardening
    grep -q 'ssl_session_tickets off;' "$NGINX_SITE" && pass "F6: ssl_session_tickets off present" || fail "F6: ssl_session_tickets off missing (PFS regression)"
    grep -qE 'ssl_ciphers .*ECDHE' "$NGINX_SITE" && pass "F6: PFS ssl_ciphers (ECDHE-only) present" || fail "F6: PFS ssl_ciphers missing (non-PFS suite negotiable)"
    _loxprox_site_in_tls_mode && pass "in_tls_mode true after enable" || fail "in_tls_mode should be true"

    # Re-enable should be a no-op
    local before_hash after_hash
    before_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    _loxprox_site_enable_tls >/dev/null 2>&1
    after_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$before_hash" == "$after_hash" ]] && pass "re-enable is idempotent (no mutation)" || fail "re-enable mutated the file"

    # Disable → marker block stripped, listen reverted
    _loxprox_site_disable_tls >/dev/null 2>&1
    grep -q '^[[:space:]]*listen 1080;' "$NGINX_SITE" && pass "listen line reverted to plain" || fail "listen revert failed"
    grep -q '# LOXPROX-TLS-' "$NGINX_SITE" && fail "TLS markers should be gone after disable" || pass "marker block stripped"
    _loxprox_site_in_tls_mode && fail "in_tls_mode should be false after disable" || pass "in_tls_mode false after disable"

    # Re-disable is a no-op (site already plain)
    before_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    _loxprox_site_disable_tls >/dev/null 2>&1
    after_hash=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$before_hash" == "$after_hash" ]] && pass "re-disable is idempotent (no mutation)" || fail "re-disable mutated the file"

    # Enable again — should produce identical content to the first enable
    _loxprox_site_enable_tls >/dev/null 2>&1
    grep -q '^[[:space:]]*listen 1080 ssl;' "$NGINX_SITE" && pass "second enable swaps listen again" || fail "second enable failed"

    rm -f "$NGINX_SITE"
}

test_tls_enable_refuses_noncanonical_listen() {
    echo ""
    echo "━━━ TLS site mutation refuses non-canonical 'listen' ━━━"

    mkdir -p "$(dirname "$NGINX_SITE")"
    # Operator hand-edited the listen line into IPv6-explicit form.
    cat > "$NGINX_SITE" <<'EOF'
server {
    listen [::]:1080;
    server_name _;
}
EOF
    _loxprox_site_enable_tls >/dev/null 2>&1
    [[ $? -eq 1 ]] && pass "refuses non-canonical listen line" || fail "should refuse non-canonical listen"
    grep -q 'TLS-BEGIN' "$NGINX_SITE" && fail "must NOT mutate when refusing" || pass "site untouched when refused"

    rm -f "$NGINX_SITE"
}

test_tls_acme_listener_written() {
    echo ""
    echo "━━━ _loxprox_write_acme_listener() ━━━"

    local saved_webroot="$ACME_WEBROOT"
    # Re-target the webroot into MOCK_ROOT so non-root tests can create dirs.
    ACME_WEBROOT="$MOCK_ROOT/var/www/acme"
    rm -f "$NGINX_ACME_CONF"
    GATEWAY_IP="192.168.42.252" EXTRA_SERVER_NAMES="alt.example.com" _loxprox_write_acme_listener
    [[ -f "$NGINX_ACME_CONF" ]] && pass "ACME conf.d file written" || fail "ACME conf.d not written"
    grep -q '^    listen      80;$' "$NGINX_ACME_CONF" && pass ":80 listener present" || fail ":80 listen missing"
    # 2026-10: the trap in the site is the :80 default; this file must not be.
    # listen directives only: the file's header comment names the trap's default_server.
    grep -qE '^[[:space:]]*listen[^;]*default_server' "$NGINX_ACME_CONF" && fail "ACME listener still claims default_server" \
                                                || pass "ACME listener is not the :80 default server"
    grep -qF "server_name ${TLS_DOMAIN} alt.example.com;" "$NGINX_ACME_CONF" && pass "ACME listener answers the gateway names only" \
                                                                           || fail "ACME listener server_name wrong: $(grep server_name "$NGINX_ACME_CONF")"
    grep -q '/.well-known/acme-challenge/' "$NGINX_ACME_CONF" && pass "challenge location present" || fail "challenge location missing"
    grep -q 'return 301 https://\$host:1080' "$NGINX_ACME_CONF" && pass "301-to-HTTPS catch-all present" || fail "301 catch-all missing"
    rm -f "$NGINX_ACME_CONF"
    rm -rf "$ACME_WEBROOT"
    ACME_WEBROOT="$saved_webroot"
}

# ── v2.0 — tunnel module ─────────────────────────────────────────────────────

# The config globals set below are consumed by the deploy.sh functions under
# test (sourced above), not read within this file — silence SC2034.
# shellcheck disable=SC2034
test_tunnel_validate_config() {
    echo ""
    echo "━━━ _loxprox_tunnel_validate_config() ━━━"

    # Baseline: everything valid.
    ENABLE_TLS="false"
    TUNNEL_SERVER_ADDR="203.0.113.10"
    TUNNEL_SERVER_PORT="7000"
    TUNNEL_PROTOCOL="quic"
    TUNNEL_TOKEN="deadbeefdeadbeefdeadbeefdeadbeef"
    TUNNEL_PROXY_NAME="loxone"
    TUNNEL_REMOTE_PORT="8443"
    if _loxprox_tunnel_validate_config 2>/dev/null; then pass "valid config accepted"; else fail "valid config rejected"; fi

    TUNNEL_SERVER_ADDR=""
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "empty server addr rejected"; else fail "empty server addr accepted"; fi
    TUNNEL_SERVER_ADDR="203.0.113.10"

    TUNNEL_TOKEN=""
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "empty token rejected"; else fail "empty token accepted"; fi
    TUNNEL_TOKEN="deadbeefdeadbeefdeadbeefdeadbeef"

    TUNNEL_SERVER_PORT="99999"
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "port >65535 rejected"; else fail "port >65535 accepted"; fi
    TUNNEL_SERVER_PORT="abc"
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "non-numeric port rejected"; else fail "non-numeric port accepted"; fi
    TUNNEL_SERVER_PORT="7000"

    TUNNEL_PROTOCOL="carrier-pigeon"
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "unknown protocol rejected"; else fail "unknown protocol accepted"; fi
    TUNNEL_PROTOCOL="tcp"
    if _loxprox_tunnel_validate_config 2>/dev/null; then pass "tcp protocol accepted"; else fail "tcp protocol rejected"; fi
    TUNNEL_PROTOCOL="quic"

    TUNNEL_PROXY_NAME="bad name;rm -rf"
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "shell-metachar proxy name rejected"; else fail "shell-metachar proxy name accepted"; fi
    TUNNEL_PROXY_NAME="loxone"

    # v2.0 hard limitation: gateway TLS + tunnel are mutually exclusive.
    ENABLE_TLS="true"
    if ! _loxprox_tunnel_validate_config 2>/dev/null; then pass "ENABLE_TLS+ENABLE_TUNNEL combination refused"; else fail "ENABLE_TLS+ENABLE_TUNNEL combination accepted"; fi
    ENABLE_TLS="false"
}

# shellcheck disable=SC2034  # globals consumed by sourced deploy.sh helpers
test_tunnel_frpc_config_generation() {
    echo ""
    echo "━━━ _loxprox_write_frpc_config() ━━━"

    FRP_DIR="$MOCK_ROOT/etc/frp"
    FRPC_CONF="$FRP_DIR/frpc.toml"
    TUNNEL_SERVER_ADDR="203.0.113.10"
    TUNNEL_SERVER_PORT="7000"
    TUNNEL_PROTOCOL="quic"
    TUNNEL_TOKEN="deadbeefdeadbeefdeadbeefdeadbeef"
    TUNNEL_PROXY_NAME="loxone"
    TUNNEL_REMOTE_PORT="8443"

    _loxprox_write_frpc_config

    if [[ -f "$FRPC_CONF" ]]; then pass "frpc.toml written"; else fail "frpc.toml missing"; fi
    grep -q 'serverAddr = "203.0.113.10"' "$FRPC_CONF" && pass "serverAddr rendered" || fail "serverAddr missing"
    grep -q 'serverPort = 7000' "$FRPC_CONF" && pass "serverPort rendered" || fail "serverPort missing"
    grep -q 'auth.token = "deadbeefdeadbeefdeadbeefdeadbeef"' "$FRPC_CONF" && pass "token rendered" || fail "token missing"
    grep -q 'transport.protocol = "quic"' "$FRPC_CONF" && pass "quic transport rendered" || fail "transport missing"
    grep -q 'transport.tls.enable = true' "$FRPC_CONF" && pass "transport TLS enabled" || fail "transport TLS missing"
    grep -q 'localIP = "127.0.0.1"' "$FRPC_CONF" && pass "localIP loopback" || fail "localIP wrong"
    grep -q 'localPort = 1080' "$FRPC_CONF" && pass "localPort 1080" || fail "localPort wrong"
    grep -q 'remotePort = 8443' "$FRPC_CONF" && pass "remotePort rendered" || fail "remotePort missing"

    # Token file must be group-readable at most (0640).
    local mode
    mode=$(stat -c '%a' "$FRPC_CONF" 2>/dev/null || stat -f '%OLp' "$FRPC_CONF" 2>/dev/null)
    [[ "$mode" == "640" ]] && pass "frpc.toml mode 0640" || fail "frpc.toml mode is $mode (expected 640)"
}

test_tunnel_frpc_unit_hardening() {
    echo ""
    echo "━━━ _loxprox_write_frpc_unit() ━━━"

    FRPC_UNIT="$MOCK_ROOT/etc/systemd/system/frpc.service"
    mkdir -p "$(dirname "$FRPC_UNIT")"
    _loxprox_write_frpc_unit

    if [[ -f "$FRPC_UNIT" ]]; then pass "frpc.service written"; else fail "frpc.service missing"; fi
    grep -q '^User=frpc' "$FRPC_UNIT" && pass "runs as unprivileged user" || fail "User=frpc missing"
    grep -q '^ProtectSystem=strict' "$FRPC_UNIT" && pass "ProtectSystem=strict" || fail "ProtectSystem missing"
    grep -q '^CapabilityBoundingSet=$' "$FRPC_UNIT" && pass "empty capability set" || fail "CapabilityBoundingSet not empty"
    grep -q '^SystemCallFilter=@system-service' "$FRPC_UNIT" && pass "syscall filter present" || fail "syscall filter missing"
    grep -q '^MemoryMax=256M' "$FRPC_UNIT" && pass "memory cap present" || fail "memory cap missing"
    grep -q '^Restart=always' "$FRPC_UNIT" && pass "Restart=always" || fail "Restart=always missing"
    grep -q '^StartLimitIntervalSec=0' "$FRPC_UNIT" && pass "no start-limit lockout (keeps retrying)" || fail "StartLimitIntervalSec=0 missing"
    grep -q '^NoNewPrivileges=true' "$FRPC_UNIT" && pass "NoNewPrivileges" || fail "NoNewPrivileges missing"
}

test_tunnel_realip_conf() {
    echo ""
    echo "━━━ _loxprox_write_tunnel_realip_conf() ━━━"

    NGINX_TUNNEL_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-tunnel-realip.conf"
    _loxprox_write_tunnel_realip_conf

    if [[ -f "$NGINX_TUNNEL_CONF" ]]; then pass "realip conf written"; else fail "realip conf missing"; fi
    grep -q 'set_real_ip_from 127.0.0.1;' "$NGINX_TUNNEL_CONF" && pass "trusts loopback only" || fail "set_real_ip_from wrong"
    grep -q 'real_ip_header X-Forwarded-For;' "$NGINX_TUNNEL_CONF" && pass "XFF header source" || fail "real_ip_header wrong"
    grep -q 'real_ip_recursive off;' "$NGINX_TUNNEL_CONF" && pass "recursive off (spoof-proof)" || fail "real_ip_recursive wrong"
    # Must NOT trust any non-loopback source.
    if grep -vq '127\.0\.0\.1' < <(grep 'set_real_ip_from' "$NGINX_TUNNEL_CONF"); then
        fail "unexpected extra trusted proxy"
    else
        pass "no extra trusted proxies"
    fi
}

test_nginx_ws_location() {
    echo ""
    echo "━━━ configure_nginx() — /ws/ WebSocket location (v2.0) ━━━"

    # Force a FRESH generation — the preserve-operator-edits guard would
    # otherwise keep the site file from the earlier test.
    rm -f "$NGINX_SITE"
    configure_nginx

    grep -q 'location /ws/ {' "$NGINX_SITE" && pass "/ws/ location present" || fail "/ws/ location missing"
    grep -q 'proxy_read_timeout  86400s;' "$NGINX_SITE" && pass "24h read timeout on /ws/" || fail "24h read timeout missing"
    grep -q 'proxy_send_timeout  86400s;' "$NGINX_SITE" && pass "24h send timeout on /ws/" || fail "24h send timeout missing"
    grep -q 'proxy_buffering     off;' "$NGINX_SITE" && pass "buffering off on /ws/" || fail "buffering off missing"
    # AppSec must still guard the WS handshake (two auth_request lines: / and /ws/).
    local auth_count
    auth_count=$(grep -c 'auth_request      /crowdsec-appsec;' "$NGINX_SITE")
    [[ "$auth_count" -eq 2 ]] && pass "AppSec guards both / and /ws/" || fail "expected 2 auth_request lines, got $auth_count"
}

# shellcheck disable=SC2034  # globals consumed by sourced deploy.sh helpers
test_acme_fallback_ca() {
    echo ""
    echo "━━━ _loxprox_acme_issue() — fallback CA (v2.0) ━━━"

    # Mock acme.sh: fails for letsencrypt, succeeds for zerossl.
    local saved_home="$ACME_HOME"
    ACME_HOME="$MOCK_ROOT/acme-home"
    mkdir -p "$ACME_HOME"
    cat > "$ACME_HOME/acme.sh" <<'MOCK'
#!/bin/bash
server=""
prev=""
for a in "$@"; do
    [[ "$prev" == "--server" ]] && server="$a"
    prev="$a"
done
[[ "$server" == "zerossl" ]] && exit 0
exit 1
MOCK
    chmod +x "$ACME_HOME/acme.sh"

    TLS_DOMAIN="loxprox.example.com"
    TLS_ACME_SERVER="letsencrypt"
    TLS_ACME_FALLBACK_SERVER="zerossl"
    ACME_WEBROOT="$MOCK_ROOT/var/www/acme"
    mkdir -p "$ACME_WEBROOT"

    if _loxprox_acme_issue >/dev/null 2>&1; then
        pass "primary CA failure falls back to zerossl"
    else
        fail "fallback CA not used on primary failure"
    fi

    TLS_ACME_FALLBACK_SERVER=""
    if ! _loxprox_acme_issue >/dev/null 2>&1; then
        pass "no fallback configured → failure propagates"
    else
        fail "issue succeeded despite failing primary and no fallback"
    fi

    # Primary success path (mock returns 0 for zerossl as primary).
    TLS_ACME_FALLBACK_SERVER="zerossl"
    TLS_ACME_SERVER="zerossl"
    if _loxprox_acme_issue >/dev/null 2>&1; then
        pass "primary success path intact"
    else
        fail "primary success path broken"
    fi
    TLS_ACME_SERVER="letsencrypt"
    ACME_HOME="$saved_home"
}

# ── v2.1 — LoxProx Panel (GUI) ───────────────────────────────────────────────

test_gui_setup() {
    echo ""
    echo "━━━ setup_gui() ━━━"

    rm -f "$GUI_UNIT" "$GUI_APP"

    # Simulate an upgrade from a v2.2 install that still has the vendored
    # three.js/anime.js bundles next to the panel.
    local gui_static
    gui_static="$(dirname "$GUI_APP")/static"
    mkdir -p "$gui_static/vendor"
    echo "stale" > "$gui_static/vendor/three.core.min.js"
    echo "stale" > "$gui_static/vendor/anime.esm.min.js"

    ENABLE_GUI="true" setup_gui >/dev/null 2>&1
    if [[ -f "$GUI_UNIT" ]]; then pass "unit written"; else fail "unit missing"; fi
    if [[ -f "$GUI_APP" ]]; then pass "panel script installed"; else fail "panel script not installed"; fi
    if [[ ! -e "$gui_static/vendor" ]]; then pass "upgrade removes stale static/vendor/ bundles"; else fail "stale static/vendor/ survived the upgrade"; fi
    if [[ -f "$gui_static/panel.html" && -f "$gui_static/panel.js" && -f "$gui_static/i18n.js" && -f "$gui_static/charts.js" ]]; then
        pass "panel assets installed next to the script"
    else
        fail "panel assets missing after install"
    fi
    grep -q '^Description=LoxProx Panel (LAN-only GUI)$' "$GUI_UNIT" && pass "Description present" || fail "Description wrong"
    grep -qE "^ExecStart=/usr/bin/python3 .*/loxprox-gui\.py$" "$GUI_UNIT" && pass "ExecStart runs python3 + panel" || fail "ExecStart wrong"
    grep -q '^Restart=always$' "$GUI_UNIT" && pass "Restart=always" || fail "Restart=always missing"
    grep -q '^RestartSec=5$' "$GUI_UNIT" && pass "RestartSec=5" || fail "RestartSec missing"
    grep -q '^PrivateTmp=true$' "$GUI_UNIT" && pass "PrivateTmp=true" || fail "PrivateTmp missing"
    grep -q '^StandardOutput=append:/var/log/loxprox-gui.log$' "$GUI_UNIT" && pass "log to loxprox-gui.log" || fail "StandardOutput wrong"
    grep -q '^WantedBy=multi-user.target$' "$GUI_UNIT" && pass "install target present" || fail "WantedBy missing"
    # Root + no ProtectSystem is deliberate — the unit must say why.
    grep -q 'ProtectSystem' "$GUI_UNIT" && pass "unit documents the missing sandbox" || fail "no rationale for absent ProtectSystem"

    # Idempotency: a second run must produce a byte-identical unit.
    local before_hash after_hash
    before_hash=$(sha256sum "$GUI_UNIT" | awk '{print $1}')
    ENABLE_GUI="true" setup_gui >/dev/null 2>&1
    after_hash=$(sha256sum "$GUI_UNIT" | awk '{print $1}')
    [[ "$before_hash" == "$after_hash" ]] && pass "re-run is idempotent (unit unchanged)" || fail "re-run mutated the unit"

    # Disable → unit and installed script removed.
    ENABLE_GUI="false" setup_gui >/dev/null 2>&1
    [[ ! -f "$GUI_UNIT" ]] && pass "ENABLE_GUI=false removes the unit" || fail "unit survived disable"
    [[ ! -f "$GUI_APP" ]] && pass "ENABLE_GUI=false removes the panel script" || fail "panel script survived disable"
    [[ ! -d "$gui_static" ]] && pass "ENABLE_GUI=false removes the panel assets" || fail "panel assets survived disable"

    # Disabling twice must stay quiet and succeed.
    ENABLE_GUI="false" setup_gui >/dev/null 2>&1
    [[ $? -eq 0 ]] && pass "second disable is a no-op" || fail "second disable returned non-zero"

    # Typo → hard error, never a silent skip.
    ENABLE_GUI="ture" setup_gui >/dev/null 2>&1
    [[ $? -eq 1 ]] && pass "invalid ENABLE_GUI value rejected" || fail "invalid ENABLE_GUI accepted"
    [[ ! -f "$GUI_UNIT" ]] && pass "invalid value writes nothing" || fail "invalid value still wrote the unit"
}

test_gui_firewall_rule() {
    echo ""
    echo "━━━ setup_firewall() — LoxProx Panel rule (v2.1) ━━━"

    local saved_ssh=("${SSH_ALLOWED_SUBNETS[@]}")

    ENABLE_GUI="true"
    setup_firewall >/dev/null 2>&1

    grep -q "tcp dport 1081 ip saddr" "$NFTABLES_CONF" && pass "panel rule emitted" || fail "panel rule missing"
    grep -q "LoxProx Panel — LAN only (v2.1)" "$NFTABLES_CONF" && pass "rule is commented" || fail "rule comment missing"

    local gui_line
    gui_line=$(grep 'tcp dport 1081' "$NFTABLES_CONF")
    grep -q '192.168.1.0/24' <<<"$gui_line" && pass "LAN_SUBNET in the source set" || fail "LAN_SUBNET missing from source set"
    grep -q '10.0.0.0/24' <<<"$gui_line" && pass "SSH subnet in the source set" || fail "SSH subnet missing from source set"

    # Dedup: LAN_SUBNET is also an SSH_ALLOWED_SUBNETS entry here. nft refuses
    # an anonymous set that lists the same element twice.
    local dupes
    dupes=$(grep -o '192.168.1.0/24' <<<"$gui_line" | wc -l | tr -d ' ')
    [[ "$dupes" -eq 1 ]] && pass "duplicate subnet collapsed (nft-safe set)" || fail "LAN_SUBNET appears $dupes times in the set"

    # Explicit duplicate in the array must not survive either.
    SSH_ALLOWED_SUBNETS=("192.168.1.0/24" "10.0.0.0/24" "192.168.1.0/24")
    setup_firewall >/dev/null 2>&1
    gui_line=$(grep 'tcp dport 1081' "$NFTABLES_CONF")
    dupes=$(grep -o '192.168.1.0/24' <<<"$gui_line" | wc -l | tr -d ' ')
    [[ "$dupes" -eq 1 ]] && pass "repeated SSH_ALLOWED_SUBNETS entry deduplicated" || fail "repeated entry appears $dupes times"
    SSH_ALLOWED_SUBNETS=("${saved_ssh[@]}")

    # Disabled → no rule at all.
    ENABLE_GUI="false"
    setup_firewall >/dev/null 2>&1
    grep -q "tcp dport 1081" "$NFTABLES_CONF" && fail "panel rule present with ENABLE_GUI=false" || pass "no panel rule when disabled"
    grep -q "tcp dport 1080 accept" "$NFTABLES_CONF" && pass "proxy rule unaffected" || fail "proxy rule damaged"

    ENABLE_GUI="true"
}

# ── v2.1 — CLI surface ───────────────────────────────────────────────────────
#
# These run deploy.sh as a subprocess, so the mocked systemctl/apt-get are NOT
# in effect. Only paths that exit before touching the system are exercised:
# --help and the unknown-flag guard both return before the root check.

test_cli_help_and_unknown_flag() {
    echo ""
    echo "━━━ deploy.sh --help / unknown flag ━━━"

    local out rc
    out=$(bash "$PROJECT_DIR/deploy.sh" --help 2>&1); rc=$?
    [[ $rc -eq 0 ]] && pass "--help exits 0 unprivileged" || fail "--help exited $rc"
    grep -q -- "--restore" <<<"$out"       && pass "--help documents --restore"       || fail "--restore missing from --help"
    grep -q -- "--remove-tunnel" <<<"$out" && pass "--help documents --remove-tunnel" || fail "--remove-tunnel missing from --help"
    grep -q -- "--bootstrap-config" <<<"$out" && pass "--help documents --bootstrap-config" || fail "--bootstrap-config missing"
    grep -q "ALLOW_LXC" <<<"$out"          && pass "--help documents env toggles"     || fail "env toggles missing from --help"

    out=$(bash "$PROJECT_DIR/deploy.sh" -h 2>&1); rc=$?
    [[ $rc -eq 0 ]] && pass "-h alias exits 0" || fail "-h exited $rc"

    out=$(bash "$PROJECT_DIR/deploy.sh" --not-a-real-flag 2>&1); rc=$?
    [[ $rc -eq 2 ]] && pass "unknown flag exits 2 (no deploy)" || fail "unknown flag exited $rc (expected 2)"
    grep -q "Unknown option" <<<"$out" && pass "unknown flag names the offender" || fail "no error message for unknown flag"
}

test_restore_refuses_missing_archive() {
    echo ""
    echo "━━━ --restore <tarball> — missing archive ━━━"

    # Subshell: the function calls check_root, which exits on failure.
    ( _loxprox_restore_backup "$MOCK_ROOT/does-not-exist.tar.gz" ) >/dev/null 2>&1
    [[ $? -eq 1 ]] && pass "refuses a missing archive (exit 1)" || fail "missing archive not refused"

    ( _loxprox_restore_backup "" ) >/dev/null 2>&1
    [[ $? -eq 1 ]] && pass "refuses an empty argument" || fail "empty argument not refused"

    # The bare-filename form must resolve inside /root/loxprox-backups.
    local out
    out=$( ( _loxprox_restore_backup "nope.tar.gz" ) 2>&1 )
    grep -q "/root/loxprox-backups/nope.tar.gz" <<<"$out" && pass "bare filename resolved in /root/loxprox-backups" || fail "bare filename not resolved"

    # Restore must extract to /var/tmp — /tmp is mounted noexec,nodev,nosuid.
    grep -q 'mktemp -d /var/tmp/loxprox-restore' "$PROJECT_DIR/deploy.sh" && pass "extracts to /var/tmp (not /tmp)" || fail "restore does not use /var/tmp"
    grep -q 'nginx -t fails with the restored site' "$PROJECT_DIR/deploy.sh" && pass "nginx revert-on-failure path present" || fail "nginx revert path missing"
}

# ── 2026-10 health-audit fixes ───────────────────────────────────────────────

# Fix 1 (HIGH): the generated cron file must be one cron accepts.
test_cron_file_generation() {
    echo ""
    echo "━━━ /etc/cron.d/loxprox — generation + lint (2026-10, HIGH) ━━━"

    rm -f "$LOXPROX_CRON_FILE"
    _loxprox_write_security_cron
    [[ -f "$LOXPROX_CRON_FILE" ]] && pass "cron file written" || fail "cron file missing"
    grep -qx 'MAILTO=""' "$LOXPROX_CRON_FILE" && pass 'MAILTO="" (quoted empty value)' || fail 'MAILTO="" missing'
    if grep -qE '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=[[:space:]]*$' "$LOXPROX_CRON_FILE"; then
        fail "generated cron file still has a bare NAME= line"
    else
        pass "no bare NAME= assignment"
    fi
    local out
    if out=$(_loxprox_cron_lint "$LOXPROX_CRON_FILE"); then
        pass "generated cron file passes _loxprox_cron_lint"
    else
        fail "generated cron file fails lint: $out"
    fi
    local jobs
    jobs=$(grep -cE '^[0-9*]' "$LOXPROX_CRON_FILE" || true)
    [[ "$jobs" -eq 4 ]] && pass "4 job lines (ban / backup / GeoIP / hub refresh)" || fail "expected 4 job lines, got $jobs"
    # 2026-10 breach hardening
    grep -qx '\*/15 \* \* \* \* root flock -n /run/loxprox-progressive-ban.lock /opt/loxprox/progressive-ban.py >> /var/log/loxprox-cron.log 2>&1' "$LOXPROX_CRON_FILE" \
        && pass "progressive ban runs under flock -n /run/loxprox-progressive-ban.lock" || fail "progressive-ban line without the flock"
    # Daily since the package's nightly crowdsec-hubupdate.timer is masked.
    grep -qx '30 4 \* \* \* root /opt/loxprox/hub-refresh.sh >> /var/log/loxprox-cron.log 2>&1' "$LOXPROX_CRON_FILE" \
        && pass "hub refresh daily, 04:30" || fail "hub-refresh line missing or wrong schedule: $(grep hub-refresh "$LOXPROX_CRON_FILE")"
    [[ "$(grep -c 'hub-refresh' "$LOXPROX_CRON_FILE")" -eq 1 ]] && pass "exactly one hub-refresh job" || fail "hub-refresh jobs: $(grep -c hub-refresh "$LOXPROX_CRON_FILE")"
    # geoip-block.sh loads config.env itself — the cron line stays a plain call.
    grep -qx '0 3 \* \* \* root /opt/loxprox/geoip-block.sh >> /var/log/loxprox-cron.log 2>&1' "$LOXPROX_CRON_FILE" \
        && pass "GeoIP cron line is a plain call (no sourcing inside the crontab)" || fail "GeoIP cron line changed: $(grep geoip "$LOXPROX_CRON_FILE")"
    grep -qF 'CONFIG_FILE="${LOXPROX_CONFIG:-/etc/loxprox/config.env}"' "$PROJECT_DIR/security-monitoring/geoip-block.sh" \
        && pass "geoip-block.sh loads config.env itself" || fail "geoip-block.sh does not read config.env"

    # Regression: the shipped v1.3.0–2026-09 content must be rejected.
    local bad="$MOCK_ROOT/cron-fixture-bad"
    printf '%s\n' '# old' 'SHELL=/bin/bash' 'MAILTO=' '' \
        '*/15 * * * * root /opt/loxprox/progressive-ban.py' > "$bad"
    if out=$(_loxprox_cron_lint "$bad"); then
        fail "lint accepted the pre-fix file with a bare MAILTO="
    else
        grep -q ':3: bare MAILTO=' <<<"$out" && pass "lint rejects the pre-fix 'MAILTO=' and names line 3" \
                                            || fail "lint output does not name the bare MAILTO= line: $out"
    fi
    printf '%s\n' 'MAILTO=   ' > "$bad"
    _loxprox_cron_lint "$bad" >/dev/null && fail "whitespace-only value accepted" || pass "whitespace-only value rejected"
    printf '%s\n' '0 2 * * root /opt/x.sh' > "$bad"
    _loxprox_cron_lint "$bad" >/dev/null && fail "4-time-field job accepted" || pass "job line with 4 time fields rejected"
    printf '%s\n' 'x 2 * * * root /opt/x.sh' > "$bad"
    _loxprox_cron_lint "$bad" >/dev/null && fail "non-numeric minute accepted" || pass "non-numeric minute rejected"

    local good="$MOCK_ROOT/cron-fixture-good"
    printf '%s\n' 'MAILTO=""' "MAILTO=''" 'PATH = /usr/bin:/bin' '@daily root /opt/x.sh' \
        '0 3 1 jan mon root /opt/y.sh >> /var/log/y.log 2>&1' '*/5 0-6 * * 1,3,5 root /opt/z.sh' > "$good"
    if out=$(_loxprox_cron_lint "$good"); then
        pass 'lint accepts quoted-empty values, "NAME = v", @keywords and month/day names'
    else
        fail "lint rejects valid cron syntax: $out"
    fi

    # test-gateway.sh carries its own (awk) copy of the rules — same verdicts.
    local tg_bad tg_good
    tg_bad=$( (source "$PROJECT_DIR/test-gateway.sh"; printf '%s\n' 'MAILTO=' '0 2 * * * root /x' > "$bad"; _cron_file_problems "$bad") 2>&1)
    tg_good=$( (source "$PROJECT_DIR/test-gateway.sh"; _cron_file_problems "$good") 2>&1)
    grep -q 'line 1: bare assignment' <<<"$tg_bad" && pass "test-gateway.sh lint flags a bare MAILTO=" || fail "test-gateway.sh lint missed bare MAILTO=: $tg_bad"
    [[ -z "$tg_good" ]] && pass "test-gateway.sh lint accepts the valid fixture" || fail "test-gateway.sh lint rejects valid syntax: $tg_good"
    tg_good=$( (source "$PROJECT_DIR/test-gateway.sh"; _cron_file_problems "$LOXPROX_CRON_FILE") 2>&1)
    [[ -z "$tg_good" ]] && pass "test-gateway.sh lint accepts the generated cron file" || fail "test-gateway.sh lint rejects the generated file: $tg_good"
}

# 2026-10: the CrowdSec package's crowdsec-hubupdate.timer upgrades EVERY hub
# item nightly with no snapshot or rollback; deploy masks it once hub-refresh.sh
# is installed. systemctl is a stateful mock: the state file holds what
# `is-enabled` prints ("" = a unit systemd does not know), `mask` sets "masked".
test_mask_package_hubupdate() {
    echo ""
    echo "━━━ _loxprox_mask_package_hubupdate() — package timer masked (2026-10) ━━━"

    local calls="$MOCK_ROOT/hubupdate-systemctl.calls" state="$MOCK_ROOT/hubupdate.state" out rc
    local LOXPROX_INSTALL_DIR="$MOCK_ROOT/hubupdate-install"
    mkdir -p "$LOXPROX_INSTALL_DIR"
    printf '#!/bin/bash\n' > "$LOXPROX_INSTALL_DIR/hub-refresh.sh"
    chmod 0755 "$LOXPROX_INSTALL_DIR/hub-refresh.sh"
    systemctl() {
        printf '%s\n' "$*" >> "$MOCK_ROOT/hubupdate-systemctl.calls"
        local s
        case "$1" in
            is-enabled)
                s=$(cat "$MOCK_ROOT/hubupdate.state" 2>/dev/null)
                [[ -z "$s" ]] || echo "$s"
                [[ "$s" == enabled ]] ;;    # masked / unknown: non-zero, as systemd does
            mask)
                [[ -z "${MOCK_MASK_RC:-}" ]] || return "$MOCK_MASK_RC"
                echo masked > "$MOCK_ROOT/hubupdate.state" ;;
            *) return 0 ;;
        esac
    }

    echo enabled > "$state"; : > "$calls"
    out=$(_loxprox_mask_package_hubupdate 2>&1); rc=$?
    [[ $rc -eq 0 ]] && [[ "$(grep -E '^(stop|mask|reset-failed) ' "$calls")" == $'stop crowdsec-hubupdate.timer\nmask crowdsec-hubupdate.timer\nreset-failed crowdsec-hubupdate.timer' ]] \
        && ! grep -q -- '--now' "$calls" \
        && pass "enabled package timer → systemctl stop, then mask, then reset-failed (no mask --now)" || fail "rc=$rc calls: $(cat "$calls")"
    [[ "$(cat "$state")" == masked ]] && grep -q 'masked (was: enabled)' <<<"$out" \
        && pass "…verified masked afterwards and logged" || fail "state=$(cat "$state") out: $out"

    : > "$calls"
    out=$(_loxprox_mask_package_hubupdate 2>&1); rc=$?
    [[ $rc -eq 0 && "$(cat "$state")" == masked ]] && ! grep -q 'Could not mask' <<<"$out" \
        && pass "idempotent: a second deploy run keeps it masked, no warning" || fail "re-run rc=$rc out: $out"

    local absent
    for absent in "" not-found; do
        printf '%s' "$absent" > "$state"; : > "$calls"
        out=$(_loxprox_mask_package_hubupdate 2>&1); rc=$?
        if [[ $rc -eq 0 ]] && ! grep -qE '^(stop|mask|reset-failed)' "$calls" && grep -q 'not present' <<<"$out" && ! grep -q 'WARN' <<<"$out"; then
            pass "unit absent (is-enabled prints '${absent:-nothing}') → returns 0, nothing masked, no warning"
        else
            fail "absent unit ('$absent'): rc=$rc calls=$(cat "$calls") out: $out"
        fi
    done

    echo enabled > "$state"; : > "$calls"
    out=$(MOCK_MASK_RC=1 _loxprox_mask_package_hubupdate 2>&1); rc=$?
    if [[ $rc -eq 0 ]] && grep -q 'Could not mask crowdsec-hubupdate.timer' <<<"$out" \
            && grep -q 'sudo systemctl stop crowdsec-hubupdate.timer && sudo systemctl mask crowdsec-hubupdate.timer' <<<"$out"; then
        pass "mask fails → warning with the manual command, the deploy step does not fail"
    else
        fail "mask failure: rc=$rc out: $out"
    fi

    rm -f "$LOXPROX_INSTALL_DIR/hub-refresh.sh"
    echo enabled > "$state"; : > "$calls"
    out=$(_loxprox_mask_package_hubupdate 2>&1); rc=$?
    [[ $rc -eq 0 && "$(cat "$state")" == enabled ]] && ! grep -qE '^(stop|mask|reset-failed)' "$calls" && grep -q 'not installed' <<<"$out" \
        && pass "hub-refresh.sh not installed → the package timer is left running (the rules keep a refresh path)" \
        || fail "without hub-refresh.sh: rc=$rc state=$(cat "$state") calls=$(cat "$calls")"

    systemctl() { true; }
}

# Fix 1: the health check consults cron's own journal, scoped to the file's
# mtime. journalctl is mocked with a timestamped fixture journal that honours
# --since @EPOCH the way the real one does.
test_cron_health_check() {
    echo ""
    echo "━━━ _loxprox_check_cron_files() — journal guard (2026-10) ━━━"

    local journal="$MOCK_ROOT/journal.fixture" args="$MOCK_ROOT/journalctl.args"
    : > "$journal"; : > "$args"
    journalctl() {
        local a prev="" since="" unit=""
        for a in "$@"; do
            [[ "$prev" == "--since" ]] && since="${a#@}"
            [[ "$prev" == "-u" ]] && unit="$a"
            prev="$a"
        done
        printf '%s\n' "$*" >> "$MOCK_ROOT/journalctl.args"
        [[ "$unit" == "cron" ]] || return 0
        local ts msg
        while IFS='|' read -r ts msg; do
            [[ -n "$ts" ]] || continue
            if [[ -z "$since" ]] || (( ts >= since )); then printf '%s\n' "$msg"; fi
        done < "$MOCK_ROOT/journal.fixture"
    }

    rm -f "$LOXPROX_ALERT_CRON_FILE"
    _loxprox_write_security_cron
    local mtime=1790000000
    touch -d "@$mtime" "$LOXPROX_CRON_FILE"

    # (a) clean journal → pass
    _loxprox_check_cron_files >/dev/null 2>&1 && pass "clean file + clean journal → check passes" || fail "clean state reported as failing"
    grep -q -- "--since @$mtime" "$args" && pass "journal queried with --since @<file mtime>" || fail "journal not scoped to the file mtime: $(cat "$args")"

    # (b) an error about the PREVIOUS content (before the rewrite) is ignored
    printf '%s\n' \
        "$((mtime - 120))|Error: bad minute; while reading /etc/cron.d/loxprox" \
        "$((mtime - 120))|(*system*loxprox) ERROR (Syntax error, this crontab file will be ignored)" > "$journal"
    _loxprox_check_cron_files >/dev/null 2>&1 && pass "error logged before the file was rewritten is ignored" || fail "stale pre-mtime error fails a fixed file"

    # (c) an error AFTER the rewrite fails the check, and is reported
    printf '%s\n' "$((mtime + 30))|(*system*loxprox) ERROR (Syntax error, this crontab file will be ignored)" >> "$journal"
    local out
    if out=$(_loxprox_check_cron_files 2>&1); then
        fail "cron rejection after the rewrite NOT detected"
    else
        pass "cron rejection logged after the rewrite fails the check"
        grep -q 'Syntax error' <<<"$out" && pass "the failure quotes cron's own message" || fail "failure message does not quote cron"
    fi
    printf '%s\n' "$((mtime + 30))|Error: bad minute; while reading /etc/cron.d/loxprox" > "$journal"
    _loxprox_check_cron_files >/dev/null 2>&1 && fail "'while reading' form not detected" || pass "'Error: bad minute; while reading …' form detected"

    # (d) another file's rejection must not be attributed to loxprox
    printf '%s\n' \
        "$((mtime + 30))|(*system*loxprox-alert) ERROR (Syntax error, this crontab file will be ignored)" \
        "$((mtime + 30))|Error: bad minute; while reading /etc/cron.d/loxprox-alert" > "$journal"
    _loxprox_check_cron_files >/dev/null 2>&1 && pass "loxprox-alert's errors are not attributed to loxprox (alert file absent)" || fail "name match is not exact"

    # (e) …but they count once that file exists (mtime before the error)
    printf '%s\n' '*/15 * * * * root true' > "$LOXPROX_ALERT_CRON_FILE"
    touch -d "@$mtime" "$LOXPROX_ALERT_CRON_FILE"
    _loxprox_check_cron_files >/dev/null 2>&1 && fail "loxprox-alert rejection not detected" || pass "loxprox-alert rejection detected for its own file"
    rm -f "$LOXPROX_ALERT_CRON_FILE"

    # (f) a malformed file fails even before cron got to it (static lint)
    : > "$journal"
    printf '%s\n' 'MAILTO=' '*/15 * * * * root true' > "$LOXPROX_CRON_FILE"
    _loxprox_check_cron_files >/dev/null 2>&1 && fail "bare MAILTO= passed the health check" || pass "bare MAILTO= fails the health check before cron re-reads"

    # (g) missing file fails
    rm -f "$LOXPROX_CRON_FILE"
    _loxprox_check_cron_files >/dev/null 2>&1 && fail "missing cron file passed" || pass "missing cron file fails the health check"

    # health_check wires it in
    grep -qE '^[[:space:]]*_loxprox_check_cron_files \|\| failures=' "$PROJECT_DIR/deploy.sh" \
        && pass "health_check counts a cron failure" || fail "health_check does not call _loxprox_check_cron_files"

    unset -f journalctl
    _loxprox_write_security_cron
}

# Fix 3: LoxProx logs rotated; the stock nginx catch-all yields.
test_logrotate_loxprox() {
    echo ""
    echo "━━━ setup_logrotate() — /var/log/loxprox-*.log + stock nginx yield (2026-10) ━━━"

    local stock="$NGINX_STOCK_LOGROTATE"
    # Debian 12 nginx-common's /etc/logrotate.d/nginx, verbatim shape.
    cat > "$stock" <<'EOF'
/var/log/nginx/*.log {
	daily
	missingok
	rotate 14
	compress
	delaycompress
	notifempty
	create 0640 www-data adm
	sharedscripts
	prerotate
		if [ -d /etc/logrotate.d/httpd-prerotate ]; then \
			run-parts /etc/logrotate.d/httpd-prerotate; \
		fi \
	endscript
	postrotate
		invoke-rc.d nginx rotate >/dev/null 2>&1
	endscript
}
EOF
    local inode_before inode_after
    inode_before=$(stat -c %i "$stock")
    rm -rf "$BACKUP_DIR/files$stock"

    setup_logrotate >/dev/null 2>&1

    local lr="$LOXPROX_LOGROTATE_CONF"
    [[ -f "$lr" ]] && pass "LoxProx logrotate file written" || fail "LoxProx logrotate file missing"
    grep -qx '/var/log/loxprox-\*\.log {' "$lr" && pass "covers /var/log/loxprox-*.log" || fail "glob /var/log/loxprox-*.log missing"
    local d
    for d in copytruncate missingok notifempty compress weekly 'maxsize 10M' 'rotate 8'; do
        grep -qE "^[[:space:]]+${d}\$" "$lr" && pass "directive: $d" || fail "directive missing: $d"
    done
    grep -qE '^[[:space:]]+create' "$lr" && fail "create used together with copytruncate" || pass "no create (copytruncate keeps the writer's fd valid)"

    grep -qx '/var/log/nginx/access.log /var/log/nginx/error.log {' < <(head -1 "$stock") \
        && pass "stock nginx stanza narrowed to access.log + error.log" || fail "stock nginx glob not narrowed: $(head -1 "$stock")"
    grep -q 'invoke-rc.d nginx rotate' "$stock" && pass "rest of the stock stanza untouched" || fail "stock stanza body damaged"
    inode_after=$(stat -c %i "$stock")
    [[ "$inode_before" == "$inode_after" ]] && pass "stock conffile rewritten in place (inode kept)" || fail "stock conffile replaced (inode changed)"
    [[ -f "$BACKUP_DIR/files$stock" ]] && grep -q '^/var/log/nginx/\*\.log' "$BACKUP_DIR/files$stock" \
        && pass "original stock file backed up under BACKUP_DIR" || fail "original stock file not backed up"
    local extra
    extra=$(find "$(dirname "$stock")" -type f ! -name nginx ! -name loxprox ! -name loxone-nginx)
    [[ -z "$extra" ]] && pass "no scratch/backup files left in the logrotate.d dir" || fail "stray files in logrotate.d (logrotate parses them all): $extra"

    local before after
    before=$(sha256sum "$stock" "$lr" | awk '{print $1}')
    setup_logrotate >/dev/null 2>&1
    after=$(sha256sum "$stock" "$lr" | awk '{print $1}')
    [[ "$before" == "$after" ]] && pass "re-run is idempotent" || fail "re-run changed the logrotate files"

    # An operator-edited stock file (no catch-all glob) is left alone.
    printf '%s\n' '/var/log/nginx/access.log {' '    weekly' '}' > "$stock"
    before=$(sha256sum "$stock" | awk '{print $1}')
    setup_logrotate >/dev/null 2>&1
    after=$(sha256sum "$stock" | awk '{print $1}')
    [[ "$before" == "$after" ]] && pass "non-stock nginx stanza left untouched" || fail "non-stock nginx stanza was rewritten"

    rm -f "$stock"
    setup_logrotate >/dev/null 2>&1 && pass "absent stock nginx file is fine" || fail "setup_logrotate failed without a stock nginx file"
}

# Fix 4: journald drop-in, restart only on change, failure surfaces.
test_setup_journald() {
    echo ""
    echo "━━━ setup_journald() (2026-10) ━━━"

    local calls="$MOCK_ROOT/systemctl.calls"
    : > "$calls"
    systemctl() { printf '%s\n' "$*" >> "$MOCK_ROOT/systemctl.calls"; return "${MOCK_SYSTEMCTL_RC:-0}"; }

    rm -f "$JOURNALD_DROPIN"
    setup_journald >/dev/null 2>&1 && pass "first run returns 0" || fail "first run failed"
    [[ -f "$JOURNALD_DROPIN" ]] && pass "drop-in written" || fail "drop-in missing"
    grep -qx '\[Journal\]' "$JOURNALD_DROPIN" && pass "[Journal] section" || fail "[Journal] section missing"
    grep -qx 'SystemMaxUse=300M' "$JOURNALD_DROPIN" && pass "SystemMaxUse=300M" || fail "SystemMaxUse=300M missing"
    [[ "$(grep -c 'restart systemd-journald' "$calls")" -eq 1 ]] && pass "journald restarted once" || fail "journald restart count: $(cat "$calls")"

    : > "$calls"
    setup_journald >/dev/null 2>&1
    grep -q 'restart' "$calls" && fail "unchanged drop-in restarted journald again" || pass "unchanged drop-in → no restart"

    printf '[Journal]\nSystemMaxUse=2G\n' > "$JOURNALD_DROPIN"
    : > "$calls"
    setup_journald >/dev/null 2>&1
    grep -qx 'SystemMaxUse=300M' "$JOURNALD_DROPIN" && grep -q 'restart systemd-journald' "$calls" \
        && pass "drifted drop-in rewritten + journald restarted" || fail "drifted drop-in not corrected"

    rm -f "$JOURNALD_DROPIN"
    MOCK_SYSTEMCTL_RC=1 setup_journald >/dev/null 2>&1 && fail "failed journald restart reported success" || pass "failed journald restart returns non-zero (degraded step)"

    systemctl() { true; }
}

# Fix 7: audit watches for /etc/loxprox, /etc/apparmor.d, /opt/loxprox.
test_setup_auditd() {
    echo ""
    echo "━━━ setup_auditd() — LoxProx watches (2026-10) ━━━"

    augenrules() { true; }
    service() { true; }
    setup_auditd >/dev/null 2>&1

    local rf="$AUDIT_RULES_FILE"
    [[ -f "$rf" ]] && pass "rules file written" || fail "rules file missing"
    grep -qE '^-w /etc/loxprox/ +-p wa -k loxprox_config$' "$rf"   && pass "watch /etc/loxprox (loxprox_config)"    || fail "/etc/loxprox watch missing"
    grep -qE '^-w /etc/apparmor.d/ +-p wa -k apparmor_config$' "$rf" && pass "watch /etc/apparmor.d (apparmor_config)" || fail "/etc/apparmor.d watch missing"
    grep -qE '^-w /opt/loxprox/ +-p wa -k loxprox_scripts$' "$rf"   && pass "watch /opt/loxprox (loxprox_scripts)"   || fail "/opt/loxprox watch missing"
    grep -qE '^-w /etc/nginx/ +-p wa -k nginx_config$' "$rf" && pass "existing watches kept" || fail "existing nginx watch lost"
    local bad
    bad=$(grep -vE '^(#|$)' "$rf" | grep -vE '^-w /[^ ]+ +-p [rwxa]+ +-k [a-z_]+$' || true)
    [[ -z "$bad" ]] && pass "every rule is a well-formed '-w PATH -p PERMS -k key' line" || fail "malformed audit rule(s): $bad"
    local dupes
    dupes=$(grep -E '^-w ' "$rf" | awk '{print $2}' | sort | uniq -d)
    [[ -z "$dupes" ]] && pass "no path watched twice" || fail "duplicate watches: $dupes"

    unset -f augenrules service
}

# Fix 2: persisted deploy source under LOXPROX_DEPLOY_DIR.
test_install_deploy_source() {
    echo ""
    echo "━━━ install_deploy_source() — panel apply/renew path (2026-10) ━━━"

    local dest="$LOXPROX_DEPLOY_DIR" parent
    parent=$(dirname "$dest")
    rm -rf "$dest"
    mkdir -p "$parent"; chmod 0755 "$parent"   # independent of the runner's umask
    local saved_sh="$LOXPROX_DEPLOY_SH" saved_dir="$SCRIPT_DIR"

    install_deploy_source >/dev/null 2>&1 && pass "install returns 0 from the repo tree" || fail "install failed from the repo tree"
    [[ "$LOXPROX_DEPLOY_SH" == "$dest/deploy.sh" ]] && pass "LOXPROX_DEPLOY_SH now points at the persisted copy" || fail "LOXPROX_DEPLOY_SH not repointed: $LOXPROX_DEPLOY_SH"

    local rel missing=""
    for rel in "${_LOXPROX_DEPLOY_SOURCE_FILES[@]}"; do
        cmp -s "$PROJECT_DIR/$rel" "$dest/$rel" || missing+=" $rel"
    done
    for rel in "${_LOXPROX_DEPLOY_SOURCE_DIRS[@]}"; do
        diff -r "$PROJECT_DIR/$rel" "$dest/$rel" >/dev/null 2>&1 || missing+=" $rel/"
    done
    [[ -z "$missing" ]] && pass "manifest copied byte-identical" || fail "missing/different in copy:$missing"
    grep -q '^version=' "$dest/VERSION" && pass "VERSION written into the copy ($(head -1 "$dest/VERSION"))" || fail "VERSION missing from the copy"
    [[ "$(stat -c %a "$dest")" == "750" ]] && pass "copy root dir is 0750" || fail "copy root dir mode $(stat -c %a "$dest")"
    local loose
    loose=$(find "$dest" -perm /o=rwx -print -quit)
    [[ -z "$loose" ]] && pass "nothing in the copy is accessible to 'other'" || fail "world-accessible path in copy: $loose"
    [[ -z "$(find "$parent" -maxdepth 1 -name ".$(basename "$dest").*")" ]] && pass "no staging/old dirs left behind" || fail "staging leftovers in $parent"

    write_runtime_config >/dev/null 2>&1
    grep -qx "LOXPROX_DEPLOY_SH=\"$dest/deploy.sh\"" "$GATEWAY_CONFIG_FILE" \
        && pass "config.env records the persisted deploy.sh" || fail "config.env: $(grep LOXPROX_DEPLOY_SH "$GATEWAY_CONFIG_FILE")"

    # The copy is self-contained: SCRIPT_DIR resolves to it and every path
    # deploy.sh reads relative to SCRIPT_DIR exists there.
    local out rc
    out=$(bash "$dest/deploy.sh" --help 2>&1); rc=$?
    [[ $rc -eq 0 ]] && pass "persisted deploy.sh runs (--help exits 0)" || fail "persisted deploy.sh --help exited $rc"
    local copy_script_dir
    copy_script_dir=$( (source "$dest/deploy.sh" >/dev/null 2>&1; printf '%s' "$SCRIPT_DIR") )
    [[ "$copy_script_dir" -ef "$dest" ]] && pass "SCRIPT_DIR resolves to the copy when run from it" || fail "SCRIPT_DIR from copy: $copy_script_dir"
    local ref absent=""
    while read -r ref; do
        [[ "$ref" == VERSION ]] && continue
        [[ -e "$dest/$ref" ]] || absent+=" $ref"
    done < <(grep -oE '(\$\{SCRIPT_DIR:-\.\}|\$src_dir)/[A-Za-z0-9_./-]+' "$PROJECT_DIR/deploy.sh" | sed -E 's#^[^/]+/##' | sort -u)
    [[ -z "$absent" ]] && pass "every SCRIPT_DIR-relative path deploy.sh reads exists in the copy" || fail "absent from copy:$absent"

    # Re-run FROM the copy (the panel's apply): no rewrite of the running tree.
    local inode_before inode_after
    inode_before=$(stat -c %i "$dest")
    out=$( (source "$dest/deploy.sh" >/dev/null 2>&1; set +e
            LOXPROX_DEPLOY_DIR="$dest"; LOG_FILE="$MOCK_ROOT/var/log/loxprox-deploy.log"
            install_deploy_source >/dev/null 2>&1; printf '%s|%s' "$?" "$LOXPROX_DEPLOY_SH") )
    inode_after=$(stat -c %i "$dest")
    [[ "$out" == "0|$dest/deploy.sh" ]] && pass "re-run from the copy returns 0 and keeps the path" || fail "re-run from copy: $out"
    [[ "$inode_before" == "$inode_after" ]] && pass "re-run from the copy leaves the tree in place" || fail "re-run from the copy swapped the tree it runs from"

    # A fresh deploy replaces a stale copy by rename: stale files vanish, and a
    # reader holding the old deploy.sh open keeps reading the complete old file.
    echo "stale" > "$dest/stale-from-old-version.txt"
    printf '\n# old-copy-marker\n' >> "$dest/deploy.sh"
    local old_sum
    old_sum=$(sha256sum "$dest/deploy.sh" | awk '{print $1}')
    exec 9<"$dest/deploy.sh"
    install_deploy_source >/dev/null 2>&1 && pass "re-install over an existing copy returns 0" || fail "re-install failed"
    [[ ! -e "$dest/stale-from-old-version.txt" ]] && pass "stale file from the previous copy is gone" || fail "stale file survived"
    cmp -s "$PROJECT_DIR/deploy.sh" "$dest/deploy.sh" && pass "deploy.sh replaced with the current source" || fail "deploy.sh not refreshed"
    [[ "$(sha256sum <&9 | awk '{print $1}')" == "$old_sum" ]] && pass "an fd open on the old deploy.sh still reads it intact (swap, not overwrite)" || fail "old deploy.sh was modified in place"
    exec 9<&-

    # Failure paths: an incomplete tree, an unsafe parent, an unreadable file —
    # each must leave the previous copy and config.env's path untouched.
    local tree_sum tree_sum_after
    tree_sum=$(cd "$dest" && find . -type f -exec sha256sum {} + | sort | sha256sum)
    local src="$MOCK_ROOT/src-incomplete"
    rm -rf "$src"; mkdir -p "$src"
    cp -R "$PROJECT_DIR/." "$src/" 2>/dev/null
    rm -f "$src/apparmor/usr.sbin.nginx"
    SCRIPT_DIR="$src"; LOXPROX_DEPLOY_SH="$src/deploy.sh"
    install_deploy_source >/dev/null 2>&1 && fail "incomplete source tree accepted" || pass "incomplete source tree refused"
    [[ "$LOXPROX_DEPLOY_SH" == "$src/deploy.sh" ]] && pass "refusal keeps the fallback LOXPROX_DEPLOY_SH" || fail "refusal changed LOXPROX_DEPLOY_SH"
    tree_sum_after=$(cd "$dest" && find . -type f -exec sha256sum {} + | sort | sha256sum)
    [[ "$tree_sum" == "$tree_sum_after" ]] && pass "previous copy untouched after the refusal" || fail "previous copy modified by a refused install"

    cp "$PROJECT_DIR/apparmor/usr.sbin.nginx" "$src/apparmor/usr.sbin.nginx"
    chmod 0777 "$parent"
    install_deploy_source >/dev/null 2>&1 && fail "group/world-writable parent accepted" || pass "group/world-writable parent refused"
    chmod 0755 "$parent"

    if [[ $EUID -ne 0 ]]; then
        chmod 000 "$src/progressive-ban.py"
        install_deploy_source >/dev/null 2>&1 && fail "unreadable source file accepted" || pass "copy failure mid-way refused"
        chmod 0644 "$src/progressive-ban.py"
        tree_sum_after=$(cd "$dest" && find . -type f -exec sha256sum {} + | sort | sha256sum)
        [[ "$tree_sum" == "$tree_sum_after" ]] && pass "previous copy untouched after a failed copy" || fail "failed copy damaged the previous copy"
        [[ -z "$(find "$parent" -maxdepth 1 -name ".$(basename "$dest").*")" ]] && pass "failed copy cleaned its staging dir" || fail "staging dir left after a failed copy"
    else
        pass "(running as root — unreadable-file case not reproducible, skipped)"
    fi

    SCRIPT_DIR="$saved_dir"; LOXPROX_DEPLOY_SH="$saved_sh"
    rm -rf "$src"

    # The SOFT-SSH login nag points at the persisted copy, not a path that
    # never existed (/opt/loxprox/deploy.sh).
    grep -q 'sudo bash /opt/loxprox/deploy/deploy.sh --finalize-ssh' "$PROJECT_DIR/deploy.sh" \
        && pass "SSH MOTD nag names /opt/loxprox/deploy/deploy.sh" || fail "SSH MOTD nag path stale"
    grep -qE '^[[:space:]]*run_optional_step "persistent deploy source"[[:space:]]+install_deploy_source$' "$PROJECT_DIR/deploy.sh" \
        && pass "main() runs install_deploy_source" || fail "install_deploy_source not wired into main()"
}

# Fix 5: an existing v3 site — including a TLS one, as in production — is
# regenerated to v4 and keeps its TLS block.
test_site_template_v3_upgrade() {
    echo ""
    echo "━━━ configure_nginx() — v3 → v4 regeneration keeps TLS (2026-10) ━━━"

    local backup_path="$BACKUP_DIR/files$NGINX_SITE"
    rm -f "$NGINX_SITE" "$backup_path"
    configure_nginx >/dev/null 2>&1
    _loxprox_site_enable_tls >/dev/null 2>&1
    # Turn it into what a v3 install has on disk: same params, older stamp, no hides.
    sed -i -e "s/^# LOXPROX-SITE-TEMPLATE-VERSION: ${_LOXPROX_SITE_TEMPLATE_VERSION}\$/# LOXPROX-SITE-TEMPLATE-VERSION: 3/" \
           -e '/proxy_hide_header \(X-Frame-Options\|X-Content-Type-Options\|Referrer-Policy\|Content-Security-Policy\|Permissions-Policy\|Strict-Transport-Security\|X-XSS-Protection\);/d' "$NGINX_SITE"
    rm -f "$backup_path"
    grep -q 'proxy_hide_header X-Frame-Options' "$NGINX_SITE" && fail "fixture still has the v4 hides" || pass "fixture is a v3 TLS site"

    configure_nginx >/dev/null 2>&1
    grep -q "^# LOXPROX-SITE-TEMPLATE-VERSION: ${_LOXPROX_SITE_TEMPLATE_VERSION}\$" "$NGINX_SITE" && pass "v3 site regenerated to v${_LOXPROX_SITE_TEMPLATE_VERSION}" || fail "v3 site not regenerated"
    grep -q 'proxy_hide_header X-Frame-Options;' "$NGINX_SITE" && pass "regenerated site hides the upstream X-Frame-Options" || fail "hides missing after regeneration"
    grep -q '^[[:space:]]*listen 1080 ssl;' "$NGINX_SITE" && grep -q '# LOXPROX-TLS-BEGIN' "$NGINX_SITE" \
        && pass "TLS block re-applied after regeneration" || fail "regeneration dropped the TLS listener"
    [[ -f "$backup_path" ]] && grep -q 'TEMPLATE-VERSION: 3' "$backup_path" && pass "v3 site backed up first" || fail "v3 site not backed up"
    rm -f "$NGINX_SITE" "$backup_path"
}

# ── 2026-10 deploy follow-ups ────────────────────────────────────────────────

# Item 1: a pre-existing install dir owned by the SSH login user (production
# since May) — the deploy copy was refused and the panel stayed broken.
test_secure_install_dir() {
    echo ""
    echo "━━━ _loxprox_secure_install_dir() — pre-existing non-root install dir (2026-10) ━━━"

    local dir="$LOXPROX_INSTALL_DIR"
    rm -rf "$dir"; mkdir -p "$dir"
    printf '#!/bin/bash\n' > "$dir/network-watchdog.sh"
    printf '[Unit]\n' > "$dir/network-watchdog.service"
    printf 'x\n' > "$dir/outside-target"
    ln -s "$dir/outside-target" "$dir/a-link"
    chmod 0775 "$dir"; chmod 0666 "$dir/network-watchdog.service"; chmod 0775 "$dir/network-watchdog.sh"

    local saved_deploy_sh="$LOXPROX_DEPLOY_SH"
    if [[ $EUID -eq 0 ]]; then
        # The production state: uid 1000 owns the dir and the hand-copied units.
        chown 1000:1000 "$dir" "$dir/network-watchdog.service" "$dir/network-watchdog.sh"
        chmod 0755 "$dir"
        rm -rf "$LOXPROX_DEPLOY_DIR"
        install_deploy_source >/dev/null 2>&1 && fail "install_deploy_source accepted a uid-1000 parent (control)" \
            || pass "control: install_deploy_source refuses the uid-1000 install dir (the live failure)"
        LOXPROX_DEPLOY_SH="$saved_deploy_sh"
    fi

    _loxprox_secure_install_dir >/dev/null 2>&1 && pass "secure_install_dir returns 0" || fail "secure_install_dir failed"
    [[ "$(stat -c %a "$dir")" == "755" ]] && pass "install dir is 0755" || fail "install dir mode $(stat -c %a "$dir")"
    [[ "$(stat -c %a "$dir/network-watchdog.service")" == "644" ]] && pass "group/world write bit dropped (0666 → 0644)" \
        || fail "file mode $(stat -c %a "$dir/network-watchdog.service")"
    [[ "$(stat -c %a "$dir/network-watchdog.sh")" == "755" ]] && pass "executable kept, group write dropped (0775 → 0755)" \
        || fail "script mode $(stat -c %a "$dir/network-watchdog.sh")"
    [[ -L "$dir/a-link" ]] && pass "symlinks are left alone (never followed)" || fail "symlink was replaced"

    if [[ $EUID -eq 0 ]]; then
        local owners
        owners=$(find "$dir" -xdev -printf '%u:%g\n' | sort -u | tr '\n' ' ')
        [[ "$owners" == "root:root " ]] && pass "install dir and everything in it now root:root" || fail "owners after normalising: $owners"
        rm -rf "$LOXPROX_DEPLOY_DIR"
        install_deploy_source >/dev/null 2>&1 && pass "install_deploy_source succeeds on the normalised dir" \
            || fail "install_deploy_source still refuses"
        [[ "$LOXPROX_DEPLOY_SH" == "$LOXPROX_DEPLOY_DIR/deploy.sh" ]] && pass "config.env path → persisted copy" \
            || fail "LOXPROX_DEPLOY_SH=$LOXPROX_DEPLOY_SH"
        LOXPROX_DEPLOY_SH="$saved_deploy_sh"
    else
        pass "(not root — ownership part runs in the Debian 12 root container job)"
    fi

    # A symlinked install dir is refused outright.
    local real="$MOCK_ROOT/opt/loxprox-real"
    rm -rf "$dir" "$real"; mkdir -p "$real"; ln -s "$real" "$dir"
    _loxprox_secure_install_dir >/dev/null 2>&1 && fail "symlinked install dir accepted" || pass "symlinked install dir refused"
    rm -f "$dir"; rm -rf "$real"; mkdir -p "$dir"

    grep -qE '^[[:space:]]*_loxprox_secure_install_dir \|\| \{' "$PROJECT_DIR/deploy.sh" \
        && pass "main() secures the install dir before installing into it" || fail "main() does not call _loxprox_secure_install_dir"
}

# Item 1: unit files deploy.sh owns are real root-owned files — never written
# through a symlink (cp follows one into its target).
test_unit_symlink_replaced() {
    echo ""
    echo "━━━ _loxprox_install_unit_file() — symlinked unit (2026-10) ━━━"

    mkdir -p "$SYSTEMD_UNIT_DIR" "$LOXPROX_INSTALL_DIR"
    local target="$LOXPROX_INSTALL_DIR/network-watchdog.service" dst="$SYSTEMD_UNIT_DIR/network-watchdog.service"
    local src="$PROJECT_DIR/security-monitoring/network-watchdog.service"
    printf 'OLD-USER-OWNED-COPY\n' > "$target"
    ln -sfn "$target" "$dst"

    # Control: what plain `cp` (the old code) does to a symlinked unit.
    local probe="$MOCK_ROOT/cp-probe.service"
    printf 'OLD\n' > "$MOCK_ROOT/cp-probe-target"; ln -sfn "$MOCK_ROOT/cp-probe-target" "$probe"
    cp "$src" "$probe"
    [[ -L "$probe" ]] && cmp -s "$src" "$MOCK_ROOT/cp-probe-target" \
        && pass "control: cp writes through the symlink into its target" || fail "control: cp did not write through"

    _loxprox_install_unit_file "$src" network-watchdog.service >/dev/null 2>&1
    [[ -f "$dst" && ! -L "$dst" ]] && pass "unit is a regular file now" || fail "unit is still a symlink"
    cmp -s "$src" "$dst" && pass "unit content = repo unit" || fail "unit content differs"
    grep -qx 'OLD-USER-OWNED-COPY' "$target" && pass "the old link target was not written through" || fail "link target modified"
    [[ "$(stat -c %a "$dst")" == "644" ]] && pass "unit mode 0644" || fail "unit mode $(stat -c %a "$dst")"

    # setup_network_watchdog end to end with the mock paths.
    ln -sfn "$target" "$dst"
    printf 'stale\n' > "$LOXPROX_INSTALL_DIR/network-watchdog.sh"
    # Hold the old file open — like a timer-run bash that is executing it.
    # (Comparing inode numbers alone proves nothing: a freed inode is reused.)
    exec 8<"$LOXPROX_INSTALL_DIR/network-watchdog.sh"
    setup_network_watchdog >/dev/null 2>&1
    [[ -f "$dst" && ! -L "$dst" ]] && pass "setup_network_watchdog replaces a symlinked unit" || fail "setup_network_watchdog kept the symlink"
    cmp -s "$PROJECT_DIR/security-monitoring/network-watchdog.sh" "$LOXPROX_INSTALL_DIR/network-watchdog.sh" \
        && pass "watchdog script refreshed" || fail "watchdog script not refreshed"
    [[ "$(cat <&8)" == "stale" ]] \
        && pass "script replaced by a new file — a reader of the old one still sees it intact" \
        || fail "script rewritten in place under an open reader (write-through / running-script hazard)"
    exec 8<&-
    if [[ $EUID -eq 0 ]]; then
        [[ "$(stat -c %U "$LOXPROX_INSTALL_DIR/network-watchdog.sh")" == "root" ]] && pass "installed script owned by root" \
            || fail "installed script owner $(stat -c %U "$LOXPROX_INSTALL_DIR/network-watchdog.sh")"
    fi
    rm -f "$probe" "$MOCK_ROOT/cp-probe-target"
}

# Item 2: every acme.sh call names its home — never $HOME-relative.
test_acme_home_everywhere() {
    echo ""
    echo "━━━ acme.sh --home on every call (2026-10) ━━━"

    local saved_home="$ACME_HOME" saved_tls_dir="$LOXPROX_TLS_DIR" saved_acme_conf="$NGINX_ACME_CONF"
    ACME_HOME="$MOCK_ROOT/acme-home-check"
    LOXPROX_TLS_DIR="$MOCK_ROOT/etc/loxprox/tls"
    mkdir -p "$ACME_HOME" "$LOXPROX_TLS_DIR"
    local calls="$MOCK_ROOT/acme.calls"
    : > "$calls"
    cat > "$ACME_HOME/acme.sh" <<MOCK
#!/bin/bash
# Records every call; a call without "--home $ACME_HOME" is the regression.
printf '%s\\n' "\$*" >> "$calls"
prev=""
for a in "\$@"; do
    [[ "\$prev" == "--home" && "\$a" == "$ACME_HOME" ]] && exit 0
    prev="\$a"
done
echo "NO --home" >> "$calls"
exit 9
MOCK
    chmod +x "$ACME_HOME/acme.sh"
    crontab() { return 1; }

    TLS_DOMAIN="loxprox.example.com"; TLS_ACME_SERVER="letsencrypt"; TLS_ACME_FALLBACK_SERVER=""
    ACME_WEBROOT="$MOCK_ROOT/var/www/acme"; mkdir -p "$ACME_WEBROOT"
    HOME=/ _loxprox_acme_issue >/dev/null 2>&1
    HOME=/ _loxprox_acme_install_cert >/dev/null 2>&1
    HOME=/ _loxprox_ensure_acme_cron >/dev/null 2>&1
    HOME=/ _loxprox_tls_renew >/dev/null 2>&1
    NGINX_ACME_CONF="$MOCK_ROOT/etc/nginx/conf.d/loxprox-acme.conf"; touch "$NGINX_ACME_CONF"
    HOME=/ ENABLE_TLS=false setup_tls >/dev/null 2>&1
    HOME=/ _loxprox_tls_remove >/dev/null 2>&1

    local op
    for op in --issue --install-cert --install-cronjob --renew --remove --uninstall; do
        grep -q -- "^$op " "$calls" && pass "acme.sh $op was called" || fail "acme.sh $op not exercised: $(tr '\n' ';' < "$calls")"
    done
    if grep -q 'NO --home' "$calls"; then
        fail "acme.sh called without --home $ACME_HOME: $(grep -B1 'NO --home' "$calls" | tr '\n' ';')"
    else
        pass "all $(grep -vc 'NO --home' "$calls") acme.sh calls carry --home $ACME_HOME (HOME=/ in the caller)"
    fi

    unset -f crontab
    ACME_HOME="$saved_home"; LOXPROX_TLS_DIR="$saved_tls_dir"; NGINX_ACME_CONF="$saved_acme_conf"
    TLS_DOMAIN=""; TLS_ACME_FALLBACK_SERVER="zerossl"
}

# Item 2: stray /.acme.sh from a HOME-less run is named, not silently ignored.
test_stray_acme_home_warning() {
    echo ""
    echo "━━━ stray acme.sh home warning (2026-10) ━━━"
    local out
    rm -rf "$LOXPROX_STRAY_ACME_HOME"
    out=$(_loxprox_warn_stray_acme_home 2>&1)
    [[ -z "$out" ]] && pass "no stray home → silent" || fail "warned without a stray home: $out"
    mkdir -p "$LOXPROX_STRAY_ACME_HOME"
    out=$(_loxprox_warn_stray_acme_home 2>&1)
    grep -q "Stray acme.sh state at $LOXPROX_STRAY_ACME_HOME" <<<"$out" && pass "stray home named with removal advice" || fail "no warning: $out"
    [[ -d "$LOXPROX_STRAY_ACME_HOME" ]] && pass "stray home left in place (key material is the operator's call)" || fail "stray home deleted"
    rm -rf "$LOXPROX_STRAY_ACME_HOME"
}

# Items 2 + 3: deploy.sh never runs with the launcher's umask or without HOME.
test_umask_and_home() {
    echo ""
    echo "━━━ umask 022 + HOME at deploy.sh start (2026-10) ━━━"
    local out
    out=$(umask 077; unset HOME; bash -c 'source "$1" >/dev/null 2>&1; umask; printf "HOME=%s\n" "${HOME:-<unset>}"' _ "$PROJECT_DIR/deploy.sh")
    grep -qx '0022' <<<"$out" && pass "inherited umask 077 → deploy.sh runs with 0022" || fail "umask after sourcing: $out"
    if [[ $EUID -eq 0 ]]; then
        grep -qx 'HOME=/root' <<<"$out" && pass "root without HOME → HOME=/root" || fail "HOME after sourcing as root: $out"
        out=$(HOME=/ bash -c 'source "$1" >/dev/null 2>&1; printf "HOME=%s\n" "$HOME"' _ "$PROJECT_DIR/deploy.sh")
        grep -qx 'HOME=/root' <<<"$out" && pass "root with HOME=/ → HOME=/root" || fail "HOME=/ not corrected: $out"
    else
        grep -qx 'HOME=<unset>' <<<"$out" && pass "non-root: HOME left alone" || fail "non-root HOME changed: $out"
    fi
    out=$(HOME=/srv/custom bash -c 'source "$1" >/dev/null 2>&1; printf "%s" "$HOME"' _ "$PROJECT_DIR/deploy.sh")
    [[ "$out" == "/srv/custom" ]] && pass "an existing HOME is kept" || fail "existing HOME overwritten: $out"
}

# Item 3: directories deploy.sh owns get their mode even if they exist 0700.
test_dir_modes_with_inherited_umask() {
    echo ""
    echo "━━━ explicit dir modes under umask 077 (2026-10) ━━━"
    local d
    d=$(dirname "$JOURNALD_DROPIN")
    rm -rf "$d"; mkdir -p "$d"; chmod 0700 "$d"; rm -f "$JOURNALD_DROPIN"
    systemctl() { true; }
    ( umask 077; setup_journald >/dev/null 2>&1 )
    [[ "$(stat -c %a "$d")" == "755" ]] && pass "existing 0700 journald.conf.d corrected to 0755" || fail "dir mode $(stat -c %a "$d")"
    [[ "$(stat -c %a "$JOURNALD_DROPIN")" == "644" ]] && pass "drop-in 0644 under umask 077" || fail "drop-in mode $(stat -c %a "$JOURNALD_DROPIN")"
    chmod 0700 "$d"
    ( umask 077; setup_journald >/dev/null 2>&1 )
    [[ "$(stat -c %a "$d")" == "755" ]] && pass "also corrected when the drop-in is already current (no-restart path)" || fail "no-restart path left $(stat -c %a "$d")"
    local fresh="$MOCK_ROOT/fresh-dir/sub"
    ( umask 077; _loxprox_mkdir_mode 0755 "$fresh" )
    [[ "$(stat -c %a "$fresh")" == "755" ]] && pass "_loxprox_mkdir_mode creates 0755 under umask 077" || fail "fresh dir mode $(stat -c %a "$fresh")"
    local mkdirs
    mkdirs=$(grep -nE 'mkdir -p (/etc/nftables\.d|/etc/systemd/system/[a-z.-]+\.d)' "$PROJECT_DIR/deploy.sh" || true)
    [[ -z "$mkdirs" ]] && pass "deploy.sh's drop-in dirs are created with an explicit mode" || fail "plain mkdir -p left: $mkdirs"
}

# Item 4: panel unit — no stop-ordering behind nginx, bounded stop.
test_gui_unit_stop_behaviour() {
    echo ""
    echo "━━━ loxprox-gui.service ordering + stop timeout (2026-10) ━━━"
    rm -f "$GUI_UNIT"
    _loxprox_write_gui_unit
    grep -q '^After=network.target$' "$GUI_UNIT" && pass "After=network.target only" || fail "After= line: $(grep '^After=' "$GUI_UNIT")"
    if grep -q 'nginx\.service' < <(grep -vE '^#' "$GUI_UNIT"); then fail "panel unit still ordered against nginx"; else pass "no ordering against nginx (nginx's stop no longer waits for the panel)"; fi
    grep -q '^TimeoutStopSec=10$' "$GUI_UNIT" && pass "TimeoutStopSec=10" || fail "TimeoutStopSec missing"
}

# Item 5: package checks without `dpkg -l | grep -q`.
test_pkg_installed_helper() {
    echo ""
    echo "━━━ _loxprox_pkg_installed() (2026-10) ━━━"
    dpkg-query() { [[ "$*" == *" nginx" ]] && printf 'install ok installed'; return 0; }
    _loxprox_pkg_installed nginx && pass "installed package detected" || fail "installed package missed"
    _loxprox_pkg_installed qrencode && fail "absent package reported installed" || pass "absent package not installed"
    dpkg-query() { return 1; }
    local left
    left=$(grep -nE '^[^#]*dpkg -l \|' "$PROJECT_DIR/deploy.sh" || true)
    [[ -z "$left" ]] && pass "no 'dpkg -l | grep' left in deploy.sh" || fail "left: $left"
}

# 2026-10 (production): apt-daily.timer held /var/lib/dpkg/lock-frontend and
# the deploy's `apt-get install -y mmdb-bin` failed. A fake apt-get records
# every call's arguments.
test_apt_lock_wait() {
    echo ""
    echo "━━━ _loxprox_apt — waits for the apt / dpkg locks (2026-10) ━━━"
    local calls="$MOCK_ROOT/apt-get.calls" rc out lock_msg
    lock_msg='E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)'
    : > "$calls"
    apt-get() { printf '%s\n' "$*" >> "$calls"; return 0; }
    sleep() { :; }

    _loxprox_apt install -y mmdb-bin >/dev/null 2>&1
    grep -qx -- '-o DPkg::Lock::Timeout=300 install -y mmdb-bin' "$calls" \
        && pass "install waits for the dpkg lock (DPkg::Lock::Timeout=300)" || fail "install args: $(cat "$calls")"

    # A real deploy step: nginx not installed → update + install, both waiting.
    : > "$calls"
    install_nginx >/dev/null 2>&1
    [[ "$(cat "$calls")" == $'-o DPkg::Lock::Timeout=300 update -q\n-o DPkg::Lock::Timeout=300 install -y nginx' ]] \
        && pass "install_nginx: update and install both carry the lock timeout" || fail "install_nginx apt calls: $(tr '\n' ';' < "$calls")"

    # update: the lists lock is not covered by DPkg::Lock::Timeout — retried.
    : > "$calls"
    apt-get() {
        printf '%s\n' "$*" >> "$calls"
        (( $(wc -l < "$calls") < 3 )) && { echo "$lock_msg" >&2; return 100; }
        return 0
    }
    out=$(_loxprox_apt update -q 2>&1); rc=$?
    (( rc == 0 )) && [[ "$(wc -l < "$calls" | tr -d ' ')" == "3" ]] && grep -q 'retrying apt-get update' <<<"$out" \
        && pass "update: held lists lock retried until free (3 calls, rc 0)" || fail "update retry: rc=$rc calls=$(wc -l < "$calls") out=$out"

    # A lock that is never released: bounded by LOXPROX_APT_LOCK_TIMEOUT.
    : > "$calls"
    apt-get() { printf '%s\n' "$*" >> "$calls"; echo "$lock_msg" >&2; return 100; }
    out=$(LOXPROX_APT_LOCK_TIMEOUT=20 _loxprox_apt update -q 2>&1); rc=$?
    (( rc == 100 )) && [[ "$(wc -l < "$calls" | tr -d ' ')" == "3" ]] && grep -qx -- '-o DPkg::Lock::Timeout=20 update -q' "$calls" \
        && pass "update: gives up after LOXPROX_APT_LOCK_TIMEOUT (20 s → 3 tries, apt's rc 100)" || fail "update timeout: rc=$rc calls=$(wc -l < "$calls")"

    # Any other failure (network, bad sources) is not retried.
    : > "$calls"
    apt-get() { printf '%s\n' "$*" >> "$calls"; echo 'E: The repository is not signed.' >&2; return 100; }
    out=$(_loxprox_apt update -q 2>&1); rc=$?
    (( rc == 100 )) && [[ "$(wc -l < "$calls" | tr -d ' ')" == "1" ]] && grep -qF 'not signed' <<<"$out" \
        && pass "update: a non-lock failure returns at once, its message shown" || fail "non-lock failure: rc=$rc calls=$(wc -l < "$calls")"

    unset -f sleep
    apt-get() { true; }
    export -f apt-get
}

# Item 5: test-gateway.sh reads AppSec / acquisition counters exactly.
test_gateway_metric_readers() {
    echo ""
    echo "━━━ test-gateway.sh counter readers (2026-10) ━━━"
    if ! command -v jq >/dev/null 2>&1; then
        pass "(jq not installed here — JSON path skipped)"
    fi
    local out
    # The old reader: field 2 of a cscli table row is the engine NAME.
    out=$(printf '%s\n' '│ appsec-loxone   │ 1.23k     │ 5       │' | awk '/appsec-loxone/ {print $2}')
    [[ "$out" == "appsec-loxone" ]] && pass "control: the old awk \$2 read the engine name, not a count" || fail "control: got '$out'"

    out=$( (source "$PROJECT_DIR/test-gateway.sh"
            cscli() { [[ "$*" == "metrics -o json" ]] && printf '%s' '{"appsec-engine":{"appsec-loxone":{"processed":1234,"blocked":5}},"acquisition":{"file:/var/log/nginx/loxone-access.log":{"reads":987,"parsed":980}}}'; }
            curl() { return 7; }
            printf '%s|%s' "$(_appsec_processed)" "$(_nginx_lines_read)") 2>&1)
    if command -v jq >/dev/null 2>&1; then
        [[ "$out" == "1234|987" ]] && pass "JSON: exact AppSec + access-log counts" || fail "JSON readers: $out"
    fi
    out=$( (source "$PROJECT_DIR/test-gateway.sh"
            cscli() { return 1; }
            curl() { printf '%s\n' '# TYPE cs_appsec_reqs_total counter' \
                       'cs_appsec_reqs_total{appsec_engine="appsec-loxone",source="127.0.0.1"} 41' \
                       'cs_appsec_reqs_total{appsec_engine="appsec-loxone",source="10.0.0.9"} 1' \
                       'cs_filesource_hits_total{source="/var/log/nginx/loxone-access.log"} 77' \
                       'cs_filesource_hits_total{source="/var/log/auth.log"} 5'; }
            printf '%s|%s' "$(_appsec_processed)" "$(_nginx_lines_read)") 2>&1)
    [[ "$out" == "42|77" ]] && pass "Prometheus fallback: exact sums" || fail "Prometheus readers: $out"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; cscli() { return 1; }; curl() { return 7; }
            printf '[%s]' "$(_appsec_processed)") 2>&1)
    [[ "$out" == "[]" ]] && pass "no source → empty (reported as unreadable, never as 0)" || fail "unreadable case: $out"
}

# ── 2026-10 breach hardening ────────────────────────────────────────────────

# The class nginx's `map $uri $loxprox_path_class` gives $1, evaluated from the
# GENERATED site with nginx's map semantics: exact keys first, then the
# regexes in the order written, first match wins, else the default. Every
# regex in that map is ERE-compatible, so [[ =~ ]] (nocasematch for "~*") is a
# faithful model; tests/host-integration.sh (nginx-edge) asks the real nginx.
_path_class() {
    local uri="$1" line key val re exact_hit="" default_class="" i rc nocase
    local -a regexes=() classes=()
    while IFS= read -r line; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        key="${line%%[[:space:]]*}"
        val="${line##*[[:space:]]}"
        val="${val%;}"
        case "$key" in
            default) default_class="$val" ;;
            \"~*)    regexes+=("${key:1:${#key}-2}"); classes+=("$val") ;;
            *)       [[ "$key" == "$uri" ]] && exact_hit="$val" ;;
        esac
    done < <(awk '/^map \$uri \$loxprox_path_class \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    if [[ -n "$exact_hit" ]]; then printf '%s' "$exact_hit"; return 0; fi
    for i in "${!regexes[@]}"; do
        re="${regexes[$i]}"
        nocase=0
        if [[ "$re" == '~*'* ]]; then re="${re:2}"; nocase=1; else re="${re:1}"; fi
        (( nocase )) && shopt -s nocasematch
        rc=1
        [[ "$uri" =~ $re ]] && rc=0
        shopt -u nocasematch
        if (( rc == 0 )); then printf '%s' "${classes[$i]}"; return 0; fi
    done
    printf '%s' "$default_class"
}

test_breach_nginx_classes() {
    echo ""
    echo "━━━ configure_nginx() — path classes, limits, scrub, server_tokens (2026-10) ━━━"

    rm -f "$NGINX_SITE" "$NGINX_MAIN_CONF"
    # 2026-10-21: TRUSTED_SOURCES is nginx's trust list; the whitelist
    # (192.168.1.0/24 and 10.0.0.0/24 here) is ban exemption only.
    local -a saved_trusted=("${TRUSTED_SOURCES[@]}")
    TRUSTED_SOURCES=("192.168.1.0/24" "203.0.113.10")
    UNKNOWN_PATH_MODE=log REMOTE_ADMIN_PATHS=deny configure_nginx >/dev/null 2>&1
    grep -qx 'server_tokens off;' "$NGINX_SITE" && pass "server_tokens off at http level" || fail "server_tokens off missing"
    grep -qx 'variables_hash_max_size 2048;' "$NGINX_SITE" && pass "variables_hash_max_size 2048 at http level" || fail "variables_hash_max_size missing"
    grep -q "^# LOXPROX-SITE-TEMPLATE-VERSION: 9$" "$NGINX_SITE" && pass "site template v9" || fail "site template not v9"

    # Trusted sources: loopback, LAN_SUBNET, TRUSTED_SOURCES — deduplicated.
    local geo
    geo=$(awk '/^geo \$loxprox_lan \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    local net
    for net in 127.0.0.0/8 ::1 192.168.1.0/24 203.0.113.10; do
        grep -qE "^[[:space:]]+${net//./\\.}[[:space:]]+1;" <<<"$geo" && pass "trusted source: $net" || fail "trusted source missing: $net"
    done
    [[ "$(grep -c '192\.168\.1\.0/24' <<<"$geo")" == "1" ]] && pass "LAN_SUBNET listed once although also in TRUSTED_SOURCES" \
                                                            || fail "duplicate geo entry (nginx warns, a wrong value would win)"
    grep -qE '^[[:space:]]+10\.0\.0\.0/24[[:space:]]' <<<"$geo" && fail "whitelist-only 10.0.0.0/24 is trusted by nginx" \
                                                         || pass "whitelist-only entry (10.0.0.0/24) is not trusted by nginx"
    # A whitelist change alone neither reaches the geo nor regenerates the site.
    local params_before
    local -a saved_wl=("${CROWDSEC_WHITELIST_IPS[@]}")
    params_before=$(grep "^$_LOXPROX_SITE_PARAMS_MARKER" "$NGINX_SITE")
    CROWDSEC_WHITELIST_IPS+=("198.51.100.7")
    UNKNOWN_PATH_MODE=log REMOTE_ADMIN_PATHS=deny configure_nginx >/dev/null 2>&1
    grep -q '198\.51\.100\.7' "$NGINX_SITE" && fail "a new whitelist entry reached the site" || pass "a new whitelist entry never reaches the trusted geo"
    [[ "$(grep "^$_LOXPROX_SITE_PARAMS_MARKER" "$NGINX_SITE")" == "$params_before" ]] && pass "…and leaves the site fingerprint unchanged" \
                                                                                    || fail "a whitelist-only change altered the site fingerprint"
    CROWDSEC_WHITELIST_IPS=("${saved_wl[@]}")
    # A TRUSTED_SOURCES change regenerates the site into the geo.
    TRUSTED_SOURCES+=("2001:db8:10::/48")
    UNKNOWN_PATH_MODE=log REMOTE_ADMIN_PATHS=deny configure_nginx >/dev/null 2>&1
    geo=$(awk '/^geo \$loxprox_lan \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    grep -qE '^[[:space:]]+2001:db8:10::/48[[:space:]]+1;' <<<"$geo" && pass "a new TRUSTED_SOURCES entry regenerates the site into the geo" \
                                                                    || fail "TRUSTED_SOURCES change did not reach the geo"
    TRUSTED_SOURCES=("192.168.1.0/24" "203.0.113.10")
    UNKNOWN_PATH_MODE=log REMOTE_ADMIN_PATHS=deny configure_nginx >/dev/null 2>&1

    # Limits: the global ones kept, auth zone and /ws/ connection cap added.
    grep -qE 'limit_req_zone +\$loxprox_auth_key +zone=loxone_auth:10m +rate=3r/s;' "$NGINX_SITE" && pass "auth zone 3r/s" || fail "auth zone missing"
    grep -qE '^ +limit_req +zone=loxone_auth burst=30 nodelay;' "$NGINX_SITE" && pass "auth limit burst 30 nodelay" || fail "auth limit missing"
    grep -qE '^ +limit_req +zone=loxone_req +burst=100 nodelay;' "$NGINX_SITE" && pass "global request limit kept" || fail "global request limit lost"
    grep -qE '"0:1" +\$binary_remote_addr;' "$NGINX_SITE" && pass "auth key only for untrusted sources on auth paths" || fail "auth key map wrong"
    local ws
    ws=$(awk '/^    location \/ws\/ \{/ {on = 1} on {print} on && /^    \}/ {exit}' "$NGINX_SITE")
    grep -qE 'limit_conn loxone_ws_conn 6;' <<<"$ws" && pass "/ws/: 6 sockets per untrusted address" || fail "/ws/ connection cap missing"
    grep -qE 'limit_conn loxone_conn +20;' <<<"$ws" && pass "/ws/ repeats the global per-IP cap" || fail "/ws/ dropped the global per-IP cap"

    # Classes are enforced before AppSec and logged.
    grep -qF 'if ($loxprox_trap)       { return 444; }' "$NGINX_SITE" && pass "trap → 444 (server rewrite phase)" || fail "trap return missing"
    grep -qF 'if ($loxprox_deny = 403) { return 403; }' "$NGINX_SITE" && pass "admin denial → 403" || fail "403 return missing"
    grep -qF 'if ($loxprox_deny = 404) { return 404; }' "$NGINX_SITE" && pass "unknown denial → 404" || fail "404 return missing"
    grep -qF 'error_page 405 = @loxprox_trap;' "$NGINX_SITE" && pass "TRACE/CONNECT 405 → trap" || fail "405 not routed to the trap"
    grep -qF 'access_log /var/log/nginx/loxprox-trap.log    loxone_scrubbed if=$loxprox_trap_logged;' "$NGINX_SITE" \
        && pass "trap log (loxone_scrubbed, if= trap hit of a non-exempt source)" || fail "trap access_log missing"
    grep -qF 'access_log /var/log/nginx/loxprox-unknown.log loxone_scrubbed if=$loxprox_unknown;' "$NGINX_SITE" \
        && pass "unknown log (loxone_scrubbed, if=)" || fail "unknown access_log missing"
    local trap_line appsec_line
    trap_line=$(grep -n 'if (\$loxprox_trap)' "$NGINX_SITE" | cut -d: -f1)
    appsec_line=$(grep -n 'include .*crowdsec-appsec.conf;' "$NGINX_SITE" | cut -d: -f1)
    [[ -n "$trap_line" && -n "$appsec_line" ]] && (( trap_line < appsec_line )) \
        && pass "class checks precede the AppSec include" || fail "class checks not before AppSec ($trap_line vs $appsec_line)"
    # The $loxprox_deny map's own entries: "0:unknown" also keys the
    # $loxprox_unknown log map (→ 1) in every mode.
    local deny_map
    deny_map=$(awk '/^map .* \$loxprox_deny \{$/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    [[ -n "$deny_map" ]] && pass "\$loxprox_deny map found" || fail "\$loxprox_deny map not found in the site"
    grep -qE '^[[:space:]]+"0:admin"[[:space:]]+403;$' <<<"$deny_map" && pass "REMOTE_ADMIN_PATHS=deny → admin denial entry" || fail "admin denial entry missing: $deny_map"
    grep -q '"0:unknown"' <<<"$deny_map" && fail "UNKNOWN_PATH_MODE=log must not deny unknown paths: $deny_map" || pass "UNKNOWN_PATH_MODE=log proxies unknown paths"

    # The classes themselves, read back from the generated map.
    local sample want got bad=0
    while read -r sample want; do
        got=$(_path_class "$sample")
        [[ "$got" == "$want" ]] || { fail "class($sample) = '$got', expected '$want'"; bad=1; }
    done <<'CLASSES'
/.env trap
/api/.env trap
/.git/config trap
/index.php trap
/wp-login.php trap
/wp-admin/ trap
/cgi-bin/luci trap
/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php trap
/HNAP1/ trap
/hnap1 trap
/boaform/admin/formLogin trap
/actuator/health trap
/dev/fsget/log/def.log admin
/jdev/fslist/ admin
/dev/fsdel/x admin
/dev/sys/reboot admin
/jdev/sys/sendwebservice admin
/dev/sys/wsextension/SERIAL/Reboot admin
/dev/sps/restart admin
/dev/sps/enumdev admin
/dev/cfg/ip/192.168.1.5 admin
/dev/task0/name admin
/jdev/cfg/api app
/jdev/cfg/apiKey app
/jdev/sys/getcertificate app
/dev/sys/getcertificate app
/jdev/sys/getkey2/user app
/jdev/sys/fenc/BLOB app
/jdev/sps/io/0b734138-037d-034e-ffff403fb0c34b9e/on app
/jdev/sps/LoxAPPversion3 app
/jdev/sps/enablebinstatusupdate app
/data/LoxAPP3.json app
/stats/statistics.json app
/binstatisticdata/uuid/202610 app
/camimage/uuid app
/ws/rfc6455 app
/resources/favicon/apple-touch-icon.png app
/favicon.ico app
/get app
/ unknown
/robots.txt unknown
/jdev/cfg/version unknown
/crowdsec-appsec internal
CLASSES
    (( bad == 0 )) && pass "43 sample paths land in their class (trap / admin / app / unknown / internal)"

    # F3 + 2026-10: token commands are scrubbed too (B's report: they were not).
    local scrub
    scrub=$(sed -n 's/.*"~^(?<loxsens>\(.*\))" "\${loxsens}<redacted>";.*/\1/p' "$NGINX_SITE")
    scrub="${scrub//\(\?:/(}"
    if [[ -n "$scrub" ]]; then
        for sample in /jdev/sys/authwithtoken/HASH/user /jdev/sys/refreshjwt/HASH/user /jdev/sys/checktoken/HASH/user \
                      /jdev/sys/killtoken/HASH/user /jdev/sys/getjwt/HASH/user/4/uuid/info /dev/sys/getkey2/user \
                      /jdev/sys/getvisusalt/user /jdev/sys/enc/BLOB; do
            [[ "$sample" =~ ^$scrub ]] && pass "scrubbed in every log: $sample" || fail "NOT scrubbed: $sample"
        done
        [[ "/jdev/sys/getcertificate" =~ ^$scrub ]] && fail "scrub map over-matches getcertificate" || pass "non-secret paths stay readable"
    else
        fail "scrub map regex not found in the site"
    fi

    # deny / allow variants regenerate the site (fingerprint).
    UNKNOWN_PATH_MODE=deny REMOTE_ADMIN_PATHS=allow configure_nginx >/dev/null 2>&1
    deny_map=$(awk '/^map .* \$loxprox_deny \{$/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    grep -qE '^[[:space:]]+"0:unknown"[[:space:]]+404;$' <<<"$deny_map" && pass "UNKNOWN_PATH_MODE=deny → local 404 for untrusted sources" || fail "deny mode: no 404 entry: $deny_map"
    grep -q '"0:admin"' <<<"$deny_map" && fail "REMOTE_ADMIN_PATHS=allow still denies admin paths: $deny_map" || pass "REMOTE_ADMIN_PATHS=allow → admin paths proxied"

    # An operator's own server_tokens in nginx.conf wins (nginx rejects two).
    mkdir -p "$(dirname "$NGINX_MAIN_CONF")"
    printf 'http {\n    server_tokens off;\n}\n' > "$NGINX_MAIN_CONF"
    configure_nginx >/dev/null 2>&1
    grep -q '^server_tokens' "$NGINX_SITE" && fail "duplicate server_tokens next to nginx.conf's own" \
                                         || pass "server_tokens already in nginx.conf → the site only comments it"
    grep -qx 'variables_hash_max_size 2048;' "$NGINX_SITE" && pass "nginx.conf without variables_hash_max_size → the site sets it" \
                                                        || fail "variables_hash_max_size missing next to nginx.conf's server_tokens"
    # The same for variables_hash_max_size (v7), and a changed nginx.conf
    # changes the render fingerprint, so the site follows it.
    printf 'http {\n    variables_hash_max_size 4096;\n}\n' > "$NGINX_MAIN_CONF"
    configure_nginx >/dev/null 2>&1
    grep -q '^variables_hash_max_size' "$NGINX_SITE" && fail "duplicate variables_hash_max_size next to nginx.conf's own" \
                                                   || pass "variables_hash_max_size already in nginx.conf → the site only comments it"
    grep -qxF "# variables_hash_max_size: set in $NGINX_MAIN_CONF (nginx rejects a second http-level copy)" "$NGINX_SITE" \
        && pass "…and says where it is set" || fail "variables_hash_max_size comment missing"
    grep -qx 'server_tokens off;' "$NGINX_SITE" && pass "server_tokens off back in the site once nginx.conf drops it" || fail "server_tokens off not restored"
    rm -f "$NGINX_MAIN_CONF"

    # A malformed TRUSTED_SOURCES entry is skipped, not handed to nginx -t
    # (preflight refuses it before; this is the generator's own guard).
    TRUSTED_SOURCES=("192.168.1.0/24" "not-an-address")
    configure_nginx >/dev/null 2>&1
    grep -q 'not-an-address' "$NGINX_SITE" && fail "malformed TRUSTED_SOURCES entry reached the geo block" || pass "malformed TRUSTED_SOURCES entry skipped"
    TRUSTED_SOURCES=("${saved_trusted[@]}")
    rm -f "$NGINX_SITE"
}

test_breach_tls_gate() {
    echo ""
    echo "━━━ TLS block — Host/SNI gate + trap servers (2026-10) ━━━"

    local h1 h2 before after
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF"
    rm -rf "$LOXPROX_TLS_DIR"
    configure_nginx >/dev/null 2>&1
    EXTRA_SERVER_NAMES="alt.example.com" _loxprox_site_enable_tls >/dev/null 2>&1 \
        && pass "enable returns 0" || fail "enable failed"
    grep -qx '    server_name loxprox.example.com alt.example.com;  # LOXPROX-TLS-SERVER-NAMES' "$NGINX_SITE" \
        && pass "real server answers TLS_DOMAIN + EXTRA_SERVER_NAMES only" || fail "gated server_name missing: $(grep server_name "$NGINX_SITE" | head -3 | tr '\n' ';')"
    [[ "$(grep -c 'listen 1080 ssl default_server;' "$NGINX_SITE")" == "1" ]] && pass "one :1080 trap default_server" || fail ":1080 default_server count wrong"
    [[ "$(grep -c '^    listen 1080 ssl;$' "$NGINX_SITE")" == "1" ]] && pass "real server still listen 1080 ssl" || fail "real listen line wrong"
    [[ "$(grep -c 'listen 80 default_server;' "$NGINX_SITE")" == "1" && "$(grep -c 'listen \[::\]:80 default_server;' "$NGINX_SITE")" == "1" ]] \
        && pass ":80 trap default_server (v4 + v6)" || fail ":80 trap default_server missing"
    [[ "$(grep -c '^    access_log /var/log/nginx/loxprox-trap.log loxone_scrubbed if=\$loxprox_trap_server_logged;$' "$NGINX_SITE")" == "2" ]] \
        && pass "both trap servers log to the trap log in loxone_scrubbed (exempt sources excepted)" || fail "trap servers do not log to the trap log"
    # R5: Host/SNI log, written by the two trap servers only (and never read by CrowdSec).
    [[ "$(grep -c '^    access_log /var/log/nginx/loxprox-trap-hosts.log loxprox_trap_hosts if=\$loxprox_trap_server_logged;$' "$NGINX_SITE")" == "2" \
        && "$(grep -c 'loxprox-trap-hosts.log' "$NGINX_SITE")" == "2" ]] \
        && pass "both trap servers (and nothing else) write the trap-hosts log" || fail "trap-hosts access_log count wrong"
    grep -qF "log_format loxprox_trap_hosts '\$time_iso8601 \$remote_addr host=\"\$host\" sni=\"\$ssl_server_name\" '" "$NGINX_SITE" \
        && grep -qF "'\"\$request_method \$loxone_log_uri\" \$status \"\$http_user_agent\"';" "$NGINX_SITE" \
        && pass "loxprox_trap_hosts format: time, client, host, sni, scrubbed request, status, UA" || fail "loxprox_trap_hosts log_format missing or wrong"
    grep -qF 'error_page 497 = @loxprox_trap_497;' "$NGINX_SITE" && [[ "$(grep -c 'error_page 405 = @loxprox_trap;' "$NGINX_SITE")" == "3" ]] \
        && pass "cleartext + foreign Host (497) and 405 → trap" || fail "trap error_page missing"
    [[ "$(grep -c '^    return 444;$' "$NGINX_SITE")" -ge 2 ]] && pass "trap servers answer 444" || fail "trap servers lack return 444"
    grep -qF 'error_page 497 = @loxprox_https_redirect;' "$NGINX_SITE" && grep -qF 'return 301 https://$host:1080$request_uri;' "$NGINX_SITE" \
        && pass "real names keep the 497 → 301 grace redirect" || fail "497 → 301 for the real names lost"
    grep -qF "ssl_certificate     ${LOXPROX_TLS_DIR}/trap-fullchain.pem;" "$NGINX_SITE" && pass "trap uses its own certificate" || fail "trap certificate not referenced"
    if command -v openssl >/dev/null 2>&1; then
        local subject
        subject=$(openssl x509 -noout -subject -in "$LOXPROX_TLS_DIR/trap-fullchain.pem" 2>/dev/null)
        grep -qE 'CN ?= ?invalid' <<<"$subject" && pass "trap certificate is self-signed CN=invalid" || fail "trap certificate missing or wrong CN ($subject)"
        before=$(stat -c %Y "$LOXPROX_TLS_DIR/trap-fullchain.pem" 2>/dev/null)
        sleep 1
        _loxprox_ensure_trap_cert >/dev/null 2>&1
        after=$(stat -c %Y "$LOXPROX_TLS_DIR/trap-fullchain.pem" 2>/dev/null)
        [[ -n "$before" && "$before" == "$after" ]] && pass "trap certificate kept while valid (idempotent)" || fail "trap certificate regenerated needlessly"
    fi
    grep -qE '^[[:space:]]*listen[^;]*default_server' "$NGINX_ACME_CONF" \
        && fail "ACME listener claims default_server next to the trap" || pass "ACME listener rewritten without default_server"
    grep -qF 'server_name loxprox.example.com alt.example.com;' "$NGINX_ACME_CONF" && pass "ACME listener: gateway names only" || fail "ACME listener names wrong"
    h1=$(sha256sum "$NGINX_SITE" | awk '{print $1}')

    _loxprox_site_disable_tls >/dev/null 2>&1
    grep -q 'LOXPROX-TRAP\|LOXPROX-TLS-' "$NGINX_SITE" && fail "markers left after disable" || pass "disable strips the TLS block and the trap servers"
    grep -q 'default_server' "$NGINX_SITE" && fail "a default_server survived disable" || pass "no default_server in plain mode"
    [[ "$(grep -c '^    server_name _;$' "$NGINX_SITE")" == "1" ]] && pass "plain mode: server_name _ (every Host) as before" || fail "server_name _ not restored"
    grep -q '^    listen 1080;$' "$NGINX_SITE" && pass "plain listen restored" || fail "plain listen not restored"

    EXTRA_SERVER_NAMES="alt.example.com" _loxprox_site_enable_tls >/dev/null 2>&1
    h2=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$h1" == "$h2" ]] && pass "enable → disable → enable is byte-identical" || fail "round trip changed the site"

    # A changed name regenerates the site, and the regeneration re-applies the
    # TLS block with it (fingerprint covers the names).
    EXTRA_SERVER_NAMES="other.example.com" configure_nginx >/dev/null 2>&1
    grep -qF 'server_name loxprox.example.com other.example.com;' "$NGINX_SITE" && grep -q 'LOXPROX-TRAP-BEGIN' "$NGINX_SITE" \
        && pass "changed EXTRA_SERVER_NAMES → site regenerated, gate re-applied with the new name" || fail "name change not applied"

    # No name → refuse, untouched.
    configure_nginx >/dev/null 2>&1
    _loxprox_site_disable_tls >/dev/null 2>&1
    h1=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    TLS_DOMAIN="" _loxprox_site_enable_tls >/dev/null 2>&1 && fail "enable accepted an empty TLS_DOMAIN" || pass "enable refuses without TLS_DOMAIN"
    h2=$(sha256sum "$NGINX_SITE" | awk '{print $1}')
    [[ "$h1" == "$h2" ]] && pass "site untouched when refused" || fail "site changed although enable refused"

    local names
    names=$(TLS_DOMAIN="a.example.com" EXTRA_SERVER_NAMES="A.example.com b.example.com" ENABLE_TUNNEL=true \
            TUNNEL_PUBLIC_HOST="relay.example.com" _loxprox_tls_server_names)
    [[ "$names" == "a.example.com b.example.com relay.example.com" ]] && pass "server names deduplicated, tunnel host added" \
                                                                        || fail "server names: '$names'"
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF"
}

test_breach_firewall() {
    echo ""
    echo "━━━ setup_firewall() — IPv6 GeoIP set, nginx egress (2026-10) ━━━"

    rm -rf "$NFTABLES_D_DIR"
    setup_firewall >/dev/null 2>&1
    grep -qF "include \"${NFTABLES_D_DIR}/*.conf\"" "$NFTABLES_CONF" && pass "include follows NFTABLES_D_DIR" || fail "include path wrong"
    grep -qE '^ +ip saddr @geoip_blocklist drop$' "$NFTABLES_CONF" && grep -qE '^ +ip6 saddr @geoip_blocklist6 drop$' "$NFTABLES_CONF" \
        && pass "input: v4 and v6 GeoIP drop rules side by side" || fail "GeoIP v6 drop rule missing"
    local inc="$NFTABLES_D_DIR/99-geoip.conf"
    [[ "$(grep -c '^set geoip_blocklist {' "$inc")" == "1" && "$(grep -c '^set geoip_blocklist6 {' "$inc")" == "1" ]] \
        && pass "placeholder declares both sets once" || fail "placeholder sets wrong: $(grep '^set' "$inc" | tr '\n' ';')"
    local v6decl
    v6decl=$(grep -A2 '^set geoip_blocklist6 {' "$inc")
    grep -q 'type ipv6_addr' <<<"$v6decl" && grep -q 'flags interval' <<<"$v6decl" && pass "v6 set is ipv6_addr, interval" || fail "v6 set type wrong"
    grep -q 'Generated:' "$inc" && fail "placeholder carries 'Generated:' (the monitor would treat it as a real list)" || pass "placeholder is recognisable as one"

    local out
    out=$(awk '/^    chain output \{/ {on = 1} on {print} on && /^    \}/ {exit}' "$NFTABLES_CONF")
    grep -q 'policy accept;' <<<"$out" && pass "output policy stays accept (root egress: acme.sh, apt, CAPI, Discord)" || fail "output policy changed"
    local want n=0 prev=0 cur
    for want in 'oifname "lo" accept comment "loxprox-egress"' \
                'ct state established,related accept comment "loxprox-egress"' \
                'meta skuid "www-data" ip daddr 192.168.1.100 tcp dport 80 accept comment "loxprox-egress"' \
                'meta skuid "www-data" limit rate 6/minute log prefix "loxprox-egress-drop: " comment "loxprox-egress"' \
                'meta skuid "www-data" counter drop comment "loxprox-egress"'; do
        cur=$(grep -nF "$want" <<<"$out" | cut -d: -f1)
        if [[ -n "$cur" ]] && (( cur > prev )); then n=$((n + 1)); prev=$cur; fi
    done
    (( n == 5 )) && pass "output chain: lo, established, www-data → Miniserver only, log, drop — in that order" \
                 || fail "output chain egress rules missing or out of order ($n/5): $out"

    # A pre-2026-10 include declares the v4 set only → the v6 set is appended once.
    printf '%s\n' '# LoxProx — GeoIP blocklist' '# Generated: earlier' 'set geoip_blocklist {' '    type ipv4_addr' \
        '    flags interval' '    elements = { 198.51.100.0/24 }' '}' > "$inc"
    setup_firewall >/dev/null 2>&1
    setup_firewall >/dev/null 2>&1
    [[ "$(grep -c '^set geoip_blocklist6 {' "$inc")" == "1" ]] && pass "old v4-only include: v6 set appended exactly once" || fail "v6 set not appended once"
    grep -q '198.51.100.0/24' "$inc" && pass "old include's v4 elements kept" || fail "v4 elements lost"
    # geoip-block.sh's own file (both sets) is left alone.
    printf '%s\n' '# Generated: now' 'set geoip_blocklist {' '    type ipv4_addr' '    flags interval' '}' \
        'set geoip_blocklist6 {' '    type ipv6_addr' '    flags interval' '}' > "$inc"
    local h1 h2
    h1=$(sha256sum "$inc" | awk '{print $1}')
    setup_firewall >/dev/null 2>&1
    h2=$(sha256sum "$inc" | awk '{print $1}')
    [[ "$h1" == "$h2" ]] && pass "geoip-block.sh's two-set include untouched" || fail "two-set include was modified"
}

test_breach_crowdsec() {
    echo ""
    echo "━━━ CrowdSec — scenarios, acquisition, profiles, retention, simulation (2026-10) ━━━"

    local saved_backup="$BACKUP_DIR" calls="$MOCK_ROOT/cscli.calls" out rc
    BACKUP_DIR="$MOCK_ROOT/root/loxprox-backup-cs"
    rm -rf "$BACKUP_DIR" "$CROWDSEC_DIR"
    mkdir -p "$BACKUP_DIR" "$CROWDSEC_DIR"
    printf '%s\n' 'name: default_ip_remediation' 'filters:' ' - Alert.Remediation == true && Alert.GetScope() == "Ip"' \
        'decisions:' ' - type: ban' '   duration: 4h' 'on_success: break' > "$CROWDSEC_PROFILES"
    : > "$calls"
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path"
    cscli() {
        printf '%s\n' "$*" >> "$calls"
        if [[ "$1 $2" == "simulation status" ]]; then
            printf '%s\n' "global simulation: disabled" "Scenarios in simulation mode :"
            local s; for s in $_CS_SIM_LIST; do printf '  - %s\n' "$s"; done
        fi
        return 0
    }

    out=$(UNKNOWN_PATH_MODE=log _loxprox_configure_crowdsec_bans 2>&1) && pass "ban configuration written (rc 0)" || fail "ban configuration failed: $out"
    local f
    for f in loxprox-scanner-trap.yaml loxprox-unknown-path.yaml loxprox-auth-bf.yaml; do
        cmp -s "$PROJECT_DIR/crowdsec/scenarios/$f" "$CROWDSEC_SCENARIO_DIR/$f" && pass "scenario installed: $f" || fail "scenario not installed: $f"
    done
    cmp -s "$PROJECT_DIR/crowdsec/acquis.d/loxprox.yaml" "$CROWDSEC_LOXPROX_ACQUIS" && pass "acquis.d/loxprox.yaml installed" || fail "acquisition not installed"

    [[ "$(awk '/^name:/ {printf "%s ", $2}' "$CROWDSEC_PROFILES")" == "loxprox_hard_ip default_ip_remediation default_range_remediation " ]] \
        && pass "profiles: loxprox_hard_ip first, then the default ip / range profiles" || fail "profile order wrong: $(grep '^name:' "$CROWDSEC_PROFILES" | tr '\n' ' ')"
    grep -qF "Alert.GetScenario() matches \"${BAN_HARD_SCENARIOS}\"" "$CROWDSEC_PROFILES" && pass "HARD profile matches BAN_HARD_SCENARIOS" || fail "HARD regex not in the profile"
    grep -qF "Alert.GetScope() == \"Ip\" && Alert.GetScenario()" "$CROWDSEC_PROFILES" && pass "HARD profile is Ip-scoped, remediation only" || fail "HARD profile filter wrong"
    [[ "$(awk '/duration:/ {printf "%s ", $2}' "$CROWDSEC_PROFILES")" == "168h 24h 24h " ]] \
        && pass "first HARD duration 168h, first SOFT 24h" || fail "durations: $(awk '/duration:/ {printf "%s ", $2}' "$CROWDSEC_PROFILES")"
    [[ "$(grep -c '^on_success: break$' "$CROWDSEC_PROFILES")" == "3" ]] && pass "every profile on_success: break" || fail "on_success: break missing"
    grep -q 'duration: 4h' "$CROWDSEC_PROFILES.loxprox-orig" && pass "package profiles.yaml kept once as .loxprox-orig" || fail "original profiles not kept"
    grep -qx '    max_age: 400d' "$CROWDSEC_CONFIG_LOCAL" && grep -qx '    max_items: 100000' "$CROWDSEC_CONFIG_LOCAL" \
        && pass "config.yaml.local: flush max_age 400d, max_items 100000" || fail "config.yaml.local wrong"
    grep -qx 'simulation enable loxprox/auth-bf loxprox/unknown-path' "$calls" && pass "log mode: auth-bf and unknown-path in simulation" \
                                                                           || fail "simulation calls: $(tr '\n' ';' < "$calls")"
    grep -q 'NOT confirmed' <<<"$out" && fail "flagged although cscli lists both" || pass "simulation verified via cscli simulation status"
    # TRAP_BAN_MODE=ban (default): scanner-trap is taken OUT of simulation.
    grep -qx 'simulation disable loxprox/scanner-trap' "$calls" && ! grep -q 'enable.*loxprox/scanner-trap' "$calls" \
        && pass "TRAP_BAN_MODE=ban: scanner-trap leaves simulation (bans)" || fail "ban-mode calls: $(tr '\n' ';' < "$calls")"

    # TRAP_BAN_MODE=observe: scanner-trap joins the simulated scenarios in the
    # same pre-restart call, and is read back like the others.
    : > "$calls"
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path loxprox/scanner-trap"
    out=$(UNKNOWN_PATH_MODE=log TRAP_BAN_MODE=observe _loxprox_configure_crowdsec_bans 2>&1)
    grep -qx 'simulation enable loxprox/auth-bf loxprox/unknown-path loxprox/scanner-trap' "$calls" \
        && ! grep -q 'disable loxprox/scanner-trap' "$calls" \
        && pass "TRAP_BAN_MODE=observe: scanner-trap in simulation (alerts, no ban)" || fail "observe-mode calls: $(tr '\n' ';' < "$calls")"
    grep -q 'NOT confirmed' <<<"$out" && fail "observe mode: verified scenario reported missing" || pass "observe mode: read back via cscli simulation status"
    grep -q 'TRAP_BAN_MODE=observe: trap hits are logged and alerted, NOT banned' <<<"$out" \
        && pass "observe mode is announced in the deploy output" || fail "observe mode not announced"
    : > "$calls"
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path"
    out=$(UNKNOWN_PATH_MODE=log TRAP_BAN_MODE=observe _loxprox_configure_crowdsec_bans 2>&1); rc=$?
    # R4 fail safe: unconfirmed → the scenario is removed, the step degraded.
    grep -q 'Simulation for loxprox/scanner-trap NOT confirmed' <<<"$out" && (( rc == 1 )) \
        && [[ ! -e "$CROWDSEC_SCENARIO_DIR/loxprox-scanner-trap.yaml" && -e "$CROWDSEC_SCENARIO_DIR/loxprox-auth-bf.yaml" ]] \
        && pass "observe mode, scanner-trap not confirmed simulated: its scenario removed (cannot ban), rc 1" \
        || fail "unconfirmed observe simulation (rc=$rc): $(ls "$CROWDSEC_SCENARIO_DIR")"
    : > "$calls"
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path loxprox/scanner-trap"
    out=$(UNKNOWN_PATH_MODE=log TRAP_BAN_MODE=ban _loxprox_configure_crowdsec_bans 2>&1)
    grep -q 'TRAP_BAN_MODE=ban, but cscli still lists loxprox/scanner-trap in simulation' <<<"$out" \
        && pass "ban mode: a scanner-trap still in simulation is warned about" || fail "lingering trap simulation not reported"
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path"

    # Second run: the .loxprox-orig copy stays the package's.
    UNKNOWN_PATH_MODE=log _loxprox_configure_crowdsec_bans >/dev/null 2>&1
    grep -q 'duration: 4h' "$CROWDSEC_PROFILES.loxprox-orig" && pass "re-run keeps the original copy" || fail "re-run overwrote .loxprox-orig"

    # deny mode: unknown-path bans; a scenario cscli does not list is flagged.
    : > "$calls"
    _CS_SIM_LIST=""
    out=$(UNKNOWN_PATH_MODE=deny PROGRESSIVE_BAN_WINDOW_DAYS=400 BAN_HARD_LADDER="7d 90d" _loxprox_configure_crowdsec_bans 2>&1)
    grep -qx 'simulation disable loxprox/unknown-path' "$calls" && grep -qx 'simulation enable loxprox/auth-bf' "$calls" \
        && pass "deny mode: unknown-path leaves simulation, auth-bf stays" || fail "deny-mode simulation calls: $(tr '\n' ';' < "$calls")"
    grep -q 'Simulation for loxprox/auth-bf NOT confirmed' <<<"$out" && [[ ! -e "$CROWDSEC_SCENARIO_DIR/loxprox-auth-bf.yaml" ]] \
        && [[ -e "$CROWDSEC_SCENARIO_DIR/loxprox-unknown-path.yaml" ]] \
        && pass "deny mode, auth-bf not confirmed simulated: only auth-bf removed (unknown-path may ban here)" || fail "missing simulation not handled"
    # What this run (window 400 days, HARD ladder 7d) wrote — read before the
    # next run rewrites both files with the defaults.
    grep -qx '   duration: 168h' "$CROWDSEC_PROFILES" && pass "7d ladder → Go duration 168h in the profile" || fail "d-ladder not converted"
    grep -qx '    max_age: 435d' "$CROWDSEC_CONFIG_LOCAL" && pass "window 400 days → alert history 435 days" \
        || fail "max_age not raised with the window: $(grep 'max_age:' "$CROWDSEC_CONFIG_LOCAL")"
    _CS_SIM_LIST="loxprox/unknown-path"
    out=$(UNKNOWN_PATH_MODE=log _loxprox_configure_crowdsec_bans 2>&1); rc=$?
    if (( rc == 1 )) && grep -q 'error\|ERROR' <<<"$out" && grep -q 'Simulation for loxprox/auth-bf NOT confirmed' <<<"$out" \
            && [[ ! -e "$CROWDSEC_SCENARIO_DIR/loxprox-auth-bf.yaml" ]] \
            && [[ -e "$CROWDSEC_SCENARIO_DIR/loxprox-unknown-path.yaml" && -e "$CROWDSEC_SCENARIO_DIR/loxprox-scanner-trap.yaml" ]]; then
        pass "R4: fake cscli not listing auth-bf → error naming it, its file removed before any restart, rc 1 (degraded)"
    else
        fail "R4 fail safe (rc=$rc): $(ls "$CROWDSEC_SCENARIO_DIR"); $out"
    fi
    _CS_SIM_LIST="loxprox/auth-bf loxprox/unknown-path"
    BAN_HARD_LADDER="x 90d" _loxprox_configure_crowdsec_bans >/dev/null 2>&1 && fail "bad ladder accepted" || pass "bad first ladder value refused"

    # A stock acquis.yaml with the nginx glob is reported (double reading).
    # 2026-10-21: the check moved to _loxprox_dedupe_crowdsec_acquisition,
    # which configure_crowdsec runs right after this function.
    printf '%s\n' 'filenames:' '  - /var/log/nginx/*.log' 'labels:' '  type: nginx' > "$CROWDSEC_DIR/acquis.yaml"
    out=$(_loxprox_dedupe_crowdsec_acquisition 2>&1)
    grep -q 'read twice' <<<"$out" && pass "acquis.yaml /var/log/nginx/* glob reported (events would count double)" || fail "double acquisition not reported"
    rm -f "$CROWDSEC_DIR/acquis.yaml"

    # Rollback puts this run's files back: profiles from the run's backup,
    # files that did not exist before removed.
    rm -rf "$BACKUP_DIR" "$CROWDSEC_SCENARIO_DIR" "$CROWDSEC_LOXPROX_ACQUIS" "$CROWDSEC_CONFIG_LOCAL"
    mkdir -p "$BACKUP_DIR"
    cp "$CROWDSEC_PROFILES.loxprox-orig" "$CROWDSEC_PROFILES"
    _loxprox_configure_crowdsec_bans >/dev/null 2>&1
    _loxprox_crowdsec_rollback_bans && pass "rollback runs" || fail "rollback reported nothing to do"
    grep -q 'duration: 4h' "$CROWDSEC_PROFILES" && ! grep -q LOXPROX-MANAGED "$CROWDSEC_PROFILES" \
        && pass "rollback restored the previous profiles.yaml" || fail "profiles not restored"
    [[ ! -e "$CROWDSEC_CONFIG_LOCAL" && ! -e "$CROWDSEC_LOXPROX_ACQUIS" && ! -e "$CROWDSEC_SCENARIO_DIR/loxprox-auth-bf.yaml" ]] \
        && pass "rollback removed files that did not exist before" || fail "rollback left new files behind"
    _loxprox_crowdsec_rollback_bans && fail "second rollback claimed work" || pass "nothing left to roll back"

    unset -f cscli
    unset _CS_SIM_LIST
    BACKUP_DIR="$saved_backup"
}

test_breach_sshd() {
    echo ""
    echo "━━━ SSH drop-in — PermitRootLogin no, AllowUsers (2026-10) ━━━"

    # A synthetic account database: admin (sudo, key, bash), plain (key,
    # bash, no sudo), svc (sudo, key, nologin), nokey (sudo, bash, no key),
    # lockedpw (sudo group, key, bash, locked password — sudo can't let it in
    # unless a NOPASSWD rule exists; 2026-11 release review).
    local pw="$MOCK_ROOT/ssh-passwd" home="$MOCK_ROOT/ssh-home" u
    : > "$pw"
    for u in admin plain svc nokey lockedpw; do
        mkdir -p "$home/$u/.ssh"
        printf '%s:x:%d:%d::%s:%s\n' "$u" $((1000 + ${#u})) $((1000 + ${#u})) "$home/$u" \
            "$([[ "$u" == svc ]] && echo /usr/sbin/nologin || echo /bin/bash)" >> "$pw"
        [[ "$u" == nokey ]] || printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYFORTESTSONLY %s@ci\n' "$u" > "$home/$u/.ssh/authorized_keys"
    done
    local saved_pw="$LOXPROX_PASSWD_FILE"
    LOXPROX_PASSWD_FILE="$pw"
    getent() {
        case "$1" in
            passwd) grep "^$2:" "$pw" ;;
            shadow) [[ "$2" == lockedpw || "$2" == root ]] && echo "$2:!:20000:0:99999:7:::" \
                        || printf '%s:$y$j9T$mockhashformock:20000:0:99999:7:::\n' "$2" ;;
            *) return 2 ;;
        esac
    }
    id() { case "$2" in admin|svc|nokey|lockedpw) echo "$2 sudo" ;; *) echo "$2" ;; esac; }
    # sudo -l -U: a NOPASSWD rule only for the account named in _MOCK_NOPASSWD.
    sudo() { [[ -n "${_MOCK_NOPASSWD:-}" && " $* " == *" -U $_MOCK_NOPASSWD "* ]] && echo "    (ALL : ALL) NOPASSWD: ALL"; return 0; }

    SSH_ALLOW_USERS="" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -qx 'PermitRootLogin no' "$SSHD_DROPIN" && pass "HARD: PermitRootLogin no (admin: key + login shell + sudo)" || fail "HARD: PermitRootLogin not 'no'"
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "AllowUsers written with SSH_ALLOW_USERS empty" || pass "SSH_ALLOW_USERS empty → no AllowUsers"
    grep -qx 'PasswordAuthentication no' "$SSHD_DROPIN" && pass "HARD keeps key-only auth" || fail "PasswordAuthentication changed"

    # (a) the keyed account must be able to become root.
    rm -f "$home/admin/.ssh/authorized_keys"
    SSH_ALLOW_USERS="" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -qx 'PermitRootLogin prohibit-password' "$SSHD_DROPIN" \
        && pass "keys only on a non-sudo (plain), a nologin (svc) and a locked-password sudo account (lockedpw) → prohibit-password (no lockout)" \
        || fail "root login switched off with no sudo-capable keyed account"
    # Group membership is not enough: lockedpw passes once sudo has a NOPASSWD rule for it.
    _MOCK_NOPASSWD=lockedpw SSH_ALLOW_USERS="" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -qx 'PermitRootLogin no' "$SSHD_DROPIN" \
        && pass "locked password + NOPASSWD: ALL → can become root → PermitRootLogin no" \
        || fail "NOPASSWD sudo account not accepted: $(grep PermitRootLogin "$SSHD_DROPIN")"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYFORTESTSONLY admin@ci\n' > "$home/admin/.ssh/authorized_keys"

    SSH_ALLOW_USERS="admin backup@192.168.1.0/24" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -qx 'AllowUsers admin backup@192.168.1.0/24' "$SSHD_DROPIN" && pass "AllowUsers written verbatim" || fail "AllowUsers line wrong: $(grep AllowUsers "$SSHD_DROPIN")"
    grep -qx 'PermitRootLogin no' "$SSHD_DROPIN" && pass "…with root login off (admin is listed, keyed, sudo)" || fail "listed sudo admin did not allow PermitRootLogin no"
    # AllowUsers keeps root out too: listing only accounts that cannot become
    # root would leave no way to administer the box (2026-11 release review).
    SSH_ALLOW_USERS="plain" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    ! grep -q '^AllowUsers' "$SSHD_DROPIN" && grep -qx 'PermitRootLogin no' "$SSHD_DROPIN" \
        && pass "HARD: AllowUsers refused for a non-sudo account (root would be shut out); admin keeps root login off" \
        || fail "AllowUsers plain: $(grep -E 'AllowUsers|PermitRootLogin' "$SSHD_DROPIN" | tr '\n' ' ')"
    SSH_ALLOW_USERS="lockedpw" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "HARD: AllowUsers for a sudo-group account sudo cannot let in" \
        || pass "HARD: AllowUsers refused for a locked-password sudo account without NOPASSWD"
    SSH_ALLOW_USERS="plain" _loxprox_write_soft_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "SOFT: AllowUsers for a non-sudo account (root shut out)" \
        || pass "SOFT: AllowUsers refused for a non-sudo account"
    # root listed: it must be able to log in itself (key; SOFT also a usable password).
    local saved_rootkeys="$LOXPROX_ROOT_AUTH_KEYS"
    LOXPROX_ROOT_AUTH_KEYS="$MOCK_ROOT/ssh-root-authorized_keys"
    printf 'root:x:0:0::%s/root:/bin/bash\n' "$home" >> "$pw"
    rm -f "$LOXPROX_ROOT_AUTH_KEYS"
    SSH_ALLOW_USERS="root" _loxprox_write_soft_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "SOFT: AllowUsers root with a locked root password and no root key (lockout)" \
        || pass "SOFT: AllowUsers root refused when root has neither a usable password nor a key"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYFORTESTSONLY root@ci\n' > "$LOXPROX_ROOT_AUTH_KEYS"
    SSH_ALLOW_USERS="root" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -qx 'AllowUsers root' "$SSHD_DROPIN" && grep -qx 'PermitRootLogin prohibit-password' "$SSHD_DROPIN" \
        && pass "HARD: AllowUsers root with a root key → root keeps key login (prohibit-password)" \
        || fail "AllowUsers root (keyed): $(grep -E 'AllowUsers|PermitRootLogin' "$SSHD_DROPIN" | tr '\n' ' ')"
    rm -f "$LOXPROX_ROOT_AUTH_KEYS"
    LOXPROX_ROOT_AUTH_KEYS="$saved_rootkeys"

    SSH_ALLOW_USERS="ghost" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "AllowUsers for a non-existent account (lockout)" || pass "AllowUsers refused: no listed account exists"
    # (b) a login shell is required in both modes.
    SSH_ALLOW_USERS="svc" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "HARD: AllowUsers for a nologin account" || pass "HARD: AllowUsers refused for a nologin account"
    SSH_ALLOW_USERS="svc" _loxprox_write_soft_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "SOFT: AllowUsers for a nologin account" || pass "SOFT: AllowUsers refused for a nologin account"
    SSH_ALLOW_USERS="nokey" _loxprox_write_hard_ssh_drop_in >/dev/null 2>&1
    grep -q '^AllowUsers' "$SSHD_DROPIN" && fail "AllowUsers although no listed account has a key (key-only lockout)" || pass "HARD: AllowUsers refused: no listed account has a key"

    SSH_ALLOW_USERS="nokey" _loxprox_write_soft_ssh_drop_in >/dev/null 2>&1
    grep -qx 'AllowUsers nokey' "$SSHD_DROPIN" && pass "SOFT mode writes AllowUsers for a password account with a login shell" || fail "SOFT mode lost AllowUsers"
    grep -qx 'PermitRootLogin yes' "$SSHD_DROPIN" && pass "SOFT mode keeps root password login (only way in)" || fail "SOFT mode PermitRootLogin changed"

    # (c) --finalize-ssh loads deploy.conf, so SSH_ALLOW_USERS applies there too.
    local finalize
    finalize=$(awk '/if \[\[ "\$\{1:-\}" == "--finalize-ssh" \]\]; then/ {on = 1} on {print} on && /^    fi$/ {exit}' "$PROJECT_DIR/deploy.sh")
    grep -q '_loxprox_load_config' <<<"$finalize" && grep -q '_loxprox_validate_hardening_config' <<<"$finalize" \
        && pass "--finalize-ssh loads and validates deploy.conf before setup_ssh_hardening" || fail "--finalize-ssh ignores deploy.conf: $finalize"

    unset -f getent id sudo
    LOXPROX_PASSWD_FILE="$saved_pw"
    rm -f "$SSHD_DROPIN"
}

test_breach_unattended_upgrades() {
    echo ""
    echo "━━━ setup_unattended_upgrades() — Origins-Pattern (2026-10) ━━━"

    setup_unattended_upgrades >/dev/null 2>&1
    local uu="$UNATTENDED_UPGRADES_CONF"
    # shellcheck disable=SC2016  # literal ${distro_codename} expected in the file
    grep -qF '"origin=Debian,codename=${distro_codename},label=Debian";' "$uu" && pass "main archive by codename + label" || fail "main archive pattern missing"
    # shellcheck disable=SC2016
    grep -qF '"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";' "$uu" && pass "security archive by codename + label" || fail "security pattern missing"
    grep -q '^Unattended-Upgrade::Allowed-Origins' "$uu" && fail "archive-based Allowed-Origins still active" || pass "no Allowed-Origins (archive match missed oldstable-security)"
    local patterns
    patterns=$(awk '/^Unattended-Upgrade::Origins-Pattern/,/^\};/' "$uu")
    grep -qi 'crowdsec\|packagecloud' <<<"$patterns" \
        && fail "CrowdSec repository in the unattended origins" || pass "CrowdSec repository not upgraded unattended"
    grep -qx 'Unattended-Upgrade::Automatic-Reboot-Time "03:00";' "$uu" && grep -qx 'Unattended-Upgrade::Remove-Unused-Dependencies "true";' "$uu" \
        && pass "other settings kept" || fail "other u-u settings lost"
    [[ -f "$(dirname "$uu")/20auto-upgrades" ]] && pass "20auto-upgrades next to it" || fail "20auto-upgrades missing"
}

test_breach_runtime_config() {
    echo ""
    echo "━━━ write_runtime_config() — new keys reach config.env (2026-10) ━━━"

    write_runtime_config >/dev/null 2>&1
    local key back
    local -a missing=()
    for key in ENABLE_TLS TLS_DOMAIN EXTRA_SERVER_NAMES UNKNOWN_PATH_MODE TRAP_BAN_MODE REMOTE_ADMIN_PATHS BAN_HARD_LADDER \
               BAN_SOFT_LADDER BAN_HARD_SCENARIOS PROGRESSIVE_BAN_WINDOW_DAYS SESSION_ALERT_ENABLED AUTH_RATE_ALERT_PER_CYCLE \
               SSH_ALLOW_USERS GEOIP_IPV6_ENABLED GEOIP_URL_BASE6 ASN_LEARNING_DAYS SEC_UPDATE_MAX_AGE_DAYS TRAP_EXEMPT_IPS; do
        grep -q "^${key}=\"" "$GATEWAY_CONFIG_FILE" || missing+=("$key")
    done
    (( ${#missing[@]} == 0 )) && pass "config.env carries all 18 hardening keys" || fail "config.env lacks: ${missing[*]}"
    grep -qx 'TRAP_BAN_MODE="ban"' "$GATEWAY_CONFIG_FILE" && pass "TRAP_BAN_MODE defaults to ban" || fail "TRAP_BAN_MODE default wrong"
    TRAP_BAN_MODE=observe write_runtime_config >/dev/null 2>&1
    # shellcheck source=/dev/null
    back=$(set +u; source "$GATEWAY_CONFIG_FILE"; printf '%s' "$TRAP_BAN_MODE")
    [[ "$back" == "observe" ]] && pass "TRAP_BAN_MODE=observe round-trips through config.env" || fail "TRAP_BAN_MODE in config.env: '$back'"
    write_runtime_config >/dev/null 2>&1
    # shellcheck source=/dev/null
    back=$(set +u; source "$GATEWAY_CONFIG_FILE"; printf '%s' "$BAN_HARD_SCENARIOS")
    [[ "$back" == "$_LOXPROX_HARD_SCENARIOS_DEFAULT" ]] && pass "BAN_HARD_SCENARIOS survives sourcing config.env unchanged" \
                                                      || fail "BAN_HARD_SCENARIOS changed by sourcing: $back"
    back=$(awk -F= '/^BAN_HARD_SCENARIOS=/ {sub(/^BAN_HARD_SCENARIOS=/, ""); gsub(/^"|"$/, ""); print}' "$GATEWAY_CONFIG_FILE")
    [[ "$back" == "$_LOXPROX_HARD_SCENARIOS_DEFAULT" ]] && pass "…and a KEY=\"value\" reader (progressive-ban.py) gets it verbatim" \
                                                      || fail "line-parsed BAN_HARD_SCENARIOS differs: $back"
    grep -qx 'AUTH_RATE_ALERT_PER_CYCLE="20"' "$GATEWAY_CONFIG_FILE" && grep -qx 'PROGRESSIVE_BAN_WINDOW_DAYS="365"' "$GATEWAY_CONFIG_FILE" \
        && pass "contract defaults (20 / 365)" || fail "defaults wrong in config.env"
}

test_breach_validation() {
    echo ""
    echo "━━━ _loxprox_validate_hardening_config() (2026-10) ━━━"

    _loxprox_validate_hardening_config >/dev/null 2>&1 && pass "defaults validate" || fail "defaults rejected"
    local line case_ ok rc
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        # The verdict follows the LAST "|": a value may contain "|" itself
        # (regex alternation). A case that does not parse as shell is a
        # harness error, never a silent run on the defaults.
        ok=${line##*"|"} case_=${line%"|"*}
        ( eval "$case_" || exit 99; _loxprox_validate_hardening_config >/dev/null 2>&1 ); rc=$?
        if (( rc == 99 )); then
            fail "harness: case is not valid shell: $case_"
        elif (( rc == 0 )); then
            [[ "$ok" == "ok" ]] && pass "accepted: $case_" || fail "accepted although invalid: $case_"
        else
            [[ "$ok" == "bad" ]] && pass "rejected: $case_" || fail "rejected although valid: $case_"
        fi
    done <<'CASES'
UNKNOWN_PATH_MODE=DENY|ok
UNKNOWN_PATH_MODE=block|bad
TRAP_BAN_MODE=Observe|ok
TRAP_BAN_MODE=ban|ok
TRAP_BAN_MODE=warn|bad
TRAP_BAN_MODE=""|bad
REMOTE_ADMIN_PATHS=maybe|bad
EXTRA_SERVER_NAMES="a.example.com *.b.example.com"|ok
EXTRA_SERVER_NAMES="a.example.com;evil"|bad
EXTRA_SERVER_NAMES=".example.com"|ok
EXTRA_SERVER_NAMES="www.example.*"|ok
EXTRA_SERVER_NAMES="mail.*"|ok
EXTRA_SERVER_NAMES="192.168.1.50"|ok
EXTRA_SERVER_NAMES="home-1.example.net"|ok
EXTRA_SERVER_NAMES="*"|bad
EXTRA_SERVER_NAMES="a*b.example.com"|bad
EXTRA_SERVER_NAMES="*example.com"|bad
EXTRA_SERVER_NAMES="*.*"|bad
GUI_HOSTS=""|ok
GUI_HOSTS="panel.home.example panel"|ok
GUI_HOSTS="192.168.1.50 2001:db8::5"|ok
GUI_HOSTS="*.home.example"|bad
GUI_HOSTS="panel.home.example:1081"|bad
GUI_HOSTS="[2001:db8::5]"|bad
GUI_HOSTS="panel;evil"|bad
GUI_HOSTS="panel,other"|bad
EXTRA_SERVER_NAMES="example"|bad
EXTRA_SERVER_NAMES="-bad.example.com"|bad
EXTRA_SERVER_NAMES="a..example.com"|bad
EXTRA_SERVER_NAMES="."|bad
EXTRA_SERVER_NAMES="*.example.*"|bad
BAN_HARD_LADDER="7d 90d 365d"|ok
BAN_HARD_LADDER="7 days"|bad
BAN_SOFT_LADDER=""|bad
BAN_HARD_SCENARIOS='^(crowdsecurity/(?=x).+)$'|bad
BAN_HARD_SCENARIOS='^(a`id`)$'|bad
BAN_HARD_SCENARIOS='^(a$(id))$'|bad
BAN_HARD_SCENARIOS='^(a$HOME)$'|bad
BAN_HARD_SCENARIOS='^(?:loxprox/scanner-trap|crowdsecurity/vpatch-.+)$'|ok
BAN_HARD_SCENARIOS='^(?!crowdsecurity/http-probing)(loxprox/.+|crowdsecurity/.+)$'|bad
PROGRESSIVE_BAN_WINDOW_DAYS=0|bad
AUTH_RATE_ALERT_PER_CYCLE=lots|bad
SESSION_ALERT_ENABLED=maybe|bad
SSH_ALLOW_USERS='admin "root"'|bad
SSH_ALLOW_USERS="admin backup@192.168.1.0/24"|ok
GEOIP_URL_BASE6="http://example.com/v6"|bad
TRAP_EXEMPT_IPS=()|ok
TRAP_EXEMPT_IPS=("203.0.113.10")|ok
TRAP_EXEMPT_IPS=("203.0.113.0/24" "2001:db8:10::/48" "2001:db8::7")|ok
TRAP_EXEMPT_IPS=("not-an-address")|bad
TRAP_EXEMPT_IPS=("203.0.113.300")|bad
TRAP_EXEMPT_IPS=("203.0.113.0/33")|bad
TRAP_EXEMPT_IPS=("2001:db8::/129")|bad
TRAP_EXEMPT_IPS=('203.0.113.10";id;"')|bad
TRAP_EXEMPT_IPS=("203.0.113.10 198.51.100.7")|bad
TRAP_EXEMPT_IPS=("")|bad
TRAP_EXEMPT_IPS=("192.168.1.0/24")|bad
TRAP_EXEMPT_IPS=("203.0.113.10" "10.0.0.0/24")|bad
TRAP_EXEMPT_IPS=("::1")|bad
TRUSTED_SOURCES=("203.0.113.10"); TRAP_EXEMPT_IPS=("203.0.113.10")|bad
TRUSTED_SOURCES=("203.0.113.10")|ok
TRUSTED_SOURCES=("192.168.2.0/24" "fd00:10::/48" "203.0.113.10")|ok
TRUSTED_SOURCES=("not-an-address")|bad
TRUSTED_SOURCES=("203.0.113.10;")|bad
TRUSTED_SOURCES=("198.51.100.0/23")|bad
TRUSTED_SOURCES=("10.0.0.0/8")|bad
TRUSTED_SOURCES=("2001:db8::/32")|bad
TRUSTED_SOURCES=("198.51.100.0/23"); TRUSTED_SOURCES_ALLOW_WIDE=true|ok
TRUSTED_SOURCES_ALLOW_WIDE=maybe|bad
CASES
    if command -v python3 >/dev/null 2>&1; then
        ( BAN_HARD_SCENARIOS='^(unclosed$'; _loxprox_validate_hardening_config >/dev/null 2>&1 ) \
            && fail "unbalanced regex accepted" || pass "unbalanced regex rejected (Python re compile)"
    fi
    local saved="$UNKNOWN_PATH_MODE"
    UNKNOWN_PATH_MODE="LOG"
    _loxprox_validate_hardening_config >/dev/null 2>&1
    [[ "$UNKNOWN_PATH_MODE" == "log" ]] && pass "modes normalised to lower case" || fail "UNKNOWN_PATH_MODE not normalised"
    UNKNOWN_PATH_MODE="$saved"
}

# 2026-10-21: TRAP_EXEMPT_IPS — exempt from the trap logs and every ban,
# never trusted. Synthetic documentation-range addresses only.
test_trap_exempt() {
    echo ""
    echo "━━━ TRAP_EXEMPT_IPS — nginx geo, trap servers, CrowdSec whitelist (2026-10-21) ━━━"

    local saved_backup="$BACKUP_DIR" wl="$CROWDSEC_TRAP_EXEMPT_WHITELIST" geo out h1 h2 m1 m2 back
    local -a saved_exempt=("${TRAP_EXEMPT_IPS[@]}")
    BACKUP_DIR="$MOCK_ROOT/root/loxprox-backup-exempt"
    rm -rf "$BACKUP_DIR"; mkdir -p "$BACKUP_DIR"

    # nginx: its own geo, not the trusted one; the trap logs skip it.
    TRAP_EXEMPT_IPS=("203.0.113.10" "2001:db8:10::/48")
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF"
    configure_nginx >/dev/null 2>&1
    geo=$(awk '/^geo \$loxprox_trap_exempt \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    grep -qE '^ +default +0;$' <<<"$geo" && grep -qE '^ +203\.0\.113\.10 +1;$' <<<"$geo" && grep -qE '^ +2001:db8:10::/48 +1;$' <<<"$geo" \
        && pass "geo \$loxprox_trap_exempt lists both entries (default 0)" || fail "exempt geo: $geo"
    geo=$(awk '/^geo \$loxprox_lan \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    grep -qE '203\.0\.113\.10|2001:db8:10::' <<<"$geo" && fail "an exempt entry is in the trusted geo \$loxprox_lan" \
                                                    || pass "exempt entries are NOT in the trusted geo \$loxprox_lan"
    grep -qF 'map "$loxprox_trap_exempt:$loxprox_trap" $loxprox_trap_logged {' "$NGINX_SITE" \
        && grep -qE '^ +"0:1" +1;$' < <(awk '/\$loxprox_trap_logged \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE") \
        && pass "real server logs a trap hit only for a non-exempt source" || fail "\$loxprox_trap_logged map missing"
    out=$(awk '/^map \$loxprox_trap_exempt \$loxprox_trap_server_logged \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    grep -qE '^ +default +1;$' <<<"$out" && grep -qE '^ +1 +0;$' <<<"$out" \
        && pass "trap servers log every request except an exempt source's" || fail "\$loxprox_trap_server_logged map: $out"
    grep -qF 'if ($loxprox_trap)       { return 444; }' "$NGINX_SITE" && pass "trap paths still 444 for everyone" || fail "trap return changed"

    # The list is part of the render fingerprint: a change regenerates the site.
    TRAP_EXEMPT_IPS=("203.0.113.20")
    configure_nginx >/dev/null 2>&1
    grep -qE '^ +203\.0\.113\.20 +1;$' "$NGINX_SITE" && ! grep -q '203\.0\.113\.10' "$NGINX_SITE" \
        && pass "changed TRAP_EXEMPT_IPS → site regenerated with the new list" || fail "list change not rendered"
    TRAP_EXEMPT_IPS=()
    configure_nginx >/dev/null 2>&1
    geo=$(awk '/^geo \$loxprox_trap_exempt \{/ {on = 1; next} on && /^\}/ {exit} on' "$NGINX_SITE")
    [[ "$(grep -c '1;' <<<"$geo")" == "0" ]] && pass "empty list: the exempt geo holds only default 0" || fail "empty list geo: $geo"

    # TLS block: 497 from an exempt source → exactly the real server's 301
    # (to the Host it sent, as before the trap); the gateway's names never
    # appear in the trap servers.
    TRAP_EXEMPT_IPS=("203.0.113.10")
    configure_nginx >/dev/null 2>&1
    EXTRA_SERVER_NAMES="alt.example.com" _loxprox_site_enable_tls >/dev/null 2>&1
    out=$(awk '/location @loxprox_trap_497 \{/ {on = 1; next} on && /^    \}/ {exit} on' "$NGINX_SITE")
    grep -qxF '        if ($loxprox_trap_exempt) { return 301 https://$host:1080$request_uri; }' <<<"$out" \
        && grep -qxF '        return 444;' <<<"$out" \
        && pass "trap server 497: exempt → 301 to https://\$host:1080, anyone else → 444" || fail "@loxprox_trap_497: $out"
    local real_301 trap_301
    real_301=$(grep -o 'location @loxprox_https_redirect { return 301 [^;]*;' "$NGINX_SITE" | grep -o 'return 301 [^;]*;')
    trap_301=$(grep -o 'return 301 [^;]*;' <<<"$out")
    [[ -n "$real_301" && "$real_301" == "$trap_301" ]] \
        && pass "the exempt redirect is byte-identical to the real server's ($trap_301)" || fail "redirects differ: real '$real_301', trap '$trap_301'"
    out=$(awk '/# LOXPROX-TRAP-BEGIN/ {on = 1} on {print} /# LOXPROX-TRAP-END/ {exit}' "$NGINX_SITE")
    grep -qE 'loxprox\.example\.com|alt\.example\.com' <<<"$out" && fail "a gateway name appears in the trap servers" \
                                                         || pass "the trap servers never name the gateway (no TLS_DOMAIN in a redirect)"
    [[ "$(grep -c 'loxprox_trap_exempt' "$NGINX_SITE")" == "4" ]] \
        && pass "exempt variable used by the geo, the two log maps and the 497 location only" || fail "loxprox_trap_exempt uses: $(grep -c 'loxprox_trap_exempt' "$NGINX_SITE")"
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF"

    # CrowdSec whitelist: empty list + no file → nothing.
    TRAP_EXEMPT_IPS=()
    rm -f "$wl"
    _loxprox_write_trap_exempt_whitelist >/dev/null 2>&1 && [[ ! -e "$wl" ]] \
        && pass "empty list, no file: nothing written (rc 0)" || fail "empty list wrote $wl"

    # The 2026-10-21 stopgap (hand-made, same path and name) is taken over.
    mkdir -p "$(dirname "$wl")"
    printf '%s\n' '# stopgap' 'name: loxprox/trap-exempt' 'whitelist:' '  reason: "stopgap"' '  ip:' '    - "198.51.100.99"' > "$wl"
    TRAP_EXEMPT_IPS=("203.0.113.10" "203.0.113.128/25" "2001:db8:10::7" "2001:db8:20::/48")
    _LOXPROX_CROWDSEC_BAN_FILES=()
    # Not in $(…): the rollback set is a variable of this shell.
    _loxprox_write_trap_exempt_whitelist > "$MOCK_ROOT/exempt.out" 2>&1
    out=$(cat "$MOCK_ROOT/exempt.out")
    grep -q 'Replacing the hand-made' <<<"$out" && pass "hand-made stopgap is announced and replaced" || fail "takeover not announced: $out"
    grep -q '^# LOXPROX-MANAGED' "$wl" && grep -qx 'name: loxprox/trap-exempt' "$wl" && ! grep -q '198.51.100.99' "$wl" \
        && pass "managed file: LOXPROX-MANAGED, name loxprox/trap-exempt, stopgap entry gone" || fail "managed file: $(tr '\n' '|' < "$wl")"
    [[ "$(awk '/^  ip:$/ {on = "ip"; next} /^  cidr:$/ {on = "cidr"; next} /^    - / {printf "%s=%s ", on, $2}' "$wl")" \
        == 'ip="203.0.113.10" ip="2001:db8:10::7" cidr="203.0.113.128/25" cidr="2001:db8:20::/48" ' ]] \
        && pass "addresses under ip:, networks under cidr: (IPv4 + IPv6)" || fail "whitelist lists: $(tr '\n' '|' < "$wl")"
    grep -q '198.51.100.99' "$BACKUP_DIR/files$wl" 2>/dev/null && [[ " ${_LOXPROX_CROWDSEC_BAN_FILES[*]} " == *" $wl "* ]] \
        && pass "stopgap backed up and the file joins the rollback set" || fail "no backup / not in the rollback set"
    [[ "$(stat -c %a "$wl" 2>/dev/null || stat -f %Lp "$wl")" == "644" ]] && pass "whitelist is 0644" || fail "whitelist mode wrong"

    # Idempotent: the same list leaves the file byte-identical and untouched.
    h1=$(sha256sum "$wl" | awk '{print $1}'); m1=$(stat -c %Y "$wl" 2>/dev/null || stat -f %m "$wl")
    sleep 1
    _LOXPROX_CROWDSEC_BAN_FILES=()
    _loxprox_write_trap_exempt_whitelist > "$MOCK_ROOT/exempt.out" 2>&1
    out=$(cat "$MOCK_ROOT/exempt.out")
    h2=$(sha256sum "$wl" | awk '{print $1}'); m2=$(stat -c %Y "$wl" 2>/dev/null || stat -f %m "$wl")
    [[ "$h1" == "$h2" && "$m1" == "$m2" ]] && grep -q 'unchanged' <<<"$out" && (( ${#_LOXPROX_CROWDSEC_BAN_FILES[@]} == 0 )) \
        && pass "re-run with the same list: file untouched, nothing to roll back" || fail "re-run changed the file ($m1 → $m2): $out"

    # A refused CrowdSec restart rolls the takeover back to the stopgap.
    rm -rf "$BACKUP_DIR"; mkdir -p "$BACKUP_DIR"
    printf '%s\n' '# stopgap' 'name: loxprox/trap-exempt' 'whitelist:' '  ip:' '    - "198.51.100.99"' > "$wl"
    _LOXPROX_CROWDSEC_BAN_FILES=()
    _loxprox_write_trap_exempt_whitelist >/dev/null 2>&1
    _loxprox_crowdsec_rollback_bans && grep -q '198.51.100.99' "$wl" && ! grep -q 'LOXPROX-MANAGED' "$wl" \
        && pass "rollback restores the previous (stopgap) file" || fail "rollback did not restore the stopgap"

    # IPv4 only: no empty cidr: key.
    TRAP_EXEMPT_IPS=("203.0.113.10")
    _loxprox_write_trap_exempt_whitelist >/dev/null 2>&1
    grep -q '^  ip:$' "$wl" && ! grep -q 'cidr:' "$wl" && pass "single address: ip: only, no empty cidr: list" || fail "single-address file: $(tr '\n' '|' < "$wl")"

    # Empty list: the managed file is removed quietly, a hand-made one with a warning naming it.
    TRAP_EXEMPT_IPS=()
    out=$(_loxprox_write_trap_exempt_whitelist 2>&1)
    [[ ! -e "$wl" ]] && ! grep -q 'WARN' <<<"$out" && pass "empty list removes the managed whitelist" || fail "managed file not removed: $out"
    printf '%s\n' 'name: loxprox/trap-exempt' 'whitelist:' '  ip:' '    - "198.51.100.99"' > "$wl"
    out=$(_loxprox_write_trap_exempt_whitelist 2>&1)
    [[ ! -e "$wl" ]] && grep -q 'removing the hand-made' <<<"$out" && grep -q '198.51.100.99' <<<"$out" \
        && pass "empty list removes a hand-made file too, warning with its entries" || fail "hand-made removal: $out"

    # config.env: space-separated, read back by test-gateway.sh's reader.
    TRAP_EXEMPT_IPS=("203.0.113.10" "2001:db8:10::/48")
    write_runtime_config >/dev/null 2>&1
    grep -qx 'TRAP_EXEMPT_IPS="203.0.113.10 2001:db8:10::/48"' "$GATEWAY_CONFIG_FILE" \
        && pass "config.env: TRAP_EXEMPT_IPS space-separated" || fail "config.env: $(grep '^TRAP_EXEMPT_IPS' "$GATEWAY_CONFIG_FILE")"
    TRAP_EXEMPT_IPS=()
    write_runtime_config >/dev/null 2>&1
    grep -qx 'TRAP_EXEMPT_IPS=""' "$GATEWAY_CONFIG_FILE" && pass "config.env: empty list → TRAP_EXEMPT_IPS=\"\"" || fail "empty list in config.env"

    # --bootstrap-config carries the live file over (address-shaped entries only).
    mkdir -p "$(dirname "$NGINX_SITE")"
    printf '%s\n' 'upstream loxone_backend {' '    server 192.168.42.20:80;' '}' 'server {' '    listen 1080;' '}' > "$NGINX_SITE"
    printf '%s\n' 'table inet filter {' '    chain input {' '        tcp dport 22 ip saddr { 192.168.42.0/24 } accept' '    }' '}' > "$NFTABLES_CONF"
    printf '%s\n' 'name: loxprox/trap-exempt' 'whitelist:' '  ip:' '    - "203.0.113.10"' '    - "$(id)"' '  cidr:' '    - "2001:db8:10::/48"' > "$wl"
    out=$(mktemp -t loxprox-extract.XXXXXX)
    _loxprox_extract_config_from_live_state "$out" >/dev/null 2>&1
    # shellcheck source=/dev/null
    back=$(set +u; source "$out" >/dev/null 2>&1; printf '%s|' "${TRAP_EXEMPT_IPS[@]}")
    [[ "$back" == "203.0.113.10|2001:db8:10::/48|" ]] && pass "bootstrap: TRAP_EXEMPT_IPS read back from the live whitelist, non-addresses dropped" \
                                                     || fail "bootstrap TRAP_EXEMPT_IPS: '$back' ($(grep '^TRAP_EXEMPT_IPS' "$out"))"
    rm -f "$out" "$wl" "$NGINX_SITE" "$NFTABLES_CONF"

    # test-gateway.sh: every entry exempt in both places, none trusted.
    local tg_site="$MOCK_ROOT/tg-site" tg_trusted="$MOCK_ROOT/tg-whitelist-loxone.yaml" problems
    TRAP_EXEMPT_IPS=("203.0.113.10" "2001:db8:10::/48")
    configure_nginx >/dev/null 2>&1
    cp "$NGINX_SITE" "$tg_site"
    _loxprox_write_trap_exempt_whitelist >/dev/null 2>&1
    printf '%s\n' 'name: whitelist-loxone' 'whitelist:' '  ip:' '  cidr:' '    - "192.168.1.0/24"' '    - "10.0.0.0/24"' > "$tg_trusted"
    tg() { (source "$PROJECT_DIR/test-gateway.sh"; _trap_exempt_problems "$1" "$wl" "$tg_site" "$tg_trusted") 2>&1; }
    problems=$(tg "203.0.113.10 2001:db8:10::/48")
    [[ -z "$problems" ]] && pass "test-gateway.sh: the deployed entries pass (whitelist + exempt geo, none trusted)" || fail "test-gateway.sh flags a good deploy: $problems"
    problems=$(tg "203.0.113.10 203.0.113.11")
    grep -q '^203.0.113.11: not in .*whitelist-loxprox-trap-exempt.yaml$' <<<"$problems" && grep -q '^203.0.113.11: not in the nginx geo' <<<"$problems" \
        && ! grep -q '^203.0.113.10' <<<"$problems" && pass "test-gateway.sh: an undeployed entry is missing from the file and the geo" || fail "undeployed entry: $problems"
    problems=$(tg "10.0.0.0/24")
    grep -q '^10.0.0.0/24: also never-banned by CROWDSEC_WHITELIST_IPS' <<<"$problems" \
        && pass "test-gateway.sh: an entry in the never-ban whitelist is flagged (one never-ban list per source)" || fail "whitelisted entry not flagged: $problems"
    if command -v python3 >/dev/null 2>&1; then
        problems=$(tg "192.168.1.77")
        grep -q '^192.168.1.77: TRUSTED (overlaps 192.168.1.0/24' <<<"$problems" && pass "test-gateway.sh: an entry inside a trusted network is flagged" || fail "contained entry: $problems"
        ( TRAP_EXEMPT_IPS=("192.168.1.77"); _loxprox_validate_hardening_config >/dev/null 2>&1 ) \
            && fail "validation accepted an entry inside LAN_SUBNET" || pass "validation refuses an entry inside LAN_SUBNET (python3)"
        ( TRAP_EXEMPT_IPS=("203.0.113.7/24"); _loxprox_validate_hardening_config >/dev/null 2>&1 ) \
            && fail "validation accepted a network with host bits" || pass "validation refuses host bits (203.0.113.7/24)"
        ( TRAP_EXEMPT_IPS=("127.0.0.2"); _loxprox_validate_hardening_config >/dev/null 2>&1 ) \
            && fail "validation accepted a loopback address" || pass "validation refuses a loopback address"
    fi
    out=$( (TRAP_EXEMPT_IPS=("2001:db8::/32"); _loxprox_validate_trap_exempt) 2>&1)
    grep -q 'wider than /48' <<<"$out" && pass "a wide entry (IPv6 /32) is warned about" || fail "no width warning: $out"
    # 2026-10-21 (TRUSTED_SOURCES): trusted is loopback, LAN_SUBNET and
    # TRUSTED_SOURCES; an overlap with CROWDSEC_WHITELIST_IPS is refused too,
    # with its own message.
    local -a saved_trusted_x=("${TRUSTED_SOURCES[@]}")
    TRUSTED_SOURCES=("198.51.100.0/24")
    configure_nginx >/dev/null 2>&1
    cp "$NGINX_SITE" "$tg_site"
    problems=$(tg "198.51.100.0/24")
    grep -q '^198.51.100.0/24: TRUSTED' <<<"$problems" && pass "test-gateway.sh: an entry that is a TRUSTED_SOURCES network is flagged TRUSTED" \
                                                     || fail "TRUSTED_SOURCES entry not flagged: $problems"
    out=$( (TRAP_EXEMPT_IPS=("198.51.100.0/24"); _loxprox_validate_trap_exempt) 2>&1) && fail "validation accepted an exempt entry that is in TRUSTED_SOURCES" \
        || { grep -q "'198.51.100.0/24' is trusted (198.51.100.0/24)" <<<"$out" && pass "validation refuses an exempt entry that is in TRUSTED_SOURCES" || fail "TRUSTED_SOURCES refusal: $out"; }
    out=$( (TRAP_EXEMPT_IPS=("10.0.0.0/24"); _loxprox_validate_trap_exempt) 2>&1) && fail "validation accepted an exempt entry that is in CROWDSEC_WHITELIST_IPS" \
        || { grep -q "'10.0.0.0/24' is also in CROWDSEC_WHITELIST_IPS" <<<"$out" && pass "validation refuses an exempt entry in CROWDSEC_WHITELIST_IPS (one never-ban list)" || fail "whitelist refusal: $out"; }
    if command -v python3 >/dev/null 2>&1; then
        out=$( (TRAP_EXEMPT_IPS=("198.51.100.9"); _loxprox_validate_trap_exempt) 2>&1) && fail "validation accepted an exempt entry inside a TRUSTED_SOURCES network" \
            || { grep -q "overlaps the trusted network 198.51.100.0/24" <<<"$out" && pass "validation refuses an exempt entry inside a TRUSTED_SOURCES network (python3)" || fail "contained TRUSTED_SOURCES refusal: $out"; }
        out=$( (TRAP_EXEMPT_IPS=("10.0.0.9"); _loxprox_validate_trap_exempt) 2>&1) && fail "validation accepted an exempt entry inside a whitelisted network" \
            || { grep -q "overlaps the CROWDSEC_WHITELIST_IPS entry 10.0.0.0/24" <<<"$out" && pass "…and one inside a CROWDSEC_WHITELIST_IPS network (python3)" || fail "contained whitelist refusal: $out"; }
    fi
    TRUSTED_SOURCES=("${saved_trusted_x[@]}")
    rm -f "$wl" "$wl".* "$tg_site" "$tg_trusted" "$NGINX_SITE" "$NGINX_ACME_CONF"
    unset -f tg

    TRAP_EXEMPT_IPS=("${saved_exempt[@]}")
    BACKUP_DIR="$saved_backup"
}

# 2026-10-21: ban exemption (CROWDSEC_WHITELIST_IPS) and nginx trust
# (TRUSTED_SOURCES) are separate keys. These pin the helpers behind the
# validation, the deploy's upgrade notice, config.env and test-gateway.sh's
# geo check; tests/host-integration.sh (nginx-edge) asks the real nginx.
test_breach_trusted_sources() {
    echo ""
    echo "━━━ TRUSTED_SOURCES — nginx trust apart from the CrowdSec whitelist (2026-10-21) ━━━"

    local spec want got bad=0 out rc
    while read -r spec want; do
        if _loxprox_is_private_net "$spec"; then got=private; else got=public; fi
        [[ "$got" == "$want" ]] || { fail "_loxprox_is_private_net $spec = $got, expected $want"; bad=1; }
    done <<'NETS'
10.1.2.3 private
10.0.0.0/8 private
172.16.0.0/12 private
172.31.255.1 private
172.32.0.1 public
192.168.77.0/24 private
192.168.0.0/15 public
127.0.0.1 private
169.254.10.1 private
010.0.0.1 private
100.64.0.1 public
198.18.0.0/15 public
203.0.113.10 public
0.0.0.0/0 public
::1 private
fd00:10::/48 private
fc00::/7 private
fe80::1 private
fe80::/9 public
2001:db8::1 public
:: public
NETS
    (( bad == 0 )) && pass "21 addresses classified (RFC 1918, RFC 4193, link-local, loopback private; CGNAT public)"

    # Deploy-time verdicts: public → accepted with a warning; private → silent;
    # wide → refused, or warned with TRUSTED_SOURCES_ALLOW_WIDE.
    out=$( (TRUSTED_SOURCES=("203.0.113.10"); _loxprox_validate_trusted_sources) 2>&1 ); rc=$?
    (( rc == 0 )) && grep -q "'203.0.113.10' is a public address" <<<"$out" \
        && pass "public TRUSTED_SOURCES entry: accepted with a deploy-time warning" || fail "public entry (rc $rc): $out"
    out=$( (TRUSTED_SOURCES=("100.64.7.1"); _loxprox_validate_trusted_sources) 2>&1 ); rc=$?
    (( rc == 0 )) && grep -q "'100.64.7.1' is a public address" <<<"$out" \
        && pass "CGNAT TRUSTED_SOURCES entry: warned as public (shared by an ISP's customers)" || fail "CGNAT entry (rc $rc): $out"
    out=$( (TRUSTED_SOURCES=("192.168.2.0/24" "10.8.0.0/24" "172.16.5.0/24" "fd00:10::/48" "fe80::1"); _loxprox_validate_trusted_sources) 2>&1 ); rc=$?
    (( rc == 0 )) && ! grep -q 'public address' <<<"$out" \
        && pass "private TRUSTED_SOURCES entries: accepted without a warning" || fail "private entries (rc $rc): $out"
    out=$( (TRUSTED_SOURCES=("198.51.100.0/16"); _loxprox_validate_trusted_sources) 2>&1 ); rc=$?
    (( rc != 0 )) && grep -q "'198.51.100.0/16' is wider than /24" <<<"$out" && grep -q 'TRUSTED_SOURCES_ALLOW_WIDE' <<<"$out" \
        && pass "a /16 is refused and the error names TRUSTED_SOURCES_ALLOW_WIDE" || fail "wide entry (rc $rc): $out"
    out=$( (TRUSTED_SOURCES=("198.51.100.0/23"); TRUSTED_SOURCES_ALLOW_WIDE=yes; _loxprox_validate_trusted_sources) 2>&1 ); rc=$?
    (( rc == 0 )) && grep -q "'198.51.100.0/23' is wider than /24 (TRUSTED_SOURCES_ALLOW_WIDE" <<<"$out" \
        && pass "TRUSTED_SOURCES_ALLOW_WIDE=yes: the wide entry is accepted with a warning" || fail "allowed wide entry (rc $rc): $out"

    # The deploy names the whitelist entries nginx does not trust (upgrade notice).
    out=$( (LAN_SUBNET=192.168.1.0/24
            CROWDSEC_WHITELIST_IPS=("192.168.1.0/24" "192.168.1.7" "10.0.0.0/24" "203.0.113.45" "198.51.100.22" "2001:db8::5" "bad entry")
            TRUSTED_SOURCES=("203.0.113.45")
            _loxprox_whitelist_untrusted_entries) 2>&1 )
    [[ "$out" == "10.0.0.0/24 198.51.100.22 2001:db8::5" ]] \
        && pass "whitelist entries outside LAN_SUBNET / TRUSTED_SOURCES are named: $out" || fail "untrusted whitelist entries: '$out'"

    # config.env carries the list for test-gateway.sh.
    local -a saved_trusted=("${TRUSTED_SOURCES[@]}")
    TRUSTED_SOURCES=("203.0.113.10" "192.168.2.0/24")
    write_runtime_config >/dev/null 2>&1
    grep -qx 'TRUSTED_SOURCES="203.0.113.10 192.168.2.0/24"' "$GATEWAY_CONFIG_FILE" \
        && pass "config.env carries TRUSTED_SOURCES, space-separated" || fail "config.env TRUSTED_SOURCES: $(grep '^TRUSTED_SOURCES=' "$GATEWAY_CONFIG_FILE")"

    # test-gateway.sh's geo check against a site configure_nginx generated.
    TRUSTED_SOURCES=("203.0.113.10")
    rm -f "$NGINX_SITE"
    configure_nginx >/dev/null 2>&1
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; _trusted_geo_extra "$NGINX_SITE" 192.168.1.0/24 203.0.113.10) 2>&1 )
    [[ -z "$out" ]] && pass "test-gateway.sh: the generated geo holds only loopback, LAN_SUBNET and TRUSTED_SOURCES" \
                    || fail "test-gateway.sh flags a generated site: $out"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; _trusted_geo_extra "$NGINX_SITE" 192.168.1.0/24) 2>&1 )
    [[ "$out" == "203.0.113.10" ]] && pass "test-gateway.sh flags a geo entry that is not in TRUSTED_SOURCES" || fail "extra entry not flagged: '$out'"
    local old_site="$MOCK_ROOT/old-site"
    awk '{print} /^geo \$loxprox_lan \{/ {print "    198.51.100.22            1;"}' "$NGINX_SITE" > "$old_site"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; _trusted_geo_extra "$old_site" 192.168.1.0/24 203.0.113.10) 2>&1 )
    [[ "$out" == "198.51.100.22" ]] && pass "test-gateway.sh flags a whitelist entry left in the geo (pre-2026-10-21 site)" \
                                    || fail "old-style geo entry not flagged: '$out'"
    printf 'server {}\n' > "$old_site"
    out=$( (source "$PROJECT_DIR/test-gateway.sh"; _trusted_geo_extra "$old_site" 192.168.1.0/24) 2>&1 )
    [[ "$out" == "NO-GEO" ]] && pass "…and reports a site without the geo" || fail "site without geo: '$out'"
    rm -f "$old_site" "$NGINX_SITE"
    TRUSTED_SOURCES=("${saved_trusted[@]}")
    write_runtime_config >/dev/null 2>&1
}

# The reboot-loop guard (feedback: a probe that misreads a healthy gateway
# reboots it every cycle). With the Host/SNI gate, 127.0.0.1 is the trap's —
# every local probe must ask for the real name.
test_breach_probes() {
    echo ""
    echo "━━━ :1080 probes send the real name (deploy health check + watchdogs) (2026-10) ━━━"

    local calls="$MOCK_ROOT/curl.calls" code sysd="$MOCK_ROOT/systemctl.calls"

    # The watchdog an EARLIER deploy installed probes plain 127.0.0.1 — the
    # trap's. It is paused before the gate goes live in TLS mode.
    systemctl() { printf '%s\n' "$*" >> "$sysd"; return 0; }
    : > "$sysd"
    ENABLE_TLS=true _loxprox_pause_network_watchdog >/dev/null 2>&1
    # disable, not stop: a stopped-but-enabled timer returns at the next boot.
    grep -qx 'disable --now network-watchdog.timer' "$sysd" && pass "TLS deploy disables the running network watchdog before the gate" \
                                                          || fail "network watchdog not disabled: $(tr '\n' ';' < "$sysd")"
    (( _LOXPROX_WATCHDOG_PAUSED == 1 )) && pass "the pause is recorded for the EXIT notice" || fail "pause not recorded"
    # A run that ends before re-arming says so (timer inactive here).
    systemctl() { [[ "$1" == "is-active" ]] && return 1; return 0; }
    out=$(_loxprox_watchdog_paused_notice 2>&1)
    grep -q 'network-watchdog → NOT ARMED' <<<"$out" && grep -q 'Re-arm by re-running: sudo bash deploy.sh' <<<"$out" \
        && pass "a run that dies paused prints NOT ARMED + how to re-arm" || fail "no paused notice: $out"
    _LOXPROX_WATCHDOG_PAUSED=0
    out=$(_loxprox_watchdog_paused_notice 2>&1)
    [[ -z "$out" ]] && pass "no notice once re-armed" || fail "notice although not paused: $out"
    trap cleanup EXIT   # the pause installed its own EXIT trap in this shell
    systemctl() { printf '%s\n' "$*" >> "$sysd"; return 0; }
    : > "$sysd"
    rm -f "$NGINX_SITE"
    ENABLE_TLS=false _loxprox_pause_network_watchdog >/dev/null 2>&1
    grep -q 'disable\|^stop' "$sysd" && fail "plain deploy paused the watchdog for nothing" || pass "plain deploy (no gate) leaves the watchdog running"
    systemctl() { true; }

    MOCK_HTTPS="200"; MOCK_HTTP="200"
    curl() {
        local a url=""
        for a in "$@"; do [[ "$a" == http://* || "$a" == https://* ]] && url="$a"; done
        printf '%s\n' "$*" >> "$calls"
        case "$url" in
            https://*) printf '%s' "$MOCK_HTTPS" ;;
            *)         printf '%s' "$MOCK_HTTP" ;;
        esac
    }

    # deploy.sh health probe: the site's ACTUAL mode decides.
    configure_nginx >/dev/null 2>&1
    _loxprox_site_enable_tls >/dev/null 2>&1
    : > "$calls"
    _loxprox_probe_listener >/dev/null 2>&1 && pass "health probe passes in TLS mode" || fail "health probe failed in TLS mode"
    grep -qF -- "--resolve ${TLS_DOMAIN}:1080:127.0.0.1" "$calls" && grep -qF "https://${TLS_DOMAIN}:1080/jdev/cfg/api" "$calls" \
        && pass "TLS mode: probe asks https://${TLS_DOMAIN}:1080 resolved to 127.0.0.1" || fail "TLS probe: $(cat "$calls")"
    _loxprox_site_disable_tls >/dev/null 2>&1
    : > "$calls"
    ENABLE_TLS=true _loxprox_probe_listener >/dev/null 2>&1
    grep -qx -- "-sk -o /dev/null -w %{http_code} --max-time 10 http://127.0.0.1:1080/jdev/cfg/api" "$calls" \
        && pass "plain site (even with ENABLE_TLS=true, e.g. a degraded TLS step): plain 127.0.0.1 probe" || fail "plain probe: $(cat "$calls")"
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF"

    # network-watchdog.sh: the probe functions, extracted and run as shipped.
    local wd="$PROJECT_DIR/security-monitoring/network-watchdog.sh" fn
    for fn in probe_status nginx_local_status check_nginx_local; do
        eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) \\{" {on = 1} on {print} on && /^\}/ {exit}' "$wd")"
    done
    # shellcheck disable=SC2034  # read by the extracted watchdog functions
    NGINX_LOCAL="" NGINX_PROBE_PATH="/jdev/cfg/api"
    local wd_tls_domain="loxprox.example.com"
    : > "$calls"; MOCK_HTTPS="200"
    code=$(ENABLE_TLS=true TLS_DOMAIN="$wd_tls_domain" nginx_local_status)
    [[ "$code" == "200" ]] && grep -qF -- "--resolve ${wd_tls_domain}:1080:127.0.0.1" "$calls" && grep -qF "https://${wd_tls_domain}:1080/jdev/cfg/api" "$calls" \
        && pass "watchdog, TLS: real name via loopback (200)" || fail "watchdog TLS probe: code=$code calls=$(tr '\n' ';' < "$calls")"
    : > "$calls"; MOCK_HTTPS="000"; MOCK_HTTP="301"
    if ENABLE_TLS=true TLS_DOMAIN="$wd_tls_domain" check_nginx_local; then
        grep -qF "Host: ${wd_tls_domain}" "$calls" && pass "watchdog, TLS listener not up (degraded step): plain + Host fallback is healthy (301)" \
                                                   || fail "watchdog fallback did not send the Host header"
    else
        fail "watchdog reads a 301 grace redirect as nginx down"
    fi
    grep -q -e 'https://127\.0\.0\.1' -e '127\.0\.0\.1:1080/$' "$calls" \
        && fail "watchdog probed 127.0.0.1 by IP over TLS or '/' (the trap / unknown class)" \
        || pass "watchdog never asks the trap (bare IP over TLS) or '/'"
    : > "$calls"; MOCK_HTTP="404"
    if ENABLE_TLS=false TLS_DOMAIN="" check_nginx_local; then
        grep -qF 'http://127.0.0.1:1080/jdev/cfg/api' "$calls" && pass "watchdog, plain mode without a domain: 127.0.0.1, app path; 404 counts as alive" \
                                                              || fail "plain probe URL wrong: $(cat "$calls")"
    else
        fail "watchdog treats a 404 (nginx answered) as a failure — reboot risk"
    fi
    MOCK_HTTPS="000"; MOCK_HTTP="000"
    ENABLE_TLS=true TLS_DOMAIN="$wd_tls_domain" check_nginx_local && fail "watchdog healthy although nothing answers" || pass "no answer at all → unhealthy"

    # tunnel-watchdog.sh: same rule for its local Miniserver check.
    local tw="$PROJECT_DIR/security-monitoring/tunnel-watchdog.sh" block
    block=$(awk '/^NGINX_LOCAL=/ {on = 1} on {print} on && /^fi$/ {exit}' "$tw")
    local tw_url
    tw_url=$(ENABLE_TLS=false TLS_DOMAIN="" bash -c "set -u; WATCHDOG_NGINX_URL=''; $block; printf '%s' \"\$NGINX_LOCAL\"")
    [[ "$tw_url" == "http://127.0.0.1:1080/jdev/cfg/api" ]] && pass "tunnel watchdog probes an app path, not '/'" || fail "tunnel watchdog URL: $tw_url"
    tw_url=$(ENABLE_TLS=true TLS_DOMAIN="$wd_tls_domain" bash -c "set -u; WATCHDOG_NGINX_URL=''; $block; printf '%s %s' \"\$NGINX_LOCAL\" \"\${NGINX_LOCAL_ARGS[*]}\"")
    [[ "$tw_url" == "https://${wd_tls_domain}:1080/jdev/cfg/api -k --resolve ${wd_tls_domain}:1080:127.0.0.1" ]] \
        && pass "tunnel watchdog in TLS mode: real name via loopback" || fail "tunnel watchdog TLS URL: $tw_url"

    unset -f curl probe_status nginx_local_status check_nginx_local
    unset MOCK_HTTPS MOCK_HTTP NGINX_LOCAL NGINX_PROBE_PATH
}

# ── 2026-12: Debian 13, CrowdSec "any" suite, post-quantum TLS (ADR 0007) ────

test_os_gate() {
    echo ""
    echo "━━━ OS gate — Debian 12 and 13 supported (2026-12) ━━━"
    local f="$MOCK_ROOT/os-release" id
    printf '%s\n' 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"' 'NAME="Debian GNU/Linux"' 'VERSION_ID="12"' \
        'VERSION="12 (bookworm)"' 'VERSION_CODENAME=bookworm' 'ID=debian' > "$f"
    id=$(LOXPROX_OS_RELEASE="$f" _loxprox_os_id)
    [[ "$id" == "debian 12" ]] && LOXPROX_OS_RELEASE="$f" _loxprox_os_supported \
        && pass "Debian 12 (bookworm): '$id', supported" || fail "Debian 12: '$id'"
    printf '%s\n' 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"' 'NAME="Debian GNU/Linux"' 'VERSION_ID="13"' \
        'VERSION="13 (trixie)"' 'VERSION_CODENAME=trixie' 'DEBIAN_VERSION_FULL=13.2' 'ID=debian' > "$f"
    id=$(LOXPROX_OS_RELEASE="$f" _loxprox_os_id)
    [[ "$id" == "debian 13" ]] && LOXPROX_OS_RELEASE="$f" _loxprox_os_supported \
        && pass "Debian 13 (trixie): '$id', supported" || fail "Debian 13: '$id'"
    printf '%s\n' 'PRETTY_NAME="Ubuntu 24.04.1 LTS"' 'NAME="Ubuntu"' 'VERSION_ID="24.04"' 'ID=ubuntu' 'ID_LIKE=debian' > "$f"
    LOXPROX_OS_RELEASE="$f" _loxprox_os_supported && fail "Ubuntu accepted as supported" || pass "Ubuntu 24.04: warned, not supported"
    # Debian testing has no VERSION_ID; Debian 11 has a "1" but not 12/13.
    printf '%s\n' 'PRETTY_NAME="Debian GNU/Linux forky/sid"' 'VERSION_CODENAME=forky' 'ID=debian' > "$f"
    LOXPROX_OS_RELEASE="$f" _loxprox_os_supported && fail "Debian testing accepted" || pass "Debian testing (no VERSION_ID): not supported"
    printf '%s\n' 'PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"' 'VERSION_ID="11"' 'VERSION="11 (bullseye)"' 'ID=debian' \
        'BUG_REPORT_URL="https://bugs.debian.org/12"' > "$f"
    LOXPROX_OS_RELEASE="$f" _loxprox_os_supported && fail "Debian 11 accepted" \
        || pass "Debian 11 with a stray \"12\" in os-release: not supported (the old grep matched it)"
    [[ "$(LOXPROX_OS_RELEASE="$MOCK_ROOT/no-such-file" _loxprox_os_id)" == "unknown" ]] \
        && pass "no os-release: 'unknown', not supported" || fail "missing os-release not reported as unknown"
    grep -qF 'grep -q "bookworm\|12" /etc/os-release' "$PROJECT_DIR/deploy.sh" \
        && fail "the loose os-release grep is still in deploy.sh" || pass "the loose os-release grep is gone"
}

# The nginx mock for the TLS group tests: a -c probe is copied to
# $MOCK_PROBE_SEEN and answered with $MOCK_PROBE_RC (0 = OpenSSL 3.5 accepts
# the group line, 1 = OpenSSL 3.0 rejects it); everything else passes.
MOCK_PROBE_RC=0
MOCK_PROBE_SEEN=""
nginx_probe_mock() {
    local f=""
    while (( $# )); do
        [[ "$1" == "-c" ]] && f="$2"
        shift
    done
    if [[ -n "$f" ]]; then
        cp "$f" "$MOCK_PROBE_SEEN"
        return "$MOCK_PROBE_RC"
    fi
    return 0
}

test_tls_groups() {
    echo ""
    echo "━━━ TLS groups — X25519MLKEM768 where nginx accepts it (2026-12, template v9) ━━━"
    # Compared without the leading indent: the TLS block sits one level
    # deeper (8 spaces) than the trap server's directives (4).
    local want='ssl_ecdh_curve      "X25519MLKEM768 / X25519:prime256v1:secp384r1";'
    local tls_log='access_log          /var/log/nginx/loxprox-tls.log loxprox_tls;'
    local want_re='^[[:space:]]+ssl_ecdh_curve      "X25519MLKEM768 / X25519:prime256v1:secp384r1";$'
    local fp_on fp_off n
    # An earlier test leaves TLS_DOMAIN empty; the TLS block needs a name.
    local TLS_DOMAIN="loxprox.example.com" EXTRA_SERVER_NAMES=""
    MOCK_PROBE_SEEN="$MOCK_ROOT/probe.seen"
    nginx() { nginx_probe_mock "$@"; }

    # OpenSSL 3.5 (Debian 13): the probe passes.
    MOCK_PROBE_RC=0; _LOXPROX_TLS_PQ_OK=""
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF" "$MOCK_PROBE_SEEN"
    configure_nginx >/dev/null 2>&1
    _loxprox_site_enable_tls >/dev/null 2>&1 || fail "TLS enable failed"
    [[ "$_LOXPROX_SITE_TEMPLATE_VERSION" == "9" ]] && grep -qx '# LOXPROX-SITE-TEMPLATE-VERSION: 9' "$NGINX_SITE" \
        && pass "site template v9" || fail "template version not 9"
    grep -qxF '        ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1:secp384r1";' "$MOCK_PROBE_SEEN" \
        && pass "probe: nginx -t on a throwaway config with exactly the group line" || fail "probe config: $(cat "$MOCK_PROBE_SEEN" 2>&1)"
    grep -q 'ssl_reject_handshake on;' "$MOCK_PROBE_SEEN" && pass "probe server has an SSL context without a certificate (ssl_reject_handshake)" \
                                                          || fail "probe lacks ssl_reject_handshake"
    n=$(find "$(dirname "$NGINX_MAIN_CONF")" -maxdepth 1 -name '.loxprox-tls-probe.*' | wc -l | tr -d ' ')
    [[ "$n" == "0" ]] && pass "probe file removed after use" || fail "$n probe file(s) left in $(dirname "$NGINX_MAIN_CONF")"
    n=$(grep -cE "$want_re" "$NGINX_SITE")
    [[ "$n" == "2" ]] && pass "OpenSSL 3.5: the group line in both :1080 servers" || fail "OpenSSL 3.5: $n group line(s), expected 2"
    awk -v w="$want" '{l = $0; sub(/^[ \t]+/, "", l)} index($0, "# LOXPROX-TLS-BEGIN") {on = 1} on && l == w {f = 1} index($0, "# LOXPROX-TLS-END") {on = 0} END {exit !f}' "$NGINX_SITE" \
        && pass "…one inside the real server's TLS block" || fail "group line missing from the TLS block"
    awk -v w="$want" '{l = $0; sub(/^[ \t]+/, "", l)} /listen 1080 ssl default_server;/ {on = 1} on && l == w {f = 1} on && /^}/ {on = 0} END {exit !f}' "$NGINX_SITE" \
        && pass "…one in the :1080 trap default_server (its groups are the ones negotiated)" || fail "group line missing from the :1080 trap"
    awk -v w="$want" '{l = $0; sub(/^[ \t]+/, "", l)} /listen 80 default_server;/ {on = 1} on && l == w {f = 1} on && /^}/ {on = 0} END {exit !f}' "$NGINX_SITE" \
        && fail "group line in the :80 trap (no TLS there)" || pass "…none in the :80 trap"
    [[ "$(sed 's/^[[:space:]]*//' "$NGINX_SITE" | grep -cxF "$tls_log")" == "1" ]] && pass "real TLS server writes loxprox-tls.log" || fail "loxprox-tls.log access_log missing or doubled"
    grep -qF "log_format loxprox_tls '\$time_iso8601 \$remote_addr sni=\"\$ssl_server_name\" '" "$NGINX_SITE" \
        && grep -qF "'\$ssl_protocol \$ssl_curve \$ssl_cipher';" "$NGINX_SITE" \
        && pass "loxprox_tls format: time, client, SNI, protocol, \$ssl_curve, cipher" || fail "loxprox_tls log_format missing or wrong"
    local scrubbed
    scrubbed=$(awk '/^log_format loxone_scrubbed / {on = 1} on {print} on && /;$/ {exit}' "$NGINX_SITE")
    [[ -n "$scrubbed" ]] && ! grep -q 'ssl_' <<<"$scrubbed" \
        && pass "loxone_scrubbed unchanged (no TLS fields) — CrowdSec's parser, panel and monitor keep their format" \
        || fail "loxone_scrubbed: $scrubbed"
    fp_on=$(_loxprox_site_marker_value "$_LOXPROX_SITE_PARAMS_MARKER")
    _loxprox_site_disable_tls >/dev/null 2>&1
    [[ "$(grep -c 'ssl_ecdh_curve\|loxprox-tls.log' "$NGINX_SITE")" == "0" ]] && pass "TLS disable strips the group lines and the TLS log" \
                                                                        || fail "group line / TLS log left in plain mode"
    _loxprox_site_enable_tls >/dev/null 2>&1

    # OpenSSL 3.0 (Debian 12): the probe fails → no line, the existing TLS
    # site is regenerated (fingerprint) and stays in TLS mode.
    MOCK_PROBE_RC=1; _LOXPROX_TLS_PQ_OK=""
    configure_nginx >/dev/null 2>&1
    fp_off=$(_loxprox_site_marker_value "$_LOXPROX_SITE_PARAMS_MARKER")
    [[ -n "$fp_on" && "$fp_on" != "$fp_off" ]] && pass "probe result is part of the render fingerprint" || fail "fingerprint ignores the probe ($fp_on / $fp_off)"
    [[ "$(grep -c 'ssl_ecdh_curve' "$NGINX_SITE")" == "0" ]] && pass "OpenSSL 3.0: no ssl_ecdh_curve at all (OpenSSL's defaults)" \
                                                            || fail "OpenSSL 3.0: a group line was written — nginx -t would fail"
    grep -q '# LOXPROX-TLS-BEGIN' "$NGINX_SITE" && grep -q 'listen 1080 ssl default_server;' "$NGINX_SITE" \
        && pass "…and the regenerated site is still in TLS mode (no silent downgrade)" || fail "regeneration dropped the TLS block"

    # Back on OpenSSL 3.5 (e.g. after the upgrade to Debian 13): the next run adds it.
    MOCK_PROBE_RC=0; _LOXPROX_TLS_PQ_OK=""
    configure_nginx >/dev/null 2>&1
    [[ "$(grep -cE "$want_re" "$NGINX_SITE")" == "2" ]] && pass "probe passes again → the TLS site is regenerated with the group line" \
                                                      || fail "group line not restored after the probe passed"

    # The probe runs once per deploy: a cached result is not probed again.
    rm -f "$MOCK_PROBE_SEEN"
    _loxprox_tls_pq_detect
    [[ ! -e "$MOCK_PROBE_SEEN" ]] && pass "probe result cached for the rest of the run" || fail "probe ran again despite the cache"

    nginx() { true; }
    MOCK_PROBE_RC=0; _LOXPROX_TLS_PQ_OK=""
    rm -f "$NGINX_SITE" "$NGINX_ACME_CONF" "$MOCK_PROBE_SEEN"
}

test_crowdsec_packages() {
    echo ""
    echo "━━━ CrowdSec packages — any suite, Debian pin, nftables bouncer (2026-12) ━━━"
    local calls="$MOCK_ROOT/apt.calls" installed="$MOCK_ROOT/dpkg.installed" out
    apt-get() {
        printf '%s\n' "$*" >> "$calls"
        case "$*" in
            *" install "*crowdsec-firewall-bouncer-nftables*) echo crowdsec-firewall-bouncer-nftables >> "$installed" ;;
            *" remove -y crowdsec-firewall-bouncer") grep -vx crowdsec-firewall-bouncer "$installed" > "$installed.t"; mv "$installed.t" "$installed" ;;
        esac
        return 0
    }
    dpkg-query() { grep -qx -- "${*: -1}" "$installed" && printf 'install ok installed'; return 0; }

    # Fresh install: packagecloud's -nftables package, nothing removed.
    : > "$calls"; : > "$installed"
    _loxprox_install_firewall_bouncer >/dev/null 2>&1
    [[ "$(cat "$calls")" == "-o DPkg::Lock::Timeout=300 install -y -o Dpkg::Options::=--force-confold crowdsec-firewall-bouncer-nftables" ]] \
        && pass "fresh install: crowdsec-firewall-bouncer-nftables (never Debian's crowdsec-firewall-bouncer)" || fail "fresh install apt calls: $(tr '\n' ';' < "$calls")"

    # An earlier release's install: Debian's 0.0.25 is replaced, then removed — never purged.
    : > "$calls"; echo crowdsec-firewall-bouncer > "$installed"
    _loxprox_install_firewall_bouncer >/dev/null 2>&1
    [[ "$(cat "$calls")" == $'-o DPkg::Lock::Timeout=300 install -y -o Dpkg::Options::=--force-confold crowdsec-firewall-bouncer-nftables\n-o DPkg::Lock::Timeout=300 remove -y crowdsec-firewall-bouncer' ]] \
        && pass "Debian's bouncer: -nftables installed first (keeps the API key), then Debian's package removed" \
        || fail "migration apt calls: $(tr '\n' ';' < "$calls")"
    grep -q 'purge' "$calls" && fail "purge used (deletes the .local key and the registration)" || pass "no purge"
    : > "$calls"
    _loxprox_install_firewall_bouncer >/dev/null 2>&1
    [[ ! -s "$calls" ]] && pass "second run: nothing to do" || fail "second run apt calls: $(tr '\n' ';' < "$calls")"
    : > "$calls"; printf '%s\n' crowdsec-firewall-bouncer-nftables crowdsec-firewall-bouncer > "$installed"
    _loxprox_install_firewall_bouncer >/dev/null 2>&1
    [[ "$(cat "$calls")" == "-o DPkg::Lock::Timeout=300 remove -y crowdsec-firewall-bouncer" ]] \
        && pass "both installed (an earlier removal failed): Debian's removed now" || fail "leftover removal: $(tr '\n' ';' < "$calls")"
    : > "$calls"; echo crowdsec-firewall-bouncer-iptables > "$installed"
    _loxprox_install_firewall_bouncer >/dev/null 2>&1
    [[ ! -s "$calls" ]] && pass "an operator's -iptables variant is left alone" || fail "-iptables install touched: $(tr '\n' ';' < "$calls")"
    grep -qE '^[^#]*install -y crowdsec-firewall-bouncer([^-]|$)' "$PROJECT_DIR/deploy.sh" "$PROJECT_DIR/tunnel-relay/install-relay.sh" \
        && fail "an 'install -y crowdsec-firewall-bouncer' (Debian's package) is left" || pass "no script installs Debian's crowdsec-firewall-bouncer"

    # Repository line: "any any", one line for Debian 12 and 13.
    [[ "$(_loxprox_crowdsec_repo_line)" == "deb [signed-by=$CROWDSEC_APT_KEYRING] https://packagecloud.io/crowdsec/crowdsec/any any main" ]] \
        && pass "repository line: packagecloud 'any any main', signed-by the pinned keyring" || fail "repo line: $(_loxprox_crowdsec_repo_line)"
    mkdir -p "$(dirname "$CROWDSEC_APT_LIST")"
    printf 'deb [signed-by=%s] https://packagecloud.io/crowdsec/crowdsec/debian bookworm main\n' "$CROWDSEC_APT_KEYRING" > "$CROWDSEC_APT_LIST"
    : > "$calls"
    _loxprox_crowdsec_repo_migrate >/dev/null 2>&1
    [[ "$(cat "$CROWDSEC_APT_LIST")" == "$(_loxprox_crowdsec_repo_line)" ]] && pass "earlier release's 'debian bookworm' line moved to 'any any'" \
                                                                          || fail "old line not migrated: $(cat "$CROWDSEC_APT_LIST")"
    grep -qx -- '-o DPkg::Lock::Timeout=300 update -q' "$calls" && pass "…followed by apt-get update" || fail "no apt-get update after the change"
    : > "$calls"
    _loxprox_crowdsec_repo_migrate >/dev/null 2>&1
    [[ ! -s "$calls" ]] && pass "current line: untouched, no update" || fail "current line rewritten: $(tr '\n' ';' < "$calls")"
    printf 'deb [signed-by=/etc/apt/keyrings/x.gpg] https://mirror.example/crowdsec any main\n' > "$CROWDSEC_APT_LIST"
    out=$(_loxprox_crowdsec_repo_migrate 2>&1)
    grep -q 'mirror.example' "$CROWDSEC_APT_LIST" && grep -q 'not the line deploy.sh writes' <<<"$out" \
        && pass "an operator's own CrowdSec source is left alone (with a warning)" || fail "operator line changed or not reported"
    for f in "$PROJECT_DIR/deploy.sh" "$PROJECT_DIR/tunnel-relay/install-relay.sh" "$PROJECT_DIR/phase2-gateway/install-gateway.sh"; do
        grep -qE '^[^#]*(echo|printf).*crowdsec/crowdsec/debian bookworm main' "$f" \
            && fail "$(basename "$f") still writes the 'debian bookworm' suite" || pass "$(basename "$f") writes no 'debian bookworm' suite"
    done

    # Pin: Debian's crowdsec / crowdsec-firewall-bouncer never installed.
    _loxprox_crowdsec_write_pin
    grep -qx 'Package: crowdsec crowdsec-firewall-bouncer' "$CROWDSEC_APT_PIN" && grep -qx 'Pin: release o=Debian' "$CROWDSEC_APT_PIN" \
        && grep -qx 'Pin-Priority: -1' "$CROWDSEC_APT_PIN" && pass "apt pin: Debian's crowdsec and crowdsec-firewall-bouncer at -1" \
        || fail "pin file: $(cat "$CROWDSEC_APT_PIN" 2>&1)"

    # The AppSec include's key: .local (Debian's package) wins, else the main
    # yaml (packagecloud's postinst); placeholders are no key.
    mkdir -p "$(dirname "$CROWDSEC_BOUNCER_CONF")"
    rm -f "$CROWDSEC_BOUNCER_CONF" "$CROWDSEC_BOUNCER_CONF.local"
    # shellcheck disable=SC2016  # literal placeholder
    printf 'mode: nftables\napi_key: ${API_KEY}\n' > "$CROWDSEC_BOUNCER_CONF"
    printf 'mode: nftables\napi_key: local-key-123\n' > "$CROWDSEC_BOUNCER_CONF.local"
    [[ "$(_loxprox_bouncer_api_key)" == "local-key-123" ]] && pass "API key from the .local override (installs from earlier releases)" \
                                                          || fail "key: '$(_loxprox_bouncer_api_key)'"
    rm -f "$CROWDSEC_BOUNCER_CONF.local"
    printf 'mode: nftables\napi_key: main-key-456\n' > "$CROWDSEC_BOUNCER_CONF"
    [[ "$(_loxprox_bouncer_api_key)" == "main-key-456" ]] && pass "API key from the main yaml (packagecloud's package, new installs)" \
                                                         || fail "key: '$(_loxprox_bouncer_api_key)'"
    printf 'mode: nftables\n# non-local crowdsec setup: please specify both api_url and api_key manually\n' > "$CROWDSEC_BOUNCER_CONF.local"
    [[ "$(_loxprox_bouncer_api_key)" == "main-key-456" ]] && pass ".local without api_key → main yaml's key" || fail "key: '$(_loxprox_bouncer_api_key)'"
    # shellcheck disable=SC2016  # literal placeholder
    printf 'api_key: ${API_KEY}\n' > "$CROWDSEC_BOUNCER_CONF"
    printf 'api_key: <API_KEY>\n' > "$CROWDSEC_BOUNCER_CONF.local"
    _loxprox_bouncer_api_key >/dev/null && fail "a placeholder was taken for a key" || pass "placeholders only → no key (the AppSec step degrades instead)"
    rm -f "$CROWDSEC_BOUNCER_CONF" "$CROWDSEC_BOUNCER_CONF.local" "$CROWDSEC_APT_LIST" "$CROWDSEC_APT_PIN" "$calls" "$installed"

    apt-get() { true; }
    dpkg-query() { return 1; }
}

# ── Cleanup ──────────────────────────────────────────────────────────────────

cleanup() {
    rm -rf "$MOCK_ROOT"
}

trap cleanup EXIT

# ── Main ─────────────────────────────────────────────────────────────────────

echo "═══════════════════════════════════════════════════════════════════════════════"
echo "  LoxProx — deploy.sh Portable Unit Tests"
echo "═══════════════════════════════════════════════════════════════════════════════"

test_validate_ip
test_validate_network
test_apply_sysctls
test_gpg_verifier
test_gpg_isolated_home
test_apparmor_utils_missing
test_setup_firewall
test_configure_nginx
test_configure_crowdsec
test_setup_logrotate
test_write_runtime_config
test_rollback_validation
test_crowdsec_install_no_curl_pipe

# v1.5.0 — config separation
test_load_config_sources_values
test_detect_live_install
test_extract_config_from_live_state
test_configure_nginx_preserves_existing_site

# v1.5.0 — optional TLS
test_tls_validate_config
test_tls_site_mutation_round_trip
test_tls_enable_refuses_noncanonical_listen
test_tls_acme_listener_written

# v2.0 — optional tunnel + resilience
test_tunnel_validate_config
test_tunnel_frpc_config_generation
test_tunnel_frpc_unit_hardening
test_tunnel_realip_conf
test_nginx_ws_location
test_acme_fallback_ca

# v2.1 — LoxProx Panel + CLI surface
test_gui_setup
test_gui_firewall_rule
test_cli_help_and_unknown_flag
test_restore_refuses_missing_archive

# 2026-10 health-audit fixes
test_cron_file_generation
test_mask_package_hubupdate
test_cron_health_check
test_logrotate_loxprox
test_setup_journald
test_setup_auditd
test_install_deploy_source
test_site_template_v3_upgrade

# 2026-10 breach hardening
test_breach_validation
test_breach_trusted_sources
test_breach_nginx_classes
test_breach_tls_gate
test_breach_firewall
test_breach_crowdsec
test_trap_exempt
test_breach_sshd
test_breach_unattended_upgrades
test_breach_runtime_config
test_breach_probes

# 2026-10 deploy follow-ups
test_secure_install_dir
test_unit_symlink_replaced
test_acme_home_everywhere
test_stray_acme_home_warning
test_umask_and_home
test_dir_modes_with_inherited_umask
test_gui_unit_stop_behaviour
test_pkg_installed_helper
test_apt_lock_wait
test_gateway_metric_readers

# 2026-10-21 CrowdSec acquisition
test_crowdsec_acquisition_dedupe
test_gateway_acquisition_checks

# 2026-12 Debian 13, CrowdSec "any" suite, post-quantum TLS (ADR 0007)
test_os_gate
test_tls_groups
test_crowdsec_packages

echo ""
echo "═══════════════════════════════════════════════════════════════════════════════"
echo -e "  Results: ${GREEN}$TESTS_PASSED passed${NC}, ${RED}$TESTS_FAILED failed${NC}"
echo "═══════════════════════════════════════════════════════════════════════════════"

[[ $TESTS_FAILED -eq 0 ]] && exit 0 || exit 1
