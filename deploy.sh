#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# Loxone Miniserver Gen 1 — Security Gateway Deployment Script
# ═══════════════════════════════════════════════════════════════════════════════
# Target: fresh Debian 12 (Bookworm) or Debian 13 (Trixie) VM on Proxmox — 1 vCPU / 1 GB RAM minimum,
#         2 vCPU / 2 GB recommended, 5 GB disk. VM only — LXC is refused at runtime
#         (kernel sysctls, auditd, AppArmor enforce, nftables silently no-op in
#         unprivileged containers). Override with ALLOW_LXC=1 at your own risk.
#
# Usage:
#   1. Run set-static-ip.sh first if the VM has no static IP yet.
#   2. Edit the CONFIGURATION section below.
#   3. chmod +x deploy.sh && ./deploy.sh
#
# The script is idempotent — safe to re-run.
# Rollback: ./deploy.sh --rollback
# All flags and env toggles: ./deploy.sh --help
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

# 2026-10: never inherit the launcher's umask. A deploy started with umask 077
# created /etc/systemd/journald.conf.d as 0700 and would leave files such as
# acme.sh's HTTP-01 challenge unreadable for nginx's worker. Modes that must be
# tighter than 022 are set explicitly where the file is written.
umask 022

# 2026-10: a root run without HOME (a systemd-run transient unit, which is
# also how the Panel launches apply / renew) made acme.sh fall back to
# /.acme.sh: a second ACME account and a certificate issued outside
# /root/.acme.sh. Every acme.sh call passes --home now; this keeps every other
# tool that resolves "~" honest too.
if [[ $EUID -eq 0 && ( -z "${HOME:-}" || "${HOME:-}" == "/" ) ]]; then
    HOME=$(awk -F: '$3 == 0 && !n++ {print $6}' /etc/passwd 2>/dev/null) || HOME=""
    [[ -n "$HOME" && "$HOME" != "/" ]] || HOME=/root
    export HOME
fi

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# CONFIGURATION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#
# Per-host configuration lives in /etc/loxprox/deploy.conf — NOT in this script.
# Upgrading no longer requires re-editing deploy.sh every time.
#
# First install:
#     sudo install -d -m 0750 /etc/loxprox
#     sudo cp deploy.conf.example /etc/loxprox/deploy.conf
#     sudo $EDITOR /etc/loxprox/deploy.conf      # fill in the [REQUIRED] values
#     sudo ./deploy.sh
#
# Upgrading from v1.3.x or earlier (no /etc/loxprox/deploy.conf yet):
#     sudo ./deploy.sh --bootstrap-config        # extracts your live values
#     sudo ./deploy.sh                           # normal run, sources the file
#
# Running deploy.sh without a deploy.conf and without an existing install is
# refused on purpose — that situation used to silently use placeholder values
# (192.168.1.100 etc.) and brick fresh-VM operators who forgot to edit the
# script. The error message points to deploy.conf.example.
#
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Default initializations — sourcing deploy.conf overrides these. The
# `${VAR-default}` form expands to VAR if set (any value including empty),
# otherwise default. Lets the integration test suite pre-set values via
# `export`/assignment before sourcing the script. Portable across bash 3.2+
# (the `[[ -v VAR ]]` test would be cleaner but requires bash 4.2).
LOXONE_IP="${LOXONE_IP-}"
LOXONE_PORT="${LOXONE_PORT-80}"
GATEWAY_IP="${GATEWAY_IP-}"
LAN_SUBNET="${LAN_SUBNET-}"
declare -p SSH_ALLOWED_SUBNETS &>/dev/null || SSH_ALLOWED_SUBNETS=()
RATE_LIMIT_REQ_PER_SEC="${RATE_LIMIT_REQ_PER_SEC-10}"
RATE_LIMIT_BURST="${RATE_LIMIT_BURST-100}"
RATE_LIMIT_CONN_PER_IP="${RATE_LIMIT_CONN_PER_IP-20}"
PROXY_CONNECT_TIMEOUT="${PROXY_CONNECT_TIMEOUT-10}"
PROXY_SEND_TIMEOUT="${PROXY_SEND_TIMEOUT-15}"
PROXY_READ_TIMEOUT="${PROXY_READ_TIMEOUT-15}"
CLIENT_BODY_TIMEOUT="${CLIENT_BODY_TIMEOUT-10}"
CLIENT_HEADER_TIMEOUT="${CLIENT_HEADER_TIMEOUT-10}"
ENABLE_APPSEC="${ENABLE_APPSEC-true}"
APPSEC_MODE="${APPSEC_MODE-enforce}"
declare -p CROWDSEC_WHITELIST_IPS &>/dev/null || CROWDSEC_WHITELIST_IPS=()
# 2026-10-21: the sources besides loopback and LAN_SUBNET that nginx trusts
# (admin / unknown paths, no auth / WebSocket limits). CROWDSEC_WHITELIST_IPS
# is ban exemption only and never grants that trust.
declare -p TRUSTED_SOURCES &>/dev/null || TRUSTED_SOURCES=()
TRUSTED_SOURCES_ALLOW_WIDE="${TRUSTED_SOURCES_ALLOW_WIDE-false}"
DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL-}"
ALERT_EMAIL="${ALERT_EMAIL-}"
AUTOREBOOT_TIME="${AUTOREBOOT_TIME-03:00}"
ENABLE_TLS="${ENABLE_TLS-false}"
TLS_DOMAIN="${TLS_DOMAIN-}"
TLS_EMAIL="${TLS_EMAIL-}"
TLS_ACME_SERVER="${TLS_ACME_SERVER-letsencrypt}"
# v2.0 — secondary CA tried automatically when the primary --issue fails.
# Set to "" to disable the fallback. acme.sh registers the ZeroSSL account
# automatically using TLS_EMAIL — no manual EAB credentials needed.
TLS_ACME_FALLBACK_SERVER="${TLS_ACME_FALLBACK_SERVER-zerossl}"
TLS_ACME_EXTRA="${TLS_ACME_EXTRA-}"
# v2.0 — optional frp tunnel (zero-open-ports remote access via relay VPS).
# See docs/TUNNEL-SETUP.md. Default off — the classic router port-forward
# path keeps working exactly as before.
ENABLE_TUNNEL="${ENABLE_TUNNEL-false}"
TUNNEL_SERVER_ADDR="${TUNNEL_SERVER_ADDR-}"
TUNNEL_SERVER_PORT="${TUNNEL_SERVER_PORT-7000}"
TUNNEL_PROTOCOL="${TUNNEL_PROTOCOL-quic}"
TUNNEL_TOKEN="${TUNNEL_TOKEN-}"
TUNNEL_PROXY_NAME="${TUNNEL_PROXY_NAME-loxone}"
TUNNEL_REMOTE_PORT="${TUNNEL_REMOTE_PORT-8443}"
TUNNEL_PUBLIC_HOST="${TUNNEL_PUBLIC_HOST-}"
# v2.1 — LoxProx Panel: LAN-only web GUI (QR invite, status, config editor).
# Default on. Reachability is bounded by nftables (LAN_SUBNET +
# SSH_ALLOWED_SUBNETS only), never by a router forward.
ENABLE_GUI="${ENABLE_GUI-true}"
GUI_PORT="${GUI_PORT-1081}"
GUI_PASSWORD="${GUI_PASSWORD-}"
# 2026-11 — further names the panel answers to (its Host-header allowlist).
GUI_HOSTS="${GUI_HOSTS-}"
# 2026-10 breach hardening — edge gating, ban ladders, SSH. Meanings in
# deploy.conf.example; every key is carried into config.env.
EXTRA_SERVER_NAMES="${EXTRA_SERVER_NAMES-}"
UNKNOWN_PATH_MODE="${UNKNOWN_PATH_MODE-log}"
TRAP_BAN_MODE="${TRAP_BAN_MODE-ban}"
REMOTE_ADMIN_PATHS="${REMOTE_ADMIN_PATHS-deny}"
BAN_HARD_LADDER="${BAN_HARD_LADDER-168h 2160h 8760h}"
BAN_SOFT_LADDER="${BAN_SOFT_LADDER-24h 168h 720h 2160h}"
# Must compile under Go RE2 (CrowdSec's `matches`) AND Python re: no lookarounds.
_LOXPROX_HARD_SCENARIOS_DEFAULT='^(loxprox/scanner-trap|crowdsecurity/(appsec-vpatch|vpatch-.+|http-cve-.+|CVE-.+|[A-Za-z0-9_]+-cve-.+|http-sensitive-files|http-backdoors-attempts|http-path-traversal-probing|http-admin-interface-probing|http-open-proxy))$'
BAN_HARD_SCENARIOS="${BAN_HARD_SCENARIOS-$_LOXPROX_HARD_SCENARIOS_DEFAULT}"
PROGRESSIVE_BAN_WINDOW_DAYS="${PROGRESSIVE_BAN_WINDOW_DAYS-365}"
SESSION_ALERT_ENABLED="${SESSION_ALERT_ENABLED-true}"
AUTH_RATE_ALERT_PER_CYCLE="${AUTH_RATE_ALERT_PER_CYCLE-20}"
SSH_ALLOW_USERS="${SSH_ALLOW_USERS-}"
GEOIP_IPV6_ENABLED="${GEOIP_IPV6_ENABLED-true}"
GEOIP_URL_BASE6="${GEOIP_URL_BASE6-}"
ASN_LEARNING_DAYS="${ASN_LEARNING_DAYS-7}"
SEC_UPDATE_MAX_AGE_DAYS="${SEC_UPDATE_MAX_AGE_DAYS-2}"
# 2026-10-21: sources exempt from the scanner trap and its bans, NOT trusted.
declare -p TRAP_EXEMPT_IPS &>/dev/null || TRAP_EXEMPT_IPS=()

# Operator config file path. Override via env (LOXPROX_DEPLOY_CONF=/path) for
# testing only — production callers should use the default.
LOXPROX_DEPLOY_CONF="${LOXPROX_DEPLOY_CONF:-/etc/loxprox/deploy.conf}"

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# INTERNALS — Do not edit below
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

LOG_FILE="${LOG_FILE:-/var/log/loxprox-deploy.log}"
BACKUP_DIR="${BACKUP_DIR:-/root/loxprox-backup-$(date +%Y%m%d-%H%M%S)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Absolute path of the running deploy.sh. install_deploy_source() repoints it
# at the persisted copy under $LOXPROX_DEPLOY_DIR before config.env records it
# for the LoxProx Panel's apply / renew jobs; this value is only the fallback
# when that copy could not be installed.
LOXPROX_DEPLOY_SH="${LOXPROX_DEPLOY_SH:-$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")}"
# 2026-10: persistent, root-only copy of the deploy source. The operator's
# unpack location is usually /tmp/loxprox-src-<ver>, which the /tmp tmpfs
# (setup_tmp_mount) loses on the next reboot — and the panel runs with
# PrivateTmp, so it never saw that directory in the first place.
LOXPROX_DEPLOY_DIR="${LOXPROX_DEPLOY_DIR:-/opt/loxprox/deploy}"
# 2026-10: the install dir every root-run LoxProx script lives in, and the
# systemd unit dir deploy.sh writes its units to (overridable for tests).
LOXPROX_INSTALL_DIR="${LOXPROX_INSTALL_DIR:-/opt/loxprox}"
SYSTEMD_UNIT_DIR="${SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
NGINX_SITE="${NGINX_SITE:-/etc/nginx/sites-available/loxone}"
NGINX_ENABLED="${NGINX_ENABLED:-/etc/nginx/sites-enabled/loxone}"
CROWDSEC_NGINX_ACQUIS="${CROWDSEC_NGINX_ACQUIS:-/etc/crowdsec/acquis.d/nginx.yaml}"
CROWDSEC_SSH_ACQUIS="${CROWDSEC_SSH_ACQUIS:-/etc/crowdsec/acquis.d/ssh.yaml}"
CROWDSEC_APPSEC_ACQUIS="${CROWDSEC_APPSEC_ACQUIS:-/etc/crowdsec/acquis.d/appsec.yaml}"
# v2.3 — APPSEC_MODE=monitor is delivered by a LOCAL AppSec config carrying the
# same rule set as the hub's crowdsecurity/virtual-patching (base-config +
# vpatch-*) with `default_remediation: allow`, which is CrowdSec's documented
# log-only switch: rules still evaluate and alert, the component answers the
# nginx auth_request with "allow", nothing is blocked. Written on monitor,
# removed on enforce.
CROWDSEC_APPSEC_CONFIG_DIR="${CROWDSEC_APPSEC_CONFIG_DIR:-/etc/crowdsec/appsec-configs}"
CROWDSEC_APPSEC_MONITOR_CONF="${CROWDSEC_APPSEC_MONITOR_CONF:-$CROWDSEC_APPSEC_CONFIG_DIR/loxprox-virtual-patching-monitor.yaml}"
CROWDSEC_APPSEC_MONITOR_NAME="${CROWDSEC_APPSEC_MONITOR_NAME:-loxprox/virtual-patching-monitor}"
NGINX_APPSEC_INCLUDE="${NGINX_APPSEC_INCLUDE:-/etc/nginx/crowdsec-appsec.conf}"
# A future cleanup target. A v1.5.0-dev iteration moved http-scope AppSec
# map + log_format here; that split was reverted (nginx rejects it — see
# configure_nginx for the parse-order explanation). Path is retained so
# `rm -f "$NGINX_APPSEC_AUDIT_CONF"` in configure_nginx can clean up any
# leftover file from dev iterations or downgraded installs.
NGINX_APPSEC_AUDIT_CONF="${NGINX_APPSEC_AUDIT_CONF:-/etc/nginx/conf.d/loxprox-appsec.conf}"
# v1.5.0 — optional TLS via acme.sh + HTTP-01.
NGINX_ACME_CONF="${NGINX_ACME_CONF:-/etc/nginx/conf.d/loxprox-acme.conf}"
LOXPROX_TLS_DIR="${LOXPROX_TLS_DIR:-/etc/loxprox/tls}"
ACME_HOME="${ACME_HOME:-/root/.acme.sh}"
ACME_WEBROOT="${ACME_WEBROOT:-/var/www/acme}"
# acme.sh pinned version + tarball SHA256. Update both together when bumping.
# Refresh procedure:
#   curl -sLI https://github.com/acmesh-official/acme.sh/releases/latest   # latest tag
#   curl -sLO https://github.com/acmesh-official/acme.sh/archive/refs/tags/<ver>.tar.gz
#   sha256sum <ver>.tar.gz
# The pin protects against tarball substitution between upstream's release
# moment and a fresh install.
ACMESH_VER="${ACMESH_VER:-3.1.3}"
ACMESH_SHA256="${ACMESH_SHA256:-efd12b265252f8875269960b6b31830731ccce2b3e6ff8e7ecfbee21fde35ab4}"
# v2.0 — frp pinned version + per-arch tarball SHA256s. Update all three
# together when bumping. Refresh procedure:
#   curl -s https://api.github.com/repos/fatedier/frp/releases/latest | grep tag_name
#   curl -sL https://github.com/fatedier/frp/releases/download/v<ver>/frp_sha256_checksums.txt
# The pin protects against tarball substitution between upstream's release
# moment and a fresh install (same rationale as the acme.sh pin above).
FRP_VER="${FRP_VER:-0.69.1}"
FRP_SHA256_AMD64="${FRP_SHA256_AMD64:-7be257b72dbbc60bcb3e0e25a5afd1dfac7b63f897084864d3c956dd3d5674e1}"
FRP_SHA256_ARM64="${FRP_SHA256_ARM64:-bbc0c75e896af3f292fb46ba09c844a04fa9b5ea3530c039c7af20637f836355}"
FRP_DIR="${FRP_DIR:-/etc/frp}"
FRPC_BIN="${FRPC_BIN:-/usr/local/bin/frpc}"
FRPC_CONF="${FRPC_CONF:-$FRP_DIR/frpc.toml}"
FRPC_UNIT="${FRPC_UNIT:-/etc/systemd/system/frpc.service}"
NGINX_TUNNEL_CONF="${NGINX_TUNNEL_CONF:-/etc/nginx/conf.d/loxprox-tunnel-realip.conf}"
# v2.1 — LoxProx Panel install targets.
GUI_UNIT="${GUI_UNIT:-/etc/systemd/system/loxprox-gui.service}"
GUI_APP="${GUI_APP:-/opt/loxprox/loxprox-gui.py}"
SYSCTL_CONF="${SYSCTL_CONF:-/etc/sysctl.d/99-security-gateway.conf}"
NFTABLES_CONF="${NFTABLES_CONF:-/etc/nftables.conf}"
LOGROTATE_CONF="${LOGROTATE_CONF:-/etc/logrotate.d/loxone-nginx}"
# 2026-10: rotation for LoxProx's own /var/log/loxprox-*.log files, and the
# stock Debian nginx stanza whose catch-all glob collides with LOGROTATE_CONF.
LOXPROX_LOGROTATE_CONF="${LOXPROX_LOGROTATE_CONF:-/etc/logrotate.d/loxprox}"
NGINX_STOCK_LOGROTATE="${NGINX_STOCK_LOGROTATE:-/etc/logrotate.d/nginx}"
# 2026-10: journald size cap drop-in.
JOURNALD_DROPIN="${JOURNALD_DROPIN:-/etc/systemd/journald.conf.d/50-loxprox.conf}"
JOURNALD_SYSTEM_MAX_USE="${JOURNALD_SYSTEM_MAX_USE:-300M}"
AUDIT_RULES_FILE="${AUDIT_RULES_FILE:-/etc/audit/rules.d/99-gateway.rules}"
# The two cron files deploy.sh owns (security monitoring + optional mail alert).
LOXPROX_CRON_FILE="${LOXPROX_CRON_FILE:-/etc/cron.d/loxprox}"
LOXPROX_ALERT_CRON_FILE="${LOXPROX_ALERT_CRON_FILE:-/etc/cron.d/loxprox-alert}"
GATEWAY_CONFIG_DIR="${GATEWAY_CONFIG_DIR:-/etc/loxprox}"
GATEWAY_CONFIG_FILE="${GATEWAY_CONFIG_FILE:-$GATEWAY_CONFIG_DIR/config.env}"
# 2026-10 breach hardening — files deploy.sh now owns (overridable for tests).
NGINX_MAIN_CONF="${NGINX_MAIN_CONF:-/etc/nginx/nginx.conf}"
NFTABLES_D_DIR="${NFTABLES_D_DIR:-/etc/nftables.d}"
SSHD_DROPIN="${SSHD_DROPIN:-/etc/ssh/sshd_config.d/99-loxprox.conf}"
UNATTENDED_UPGRADES_CONF="${UNATTENDED_UPGRADES_CONF:-/etc/apt/apt.conf.d/50unattended-upgrades}"
CROWDSEC_DIR="${CROWDSEC_DIR:-/etc/crowdsec}"
CROWDSEC_LOXPROX_ACQUIS="${CROWDSEC_LOXPROX_ACQUIS:-$CROWDSEC_DIR/acquis.d/loxprox.yaml}"
CROWDSEC_SCENARIO_DIR="${CROWDSEC_SCENARIO_DIR:-$CROWDSEC_DIR/scenarios}"
CROWDSEC_PROFILES="${CROWDSEC_PROFILES:-$CROWDSEC_DIR/profiles.yaml}"
CROWDSEC_CONFIG_LOCAL="${CROWDSEC_CONFIG_LOCAL:-$CROWDSEC_DIR/config.yaml.local}"
CROWDSEC_TRAP_EXEMPT_WHITELIST="${CROWDSEC_TRAP_EXEMPT_WHITELIST:-$CROWDSEC_DIR/parsers/s02-enrich/whitelist-loxprox-trap-exempt.yaml}"
LOXPROX_PASSWD_FILE="${LOXPROX_PASSWD_FILE:-/etc/passwd}"
# root's authorized_keys, for the SSH_ALLOW_USERS lockout guard (tests point it elsewhere).
LOXPROX_ROOT_AUTH_KEYS="${LOXPROX_ROOT_AUTH_KEYS:-/root/.ssh/authorized_keys}"
# The CrowdSec package's nightly blanket hub upgrade (masked by
# _loxprox_mask_package_hubupdate; overridable for tests).
CROWDSEC_HUBUPDATE_TIMER="${CROWDSEC_HUBUPDATE_TIMER:-crowdsec-hubupdate.timer}"
# 2026-12 (ADR 0007): the CrowdSec apt source, its keyring and the pin that
# keeps Debian's own crowdsec packages out (overridable for tests).
CROWDSEC_APT_LIST="${CROWDSEC_APT_LIST:-/etc/apt/sources.list.d/crowdsec.list}"
CROWDSEC_APT_KEYRING="${CROWDSEC_APT_KEYRING:-/etc/apt/keyrings/crowdsec-archive-keyring.gpg}"
CROWDSEC_APT_PIN="${CROWDSEC_APT_PIN:-/etc/apt/preferences.d/loxprox-crowdsec}"
CROWDSEC_BOUNCER_CONF="${CROWDSEC_BOUNCER_CONF:-$CROWDSEC_DIR/bouncers/crowdsec-firewall-bouncer.yaml}"
APPARMOR_NGINX_PROFILE="${APPARMOR_NGINX_PROFILE:-/etc/apparmor.d/usr.sbin.nginx}"
APPARMOR_PROFILES_FILE="${APPARMOR_PROFILES_FILE:-/sys/kernel/security/apparmor/profiles}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

log()   { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }
info()  { log "${BLUE}[INFO]${NC}  $1"; }
warn()  { log "${YELLOW}[WARN]${NC}  $1"; }
error() { log "${RED}[ERROR]${NC} $1"; }
ok()    { log "${GREEN}[OK]${NC}    $1"; }

banner() {
    echo ""
    echo "═══════════════════════════════════════════════════════════════════════════════"
    echo "  $1"
    echo "═══════════════════════════════════════════════════════════════════════════════"
    echo ""
}

check_root()    { [[ $EUID -eq 0 ]] || { error "Run as root."; exit 1; }; }
service_active(){ systemctl is-active --quiet "$1" 2>/dev/null; }

# 2026-10 — pipefail rule for this script: never pipe into a reader that can
# exit before its writer is done (`grep -q`, `grep -m`, `head`, `awk …exit`).
# The writer then dies of SIGPIPE, the pipeline returns 141 and a match reads
# as a miss (`dpkg -l | grep -q pkg` "found" nothing and re-ran apt-get).
# Capture first and match the captured text. tests/test_ops_configs.py
# enforces this for every shipped pipefail script.
_loxprox_pkg_installed() {
    [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" == "install ok installed" ]]
}

# 2026-12 (ADR 0007): "<ID> <VERSION_ID>" from os-release, e.g. "debian 13".
# Parsed, not sourced: os-release must not set variables in this script.
_loxprox_os_id() {
    local f="${LOXPROX_OS_RELEASE:-/etc/os-release}"
    [[ -r "$f" ]] || { printf 'unknown'; return 0; }
    awk -F= '
        $1 == "ID"         { v = $2; gsub(/"/, "", v); id = v }
        $1 == "VERSION_ID" { v = $2; gsub(/"/, "", v); ver = v }
        END { printf "%s %s", id, ver }' "$f"
}

# Supported targets: Debian 12 (bookworm) and Debian 13 (trixie).
_loxprox_os_supported() {
    case "$(_loxprox_os_id)" in
        "debian 12"|"debian 13") return 0 ;;
    esac
    return 1
}

# 2026-10: every apt-get call in this script goes through _loxprox_apt. On
# production a deploy's `apt-get install -y mmdb-bin` failed because
# apt-daily.timer held /var/lib/dpkg/lock-frontend at that very second.
#   * install / remove: DPkg::Lock::Timeout makes apt-get wait for the dpkg
#     locks instead of failing.
#   * update: that option does not cover the lists lock
#     (/var/lib/apt/lists/lock; Debian bug #1069167), so update is retried
#     while apt reports a held lock — any other failure returns at once.
# Both waits end after LOXPROX_APT_LOCK_TIMEOUT seconds.
LOXPROX_APT_LOCK_TIMEOUT="${LOXPROX_APT_LOCK_TIMEOUT:-300}"
_LOXPROX_APT_RETRY_DELAY=10
_loxprox_apt() {
    local -a lock_opt=(-o "DPkg::Lock::Timeout=${LOXPROX_APT_LOCK_TIMEOUT}")
    if [[ "${1:-}" != "update" ]]; then
        apt-get "${lock_opt[@]}" "$@"
        return
    fi
    local out rc waited=0
    while :; do
        # C locale: the lock message is matched below. `&& rc=0 || rc=$?`:
        # a failing update must reach the retry, not set -e.
        out=$(LC_ALL=C apt-get "${lock_opt[@]}" "$@" 2>&1) && rc=0 || rc=$?
        printf '%s\n' "$out"
        (( rc == 0 )) && return 0
        grep -q 'Could not get lock' <<<"$out" || return "$rc"
        (( waited < LOXPROX_APT_LOCK_TIMEOUT )) || return "$rc"
        info "apt lists lock held by another apt run (apt-daily?) — retrying apt-get update in ${_LOXPROX_APT_RETRY_DELAY}s"
        sleep "$_LOXPROX_APT_RETRY_DELAY"
        waited=$(( waited + _LOXPROX_APT_RETRY_DELAY ))
    done
}

# ─── Degraded-mode step wrapper (v2.3) ───────────────────────────────────────
#
# Core proxy configuration (preflight, sysctls, firewall, nginx, CrowdSec
# install, runtime config) stays fatal — a gateway that cannot proxy is not a
# gateway. Every OPTIONAL feature runs through run_optional_step instead: the
# failure is recorded, warned about loudly, and the run continues, so SSH
# hardening, monitoring, watchdogs and config.env are still applied. A failing
# TLS issuance aborting the run before setup_ssh_hardening was the structural
# cause of the v2.0.1 bug — `set -e` on a bare module call in main().
#
# health_check() prints every recorded step and exits 3 (distinct from the 1 it
# uses for failed health checks), so "ALL CHECKS PASSED" can never coexist with
# a silently skipped feature — for an operator or for automation.
_LOXPROX_DEGRADED_STEPS=()

run_optional_step() {
    local label="$1"; shift
    local rc=0
    "$@" || rc=$?
    if (( rc != 0 )); then
        _LOXPROX_DEGRADED_STEPS+=("$label (rc=$rc)")
        warn "STEP FAILED: $label (rc=$rc) — continuing in DEGRADED mode."
        warn "  This feature is NOT active; the rest of the deployment still runs."
        warn "  Fix the cause, then re-run: sudo bash deploy.sh"
    fi
    return 0
}

backup_file() {
    # H6: preserve each file's FULL path under $BACKUP_DIR/files/... plus a manifest,
    # so rollback() restores to the original location. The old flat-basename store
    # lost the path → restore sent the nginx site to /etc/loxone, etc.
    [[ -f "$1" ]] || return 0
    local dest="$BACKUP_DIR/files$1"
    # One snapshot per path per run. The first copy is the PRE-deploy state,
    # which is what --rollback has to restore; modules that rewrite the same
    # file again later in the run (TLS site mutation, site regeneration) must
    # not overwrite it with an intermediate version.
    [[ -e "$dest" ]] && return 0
    mkdir -p "$(dirname "$dest")"
    cp -a "$1" "$dest"
    printf '%s\n' "$1" >> "$BACKUP_DIR/manifest.txt"
    info "Backed up: $1"
    return 0
}

# ─── Install-dir + unit-file hygiene (2026-10) ───────────────────────────────
#
# Everything under $LOXPROX_INSTALL_DIR runs as root (cron jobs, timers, the
# panel, the persisted deploy source). On the production gateway the directory
# had been created by hand before deploy.sh managed it — owned by the SSH login
# user (uid 1000) — and two hand-copied unit files in it were too. deploy.sh's
# `cp` onto an existing file keeps that owner, so a non-root user could have
# rewritten root-run code; install_deploy_source rightly refused the directory.
# Normalise once per run, before anything is installed there: the directory is
# root:root 0755, nothing below it is owned by another user or writable by
# group/other. Symlinks are never followed (find -xdev, chown -h).
_loxprox_secure_install_dir() {
    local dir="$LOXPROX_INSTALL_DIR"
    if [[ -L "$dir" ]]; then
        error "$dir is a symlink — refusing to install root-run code through it."
        return 1
    fi
    if [[ -e "$dir" && ! -d "$dir" ]]; then
        error "$dir exists but is not a directory."
        return 1
    fi
    local before=""
    [[ -d "$dir" ]] && before=$(stat -c '%U:%G %a' "$dir" 2>/dev/null)
    install -d -m 0755 "$dir" && chmod 0755 "$dir" || { error "Cannot create/chmod $dir."; return 1; }

    local -a bad_pred=( ! -type l -perm /022 )
    if [[ $EUID -eq 0 ]]; then
        chown root:root "$dir" || { error "chown root:root $dir failed."; return 1; }
        bad_pred=( \( ! -user 0 -o ! -group 0 -o ! -type l -perm /022 \) )
    fi
    if [[ -n "$before" && "$before" != "root:root 755" && $EUID -eq 0 ]]; then
        warn "$dir was $before — reset to root:root 0755 (it holds root-run code)."
    fi
    local bad
    bad=$(find "$dir" -xdev -mindepth 1 "${bad_pred[@]}" -printf '%u:%g %m %p\n' 2>/dev/null) || true
    [[ -n "$bad" ]] || return 0
    warn "Entries under $dir writable or owned by a non-root user — fixing:"
    local line
    while IFS= read -r line; do warn "  $line"; done <<<"$bad"
    if [[ $EUID -eq 0 ]]; then
        find "$dir" -xdev -mindepth 1 \( ! -user 0 -o ! -group 0 \) -exec chown -h root:root {} + \
            || { error "chown under $dir failed."; return 1; }
    fi
    find "$dir" -xdev -mindepth 1 ! -type l -perm /022 -exec chmod go-w {} + \
        || { error "chmod under $dir failed."; return 1; }
    return 0
}

# Installs a systemd unit file deploy.sh owns as a regular root-owned 0644
# file. `cp`/`cat >` onto an existing SYMLINK write through it into the link
# target — for a unit once added with `systemctl link` from a user-writable
# place, that keeps the root-run unit editable by that user. The link is
# replaced by a real file instead (enable/wants symlinks keep working).
_loxprox_unlink_unit_symlink() {
    local dst="$1"
    if [[ -L "$dst" ]]; then
        warn "$dst was a symlink to $(readlink "$dst") — replacing it with a root-owned file."
        rm -f "$dst"
    fi
}

# 2026-10: directories deploy.sh owns get an explicit mode — `mkdir -p`
# leaves an existing directory as it is, so one created 0700 under an
# inherited umask 077 (journald.conf.d on the production gateway) would stay
# unreadable for non-root tools forever. `install -d -m` creates it with the
# mode; the chmod also corrects one that already exists.
_loxprox_mkdir_mode() {
    local mode="$1" dir="$2"
    install -d -m "$mode" "$dir" && chmod "$mode" "$dir"
}

# Installs a root-run script into the install dir as a NEW file: unlink
# first, then install root:root. `cp` onto an existing file kept its owner
# (the login user, on the production gateway) and, like `install`, rewrites
# the old inode in place — through a symlink, and under a copy of the script
# that a timer may be executing right now (bash reads scripts as it runs).
_loxprox_install_script() {
    local src="$1" dst="$2"
    rm -f "$dst"
    install -m 0755 -o root -g root "$src" "$dst" 2>/dev/null || install -m 0755 "$src" "$dst"
}

_loxprox_install_unit_file() {
    local src="$1" dst="$SYSTEMD_UNIT_DIR/$2"
    mkdir -p "$SYSTEMD_UNIT_DIR"
    _loxprox_unlink_unit_symlink "$dst"
    rm -f "$dst"
    install -m 0644 -o root -g root "$src" "$dst" 2>/dev/null || install -m 0644 "$src" "$dst"
}

validate_ip() {
    # Strict RFC 1918-style IPv4 validation: each octet 0-255
    local ip="$1"
    if [[ "$ip" =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$ ]]; then
        return 0
    fi
    # Fallback: try ipcalc if available for authoritative validation
    if command -v ipcalc &>/dev/null && ipcalc -c "$ip" &>/dev/null; then
        return 0
    fi
    error "Invalid IP: $ip"
    return 1
}

_loxprox_normalize_bool() {
    # Echoes "true" or "false" for the accepted spellings, nothing otherwise.
    # Callers treat the empty result as "operator typo" and abort.
    case "${1,,}" in
        true|yes|1)     printf 'true'  ;;
        false|no|0|"")  printf 'false' ;;
    esac
}

validate_network() {
    # Strict CIDR validation: each octet 0-255, prefix 0-32.
    # Shape-only checks (e.g. accepting 999.999.1.0/24) would slip through
    # preflight and yield invalid or unintended firewall behavior at reload.
    local cidr="$1"
    if [[ "$cidr" =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/([0-9]|[12][0-9]|3[0-2])$ ]]; then
        return 0
    fi
    if command -v ipcalc &>/dev/null && ipcalc -c "$cidr" &>/dev/null; then
        return 0
    fi
    error "Invalid CIDR: $cidr"
    return 1
}

# An IPv4/IPv6 address or CIDR, shape only and silent (no ipcalc fallback):
# the value goes into an nginx geo block, a CrowdSec YAML list and config.env.
_loxprox_is_addr_or_cidr() {
    local o='(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'
    local v4="^${o}(\\.${o}){3}(/([0-9]|[12][0-9]|3[0-2]))?\$"
    local v6='^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$'
    [[ "$1" =~ $v4 || "$1" =~ $v6 ]]
}

# 0 when the IPv4 address / CIDR $1 lies wholly inside the IPv4 CIDR $2.
# Octets are read as decimal (10#): a leading zero is not octal here.
_loxprox_v4_within() {
    local a b c d n o p=32 q=32
    [[ "$1" == */* ]] && p="${1##*/}"
    [[ "$2" == */* ]] && q="${2##*/}"
    IFS=. read -r a b c d <<<"${1%%/*}"
    n=$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
    IFS=. read -r a b c d <<<"${2%%/*}"
    o=$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
    (( p >= q && (q == 0 || (n >> (32 - q)) == (o >> (32 - q))) ))
}

# 0 when the address / CIDR $1 lies wholly inside loopback, link-local or a
# private range (RFC 1918, RFC 4193). Everything else counts as public —
# CGNAT (100.64.0.0/10) too: an ISP shares it between its customers.
_loxprox_is_private_net() {
    local addr="${1%%/*}" pfx="" r first
    [[ "$1" == */* ]] && pfx="${1##*/}"
    if [[ "$addr" == *:* ]]; then
        pfx="${pfx:-128}"
        [[ "${addr,,}" == "::1" && "$pfx" == "128" ]] && return 0
        first="${addr%%:*}"
        [[ "$first" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
        (( (16#$first & 0xfe00) == 0xfc00 && pfx >= 7 )) && return 0
        (( (16#$first & 0xffc0) == 0xfe80 && pfx >= 10 )) && return 0
        return 1
    fi
    for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16; do
        _loxprox_v4_within "$1" "$r" && return 0
    done
    return 1
}

# 2026-10-21: TRUSTED_SOURCES is the only way besides LAN_SUBNET into nginx's
# trusted map: such a source reaches the Miniserver's admin webservices and
# the unknown paths, and the auth / WebSocket limits never count it. So an
# entry must be an address or CIDR, and no wider than a household segment
# (IPv4 /24, IPv6 /48) unless TRUSTED_SOURCES_ALLOW_WIDE="true". A wider
# range is a provider's block (cloud, CDN, anycast, CGNAT), not one
# administrator's. A public entry is accepted with a warning: only the
# operator knows whether nobody else can send from it.
_loxprox_validate_trusted_sources() {
    local fail=0 e min norm
    norm=$(_loxprox_normalize_bool "$TRUSTED_SOURCES_ALLOW_WIDE")
    if [[ -z "$norm" ]]; then
        error "Invalid TRUSTED_SOURCES_ALLOW_WIDE value: '$TRUSTED_SOURCES_ALLOW_WIDE' (expected true/false)."
        return 1
    fi
    TRUSTED_SOURCES_ALLOW_WIDE="$norm"
    for e in "${TRUSTED_SOURCES[@]}"; do
        if ! _loxprox_is_addr_or_cidr "$e"; then
            error "TRUSTED_SOURCES entry '$e' is not an IPv4/IPv6 address or CIDR."
            fail=1
            continue
        fi
        min=24; [[ "$e" == *:* ]] && min=48
        if [[ "$e" =~ /([0-9]+)$ ]] && (( BASH_REMATCH[1] < min )); then
            if [[ "$TRUSTED_SOURCES_ALLOW_WIDE" != "true" ]]; then
                error "TRUSTED_SOURCES entry '$e' is wider than /$min: every address in it would reach the Miniserver's admin webservices, with no auth limit. Narrow it, or set TRUSTED_SOURCES_ALLOW_WIDE=\"true\" if you really own the whole range."
                fail=1
                continue
            fi
            warn "TRUSTED_SOURCES entry '$e' is wider than /$min (TRUSTED_SOURCES_ALLOW_WIDE=\"true\"): nginx trusts every address in it."
        fi
        if ! _loxprox_is_private_net "$e"; then
            warn "TRUSTED_SOURCES entry '$e' is a public address: nginx trusts it (admin and unknown paths, no auth / WebSocket limits). List only an address you control and nobody else can send from — never a cloud, CDN, anycast, CGNAT or monitoring-service address. For \"never ban\" alone use CROWDSEC_WHITELIST_IPS."
        fi
    done
    return "$fail"
}

# 2026-10 breach hardening: the new keys fail loudly on a typo instead of
# silently selecting the other behaviour. Modes are normalised in place.
_loxprox_validate_hardening_config() {
    local fail=0 tok key norm
    local -a toks=()
    case "${UNKNOWN_PATH_MODE,,}" in
        log|deny) UNKNOWN_PATH_MODE="${UNKNOWN_PATH_MODE,,}" ;;
        *) error "Invalid UNKNOWN_PATH_MODE '$UNKNOWN_PATH_MODE' (expected log/deny)."; fail=1 ;;
    esac
    case "${TRAP_BAN_MODE,,}" in
        ban|observe) TRAP_BAN_MODE="${TRAP_BAN_MODE,,}" ;;
        *) error "Invalid TRAP_BAN_MODE '$TRAP_BAN_MODE' (expected ban/observe)."; fail=1 ;;
    esac
    case "${REMOTE_ADMIN_PATHS,,}" in
        deny|allow) REMOTE_ADMIN_PATHS="${REMOTE_ADMIN_PATHS,,}" ;;
        *) error "Invalid REMOTE_ADMIN_PATHS '$REMOTE_ADMIN_PATHS' (expected deny/allow)."; fail=1 ;;
    esac
    # read -a, not an unquoted loop: "*.example.com" must not glob. Only the
    # server_name forms nginx accepts: a dotted name (an IP address too),
    # "*.example.com", ".example.com" (the name and every subdomain) and
    # "www.example.*" — never a bare "*" or a wildcard inside a label.
    local label='[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?'
    local dotted="${label}(\.${label})+" name1="${label}(\.${label})*"
    local re_name="^(${dotted}|\*\.${dotted}|\.${dotted}|${name1}\.\*)$"
    read -r -a toks <<<"$EXTRA_SERVER_NAMES"
    for tok in "${toks[@]}"; do
        [[ "$tok" =~ $re_name ]] \
            || { error "EXTRA_SERVER_NAMES entry '$tok' is not a host name nginx accepts (name.tld, *.name.tld, .name.tld, name.*)."; fail=1; }
    done
    for key in BAN_HARD_LADDER BAN_SOFT_LADDER; do
        read -r -a toks <<<"${!key}"
        (( ${#toks[@]} > 0 )) || { error "$key is empty."; fail=1; continue; }
        for tok in "${toks[@]}"; do
            [[ "$tok" =~ ^[1-9][0-9]*[mhd]$ ]] \
                || { error "$key entry '$tok' is not a duration like 24h or 7d."; fail=1; }
        done
    done
    # The pattern lands in profiles.yaml (single-quoted YAML around a
    # double-quoted expr string) and in config.env (a double-quoted shell
    # value): no quote, backslash or backtick, no "$name"/"$(" expansion, no
    # lookaround (Go RE2 has none). Python re must accept it as well.
    local re_chars='^[][A-Za-z0-9_./|()^$+*?:{},-]+$' re_expand='\$[A-Za-z0-9_({]' re_look='\(\?(=|!|<)'
    if [[ ! "$BAN_HARD_SCENARIOS" =~ $re_chars || "$BAN_HARD_SCENARIOS" =~ $re_expand || "$BAN_HARD_SCENARIOS" =~ $re_look ]]; then
        error "BAN_HARD_SCENARIOS contains characters or constructs deploy.sh cannot carry safely: $BAN_HARD_SCENARIOS"
        fail=1
    elif command -v python3 >/dev/null 2>&1 \
            && ! python3 -c 'import re, sys; re.compile(sys.argv[1])' "$BAN_HARD_SCENARIOS" 2>/dev/null; then
        error "BAN_HARD_SCENARIOS is not a valid regular expression: $BAN_HARD_SCENARIOS"
        fail=1
    fi
    for key in PROGRESSIVE_BAN_WINDOW_DAYS AUTH_RATE_ALERT_PER_CYCLE ASN_LEARNING_DAYS SEC_UPDATE_MAX_AGE_DAYS; do
        [[ "${!key}" =~ ^[1-9][0-9]*$ ]] || { error "$key='${!key}' is not a positive number."; fail=1; }
    done
    for key in SESSION_ALERT_ENABLED GEOIP_IPV6_ENABLED; do
        norm=$(_loxprox_normalize_bool "${!key}")
        if [[ -z "$norm" ]]; then error "Invalid $key value: '${!key}' (expected true/false)."; fail=1
        else printf -v "$key" '%s' "$norm"; fi
    done
    read -r -a toks <<<"$SSH_ALLOW_USERS"
    for tok in "${toks[@]}"; do
        [[ "$tok" =~ ^[A-Za-z0-9._*?@/:-]+$ ]] \
            || { error "SSH_ALLOW_USERS entry '$tok' is not a user or user@host pattern."; fail=1; }
    done
    # GUI_HOSTS is the panel's DNS-rebinding guard, compared exactly against
    # the Host header without its port: a host name (one label or dotted), an
    # IPv4 address or an IPv6 address (two colons at least). No wildcard, no
    # port, no brackets. The panel drops such an entry silently; here it fails.
    local re_gui="^(${name1}|[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*)$"
    read -r -a toks <<<"$GUI_HOSTS"
    for tok in "${toks[@]}"; do
        [[ "$tok" =~ $re_gui ]] \
            || { error "GUI_HOSTS entry '$tok' is not a host name or address (no wildcard, no port)."; fail=1; }
    done
    if [[ -n "$GEOIP_URL_BASE6" && ! "$GEOIP_URL_BASE6" =~ ^https://[A-Za-z0-9./_:-]+$ ]]; then
        error "GEOIP_URL_BASE6 must be an https:// URL without quotes or spaces."
        fail=1
    fi
    _loxprox_validate_trusted_sources || fail=1
    _loxprox_validate_trap_exempt || fail=1
    return "$fail"
}

# 2026-10-21: TRAP_EXEMPT_IPS — addresses / CIDRs only, and never a trusted
# source: an exempt address keeps every limit and denial, a trusted one —
# loopback, LAN_SUBNET, TRUSTED_SOURCES — has none, so an entry that is or
# lies inside a trusted network is refused. One that overlaps
# CROWDSEC_WHITELIST_IPS is refused as well (the stricter of the two rules,
# kept from before the trust split): loxprox/trap-exempt already never bans
# it, and one never-ban list per source keeps each exemption's reason in
# one place. python3, where present, checks the values exactly (no host
# bits, overlaps).
_loxprox_validate_trap_exempt() {
    local fail=0 e t out min
    for e in "${TRAP_EXEMPT_IPS[@]}"; do
        if ! _loxprox_is_addr_or_cidr "$e"; then
            error "TRAP_EXEMPT_IPS entry '$e' is not an IPv4/IPv6 address or CIDR."; fail=1; continue
        fi
        for t in 127.0.0.0/8 ::1 "$LAN_SUBNET" "${TRUSTED_SOURCES[@]}"; do
            [[ "$e" == "$t" ]] && { error "TRAP_EXEMPT_IPS entry '$e' is trusted ($t) — exempt sources must not be trusted."; fail=1; }
        done
        for t in "${CROWDSEC_WHITELIST_IPS[@]}"; do
            [[ "$e" == "$t" ]] && { error "TRAP_EXEMPT_IPS entry '$e' is also in CROWDSEC_WHITELIST_IPS — list a source in one never-ban list only."; fail=1; }
        done
        min=24; [[ "$e" == *:* ]] && min=48
        if [[ "$e" =~ /([0-9]+)$ ]] && (( BASH_REMATCH[1] < min )); then
            warn "TRAP_EXEMPT_IPS entry '$e' is wider than /$min — the trap logs and bans nothing from that whole range."
        fi
    done
    if (( fail || ${#TRAP_EXEMPT_IPS[@]} == 0 )) || ! command -v python3 >/dev/null 2>&1; then
        return "$fail"
    fi
    local -a trusted=(127.0.0.0/8 ::1 "$LAN_SUBNET" "${TRUSTED_SOURCES[@]}")
    out=$(python3 -I - "${#TRAP_EXEMPT_IPS[@]}" "${TRAP_EXEMPT_IPS[@]}" "${#trusted[@]}" "${trusted[@]}" "${CROWDSEC_WHITELIST_IPS[@]}" <<'PY'
import ipaddress, sys
a = sys.argv[1:]
n = int(a[0])
exempt, m = a[1:1 + n], int(a[1 + n])
def nets(values):
    out = []
    for t in values:
        try:
            out.append((t, ipaddress.ip_network(t, strict=False)))
        except ValueError:
            pass
    return out
trusted, never_ban = nets(a[2 + n:2 + n + m]), nets(a[2 + n + m:])
def hit(net, lst):
    return next((t for t, tnet in lst if tnet.version == net.version and tnet.overlaps(net)), None)
for e in exempt:
    try:
        net = ipaddress.ip_network(e)
    except ValueError as exc:
        print(f"TRAP_EXEMPT_IPS entry '{e}' is not a valid address or network ({exc}).")
        continue
    t = hit(net, trusted)
    if t:
        print(f"TRAP_EXEMPT_IPS entry '{e}' overlaps the trusted network {t} — exempt sources must not be trusted.")
        continue
    t = hit(net, never_ban)
    if t:
        print(f"TRAP_EXEMPT_IPS entry '{e}' overlaps the CROWDSEC_WHITELIST_IPS entry {t} — list a source in one never-ban list only.")
PY
)
    [[ -z "$out" ]] && return 0
    while IFS= read -r t; do error "$t"; done <<<"$out"
    return 1
}

# ─── Configuration loader ────────────────────────────────────────────────────
#
# v1.5.0 split: REQUIRED/OPTIONAL values live in /etc/loxprox/deploy.conf, not
# in this script. The loader is permissive about the file's existence and
# returns 1 instead of exiting, so main() can decide how to react (offer the
# operator a bootstrap path versus refuse with a clear message).
#
_loxprox_load_config() {
    if [[ ! -f "$LOXPROX_DEPLOY_CONF" ]]; then
        return 1
    fi
    # v2.0: the file may now carry TUNNEL_TOKEN. The bootstrap path installs
    # it 0640, but a hand-copied `cp deploy.conf.example` yields 0644 —
    # tighten on every load (best-effort: tests run unprivileged).
    chmod 0640 "$LOXPROX_DEPLOY_CONF" 2>/dev/null || true
    # shellcheck disable=SC1090
    source "$LOXPROX_DEPLOY_CONF"
    return 0
}

# Echoes the value $1 would have after sourcing the operator's deploy.conf, or
# nothing when the file or the key is absent. Runs in a subshell: the bootstrap
# path must READ an existing config without adopting it into the running shell.
_loxprox_conf_value() {
    local var="$1"
    [[ -f "$LOXPROX_DEPLOY_CONF" ]] || return 0
    (
        set +u
        unset "$var"
        # shellcheck disable=SC1090
        source "$LOXPROX_DEPLOY_CONF" >/dev/null 2>&1 || true
        printf '%s' "${!var}"
    )
}

# Echoes a top-level `key = value` from frpc.toml (quotes stripped), or nothing.
# The tunnel's live parameters exist nowhere else once deploy.conf is gone.
_loxprox_frpc_value() {
    local key="$1"
    [[ -f "$FRPC_CONF" ]] || return 0
    awk -v k="$key" '
        {
            line = $0
            # Skip full-line comments only: a token value may itself contain a hash.
            if (line ~ /^[[:space:]]*#/) next
            eq = index(line, "=")
            if (eq == 0) next
            name = substr(line, 1, eq - 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
            if (name != k) next
            v = substr(line, eq + 1)
            gsub(/^[[:space:]]*"?|"?[[:space:]]*$/, "", v)
            print v
            exit
        }' "$FRPC_CONF"
}

# Returns 0 if signals of a previous LoxProx install are present on the box.
# Used by main() to distinguish "fresh VM, operator forgot to edit config"
# from "existing install upgrading to v1.5.0 for the first time."
_loxprox_detect_live_install() {
    [[ -f "$NGINX_SITE" ]] && return 0
    [[ -d /opt/loxprox && -n "$(ls -A /opt/loxprox 2>/dev/null)" ]] && return 0
    [[ -f /etc/audit/rules.d/99-gateway.rules ]] && return 0
    return 1
}

# Extracts a deploy.conf candidate from the live state of an existing install
# and writes it to $1. Returns 0 on success, 1 if any REQUIRED value could not
# be recovered.
#
# Source of truth for each value:
#   LOXONE_IP / PORT       — /etc/nginx/sites-available/loxone (upstream block)
#   GATEWAY_IP             — `hostname -I` primary address
#   LAN_SUBNET             — first kernel-proto link-scope route
#   SSH_ALLOWED_SUBNETS    — /etc/nftables.conf "tcp dport 22 ip saddr {...}"
#   ENABLE_APPSEC          — presence of `auth_request /crowdsec-appsec` in nginx site
#   APPSEC_MODE            — /etc/crowdsec/acquis.d/appsec.yaml (monitor config ref)
#   CROWDSEC_WHITELIST_IPS — /etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml
#   TRAP_EXEMPT_IPS        — .../s02-enrich/whitelist-loxprox-trap-exempt.yaml
#   DISCORD_WEBHOOK_URL    — /etc/loxprox/config.env (runtime config, separate file)
#   ENABLE_TLS / TLS_*     — TLS marker in the nginx site, acme.sh state
#   ENABLE_TUNNEL/TUNNEL_* — frpc unit + /etc/frp/frpc.toml
#   ENABLE_GUI / GUI_PORT  — panel unit + /etc/loxprox/config.env
#   TRUSTED_SOURCES        — an existing deploy.conf only (never the live geo)
#
# v2.3 (H1): the TLS, tunnel and panel keys used to be omitted entirely, so the
# first `deploy.sh` after a bootstrap reverted the TLS site (cleartext on a
# WAN-forwarded :1080) or tore down a live tunnel. EVERY key deploy.sh reads is
# emitted now. Precedence per key: an existing deploy.conf wins (operator
# intent), then the live host state, then the repo default — which makes
# bootstrap-then-deploy a no-op with respect to TLS and tunnel state.
#
# Rate limits, timeouts, and AUTOREBOOT_TIME are NOT extracted — they're written
# as repo defaults and the operator can edit deploy.conf afterwards if they
# diverged from the defaults. The repo defaults match what every deploy from
# v1.0 through v1.4 used.
_loxprox_extract_config_from_live_state() {
    local out="$1"
    local loxone_ip="" loxone_port="80"
    local gateway_ip="" lan_subnet=""
    local ssh_subnets_arr=()
    local enable_appsec="false" appsec_mode="enforce"
    local webhook=""
    local whitelist_lines=()

    if [[ -f "$NGINX_SITE" ]]; then
        local upstream_line
        upstream_line=$(grep -oE 'server[[:space:]]+[0-9.]+:[0-9]+' "$NGINX_SITE" | awk '!n++ {print $2}')
        if [[ -n "$upstream_line" ]]; then
            loxone_ip="${upstream_line%:*}"
            loxone_port="${upstream_line#*:}"
        fi
        # Whitespace-tolerant. Live nginx configs often have aligned columns
        # (`auth_request      /crowdsec-appsec;`), which a literal single-space
        # match misses — that bug existed in an earlier v1.5.0-dev iteration and the maintainer's own
        # upgrade-from-v1.4.0 hit it (ENABLE_APPSEC=false was extracted from a
        # VM that obviously had AppSec on, because of the column alignment in
        # its hand-edited site config). Fixed in v1.5.1.
        if grep -qE 'auth_request[[:space:]]+/crowdsec-appsec' "$NGINX_SITE"; then
            enable_appsec="true"
        fi
    fi

    if [[ -f "$NFTABLES_CONF" ]]; then
        local ssh_set
        ssh_set=$(grep -oE 'tcp dport 22 ip saddr \{[^}]+\}' "$NFTABLES_CONF" | sed -n 1p \
                  | sed -E 's/.*\{[[:space:]]*//; s/[[:space:]]*\}.*//; s/[[:space:]]+//g')
        if [[ -n "$ssh_set" ]]; then
            local oldIFS="$IFS"; IFS=','
            local cidr
            for cidr in $ssh_set; do
                [[ -n "$cidr" ]] && ssh_subnets_arr+=("$cidr")
            done
            IFS="$oldIFS"
        fi
    fi

    gateway_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    lan_subnet=$(ip route 2>/dev/null | awk '/proto kernel/ && /scope link/ && !n++ {print $1}')

    if [[ "$enable_appsec" == "true" && -f "$CROWDSEC_APPSEC_ACQUIS" ]]; then
        # v2.3 expresses monitor mode by pointing the acquisition at the local
        # log-only AppSec config; pre-v2.3 files may still carry a `mode:` key
        # (which CrowdSec never honoured — see H11 in the sweep-4 audit).
        local mode_line
        mode_line=$(grep -m1 -E '^\s*mode:\s*' "$CROWDSEC_APPSEC_ACQUIS") || mode_line=""
        if [[ "$mode_line" =~ monitor ]] || grep -qF "$CROWDSEC_APPSEC_MONITOR_NAME" "$CROWDSEC_APPSEC_ACQUIS"; then
            appsec_mode="monitor"
        fi
    fi

    if [[ -f /etc/loxprox/config.env ]]; then
        webhook=$(awk -F'=' '/^DISCORD_WEBHOOK_URL=/{
            v=$2; gsub(/^[ "\047]+|[ "\047]+$/, "", v); print v; exit
        }' /etc/loxprox/config.env)
    fi

    if [[ -f /etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml ]]; then
        local wl_line
        while IFS= read -r wl_line; do
            [[ -n "$wl_line" ]] && whitelist_lines+=("$wl_line")
        done < <(awk '/^[[:space:]]*-[[:space:]]+/{
            gsub(/^[[:space:]]*-[[:space:]]*"?|"?[[:space:]]*$/, "");
            print
        }' /etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml)
    fi
    # Address-shaped entries only: they are written into a file root sources.
    local exempt_lines=() ex_line
    if [[ -f "$CROWDSEC_TRAP_EXEMPT_WHITELIST" ]]; then
        while IFS= read -r ex_line; do
            _loxprox_is_addr_or_cidr "$ex_line" && exempt_lines+=("$ex_line")
        done < <(awk '/^[[:space:]]*-[[:space:]]+/ { gsub(/^[[:space:]]*-[[:space:]]*"?|"?[[:space:]]*$/, ""); print }' \
                     "$CROWDSEC_TRAP_EXEMPT_WHITELIST")
    fi

    # ── H1: TLS / tunnel / panel state ───────────────────────────────────────
    # An existing deploy.conf always wins; otherwise read what the host runs.
    local enable_tls tls_domain tls_email tls_acme_server tls_acme_fallback tls_acme_extra
    enable_tls=$(_loxprox_conf_value ENABLE_TLS)
    if [[ -z "$enable_tls" ]]; then
        if _loxprox_site_in_tls_mode || [[ -f "$NGINX_ACME_CONF" ]]; then
            enable_tls="true"
        else
            enable_tls="false"
        fi
    fi
    tls_domain=$(_loxprox_conf_value TLS_DOMAIN)
    if [[ -z "$tls_domain" && -d "$ACME_HOME" ]]; then
        # acme.sh keeps one directory per issued domain ("<fqdn>" or
        # "<fqdn>_ecc") — the only on-disk record of what was issued.
        local acme_dir acme_base
        for acme_dir in "$ACME_HOME"/*/; do
            acme_base=$(basename "$acme_dir")
            acme_base="${acme_base%_ecc}"
            [[ "$acme_base" == *.* ]] || continue
            tls_domain="$acme_base"
            break
        done
    fi
    tls_email=$(_loxprox_conf_value TLS_EMAIL)
    if [[ -z "$tls_email" && -f "$ACME_HOME/account.conf" ]]; then
        tls_email=$(awk -F"'" '/^ACCOUNT_EMAIL=/{print $2; exit}' "$ACME_HOME/account.conf")
    fi
    # The CA short names are not recoverable from acme.sh state in a form worth
    # guessing at; the repo defaults are what every LoxProx install used.
    tls_acme_server=$(_loxprox_conf_value TLS_ACME_SERVER);     : "${tls_acme_server:=letsencrypt}"
    tls_acme_fallback=$(_loxprox_conf_value TLS_ACME_FALLBACK_SERVER); : "${tls_acme_fallback:=zerossl}"
    tls_acme_extra=$(_loxprox_conf_value TLS_ACME_EXTRA)

    local enable_tunnel tunnel_addr tunnel_port tunnel_proto tunnel_token
    local tunnel_proxy_name tunnel_remote_port tunnel_public_host
    enable_tunnel=$(_loxprox_conf_value ENABLE_TUNNEL)
    if [[ -z "$enable_tunnel" ]]; then
        if [[ -f "$NGINX_TUNNEL_CONF" ]] || systemctl is-enabled --quiet frpc 2>/dev/null; then
            enable_tunnel="true"
        else
            enable_tunnel="false"
        fi
    fi
    tunnel_addr=$(_loxprox_conf_value TUNNEL_SERVER_ADDR);   : "${tunnel_addr:=$(_loxprox_frpc_value serverAddr)}"
    tunnel_port=$(_loxprox_conf_value TUNNEL_SERVER_PORT);   : "${tunnel_port:=$(_loxprox_frpc_value serverPort)}"
    : "${tunnel_port:=7000}"
    tunnel_proto=$(_loxprox_conf_value TUNNEL_PROTOCOL);     : "${tunnel_proto:=$(_loxprox_frpc_value transport.protocol)}"
    : "${tunnel_proto:=quic}"
    tunnel_token=$(_loxprox_conf_value TUNNEL_TOKEN);        : "${tunnel_token:=$(_loxprox_frpc_value auth.token)}"
    tunnel_proxy_name=$(_loxprox_conf_value TUNNEL_PROXY_NAME); : "${tunnel_proxy_name:=$(_loxprox_frpc_value name)}"
    : "${tunnel_proxy_name:=loxone}"
    tunnel_remote_port=$(_loxprox_conf_value TUNNEL_REMOTE_PORT); : "${tunnel_remote_port:=$(_loxprox_frpc_value remotePort)}"
    : "${tunnel_remote_port:=8443}"
    tunnel_public_host=$(_loxprox_conf_value TUNNEL_PUBLIC_HOST)
    if [[ -z "$tunnel_public_host" && -f /etc/loxprox/config.env ]]; then
        tunnel_public_host=$(awk -F'=' '/^TUNNEL_PUBLIC_HOST=/{
            v=$2; gsub(/^[ "\047]+|[ "\047]+$/, "", v); print v; exit
        }' /etc/loxprox/config.env)
    fi

    local enable_gui gui_port gui_password
    enable_gui=$(_loxprox_conf_value ENABLE_GUI)
    if [[ -z "$enable_gui" ]]; then
        if [[ -f "$GUI_UNIT" ]]; then enable_gui="true"; else enable_gui="false"; fi
    fi
    gui_port=$(_loxprox_conf_value GUI_PORT)
    if [[ -z "$gui_port" && -f /etc/loxprox/config.env ]]; then
        gui_port=$(awk -F'=' '/^GUI_PORT=/{
            v=$2; gsub(/^[ "\047]+|[ "\047]+$/, "", v); print v; exit
        }' /etc/loxprox/config.env)
    fi
    : "${gui_port:=1081}"
    gui_password=$(_loxprox_conf_value GUI_PASSWORD)
    # GUI_HOSTS exists only in deploy.conf. Carry name- or address-shaped
    # tokens over; anything else is dropped, never quoted into the candidate.
    local gui_hosts gui_host_tok
    local -a gui_host_toks=() gui_host_keep=()
    read -r -a gui_host_toks <<<"$(_loxprox_conf_value GUI_HOSTS)"
    for gui_host_tok in "${gui_host_toks[@]}"; do
        if [[ "$gui_host_tok" =~ ^[A-Za-z0-9.:-]+$ ]]; then gui_host_keep+=("$gui_host_tok"); fi
    done
    gui_hosts="${gui_host_keep[*]}"

    # 2026-10-21: nginx trust is operator intent only. It comes from an
    # existing deploy.conf and is never read back from the live geo, which on
    # an older install still lists the CrowdSec whitelist. Absent = none.
    local -a trusted_lines=()
    local tr_line allow_wide
    if [[ -f "$LOXPROX_DEPLOY_CONF" ]]; then
        # shellcheck disable=SC1090
        while IFS= read -r tr_line; do
            _loxprox_is_addr_or_cidr "$tr_line" && trusted_lines+=("$tr_line")
        done < <(set +u; unset TRUSTED_SOURCES; source "$LOXPROX_DEPLOY_CONF" >/dev/null 2>&1
                 printf '%s\n' "${TRUSTED_SOURCES[@]}")
    fi
    allow_wide=$(_loxprox_conf_value TRUSTED_SOURCES_ALLOW_WIDE); : "${allow_wide:=false}"

    # Alerting values live in config.env once deploy.sh has run at least once.
    local alert_email
    alert_email=$(_loxprox_conf_value ALERT_EMAIL)
    if [[ -z "$alert_email" && -f /etc/loxprox/config.env ]]; then
        alert_email=$(awk -F'=' '/^ALERT_EMAIL=/{
            v=$2; gsub(/^[ "\047]+|[ "\047]+$/, "", v); print v; exit
        }' /etc/loxprox/config.env)
    fi

    if [[ "$enable_tls" == "true" && -z "$tls_domain" ]]; then
        warn "This host serves HTTPS but TLS_DOMAIN could not be recovered."
        warn "  Fill TLS_DOMAIN in $LOXPROX_DEPLOY_CONF BEFORE the next deploy —"
        warn "  otherwise the TLS step fails (the site keeps its current TLS config)."
    fi
    if [[ "$enable_tunnel" == "true" && -z "$tunnel_token" ]]; then
        warn "This host runs the frp tunnel but TUNNEL_TOKEN could not be recovered."
        warn "  Copy the token from the relay's /etc/loxprox-relay/relay.conf into"
        warn "  $LOXPROX_DEPLOY_CONF before the next deploy."
    fi

    local missing=()
    [[ -z "$loxone_ip" ]] && missing+=("LOXONE_IP")
    [[ -z "$gateway_ip" ]] && missing+=("GATEWAY_IP")
    [[ -z "$lan_subnet" ]] && missing+=("LAN_SUBNET")
    [[ ${#ssh_subnets_arr[@]} -eq 0 ]] && missing+=("SSH_ALLOWED_SUBNETS")
    if (( ${#missing[@]} > 0 )); then
        error "Could not extract from live state: ${missing[*]}"
        error "Live state is incomplete — you'll have to write deploy.conf by hand."
        error "Copy deploy.conf.example to $LOXPROX_DEPLOY_CONF and fill in the values."
        return 1
    fi

    {
        echo "# Generated by deploy.sh --bootstrap-config on $(date -Iseconds)"
        echo "# Extracted from the live state of an existing LoxProx install."
        echo "# Review every value before re-running deploy.sh — these are best-effort"
        echo "# reads from /etc/nginx, /etc/nftables.conf, and /etc/crowdsec."
        echo
        echo "LOXONE_IP=\"$loxone_ip\""
        echo "LOXONE_PORT=\"$loxone_port\""
        echo "GATEWAY_IP=\"$gateway_ip\""
        echo "LAN_SUBNET=\"$lan_subnet\""
        printf 'SSH_ALLOWED_SUBNETS=('
        local s
        for s in "${ssh_subnets_arr[@]}"; do
            printf ' "%s"' "$s"
        done
        printf ' )\n'
        echo
        echo "# Defaults preserved; the live nginx config still uses these. Adjust"
        echo "# only if you want to change the rate-limiting posture."
        echo "RATE_LIMIT_REQ_PER_SEC=\"10\""
        echo "RATE_LIMIT_BURST=\"100\""
        echo "RATE_LIMIT_CONN_PER_IP=\"20\""
        echo "PROXY_CONNECT_TIMEOUT=\"10\""
        echo "PROXY_SEND_TIMEOUT=\"15\""
        echo "PROXY_READ_TIMEOUT=\"15\""
        echo "CLIENT_BODY_TIMEOUT=\"10\""
        echo "CLIENT_HEADER_TIMEOUT=\"10\""
        echo
        echo "ENABLE_APPSEC=\"$enable_appsec\""
        echo "APPSEC_MODE=\"$appsec_mode\""
        echo
        echo "CROWDSEC_WHITELIST_IPS=("
        local w
        if (( ${#whitelist_lines[@]} > 0 )); then
            for w in "${whitelist_lines[@]}"; do
                echo "    \"$w\""
            done
        else
            echo "    \"$lan_subnet\"   # fallback — extracted LAN_SUBNET"
        fi
        echo ")"
        echo "# Exempt from the scanner trap and its bans, not trusted (deploy.conf.example)."
        printf 'TRAP_EXEMPT_IPS=('
        (( ${#exempt_lines[@]} )) && printf ' "%s"' "${exempt_lines[@]}"
        printf ' )\n'
        echo
        echo "DISCORD_WEBHOOK_URL=\"$webhook\""
        echo "ALERT_EMAIL=\"$alert_email\""
        echo "AUTOREBOOT_TIME=\"03:00\""
        echo
        echo "# TLS — carried over from this host's live state (or from the deploy.conf"
        echo "# that was already here). Never omitted: a missing ENABLE_TLS key would"
        echo "# make the next deploy revert HTTPS and serve cleartext on :1080."
        echo "ENABLE_TLS=\"$enable_tls\""
        echo "TLS_DOMAIN=\"$tls_domain\""
        echo "TLS_EMAIL=\"$tls_email\""
        echo "TLS_ACME_SERVER=\"$tls_acme_server\""
        echo "TLS_ACME_FALLBACK_SERVER=\"$tls_acme_fallback\""
        echo "TLS_ACME_EXTRA=\"$tls_acme_extra\""
        echo
        echo "# Tunnel — same rule: omitting these keys would stop a live frp tunnel"
        echo "# on the next deploy. TUNNEL_TOKEN is read back from /etc/frp/frpc.toml."
        echo "ENABLE_TUNNEL=\"$enable_tunnel\""
        echo "TUNNEL_SERVER_ADDR=\"$tunnel_addr\""
        echo "TUNNEL_SERVER_PORT=\"$tunnel_port\""
        echo "TUNNEL_PROTOCOL=\"$tunnel_proto\""
        echo "TUNNEL_TOKEN=\"$tunnel_token\""
        echo "TUNNEL_PROXY_NAME=\"$tunnel_proxy_name\""
        echo "TUNNEL_REMOTE_PORT=\"$tunnel_remote_port\""
        echo "TUNNEL_PUBLIC_HOST=\"$tunnel_public_host\""
        echo
        echo "# LoxProx Panel (LAN-only GUI)."
        echo "ENABLE_GUI=\"$enable_gui\""
        echo "GUI_PORT=\"$gui_port\""
        echo "GUI_PASSWORD=\"$gui_password\""
        echo "GUI_HOSTS=\"$gui_hosts\""
        echo
        echo "# Trusted by nginx besides loopback and LAN_SUBNET (deploy.conf.example)."
        printf 'TRUSTED_SOURCES=('
        (( ${#trusted_lines[@]} )) && printf ' "%s"' "${trusted_lines[@]}"
        printf ' )\n'
        echo "TRUSTED_SOURCES_ALLOW_WIDE=\"$allow_wide\""
    } > "$out"
    return 0
}

# Orchestrates --bootstrap-config: detect live install, extract values, show
# the candidate file, ask for confirmation, install at $LOXPROX_DEPLOY_CONF.
# Honors $LOXPROX_BOOTSTRAP_YES for non-interactive use.
_loxprox_bootstrap_config_interactive() {
    banner "Bootstrap deploy.conf from live state"
    check_root

    if ! _loxprox_detect_live_install; then
        error "No existing LoxProx install detected on this host."
        error "Bootstrap is for upgrading existing installs. For a fresh VM:"
        error "  sudo install -d -m 0750 /etc/loxprox"
        error "  sudo cp deploy.conf.example $LOXPROX_DEPLOY_CONF"
        error "  sudo \$EDITOR $LOXPROX_DEPLOY_CONF"
        return 1
    fi

    install -d -m 0750 -o root -g root "$(dirname "$LOXPROX_DEPLOY_CONF")"
    local candidate
    candidate=$(mktemp -t loxprox-deploy-conf-XXXXXX)
    # shellcheck disable=SC2064
    trap "rm -f '$candidate'" RETURN

    if ! _loxprox_extract_config_from_live_state "$candidate"; then
        return 1
    fi

    info "Extracted candidate deploy.conf — review below:"
    echo
    # The candidate now carries TUNNEL_TOKEN / GUI_PASSWORD / the webhook (v2.3,
    # H1). They are written to the file, never echoed to the terminal.
    sed -E 's/^/    /; s/^( *)(TUNNEL_TOKEN|GUI_PASSWORD|DISCORD_WEBHOOK_URL)="(.+)"$/\1\2="<carried over — redacted>"/' "$candidate"
    echo

    local confirm="y"
    if [[ -t 0 && -t 1 && -z "${LOXPROX_BOOTSTRAP_YES:-}" ]]; then
        read -r -p "Write this to $LOXPROX_DEPLOY_CONF? [y/N] " confirm
    fi
    if [[ "${confirm,,}" != "y" ]]; then
        warn "Aborted — no file written. Candidate left at $candidate for inspection."
        trap - RETURN
        return 1
    fi

    [[ -f "$LOXPROX_DEPLOY_CONF" ]] && cp -a "$LOXPROX_DEPLOY_CONF" "$LOXPROX_DEPLOY_CONF.bak-$(date +%Y%m%d-%H%M%S)"
    install -m 0640 -o root -g root "$candidate" "$LOXPROX_DEPLOY_CONF"
    ok "Wrote $LOXPROX_DEPLOY_CONF (0640 root). Now run: sudo bash deploy.sh"
    return 0
}

# ─── GPG cross-verification ──────────────────────────────────────────────────
#
# Why: the historical install fetched the CrowdSec packagecloud key over HTTPS
# and trusted it on first use (TOFU). A first-install MITM (rogue CA, hostile
# resolver, CDN compromise) could substitute the key and serve attacker-signed
# packages. Cross-checking the fingerprint against multiple independently
# operated public keyservers raises the bar to "simultaneously compromise N
# separate infrastructures with separate TLS chains and operators."
#
# No hardcoded fingerprint: whatever fingerprint the primary source returns is
# what we compare against. When CrowdSec rotates keys, every source picks up
# the new key — no deploy.sh update required.
#
# Behaviour:
#   - CONFLICT (any source returns a different fingerprint) → always abort,
#     regardless of mode. That is a positive attack signal, not a network blip.
#   - QUORUM MET (>= LOXPROX_GPG_QUORUM sources agree) → trust + import.
#   - QUORUM NOT MET (network failures, keyservers down) → mode decides:
#       * soft (default): warn + proceed (falls back to TOFU)
#       * hard           : abort
#
# Env vars: LOXPROX_GPG_VERIFY_MODE=soft|hard   LOXPROX_GPG_QUORUM=N
#
# 2026-12: every gpg call that reads a key runs against a throwaway, empty
# GNUPGHOME. On a fresh host root has no ~/.gnupg, and gnupg 2.4 (Debian 13)
# then exits 2 from `gpg --dry-run --import` ("keyblock resource
# '/root/.gnupg/pubring.kbx': No such file or directory") although the key
# is fine — every fresh install aborted with "GPG key is invalid". Nothing
# of the operator's own keyring is read or written either. The exit code of
# gpg is not trusted; the callers check its output.
_loxprox_gpg_isolated() {
    local home rc=0
    home=$(mktemp -d) || return 1
    chmod 700 "$home"
    GNUPGHOME="$home" gpg --batch --no-tty --no-autostart "$@" || rc=$?
    # gnupg 2.4 may start keyboxd / gpg-agent for a new home; stop them so
    # the directory can go.
    if command -v gpgconf >/dev/null 2>&1; then
        gpgconf --homedir "$home" --kill all >/dev/null 2>&1 || true
    fi
    rm -rf "$home"
    return "$rc"
}

# --with-colons listing of the key file(s) in $1, empty on unparsable input.
_loxprox_gpg_show_keys() {
    local out
    out=$(_loxprox_gpg_isolated --show-keys --with-fingerprint --with-colons "$1" 2>/dev/null) || true
    printf '%s' "$out"
}

# 0 when $1 holds at least one OpenPGP public key.
_loxprox_gpg_key_valid() {
    local out
    [[ -s "$1" ]] || return 1
    out=$(_loxprox_gpg_show_keys "$1")
    grep -q '^pub:' <<<"$out"
}

# Fingerprint of the first primary key in $1 (empty if none).
_loxprox_gpg_primary_fpr() {
    local out
    out=$(_loxprox_gpg_show_keys "$1")
    awk -F: '$1 == "pub" { want = 1; next } want && $1 == "fpr" { print $10; want = 0; done = 1 } done { exit }' <<<"$out"
}

verify_crowdsec_key() {
    local primary_key="$1"
    local mode="${LOXPROX_GPG_VERIFY_MODE:-soft}"
    local quorum="${LOXPROX_GPG_QUORUM:-2}"

    # Independent keyservers — separate operators, separate DNS, separate TLS PKI.
    # Hagrid (community), Canonical (Ubuntu), SURFnet (NL academic).
    local sources=(
        "https://keys.openpgp.org/vks/v1/by-fingerprint/%FPR%"
        "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x%FPR%&options=mr"
        "https://pgp.surf.nl/pks/lookup?op=get&search=0x%FPR%&options=mr"
    )

    local primary_fpr
    primary_fpr=$(_loxprox_gpg_primary_fpr "$primary_key")
    if [[ -z "$primary_fpr" ]]; then
        error "verify_crowdsec_key: could not extract fingerprint from primary key"
        return 1
    fi
    info "Primary key fingerprint: $primary_fpr"

    local agree=0 conflict=0 unreachable=0
    local src_tpl url tmp fpr
    for src_tpl in "${sources[@]}"; do
        url="${src_tpl//%FPR%/$primary_fpr}"
        tmp=$(mktemp)
        if ! curl -fsSL --max-time 15 -o "$tmp" "$url" 2>/dev/null; then
            unreachable=$((unreachable + 1))
            info "  unreachable: ${url%%\?*}"
            rm -f "$tmp"
            continue
        fi
        fpr=$(_loxprox_gpg_primary_fpr "$tmp")
        rm -f "$tmp"
        if [[ -z "$fpr" ]]; then
            unreachable=$((unreachable + 1))
            info "  parse failure: ${url%%\?*}"
            continue
        fi
        if [[ "$fpr" == "$primary_fpr" ]]; then
            agree=$((agree + 1))
            info "  agree:       ${url%%\?*}"
        else
            conflict=$((conflict + 1))
            warn "  CONFLICT:    ${url%%\?*} returned $fpr (expected $primary_fpr)"
        fi
    done

    # A keyserver returning a DIFFERENT fingerprint is always fatal.
    if (( conflict > 0 )); then
        error "Fingerprint conflict detected on ${conflict} keyserver(s) — refusing to import."
        error "This is a positive attack signal. Investigate before re-running."
        return 1
    fi

    if (( agree >= quorum )); then
        ok "GPG key cross-verified (${agree}/${#sources[@]} independent sources agree)."
        return 0
    fi

    # Below quorum — mode decides.
    if [[ "$mode" == "hard" ]]; then
        error "GPG quorum not met (${agree}/${quorum} required, ${unreachable} unreachable). Aborting (mode=hard)."
        return 1
    fi
    warn "GPG quorum not met (${agree}/${quorum} required, ${unreachable} unreachable). Continuing (mode=soft, falling back to TOFU)."
    warn "Set LOXPROX_GPG_VERIFY_MODE=hard to refuse install when keyservers are unreachable."
    return 0
}

# ═══════════════════════════════════════════════════════════════════════════════
# Pre-flight
# ═══════════════════════════════════════════════════════════════════════════════

preflight() {
    banner "Pre-flight Checks"
    check_root

    info "Validating configuration..."
    validate_ip "$LOXONE_IP" || exit 1
    validate_ip "$GATEWAY_IP" || exit 1
    validate_network "$LAN_SUBNET" || exit 1

    # M5: every ENABLE_* toggle is normalized once, here, so the ~10 later
    # comparisons stay plain string tests. Before this, ENABLE_APPSEC was the
    # only one compared case-sensitively — "True" or "yes" silently disabled
    # the WAF while the summary still printed the operator's own spelling.
    local _flag _norm
    for _flag in ENABLE_APPSEC ENABLE_TLS ENABLE_TUNNEL ENABLE_GUI; do
        _norm=$(_loxprox_normalize_bool "${!_flag}")
        if [[ -z "$_norm" ]]; then
            error "Invalid $_flag value: '${!_flag}' (expected true/false)."
            exit 1
        fi
        printf -v "$_flag" '%s' "$_norm"
    done

    # H11: an unrecognised APPSEC_MODE used to fall through to enforce-shaped
    # behaviour with no message at all. Both spellings are wired for real now
    # (monitor → local log-only AppSec config), so a typo must fail loudly.
    case "${APPSEC_MODE,,}" in
        monitor) APPSEC_MODE="monitor" ;;
        enforce) APPSEC_MODE="enforce" ;;
        *)
            error "Invalid APPSEC_MODE value: '$APPSEC_MODE' (expected monitor/enforce)."
            exit 1
            ;;
    esac
    _loxprox_validate_hardening_config || exit 1

    # H6: a GATEWAY_IP that is not actually configured on this host makes the
    # network watchdog believe the address was lost and reboot the VM on every
    # cycle — the reboot loop the sweep-4 audit traced to format-only
    # validation. Check the value against the interfaces before deploying.
    if command -v ip &>/dev/null; then
        local _host_addrs
        _host_addrs=$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
        if ! grep -qx -- "$GATEWAY_IP" <<<"$_host_addrs"; then
            error "GATEWAY_IP=$GATEWAY_IP is not assigned to any interface on this host."
            error "Addresses actually configured: $(tr '\n' ' ' <<<"$_host_addrs")"
            error "The network watchdog would read this as a lost address and reboot the VM"
            error "every cycle. Fix GATEWAY_IP in $LOXPROX_DEPLOY_CONF, or assign the address:"
            error "    sudo bash ${SCRIPT_DIR:-.}/set-static-ip.sh"
            exit 1
        fi
    else
        warn "'ip' not available — cannot verify GATEWAY_IP against this host's interfaces."
    fi

    if [[ ${#SSH_ALLOWED_SUBNETS[@]} -eq 0 ]]; then
        error "SSH_ALLOWED_SUBNETS is empty — refusing to deploy (would expose SSH)."
        exit 1
    fi
    local _ssh_subnet
    for _ssh_subnet in "${SSH_ALLOWED_SUBNETS[@]}"; do
        validate_network "$_ssh_subnet" || { error "SSH_ALLOWED_SUBNETS contains invalid CIDR: $_ssh_subnet"; exit 1; }
    done

    # F1: the :1080 listener is the gateway's only confidentiality control. With
    # TLS off, anything reaching :1080 from outside the LAN (i.e. a WAN
    # port-forward) crosses the wire in cleartext — Loxone credentials and the
    # relayed session token included. Warn loudly; non-fatal because a strictly
    # LAN-only gateway legitimately runs without TLS.
    if [[ "${ENABLE_TLS,,}" != "true" ]]; then
        warn "ENABLE_TLS=false — the :1080 listener will serve CLEARTEXT HTTP."
        warn "  For any internet-exposed gateway (WAN forward to :1080), set ENABLE_TLS=true"
        warn "  (needs a public domain + ACME). Cleartext is only safe for LAN-only deployments."
    fi

    # v2.1 — LoxProx Panel. A typo in ENABLE_GUI must fail here, not silently
    # skip the panel (same contract as ENABLE_TLS/ENABLE_TUNNEL).
    case "${ENABLE_GUI,,}" in
        true|yes|1)
            if [[ ! "$GUI_PORT" =~ ^[0-9]+$ ]] || (( GUI_PORT < 1 || GUI_PORT > 65535 )); then
                error "GUI_PORT='$GUI_PORT' is not a valid port (1-65535)."
                exit 1
            fi
            case "$GUI_PORT" in
                22|80|1080)
                    error "GUI_PORT=$GUI_PORT is already used by this gateway (22 SSH, 80 ACME, 1080 proxy)."
                    error "Pick a different port for the panel in $LOXPROX_DEPLOY_CONF."
                    exit 1
                    ;;
            esac
            ;;
        false|no|0|"") ;;
        *)
            error "Invalid ENABLE_GUI value: '$ENABLE_GUI' (expected true/false)."
            exit 1
            ;;
    esac

    # 2026-12 (ADR 0007): Debian 12 and Debian 13 are supported. The old
    # check, grep "bookworm\|12", matched any os-release with a "12" in it.
    if ! _loxprox_os_supported; then
        warn "This script targets Debian 12 (Bookworm) or Debian 13 (Trixie); detected: '$(_loxprox_os_id)' — continuing."
    fi

    # H4: jq is a HARD dependency of the alerting pipeline — discord-alert.sh
    # builds its webhook payload with `jq -n` and gateway-monitor.sh parses
    # `cscli … -o json` with `jq -r`, both under `set -euo pipefail`. jq is not
    # in Debian's base install, and every caller invokes the alert script as
    # `… || true`, so a missing jq makes ALL alerts (including the network
    # watchdog's pre-reboot CRITICAL) die silently at exit 127 while the operator
    # believes alerting is live. Install it up front, before anything can alert.
    if ! command -v jq &>/dev/null; then
        info "Installing jq (required by the Discord/monitor alerting pipeline)..."
        _loxprox_apt update -q && _loxprox_apt install -y jq >/dev/null \
            || warn "jq install failed — Discord and monitor alerts will NOT work until 'apt-get install -y jq' succeeds."
    fi

    # Substrate check — VM only, LXC unsupported.
    #
    # Several gateway defenses silently degrade or no-op in an unprivileged
    # Proxmox LXC because they touch host-kernel state the container cannot
    # write to:
    #   - kernel.unprivileged_userns_clone (Fragnesia / CVE-2026-46300 mitigation)
    #   - kernel.dmesg_restrict, kernel.kptr_restrict, kernel.randomize_va_space
    #   - fs.protected_hardlinks, fs.protected_symlinks
    #   - auditd (one audit consumer per kernel, owned by the host)
    #   - AppArmor profile enforcement (host owns the profile namespace)
    #   - nftables (requires capabilities not granted to unprivileged LXC)
    #
    # In LXC, sysctl writes fail with EPERM and the script's `|| warn` swallows
    # the error — the deployment looks green but the documented posture is not
    # delivered. Refuse to deploy by default. Operators who knowingly accept
    # the reduced posture can set ALLOW_LXC=1.
    if systemd-detect-virt --container &>/dev/null; then
        if [[ "${ALLOW_LXC:-0}" == "1" ]]; then
            warn "Running inside a container with ALLOW_LXC=1 — proceeding with reduced security posture."
            warn "The following will silently fail or no-op (script will continue past them):"
            warn "  • kernel.unprivileged_userns_clone = 0  (Fragnesia / CVE-2026-46300 mitigation)"
            warn "  • kernel.dmesg_restrict, kernel.kptr_restrict, kernel.randomize_va_space"
            warn "  • fs.protected_hardlinks, fs.protected_symlinks"
            warn "  • auditd rule loading (one audit consumer per kernel, owned by the host)"
            warn "  • aa-enforce of the nginx AppArmor profile (host owns profile namespace)"
            warn "  • nftables (depends on container caps; unprivileged LXC typically rejects table create)"
            warn "Documented posture (CIS Debian 12, OWASP IoT Top 10) does NOT apply in this configuration."
        else
            error "Container substrate detected (LXC / systemd-nspawn). This deployment is VM-only."
            error ""
            error "Why this matters:"
            error "  An LXC container shares the host's kernel. Several gateway defenses write to"
            error "  host-kernel state (sysctls in /proc/sys/kernel/*, fs.protected_*) or claim a"
            error "  per-kernel resource (the audit netlink socket has exactly one consumer, owned"
            error "  by the host). From inside an unprivileged container these writes return EPERM,"
            error "  but this script's sysctl loader uses '|| warn' and continues — so the deploy"
            error "  finishes green while the actual posture is degraded."
            error ""
            error "What specifically would silently NOT be applied in an LXC:"
            error "  • kernel.unprivileged_userns_clone = 0 — the Fragnesia (CVE-2026-46300) mitigation"
            error "    this gateway documents. EPERM from inside the container; must be set on the host."
            error "  • kernel.dmesg_restrict / kptr_restrict / randomize_va_space — host kernel concerns,"
            error "    not writable from a container namespace."
            error "  • auditd config-tampering rules (nftables.conf, nginx, sshd, sudoers) — augenrules"
            error "    --load needs CAP_AUDIT_CONTROL and exclusive access to the audit netlink socket,"
            error "    which the host owns."
            error "  • AppArmor nginx profile enforcement — aa-enforce loads profiles into the host's"
            error "    AppArmor subsystem; the container cannot do this for itself."
            error "  • nftables — unprivileged LXC default capability set rejects creating the inet"
            error "    filter table; even when it works, policy lives only in the container's netns."
            error ""
            error "Fix: re-create the target as a Debian 12 or 13 VM (qm create, not pct create on Proxmox)."
            error "Override (NOT recommended for an internet-facing gateway): ALLOW_LXC=1 ./deploy.sh"
            exit 1
        fi
    fi

    info "Checking connectivity to Loxone ($LOXONE_IP:$LOXONE_PORT)..."
    if timeout 5 bash -c ": < /dev/tcp/$LOXONE_IP/$LOXONE_PORT" 2>/dev/null; then  # M11: ':' proves the open; 'cat' blocks for data an HTTP server never sends → false "Cannot reach"
        ok "Loxone is reachable"
    else
        warn "Cannot reach Loxone on $LOXONE_PORT — continuing anyway. Verify manually after deploy."
    fi

    info "Checking port 1080..."
    local listeners
    listeners=$(ss -tlnp 2>/dev/null) || listeners=""
    if grep -q ':1080 ' <<<"$listeners"; then
        if grep -qE ':1080 .*nginx' <<<"$listeners"; then
            info "Nginx already on :1080 — re-deploy mode."
        else
            warn "Something else is on :1080:"; grep ':1080 ' <<<"$listeners"
            [[ -t 0 ]] && read -rp "Continue? [y/N] " yn && [[ ! "$yn" =~ ^[Yy]$ ]] && exit 1
        fi
    else
        ok "Port 1080 available"
    fi

    mkdir -p "$BACKUP_DIR"
    ok "Pre-flight passed."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Kernel Hardening
# ═══════════════════════════════════════════════════════════════════════════════

apply_sysctls() {
    banner "Kernel Hardening (sysctl)"
    backup_file "$SYSCTL_CONF"

    cat > "$SYSCTL_CONF" <<EOF
# LoxProx — Kernel Hardening
# Generated by deploy.sh on $(date -Iseconds)

# ── Network: SYN flood protection ──────────────────────────────────────────
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5
net.ipv4.tcp_rfc1337 = 1

# ── Network: ICMP redirect hardening ───────────────────────────────────────
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.secure_redirects = 0

# ── Network: Spoofing / routing hardening ──────────────────────────────────
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# ── Kernel: information exposure ───────────────────────────────────────────
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.randomize_va_space = 2

# ── Kernel: unprivileged user namespaces ───────────────────────────────────
# Mitigates the prerequisite for CVE-2026-46300 ("Fragnesia", XFRM ESP-in-TCP
# LPE) and the broader class of unprivileged-userns kernel exploits. The
# gateway VM has no legitimate user of this feature — nothing runs as a
# non-root sandbox, no containers, no unprivileged browsers.
kernel.unprivileged_userns_clone = 0

# ── Filesystem: hardlink / symlink attacks ─────────────────────────────────
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF

    sysctl -p "$SYSCTL_CONF" 2>&1 | tee -a "$LOG_FILE" || warn "Some sysctl parameters could not be applied"
    ok "Kernel hardening applied."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Firewall (nftables)
# ═══════════════════════════════════════════════════════════════════════════════

setup_firewall() {
    banner "Firewall (nftables)"
    backup_file "$NFTABLES_CONF"

    # Build SSH source set from config array
    local ssh_set
    ssh_set=$(IFS=', '; echo "${SSH_ALLOWED_SUBNETS[*]}")

    # v1.5.0: open :80 in the input chain when TLS is enabled so the ACME
    # HTTP-01 challenge listener (and its 301-to-HTTPS catch-all) is reachable
    # from the public internet. Without this, the conf.d/loxprox-acme.conf
    # listener exists but nftables drops every inbound SYN — Let's Encrypt's
    # external probe reports "Timeout during connect (likely firewall problem)".
    # Discovered the hard way on 2026-05-26 during the first live TLS deploy.
    local tls_port_rule=""
    if [[ "${ENABLE_TLS,,}" == "true" ]]; then
        tls_port_rule=$'\n        # ACME HTTP-01 + HTTPS-on-1080 301 redirector (v1.5.0)\n        tcp dport 80 accept'
    fi

    # v2.1: the LoxProx Panel port is reachable from the LAN and the SSH
    # source networks only — never from the internet. nft rejects an anonymous
    # set that contains the same element twice, and LAN_SUBNET is almost always
    # also an SSH_ALLOWED_SUBNETS entry, so build the union deduplicated.
    local gui_port_rule=""
    case "${ENABLE_GUI,,}" in
        true|yes|1)
            local gui_sources=() _cand _known
            for _cand in "$LAN_SUBNET" "${SSH_ALLOWED_SUBNETS[@]}"; do
                [[ -n "$_cand" ]] || continue
                for _known in "${gui_sources[@]}"; do
                    [[ "$_known" == "$_cand" ]] && continue 2
                done
                gui_sources+=("$_cand")
            done
            local gui_set
            gui_set=$(IFS=', '; echo "${gui_sources[*]}")
            gui_port_rule=$'\n        # LoxProx Panel — LAN only (v2.1)\n'"        tcp dport ${GUI_PORT} ip saddr { ${gui_set} } accept"
            ;;
    esac

    cat > "$NFTABLES_CONF" <<EOF
#!/usr/sbin/nft -f
# LoxProx — base firewall
# Generated by deploy.sh on $(date -Iseconds)
#
# CrowdSec bouncer manages 'table ip crowdsec' separately.
# This table provides the static allow/deny policy as a fallback.
# Reload order: nftables.service starts first, then crowdsec-firewall-bouncer.

# Flush only our table so CrowdSec's live table is not disturbed on reload
table inet filter
flush table inet filter

table inet filter {
    # GeoIP blocklists (geoip_blocklist + geoip_blocklist6) — populated by geoip-block.sh cron
    include "${NFTABLES_D_DIR}/*.conf"

    chain input {
        type filter hook input priority filter; policy drop;

        # Established / related — always allow
        ct state established,related accept
        ct state invalid drop

        # Loopback
        iifname "lo" accept

        # ICMP (ping, unreachable, etc.)
        ip  protocol icmp  accept
        ip6 nexthdr  icmpv6 accept

        # GeoIP block — drop high-risk countries before they reach the proxy
        ip saddr @geoip_blocklist drop
        ip6 saddr @geoip_blocklist6 drop

        # SSH — LAN and site-to-site only
        # Note: CIDR notation in anonymous sets requires nftables >= 1.0.6
        # Debian 12 ships nftables 1.0.6, Debian 13 1.1.3 — both support it.
        tcp dport 22 ip saddr { ${ssh_set} } accept

        # Loxone proxy — open to internet (router forwards 1080 here)
        tcp dport 1080 accept
${tls_port_rule}${gui_port_rule}
        # Everything else is dropped by policy
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }

    # 2026-10 (loxprox-egress): policy stays accept — root needs egress for
    # acme.sh, apt, the CrowdSec CAPI and Discord alerts. nginx's worker
    # (www-data) is the internet-facing process; it may reach loopback (the
    # AppSec component on 127.0.0.1:7422) and the Miniserver, nothing else. A
    # compromised worker cannot pivot into the LAN or call home.
    chain output {
        type filter hook output priority filter; policy accept;
        oifname "lo" accept comment "loxprox-egress"
        ct state established,related accept comment "loxprox-egress"
        meta skuid "www-data" ip daddr ${LOXONE_IP} tcp dport ${LOXONE_PORT} accept comment "loxprox-egress"
        meta skuid "www-data" limit rate 6/minute log prefix "loxprox-egress-drop: " comment "loxprox-egress"
        meta skuid "www-data" counter drop comment "loxprox-egress"
    }
}
EOF

    # Ensure bouncer starts/restarts after nftables so it re-populates its table
    _loxprox_mkdir_mode 0755 /etc/systemd/system/crowdsec-firewall-bouncer.service.d
    cat > /etc/systemd/system/crowdsec-firewall-bouncer.service.d/after-nftables.conf <<EOF
[Unit]
After=nftables.service
Wants=nftables.service
EOF

    _loxprox_mkdir_mode 0755 "$NFTABLES_D_DIR"

    # Pre-seed empty geoip sets so the include glob resolves to real set
    # definitions. Without this, the `@geoip_blocklist` / `@geoip_blocklist6`
    # references in /etc/nftables.conf are undefined on first deploy
    # (geoip-block.sh runs later in main()), and `systemctl restart nftables`
    # fails → set -e aborts. geoip-block.sh overwrites this file with both sets
    # when it runs. 2026-10: an include written by an older geoip-block.sh
    # declares the v4 set only — the v6 set is appended to it, or the ruleset
    # (and the whole firewall at the next boot) would not load.
    local geoip_inc="$NFTABLES_D_DIR/99-geoip.conf"
    if [[ ! -s "$geoip_inc" ]]; then
        cat > "$geoip_inc" <<'EOF'
# Placeholder — overwritten by geoip-block.sh on first run
set geoip_blocklist {
    type ipv4_addr
    flags interval
}
EOF
    fi
    if ! grep -qsE '^[[:space:]]*set[[:space:]]+geoip_blocklist6[[:space:]]*\{' "$NFTABLES_D_DIR"/*.conf; then
        cat >> "$geoip_inc" <<'EOF'
# Placeholder (deploy.sh) — IPv6 set, filled by geoip-block.sh
set geoip_blocklist6 {
    type ipv6_addr
    flags interval
}
EOF
    fi

    systemctl enable nftables
    systemctl restart nftables
    ok "nftables firewall active — input policy: drop, allowed: SSH (LAN), :1080 (any); nginx egress: Miniserver only."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Nginx — install
# ═══════════════════════════════════════════════════════════════════════════════

# 2026-12: new installs get Debian's plain `nginx` package. The generated
# config uses built-in modules only (ssl, realip, auth_request, limit_req,
# limit_conn, map, geo), all in Debian 12's and 13's nginx; AppSec runs through
# auth_request and bans through the firewall bouncer, so nothing needs the
# lua / perl modules nginx-extras adds. An existing install keeps its
# nginx-extras: nothing is removed, and the AppArmor profile still allows
# the modules it loads.
install_nginx() {
    banner "Installing Nginx"
    if _loxprox_pkg_installed nginx; then
        info "Nginx already installed."
    else
        _loxprox_apt update -q
        _loxprox_apt install -y nginx
    fi
    ok "Nginx installed."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Nginx — configure
# ═══════════════════════════════════════════════════════════════════════════════

# v2.3 — nginx site template version (H2). configure_nginx stamps this number
# into the generated site and regenerates the file whenever the stamp is
# missing or lower. BUMP IT in the same commit as any change to the template
# below — otherwise upgraded installs silently keep the old file, which is
# exactly the bug this versioning replaces.
#   v4 (2026-10): proxy_hide_header for every security header nginx sets
#                 itself, so the Miniserver's own copies stop being duplicated.
#   v5 (2026-10): AppSec verdict from the subrequest's status, not a header
#                 CrowdSec never sends — appsec-detections.log gets written.
#   v6 (2026-10): breach hardening — server_tokens off, path classes (trap /
#                 admin / app / unknown) with their logs, auth + WebSocket
#                 limits, token commands scrubbed; the TLS block adds the
#                 Host/SNI gate (real server names + trap default servers).
#   v7 (2026-10): variables_hash_max_size 2048 at http level (nginx-extras
#                 warned that the v6 maps no longer fit the 1024 default).
#   v8 (2026-10): TRAP_EXEMPT_IPS — geo $loxprox_trap_exempt; the trap logs
#                 skip those sources, their cleartext probe gets the 301
#                 to https://$host:1080 (as before the trap).
#   v9 (2026-12): post-quantum hybrid key exchange — the TLS block and the
#                 :1080 trap carry ssl_ecdh_curve with X25519MLKEM768 first
#                 where this host's nginx accepts it (OpenSSL >= 3.5, probed
#                 at deploy time; the result is part of the fingerprint), and
#                 the real TLS server logs protocol / group / cipher to
#                 loxprox-tls.log (format loxprox_tls).
_LOXPROX_SITE_TEMPLATE_VERSION=9
_LOXPROX_SITE_VERSION_MARKER="# LOXPROX-SITE-TEMPLATE-VERSION:"
_LOXPROX_SITE_PARAMS_MARKER="# LOXPROX-SITE-PARAMS:"

_loxprox_site_marker_value() {
    # Echoes the text following a "# MARKER:" line in the live site, or nothing
    # when the file is absent or unstamped (pre-v2.3 / hand-written).
    local marker="$1"
    [[ -f "$NGINX_SITE" ]] || return 0
    awk -v marker="$marker" '
        index($0, marker) == 1 {
            v = substr($0, length(marker) + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            print v
            exit
        }' "$NGINX_SITE"
}

_loxprox_site_template_version() {
    # Empty unless the stamp exists and is a plain number.
    local stamp
    stamp=$(_loxprox_site_marker_value "$_LOXPROX_SITE_VERSION_MARKER")
    [[ "$stamp" =~ ^[0-9]+$ ]] || stamp=""
    printf '%s' "$stamp"
}

_loxprox_site_params_fingerprint() {
    # Short digest of every deploy.conf value the site template renders. It is
    # stamped into the generated file so the next run notices a changed rate
    # limit, timeout or backend IP and regenerates the site — those edits used
    # to be accepted in deploy.conf and then silently ignored (H2).
    local digest=""
    # 2026-10: also the trusted networks, the class modes, the server names
    # the TLS block renders (a changed name regenerates the site, and the
    # regeneration re-applies the TLS block with it) and the server_tokens form.
    digest=$(printf '%s\n' \
        "$LOXONE_IP" "$LOXONE_PORT" \
        "$RATE_LIMIT_REQ_PER_SEC" "$RATE_LIMIT_BURST" "$RATE_LIMIT_CONN_PER_IP" \
        "$PROXY_CONNECT_TIMEOUT" "$PROXY_SEND_TIMEOUT" "$PROXY_READ_TIMEOUT" \
        "$CLIENT_BODY_TIMEOUT" "$CLIENT_HEADER_TIMEOUT" \
        "$ENABLE_APPSEC" "$NGINX_APPSEC_INCLUDE" \
        "$LAN_SUBNET" "${TRUSTED_SOURCES[*]}" "${TRAP_EXEMPT_IPS[*]}" \
        "$UNKNOWN_PATH_MODE" "$REMOTE_ADMIN_PATHS" \
        "$(_loxprox_tls_server_names)" "$(_loxprox_server_tokens_line)" "$(_loxprox_variables_hash_line)" \
        "$(_loxprox_tls_groups_line)" \
        | sha256sum 2>/dev/null | cut -c1-16) || digest=""
    printf '%s' "$digest"
}

# server_name list for the real :1080 / :80 servers in TLS mode: TLS_DOMAIN,
# EXTRA_SERVER_NAMES and — with the tunnel on — TUNNEL_PUBLIC_HOST, the Host
# the relay passes through. (v2.0 refuses TLS + tunnel together, so that last
# one only matters once split-horizon TLS lands.) Deduplicated, in order.
_loxprox_tls_server_names() {
    local -a names=() extra=() cand=()
    local n known
    read -r -a extra <<<"$EXTRA_SERVER_NAMES"
    cand=("$TLS_DOMAIN" "${extra[@]}")
    if [[ "${ENABLE_TUNNEL,,}" == "true" && -n "$TUNNEL_PUBLIC_HOST" ]]; then
        cand+=("$TUNNEL_PUBLIC_HOST")
    fi
    for n in "${cand[@]}"; do
        [[ -n "$n" ]] || continue
        for known in "${names[@]}"; do
            [[ "${known,,}" == "${n,,}" ]] && continue 2
        done
        names+=("$n")
    done
    printf '%s' "${names[*]}"
}

# An http-level directive the site sets: "NAME VALUE;" — or, when nginx.conf
# already sets NAME, only a comment, because nginx rejects a second
# http-level copy (the operator's own line wins).
_loxprox_http_directive_line() {
    if grep -qE "^[[:space:]]*$1[[:space:]]" "$NGINX_MAIN_CONF" 2>/dev/null; then
        printf '# %s: set in %s (nginx rejects a second http-level copy)' "$1" "$NGINX_MAIN_CONF"
    else
        printf '%s %s;' "$1" "$2"
    fi
}

# `server_tokens off` at http level hides the nginx version on every response
# the gateway generates (the live :1080 sent "Server: nginx/1.22.1").
_loxprox_server_tokens_line() { _loxprox_http_directive_line server_tokens off; }

# 2026-10 (template v7): the path-class maps added enough variables that
# nginx-extras warned "could not build optimal variables_hash, you should
# increase either variables_hash_max_size: 1024 or variables_hash_bucket_size: 64".
_loxprox_variables_hash_line() { _loxprox_http_directive_line variables_hash_max_size 2048; }

# geo lines for the sources the per-endpoint limits and the admin / unknown
# denials never apply to: loopback (local probes; tunnelled requests carry the
# real client address after real-IP restoration), LAN_SUBNET and
# TRUSTED_SOURCES — never CROWDSEC_WHITELIST_IPS (2026-10-21: ban exemption
# is not trust). Deduplicated; a malformed entry is skipped (with a
# warning on stderr — stdout is the config) instead of failing `nginx -t`.
_loxprox_trusted_geo_entries() {
    _loxprox_geo_entries "nginx's trusted networks" 127.0.0.0/8 ::1 "$LAN_SUBNET" "${TRUSTED_SOURCES[@]}"
}

#   _loxprox_geo_entries WHAT NET… → "    NET 1;" geo lines (see above).
_loxprox_geo_entries() {
    local what="$1"; shift
    local -a seen=()
    local net known ok
    for net in "$@"; do
        [[ -n "$net" ]] || continue
        if [[ "$net" == *:* ]]; then
            ok=0; [[ "$net" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]] && ok=1
        elif [[ "$net" == */* ]]; then
            ok=0; validate_network "$net" >/dev/null 2>&1 && ok=1
        else
            ok=0; validate_ip "$net" >/dev/null 2>&1 && ok=1
        fi
        if (( ! ok )); then
            warn "Not adding '$net' to $what (not an address or CIDR)." >&2
            continue
        fi
        for known in "${seen[@]}"; do
            [[ "$known" == "$net" ]] && continue 2
        done
        seen+=("$net")
        printf '    %-24s 1;\n' "$net"
    done
}

# CROWDSEC_WHITELIST_IPS entries nginx does not trust — outside loopback,
# LAN_SUBNET and TRUSTED_SOURCES (IPv4 by containment, IPv6 by equal text) —
# space-separated. configure_crowdsec names them on every deploy.
_loxprox_whitelist_untrusted_entries() {
    local w t out=""
    for w in "${CROWDSEC_WHITELIST_IPS[@]}"; do
        _loxprox_is_addr_or_cidr "$w" || continue
        for t in 127.0.0.0/8 ::1 "$LAN_SUBNET" "${TRUSTED_SOURCES[@]}"; do
            [[ "$w" == "$t" ]] && continue 2
            if [[ "$w" != *:* && "$t" != *:* ]] && _loxprox_is_addr_or_cidr "$t" && _loxprox_v4_within "$w" "$t"; then
                continue 2
            fi
        done
        out+="${out:+ }$w"
    done
    printf '%s' "$out"
}

_loxprox_write_appsec_passthrough_include() {
    # H3: the site calls `auth_request /crowdsec-appsec`. With an empty (or
    # missing) include there is no matching location and nginx answers 500 to
    # EVERY request — the whole gateway is down while the deploy prints its
    # success banner. This stub answers the subrequest with 204 so traffic
    # keeps flowing while the WAF inspects nothing. Deliberately fail-OPEN,
    # unlike the live integration (which fail-closes on an AppSec outage by
    # design): a bootstrap that never completed is an install-time defect, and
    # a household locked out of its own heating is the worse failure mode. The
    # degradation is recorded and printed at the end of the run.
    local reason="$1"
    mkdir -p "$(dirname "$NGINX_APPSEC_INCLUDE")"
    cat > "$NGINX_APPSEC_INCLUDE" <<EOF
# CrowdSec AppSec WAF — PASS-THROUGH STUB (no inspection!)
# Generated by deploy.sh on $(date -Iseconds)
# DO NOT EDIT MANUALLY — re-run deploy.sh to regenerate
#
# Reason: ${reason}
#
# Re-run 'sudo bash deploy.sh' once CrowdSec is healthy to restore the WAF.
location = /crowdsec-appsec {
    internal;
    return 204;
}
EOF
    chmod 640 "$NGINX_APPSEC_INCLUDE"
}

configure_nginx() {
    banner "Configuring Nginx"
    rm -f /etc/nginx/sites-enabled/default

    # ── http-scope AppSec audit-log plumbing ─────────────────────────────────
    # Owned by deploy.sh, regenerated every run when ENABLE_APPSEC=true,
    # deleted when false. Lives outside the site file so hand-edits to the
    # site (WebSocket blocks, custom locations, etc.) survive future upgrades.
    # v1.5.0 originally tried to move the AppSec map + log_format out of the
    # site file into /etc/nginx/conf.d/loxprox-appsec.conf so future AppSec
    # features could land without touching the operator-customizable site.
    # That fails nginx -t on Debian 12: `auth_request_set $appsec_status ...`
    # is the directive that registers `$appsec_status` with nginx's variable
    # subsystem, and it lives inside the location block. The map (or any
    # `if=$appsec_status` reference) requires the variable to be already
    # registered at parse time — which it isn't if it sits in a conf.d file
    # that nginx loads before sites-enabled/. So in v1.5.0 the map and
    # log_format stay inline in the site file (same as v1.4.0), and the only
    # http-scope helper file we own is removed if it lingers from an earlier
    # v1.5.0 dev iteration.
    rm -f "$NGINX_APPSEC_AUDIT_CONF"

    # ── Site config ──────────────────────────────────────────────────────────
    # v2.3 (H2): the site file used to be write-once, so upgraded installs never
    # received template fixes — the v1.5.1 credential-scrubbing log format kept
    # writing Loxone auth material into the access log, /ws/, the CSP and the
    # AppSec detection log never appeared, and every rate-limit / backend-IP
    # edit in deploy.conf was a silent no-op. The file now carries a template
    # version stamp plus a fingerprint of the deploy.conf values it renders, and
    # is regenerated whenever the stamp is missing (pre-v2.3 or hand-written),
    # older than the template below, or the fingerprint no longer matches.
    #
    # Regeneration always backs the current file up first, re-applies the TLS
    # marker block when the site was in TLS mode, and reverts to the backup if
    # `nginx -t` rejects the result — same contract as the TLS site mutation.
    # LOXPROX_KEEP_NGINX_SITE=1 freezes a hand-maintained site (and says what
    # that costs); LOXPROX_FORCE_REGEN_NGINX=1 regenerates unconditionally.
    local site_regen=0 site_was_tls=0 site_version="" site_params=""
    # 2026-12: probe once here, outside the $(…) subshells below, so the
    # fingerprint and the TLS block read the same cached result.
    _loxprox_tls_pq_detect
    site_params=$(_loxprox_site_params_fingerprint)
    if [[ ! -f "$NGINX_SITE" ]]; then
        site_regen=1
    elif [[ "${LOXPROX_FORCE_REGEN_NGINX:-0}" == "1" ]]; then
        info "LOXPROX_FORCE_REGEN_NGINX=1 — regenerating $NGINX_SITE from the template."
        site_regen=1
    elif [[ "${LOXPROX_KEEP_NGINX_SITE:-0}" == "1" ]]; then
        warn "LOXPROX_KEEP_NGINX_SITE=1 — $NGINX_SITE is left exactly as it is."
        warn "  Template fixes and deploy.conf changes (rate limits, backend IP,"
        warn "  AppSec wiring) do NOT reach this file while the flag is set."
    else
        site_version=$(_loxprox_site_template_version)
        if [[ -z "$site_version" ]]; then
            warn "$NGINX_SITE predates template versioning (or was hand-written)."
            warn "  Regenerating it so this install gets the current template."
            warn "  Any hand-edits are preserved in the backup below — re-apply them there."
            site_regen=1
        elif (( site_version < _LOXPROX_SITE_TEMPLATE_VERSION )); then
            info "Site template v$site_version → v$_LOXPROX_SITE_TEMPLATE_VERSION — regenerating $NGINX_SITE."
            site_regen=1
        elif (( site_version > _LOXPROX_SITE_TEMPLATE_VERSION )); then
            warn "$NGINX_SITE carries template v$site_version, newer than this deploy.sh (v$_LOXPROX_SITE_TEMPLATE_VERSION)."
            warn "  Leaving it alone — a downgrade would drop whatever that version added."
        elif [[ "$(_loxprox_site_marker_value "$_LOXPROX_SITE_PARAMS_MARKER")" != "$site_params" ]]; then
            info "deploy.conf values differ from the ones $NGINX_SITE was rendered with — regenerating."
            site_regen=1
        else
            info "Site template v$site_version is current and matches deploy.conf — $NGINX_SITE left untouched."
        fi
    fi

    if (( site_regen )); then
        # The TLS mutation lives in the same file. Re-apply it after the rewrite
        # so a regeneration never drops a live HTTPS listener back to cleartext.
        if _loxprox_site_in_tls_mode; then site_was_tls=1; fi
        backup_file "$NGINX_SITE"

        local appsec_include="" appsec_auth="" appsec_http_extras="" appsec_access_log=""
        if [[ "$ENABLE_APPSEC" == "true" ]]; then
            appsec_include="    include ${NGINX_APPSEC_INCLUDE};"
            # F11: auth_request fail-closes by design — if the AppSec daemon
            # (127.0.0.1:7422) is down, nginx denies rather than bypasses the
            # WAF. That trades availability for safety: an AppSec outage degrades
            # to a gateway outage, never to an unprotected passthrough. This is
            # intentional for a security gateway; do not "fix" it into fail-open.
            # 2026-10 (template v5): the verdict is the AppSec subrequest's
            # HTTP status. The old source, $upstream_http_x_crowdsec_action,
            # read an "X-Crowdsec-Action" response header the CrowdSec AppSec
            # component never sends — it answers 200 (allow) or 403 (ban, its
            # default blocked code) with a JSON body — so the map never
            # matched and appsec-detections.log stayed empty from the day it
            # was introduced (2026-05-26). auth_request_set runs before
            # auth_request returns the 401/403, so the variable is set in the
            # log phase of a blocked request.
            appsec_auth='
        auth_request      /crowdsec-appsec;
        auth_request_set  $appsec_status $upstream_status;'
            # Map registers $appsec_blocked at http scope so the access_log
            # `if=$appsec_blocked` directive can resolve it at parse time.
            # Keeping map + log_format inline (rather than in conf.d/) — see
            # the comment above about why nginx rejects the split.
            # The request line is logged with the F3-scrubbed path
            # ($loxone_log_uri, no query string): a false positive on a real
            # app request must not write its session blob to disk.
            appsec_http_extras='map $appsec_status $appsec_blocked {
    default       0;
    "401"         1;
    "403"         1;
}
log_format appsec_evt '\''$time_iso8601 $remote_addr "$request_method $loxone_log_uri $server_protocol" '\''
                      '\''appsec=$appsec_status status=$status '\''
                      '\''ua="$http_user_agent" xff="$http_x_forwarded_for"'\'';
'
            appsec_access_log='    access_log /var/log/nginx/appsec-detections.log appsec_evt if=$appsec_blocked;'
        fi

        # 2026-10: the denials untrusted sources get (the trap applies to all).
        local deny_entries="" trusted_geo trap_exempt_geo server_tokens_line variables_hash_line
        if [[ "$REMOTE_ADMIN_PATHS" == "deny" ]]; then
            deny_entries+='    "0:admin"    403;'$'\n'
        fi
        if [[ "$UNKNOWN_PATH_MODE" == "deny" ]]; then
            deny_entries+='    "0:unknown"  404;'$'\n'
        fi
        trusted_geo=$(_loxprox_trusted_geo_entries)
        trap_exempt_geo=$(_loxprox_geo_entries "the trap-exempt sources" "${TRAP_EXEMPT_IPS[@]}")
        server_tokens_line=$(_loxprox_server_tokens_line)
        variables_hash_line=$(_loxprox_variables_hash_line)

        cat > "$NGINX_SITE" <<EOF
# Loxone Miniserver Gen 1 — Security Gateway
# Generated by deploy.sh on $(date -Iseconds)
${_LOXPROX_SITE_VERSION_MARKER} ${_LOXPROX_SITE_TEMPLATE_VERSION}
${_LOXPROX_SITE_PARAMS_MARKER} ${site_params}
# Owned by deploy.sh. Hand-edits are REPLACED when the template version above
# is older than the one deploy.sh ships, or when a deploy.conf value that this
# file renders changes (the previous file is backed up first).
# Persistent customization: keep the edits in your own copy and set
# LOXPROX_KEEP_NGINX_SITE=1, or upstream them into deploy.sh.

limit_req_zone  \$binary_remote_addr zone=loxone_req:10m  rate=${RATE_LIMIT_REQ_PER_SEC}r/s;
limit_conn_zone \$binary_remote_addr zone=loxone_conn:10m;

# 2026-10: no nginx version in Server headers or error pages.
${server_tokens_line}
# 2026-10 (v7): room in the variables hash for the path-class maps below.
${variables_hash_line}

${appsec_http_extras}
# F7: WebSocket transparency. Loxone Gen 1 speaks plain ws:// on :80; with the
# gateway terminating TLS the app connects wss:// and the Upgrade handshake must
# be relayed to the backend. For ordinary (non-Upgrade) requests
# \$connection_upgrade is empty, which leaves the Connection header empty and
# preserves the upstream keepalive behaviour below — i.e. no change for the
# HTTP-API path, native WebSocket now also works.
# v2.0: long-lived WS sessions additionally get a dedicated location /ws/
# below — the server-wide slowloris read/send timeouts (~15s) would otherwise
# kill an idle event socket, because the app's keepalive interval can be far
# longer than that. Only /ws/ gets the 24h timeouts; the HTTP-API path keeps
# the strict slowloris limits.
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    "" "";
}

# F3: scrubbed access-log format. nginx's default access_log uses the built-in
# \`combined\` format, whose \$request field is the raw request line *including
# the query string* — which for Loxone carries the gettoken HMAC/username and
# base64 command args. Those then persist at rest in loxone-access.log (0640
# www-data:adm) plus its rotated archives (90 days). This format reproduces the
# same combined shape so the CrowdSec type:nginx parser still reads
# verb/path/version/status/UA, but (a) the ?query is dropped (\$loxone_log_uri
# derives from \$uri, which is the path only) and (b) the secret suffix of
# path-embedded Loxone endpoints is redacted by the map below.
# Confirmed live (2026-06-04): the app drives commands as
# GET /jdev/sys/fenc/<encrypted-blob>?sk=<key> — the secret rides in BOTH the
# path and the query, so \$uri alone is insufficient. The map masks the blob
# while keeping the endpoint prefix visible for CrowdSec detection.
# 2026-10: also the token commands — authwithtoken, refreshjwt, refreshtoken,
# checktoken and killtoken carry {tokenHash}/{user} in the path (loxone-kb
# kb/api/grundlagen.md:306-324), getvisusalt/{user} — and the deprecated dev/
# spelling of every command (grundlagen.md:155-156). The trap and unknown logs
# use this format too.
map \$uri \$loxone_log_uri {
    default \$uri;
    "~^(?<loxsens>/j?dev/sys/(?:fenc|enc|gettoken|getjwt|keyexchange|getkey2?|authwithtoken|refreshjwt|refreshtoken|checktoken|killtoken|getvisusalt)/)" "\${loxsens}<redacted>";
}
log_format loxone_scrubbed '\$remote_addr - \$remote_user [\$time_local] '
                           '"\$request_method \$loxone_log_uri \$server_protocol" \$status \$body_bytes_sent '
                           '"\$http_referer" "\$http_user_agent"';
# 2026-10: what the TLS block's trap servers saw — Host and SNI next to the
# client. The trap log (loxone_scrubbed, read by CrowdSec) cannot tell a
# bare-IP scanner from a family device on an old name or a CloudDNS address;
# this one can (TRAP_BAN_MODE=observe). Not read by CrowdSec. sni is "-" on
# :80 (no TLS) and "" for a TLS client that sent none (a bare-IP connect).
log_format loxprox_trap_hosts '\$time_iso8601 \$remote_addr host="\$host" sni="\$ssl_server_name" '
                              '"\$request_method \$loxone_log_uri" \$status "\$http_user_agent"';
# 2026-12 (v9): what each TLS client negotiated on the real :1080 server —
# protocol, key-exchange group, cipher. Written by the TLS block only, never
# read by CrowdSec: loxone_scrubbed keeps the combined shape its nginx parser,
# the panel and the monitor expect. \$ssl_curve is X25519MLKEM768 for the
# post-quantum hybrid, or its code point 0x11ec where nginx prints a group
# without an OpenSSL name as hex (nginx 1.26).
log_format loxprox_tls '\$time_iso8601 \$remote_addr sni="\$ssl_server_name" '
                       '\$ssl_protocol \$ssl_curve \$ssl_cipher';

# ── 2026-10 breach hardening: path classes and per-endpoint limits ──────────
# Trusted sources: loopback, LAN_SUBNET, TRUSTED_SOURCES. They are never
# counted by the auth / WebSocket limits below and never get the admin /
# unknown denials. CROWDSEC_WHITELIST_IPS is not trusted (never banned only).
# The trap applies to everyone.
geo \$loxprox_lan {
    default                  0;
${trusted_geo}
}
# 2026-10-21: TRAP_EXEMPT_IPS — e.g. a vendor cloud probe of the bare IP. NOT
# trusted: limits, denials and the trap's 444 apply as to anyone; the trap
# logs skip them (CrowdSec whitelist loxprox/trap-exempt does the rest), and
# the trap server answers their cleartext request (497) with the real server's
# 301 to https://\$host:1080 (the Host they sent, as before the trap).
geo \$loxprox_trap_exempt {
    default                  0;
${trap_exempt_geo}
}
# Key for the per-endpoint limits: "" (= not accounted) for a trusted source.
map \$loxprox_lan \$loxprox_limit_key {
    1       "";
    default \$binary_remote_addr;
}
# Loxone authentication endpoints: key / token acquisition and refresh.
map \$uri \$loxprox_auth_path {
    default 0;
    "~^/j?dev/sys/(getkey2?|getjwt|gettoken|authwithtoken|refreshjwt)(/|\$)" 1;
}
map "\$loxprox_lan:\$loxprox_auth_path" \$loxprox_auth_key {
    default "";
    "0:1"   \$binary_remote_addr;
}
limit_req_zone  \$loxprox_auth_key  zone=loxone_auth:10m    rate=3r/s;
limit_conn_zone \$loxprox_limit_key zone=loxone_ws_conn:10m;

# Path class of every request — exact names first, then the regexes in order
# (first match wins): trap → admin → app; anything else is "unknown".
#   trap    → 444 + trap log. Scanner-only paths; no Loxone endpoint in the
#             KB (loxone-kb kb/api/*.md, kb/webservices.md) matches any of them.
#   admin   → 403 for untrusted sources when REMOTE_ADMIN_PATHS=deny (logged
#             normally; never banned by a LoxProx scenario, but repeated 403s
#             still count toward crowdsecurity/http-probing). Only the file-system / system-control
#             webservices the KB documents: kb/webservices.md:249-257 (sys
#             reboot/check/logoff/sdtest, fslist/fsget/fsdel), :166-174 (sps
#             restart/stop/run/log/enum*/identify), :187-198 (cfg setters),
#             :223-224, :234-239 (task*), :270, :280 (sendwebservice),
#             :292-304 (wsextension/wsdevice), :316 (allowhttpiframe). Each
#             also in its jdev/ form (kb/api/grundlagen.md:155-156).
#   app     → proxied. kb/api/grundlagen.md:27-41 (cfg/api, cfg/apiKey,
#             getcertificate, ws/rfc6455, keyexchange), :154-156 + :177-329
#             (the jdev|dev sps/ and sys/ command families), :201 (camimage),
#             :401-403 (LoxAPP3.json); kb/api/structure-file.md:173-176
#             (stats/, binstatisticdata/); plus paths seen live: /get,
#             /favicon.ico, /resources/favicon/.
#   unknown → proxied + unknown log (UNKNOWN_PATH_MODE=log), or a local 404
#             + unknown log for untrusted sources (deny).
#   internal → the AppSec auth_request target. Subrequests run the
#             server-level checks too and must never be denied.
map \$uri \$loxprox_path_class {
    default                                   unknown;
    /crowdsec-appsec                          internal;
    /favicon.ico                              app;
    "~*/\.env"                                trap;
    "~*/\.git"                                trap;
    "~*\.php\$"                               trap;
    "~*^/wp-"                                 trap;
    "~*/cgi-bin/"                             trap;
    "~*/vendor/phpunit"                       trap;
    "~*^/HNAP1"                               trap;
    "~*^/boaform"                             trap;
    "~*^/actuator"                            trap;
    "~*^/j?dev/fs(get|list|del)(/|\$)"         admin;
    "~*^/j?dev/sys/(reboot|check|logoff|sdtest|updatetolatestrelease|setdatetime|ntp|allowhttpiframe|wsextension|wsdevice|sendwebservice)(/|\$)" admin;
    "~*^/j?dev/sps/(restart|stop|run|log|enumdev|enumin|enumout|identify)(/|\$)" admin;
    "~*^/j?dev/cfg/(dhcp|ip|mask|gateway|device|dns1|dns2|ntp|timezoneoffset|http|ftp|ftllocalonly)(/|\$)" admin;
    "~*^/j?dev/task[0-9]+/"                   admin;
    "~*^/j?dev/(sps|sys)/"                    app;
    "~*^/j?dev/cfg/api(key)?/?\$"             app;
    "~*^/data/LoxAPP3\.json\$"                app;
    "~*^/(stats|binstatisticdata|camimage)/"  app;
    "~*^/ws/rfc6455\$"                        app;
    "~*^/resources/favicon/"                  app;
    "~*^/get(/|\$)"                           app;
}
# Scanner methods. TRACE and CONNECT never reach the server checks — nginx
# rejects them with 405 while reading the header; the server routes that 405
# to the trap as well.
map \$request_method \$loxprox_trap_method {
    default   0;
    CONNECT   1;
    TRACE     1;
    TRACK     1;
    PROPFIND  1;
}
map "\$loxprox_trap_method:\$loxprox_path_class" \$loxprox_trap {
    default   0;
    "~^1:"    1;
    "0:trap"  1;
}
map "\$loxprox_trap:\$loxprox_path_class" \$loxprox_unknown {
    default      0;
    "0:unknown"  1;
}
# Trap-log conditions: a trap-class request (this server) / any request (the
# trap servers), never from a trap-exempt source.
map "\$loxprox_trap_exempt:\$loxprox_trap" \$loxprox_trap_logged {
    default      0;
    "0:1"        1;
}
map \$loxprox_trap_exempt \$loxprox_trap_server_logged {
    default      1;
    1            0;
}
# REMOTE_ADMIN_PATHS=${REMOTE_ADMIN_PATHS}, UNKNOWN_PATH_MODE=${UNKNOWN_PATH_MODE}
map "\$loxprox_lan:\$loxprox_path_class" \$loxprox_deny {
    default      "";
${deny_entries}}

upstream loxone_backend {
    server ${LOXONE_IP}:${LOXONE_PORT};
    keepalive 32;
}

server {
    listen 1080;
    server_name _;

    access_log /var/log/nginx/loxone-access.log loxone_scrubbed;
    access_log /var/log/nginx/loxprox-trap.log    loxone_scrubbed if=\$loxprox_trap_logged;
    access_log /var/log/nginx/loxprox-unknown.log loxone_scrubbed if=\$loxprox_unknown;
    error_log  /var/log/nginx/loxone-error.log;
${appsec_access_log}

    # 2026-10 path classes (maps above). Server rewrite phase, i.e. before the
    # rate limits (preaccess) and the AppSec auth_request (access): a scanner
    # path never costs an AppSec round-trip.
    if (\$loxprox_trap)       { return 444; }
    if (\$loxprox_deny = 403) { return 403; }
    if (\$loxprox_deny = 404) { return 404; }
    # TRACE / CONNECT: nginx's own 405 (see the method map) → the trap.
    error_page 405 = @loxprox_trap;

    # Security headers
    add_header X-Frame-Options        "SAMEORIGIN"                   always;
    add_header X-Content-Type-Options "nosniff"                      always;
    add_header Referrer-Policy        "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self';" always;
    add_header Permissions-Policy     "geolocation=(), microphone=(), camera=()" always;

    # Hide backend version leakage
    proxy_hide_header Server;
    proxy_hide_header X-Powered-By;

    # The gateway owns the security headers above. nginx does not merge
    # add_header with an upstream header of the same name — it sends both, and
    # the Miniserver's own "X-Frame-Options: deny" next to ours is a conflicting
    # pair that browsers may resolve either way. Drop the upstream copies of
    # every header added here (and the TLS block's HSTS), plus the deprecated
    # X-XSS-Protection the gateway deliberately no longer sends. Server-level,
    # so / and /ws/ both inherit it (neither sets proxy_hide_header itself).
    proxy_hide_header X-Frame-Options;
    proxy_hide_header X-Content-Type-Options;
    proxy_hide_header Referrer-Policy;
    proxy_hide_header Content-Security-Policy;
    proxy_hide_header Permissions-Policy;
    proxy_hide_header Strict-Transport-Security;
    proxy_hide_header X-XSS-Protection;

    # Slowloris / slow-read mitigations
    proxy_connect_timeout ${PROXY_CONNECT_TIMEOUT}s;
    proxy_send_timeout    ${PROXY_SEND_TIMEOUT}s;
    proxy_read_timeout    ${PROXY_READ_TIMEOUT}s;
    send_timeout          ${PROXY_SEND_TIMEOUT}s;
    client_body_timeout   ${CLIENT_BODY_TIMEOUT}s;
    client_header_timeout ${CLIENT_HEADER_TIMEOUT}s;

    # Buffer limits
    client_body_buffer_size     16k;
    client_header_buffer_size    4k;
    large_client_header_buffers 4 8k;
    client_max_body_size        10m;

    # Rate limiting. loxone_auth only counts untrusted requests for an auth
    # path (its key is empty otherwise): 3/s, burst 30.
    limit_req  zone=loxone_req  burst=${RATE_LIMIT_BURST} nodelay;
    limit_req  zone=loxone_auth burst=30 nodelay;
    limit_conn loxone_conn ${RATE_LIMIT_CONN_PER_IP};
${appsec_include}
    location / {
${appsec_auth}
        proxy_http_version 1.1;
        proxy_set_header Upgrade            \$http_upgrade;
        proxy_set_header Connection         \$connection_upgrade;
        proxy_set_header Host               \$host;
        proxy_set_header X-Real-IP          \$remote_addr;
        proxy_set_header X-Forwarded-For    \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto  \$scheme;
        proxy_pass http://loxone_backend;
    }

    # v2.0 — Loxone native WebSocket endpoint (/ws/rfc6455). Long-lived event
    # stream: 24h read/send timeouts (an idle event socket must survive the
    # app's keepalive interval), buffering off so events reach the app in
    # real time. The AppSec WAF still inspects the upgrade handshake — it is
    # an ordinary GET and auth_request completes before the 101 switch.
    location /ws/ {
${appsec_auth}
        # 2026-10: at most 6 concurrent event sockets per untrusted address
        # (one per app instance is normal). A limit_conn here replaces the
        # server-level list, so the global per-IP cap is repeated.
        limit_conn loxone_conn    ${RATE_LIMIT_CONN_PER_IP};
        limit_conn loxone_ws_conn 6;
        proxy_http_version 1.1;
        proxy_set_header Upgrade            \$http_upgrade;
        proxy_set_header Connection         "upgrade";
        proxy_set_header Host               \$host;
        proxy_set_header X-Real-IP          \$remote_addr;
        proxy_set_header X-Forwarded-For    \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto  \$scheme;
        proxy_read_timeout  86400s;
        proxy_send_timeout  86400s;
        proxy_buffering     off;
        proxy_pass http://loxone_backend;
    }

    location @loxprox_trap {
        return 444;
    }
}
EOF
    fi

    # Placeholder AppSec include so nginx -t passes before CrowdSec is ready.
    # It must define the auth_request target, not be empty: an empty include
    # plus `auth_request /crowdsec-appsec` makes nginx answer 500 to EVERY
    # request (H3). configure_appsec_nginx replaces it with the real WAF
    # subrequest once the bouncer key exists.
    if [[ "$ENABLE_APPSEC" == "true" && ! -s "$NGINX_APPSEC_INCLUDE" ]]; then
        _loxprox_write_appsec_passthrough_include "not configured yet — CrowdSec bouncer has not registered"
    fi

    if (( site_regen )) && (( site_was_tls )); then
        info "Site was serving HTTPS — re-applying the TLS block to the regenerated site."
        _loxprox_site_enable_tls || warn "Could not re-apply the TLS block; setup_tls will retry later in this run."
    fi

    ln -sf "$NGINX_SITE" "$NGINX_ENABLED"
    if ! nginx -t 2>&1 | tee -a "$LOG_FILE"; then
        if (( site_regen )) && [[ -f "$BACKUP_DIR/files$NGINX_SITE" ]]; then
            error "nginx -t rejects the regenerated site — restoring the previous $NGINX_SITE."
            cp -a "$BACKUP_DIR/files$NGINX_SITE" "$NGINX_SITE"
            if nginx -t >> "$LOG_FILE" 2>&1; then
                systemctl reload nginx 2>/dev/null || true
                error "Previous site restored and reloaded. Deploy aborted — see $LOG_FILE."
            else
                error "The previous site does not pass nginx -t either. Inspect: nginx -t"
            fi
        else
            error "nginx -t failed for $NGINX_SITE. Inspect the output above and $LOG_FILE."
        fi
        return 1
    fi
    systemctl reload nginx 2>/dev/null || systemctl restart nginx
    systemctl enable nginx
    ok "Nginx running on :1080."
}

# ═══════════════════════════════════════════════════════════════════════════════
# CrowdSec AppSec — nginx integration (runs AFTER CrowdSec bouncer is registered)
# ═══════════════════════════════════════════════════════════════════════════════

# 2026-12: the firewall bouncer's API key, which the AppSec include reuses.
# Debian's bouncer package (installed by earlier releases) wrote it to the
# .local override; packagecloud's crowdsec-firewall-bouncer-nftables writes
# it into the main yaml in place of the ${API_KEY} placeholder. The .local
# value wins, as it does for the bouncer itself; a placeholder is no key.
_loxprox_bouncer_api_key() {
    local f key
    for f in "$CROWDSEC_BOUNCER_CONF.local" "$CROWDSEC_BOUNCER_CONF"; do
        [[ -r "$f" ]] || continue
        key=$(awk '$1 == "api_key:" { v = $2; gsub(/["\047]/, "", v); print v; exit }' "$f" 2>/dev/null) || key=""
        case "$key" in
            ""|'${API_KEY}'|'<API_KEY>') continue ;;
        esac
        printf '%s' "$key"
        return 0
    done
    return 1
}

configure_appsec_nginx() {
    [[ "$ENABLE_APPSEC" == "true" ]] || return 0

    banner "CrowdSec AppSec — Nginx Integration"

    local bouncer_key=""
    local bouncer_local="$CROWDSEC_BOUNCER_CONF.local"

    # Wait for the bouncer registration to complete (key in the .local
    # override or the main yaml, see _loxprox_bouncer_api_key).
    local retries=0
    while [[ $retries -lt 30 ]]; do
        bouncer_key=$(_loxprox_bouncer_api_key) || bouncer_key=""
        [[ -n "$bouncer_key" ]] && break
        info "Waiting for bouncer API key..."
        sleep 2
        retries=$((retries + 1))  # H4: ((retries++)) returns 1 when retries=0 → set -e aborts on bash>=4.1
    done

    if [[ -z "$bouncer_key" ]]; then
        error "No bouncer API key in $bouncer_local or $CROWDSEC_BOUNCER_CONF after ${retries} attempts (~60s)."
        error "The AppSec WAF cannot be wired up without it."
        _loxprox_appsec_degrade "bouncer API key never appeared in $bouncer_local or $CROWDSEC_BOUNCER_CONF"
        return 1
    fi

    info "Configuring AppSec nginx integration with bouncer key..."

    cat > "$NGINX_APPSEC_INCLUDE" <<EOF
# CrowdSec AppSec WAF — nginx integration
# Generated by deploy.sh on $(date -Iseconds)
# DO NOT EDIT MANUALLY — re-run deploy.sh to regenerate

# Internal subrequest target for auth_request
location = /crowdsec-appsec {
    internal;
    proxy_pass              http://127.0.0.1:7422/;
    proxy_pass_request_body off;
    proxy_set_header        Content-Length              0;
    proxy_set_header        X-Crowdsec-Appsec-Api-Key   "$bouncer_key";
    proxy_set_header        X-Crowdsec-Appsec-Ip        \$remote_addr;
    proxy_set_header        X-Crowdsec-Appsec-Uri       \$request_uri;
    proxy_set_header        X-Crowdsec-Appsec-Verb      \$request_method;
    proxy_connect_timeout   10s;
    proxy_read_timeout      10s;
}
EOF

    chmod 640 "$NGINX_APPSEC_INCLUDE"

    if ! nginx -t 2>&1 | tee -a "$LOG_FILE"; then
        error "nginx -t rejects the AppSec include — the WAF wiring is broken."
        _loxprox_appsec_degrade "nginx -t rejected the generated $NGINX_APPSEC_INCLUDE"
        return 1
    fi
    # M19: an unguarded reload aborted the whole deploy under set -e.
    if ! systemctl reload nginx; then
        error "nginx reload failed after writing the AppSec include."
        return 1
    fi
    ok "AppSec nginx integration active — requests inspected by CrowdSec WAF (mode: $APPSEC_MODE)."
}

# H3: turn a failed AppSec bootstrap into a working, WAF-less gateway instead
# of a global 500. Writes the pass-through stub, validates, reloads, and says
# very clearly what is now unprotected. The caller returns non-zero so the
# step is recorded and printed in the degraded summary at the end of the run.
_loxprox_appsec_degrade() {
    local reason="$1"
    warn "AppSec bootstrap FAILED — degrading to an AppSec-disabled nginx config."
    _loxprox_write_appsec_passthrough_include "$reason"
    if nginx -t >> "$LOG_FILE" 2>&1 && systemctl reload nginx 2>>"$LOG_FILE"; then
        warn "nginx now serves traffic WITHOUT WAF inspection (fail-open stub)."
    else
        error "nginx -t/reload failed even with the pass-through stub — nginx may be"
        error "answering 500 for every request. Inspect now: nginx -t"
    fi
    warn "  Reason: $reason"
    warn "  CrowdSec IP-level detection and the firewall bouncer are unaffected."
    warn "  Restore the WAF with: sudo bash deploy.sh   (once CrowdSec is healthy)"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Nginx — systemd service hardening
# ═══════════════════════════════════════════════════════════════════════════════

setup_nginx_hardening() {
    banner "Nginx systemd Service Hardening"

    _loxprox_mkdir_mode 0755 /etc/systemd/system/nginx.service.d
    cat > /etc/systemd/system/nginx.service.d/hardening.conf <<EOF
[Service]
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
EOF

    systemctl daemon-reload
    systemctl restart nginx
    ok "Nginx systemd hardening applied."
}

# ═══════════════════════════════════════════════════════════════════════════════
# TLS (v1.5.0) — optional HTTPS on :1080 via acme.sh + HTTP-01
# ═══════════════════════════════════════════════════════════════════════════════
#
# Toggle-friendly by design. The operator flips ENABLE_TLS in deploy.conf and
# re-runs `sudo bash deploy.sh`; setup_tls() reads the desired state, computes
# the minimal diff against the current state, and applies it.
#
#   ENABLE_TLS=true   → install acme.sh if missing, write the ACME challenge
#                       listener on :80, issue (or renew) the cert, install
#                       cert files at $LOXPROX_TLS_DIR, mutate the nginx site
#                       so the :1080 listener becomes `listen 1080 ssl;` with
#                       the right ssl_certificate directives + HSTS header.
#   ENABLE_TLS=false  → revert the site mutation, remove the ACME listener,
#                       cancel the renewal cron. Cert files at
#                       $LOXPROX_TLS_DIR are KEPT so a later toggle doesn't
#                       have to re-issue. `--remove-tls` does the full nuke.
#
# Site mutation is bounded by markers so it's reversible and predictable:
#     # LOXPROX-TLS-BEGIN
#     ssl_certificate     /etc/loxprox/tls/fullchain.pem;
#     ssl_certificate_key /etc/loxprox/tls/privkey.pem;
#     ssl_protocols       TLSv1.3 TLSv1.2;
#     ssl_ciphers         HIGH:!aNULL:!MD5;
#     add_header          Strict-Transport-Security "max-age=31536000" always;
#     # LOXPROX-TLS-END
# The listen directive is swapped via a strict-pattern sed:
#     `listen 1080;`    ↔    `listen 1080 ssl;`
# If the operator has hand-edited the listen line into something else
# (e.g. `listen [::]:1080;`), setup_tls() refuses to touch it and warns.
# ═══════════════════════════════════════════════════════════════════════════════

_LOXPROX_TLS_BEGIN_MARKER="# LOXPROX-TLS-BEGIN"
_LOXPROX_TLS_END_MARKER="# LOXPROX-TLS-END"
# 2026-10 Host/SNI gate, applied and reverted together with the TLS block:
# the real server's `server_name _;` becomes the gateway's names (tagged with
# this marker), and the trap servers are appended between the TRAP markers.
_LOXPROX_TLS_NAMES_MARKER="# LOXPROX-TLS-SERVER-NAMES"
_LOXPROX_TRAP_BEGIN_MARKER="# LOXPROX-TRAP-BEGIN"
_LOXPROX_TRAP_END_MARKER="# LOXPROX-TRAP-END"
# F6: ECDHE-only, so a TLS 1.2 client cannot negotiate a non-forward-secret
# (RSA key-exchange) suite. Shared by the real server and the trap.
_LOXPROX_TLS_CIPHERS="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"

# 2026-12 (template v9, ADR 0007): key-exchange groups on :1080. Two tuples
# in OpenSSL 3.5's group-list syntax: the post-quantum hybrid
# X25519MLKEM768 is preferred over everything else (a client that supports
# it but sent another key share gets a HelloRetryRequest for it); the
# classical groups follow for every other client. No finite-field groups.
# OpenSSL 3.0 (Debian 12) knows neither the hybrid nor the "/" syntax, and
# an unknown group makes `nginx -t` fail — setup_tls would then revert :1080
# to plain HTTP. So the line is written only where _loxprox_tls_pq_detect
# saw this host's nginx accept it; otherwise nothing is written and OpenSSL's
# defaults apply, as before.
# Both :1080 servers carry it: the trap is the default_server, and OpenSSL
# reads the groups from the SSL context the handshake starts in (the default
# server's). The SNI switch to the real server does not change them.
_LOXPROX_TLS_GROUPS="X25519MLKEM768 / X25519:prime256v1:secp384r1"
# "" = not probed yet, 1 = the group line works here, 0 = it does not.
_LOXPROX_TLS_PQ_OK=""

# Probe: a throwaway config with exactly the group line, checked by this
# host's nginx (the OpenSSL nginx is linked against is what counts, not the
# openssl CLI). ssl_reject_handshake gives the server an SSL context without
# a certificate, so ssl_ecdh_curve is applied and validated. The file lives
# in nginx's own config directory: the AppArmor profile lets nginx read
# /etc/nginx/** only, and an enforced profile would fail the probe anywhere
# else.
_loxprox_tls_pq_probe() {
    command -v nginx >/dev/null 2>&1 || return 1
    local dir probe rc=1
    dir=$(dirname "$NGINX_MAIN_CONF")
    [[ -d "$dir" ]] || return 1
    probe="$dir/.loxprox-tls-probe.$$.conf"
    cat > "$probe" <<EOF || { rm -f "$probe"; return 1; }
# LoxProx — temporary TLS group probe (deploy.sh); removed right after use.
error_log stderr;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:9 ssl;
        ssl_reject_handshake on;
        ssl_ecdh_curve "${_LOXPROX_TLS_GROUPS}";
    }
}
EOF
    nginx -t -q -c "$probe" >/dev/null 2>&1 && rc=0
    rm -f "$probe"
    return "$rc"
}

# Runs the probe once per deploy (call it outside $(…): the result is cached
# in _LOXPROX_TLS_PQ_OK, which a subshell would not keep).
_loxprox_tls_pq_detect() {
    [[ -n "$_LOXPROX_TLS_PQ_OK" ]] && return 0
    if _loxprox_tls_pq_probe; then
        _LOXPROX_TLS_PQ_OK=1
    else
        _LOXPROX_TLS_PQ_OK=0
    fi
}

# The ssl_ecdh_curve line both :1080 servers carry, or nothing.
_loxprox_tls_groups_line() {
    [[ -n "$_LOXPROX_TLS_PQ_OK" ]] || _loxprox_tls_pq_detect
    [[ "$_LOXPROX_TLS_PQ_OK" == "1" ]] || return 0
    printf 'ssl_ecdh_curve      "%s";' "$_LOXPROX_TLS_GROUPS"
}

_loxprox_install_acme_sh() {
    if [[ -x "$ACME_HOME/acme.sh" ]]; then
        info "acme.sh already installed at $ACME_HOME"
        return 0
    fi
    info "Installing acme.sh ${ACMESH_VER} (SHA256-pinned tarball, no curl|bash)..."
    _loxprox_apt install -y socat curl >/dev/null

    local tmp tarball extract_dir
    # H8: /var/tmp, not /tmp — setup_tmp_mount mounts /tmp noexec, and the
    # install step below EXECUTES ./acme.sh straight out of this directory.
    # On a re-deploy of a hardened host the /tmp variant fails with EACCES.
    tmp=$(mktemp -d /var/tmp/loxprox-acmesh.XXXXXX) || return 1
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'; trap - RETURN" RETURN

    tarball="$tmp/acme.sh-${ACMESH_VER}.tar.gz"
    if ! curl -fsSL -o "$tarball" "https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACMESH_VER}.tar.gz"; then
        error "Failed to download acme.sh ${ACMESH_VER}"
        return 1
    fi

    local computed
    computed=$(sha256sum "$tarball" | awk '{print $1}')
    if [[ "$computed" != "$ACMESH_SHA256" ]]; then
        error "acme.sh tarball SHA256 mismatch — refusing to install."
        error "  expected: $ACMESH_SHA256"
        error "  got:      $computed"
        error "If acme.sh has released a new version, update ACMESH_VER + ACMESH_SHA256 in deploy.sh."
        return 1
    fi
    info "Tarball SHA256 verified."

    tar -xzf "$tarball" -C "$tmp"
    extract_dir="$tmp/acme.sh-${ACMESH_VER}"
    [[ -d "$extract_dir" ]] || { error "Extract dir $extract_dir not found"; return 1; }

    # acme.sh --install creates $ACME_HOME, drops a cron entry, sets default CA.
    # --noprofile keeps it out of operator shells; we invoke via absolute path.
    (
        cd "$extract_dir"
        ./acme.sh --install \
            --home "$ACME_HOME" \
            --accountemail "${TLS_EMAIL:-noreply@invalid}" \
            --noprofile \
            >> "$LOG_FILE" 2>&1
    )
    [[ -x "$ACME_HOME/acme.sh" ]] || { error "acme.sh install did not produce $ACME_HOME/acme.sh"; return 1; }
    ok "acme.sh ${ACMESH_VER} installed at $ACME_HOME"
}

_loxprox_write_acme_listener() {
    # On the production VM this runs as root; in the test suite we may not
    # be root, so soften the failure modes (mkdir -p + chmod, not install).
    mkdir -p "$ACME_WEBROOT/.well-known/acme-challenge"
    chmod 0755 "$ACME_WEBROOT" "$ACME_WEBROOT/.well-known" "$ACME_WEBROOT/.well-known/acme-challenge" 2>/dev/null || true
    mkdir -p "$(dirname "$NGINX_ACME_CONF")"
    local names
    names=$(_loxprox_tls_server_names)

    cat > "$NGINX_ACME_CONF" <<EOF
# LoxProx — ACME HTTP-01 challenge listener (v1.5.0).
# Owned by deploy.sh — overwritten on every TLS-enabled deploy, removed on
# disable. Operator router must forward WAN:80 → ${GATEWAY_IP}:80 for ACME
# validation. Everything other than /.well-known/acme-challenge/ on :80 gets
# a permanent 301 to https://\$host:1080\$request_uri.
# 2026-10: for the gateway's own names only — the HTTP-01 validator asks with
# Host: ${TLS_DOMAIN}. Any other Host on :80 (IP scans) lands in the trap
# server the TLS block adds to the site, which is the :80 default_server, so
# this file must not claim it. Before that block exists (first issuance)
# this is the only :80 server and answers every Host.
server {
    listen      80;
    listen      [::]:80;
    server_name ${names:-$TLS_DOMAIN};

    # ACME HTTP-01 challenge directory — read by the ACME validator.
    location ^~ /.well-known/acme-challenge/ {
        root                $ACME_WEBROOT;
        default_type        "text/plain";
        try_files           \$uri =404;
    }

    # Everything else: redirect to HTTPS on :1080. Keeps the :80 surface
    # tiny — only the challenge directory serves real content.
    location / {
        return 301 https://\$host:1080\$request_uri;
    }
}
EOF
    chmod 0644 "$NGINX_ACME_CONF"
}

# 2026-10: before every acme.sh call carried --home, a run without HOME (a
# systemd-run unit, e.g. the Panel's apply) put acme.sh's state in /.acme.sh —
# a second ACME account, and a certificate whose renewal nothing schedules.
# It is not used once --home is passed; say so instead of deleting key material.
_loxprox_warn_stray_acme_home() {
    local stray="${LOXPROX_STRAY_ACME_HOME:-/.acme.sh}"
    [[ -d "$stray" && ! "$stray" -ef "$ACME_HOME" ]] || return 0
    warn "Stray acme.sh state at $stray (from a run without HOME) — $ACME_HOME is the one in use."
    warn "  It holds a separate ACME account key and certificate; nothing renews it. Once"
    warn "  $ACME_HOME has renewed/installed the certificate, remove it: rm -rf $stray"
}

_loxprox_acme_issue_with_server() {
    # One issue attempt against a specific CA. Exit codes from acme.sh --issue:
    #   0 — issued / re-issued successfully
    #   2 — "skipped, cert not near expiry yet" (success from operator's POV)
    #   anything else — actual failure
    #
    # v1.5.0-dev follow-up: capture rc OUTSIDE the `if !` — inside the then-branch, `$?` is
    # always the result of `!` itself (0 or 1), not the original command's
    # exit code. An earlier v1.5.0-dev iteration logged "rc=0" on real failures.
    local server="$1" rc=0
    "$ACME_HOME/acme.sh" --issue \
        --home "$ACME_HOME" \
        --webroot "$ACME_WEBROOT" \
        -d "$TLS_DOMAIN" \
        --server "$server" \
        --accountemail "${TLS_EMAIL:-noreply@invalid}" \
        ${TLS_ACME_EXTRA} \
        >> "$LOG_FILE" 2>&1 || rc=$?
    return "$rc"
}

_loxprox_acme_issue() {
    info "Requesting cert for $TLS_DOMAIN from $TLS_ACME_SERVER via HTTP-01..."
    local rc=0
    _loxprox_acme_issue_with_server "$TLS_ACME_SERVER" || rc=$?

    case "$rc" in
        0)
            ok "Cert issued for $TLS_DOMAIN."
            return 0
            ;;
        2)
            info "Cert already valid; acme.sh skipped re-issue."
            return 0
            ;;
    esac

    # v2.0 — Tier-2 cert resilience: primary CA failed, try the fallback CA
    # (default ZeroSSL) before giving up. A CA-side outage or a Let's Encrypt
    # rate limit must not take remote access down with it. Skipped when the
    # fallback is disabled ("") or identical to the primary.
    if [[ -n "$TLS_ACME_FALLBACK_SERVER" && "$TLS_ACME_FALLBACK_SERVER" != "$TLS_ACME_SERVER" ]]; then
        warn "acme.sh --issue via $TLS_ACME_SERVER failed (rc=$rc) — trying fallback CA: $TLS_ACME_FALLBACK_SERVER"
        rc=0
        _loxprox_acme_issue_with_server "$TLS_ACME_FALLBACK_SERVER" || rc=$?
        case "$rc" in
            0)
                ok "Cert issued for $TLS_DOMAIN via fallback CA $TLS_ACME_FALLBACK_SERVER."
                warn "Primary CA $TLS_ACME_SERVER was failing — investigate before the next renewal window."
                return 0
                ;;
            2)
                info "Cert already valid; acme.sh skipped re-issue."
                return 0
                ;;
        esac
    fi

    error "acme.sh --issue failed (rc=$rc). See $LOG_FILE for details."
    error "Common causes (most likely first):"
    error "  1. nftables on this gateway does not allow :80 — fixed by v1.5.0's setup_firewall"
    error "     conditional rule. If your install predates v1.5.0, re-run sudo bash deploy.sh."
    error "  2. Router WAN:80 → gateway:80 forward not in place (LE probes from outside)."
    error "  3. DNS A record for $TLS_DOMAIN not pointing at your WAN IP — verify with"
    error "     'dig +short A $TLS_DOMAIN' from a system outside your LAN (phone on cellular)."
    error "  4. ACME rate limit hit (use TLS_ACME_SERVER=letsencrypt_test while debugging)."
    return 1
}

_loxprox_acme_install_cert() {
    install -d -m 0750 -o root -g root "$LOXPROX_TLS_DIR"
    # --install-cert writes (or re-writes) the cert files at deterministic
    # paths AND records the reload command. acme.sh's cron auto-renewer uses
    # the same paths + reloadcmd on every successful renewal.
    # M19: explicit failure propagation — the caller must not carry on and
    # mutate the site into TLS mode when no cert files were written.
    "$ACME_HOME/acme.sh" --install-cert \
        --home "$ACME_HOME" \
        -d "$TLS_DOMAIN" \
        --fullchain-file "$LOXPROX_TLS_DIR/fullchain.pem" \
        --key-file       "$LOXPROX_TLS_DIR/privkey.pem" \
        --reloadcmd      "systemctl reload nginx" \
        >> "$LOG_FILE" 2>&1 \
        || { error "acme.sh --install-cert failed for $TLS_DOMAIN. See $LOG_FILE."; return 1; }
    chmod 0640 "$LOXPROX_TLS_DIR/fullchain.pem" "$LOXPROX_TLS_DIR/privkey.pem"
    chown root:root "$LOXPROX_TLS_DIR/fullchain.pem" "$LOXPROX_TLS_DIR/privkey.pem"
}

_loxprox_ensure_acme_cron() {
    # acme.sh's --install step writes a daily cron line for root that runs
    # `acme.sh --cron`, which checks every installed cert and renews anything
    # within ~30 days of expiry. The --reloadcmd recorded by --install-cert
    # above is automatically called by the cron on successful renewal.
    #
    # Operators occasionally clean up crontabs and accidentally remove the
    # acme.sh entry. Verify it's present after every TLS-enabled deploy and
    # reinstall via --install-cronjob if missing. Logged either way so the
    # operator can see "auto-renew is on" without grepping crontab.
    # Match on the invariant "acme.sh --cron" substring, NOT "$ACME_HOME/acme.sh":
    # acme.sh --install-cronjob writes the home path quoted ("/root/.acme.sh"/acme.sh
    # --cron ...), so the path-prefixed pattern never matches its own cron line.
    # `|| true` is mandatory (H6.4): a no-match grep exits 1, and under
    # `set -euo pipefail` a bare pipe-assignment propagates that and aborts.
    local cron_line
    cron_line=$(crontab -l 2>/dev/null | grep -F "acme.sh --cron" | head -1) || true
    if [[ -z "$cron_line" ]]; then
        warn "acme.sh cron line missing from root crontab — restoring."
        "$ACME_HOME/acme.sh" --install-cronjob --home "$ACME_HOME" >> "$LOG_FILE" 2>&1 || warn "acme.sh --install-cronjob failed"
        cron_line=$(crontab -l 2>/dev/null | grep -F "acme.sh --cron" | head -1) || true
    fi
    if [[ -n "$cron_line" ]]; then
        ok "Auto-renewal cron active: $cron_line"
        info "  acme.sh checks every cert daily; certs within 30 days of expiry get renewed."
        info "  On successful renewal: nginx is reloaded via the recorded --reloadcmd."
        info "  Force a renewal anytime: sudo bash deploy.sh --renew-tls"
    else
        error "Could not establish acme.sh cron — auto-renewal will NOT happen."
        error "Run manually: $ACME_HOME/acme.sh --install-cronjob"
    fi
}

_loxprox_site_in_tls_mode() {
    [[ -f "$NGINX_SITE" ]] || return 1
    grep -q "$_LOXPROX_TLS_BEGIN_MARKER" "$NGINX_SITE"
}

_loxprox_site_enable_tls() {
    if _loxprox_site_in_tls_mode; then
        info "Site $NGINX_SITE already in TLS mode — no mutation needed."
        return 0
    fi
    # Strict pattern: only match the canonical `listen 1080;` line we ship.
    # Anything else (operator hand-edits like `listen [::]:1080;`) is treated
    # as out-of-bounds and refused — better to fail loudly than half-mutate.
    if ! grep -qE '^[[:space:]]*listen[[:space:]]+1080[[:space:]]*;[[:space:]]*$' "$NGINX_SITE"; then
        error "Site $NGINX_SITE does not contain the canonical 'listen 1080;' line."
        error "Either the operator has hand-edited it to a non-standard form, or the file is corrupted."
        error "Aborting TLS site mutation. Fix the listen line manually, then re-run deploy.sh."
        return 1
    fi
    # 2026-10: the gate needs the names and the trap certificate first, and
    # the trap below becomes the :80 default_server — the ACME listener is
    # rewritten without that claim before nginx -t ever sees both.
    local names
    names=$(_loxprox_tls_server_names)
    if [[ -z "$names" ]]; then
        error "TLS mode needs TLS_DOMAIN — no server name to gate :1080 on. Aborting the TLS site mutation."
        return 1
    fi
    _loxprox_ensure_trap_cert || return 1
    _loxprox_write_acme_listener
    backup_file "$NGINX_SITE"
    # awk, not sed: BSD sed (macOS) and GNU sed (Linux) disagree on multi-line
    # replacement semantics (\n expansion, \+ support). awk handles inserted
    # newlines uniformly. The match captures the per-line indent so the
    # inserted directives align with the original `listen` indentation.
    local tmp groups_line
    _loxprox_tls_pq_detect
    groups_line=$(_loxprox_tls_groups_line)
    tmp=$(mktemp -t loxprox-site.XXXXXX) || return 1
    awk -v tls_begin="$_LOXPROX_TLS_BEGIN_MARKER" \
        -v tls_end="$_LOXPROX_TLS_END_MARKER" \
        -v tls_dir="$LOXPROX_TLS_DIR" \
        -v ciphers="$_LOXPROX_TLS_CIPHERS" \
        -v groups_line="$groups_line" \
        -v names="$names" \
        -v names_marker="$_LOXPROX_TLS_NAMES_MARKER" '
        # The real server answers for the gateway names only; everything else
        # falls through to the trap default_server appended below.
        !named && match($0, /^[[:space:]]*server_name[[:space:]]+_[[:space:]]*;[[:space:]]*$/) {
            indent = $0
            sub(/server_name.*/, "", indent)
            printf "%sserver_name %s;  %s\n", indent, names, names_marker
            named = 1
            next
        }
        match($0, /^[[:space:]]*listen[[:space:]]+1080[[:space:]]*;[[:space:]]*$/) {
            # Extract leading whitespace as the indent string.
            indent = $0
            sub(/listen.*/, "", indent)
            printf "%slisten 1080 ssl;\n", indent
            printf "%s%s\n", indent, tls_begin
            printf "%s    ssl_certificate     %s/fullchain.pem;\n", indent, tls_dir
            printf "%s    ssl_certificate_key %s/privkey.pem;\n", indent, tls_dir
            printf "%s    ssl_protocols       TLSv1.3 TLSv1.2;\n", indent
            # F6: explicit ECDHE-only cipher list so a TLS 1.2 client cannot
            # negotiate a non-forward-secret (RSA key-exchange) suite. TLS 1.3
            # suites are all AEAD+PFS by default and unaffected by ssl_ciphers.
            printf "%s    ssl_ciphers         %s;\n", indent, ciphers
            # 2026-12 (v9): key-exchange groups with the post-quantum hybrid
            # first, only where the probe passed (see _LOXPROX_TLS_GROUPS).
            if (groups_line != "") printf "%s    %s\n", indent, groups_line
            printf "%s    ssl_prefer_server_ciphers off;\n", indent
            printf "%s    ssl_session_cache   shared:loxprox_ssl:10m;\n", indent
            printf "%s    ssl_session_timeout 1d;\n", indent
            # F6: disable TLS session tickets. The nginx default is a single
            # auto-generated STEK that is never rotated for the master-process
            # lifetime; with TLS 1.2 enabled that STEK encrypts the session
            # master secret, so later key recovery would allow passive decryption
            # of recorded 1.2 sessions (no forward secrecy). Server-side
            # resumption via ssl_session_cache above stays forward-secret.
            printf "%s    ssl_session_tickets off;\n", indent
            printf "%s    add_header          Strict-Transport-Security \"max-age=31536000\" always;\n", indent
            # 2026-12 (v9): protocol, key-exchange group and cipher of every
            # request on the real names (format loxprox_tls, not for CrowdSec).
            printf "%s    access_log          /var/log/nginx/loxprox-tls.log loxprox_tls;\n", indent
            # v1.5.0 — plain-HTTP-to-HTTPS-port grace: nginx returns 400 ("The
            # plain HTTP request was sent to HTTPS port") when a client speaks
            # cleartext to a `listen 1080 ssl` socket. CrowdSec'\''s
            # http-probing scenario interprets a burst of 400s as scanning
            # activity and bans the client IP — which Loxone iOS/Android apps
            # configured for http://gateway:1080 trip into within seconds.
            # `error_page 497` (nginx'\''s internal code for this exact case)
            # routed through a named location issues a clean 301 instead.
            # The bare `error_page 497 https://...` form does not work; the
            # named-location indirection is required.
            printf "%s    error_page 497 = @loxprox_https_redirect;\n", indent
            # 2026-10: the 301 stays for the gateway names — a family
            # device still on http://<name>:1080 relies on it. Cleartext with
            # any other Host is the 497 → 444 of the trap server.
            printf "%s    location @loxprox_https_redirect { return 301 https://$host:1080$request_uri; }\n", indent
            printf "%s%s\n", indent, tls_end
            next
        }
        { print }
    ' "$NGINX_SITE" > "$tmp"
    if [[ ! -s "$tmp" ]] || ! grep -qF "$_LOXPROX_TLS_NAMES_MARKER" "$tmp"; then
        error "TLS mutation produced no output or found no 'server_name _;' to gate; refusing to clobber $NGINX_SITE."
        rm -f "$tmp"
        return 1
    fi
    _loxprox_trap_servers_block >> "$tmp"
    mv "$tmp" "$NGINX_SITE"
    chmod 0644 "$NGINX_SITE"
    info "Site mutated → listen 1080 ssl + cert directives, server_name $names, trap default servers."
}

# 2026-10: self-signed CN=invalid certificate for the :1080 trap. It lets an
# SNI-less scanner (a connection to the bare IP) finish the handshake and send
# its request, which is then logged and banned instead of only failing.
# Idempotent: kept while valid for another 30 days, regenerated otherwise.
_loxprox_ensure_trap_cert() {
    local crt="$LOXPROX_TLS_DIR/trap-fullchain.pem" key="$LOXPROX_TLS_DIR/trap-privkey.pem"
    if [[ -s "$crt" && -s "$key" ]] && openssl x509 -checkend 2592000 -noout -in "$crt" >/dev/null 2>&1; then
        return 0
    fi
    command -v openssl >/dev/null 2>&1 || _loxprox_apt install -y openssl >/dev/null \
        || { error "openssl missing — cannot create the trap certificate."; return 1; }
    install -d -m 0750 -o root -g root "$LOXPROX_TLS_DIR" 2>/dev/null || mkdir -p "$LOXPROX_TLS_DIR"
    local tmp_key="$key.new.$$" tmp_crt="$crt.new.$$"
    if ! (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=invalid" \
            -keyout "$tmp_key" -out "$tmp_crt" >/dev/null 2>&1); then
        rm -f "$tmp_key" "$tmp_crt"
        error "Could not generate the trap certificate in $LOXPROX_TLS_DIR."
        return 1
    fi
    chmod 0640 "$tmp_key" "$tmp_crt"
    mv -f "$tmp_key" "$key"
    mv -f "$tmp_crt" "$crt"
    info "Trap certificate (self-signed, CN=invalid) written: $crt"
}

# The trap default servers appended by _loxprox_site_enable_tls (between the
# TRAP markers, stripped again by _loxprox_site_disable_tls). Every request
# whose SNI/Host is not one of the gateway's names — IP scans, Shodan/Censys
# sweeps — goes to the trap log (loxone_scrubbed, so CrowdSec's nginx parser
# reads it) and gets 444: connection closed, not one byte of fingerprint.
# 2026-10-21: TRAP_EXEMPT_IPS sources are not logged; they get 444 as well,
# except a cleartext request to :1080 (497), which gets exactly the real
# server's @loxprox_https_redirect: 301 to https://$host:1080 — the Host they
# sent, as before the trap existed. Never the gateway's name: that would
# disclose it to a third party that only ever asked for the bare IP. A
# redirect back to the bare IP lands in the trap again (444, not logged).
_loxprox_trap_servers_block() {
    # 2026-12 (v9): the :1080 trap is the default_server, so its groups are
    # the ones every :1080 handshake negotiates — same line as the TLS block.
    local groups_line=""
    groups_line=$(_loxprox_tls_groups_line)
    [[ -n "$groups_line" ]] && groups_line=$'\n    '"$groups_line"
    cat <<EOF
${_LOXPROX_TRAP_BEGIN_MARKER}
# 2026-10 Host/SNI gate — generated by deploy.sh together with the TLS block.
server {
    listen 1080 ssl default_server;
    server_name _;
    ssl_certificate     ${LOXPROX_TLS_DIR}/trap-fullchain.pem;
    ssl_certificate_key ${LOXPROX_TLS_DIR}/trap-privkey.pem;
    ssl_protocols       TLSv1.3 TLSv1.2;
    ssl_ciphers         ${_LOXPROX_TLS_CIPHERS};${groups_line}
    ssl_session_tickets off;
    access_log /var/log/nginx/loxprox-trap.log loxone_scrubbed if=\$loxprox_trap_server_logged;
    access_log /var/log/nginx/loxprox-trap-hosts.log loxprox_trap_hosts if=\$loxprox_trap_server_logged;
    # Cleartext to the TLS port with a foreign Host (497) and TRACE/CONNECT
    # (405, rejected by nginx before any rewrite) end in the trap as well.
    error_page 405 = @loxprox_trap;
    error_page 497 = @loxprox_trap_497;
    return 444;

    location @loxprox_trap {
        return 444;
    }
    location @loxprox_trap_497 {
        if (\$loxprox_trap_exempt) { return 301 https://\$host:1080\$request_uri; }
        return 444;
    }
}
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    access_log /var/log/nginx/loxprox-trap.log loxone_scrubbed if=\$loxprox_trap_server_logged;
    access_log /var/log/nginx/loxprox-trap-hosts.log loxprox_trap_hosts if=\$loxprox_trap_server_logged;
    error_page 405 = @loxprox_trap;
    return 444;

    location @loxprox_trap {
        return 444;
    }
}
${_LOXPROX_TRAP_END_MARKER}
EOF
}

_loxprox_site_disable_tls() {
    if ! _loxprox_site_in_tls_mode; then
        info "Site $NGINX_SITE is not in TLS mode — nothing to revert."
        return 0
    fi
    backup_file "$NGINX_SITE"
    local tmp
    tmp=$(mktemp -t loxprox-site.XXXXXX) || return 1
    # Strip everything between (and including) the markers, then revert the
    # listen directive. awk for the same portability reason as enable.
    # 2026-10: also the trap servers and the gated server_name — plain-HTTP
    # mode serves every Host again (server_name _), as before.
    awk -v tls_begin="$_LOXPROX_TLS_BEGIN_MARKER" \
        -v tls_end="$_LOXPROX_TLS_END_MARKER" \
        -v trap_begin="$_LOXPROX_TRAP_BEGIN_MARKER" \
        -v trap_end="$_LOXPROX_TRAP_END_MARKER" \
        -v names_marker="$_LOXPROX_TLS_NAMES_MARKER" '
        index($0, trap_begin) > 0 { in_trap = 1; next }
        index($0, trap_end)   > 0 { in_trap = 0; next }
        in_trap { next }
        index($0, tls_begin) > 0 { in_block = 1; next }
        index($0, tls_end)   > 0 { in_block = 0; next }
        in_block { next }
        index($0, names_marker) > 0 && $0 ~ /^[[:space:]]*server_name[[:space:]]/ {
            indent = $0
            sub(/server_name.*/, "", indent)
            printf "%sserver_name _;\n", indent
            next
        }
        match($0, /^[[:space:]]*listen[[:space:]]+1080[[:space:]]+ssl[[:space:]]*;[[:space:]]*$/) {
            indent = $0
            sub(/listen.*/, "", indent)
            printf "%slisten 1080;\n", indent
            next
        }
        { print }
    ' "$NGINX_SITE" > "$tmp"
    if [[ ! -s "$tmp" ]]; then
        error "awk produced empty output; refusing to clobber $NGINX_SITE."
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$NGINX_SITE"
    chmod 0644 "$NGINX_SITE"
    info "Site reverted → listen 1080 (plain), server_name _, TLS block and trap servers stripped."
}

_loxprox_tls_validate_config() {
    if [[ -z "$TLS_DOMAIN" ]]; then
        error "ENABLE_TLS=true but TLS_DOMAIN is empty."
        error "Set TLS_DOMAIN in $LOXPROX_DEPLOY_CONF to a fully-qualified public hostname."
        return 1
    fi
    # acme.sh refuses raw IPs; sanity-check that TLS_DOMAIN has at least one dot.
    if [[ "$TLS_DOMAIN" != *.* ]]; then
        error "TLS_DOMAIN=$TLS_DOMAIN does not look like an FQDN (no dots)."
        return 1
    fi
    return 0
}

setup_tls() {
    case "${ENABLE_TLS,,}" in
        true|yes|1)
            banner "TLS — enable (acme.sh + HTTP-01)"
            _loxprox_tls_validate_config || return 1
            _loxprox_install_acme_sh || return 1
            _loxprox_warn_stray_acme_home
            _loxprox_write_acme_listener
            # Reload nginx so the :80 challenge listener is live before the
            # ACME server probes it. systemctl reload is graceful and keeps
            # the :1080 backend traffic flowing.
            if ! nginx -t >> "$LOG_FILE" 2>&1; then
                error "nginx -t failed after writing $NGINX_ACME_CONF; rolling back."
                rm -f "$NGINX_ACME_CONF"
                return 1
            fi
            # M19: every systemctl call in this module is guarded — an
            # unguarded one aborted the whole deploy under set -e.
            systemctl reload nginx || { error "nginx reload failed before ACME issuance."; return 1; }
            _loxprox_acme_issue || return 1
            _loxprox_acme_install_cert || { error "acme.sh --install-cert failed; cert files not in place."; return 1; }
            _loxprox_ensure_acme_cron
            _loxprox_site_enable_tls || return 1
            if ! nginx -t >> "$LOG_FILE" 2>&1; then
                error "nginx -t failed after TLS site mutation; reverting."
                _loxprox_site_disable_tls
                nginx -t >> "$LOG_FILE" 2>&1 && systemctl reload nginx
                return 1
            fi
            systemctl reload nginx || { error "nginx reload failed after the TLS site mutation."; return 1; }
            ok "HTTPS active on :1080 for $TLS_DOMAIN. Renewal cron handled by acme.sh."
            ok "  Host/SNI gate: only '$(_loxprox_tls_server_names)' is served; anything else → trap log + 444."
            ok "  Test from outside the LAN: curl -vI https://$TLS_DOMAIN:1080/"
            ;;
        false|no|0|"")
            # Only act if there's anything to undo — keeps re-runs of a
            # never-TLS-enabled host quiet.
            if _loxprox_site_in_tls_mode || [[ -f "$NGINX_ACME_CONF" ]]; then
                banner "TLS — disable (revert site, remove ACME listener)"
                _loxprox_site_disable_tls
                rm -f "$NGINX_ACME_CONF"
                if [[ -x "$ACME_HOME/acme.sh" && -n "${TLS_DOMAIN:-}" ]]; then
                    "$ACME_HOME/acme.sh" --remove --home "$ACME_HOME" -d "$TLS_DOMAIN" >> "$LOG_FILE" 2>&1 || true
                fi
                if nginx -t >> "$LOG_FILE" 2>&1; then
                    systemctl reload nginx || { error "nginx reload failed after TLS disable."; return 1; }
                    ok "TLS disabled. Cert files kept at $LOXPROX_TLS_DIR (use --remove-tls to nuke)."
                else
                    error "nginx -t failed after disable — inspect $NGINX_SITE manually."
                    return 1
                fi
            fi
            ;;
        *)
            error "Invalid ENABLE_TLS value: '$ENABLE_TLS' (expected true/false)."
            return 1
            ;;
    esac
}

# Manual force-renew entrypoint (--renew-tls).
_loxprox_tls_renew() {
    banner "TLS — manual renewal"
    [[ -x "$ACME_HOME/acme.sh" ]] || { error "acme.sh not installed; run deploy.sh with ENABLE_TLS=true first."; return 1; }
    [[ -n "$TLS_DOMAIN" ]] || { error "TLS_DOMAIN empty in $LOXPROX_DEPLOY_CONF"; return 1; }
    "$ACME_HOME/acme.sh" --renew --home "$ACME_HOME" -d "$TLS_DOMAIN" --force >> "$LOG_FILE" 2>&1 || {
        error "acme.sh --renew failed for $TLS_DOMAIN. See $LOG_FILE."
        return 1
    }
    ok "Cert renewed for $TLS_DOMAIN. acme.sh's --reloadcmd already reloaded nginx."
}

# Full TLS nuke (--remove-tls): revert site, remove conf.d, cert files,
# acme.sh state, cron. Intentionally invasive — only run when you mean it.
_loxprox_tls_remove() {
    banner "TLS — full removal"
    _loxprox_site_disable_tls
    rm -f "$NGINX_ACME_CONF"
    nginx -t >> "$LOG_FILE" 2>&1 && systemctl reload nginx || warn "nginx -t failed during removal; inspect site config."
    if [[ -x "$ACME_HOME/acme.sh" ]]; then
        [[ -n "${TLS_DOMAIN:-}" ]] && "$ACME_HOME/acme.sh" --remove --home "$ACME_HOME" -d "$TLS_DOMAIN" >> "$LOG_FILE" 2>&1 || true
        "$ACME_HOME/acme.sh" --uninstall --home "$ACME_HOME" >> "$LOG_FILE" 2>&1 || true
        rm -rf "$ACME_HOME"
    fi
    rm -rf "$LOXPROX_TLS_DIR"
    ok "TLS fully removed: site reverted, acme.sh uninstalled, $LOXPROX_TLS_DIR deleted."
    ok "Operator: also remove the WAN:80 → gateway:80 router forward (no longer needed)."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Tunnel (v2.0) — optional zero-open-ports remote access via frp
# ═══════════════════════════════════════════════════════════════════════════════
#
# Architecture (ADR-0002): frpc on this gateway dials OUT to frps on an
# operator-owned relay VPS (tunnel-relay/install-relay.sh sets that side up).
# The relay's nginx terminates TLS on :443 and forwards into the tunnel; the
# tunnel delivers to this gateway's nginx on 127.0.0.1:1080. No inbound router
# port is needed — this is the CGNAT/DS-Lite escape hatch Loxone never shipped
# for Gen 1.
#
#   App → relay:443 (TLS, WS headers, XFF) → frps → tunnel → frpc → nginx:1080 → Loxone:80
#
# Toggle-friendly like setup_tls: flip ENABLE_TUNNEL in deploy.conf, re-run.
#   ENABLE_TUNNEL=true  → install pinned frpc, write /etc/frp/frpc.toml,
#                         hardened systemd unit (dedicated user, strict
#                         sandbox), nginx real-IP restoration, tunnel watchdog.
#   ENABLE_TUNNEL=false → stop + disable the units, remove the real-IP conf.
#                         Binary/config are KEPT for cheap re-enable.
#                         `--remove-tunnel` does the full nuke.
#
# Real client IPs: tunneled requests reach nginx from loopback (frpc). The
# relay's nginx appends the true client IP to X-Forwarded-For; the real-IP
# conf below trusts XFF from 127.0.0.1 ONLY (real_ip_recursive off → the last,
# relay-appended hop wins; a client-supplied XFF cannot spoof it). Rate
# limits, access logs, CrowdSec detection and the AppSec header all see the
# true client IP again.
#
# Enforcement note (threat model, see SECURITY.md): a ban on THIS gateway's
# nftables cannot drop tunneled attackers — their packets arrive via the
# loopback tunnel, not the WAN interface. Perimeter enforcement lives on the
# relay (its own CrowdSec + firewall bouncer, installed by install-relay.sh).
# The gateway's AppSec WAF still inspects and blocks every tunneled request.
# ═══════════════════════════════════════════════════════════════════════════════

_loxprox_tunnel_validate_config() {
    local fail=0
    if [[ -z "$TUNNEL_SERVER_ADDR" ]]; then
        error "ENABLE_TUNNEL=true but TUNNEL_SERVER_ADDR is empty."
        error "Set it to your relay VPS public IP or DNS name in $LOXPROX_DEPLOY_CONF."
        fail=1
    fi
    if [[ -z "$TUNNEL_TOKEN" ]]; then
        error "ENABLE_TUNNEL=true but TUNNEL_TOKEN is empty."
        error "Generate a shared secret and put the SAME value on gateway and relay:"
        error "    openssl rand -hex 32"
        fail=1
    fi
    if [[ ! "$TUNNEL_SERVER_PORT" =~ ^[0-9]+$ ]] || (( TUNNEL_SERVER_PORT < 1 || TUNNEL_SERVER_PORT > 65535 )); then
        error "TUNNEL_SERVER_PORT='$TUNNEL_SERVER_PORT' is not a valid port."
        fail=1
    fi
    if [[ ! "$TUNNEL_REMOTE_PORT" =~ ^[0-9]+$ ]] || (( TUNNEL_REMOTE_PORT < 1 || TUNNEL_REMOTE_PORT > 65535 )); then
        error "TUNNEL_REMOTE_PORT='$TUNNEL_REMOTE_PORT' is not a valid port."
        fail=1
    fi
    case "$TUNNEL_PROTOCOL" in
        quic|tcp) ;;
        *)
            error "TUNNEL_PROTOCOL='$TUNNEL_PROTOCOL' — expected 'quic' or 'tcp'."
            fail=1
            ;;
    esac
    if [[ ! "$TUNNEL_PROXY_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
        error "TUNNEL_PROXY_NAME='$TUNNEL_PROXY_NAME' — letters, digits, '.', '_', '-' only."
        fail=1
    fi
    # v2.0 limitation: gateway-side TLS termination and the tunnel are
    # mutually exclusive. The relay terminates TLS for the tunnel path; a
    # `listen 1080 ssl` gateway would answer the tunnel's plain-HTTP frames
    # with a TLS alert and break everything. Split-horizon TLS on both paths
    # needs DNS-01 wildcard issuance — tracked for a later release.
    if [[ "${ENABLE_TLS,,}" == "true" ]]; then
        error "ENABLE_TLS=true and ENABLE_TUNNEL=true cannot be combined (v2.0)."
        error "The relay terminates TLS for the tunnel path. Set ENABLE_TLS=false,"
        error "or keep the direct port-forward path and disable the tunnel."
        error "Background + roadmap: docs/TUNNEL-SETUP.md."
        fail=1
    fi
    return "$fail"
}

_loxprox_frp_arch() {
    # frp release naming: linux_amd64 / linux_arm64. Matches the project's
    # supported hardware floor (Debian 12 / 13 amd64 VMs, Pi 3+ on 64-bit OS).
    local deb_arch
    deb_arch=$(dpkg --print-architecture 2>/dev/null || uname -m)
    case "$deb_arch" in
        amd64|x86_64)  echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *)
            error "Unsupported architecture for frp: '$deb_arch' (need amd64 or arm64)."
            return 1
            ;;
    esac
}

_loxprox_install_frp() {
    # Idempotent: skip when the pinned version is already installed.
    if [[ -x "$FRPC_BIN" ]]; then
        local have_ver
        have_ver=$("$FRPC_BIN" --version 2>/dev/null || echo "unknown")
        if [[ "$have_ver" == "$FRP_VER" ]]; then
            info "frpc $FRP_VER already installed at $FRPC_BIN"
            return 0
        fi
        info "frpc version drift: installed=$have_ver pinned=$FRP_VER — reinstalling."
    fi

    local arch expected_sha
    arch=$(_loxprox_frp_arch) || return 1
    case "$arch" in
        amd64) expected_sha="$FRP_SHA256_AMD64" ;;
        arm64) expected_sha="$FRP_SHA256_ARM64" ;;
    esac

    info "Installing frp ${FRP_VER} (${arch}, SHA256-pinned tarball, no curl|bash)..."
    local tmp tarball
    tmp=$(mktemp -d -t loxprox-frp.XXXXXX) || return 1
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'; trap - RETURN" RETURN

    tarball="$tmp/frp_${FRP_VER}_linux_${arch}.tar.gz"
    if ! curl -fsSL -o "$tarball" \
        "https://github.com/fatedier/frp/releases/download/v${FRP_VER}/frp_${FRP_VER}_linux_${arch}.tar.gz"; then
        error "Failed to download frp ${FRP_VER} (${arch})."
        return 1
    fi

    local computed
    computed=$(sha256sum "$tarball" | awk '{print $1}')
    if [[ "$computed" != "$expected_sha" ]]; then
        error "frp tarball SHA256 mismatch — refusing to install."
        error "  expected: $expected_sha"
        error "  got:      $computed"
        error "If frp has released a new version, update FRP_VER + FRP_SHA256_* in deploy.sh."
        return 1
    fi
    info "Tarball SHA256 verified."

    tar -xzf "$tarball" -C "$tmp"
    local extract_dir="$tmp/frp_${FRP_VER}_linux_${arch}"
    [[ -f "$extract_dir/frpc" ]] || { error "frpc binary not found in tarball."; return 1; }
    install -m 0755 -o root -g root "$extract_dir/frpc" "$FRPC_BIN"
    ok "frpc ${FRP_VER} installed at $FRPC_BIN"
}

_loxprox_ensure_frpc_user() {
    # Dedicated unprivileged system account. frpc only dials out — it binds
    # nothing locally and needs no capabilities whatsoever.
    if ! getent passwd frpc >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /nonexistent \
                --shell /usr/sbin/nologin frpc
        info "Created system user 'frpc'."
    fi
}

_loxprox_write_frpc_config() {
    # On the production VM this runs as root; in the test suite we may not
    # be root, so soften ownership failures there (and only there — as root,
    # a failed chown on the token-bearing file is a hard error below).
    mkdir -p "$FRP_DIR"
    chmod 0750 "$FRP_DIR" 2>/dev/null || true
    chown root:frpc "$FRP_DIR" 2>/dev/null || true
    backup_file "$FRPC_CONF"
    cat > "$FRPC_CONF" <<EOF
# LoxProx — frp client (v2.0 tunnel)
# Generated by deploy.sh on $(date -Iseconds)
# DO NOT EDIT MANUALLY — edit $LOXPROX_DEPLOY_CONF and re-run deploy.sh.
#
# TUNNEL_PROTOCOL=quic rides UDP; the relay's frps listens on the SAME port
# number for both TCP (bindPort) and QUIC (quicBindPort), so switching
# protocol never means changing TUNNEL_SERVER_PORT.
serverAddr = "${TUNNEL_SERVER_ADDR}"
serverPort = ${TUNNEL_SERVER_PORT}

auth.method = "token"
auth.token = "${TUNNEL_TOKEN}"

transport.protocol = "${TUNNEL_PROTOCOL}"
transport.tls.enable = true

log.to = "console"
log.level = "info"

[[proxies]]
name = "${TUNNEL_PROXY_NAME}"
type = "tcp"
localIP = "127.0.0.1"
localPort = 1080
remotePort = ${TUNNEL_REMOTE_PORT}
EOF
    # The token lives in this file. Lock the mode down FIRST — before the chown
    # and independent of the caller's umask — so it is never world-readable even
    # briefly, and even if the chown below fails (root writes, group frpc reads,
    # world nothing).
    chmod 0640 "$FRPC_CONF"
    if ! chown root:frpc "$FRPC_CONF" 2>/dev/null; then
        if [[ $EUID -eq 0 ]]; then
            error "Could not chown $FRPC_CONF to root:frpc — token file ownership is a hard requirement."
            return 1
        fi
    fi
    info "frpc config written to $FRPC_CONF (0640 root:frpc)."
}

_loxprox_write_frpc_unit() {
    cat > "$FRPC_UNIT" <<'EOF'
# LoxProx — frp client unit (v2.0 tunnel)
# Generated by deploy.sh — DO NOT EDIT MANUALLY (re-run deploy.sh).
# Hardening per ADR-0002: outbound-only client, unprivileged user, strict
# sandbox, memory cap. StartLimitIntervalSec=0 — the tunnel must keep trying
# forever; the tunnel watchdog escalates to Discord if it stays down.
[Unit]
Description=LoxProx frp client (tunnel to relay)
Documentation=https://github.com/sgtsilver/loxprox
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=frpc
Group=frpc
ExecStart=/usr/local/bin/frpc -c /etc/frp/frpc.toml
Restart=always
RestartSec=10

# Sandbox — frpc needs the network and nothing else.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
UMask=0077
MemoryMax=256M
TasksMax=64

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$FRPC_UNIT"
}

_loxprox_write_tunnel_realip_conf() {
    mkdir -p "$(dirname "$NGINX_TUNNEL_CONF")"
    cat > "$NGINX_TUNNEL_CONF" <<'EOF'
# LoxProx — tunnel real-IP restoration (v2.0)
# Generated by deploy.sh — removed automatically when ENABLE_TUNNEL=false.
#
# Tunneled requests reach nginx from frpc on loopback; the relay's nginx
# appends the real client IP to X-Forwarded-For. Trust XFF from loopback
# ONLY. real_ip_recursive off → nginx takes the LAST (relay-appended)
# address, so a client-supplied X-Forwarded-For cannot spoof its source.
set_real_ip_from 127.0.0.1;
real_ip_header X-Forwarded-For;
real_ip_recursive off;
EOF
    chmod 0644 "$NGINX_TUNNEL_CONF"
}

_loxprox_install_tunnel_watchdog() {
    local install_dir="$LOXPROX_INSTALL_DIR"
    local src_dir="${SCRIPT_DIR:-.}"
    mkdir -p "$install_dir"

    local script_src="$src_dir/security-monitoring/tunnel-watchdog.sh"
    local service_src="$src_dir/security-monitoring/tunnel-watchdog.service"
    local timer_src="$src_dir/security-monitoring/tunnel-watchdog.timer"

    if [[ ! -f "$script_src" ]]; then
        warn "tunnel-watchdog.sh not found at $script_src — tunnel self-heal NOT installed."
        return 0
    fi
    _loxprox_install_script "$script_src" "$install_dir/tunnel-watchdog.sh"
    if [[ -f "$service_src" && -f "$timer_src" ]]; then
        _loxprox_install_unit_file "$service_src" tunnel-watchdog.service
        _loxprox_install_unit_file "$timer_src"   tunnel-watchdog.timer
        systemctl daemon-reload
        systemctl enable --now tunnel-watchdog.timer
        ok "Tunnel watchdog armed (60s cycle: check → heal → alert)."
    else
        warn "tunnel-watchdog systemd units not found — timer not installed."
    fi
}

setup_tunnel() {
    case "${ENABLE_TUNNEL,,}" in
        true|yes|1)
            banner "Tunnel — enable (frp client + real-IP + watchdog)"
            _loxprox_tunnel_validate_config || return 1
            _loxprox_install_frp || return 1
            _loxprox_ensure_frpc_user
            _loxprox_write_frpc_config
            _loxprox_write_frpc_unit
            _loxprox_write_tunnel_realip_conf
            if ! nginx -t >> "$LOG_FILE" 2>&1; then
                error "nginx -t failed after writing $NGINX_TUNNEL_CONF; rolling back."
                rm -f "$NGINX_TUNNEL_CONF"
                return 1
            fi
            # M19: guarded so a unit failure degrades this step instead of
            # aborting the run before SSH hardening and monitoring.
            systemctl reload nginx || { error "nginx reload failed after writing $NGINX_TUNNEL_CONF."; return 1; }
            systemctl daemon-reload
            systemctl enable frpc || warn "systemctl enable frpc failed — the tunnel will not come back after a reboot."
            if ! systemctl restart frpc; then
                error "frpc failed to start. Diagnose with: journalctl -u frpc -n 50"
                return 1
            fi
            _loxprox_install_tunnel_watchdog
            ok "Tunnel active → ${TUNNEL_SERVER_ADDR}:${TUNNEL_SERVER_PORT} (${TUNNEL_PROTOCOL})."
            if [[ -n "$TUNNEL_PUBLIC_HOST" ]]; then
                ok "  Test from outside the LAN: curl -vI https://${TUNNEL_PUBLIC_HOST}/"
            else
                warn "TUNNEL_PUBLIC_HOST is empty — the watchdog can only check the frpc"
                warn "service, not the full public path. Set it to the relay's domain."
            fi
            ;;
        false|no|0|"")
            # Only act if there's anything to undo — keeps re-runs of a
            # never-tunneled host quiet.
            if [[ -f "$FRPC_UNIT" || -f "$NGINX_TUNNEL_CONF" ]]; then
                banner "Tunnel — disable (stop units, remove real-IP conf)"
                systemctl disable --now tunnel-watchdog.timer 2>/dev/null || true
                systemctl disable --now frpc 2>/dev/null || true
                rm -f "$NGINX_TUNNEL_CONF"
                if nginx -t >> "$LOG_FILE" 2>&1; then
                    systemctl reload nginx || { error "nginx reload failed after tunnel disable."; return 1; }
                else
                    error "nginx -t failed after tunnel disable — inspect the nginx config manually."
                    return 1
                fi
                ok "Tunnel disabled. Binary/config kept at $FRPC_BIN / $FRPC_CONF (use --remove-tunnel to nuke)."
            fi
            ;;
        *)
            error "Invalid ENABLE_TUNNEL value: '$ENABLE_TUNNEL' (expected true/false)."
            return 1
            ;;
    esac
}

# Full tunnel nuke (--remove-tunnel): units, binary, config, watchdog, user.
# Intentionally invasive — only run when you mean it.
_loxprox_tunnel_remove() {
    banner "Tunnel — full removal"
    systemctl disable --now tunnel-watchdog.timer 2>/dev/null || true
    systemctl disable --now frpc 2>/dev/null || true
    rm -f /etc/systemd/system/tunnel-watchdog.service /etc/systemd/system/tunnel-watchdog.timer
    rm -f "$FRPC_UNIT"
    systemctl daemon-reload 2>/dev/null || true
    rm -f "$NGINX_TUNNEL_CONF" /opt/loxprox/tunnel-watchdog.sh
    rm -rf "$FRP_DIR"
    rm -f "$FRPC_BIN"
    if getent passwd frpc >/dev/null 2>&1; then
        userdel frpc 2>/dev/null || warn "Could not remove user 'frpc' — remove manually."
    fi
    if command -v nginx >/dev/null 2>&1 && nginx -t >> "$LOG_FILE" 2>&1; then
        systemctl reload nginx 2>/dev/null || true
    fi
    ok "Tunnel fully removed: frpc, config, units, watchdog and user deleted."
    ok "Operator: decommission or repurpose the relay VPS separately."
}

# ═══════════════════════════════════════════════════════════════════════════════
# LoxProx Panel (v2.1) — LAN-only web GUI
# ═══════════════════════════════════════════════════════════════════════════════
#
# gui/loxprox-gui.py is a Python 3 stdlib server (no pip, no venv) installed
# to $GUI_APP and run by $GUI_UNIT. It serves the family QR invitation, the
# dashboard (status, 24h charts, config editor, logs) and, from the
# gui/static/ directory installed next to it, the dashboard's assets — plain
# HTML/CSS/JS plus vendored fonts, so the panel works fully offline.
#
# Toggle-friendly like setup_tls / setup_tunnel:
#   ENABLE_GUI=true  → install qrencode + the panel script, (re)write the unit,
#                      enable and restart it so a new script version takes over.
#   ENABLE_GUI=false → disable + remove the unit and the installed script.
#
# Exposure is bounded by setup_firewall's LAN-only rule, not by the panel
# itself. Nothing here opens a router port.
# ═══════════════════════════════════════════════════════════════════════════════

_loxprox_write_gui_unit() {
    _loxprox_unlink_unit_symlink "$GUI_UNIT"
    cat > "$GUI_UNIT" <<EOF
# LoxProx — Panel unit (v2.3)
# Generated by deploy.sh — DO NOT EDIT MANUALLY (re-run deploy.sh).
#
# Runs as root deliberately: the panel drives cscli (CrowdSec's local API
# socket is root-only), systemctl (service restarts), reads deploy.conf
# (0640 root) and starts deploy.sh for its apply job (as its own transient
# unit — see gui/loxprox-gui.py JobRunner).
# ProtectSystem / ProtectHome are deliberately NOT set for the same reason —
# the apply job runs deploy.sh, which writes across /etc, /opt and /usr; any
# filesystem sandbox here would break it. The panel's attack surface is
# constrained at the network layer instead (nftables: LAN sources only) and
# by the Host-header allowlist inside the panel itself.
#
# 2026-10: no After=nginx.service. The panel does not need nginx, and the
# ordering made systemd stop the panel BEFORE nginx — so every nginx stop
# (reboot, upgrade) waited for the panel. TimeoutStopSec bounds a stop that
# hangs (the panel itself exits within a second of SIGTERM).
[Unit]
Description=LoxProx Panel (LAN-only GUI)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 ${GUI_APP}
Restart=always
RestartSec=5
TimeoutStopSec=10
PrivateTmp=true
StandardOutput=append:/var/log/loxprox-gui.log
StandardError=append:/var/log/loxprox-gui.log
SyslogIdentifier=loxprox-gui

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$GUI_UNIT"
}

setup_gui() {
    case "${ENABLE_GUI,,}" in
        true|yes|1)
            banner "LoxProx Panel — enable (LAN-only GUI on :${GUI_PORT})"

            _loxprox_pkg_installed qrencode || _loxprox_apt install -y qrencode

            local src="${SCRIPT_DIR:-.}/gui/loxprox-gui.py"
            if [[ ! -f "$src" ]]; then
                error "Panel source not found at $src — cannot install the GUI."
                error "Run deploy.sh from a complete source tree (git clone), not a copied single file."
                return 1
            fi
            local static_src="${SCRIPT_DIR:-.}/gui/static"
            if [[ ! -d "$static_src" ]]; then
                error "Panel assets not found at $static_src — cannot install the GUI."
                error "Run deploy.sh from a complete source tree (git clone), not a copied single file."
                return 1
            fi
            mkdir -p "$(dirname "$GUI_APP")"
            # Ownership is the production intent; unprivileged test runs fall
            # back to the mode-only form (same softening as the frpc config).
            install -m 0755 -o root -g root "$src" "$GUI_APP" 2>/dev/null \
                || install -m 0755 "$src" "$GUI_APP"
            info "Installed: $GUI_APP"

            # Dashboard assets live next to the script (v2.2). Replace, never
            # merge — stale files from an older version must not survive
            # (e.g. the v2.2 static/vendor/ three.js/anime.js bundles, which
            # the calm-console panel no longer ships).
            local static_dst
            static_dst="$(dirname "$GUI_APP")/static"
            rm -rf "$static_dst"
            cp -R "$static_src" "$static_dst"
            chmod -R a+rX "$static_dst"
            info "Installed: $static_dst (panel assets + fonts — offline)"

            _loxprox_write_gui_unit
            systemctl daemon-reload
            systemctl enable loxprox-gui.service
            # restart, not start: a re-deploy ships a new panel version and the
            # running process must be replaced for it to take effect.
            systemctl restart loxprox-gui.service
            ok "LoxProx Panel active → http://${GATEWAY_IP}:${GUI_PORT}/"
            ok "  Family invitation (printable QR): http://${GATEWAY_IP}:${GUI_PORT}/invite"
            local -a gui_names=()
            local gui_name
            read -r -a gui_names <<<"$GUI_HOSTS"
            for gui_name in "${gui_names[@]}"; do
                [[ "$gui_name" == *:* ]] && gui_name="[$gui_name]"
                ok "  Also by name (GUI_HOSTS): http://${gui_name}:${GUI_PORT}/"
            done
            if [[ -z "$GUI_PASSWORD" ]]; then
                info "GUI_PASSWORD is empty — the panel accepts mutations from any LAN client."
                info "  Set GUI_PASSWORD in $LOXPROX_DEPLOY_CONF if untrusted devices share the LAN."
            fi
            ;;
        false|no|0|"")
            # Only act if there's anything to undo — keeps re-runs of a
            # never-GUI-enabled host quiet.
            if [[ -f "$GUI_UNIT" ]]; then
                banner "LoxProx Panel — disable (stop unit, remove panel)"
                systemctl disable --now loxprox-gui.service 2>/dev/null || true
                rm -f "$GUI_UNIT"
                systemctl daemon-reload 2>/dev/null || true
                rm -f "$GUI_APP"
                rm -rf "$(dirname "$GUI_APP")/static"
                ok "LoxProx Panel removed (unit + $GUI_APP + assets deleted, firewall rule dropped)."
            fi
            ;;
        *)
            error "Invalid ENABLE_GUI value: '$ENABLE_GUI' (expected true/false)."
            return 1
            ;;
    esac
}

# ═══════════════════════════════════════════════════════════════════════════════
# AppArmor
# ═══════════════════════════════════════════════════════════════════════════════

# 2026-12: Debian 12 and 13 ship the apparmor package preinstalled but not
# apparmor-utils. The old "install both only if apparmor is missing" never
# installed the utils, aa-complain was "command not found", the failure was
# ignored and the deploy still printed OK with no profile loaded. The tools
# are now installed whenever one is missing, and the loaded mode is read
# back from the kernel instead of being assumed.
_loxprox_apparmor_tools() {
    local -a aa_pkgs=()
    _loxprox_pkg_installed apparmor || aa_pkgs+=(apparmor)
    if ! command -v aa-complain >/dev/null 2>&1 || ! command -v aa-enforce >/dev/null 2>&1; then
        aa_pkgs+=(apparmor-utils)
    fi
    (( ${#aa_pkgs[@]} )) || return 0
    info "AppArmor: installing ${aa_pkgs[*]}."
    _loxprox_apt install -y "${aa_pkgs[@]}"
}

# Mode the kernel has loaded for profile $1 ("complain", "enforce", …),
# empty when it is not loaded or the profile list is unreadable.
_loxprox_apparmor_loaded_mode() {
    [[ -r "$APPARMOR_PROFILES_FILE" ]] || return 0
    awk -v want="$1" '
        {
            m = $NF
            name = substr($0, 1, length($0) - length(m) - 1)
            if (name == want) { gsub(/[()]/, "", m); print m; exit }
        }' "$APPARMOR_PROFILES_FILE"
}

setup_apparmor() {
    banner "AppArmor"

    _loxprox_apparmor_tools || warn "AppArmor: could not install apparmor / apparmor-utils — see the apt output above."

    systemctl enable apparmor
    systemctl start apparmor

    # 2026-08-30: ship our own nginx profile — Debian provides none, so the
    # pre-existing "enforce if present" branch never fired and the documented
    # AppArmor layer silently did not exist.
    #
    # SAFETY GATE: the profile is (re)loaded in COMPLAIN mode on every deploy
    # unless the operator explicitly sets APPARMOR_NGINX_MODE="enforce" in
    # deploy.conf. Enforcement waits for a multi-week complain soak covering
    # at least one ~60-day acme.sh renewal cycle — see docs/adr/0006. The old
    # behavior (unconditional aa-enforce of any existing profile) could have
    # flipped a soaking profile to enforce on the next deploy; it is gone.
    local profile_src="${SCRIPT_DIR:-.}/apparmor/usr.sbin.nginx"
    local profile_dst="$APPARMOR_NGINX_PROFILE"
    local aa_mode="${APPARMOR_NGINX_MODE:-complain}"

    if [[ -f "$profile_src" ]]; then
        install -m 0644 -o root -g root "$profile_src" "$profile_dst"
        local tool rc=0 loaded
        if [[ "$aa_mode" == "enforce" ]]; then
            aa-enforce "$profile_dst" || rc=$?
            tool=aa-enforce
        else
            aa-complain "$profile_dst" || rc=$?
            aa_mode=complain
            tool=aa-complain
        fi
        if (( rc != 0 )); then
            warn "AppArmor: $tool failed (rc=$rc) — the nginx profile is NOT loaded in $aa_mode mode."
            if [[ "$aa_mode" == "complain" ]]; then
                # The repo profile carries no mode flag (aa-complain writes
                # it). Left in /etc/apparmor.d, the next boot would load it
                # in ENFORCE mode before any soak — remove it instead.
                rm -f "$profile_dst"
                warn "AppArmor: removed $profile_dst so a reboot cannot load it in enforce mode. Install apparmor-utils and re-run deploy.sh."
            fi
            return 0
        fi
        loaded=$(_loxprox_apparmor_loaded_mode /usr/sbin/nginx)
        if [[ "$loaded" == "$aa_mode" && "$aa_mode" == "enforce" ]]; then
            ok "AppArmor: nginx profile ENFORCED (APPARMOR_NGINX_MODE=enforce)."
        elif [[ "$loaded" == "$aa_mode" ]]; then
            ok "AppArmor: nginx profile loaded in COMPLAIN mode (soak phase — set APPARMOR_NGINX_MODE=\"enforce\" in deploy.conf after the soak; see docs/adr/0006)."
        elif [[ -z "$loaded" ]]; then
            warn "AppArmor: $tool returned 0, but the kernel lists no /usr/sbin/nginx profile ($APPARMOR_PROFILES_FILE) — the nginx profile is NOT active."
        else
            warn "AppArmor: nginx profile is loaded in '$loaded' mode, expected '$aa_mode'."
        fi
    elif [[ -f "$profile_dst" ]]; then
        warn "AppArmor: $profile_dst exists but the source tree carries no profile — leaving its mode untouched."
    else
        warn "AppArmor: no nginx profile available — the AppArmor layer is inactive (Debian ships none)."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
# CrowdSec — install
# ═══════════════════════════════════════════════════════════════════════════════

# 2026-12 (ADR 0007): packagecloud's distro-agnostic suite. CrowdSec builds
# one set of packages for every Debian release and publishes it under
# "any any"; packagecloud has no trixie suite (404), and its bookworm suite
# carries the same packages. One line for Debian 12 and 13 alike.
_loxprox_crowdsec_repo_line() {
    printf 'deb [signed-by=%s] https://packagecloud.io/crowdsec/crowdsec/any any main' "$CROWDSEC_APT_KEYRING"
}

# An install from an earlier release carries the "debian bookworm" line this
# script wrote then. Same repository, same key, same packages — moved to
# "any" so the host keeps its CrowdSec source through a Debian 13 upgrade.
# Any other content is the operator's and is left alone.
_loxprox_crowdsec_repo_migrate() {
    local want old current
    want=$(_loxprox_crowdsec_repo_line)
    old="deb [signed-by=${CROWDSEC_APT_KEYRING}] https://packagecloud.io/crowdsec/crowdsec/debian bookworm main"
    [[ -f "$CROWDSEC_APT_LIST" ]] || return 0
    current=$(cat "$CROWDSEC_APT_LIST")
    [[ "$current" == "$want" ]] && return 0
    if [[ "$current" == "$old" ]]; then
        backup_file "$CROWDSEC_APT_LIST"
        printf '%s\n' "$want" > "$CROWDSEC_APT_LIST"
        info "CrowdSec repository: packagecloud suite 'debian bookworm' → 'any any' (serves Debian 12 and 13)."
        _loxprox_apt update -q >/dev/null || warn "apt-get update failed after the CrowdSec repository change — the next deploy retries."
    else
        warn "$CROWDSEC_APT_LIST is not the line deploy.sh writes — left as it is."
        warn "  Expected: $want"
    fi
}

# Debian ships its own crowdsec (1.4.6, no AppSec component) and
# crowdsec-firewall-bouncer (0.0.25). apt must never take either from Debian —
# not even when packagecloud is unreachable during an install, which would
# otherwise fall back to them silently. Pin priority -1 = never install.
_loxprox_crowdsec_write_pin() {
    mkdir -p "$(dirname "$CROWDSEC_APT_PIN")"
    cat > "$CROWDSEC_APT_PIN" <<'EOF'
# LoxProx (deploy.sh): CrowdSec and its firewall bouncer come from the
# packagecloud repository only (crowdsec, crowdsec-firewall-bouncer-nftables).
# Debian's own crowdsec lacks the AppSec component LoxProx uses, and Debian's
# crowdsec-firewall-bouncer is the package earlier LoxProx releases installed
# by mistake. Priority -1: apt never installs or upgrades them from Debian.
Package: crowdsec crowdsec-firewall-bouncer
Pin: release o=Debian
Pin-Priority: -1
EOF
    chmod 0644 "$CROWDSEC_APT_PIN"
}

# 2026-12: the firewall bouncer comes from packagecloud as
# crowdsec-firewall-bouncer-nftables. packagecloud has no package named
# crowdsec-firewall-bouncer, so the earlier `apt-get install
# crowdsec-firewall-bouncer` installed Debian's 0.0.25 instead.
#
# Moving an install off Debian's package keeps its bouncer registration.
# Debian's postinst registered the bouncer with cscli and wrote the key to
# crowdsec-firewall-bouncer.yaml.local, a file neither package owns; the
# packagecloud package (Replaces: crowdsec-firewall-bouncer) takes over the
# binary and the main yaml, its postinst sees the key in the merged config
# and registers nothing new. --force-confold: a main yaml the operator edited
# is kept instead of stopping at dpkg's conffile prompt. Debian's package is
# then removed — removed, never purged: its purge deletes the .local file and
# deletes the bouncer from CrowdSec. Left installed, its next Debian update
# would try to overwrite the packagecloud binary and fail.
_loxprox_install_firewall_bouncer() {
    if _loxprox_pkg_installed crowdsec-firewall-bouncer-nftables; then
        info "crowdsec-firewall-bouncer-nftables already installed."
    elif _loxprox_pkg_installed crowdsec-firewall-bouncer-iptables; then
        warn "crowdsec-firewall-bouncer-iptables is installed — LoxProx expects the nftables variant. Left as it is."
        return 0
    else
        local had_debian=0
        if _loxprox_pkg_installed crowdsec-firewall-bouncer; then
            had_debian=1
            info "Replacing Debian's crowdsec-firewall-bouncer with packagecloud's crowdsec-firewall-bouncer-nftables (the API key in $CROWDSEC_BOUNCER_CONF.local is kept)."
        fi
        if ! _loxprox_apt install -y -o Dpkg::Options::=--force-confold crowdsec-firewall-bouncer-nftables; then
            error "Could not install crowdsec-firewall-bouncer-nftables from the CrowdSec repository."
            return 1
        fi
        if (( had_debian )); then
            _loxprox_apt remove -y crowdsec-firewall-bouncer \
                || warn "Could not remove Debian's crowdsec-firewall-bouncer — remove it by hand (apt-get remove, NOT purge)."
        fi
    fi
    # Debian's package still installed next to the packagecloud one (an
    # earlier run whose removal failed): remove it now, same reasons as above.
    if _loxprox_pkg_installed crowdsec-firewall-bouncer-nftables && _loxprox_pkg_installed crowdsec-firewall-bouncer; then
        _loxprox_apt remove -y crowdsec-firewall-bouncer \
            || warn "Could not remove Debian's crowdsec-firewall-bouncer — remove it by hand (apt-get remove, NOT purge)."
    fi
    return 0
}

install_crowdsec() {
    banner "Installing CrowdSec"

    command -v curl &>/dev/null || _loxprox_apt install -y curl
    command -v gpg &>/dev/null || _loxprox_apt install -y gnupg

    _loxprox_crowdsec_write_pin

    if ! command -v cscli &>/dev/null; then
        info "Adding CrowdSec repository (GPG-pinned, no curl|bash)..."

        local keyring="$CROWDSEC_APT_KEYRING"
        local tmp_key
        tmp_key=$(mktemp)
        # Download key to temp file first — eliminates pipe-to-shell vector
        curl -fsSL -o "$tmp_key" "https://packagecloud.io/crowdsec/crowdsec/gpgkey"

        # Minimal sanity check: must be a valid GPG key payload (checked in a
        # throwaway GNUPGHOME — see _loxprox_gpg_isolated).
        if ! _loxprox_gpg_key_valid "$tmp_key"; then
            rm -f "$tmp_key"
            error "Downloaded CrowdSec GPG key is invalid. Possible MITM or CDN compromise."
            exit 1
        fi

        # Cross-verify the fingerprint against independent public keyservers
        # before importing. See verify_crowdsec_key() for design notes.
        if ! verify_crowdsec_key "$tmp_key"; then
            rm -f "$tmp_key"
            error "CrowdSec GPG cross-verification failed — refusing to install."
            exit 1
        fi

        mkdir -p "$(dirname "$keyring")"
        if ! _loxprox_gpg_isolated --dearmor < "$tmp_key" > "$keyring" || [[ ! -s "$keyring" ]]; then
            rm -f "$tmp_key" "$keyring"
            error "Could not write the CrowdSec keyring $keyring."
            exit 1
        fi
        chmod 0644 "$keyring"
        rm -f "$tmp_key"

        mkdir -p "$(dirname "$CROWDSEC_APT_LIST")"
        printf '%s\n' "$(_loxprox_crowdsec_repo_line)" > "$CROWDSEC_APT_LIST"
        _loxprox_apt update -q
        _loxprox_apt install -y crowdsec
    else
        info "CrowdSec already installed."
        _loxprox_crowdsec_repo_migrate
    fi

    _loxprox_install_firewall_bouncer || exit 1
    ok "CrowdSec and firewall bouncer installed."
}

# ═══════════════════════════════════════════════════════════════════════════════
# CrowdSec — configure
# ═══════════════════════════════════════════════════════════════════════════════

# H11 (v2.3): APPSEC_MODE used to be documented as the false-positive escape
# hatch while nothing in the script emitted a mode at all — "monitor" blocked
# exactly like "enforce". CrowdSec has no mode key on the AppSec acquisition;
# the log-only switch is `default_remediation: allow` inside the AppSec CONFIG
# (https://docs.crowdsec.net/docs/appsec/configuration/). So:
#
#   enforce  → the hub config crowdsecurity/virtual-patching, whose
#              default_remediation is `ban` — matched requests get a 403.
#   monitor  → a local config carrying the SAME rule set (crowdsecurity/
#              base-config + crowdsecurity/vpatch-*, verbatim from the hub
#              item) with default_remediation/default_pass_action: allow.
#              Rules still evaluate and still raise CrowdSec alerts; the
#              component answers the nginx auth_request with "allow", so
#              nothing is blocked.
#
# The local config is referenced by PATH, not by hub name — no hub-item
# resolution is involved, and toggling back to enforce deletes the file.
_loxprox_write_appsec_acquis() {
    local appsec_ref="appsec_config: crowdsecurity/virtual-patching"
    if [[ "$APPSEC_MODE" == "monitor" ]]; then
        mkdir -p "$CROWDSEC_APPSEC_CONFIG_DIR"
        cat > "$CROWDSEC_APPSEC_MONITOR_CONF" <<EOF
# LoxProx — AppSec log-only configuration (APPSEC_MODE=monitor)
# Generated by deploy.sh on $(date -Iseconds)
# DO NOT EDIT MANUALLY — set APPSEC_MODE in $LOXPROX_DEPLOY_CONF and re-run.
#
# Identical rule set to the hub's crowdsecurity/virtual-patching; the only
# difference is the remediation. Detections show up in 'cscli alerts list',
# never as a 403 for the family.
name: ${CROWDSEC_APPSEC_MONITOR_NAME}
default_remediation: allow
default_pass_action: allow
inband_rules:
  - crowdsecurity/base-config
  - crowdsecurity/vpatch-*
EOF
        chmod 0644 "$CROWDSEC_APPSEC_MONITOR_CONF"
        appsec_ref="appsec_config_path: $CROWDSEC_APPSEC_MONITOR_CONF"
    else
        rm -f "$CROWDSEC_APPSEC_MONITOR_CONF"
    fi

    backup_file "$CROWDSEC_APPSEC_ACQUIS"
    cat > "$CROWDSEC_APPSEC_ACQUIS" <<EOF
# CrowdSec AppSec WAF
# Generated by deploy.sh on $(date -Iseconds) — APPSEC_MODE=${APPSEC_MODE}
source: appsec
listen_addr: 127.0.0.1:7422
${appsec_ref}
name: appsec-loxone
labels:
  type: appsec
EOF
}

# 2026-10-21: exactly one acquisition per log file. The CrowdSec package runs
# `cscli setup unattended` on its first install, before deploy.sh has written
# anything to acquis.d, and that left setup.nginx.yaml (/var/log/nginx/*.log)
# and setup.sshd.yaml (sshd's journal) beside deploy.sh's own files. Each
# LoxProx nginx log was then tailed twice — and CrowdSec 1.8.1's tail library
# (nxadm/tail) keeps one inotify tracker per process whose event channel is
# keyed by file NAME, so the two tailers of a file close it for each other
# when logrotate renames the file: one stops reading without a word, the
# other, if it was waiting for the new file, logs "file reader died". A file
# listed by name is not picked up again until CrowdSec restarts, so log-based
# detection was blind from midnight on. tests/host-integration.sh
# (crowdsec-rotation) shows it with the real CrowdSec and logrotate.
#
# cscli setup's two files are renamed to <name>.loxprox-disabled (CrowdSec
# reads only *.yaml / *.yml there) and backed up; CrowdSec rejecting this run's
# configuration restores them with the ban files. `cscli setup unattended`,
# which the package's postinst runs on every upgrade, does not bring them
# back: it stops as soon as acquis.d holds a file it did not generate.
# setup.linux.yaml (syslog files, nothing deploy.sh reads) stays. A file
# without cscli's marker is an operator's and is left alone, with a warning.
_loxprox_dedupe_crowdsec_acquisition() {
    local dir name f covered others=""
    dir=$(dirname "$CROWDSEC_NGINX_ACQUIS")
    for name in setup.nginx.yaml setup.sshd.yaml; do
        f="$dir/$name"
        [[ -f "$f" ]] || continue
        if ! grep -qF 'Configuration generated by "cscli setup"' "$f"; then
            warn "$f was not written by cscli setup — left in place. It must not read a log deploy.sh's own acquisition reads."
            continue
        fi
        covered=0
        case "$name" in
            # Only once both of deploy.sh's nginx files are in place: the glob
            # is what reads the trap and unknown logs otherwise.
            setup.nginx.yaml) [[ -f "$CROWDSEC_NGINX_ACQUIS" && -f "$CROWDSEC_LOXPROX_ACQUIS" ]] && covered=1 ;;
            setup.sshd.yaml)  grep -qF '_SYSTEMD_UNIT=ssh.service' "$CROWDSEC_SSH_ACQUIS" 2>/dev/null && covered=1 ;;
        esac
        if (( ! covered )); then
            warn "$f left in place: deploy.sh's own acquisition for it is not installed."
            continue
        fi
        backup_file "$f"
        _LOXPROX_CROWDSEC_BAN_FILES+=("$f")
        if mv -f "$f" "$f.loxprox-disabled"; then
            info "Disabled $f (cscli setup's duplicate of deploy.sh's acquisition) — kept as $f.loxprox-disabled."
        else
            warn "Could not disable $f — those logs stay acquired twice."
        fi
    done
    # Anything else that still reads an nginx log.
    for f in "$CROWDSEC_DIR/acquis.yaml" "$dir"/*.yaml "$dir"/*.yml; do
        [[ -f "$f" ]] || continue
        [[ "$f" == "$CROWDSEC_NGINX_ACQUIS" || "$f" == "$CROWDSEC_LOXPROX_ACQUIS" ]] && continue
        grep -qE '^[^#]*/var/log/nginx/' "$f" && others+=" $f"
    done
    if [[ -n "$others" ]]; then
        warn "Also reading /var/log/nginx/ logs:$others"
        warn "  A log read twice is counted twice, and CrowdSec stops reading it at the next logrotate. Remove or narrow these entries."
    fi
    return 0
}

configure_crowdsec() {
    banner "Configuring CrowdSec"

    mkdir -p /etc/crowdsec/acquis.d

    # Nginx log acquisition. 2026-10-21: every nginx log CrowdSec reads is
    # listed here or in acquis.d/loxprox.yaml — exactly once (see
    # _loxprox_dedupe_crowdsec_acquisition). access.log / error.log are nginx's
    # own logs (the ACME server on :80 writes there); until now only cscli
    # setup's /var/log/nginx/*.log glob read them.
    backup_file "$CROWDSEC_NGINX_ACQUIS"
    cat > "$CROWDSEC_NGINX_ACQUIS" <<EOF
# Nginx log acquisition (generated by deploy.sh). One acquisition per log
# file: a second one makes CrowdSec stop reading that file at the next
# logrotate. The trap and unknown-path logs: acquis.d/loxprox.yaml.
filenames:
  - /var/log/nginx/loxone-access.log
  - /var/log/nginx/loxone-error.log
  - /var/log/nginx/access.log
  - /var/log/nginx/error.log
labels:
  type: nginx
EOF

    # SSH acquisition: sshd's journal. Debian 12 and 13 install no syslog daemon by
    # default, so /var/log/auth.log (read here until 2026-10-21) does not exist
    # there — production's SSH events reached CrowdSec only through cscli
    # setup's setup.sshd.yaml, which reads the same journal unit. One source:
    # this file (setup.sshd.yaml is disabled below). With rsyslog installed,
    # reading auth.log as well would count every sshd line twice.
    backup_file "$CROWDSEC_SSH_ACQUIS"
    cat > "$CROWDSEC_SSH_ACQUIS" <<EOF
# SSH acquisition (generated by deploy.sh): sshd's journal. One unit on
# Debian 12 and 13: Debian 13's per-connection sshd-session processes log
# under ssh.service as well (crowdsecurity/sshd-logs reads both names).
source: journalctl
journalctl_filter:
  - _SYSTEMD_UNIT=ssh.service
labels:
  type: syslog
EOF

    # AppSec acquisition
    if [[ "$ENABLE_APPSEC" == "true" ]]; then
        _loxprox_write_appsec_acquis
    fi

    info "Updating CrowdSec hub catalog..."
    cscli hub update || true

    info "Installing collections (rolling, current hub catalog)..."
    # cscli does not support @version pinning on 'collections install', so these
    # names resolve to whatever 'cscli hub update' just fetched. Determinism is
    # provided instead by (a) skipping 'cscli hub upgrade' on every deploy and
    # (b) operator-driven upgrade after staging validation.
    cscli collections install crowdsecurity/nginx            --error || true
    cscli collections install crowdsecurity/sshd             --error || true
    cscli collections install crowdsecurity/linux            --error || true
    cscli collections install crowdsecurity/http-cve         --error || true
    cscli collections install crowdsecurity/base-http-scenarios --error || true

    if [[ "$ENABLE_APPSEC" == "true" ]]; then
        info "Installing AppSec collection..."
        cscli collections install crowdsecurity/appsec-virtual-patching --error || true
    fi

    # F8: the 'cscli collections install ... || true' calls above swallow
    # hub-outage / renamed-item failures, which would otherwise ship a gateway
    # silently missing detection scenarios while the deploy reports success.
    # Assert each expected collection is actually installed and warn if not.
    local _expected_collections=(crowdsecurity/nginx crowdsecurity/sshd crowdsecurity/linux crowdsecurity/http-cve crowdsecurity/base-http-scenarios)
    [[ "$ENABLE_APPSEC" == "true" ]] && _expected_collections+=(crowdsecurity/appsec-virtual-patching)
    local _installed_collections _missing_collections=() _c
    _installed_collections=$(cscli collections list -o json 2>/dev/null || echo '')
    for _c in "${_expected_collections[@]}"; do
        grep -qF "\"$_c\"" <<<"$_installed_collections" || _missing_collections+=("$_c")
    done
    if (( ${#_missing_collections[@]} > 0 )); then
        warn "CrowdSec collections missing after install: ${_missing_collections[*]}"
        warn "  The gateway is running with REDUCED detection coverage."
        warn "  Check network + 'cscli hub update', then re-run deploy.sh."
    else
        info "All expected CrowdSec collections present."
    fi

    # No 'cscli hub upgrade' here: an upgrade that breaks crowdsec takes the
    # gateway down (AppSec fails closed). Hub upgrades belong to hub-refresh.sh
    # (cron, daily 04:30), which snapshots the hub first and rolls back if
    # crowdsec does not come back. (2026-10: the package's
    # crowdsec-hubupdate.timer upgraded every night without either;
    # setup_security_monitoring masks it.)
    info "Hub components installed. hub-refresh.sh upgrades them daily (snapshot + rollback)."

    # Whitelist trusted IPs
    info "Writing CrowdSec whitelist..."
    mkdir -p /etc/crowdsec/parsers/s02-enrich
    local wl="/etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml"
    backup_file "$wl"

    # F10: a whitelist entry broader than a /24 disables CrowdSec for *every*
    # host in that range — including untrusted devices that share it. A normal
    # per-VLAN /24 is fine; warn on anything wider (/23, /16, ...).
    local _w _pfx
    for _w in "${CROWDSEC_WHITELIST_IPS[@]}"; do
        if [[ "$_w" =~ /([0-9]+)$ ]]; then
            _pfx="${BASH_REMATCH[1]}"
            if (( _pfx < 24 )); then
                warn "Whitelist entry '$_w' is broader than /24 — CrowdSec/IPS is disabled for ALL hosts in that range, trusted or not. Narrow it to specific trusted subnets if possible."
            fi
        fi
    done
    # 2026-10-21: the whitelist no longer feeds nginx's trusted map. Name the
    # entries that are never banned but not trusted, so an upgrade shows what
    # lost the admin paths and the limit exemption.
    local _untrusted
    _untrusted=$(_loxprox_whitelist_untrusted_entries)
    if [[ -n "$_untrusted" ]]; then
        info "Never banned, not trusted by nginx (admin paths 403, auth / WebSocket limits apply): $_untrusted. Only LAN_SUBNET and TRUSTED_SOURCES are trusted."
    fi

    {
        echo "name: whitelist-loxone"
        echo "description: \"LoxProx: sources never banned (CROWDSEC_WHITELIST_IPS; not trusted by nginx)\""
        echo "whitelist:"
        echo "  reason: \"Never-ban source (CROWDSEC_WHITELIST_IPS)\""
        echo "  ip:"
        for ip in "${CROWDSEC_WHITELIST_IPS[@]}"; do
            [[ "$ip" =~ / ]] || echo "    - \"$ip\""
        done
        echo "  cidr:"
        for ip in "${CROWDSEC_WHITELIST_IPS[@]}"; do
            [[ "$ip" =~ / ]] && echo "    - \"$ip\""
        done
    } > "$wl"

    local bans_ok=1 bans_rolled_back=0
    _loxprox_configure_crowdsec_bans || bans_ok=0
    # After the ban configuration: it installs loxprox.yaml, and its rollback
    # list (reset there) also restores what the de-duplication moves away.
    _loxprox_dedupe_crowdsec_acquisition
    _loxprox_write_trap_exempt_whitelist || bans_ok=0

    # M19: an unguarded `systemctl restart crowdsec` aborted the deploy before
    # SSH hardening, monitoring and config.env were written. It is also the one
    # place where a bad AppSec config surfaces: if CrowdSec refuses to start in
    # monitor mode, fall back to the hub's enforcing config rather than leaving
    # the host with no CrowdSec at all — and say so.
    # 2026-10: the same for the LoxProx ban configuration — a profiles.yaml or
    # scenario CrowdSec rejects is rolled back first, so a bad ladder value can
    # never leave the gateway without CrowdSec.
    if ! systemctl restart crowdsec; then
        if _loxprox_crowdsec_rollback_bans && systemctl restart crowdsec; then
            error "CrowdSec rejected the LoxProx ban configuration — rolled back to the previous files."
            error "  HARD/SOFT ladders, trap/unknown/auth scenarios are NOT active. Diagnose: journalctl -u crowdsec -n 50"
            bans_rolled_back=1
        elif [[ "$ENABLE_APPSEC" == "true" && "$APPSEC_MODE" == "monitor" ]]; then
            warn "CrowdSec did not start with the monitor-mode AppSec config."
            warn "  Falling back to enforce (blocking) so the WAF stays up."
            APPSEC_MODE="enforce"
            _loxprox_write_appsec_acquis
            if ! systemctl restart crowdsec; then
                error "CrowdSec still does not start. Diagnose: journalctl -u crowdsec -n 50"
                return 1
            fi
            warn "AppSec is ENFORCING — APPSEC_MODE=monitor could not be delivered here."
            warn "  Check 'journalctl -u crowdsec' for the AppSec config error."
        else
            error "CrowdSec failed to start. Diagnose: journalctl -u crowdsec -n 50"
            return 1
        fi
    fi
    systemctl enable crowdsec || warn "systemctl enable crowdsec failed — it will not start at boot."
    systemctl daemon-reload
    systemctl enable crowdsec-firewall-bouncer || warn "systemctl enable crowdsec-firewall-bouncer failed — no bans after a reboot."
    if ! systemctl restart crowdsec-firewall-bouncer; then
        error "crowdsec-firewall-bouncer failed to start — decisions are NOT enforced in nftables."
        error "Diagnose: journalctl -u crowdsec-firewall-bouncer -n 50"
        return 1
    fi

    # Recorded as a degraded step: CrowdSec runs, the LoxProx bans do not.
    (( bans_ok && ! bans_rolled_back )) || return 1
    ok "CrowdSec configured and running (AppSec mode: $APPSEC_MODE; ban ladders HARD ${BAN_HARD_LADDER} / SOFT ${BAN_SOFT_LADDER})."
}

# 2026-10-21 (owner decision): TRAP_EXEMPT_IPS → the CrowdSec whitelist
# loxprox/trap-exempt, so nothing those sources send raises a local alert or
# ban. It is not whitelist-loxone: nginx does not trust them (see the site's
# geo $loxprox_trap_exempt). Written when the list is non-empty — replacing a
# hand-made file of the same path (the 2026-10-21 stopgap) — and removed when
# it is empty. Byte-stable: an unchanged list leaves the file untouched. Runs
# after _loxprox_configure_crowdsec_bans, so a refused restart rolls it back too.
_loxprox_write_trap_exempt_whitelist() {
    local f="$CROWDSEC_TRAP_EXEMPT_WHITELIST" e tmp
    local -a ips=() cidrs=()
    if (( ${#TRAP_EXEMPT_IPS[@]} == 0 )); then
        [[ -e "$f" ]] || return 0
        grep -q 'LOXPROX-MANAGED' "$f" 2>/dev/null \
            || warn "TRAP_EXEMPT_IPS is empty — removing the hand-made $f ($(awk '/^[[:space:]]*-/ {printf "%s ", $2}' "$f")). List those sources in TRAP_EXEMPT_IPS to keep them exempt."
        backup_file "$f"
        _LOXPROX_CROWDSEC_BAN_FILES+=("$f")
        rm -f "$f"
        info "TRAP_EXEMPT_IPS is empty — CrowdSec trap-exempt whitelist removed ($f)."
        return 0
    fi
    for e in "${TRAP_EXEMPT_IPS[@]}"; do
        if [[ "$e" == */* ]]; then cidrs+=("$e"); else ips+=("$e"); fi
    done
    _loxprox_mkdir_mode 0755 "$(dirname "$f")"
    tmp=$(mktemp "$f.XXXXXX") || { error "Cannot write $f."; return 1; }
    {
        echo "# LOXPROX-MANAGED — written by deploy.sh from TRAP_EXEMPT_IPS (deploy.conf);"
        echo "# replaced on every deploy, removed when TRAP_EXEMPT_IPS is empty. These"
        echo "# sources never raise a local alert or ban. They are NOT trusted: nginx"
        echo "# rate-limits them, denies admin paths and answers the trap with 444."
        echo "name: loxprox/trap-exempt"
        echo "description: \"LoxProx: sources exempt from the scanner trap and its bans (not trusted)\""
        echo "whitelist:"
        echo "  reason: \"loxprox trap-exempt source (TRAP_EXEMPT_IPS)\""
        if (( ${#ips[@]} )); then echo "  ip:"; printf '    - "%s"\n' "${ips[@]}"; fi
        if (( ${#cidrs[@]} )); then echo "  cidr:"; printf '    - "%s"\n' "${cidrs[@]}"; fi
    } > "$tmp"
    if cmp -s "$tmp" "$f"; then
        rm -f "$tmp"
        info "CrowdSec trap-exempt whitelist unchanged (${#TRAP_EXEMPT_IPS[@]} entries, $f)."
        return 0
    fi
    [[ -f "$f" ]] && ! grep -q 'LOXPROX-MANAGED' "$f" && info "Replacing the hand-made $f — TRAP_EXEMPT_IPS manages it from now on."
    backup_file "$f"
    _LOXPROX_CROWDSEC_BAN_FILES+=("$f")
    chmod 0644 "$tmp" && mv -f "$tmp" "$f" || { rm -f "$tmp"; error "Cannot install $f."; return 1; }
    ok "CrowdSec trap-exempt whitelist loxprox/trap-exempt: ${TRAP_EXEMPT_IPS[*]} ($f)."
}

# CrowdSec profile durations are Go durations, which have no "d" unit; the
# ladders may use one (progressive-ban.py accepts m/h/d).
_loxprox_go_duration() {
    case "$1" in
        [1-9]*d)    printf '%sh' "$(( ${1%d} * 24 ))" ;;
        [1-9]*[hm]) printf '%s' "$1" ;;
        *)          return 1 ;;
    esac
}

# Files _loxprox_configure_crowdsec_bans wrote this run, for the rollback.
_LOXPROX_CROWDSEC_BAN_FILES=()

# Puts every file of this run's ban configuration back the way the run found
# it: the pre-run copy from $BACKUP_DIR, else the once-kept .loxprox-orig,
# else (the file did not exist) removed. Returns 1 when there is nothing to
# roll back, so the caller knows a retry would change nothing.
_loxprox_crowdsec_rollback_bans() {
    (( ${#_LOXPROX_CROWDSEC_BAN_FILES[@]} > 0 )) || return 1
    local f
    for f in "${_LOXPROX_CROWDSEC_BAN_FILES[@]}"; do
        if [[ -f "$BACKUP_DIR/files$f" ]]; then
            cp -a "$BACKUP_DIR/files$f" "$f"
        elif [[ -f "$f.loxprox-orig" ]]; then
            cp -a "$f.loxprox-orig" "$f"
        else
            rm -f "$f"
        fi
    done
    _LOXPROX_CROWDSEC_BAN_FILES=()
    return 0
}

# Keeps an operator's / the package's own copy once before LoxProx manages $1.
_loxprox_keep_original_once() {
    local f="$1"
    [[ -f "$f" && ! -e "$f.loxprox-orig" ]] || return 0
    grep -q 'LOXPROX-MANAGED' "$f" && return 0
    cp -a "$f" "$f.loxprox-orig"
    info "Original $f kept as $f.loxprox-orig."
}

# 2026-10 breach hardening — the CrowdSec half of "much longer bans, much less
# tolerance":
#   * the three LoxProx scenarios (crowdsec/scenarios/) and the acquisition for
#     the trap and unknown logs (crowdsec/acquis.d/loxprox.yaml);
#   * a managed profiles.yaml: unambiguous scanner scenarios (BAN_HARD_SCENARIOS)
#     get the first HARD duration, everything else the first SOFT one —
#     progressive-ban.py extends repeat offenders along the ladders;
#   * config.yaml.local: a year of alert history (the default flush kept 7 days,
#     so the offence memory could never see an earlier offence);
#   * simulation (alert, no ban) for the two learning scenarios.
# Called by configure_crowdsec before its restart, which rolls this back if
# CrowdSec refuses the result.
_loxprox_configure_crowdsec_bans() {
    local src="${SCRIPT_DIR:-.}/crowdsec" f dst hard soft max_age_days=400
    local -a ladder=() simulated=() unconfirmed=()
    _LOXPROX_CROWDSEC_BAN_FILES=()
    if [[ ! -d "$src/scenarios" || ! -f "$src/acquis.d/loxprox.yaml" ]]; then
        error "LoxProx CrowdSec files not found under $src — trap / unknown-path / auth scenarios NOT installed."
        return 1
    fi
    read -r -a ladder <<<"$BAN_HARD_LADDER"
    hard=$(_loxprox_go_duration "${ladder[0]:-}") || { error "BAN_HARD_LADDER: bad first duration '${ladder[0]:-}'."; return 1; }
    read -r -a ladder <<<"$BAN_SOFT_LADDER"
    soft=$(_loxprox_go_duration "${ladder[0]:-}") || { error "BAN_SOFT_LADDER: bad first duration '${ladder[0]:-}'."; return 1; }

    _loxprox_mkdir_mode 0755 "$CROWDSEC_SCENARIO_DIR"
    _loxprox_mkdir_mode 0755 "$(dirname "$CROWDSEC_LOXPROX_ACQUIS")"
    for f in "$src"/scenarios/*.yaml; do
        dst="$CROWDSEC_SCENARIO_DIR/$(basename "$f")"
        backup_file "$dst"
        _LOXPROX_CROWDSEC_BAN_FILES+=("$dst")
        install -m 0644 "$f" "$dst"
    done
    backup_file "$CROWDSEC_LOXPROX_ACQUIS"
    _LOXPROX_CROWDSEC_BAN_FILES+=("$CROWDSEC_LOXPROX_ACQUIS")
    install -m 0644 "$src/acquis.d/loxprox.yaml" "$CROWDSEC_LOXPROX_ACQUIS"
    # nginx creates both logs when it loads the site; make sure CrowdSec has a
    # file to tail from its first start either way (best effort: tests run
    # unprivileged).
    for f in /var/log/nginx/loxprox-trap.log /var/log/nginx/loxprox-unknown.log; do
        [[ -e "$f" ]] || install -m 0640 -o www-data -g adm /dev/null "$f" 2>/dev/null || true
    done
    # (Another file that also reads these logs: _loxprox_dedupe_crowdsec_acquisition.)

    _loxprox_keep_original_once "$CROWDSEC_PROFILES"
    backup_file "$CROWDSEC_PROFILES"
    _LOXPROX_CROWDSEC_BAN_FILES+=("$CROWDSEC_PROFILES")
    cat > "$CROWDSEC_PROFILES" <<EOF
# LOXPROX-MANAGED — CrowdSec remediation profiles, generated by deploy.sh on
# $(date -Iseconds). Edits are replaced on the next deploy; the package's
# original is kept as profiles.yaml.loxprox-orig.
#
# First match wins (on_success: break). The first offence of an unambiguous
# scanner scenario (BAN_HARD_SCENARIOS) bans for ${hard}, any other first
# offence for ${soft}; progressive-ban.py extends repeat offenders along
# BAN_HARD_LADDER="${BAN_HARD_LADDER}" / BAN_SOFT_LADDER="${BAN_SOFT_LADDER}".
name: loxprox_hard_ip
filters:
 - 'Alert.Remediation == true && Alert.GetScope() == "Ip" && Alert.GetScenario() matches "${BAN_HARD_SCENARIOS}"'
decisions:
 - type: ban
   duration: ${hard}
on_success: break
---
name: default_ip_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: ${soft}
on_success: break
---
name: default_range_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
 - type: ban
   duration: ${soft}
on_success: break
EOF
    chmod 0644 "$CROWDSEC_PROFILES"

    # Alert history must outlive the offence window, with margin.
    if (( PROGRESSIVE_BAN_WINDOW_DAYS + 35 > max_age_days )); then
        max_age_days=$(( PROGRESSIVE_BAN_WINDOW_DAYS + 35 ))
    fi
    _loxprox_keep_original_once "$CROWDSEC_CONFIG_LOCAL"
    backup_file "$CROWDSEC_CONFIG_LOCAL"
    _LOXPROX_CROWDSEC_BAN_FILES+=("$CROWDSEC_CONFIG_LOCAL")
    cat > "$CROWDSEC_CONFIG_LOCAL" <<EOF
# LOXPROX-MANAGED — generated by deploy.sh on $(date -Iseconds).
# CrowdSec merges this over config.yaml (mappings merge, sequences replace).
# The package default flush (7d / 5000 alerts) forgot every offence after a
# week; progressive-ban.py remembers PROGRESSIVE_BAN_WINDOW_DAYS=${PROGRESSIVE_BAN_WINDOW_DAYS}.
#
# Sizing (production, 2026-10): ~50-100 external IPs a day on :1080 and 40-70
# on :80, about 43 local alerts a day today, database 16 MB with 11 GB free.
# That is an expected ~190 alerts a day, so 100000 alerts last
# over 500 days, beyond the 400-day default max_age. max_items caps retention
# too — whichever limit is reached first deletes the oldest alerts — so raise
# it if alerts ever pass ~250 a day (100000 / 250 = 400 days), or offences are
# forgotten before the window ends.
db_config:
  flush:
    max_age: ${max_age_days}d
    max_items: 100000
EOF
    chmod 0644 "$CROWDSEC_CONFIG_LOCAL"

    # Learning scenarios alert without banning: auth-bf in this release, and
    # unknown-path while UNKNOWN_PATH_MODE=log (those paths are still proxied).
    # 2026-10 (owner decision): TRAP_BAN_MODE=observe does the same for
    # scanner-trap — the trap still answers 444 and logs from the first
    # request, only the ban waits until the trap log has been checked for the
    # family's own devices. Set here, before configure_crowdsec's restart, so
    # there is no window in which the trap bans.
    # cscli is idempotent ("already enabled", exit 0) — and also exits 0 when
    # it cannot find the scenario, so the result is read back.
    if command -v cscli >/dev/null 2>&1; then
        simulated=(loxprox/auth-bf)
        if [[ "$UNKNOWN_PATH_MODE" == "log" ]]; then
            simulated+=(loxprox/unknown-path)
        else
            cscli simulation disable loxprox/unknown-path >>"$LOG_FILE" 2>&1 || true
        fi
        if [[ "$TRAP_BAN_MODE" == "observe" ]]; then
            simulated+=(loxprox/scanner-trap)
        else
            cscli simulation disable loxprox/scanner-trap >>"$LOG_FILE" 2>&1 || true
        fi
        cscli simulation enable "${simulated[@]}" >>"$LOG_FILE" 2>&1 || true
        local sim_status
        sim_status=$(cscli simulation status 2>&1) || sim_status=""
        for f in "${simulated[@]}"; do
            grep -qF "$f" <<<"$sim_status" || unconfirmed+=("$f")
        done
        if [[ "$TRAP_BAN_MODE" == "ban" ]] && grep -qF loxprox/scanner-trap <<<"$sim_status"; then
            warn "TRAP_BAN_MODE=ban, but cscli still lists loxprox/scanner-trap in simulation — trap hits do NOT ban."
        fi
        if [[ "$TRAP_BAN_MODE" == "observe" ]]; then
            warn "TRAP_BAN_MODE=observe: trap hits are logged and alerted, NOT banned — check, then set TRAP_BAN_MODE=ban."
            warn "  Check: /var/log/nginx/loxprox-trap-hosts.log (Host, SNI, user agent per hit) and"
            warn "  sudo cscli alerts list -s loxprox/scanner-trap --limit 0"
        fi
    else
        # Nothing can confirm simulation without cscli: fail safe below.
        simulated=(loxprox/auth-bf)
        [[ "$UNKNOWN_PATH_MODE" == "log" ]] && simulated+=(loxprox/unknown-path)
        [[ "$TRAP_BAN_MODE" == "observe" ]] && simulated+=(loxprox/scanner-trap)
        unconfirmed=("${simulated[@]}")
    fi
    # Fail safe (2026-10): a scenario that MUST only alert but whose
    # simulation cannot be confirmed would ban for real after the restart. It
    # is removed instead — no detection beats a wrong ban — and the step is
    # reported degraded.
    for f in "${unconfirmed[@]}"; do
        error "Simulation for $f NOT confirmed (cscli simulation status) — its scenario is removed so it cannot ban."
        rm -f "$CROWDSEC_SCENARIO_DIR/${f/\//-}.yaml"
    done
    if (( ${#unconfirmed[@]} > 0 )); then
        error "  Fix: sudo cscli simulation enable ${unconfirmed[*]}, then re-run sudo bash deploy.sh"
        return 1
    fi
    info "LoxProx scenarios, acquisition, ban profiles (HARD ${hard} / SOFT ${soft}) and ${max_age_days}d alert history written."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Filesystem hardening — /tmp with nosuid,nodev,noexec (CIS §1.1.2)
# ═══════════════════════════════════════════════════════════════════════════════

setup_tmp_mount() {
    banner "Filesystem Hardening — /tmp (CIS §1.1.2)"

    if ! systemctl cat tmp.mount >/dev/null 2>&1; then
        warn "tmp.mount unit not present on this system — manual /etc/fstab entry needed; skipping."
        return 0
    fi

    _loxprox_mkdir_mode 0755 /etc/systemd/system/tmp.mount.d
    local drop=/etc/systemd/system/tmp.mount.d/loxprox.conf
    backup_file "$drop"
    cat > "$drop" <<'EOF'
# LoxProx — CIS §1.1.2 /tmp hardening
[Mount]
Options=mode=1777,strictatime,nosuid,nodev,noexec
EOF
    chmod 0644 "$drop"

    systemctl daemon-reload
    systemctl unmask tmp.mount 2>/dev/null || true
    if systemctl enable --now tmp.mount 2>>"$LOG_FILE"; then
        ok "/tmp mounted with nosuid,nodev,noexec."
    else
        warn "tmp.mount activation failed — check log; reboot may be required to remount /tmp."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
# SSH daemon hardening (CIS Debian 12 §5.2)
# ═══════════════════════════════════════════════════════════════════════════════

_loxprox_has_authorized_key() {
    # True (0) if at least one parseable key entry exists in root's or any
    # UID>=1000 user's authorized_keys file.
    local files=("/root/.ssh/authorized_keys") user uid home f
    while IFS=: read -r user _ uid _ _ home _; do
        [[ "$uid" -ge 1000 ]] || continue
        [[ -d "$home" ]] || continue
        [[ "$user" == "nobody" ]] && continue
        files+=("$home/.ssh/authorized_keys")
    done < /etc/passwd
    for f in "${files[@]}"; do
        [[ -f "$f" ]] || continue
        # Comment lines start with '#', so they can never match.
        if grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$f" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

_loxprox_validate_pubkey() {
    # Accepts a single-line public key string. Returns 0 if it parses.
    local key="$1" tmp
    case "$key" in
        ssh-ed25519\ *|ssh-rsa\ *|ssh-dss\ *|ecdsa-sha2-*\ *|sk-ssh-ed25519@openssh.com\ *|sk-ecdsa-sha2-*@openssh.com\ *) ;;
        *) return 1 ;;
    esac
    tmp=$(mktemp) || return 1
    printf '%s\n' "$key" > "$tmp"
    if ssh-keygen -l -f "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"; return 0
    fi
    rm -f "$tmp"; return 1
}

_loxprox_install_pubkey() {
    local key="$1" target="${2:-/root}"
    install -d -m 0700 -o root -g root "${target}/.ssh"
    local ak="${target}/.ssh/authorized_keys"
    touch "$ak"; chmod 0600 "$ak"; chown root:root "$ak"
    if ! grep -qF "$key" "$ak" 2>/dev/null; then
        printf '%s\n' "$key" >> "$ak"
    fi
}

_loxprox_show_key_help() {
    cat <<EOF

  ${YELLOW}━━ How to create an SSH key — do this ON YOUR WORKSTATION, not here ━━${NC}

    macOS / Linux (Terminal):
        ssh-keygen -t ed25519 -C "you@workstation"

    Windows 10 / 11 (PowerShell or Git Bash):
        ssh-keygen -t ed25519 -C "you@workstation"

    Press Enter to accept the default path. Set a passphrase if you want.

    Then print the PUBLIC key (the one ending in .pub — never share the
    file without .pub):

        cat ~/.ssh/id_ed25519.pub

    Output looks like ONE line starting with 'ssh-ed25519':

        ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... you@workstation

    Copy that ENTIRE line, then come back here and choose [P].

    Need more help? Search:
        "ssh-keygen ed25519 <your OS>"
        "how to create ssh key on <your OS>"

EOF
}

_loxprox_interactive_collect_pubkey() {
    # Returns:
    #   0 — public key installed, proceed with HARD hardening
    #   2 — user chose SOFT mode (password auth stays on)
    #   exits 1 — user aborted
    local choice pasted fp confirm
    while true; do
        echo
        echo -e "  ${RED}⚠  No SSH authorized_keys found on this gateway.${NC}"
        echo "  Disabling password auth NOW would lock you out of SSH."
        echo
        echo "  Choose:"
        echo "    [P] Paste your public key (recommended — we'll wait)"
        echo "    [H] Show help — how to create a key on your workstation"
        echo "    [K] Keep password auth for now (insecure; loud login banner until fixed)"
        echo "    [A] Abort deploy entirely"
        echo
        read -r -p "  > " choice
        case "${choice^^}" in
            P)
                echo
                echo "  Paste the entire public key on ONE line, then press Enter."
                echo "  Must start with: ssh-ed25519, ssh-rsa, ecdsa-sha2-…, or sk-…"
                echo "  (Press Enter on an empty line to cancel and go back to the menu.)"
                echo
                read -r -p "  pubkey> " pasted
                [[ -z "$pasted" ]] && continue
                if ! _loxprox_validate_pubkey "$pasted"; then
                    error "That doesn't parse as a public key — try again."
                    continue
                fi
                fp=$(printf '%s\n' "$pasted" | ssh-keygen -l -f /dev/stdin 2>/dev/null | sed -n 1p) || fp=""
                echo
                echo "  You pasted:"
                echo "    $pasted"
                echo
                echo "  Fingerprint: $fp"
                echo
                read -r -p "  Is this YOUR key, correctly copied? [y/N] " confirm
                if [[ "${confirm,,}" == "y" ]]; then
                    _loxprox_install_pubkey "$pasted" /root
                    ok "Public key installed at /root/.ssh/authorized_keys."
                    return 0
                fi
                ;;
            H) _loxprox_show_key_help ;;
            K) return 2 ;;
            A)
                error "Deploy aborted by user. SSH config unchanged."
                error "Re-run: sudo bash deploy.sh --finalize-ssh   (after installing a key)"
                exit 1
                ;;
            *) warn "Unknown choice: ${choice:-<empty>}" ;;
        esac
    done
}

# True (0) for a login shell — sshd refuses accounts whose shell is
# nologin/false (or empty), so they never count as a way in.
_loxprox_is_login_shell() {
    case "$1" in
        ""|*/nologin|*/false) return 1 ;;
        *) return 0 ;;
    esac
}

# True (0) if account $1 has a password sudo (or SSH SOFT mode) can check:
# a shadow hash that is neither empty nor locked ('!…') nor disabled ('*…').
_loxprox_has_usable_password() {
    local hash
    hash=$(getent shadow "$1" 2>/dev/null | cut -d: -f2)
    case "$hash" in
        ""|'!'*|'*'*) return 1 ;;
        *) return 0 ;;
    esac
}

# True (0) if account $1 can become root: a member of sudo, or of wheel /
# admin where those groups exist (id -nG: primary + supplementary groups),
# AND sudo can actually let it in — a usable password, or a NOPASSWD: ALL
# rule. Group membership alone is not enough (release review 2026-11-21): an
# account made with `adduser --disabled-password` is in sudo but never gets
# past sudo's password prompt, so PermitRootLogin no would lock root out.
_loxprox_user_can_sudo() {
    local groups rules
    groups=" $(id -nG "$1" 2>/dev/null) "
    [[ "$groups" == *" sudo "* || "$groups" == *" wheel "* || "$groups" == *" admin "* ]] || return 1
    command -v sudo >/dev/null 2>&1 || return 1
    _loxprox_has_usable_password "$1" && return 0
    # Capture first: grep -q on the right of a pipe can turn a match into a
    # SIGPIPE miss under pipefail.
    rules=$(sudo -n -l -U "$1" 2>/dev/null) || true
    grep -qE 'NOPASSWD: *ALL' <<<"$rules"
}

# True (0) if one of the plain account names in $2 can still log in AND
# become root under SSH mode $1 — AllowUsers keeps every account it does not
# list out, root included (release review 2026-11-21). HARD: a key is the
# only way in; SOFT: a key or a usable password. root counts when listed and
# it can log in itself: a key in LOXPROX_ROOT_AUTH_KEYS (SOFT: or a usable
# password — a locked root password plus AllowUsers root is a lockout).
_loxprox_allow_list_keeps_admin() {
    local mode="$1" u ent home
    for u in $2; do
        if [[ "$u" == "root" ]]; then
            grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$LOXPROX_ROOT_AUTH_KEYS" 2>/dev/null && return 0
            [[ "$mode" == "soft" ]] && _loxprox_has_usable_password root && return 0
            continue
        fi
        ent=$(getent passwd "$u" 2>/dev/null) || continue
        _loxprox_is_login_shell "${ent##*:}" || continue
        _loxprox_user_can_sudo "$u" || continue
        home=$(cut -d: -f6 <<<"$ent")
        grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$home/.ssh/authorized_keys" 2>/dev/null && return 0
        [[ "$mode" == "soft" ]] && _loxprox_has_usable_password "$u" && return 0
    done
    return 1
}

# True (0) if a non-root account (uid >= 1000) with a login shell has a
# parseable authorized key. $1 (optional): only these users. $2 = "sudo":
# the account must also be able to become root — the precondition for
# PermitRootLogin no (otherwise nobody could administer the box over SSH).
_loxprox_has_user_authorized_key() {
    local only="${1:-}" need="${2:-}" user uid home shell f
    while IFS=: read -r user _ uid _ _ home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= 1000 )) || continue
        [[ "$user" != "nobody" && -d "$home" ]] || continue
        _loxprox_is_login_shell "$shell" || continue
        [[ -z "$only" || " $only " == *" $user "* ]] || continue
        [[ "$need" != "sudo" ]] || _loxprox_user_can_sudo "$user" || continue
        f="$home/.ssh/authorized_keys"
        [[ -f "$f" ]] && grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$f" 2>/dev/null && return 0
    done < "$LOXPROX_PASSWD_FILE"
    return 1
}

# 2026-10: the AllowUsers line for SSH_ALLOW_USERS, or nothing when it is
# empty. Lockout guard: at least one listed plain user name must exist with a
# login shell — and, in HARD mode, a key — and one listed account must be able
# to log in and become root (2026-11), or the line is left out (and said so).
# user@host patterns pass through to sshd unchecked.
_loxprox_ssh_allow_users_line() {
    local mode="$1" tok plain="" ent
    local -a toks=()
    read -r -a toks <<<"$SSH_ALLOW_USERS"
    (( ${#toks[@]} > 0 )) || return 0
    for tok in "${toks[@]}"; do
        [[ "$tok" == *[@*?]* ]] && continue
        ent=$(getent passwd "$tok" 2>/dev/null) || continue
        _loxprox_is_login_shell "${ent##*:}" && plain+=" $tok"
    done
    if [[ -z "$plain" ]]; then
        warn "SSH_ALLOW_USERS names no existing account with a login shell — AllowUsers NOT written (it would lock everyone out)." >&2
        return 0
    fi
    if [[ "$mode" == "hard" ]] && ! _loxprox_has_user_authorized_key "$plain" \
            && ! { [[ " $plain " == *" root "* ]] && grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$LOXPROX_ROOT_AUTH_KEYS" 2>/dev/null; }; then
        warn "No account in SSH_ALLOW_USERS has an authorized key — AllowUsers NOT written (key-only login would lock everyone out)." >&2
        return 0
    fi
    if ! _loxprox_allow_list_keeps_admin "$mode" "$plain"; then
        warn "No account in SSH_ALLOW_USERS can both log in and become root (sudo/wheel/admin with a usable password or NOPASSWD, plus $([[ "$mode" == hard ]] && echo "a key" || echo "a key or password")) — AllowUsers NOT written (it would lock administration out)." >&2
        return 0
    fi
    printf 'AllowUsers %s\n' "${toks[*]}"
}

_loxprox_write_hard_ssh_drop_in() {
    local drop="$SSHD_DROPIN" root_login="no" allow only="" t
    local -a toks=()
    allow=$(_loxprox_ssh_allow_users_line hard)
    # With AllowUsers written, only the listed accounts can log in at all.
    if [[ -n "$allow" ]]; then
        read -r -a toks <<<"$SSH_ALLOW_USERS"
        for t in "${toks[@]}"; do
            [[ "$t" == *[@*?]* ]] || only+=" $t"
        done
    fi
    # 2026-10: root logs in by key no more — admin access is a user account +
    # sudo. Exception, so this can never lock a box out: unless an account
    # that can log in (key, login shell, allowed) can also become root (sudo /
    # wheel / admin), prohibit-password stays, with a warning — e.g. root's
    # key is the only one (the interactive key prompt installs into /root).
    if ! _loxprox_has_user_authorized_key "$only" sudo; then
        root_login="prohibit-password"
        warn "No sudo-capable account with an SSH key (and a login shell${only:+, in SSH_ALLOW_USERS}) — keeping 'PermitRootLogin prohibit-password' (no lockout)."
        warn "  Add your key to a sudo user's ~/.ssh/authorized_keys, re-run: sudo bash deploy.sh --finalize-ssh"
        command -v sudo >/dev/null 2>&1 || warn "  sudo is not installed, so no account can become root that way (apt-get install sudo)."
    fi
    mkdir -p "$(dirname "$drop")"
    backup_file "$drop"
    cat > "$drop" <<EOF
# LoxProx — CIS Debian 12 §5.2 SSH hardening (HARD mode)
# Generated by deploy.sh — do not edit by hand.
Protocol 2
LogLevel VERBOSE
MaxAuthTries 4
# 2026-10: "no" — admin access is a user account + sudo. H5's
# "prohibit-password" remains only while root's key is the only key here.
PermitRootLogin ${root_login}
${allow:-# AllowUsers: not written (SSH_ALLOW_USERS empty, or refused as a lockout — see the deploy log)}
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
Banner none
EOF
    chmod 0644 "$drop"
}

_loxprox_write_soft_ssh_drop_in() {
    local drop="$SSHD_DROPIN" allow
    allow=$(_loxprox_ssh_allow_users_line soft)
    mkdir -p "$(dirname "$drop")"
    backup_file "$drop"
    # PermitRootLogin stays yes here: with no key anywhere, a root password may
    # be the box's only way in. HARD mode (--finalize-ssh) turns it off.
    cat > "$drop" <<EOF
# LoxProx — SOFT SSH hardening (password auth STILL ENABLED).
# Re-run \`sudo bash deploy.sh --finalize-ssh\` after installing an
# authorized_keys entry to swap this for the HARD profile.
Protocol 2
LogLevel VERBOSE
MaxAuthTries 4
PermitRootLogin yes
${allow:-# AllowUsers: not written (SSH_ALLOW_USERS empty, or refused as a lockout — see the deploy log)}
PermitEmptyPasswords no
PasswordAuthentication yes
PubkeyAuthentication yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
EOF
    chmod 0644 "$drop"
    mkdir -p /var/lib/loxprox && chmod 0750 /var/lib/loxprox
    touch /var/lib/loxprox/ssh-keys-missing
}

_loxprox_install_ssh_motd_nag() {
    install -d -m 0755 /etc/update-motd.d
    cat > /etc/update-motd.d/99-loxprox-ssh-warn <<'MOTD'
#!/bin/sh
# LoxProx — login warning while password auth is still on.
[ -f /var/lib/loxprox/ssh-keys-missing ] || exit 0
RED=$(printf '\033[1;31m'); NC=$(printf '\033[0m')
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
printf '%s\n' "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
printf '%s\n' "  ⚠  LOXPROX — SSH PASSWORD AUTH IS STILL ENABLED"
printf '%s\n' ""
printf '%s\n' "  No authorized_keys was present when deploy ran. Fix it NOW:"
printf '%s\n' "    1. On your workstation:  ssh-keygen -t ed25519"
printf '%s\n' "    2.                       ssh-copy-id root@${IP:-this-gateway}"
printf '%s\n' "    3. On this gateway:      sudo bash /opt/loxprox/deploy/deploy.sh --finalize-ssh"
printf '%s\n' "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
MOTD
    chmod 0755 /etc/update-motd.d/99-loxprox-ssh-warn
}

_loxprox_remove_ssh_motd_nag() {
    rm -f /etc/update-motd.d/99-loxprox-ssh-warn /var/lib/loxprox/ssh-keys-missing
}

setup_ssh_hardening() {
    banner "SSH Daemon Hardening (CIS §5.2)"

    mkdir -p /var/lib/loxprox && chmod 0750 /var/lib/loxprox

    local mode="hard"
    if ! _loxprox_has_authorized_key; then
        warn "No SSH authorized_keys found anywhere on this gateway."
        if [[ -t 0 && -t 1 ]]; then
            if _loxprox_interactive_collect_pubkey; then
                mode="hard"
            else
                mode="soft"
            fi
        else
            warn "Non-interactive deploy (no tty) — applying SOFT hardening so the box stays reachable."
            mode="soft"
        fi
    fi

    # Defensive re-check: if we plan to go hard, keys MUST be present.
    if [[ "$mode" == "hard" ]] && ! _loxprox_has_authorized_key; then
        error "Internal error: hard hardening selected but no key present after collection. Falling back to SOFT."
        mode="soft"
    fi

    if [[ "$mode" == "hard" ]]; then
        _loxprox_write_hard_ssh_drop_in
        _loxprox_remove_ssh_motd_nag
    else
        _loxprox_write_soft_ssh_drop_in
        _loxprox_install_ssh_motd_nag
    fi

    # Validated before the reload. 2026-10: a rejected drop-in is replaced by
    # the one this run found (not just deleted — that dropped every hardening
    # line and left sshd on its password-auth defaults).
    if ! sshd -t 2>>"$LOG_FILE"; then
        error "sshd -t failed with the new drop-in; reverting."
        if [[ -f "$BACKUP_DIR/files$SSHD_DROPIN" ]]; then
            cp -a "$BACKUP_DIR/files$SSHD_DROPIN" "$SSHD_DROPIN"
        else
            rm -f "$SSHD_DROPIN"
        fi
        return 1
    fi

    systemctl reload ssh 2>>"$LOG_FILE" || systemctl reload sshd 2>>"$LOG_FILE" || true

    if [[ "$mode" == "hard" ]]; then
        ok "SSH HARD-hardened (key-only, PermitRootLogin $(awk '$1 == "PermitRootLogin" {print $2}' "$SSHD_DROPIN"), VERBOSE log)."
        ok "  Verify from a SECOND terminal before logging out:  ssh <your-user>@<gateway>"
    else
        warn "SSH SOFT-hardened — password auth is STILL ENABLED."
        warn "  Login banner will nag every session until you fix it."
        warn "  From your workstation:   ssh-copy-id root@<gateway>"
        warn "  Then on this gateway:    sudo bash deploy.sh --finalize-ssh"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
# Unattended upgrades
# ═══════════════════════════════════════════════════════════════════════════════

setup_unattended_upgrades() {
    banner "Unattended Upgrades"

    _loxprox_pkg_installed unattended-upgrades || _loxprox_apt install -y unattended-upgrades

    local auto_conf
    auto_conf="$(dirname "$UNATTENDED_UPGRADES_CONF")/20auto-upgrades"
    mkdir -p "$(dirname "$UNATTENDED_UPGRADES_CONF")"
    backup_file "$UNATTENDED_UPGRADES_CONF"
    cat > "$UNATTENDED_UPGRADES_CONF" <<EOF
// LoxProx — generated by deploy.sh on $(date -Iseconds); edits are replaced.
// 2026-10: Origins-Pattern by codename + label. The old Allowed-Origins form
// "\${distro_id}:\${distro_codename}-security" matches the ARCHIVE, and since
// trixie's release bookworm's security archive is "oldstable-security" —
// nothing matched and security updates silently stopped. Codename + label
// do not change when a release becomes oldstable. The CrowdSec repository
// (origin packagecloud.io/crowdsec/crowdsec, label crowdsec) is deliberately
// absent: its upgrades are staged by hand.
Unattended-Upgrade::Origins-Pattern {
    "origin=Debian,codename=\${distro_codename},label=Debian";
    "origin=Debian,codename=\${distro_codename}-security,label=Debian-Security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
Unattended-Upgrade::Automatic-Reboot-Time "${AUTOREBOOT_TIME}";
EOF

    cat > "$auto_conf" <<EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

    systemctl enable --now unattended-upgrades
    ok "Unattended upgrades enabled — auto-reboot at ${AUTOREBOOT_TIME} for kernel patches."
}

# ═══════════════════════════════════════════════════════════════════════════════
# auditd
# ═══════════════════════════════════════════════════════════════════════════════

setup_auditd() {
    banner "auditd (System Call Auditing)"

    _loxprox_pkg_installed auditd || _loxprox_apt install -y auditd audispd-plugins

    mkdir -p "$(dirname "$AUDIT_RULES_FILE")"
    cat > "$AUDIT_RULES_FILE" <<EOF
# LoxProx — audit rules
# Generated by deploy.sh on $(date -Iseconds)

# Sensitive config changes
-w /etc/nginx/           -p wa -k nginx_config
-w /etc/crowdsec/        -p wa -k crowdsec_config
-w /etc/nftables.conf    -p wa -k firewall_config
-w /etc/ssh/sshd_config  -p wa -k sshd_config

# LoxProx's own state (2026-10). Expected noise: every deploy rewrites
# config.env/VERSION and the scripts under /opt/loxprox (incl. the persisted
# deploy source), the panel writes deploy.conf (+ .bak copies), and acme.sh
# renewals rewrite /etc/loxprox/tls/ — an event outside those windows is the
# signal. /opt/loxprox holds root-run cron/timer scripts (persistence vector).
-w /etc/loxprox/         -p wa -k loxprox_config
-w /etc/apparmor.d/      -p wa -k apparmor_config
-w /opt/loxprox/         -p wa -k loxprox_scripts

# Auth-related files
-w /etc/passwd           -p wa -k auth
-w /etc/shadow           -p wa -k auth
-w /etc/sudoers          -p wa -k auth
-w /etc/sudoers.d/       -p wa -k auth

# Privilege escalation
-w /usr/bin/sudo         -p x  -k priv_esc
-w /bin/su               -p x  -k priv_esc

# Cron changes
-w /etc/cron.d/          -p wa -k cron
-w /var/spool/cron/      -p wa -k cron

# Persistence: LD_PRELOAD hijacking (T1574.006)
-w /etc/ld.so.preload    -p wa -k persistence_ld
-w /etc/ld.so.conf       -p wa -k persistence_ld
-w /etc/ld.so.conf.d/    -p wa -k persistence_ld

# Persistence: systemd unit drops (T1543.002)
-w /etc/systemd/system/      -p wa -k persistence_systemd
-w /lib/systemd/system/      -p wa -k persistence_systemd
-w /usr/lib/systemd/system/  -p wa -k persistence_systemd

# Persistence: shell init (T1546.004)
-w /etc/profile          -p wa -k persistence_shell
-w /etc/profile.d/       -p wa -k persistence_shell
-w /etc/bash.bashrc      -p wa -k persistence_shell
-w /root/.bashrc         -p wa -k persistence_shell
-w /root/.bash_profile   -p wa -k persistence_shell
-w /root/.profile        -p wa -k persistence_shell

# Persistence: SSH backdoor keys (T1098.004)
# /home/<user>/.ssh/ paths are added in setup_auditd post-step below for any
# real user accounts that exist at deploy time.
-w /root/.ssh/           -p wa -k persistence_ssh

# Persistence: scheduled-task drops (T1053.003) — periodic cron dirs
-w /etc/cron.hourly/     -p wa -k persistence_cron
-w /etc/cron.daily/      -p wa -k persistence_cron
-w /etc/cron.weekly/     -p wa -k persistence_cron
-w /etc/cron.monthly/    -p wa -k persistence_cron
-w /etc/anacrontab       -p wa -k persistence_cron
EOF

    # Append per-user .ssh watches for non-root accounts present on the box.
    # Done dynamically so freshly created accounts get covered on subsequent
    # deploys (idempotent — augenrules dedupes identical -w lines).
    local rules_file="$AUDIT_RULES_FILE"
    while IFS=: read -r user _ uid _ _ home _; do
        [[ "$uid" -ge 1000 ]] || continue
        [[ -d "$home" ]] || continue
        [[ "$user" == "nobody" ]] && continue
        if ! grep -q "^-w ${home}/.ssh/ " "$rules_file"; then
            echo "-w ${home}/.ssh/           -p wa -k persistence_ssh" >> "$rules_file"
        fi
    done < /etc/passwd

    augenrules --load 2>/dev/null || service auditd restart
    systemctl enable auditd
    ok "auditd enabled with gateway-specific rules."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Log rotation
# ═══════════════════════════════════════════════════════════════════════════════

setup_logrotate() {
    banner "Log Rotation"
    backup_file "$LOGROTATE_CONF"
    mkdir -p "$(dirname "$LOGROTATE_CONF")"

    # 2026-10: the access log and the two class logs are kept 90 days — the
    # forensic window for an offence history that now spans a year. Named
    # explicitly: the old loxone-*.log glob would claim loxone-access.log a
    # second time (logrotate then skips the file).
    cat > "$LOGROTATE_CONF" <<EOF
/var/log/nginx/loxone-access.log
/var/log/nginx/loxprox-trap.log
/var/log/nginx/loxprox-trap-hosts.log
/var/log/nginx/loxprox-unknown.log {
    daily
    missingok
    rotate 90
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 \$(cat /var/run/nginx.pid)
    endscript
}
/var/log/nginx/loxone-error.log
/var/log/nginx/appsec-detections.log
/var/log/nginx/loxprox-tls.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 \$(cat /var/run/nginx.pid)
    endscript
}
EOF

    # 2026-10: LoxProx's own logs were never rotated (the monitor and network
    # watchdog logs reached tens of MB). One glob covers every writer:
    #   loxprox-monitor / -network-watchdog / -tunnel-watchdog  systemd append:
    #   loxprox-gui      systemd append: on a long-running service (fd held open)
    #   loxprox-cron     cron >>          loxprox-deploy   deploy.sh tee -a / >>
    # All of them write with O_APPEND, and the GUI never reopens its fd, so
    # copytruncate is the one strategy that is correct for every writer — the
    # rotated copy is taken, the live file truncated in place, and the next
    # append lands at offset 0. Nothing else on Debian matches
    # /var/log/loxprox-*.log, so this cannot collide with another stanza.
    backup_file "$LOXPROX_LOGROTATE_CONF"
    mkdir -p "$(dirname "$LOXPROX_LOGROTATE_CONF")"
    cat > "$LOXPROX_LOGROTATE_CONF" <<'EOF'
# LoxProx — rotation for /var/log/loxprox-*.log (generated by deploy.sh)
/var/log/loxprox-*.log {
    weekly
    maxsize 10M
    rotate 8
    missingok
    notifempty
    compress
    copytruncate
}
EOF
    chmod 0644 "$LOGROTATE_CONF" "$LOXPROX_LOGROTATE_CONF" 2>/dev/null || true

    _loxprox_yield_stock_nginx_logrotate
    ok "Logrotate: access/trap/unknown logs 90 days, error/AppSec logs 14 days; LoxProx logs weekly (or at 10 MB), 8 generations."
}

# 2026-10: the stock Debian /etc/logrotate.d/nginx rotates /var/log/nginx/*.log,
# which also matches the loxone-*.log and appsec-detections.log paths owned by
# LOGROTATE_CONF above. logrotate refuses a path claimed by two stanzas
# ("duplicate log entry … skipping"), skips the second file it parses, and the
# nightly logrotate.service fails — on the production gateway that froze
# /var/log/nginx/error.log for three months until it was narrowed by hand on
# 2026-08-30. Make that yield durable: the stock stanza keeps exactly the two
# files nothing else rotates. Only the untouched stock glob is rewritten; an
# already-narrowed or operator-edited file is left alone.
_loxprox_yield_stock_nginx_logrotate() {
    local stock="$NGINX_STOCK_LOGROTATE"
    [[ -f "$stock" ]] || return 0
    if ! grep -qE '^[[:space:]]*/var/log/nginx/\*\.log([[:space:]{]|$)' "$stock"; then
        return 0
    fi
    backup_file "$stock"
    # The scratch file must NOT live in /etc/logrotate.d: logrotate parses every
    # file there, so a leftover copy would itself be the duplicate stanza.
    local tmp
    tmp=$(mktemp -t loxprox-nginx-logrotate.XXXXXX) || return 1
    sed -E 's#^([[:space:]]*)/var/log/nginx/\*\.log([[:space:]{]|$)#\1/var/log/nginx/access.log /var/log/nginx/error.log\2#' \
        "$stock" > "$tmp"
    # Rewrite in place (cat >, not mv) so the conffile keeps its inode, mode and
    # owner — dpkg then treats it as a locally modified conffile on upgrades.
    if [[ -s "$tmp" ]] && cat "$tmp" > "$stock"; then
        rm -f "$tmp"
        info "Narrowed $stock to access.log + error.log (its catch-all glob collided with $LOGROTATE_CONF)."
        return 0
    fi
    rm -f "$tmp"
    warn "Could not narrow $stock — logrotate may report duplicate nginx log entries."
    return 1
}

# ═══════════════════════════════════════════════════════════════════════════════
# journald size cap (2026-10)
# ═══════════════════════════════════════════════════════════════════════════════
# journald's default ceiling is 10% of the filesystem (up to 4 GB) — 1.3 GB of
# a 14 GB gateway disk in practice. The drop-in caps the persistent journal;
# journald enforces the cap (vacuums archived files) when it starts. The
# restart happens only when the drop-in content changed, so a re-deploy does
# not bounce journald for nothing. Restarting systemd-journald is safe: stdout
# streams of running services are kept in systemd's fd store.

setup_journald() {
    banner "journald size cap"
    local desired
    desired="# LoxProx — persistent journal size cap (generated by deploy.sh)
[Journal]
SystemMaxUse=${JOURNALD_SYSTEM_MAX_USE}
"
    _loxprox_mkdir_mode 0755 "$(dirname "$JOURNALD_DROPIN")" || { error "Cannot create $(dirname "$JOURNALD_DROPIN")."; return 1; }
    if [[ -f "$JOURNALD_DROPIN" ]] && [[ "$(cat "$JOURNALD_DROPIN")"$'\n' == "$desired" ]]; then
        chmod 0644 "$JOURNALD_DROPIN"
        ok "journald cap already SystemMaxUse=${JOURNALD_SYSTEM_MAX_USE} ($JOURNALD_DROPIN) — no restart."
        return 0
    fi
    backup_file "$JOURNALD_DROPIN"
    printf '%s' "$desired" > "$JOURNALD_DROPIN"
    chmod 0644 "$JOURNALD_DROPIN"
    if ! systemctl restart systemd-journald; then
        error "systemd-journald did not restart with $JOURNALD_DROPIN — the cap is not active yet."
        return 1
    fi
    ok "journald capped at SystemMaxUse=${JOURNALD_SYSTEM_MAX_USE} ($JOURNALD_DROPIN); journald restarted."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Optional alerting
# ═══════════════════════════════════════════════════════════════════════════════

setup_alerting() {
    if [[ -z "$ALERT_EMAIL" ]]; then
        info "No ALERT_EMAIL set — skipping mail alerting."
        return
    fi

    banner "Mail Alerting"
    command -v mail &>/dev/null || _loxprox_apt install -y mailutils bsd-mailx

    # Cron writes /var/lib/loxprox/last-error-count; create the dir up front so
    # alerting works on a pristine host even before setup_security_monitoring runs.
    mkdir -p /var/lib/loxprox
    chmod 0750 /var/lib/loxprox

    cat > "$LOXPROX_ALERT_CRON_FILE" <<EOF
*/15 * * * * root prev=\$(cat /var/lib/loxprox/last-error-count 2>/dev/null || echo 0); curr=\$(wc -l < /var/log/nginx/loxone-error.log 2>/dev/null || echo 0); echo "\$curr" > /var/lib/loxprox/last-error-count; [ \$((curr - prev)) -gt 100 ] && echo "High error rate: \$((curr - prev)) new errors in 15 min" | mail -s "Loxone Gateway Alert" "$ALERT_EMAIL"
EOF
    ok "Alerting → $ALERT_EMAIL"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Security Monitor + Backup + Progressive Ban (cron + systemd timer)
# ═══════════════════════════════════════════════════════════════════════════════
# Installs:
#   /opt/loxprox/gateway-monitor.sh       (systemd timer, 60s)
#   /opt/loxprox/gateway-backup.sh        (cron, daily 02:00)
#   /opt/loxprox/geoip-block.sh           (cron, daily 03:00)
#   /opt/loxprox/progressive-ban.py       (cron, every 15 min, under flock)
#   /opt/loxprox/hub-refresh.sh           (cron, daily 04:30; replaces the
#                                          package's crowdsec-hubupdate.timer,
#                                          which is masked)
#   /opt/loxprox/discord-alert.sh         (alert dispatcher)
# ═══════════════════════════════════════════════════════════════════════════════

setup_security_monitoring() {
    banner "Security Monitoring (monitor + backup + progressive ban)"

    local install_dir="$LOXPROX_INSTALL_DIR"
    local src_dir="${SCRIPT_DIR:-.}"
    mkdir -p "$install_dir"

    # 2026-10: the monitor's session alert resolves ASNs with mmdblookup (the
    # GeoLite2 files CrowdSec already ships); jq parses every cscli JSON. Both
    # are hard dependencies of the new checks.
    local pkg
    for pkg in mmdb-bin jq; do
        _loxprox_pkg_installed "$pkg" || _loxprox_apt install -y "$pkg" >/dev/null \
            || warn "$pkg install failed — the monitor's checks that need it stay degraded."
    done

    # Copy the six scripts that cron and the monitor timer drive
    local f
    for f in \
        "$src_dir/progressive-ban.py" \
        "$src_dir/security-monitoring/gateway-monitor.sh" \
        "$src_dir/security-monitoring/gateway-backup.sh" \
        "$src_dir/security-monitoring/geoip-block.sh" \
        "$src_dir/security-monitoring/hub-refresh.sh" \
        "$src_dir/security-monitoring/discord-alert.sh"
    do
        if [[ -f "$f" ]]; then
            _loxprox_install_script "$f" "$install_dir/$(basename "$f")"
            info "Installed: $install_dir/$(basename "$f")"
        else
            warn "Missing source: $f — skipping"
        fi
    done

    # Monitor systemd timer (60s cycle)
    _loxprox_unlink_unit_symlink "$SYSTEMD_UNIT_DIR/loxprox-monitor.service"
    _loxprox_unlink_unit_symlink "$SYSTEMD_UNIT_DIR/loxprox-monitor.timer"
    cat > "$SYSTEMD_UNIT_DIR/loxprox-monitor.service" <<'EOF'
[Unit]
Description=LoxProx Gateway Monitor
After=network.target nginx.service crowdsec.service

[Service]
Type=oneshot
ExecStart=/opt/loxprox/gateway-monitor.sh
StandardOutput=append:/var/log/loxprox-monitor.log
StandardError=append:/var/log/loxprox-monitor.log
EOF

    cat > "$SYSTEMD_UNIT_DIR/loxprox-monitor.timer" <<'EOF'
[Unit]
Description=Run LoxProx Gateway Monitor every 60 seconds

[Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now loxprox-monitor.timer

    _loxprox_write_security_cron
    # Make cron re-read /etc/cron.d now instead of within the next minute, so
    # a file it rejects is in the journal before health_check looks for it.
    _loxprox_cron_reload

    local cron_file cron_bad=0
    for cron_file in "$LOXPROX_CRON_FILE" "$LOXPROX_ALERT_CRON_FILE"; do
        [[ -f "$cron_file" ]] || continue
        if ! _loxprox_cron_lint "$cron_file" >> "$LOG_FILE"; then
            error "$cron_file would be rejected by cron (details in $LOG_FILE)."
            cron_bad=1
        fi
    done
    (( cron_bad == 0 )) || return 1

    # Only now: hub-refresh.sh is installed and cron accepts its schedule.
    _loxprox_mask_package_hubupdate

    ok "Security monitor (60s), daily backup, daily GeoIP, progressive ban (15min, flock), daily hub refresh installed."
}

# Single cron file for all periodic jobs.
#
# 2026-10 (HIGH): this file carried a bare `MAILTO=` from v1.3.0 (commit
# 9bc2fe3, 2026-05-18) on. Debian's cron does not read an assignment with an
# empty value as an environment line; it parses it as a job, fails with
# "bad minute", and IGNORES THE WHOLE FILE ("Syntax error, this crontab file
# will be ignored"). Progressive ban, the daily backup and the GeoIP refresh
# silently never ran. An empty value must be quoted: MAILTO="".
_loxprox_write_security_cron() {
    mkdir -p "$(dirname "$LOXPROX_CRON_FILE")"
    cat > "$LOXPROX_CRON_FILE" <<'EOF'
# LoxProx security automation
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=""

# Progressive ban escalation — extend repeat offenders every 15 min. flock -n:
# a run still busy with a year of alert history makes the next one skip
# instead of a second copy rewriting the same decisions.
*/15 * * * * root flock -n /run/loxprox-progressive-ban.lock /opt/loxprox/progressive-ban.py >> /var/log/loxprox-cron.log 2>&1

# Daily config backup
0 2 * * * root /opt/loxprox/gateway-backup.sh >> /var/log/loxprox-cron.log 2>&1

# Daily GeoIP blocklist refresh (IPv4 + IPv6; the script reads config.env)
0 3 * * * root /opt/loxprox/geoip-block.sh >> /var/log/loxprox-cron.log 2>&1

# Daily CrowdSec hub refresh (04:30): every installed hub item upgraded
# (never --force), behind a verified snapshot and an automatic rollback. The
# package's own nightly crowdsec-hubupdate.timer is masked.
30 4 * * * root /opt/loxprox/hub-refresh.sh >> /var/log/loxprox-cron.log 2>&1
EOF
    chmod 644 "$LOXPROX_CRON_FILE"
}

# 2026-10: the CrowdSec package ships and enables crowdsec-hubupdate.timer
# (daily, around midnight). It runs `cscli hub update`, then `cscli hub
# upgrade` and a reload: EVERY installed hub item upgraded unattended, with no
# snapshot and no rollback. AppSec fails closed: a crowdsec that does not come
# back after an upgrade means a 500 for every request. hub-refresh.sh is the
# only unattended hub update: the same daily upgrade of every installed item
# (maintainer decision 2026-10-19: "all rules, with rollback"), behind a
# verified snapshot and an automatic rollback, so the package timer is
# masked. It is masked only after hub-refresh.sh is installed and cron
# accepts its schedule, so the rules always keep one refresh path. A unit
# that does not exist (another package version, a container without
# systemd) is not an error. The package's postinst runs
# `systemctl enable --now` on the timer with `|| true`, which a mask refuses;
# every deploy re-applies the mask and test-gateway.sh checks it.
# The timer is stopped BEFORE it is masked: `mask --now` masks and reloads
# first, so a running timer loses its unit ("Unit to trigger vanished") and
# ends in the failed state (systemd 252), which a 0-failed-units check flags.
_loxprox_mask_package_hubupdate() {
    local unit="$CROWDSEC_HUBUPDATE_TIMER" state
    if [[ ! -x "$LOXPROX_INSTALL_DIR/hub-refresh.sh" ]]; then
        warn "$LOXPROX_INSTALL_DIR/hub-refresh.sh is not installed — $unit left as it is."
        return 0
    fi
    # An unknown unit prints nothing or "not-found", depending on the systemd
    # version; a masked one prints "masked" (both with a non-zero status).
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case "$state" in
        ""|not-found)
            info "$unit not present — nothing to mask."
            return 0 ;;
    esac
    # Idempotent: stopping a stopped and masking a masked unit change nothing.
    # reset-failed clears any failed state a stop or an earlier mask left.
    systemctl stop "$unit" >>"$LOG_FILE" 2>&1 || true
    if systemctl mask "$unit" >>"$LOG_FILE" 2>&1 \
            && [[ "$(systemctl is-enabled "$unit" 2>/dev/null)" == "masked" ]]; then
        systemctl reset-failed "$unit" 2>/dev/null || true
        info "$unit masked (was: $state) — hub-refresh.sh is the only unattended hub update."
    else
        warn "Could not mask $unit — CrowdSec's package keeps upgrading EVERY hub item nightly, without snapshot or rollback."
        warn "  Mask it by hand: sudo systemctl stop $unit && sudo systemctl mask $unit"
    fi
    return 0
}

# Restart cron so it parses /etc/cron.d immediately (cron.service runs with
# KillMode=process on Debian — jobs already running are not killed). Without
# it, cron picks the change up on its next minute tick, which can be after
# health_check has already looked.
_loxprox_cron_reload() {
    systemctl restart cron 2>>"$LOG_FILE" \
        || warn "Could not restart cron — it re-reads /etc/cron.d within a minute anyway."
}

# Static check of a system crontab (/etc/cron.d format) for the two mistakes
# that make Debian's cron drop the entire file: an environment assignment with
# an empty unquoted value, and a job line that is not "5 time fields + user +
# command" (or "@keyword user command"). Prints one line per problem; returns
# 1 if there was any.
_loxprox_cron_lint() {
    local file="$1" n=0 bad=0 line trimmed name value i
    local -a fields=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        n=$((n + 1))
        trimmed="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
        if [[ "$trimmed" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=(.*)$ ]]; then
            name="${BASH_REMATCH[1]}"
            value="${BASH_REMATCH[2]}"
            value="${value#"${value%%[![:space:]]*}"}"
            if [[ -z "$value" ]]; then
                printf '%s:%d: bare %s= — cron reads it as a job line and ignores the file; write %s=""\n' \
                    "$file" "$n" "$name" "$name"
                bad=1
            fi
            continue
        fi
        read -r -a fields <<<"$trimmed"
        if [[ "${fields[0]}" == @* ]]; then
            if (( ${#fields[@]} < 3 )); then
                printf '%s:%d: @keyword job needs a user and a command\n' "$file" "$n"
                bad=1
            fi
            continue
        fi
        if (( ${#fields[@]} < 7 )); then
            printf '%s:%d: job line needs 5 time fields + user + command (has %d fields)\n' \
                "$file" "$n" "${#fields[@]}"
            bad=1
            continue
        fi
        for i in 0 1 2 3 4; do
            # minute/hour/day-of-month: numeric specs only; month/day-of-week
            # may also use names (jan, mon, ...).
            if { (( i < 3 )) && [[ ! "${fields[$i]}" =~ ^[0-9*/,-]+$ ]]; } \
                || [[ ! "${fields[$i]}" =~ ^[0-9A-Za-z*/,-]+$ ]]; then
                printf '%s:%d: time field %d (%s) is not a cron time spec\n' \
                    "$file" "$n" "$((i + 1))" "${fields[$i]}"
                bad=1
                break
            fi
        done
    done < "$file"
    return "$bad"
}

# Echoes the syntax errors cron itself has logged for $1 since the file was
# last modified — cron only re-reads a file after its mtime changes (or on a
# restart, which is also after the mtime), so anything in that window is about
# the content on disk now, and a stale error about an older version can never
# fail a fixed file. Debian's cron logs a rejected /etc/cron.d/<name> as
#     Error: bad minute; while reading /etc/cron.d/<name>
#     (*system*<name>) ERROR (Syntax error, this crontab file will be ignored)
# Returns 0 when it found any, 1 when there are none (or no journal to ask).
_loxprox_cron_journal_errors() {
    local file="$1" name name_re since out
    [[ -f "$file" ]] || return 1
    command -v journalctl >/dev/null 2>&1 || return 1
    name=$(basename "$file")
    name_re="${name//./[.]}"
    since=$(stat -c %Y "$file" 2>/dev/null) || return 1
    # || true: no match is the healthy case and must not trip pipefail.
    out=$(journalctl -u cron --since "@${since}" -o cat --no-pager -q 2>/dev/null \
          | grep -E -e "\(\*system\*${name_re}\) ERROR" \
                    -e "while reading /etc/cron[.]d/${name_re}\$") || true
    [[ -n "$out" ]] || return 1
    printf '%s\n' "$out"
}

# health_check / test hook: both LoxProx cron files must lint clean and must
# not have been rejected by cron since they were last written.
_loxprox_check_cron_files() {
    local file rc=0 file_rc problems
    for file in "$LOXPROX_CRON_FILE" "$LOXPROX_ALERT_CRON_FILE"; do
        [[ -f "$file" ]] || continue
        file_rc=0
        if ! problems=$(_loxprox_cron_lint "$file"); then
            error "$file is malformed — cron ignores the WHOLE file:"
            error "  ${problems//$'\n'/$'\n'  }"
            file_rc=1
        fi
        if problems=$(_loxprox_cron_journal_errors "$file"); then
            error "cron rejected $file since it was last written (journalctl -u cron):"
            error "  ${problems//$'\n'/$'\n'  }"
            file_rc=1
        fi
        if (( file_rc == 0 )); then
            ok "cron accepts $file"
        else
            rc=1
        fi
    done
    if [[ ! -f "$LOXPROX_CRON_FILE" ]]; then
        error "$LOXPROX_CRON_FILE missing — progressive ban, backup and GeoIP refresh are not scheduled."
        rc=1
    fi
    return "$rc"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Network Stack Watchdog
# ═══════════════════════════════════════════════════════════════════════════════
# Installs a self-healing monitor that detects network-layer failures
# (dhclient death-spiral, kernel routing corruption, etc.) and attempts
# recovery via service restart or automatic reboot. See RUNDOWN.md for
# full transparency documentation.
# ═══════════════════════════════════════════════════════════════════════════════

# 2026-10 (reboot-loop guard): in TLS mode the Host/SNI gate answers a request
# for 127.0.0.1 with 444 — which is exactly what the network watchdog an
# EARLIER deploy installed sends (plain http://127.0.0.1:1080/), and what it
# reads as "nginx is dead": heal, restart networking, reboot — mid-deploy.
# Its timer is DISABLED (not just stopped — a stopped-but-enabled timer comes
# back at the next boot, e.g. unattended-upgrades' auto-reboot, and loops)
# before configure_nginx can activate the gate; setup_network_watchdog
# enables and starts it again once the new script and the config.env carrying
# TLS_DOMAIN are both in place. A run that dies in between leaves it disabled
# and says so on exit — never a reboot loop.
_LOXPROX_WATCHDOG_PAUSED=0
_loxprox_pause_network_watchdog() {
    if [[ "${ENABLE_TLS,,}" == "true" ]] || _loxprox_site_in_tls_mode; then
        if systemctl is-enabled --quiet network-watchdog.timer 2>/dev/null \
                || systemctl is-active --quiet network-watchdog.timer 2>/dev/null; then
            if systemctl disable --now network-watchdog.timer 2>/dev/null; then
                _LOXPROX_WATCHDOG_PAUSED=1
                trap '_loxprox_watchdog_paused_notice' EXIT
                info "Network watchdog disabled until its Host/SNI-aware version is installed (later in this run)."
            fi
        fi
    fi
    return 0
}

# EXIT trap while the watchdog is paused: a run that ends before
# setup_network_watchdog re-armed it (failed step, SIGHUP, stopped panel job)
# must not leave that silently.
_loxprox_watchdog_paused_notice() {
    (( _LOXPROX_WATCHDOG_PAUSED )) || return 0
    systemctl is-active --quiet network-watchdog.timer 2>/dev/null && return 0
    warn "network-watchdog → NOT ARMED: this deploy paused it and ended before re-arming it."
    warn "  Re-arm by re-running: sudo bash deploy.sh — not by starting the timer by hand: the installed"
    warn "  watchdog may predate the Host/SNI gate and would read the trap's 444 as an outage (reboot loop)."
}

setup_network_watchdog() {
    banner "Network Watchdog"

    local install_dir="$LOXPROX_INSTALL_DIR"
    local script_src="${SCRIPT_DIR:-.}/security-monitoring/network-watchdog.sh"
    local service_src="${SCRIPT_DIR:-.}/security-monitoring/network-watchdog.service"
    local timer_src="${SCRIPT_DIR:-.}/security-monitoring/network-watchdog.timer"
    local discord_src="${SCRIPT_DIR:-.}/security-monitoring/discord-alert.sh"

    mkdir -p "$install_dir"

    # Copy watchdog script
    if [[ -f "$script_src" ]]; then
        _loxprox_install_script "$script_src" "$install_dir/network-watchdog.sh"
        ok "Installed: $install_dir/network-watchdog.sh"
    else
        warn "network-watchdog.sh not found at $script_src — skipping watchdog install"
        return
    fi

    # Copy Discord alert script (watchdog depends on it)
    if [[ -f "$discord_src" ]]; then
        _loxprox_install_script "$discord_src" "$install_dir/discord-alert.sh"
        ok "Installed: $install_dir/discord-alert.sh"
    fi

    # Install systemd units
    if [[ -f "$service_src" && -f "$timer_src" ]]; then
        # deploy.sh copies its units into the unit dir (it never `systemctl
        # link`s them); a symlink found there is replaced by a real file.
        _loxprox_install_unit_file "$service_src" network-watchdog.service
        _loxprox_install_unit_file "$timer_src"   network-watchdog.timer
        systemctl daemon-reload
        systemctl enable network-watchdog.timer
        systemctl start network-watchdog.timer
        # Re-armed: the EXIT notice has nothing to say (if the start failed,
        # the flag stays and the notice reports it).
        systemctl is-active --quiet network-watchdog.timer 2>/dev/null && _LOXPROX_WATCHDOG_PAUSED=0
        ok "Network watchdog enabled (runs every 60s)"
        info "Disable any time: systemctl stop network-watchdog.timer"
        info "View logs: journalctl -u network-watchdog --since '10 minutes ago'"
    else
        warn "systemd unit files not found — timer not installed"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
# Persistent deploy source (2026-10)
# ═══════════════════════════════════════════════════════════════════════════════
# config.env used to record wherever the operator happened to run deploy.sh
# from — in practice /tmp/loxprox-src-<ver>, gone after the next reboot (/tmp
# is a tmpfs here) and invisible to the panel anyway (PrivateTmp). The panel's
# apply / renew-TLS buttons then refused with "deploy.sh path unknown".
#
# install_deploy_source() copies exactly what deploy.sh reads at run time into
# $LOXPROX_DEPLOY_DIR (root:root, 0750 dirs / no world access) and config.env
# records $LOXPROX_DEPLOY_DIR/deploy.sh. The copy is self-contained: SCRIPT_DIR
# resolves to it, so a re-run from there finds every file it needs.
#
# The set below is every SCRIPT_DIR-relative path deploy.sh opens (or names in
# an operator-facing message: set-static-ip.sh, deploy.conf.example).
# tests/test_ops_configs.py fails if deploy.sh starts reading a path that is
# not covered here.
_LOXPROX_DEPLOY_SOURCE_FILES=(
    deploy.sh
    progressive-ban.py
    apparmor/usr.sbin.nginx
    deploy.conf.example
    set-static-ip.sh
)
# Copied as whole trees: setup_gui installs gui/loxprox-gui.py + gui/static/,
# every file under security-monitoring/ is installed by one module or
# another (monitor, backup, GeoIP, Discord, network + tunnel watchdogs), and
# configure_crowdsec installs crowdsec/ (scenarios + acquisition).
_LOXPROX_DEPLOY_SOURCE_DIRS=(
    crowdsec
    gui
    security-monitoring
)

# version= / commit= lines for the source tree deploy.sh runs from: the
# VERSION file the release tarball carries, else `git describe`, else unknown.
_loxprox_source_version() {
    local src="${SCRIPT_DIR:-.}"
    if [[ -f "$src/VERSION" ]]; then
        cat "$src/VERSION"
    elif command -v git >/dev/null 2>&1 \
            && git -C "$src" rev-parse --git-dir >/dev/null 2>&1; then
        echo "version=$(git -C "$src" describe --tags --always --dirty 2>/dev/null || echo unknown)"
        echo "commit=$(git -C "$src" rev-parse --short HEAD 2>/dev/null || echo unknown)"
    else
        echo "version=unknown"
    fi
}

install_deploy_source() {
    banner "Deploy source — persistent copy"
    local dest="$LOXPROX_DEPLOY_DIR"

    # A re-run from the persisted copy (the panel's apply / renew) already IS
    # the current source. Never rewrite the tree the running bash reads from.
    if [[ -d "$dest" && "$SCRIPT_DIR" -ef "$dest" ]]; then
        LOXPROX_DEPLOY_SH="$dest/deploy.sh"
        ok "Running from the persisted copy ($dest) — left as is."
        return 0
    fi

    local rel missing=()
    for rel in "${_LOXPROX_DEPLOY_SOURCE_FILES[@]}"; do
        [[ -f "$SCRIPT_DIR/$rel" ]] || missing+=("$rel")
    done
    for rel in "${_LOXPROX_DEPLOY_SOURCE_DIRS[@]}"; do
        [[ -d "$SCRIPT_DIR/$rel" ]] || missing+=("$rel/")
    done
    if (( ${#missing[@]} > 0 )); then
        error "Source tree $SCRIPT_DIR is incomplete (missing: ${missing[*]}) — not persisting it."
        error "  config.env keeps pointing the panel at $LOXPROX_DEPLOY_SH"
        return 1
    fi

    local parent base
    parent=$(dirname "$dest")
    base=$(basename "$dest")
    mkdir -p "$parent"
    # The panel runs this copy as root: its parent must not be writable by
    # anyone else, or the whole tree could be swapped underneath it.
    local parent_mode parent_uid
    parent_mode=$(stat -c '%a' "$parent" 2>/dev/null) || parent_mode=""
    parent_uid=$(stat -c '%u' "$parent" 2>/dev/null) || parent_uid=""
    if [[ ! "$parent_mode" =~ ^[0-7]+$ ]]; then
        error "Cannot read the mode of $parent — not persisting the deploy source."
        return 1
    fi
    if (( 8#$parent_mode & 8#022 )); then
        error "$parent is group/world-writable (mode $parent_mode) — refusing to place root-run code there."
        return 1
    fi
    if [[ $EUID -eq 0 && "$parent_uid" != "0" ]]; then
        error "$parent is not owned by root (uid $parent_uid) — refusing to place root-run code there."
        return 1
    fi

    # Leftovers of an interrupted earlier run.
    rm -rf -- "$parent/.${base}.new."* "$parent/.${base}.old."* 2>/dev/null || true

    local stage
    stage=$(mktemp -d "$parent/.${base}.new.XXXXXX") || { error "Cannot create a staging directory in $parent."; return 1; }
    for rel in "${_LOXPROX_DEPLOY_SOURCE_FILES[@]}"; do
        mkdir -p "$stage/$(dirname "$rel")"
        if ! cp -p "$SCRIPT_DIR/$rel" "$stage/$rel"; then
            rm -rf -- "$stage"
            error "Copying $rel failed — the previous copy (if any) is unchanged."
            return 1
        fi
    done
    for rel in "${_LOXPROX_DEPLOY_SOURCE_DIRS[@]}"; do
        mkdir -p "$stage/$(dirname "$rel")"
        if ! cp -Rp "$SCRIPT_DIR/$rel" "$stage/$rel"; then
            rm -rf -- "$stage"
            error "Copying $rel/ failed — the previous copy (if any) is unchanged."
            return 1
        fi
    done
    # Keep the version readable from the copy, which has no .git: a later
    # re-run from it writes the same /etc/loxprox/VERSION as this run.
    _loxprox_source_version > "$stage/VERSION"

    chmod -R u=rwX,g=rX,o= "$stage"
    if [[ $EUID -eq 0 ]] && ! chown -R root:root "$stage"; then
        rm -rf -- "$stage"
        error "chown root:root failed on the staged copy — not installing it."
        return 1
    fi

    # Swap by rename, never by copying over the live tree: a deploy.sh that is
    # executing from the old copy keeps reading its (now unlinked) file, and
    # the panel only ever sees a complete old tree or a complete new one.
    local old=""
    if [[ -e "$dest" || -L "$dest" ]]; then
        old="$parent/.${base}.old.$$"
        if ! mv -T -- "$dest" "$old"; then
            rm -rf -- "$stage"
            error "Could not move the previous copy aside — left unchanged."
            return 1
        fi
    fi
    if ! mv -T -- "$stage" "$dest"; then
        error "Could not move the new copy into place at $dest."
        if [[ -n "$old" ]]; then
            mv -T -- "$old" "$dest" && warn "Previous copy restored at $dest."
        fi
        rm -rf -- "$stage"
        return 1
    fi
    if [[ -n "$old" ]]; then
        rm -rf -- "$old"
    fi

    LOXPROX_DEPLOY_SH="$dest/deploy.sh"
    ok "Deploy source persisted to $dest (root-only); the panel's apply/renew run $LOXPROX_DEPLOY_SH."
}

# ═══════════════════════════════════════════════════════════════════════════════
# Runtime config file (for scripts that need env vars after deploy)
# ═══════════════════════════════════════════════════════════════════════════════

write_runtime_config() {
    banner "Runtime Configuration"

    mkdir -p "$GATEWAY_CONFIG_DIR"
    chmod 750 "$GATEWAY_CONFIG_DIR"

    cat > "$GATEWAY_CONFIG_FILE" <<EOF
# LoxProx — Runtime Configuration
# Generated by deploy.sh on $(date -Iseconds)
# DO NOT EDIT MANUALLY — re-run deploy.sh to regenerate

LOXONE_IP="$LOXONE_IP"
LOXONE_PORT="$LOXONE_PORT"
GATEWAY_IP="$GATEWAY_IP"
LAN_SUBNET="$LAN_SUBNET"
# 2026-10-21 — deploy.conf's TRUSTED_SOURCES array, space-separated: with
# loopback and LAN_SUBNET the only sources nginx trusts (test-gateway.sh
# checks the live geo against exactly these).
TRUSTED_SOURCES="${TRUSTED_SOURCES[*]}"
DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL:-}"
ALERT_EMAIL="$ALERT_EMAIL"
APPSEC_MODE="$APPSEC_MODE"
AUTOREBOOT_TIME="$AUTOREBOOT_TIME"
# Watchdog expects this IP on the primary interface. Auto-detected at runtime
# if unset, but pinning it here prevents false positives after IP changes.
WATCHDOG_EXPECTED_IP="$GATEWAY_IP"
# v2.0 — tunnel watchdog inputs. TUNNEL_PUBLIC_HOST enables the full
# public-path probe (empty → service-level checks only).
ENABLE_TUNNEL="$ENABLE_TUNNEL"
TUNNEL_PUBLIC_HOST="${TUNNEL_PUBLIC_HOST:-}"
# v2.1 — LoxProx Panel. test-gateway.sh gates its panel checks on these two;
# LOXPROX_DEPLOY_SH is the deploy.sh the panel invokes for its apply / renew
# jobs — the persisted copy under ${LOXPROX_DEPLOY_DIR} (2026-10).
ENABLE_GUI="$ENABLE_GUI"
GUI_PORT="$GUI_PORT"
LOXPROX_DEPLOY_SH="$LOXPROX_DEPLOY_SH"
# 2026-10 — TLS mode: the watchdogs probe :1080 under TLS_DOMAIN (Host/SNI
# gate; a request for 127.0.0.1 is the trap's).
ENABLE_TLS="$ENABLE_TLS"
TLS_DOMAIN="${TLS_DOMAIN:-}"
# 2026-10 breach hardening — read by gateway-monitor.sh, progressive-ban.py,
# hub-refresh.sh and geoip-block.sh.
EXTRA_SERVER_NAMES="$EXTRA_SERVER_NAMES"
UNKNOWN_PATH_MODE="$UNKNOWN_PATH_MODE"
TRAP_BAN_MODE="$TRAP_BAN_MODE"
REMOTE_ADMIN_PATHS="$REMOTE_ADMIN_PATHS"
BAN_HARD_LADDER="$BAN_HARD_LADDER"
BAN_SOFT_LADDER="$BAN_SOFT_LADDER"
BAN_HARD_SCENARIOS="$BAN_HARD_SCENARIOS"
PROGRESSIVE_BAN_WINDOW_DAYS="$PROGRESSIVE_BAN_WINDOW_DAYS"
SESSION_ALERT_ENABLED="$SESSION_ALERT_ENABLED"
AUTH_RATE_ALERT_PER_CYCLE="$AUTH_RATE_ALERT_PER_CYCLE"
SSH_ALLOW_USERS="$SSH_ALLOW_USERS"
GEOIP_IPV6_ENABLED="$GEOIP_IPV6_ENABLED"
GEOIP_URL_BASE6="$GEOIP_URL_BASE6"
ASN_LEARNING_DAYS="$ASN_LEARNING_DAYS"
SEC_UPDATE_MAX_AGE_DAYS="$SEC_UPDATE_MAX_AGE_DAYS"
# 2026-10-21 — deploy.conf's TRAP_EXEMPT_IPS array, space-separated (read by
# test-gateway.sh; the nginx geo and the CrowdSec whitelist carry it live).
TRAP_EXEMPT_IPS="${TRAP_EXEMPT_IPS[*]}"
EOF

    chmod 640 "$GATEWAY_CONFIG_FILE"
    ok "Runtime config written to $GATEWAY_CONFIG_FILE"

    # Version marker (2026-08-30 maintenance decision): make the deployed
    # release readable on-box instead of inferred. Source of truth is the
    # VERSION file that local-deployment/push-to-vm.sh packs into the source
    # tarball (version= / commit= / packaged=); a git checkout falls back to
    # `git describe`; anything else is marked unknown. Always written, so
    # test-gateway.sh can assert its presence unconditionally.
    local version_out="$GATEWAY_CONFIG_DIR/VERSION"
    {
        _loxprox_source_version
        echo "deployed=$(date -Iseconds)"
    } > "$version_out"
    chmod 644 "$version_out"
    ok "Version marker written to $version_out ($(head -1 "$version_out"))"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Health check
# ═══════════════════════════════════════════════════════════════════════════════

health_check() {
    banner "Health Check"
    local failures=0

    local services=(nginx crowdsec crowdsec-firewall-bouncer nftables auditd unattended-upgrades)
    [[ "${ENABLE_TUNNEL,,}" == "true" ]] && services+=(frpc)
    for svc in "${services[@]}"; do
        if service_active "$svc"; then
            ok "$svc active"
        else
            # nftables exits after loading rules — check enabled instead
            if [[ "$svc" == "nftables" ]] && systemctl is-enabled --quiet nftables; then
                ok "nftables enabled (one-shot service, not persistent)"
            else
                error "$svc NOT active"
                failures=$((failures + 1))  # H4: ((failures++)) returns 1 when failures=0 → set -e aborts the rest of health_check
            fi
        fi
    done

    # H4: alerting depends on jq — surface a missing jq loudly instead of letting
    # every alert fail silently at runtime. Counted as a failure because a gateway
    # that cannot alert is not correctly deployed, even if every service is up.
    if command -v jq &>/dev/null; then
        ok "jq present (alerting pipeline dependency)"
    else
        error "jq MISSING — Discord + monitor alerts are silently disabled. Fix: apt-get install -y jq"
        failures=$((failures + 1))
    fi

    # 2026-10 (HIGH): a cron file Debian's cron rejects is ignored as a whole
    # and nothing else notices — progressive ban, backup and GeoIP refresh
    # stopped for months. Lint the files and ask cron's own journal.
    _loxprox_check_cron_files || failures=$((failures + 1))

    info "Firewall input policy:"
    nft list chain inet filter input 2>/dev/null | grep policy || warn "Could not read nftables input chain"

    info "CrowdSec decisions (sample):"
    cscli decisions list 2>/dev/null | head -5 || true

    info "Listening ports:"
    ss -tlnp | grep -E ':22 |:1080 ' || warn "Expected ports not found"

    if [[ "$ENABLE_APPSEC" == "true" ]]; then
        info "AppSec listener:"
        ss -tlnp | grep ':7422 ' && ok "AppSec listening on 127.0.0.1:7422 (mode: ${APPSEC_MODE})" || warn "AppSec not listening on :7422 yet (CrowdSec may still be starting)"
        if [[ -s "$NGINX_APPSEC_INCLUDE" ]] && grep -q 'PASS-THROUGH STUB' "$NGINX_APPSEC_INCLUDE"; then
            error "AppSec include is the PASS-THROUGH STUB — no request is inspected by the WAF."
            error "  Re-run 'sudo bash deploy.sh' once CrowdSec is healthy."
            failures=$((failures + 1))
        fi
        if [[ "$APPSEC_MODE" == "monitor" ]]; then
            info "AppSec in MONITOR mode — matched requests are alerted on, never blocked."
            info "Check: cscli alerts list | grep appsec"
            info "  (/var/log/nginx/appsec-detections.log stays empty in monitor mode —"
            info "   nginx logs there on a BLOCK verdict, which monitor mode never returns.)"
            info "To enforce: set APPSEC_MODE=enforce in $LOXPROX_DEPLOY_CONF and re-run"
        fi
    fi

    # H3: the checks above are all "is the unit up" — a gateway answering 500 to
    # every request (empty AppSec include + auth_request) passes every one of
    # them. Ask the listener for a real response instead.
    _loxprox_probe_listener || failures=$((failures + 1))

    echo ""
    if (( ${#_LOXPROX_DEGRADED_STEPS[@]} > 0 )); then
        # H12: never print ALL CHECKS PASSED next to a step that failed. Exit 3
        # is the degraded-deploy code, distinct from 1 (failed health checks),
        # so automation can tell "broken" from "deployed, minus a feature".
        echo -e "${RED}══════════════  DEPLOYED WITH ${#_LOXPROX_DEGRADED_STEPS[@]} DEGRADED STEP(S)  ══════════════${NC}"
        local step
        for step in "${_LOXPROX_DEGRADED_STEPS[@]}"; do
            error "  • $step"
        done
        error "Those features are NOT active; everything else was deployed."
        (( failures > 0 )) && error "$failures health check(s) also failed."
        error "Fix the causes above, then re-run: sudo bash deploy.sh"
        exit 3
    fi
    if [[ $failures -eq 0 ]]; then
        echo -e "${GREEN}════════════════════════════  ALL CHECKS PASSED  ════════════════════════════${NC}"
    else
        echo -e "${RED}════════════════════════  $failures CHECK(S) FAILED  ════════════════════════${NC}"
        exit 1
    fi
}

# H3: one real HTTP request against the gateway's own listener. Returns 1 when
# the gateway itself is broken (5xx from nginx), 0 otherwise — including for a
# 502/504, which means the Miniserver backend is unreachable, not that this
# deployment failed (preflight treats an unreachable Loxone the same way).
_loxprox_probe_listener() {
    if ! command -v curl &>/dev/null; then
        warn "curl not installed — skipping the live listener probe."
        return 0
    fi
    # 2026-10: in TLS mode :1080 is gated on Host/SNI — a request for
    # 127.0.0.1 is answered by the trap (444; curl reports 000). Ask for the
    # real name, resolved to loopback. The site's actual state decides, not
    # ENABLE_TLS: a TLS step that degraded leaves the site on plain HTTP. The
    # path is an app-class one, so UNKNOWN_PATH_MODE=deny cannot 404 it.
    local url="http://127.0.0.1:1080/jdev/cfg/api" code=""
    local -a gate=()
    if _loxprox_site_in_tls_mode && [[ -n "$TLS_DOMAIN" ]]; then
        url="https://${TLS_DOMAIN}:1080/jdev/cfg/api"
        gate=(--resolve "${TLS_DOMAIN}:1080:127.0.0.1")
    fi
    info "Probing the gateway listener: $url (via 127.0.0.1)"
    # -k: liveness, not certificate validity (the renewal checks cover that).
    code=$(curl -sk "${gate[@]}" -o /dev/null -w '%{http_code}' --max-time 10 "$url" 2>>"$LOG_FILE") || code="000"
    case "$code" in
        000)
            error "No HTTP response from $url (via 127.0.0.1) — the gateway is NOT serving."
            error "  Check: systemctl status nginx; nginx -t; ss -tlnp | grep 1080"
            return 1
            ;;
        502|504)
            warn "Gateway answered $code — nginx is up, the Loxone backend ($LOXONE_IP:$LOXONE_PORT) is not."
            warn "  Not counted as a deployment failure; verify the Miniserver."
            ;;
        5*)
            error "Gateway answered $code — nginx is serving errors for EVERY request."
            error "  A 500 here is typically the AppSec auth_request with no matching"
            error "  location (see the AppSec section above) or a broken site config."
            return 1
            ;;
        *)
            ok "Gateway listener answered HTTP $code."
            ;;
    esac
    return 0
}

# ═══════════════════════════════════════════════════════════════════════════════
# Rollback
# ═══════════════════════════════════════════════════════════════════════════════

rollback() {
    banner "ROLLBACK"
    warn "Stops nginx/crowdsec and restores last backup."
    read -rp "Sure? [y/N] " yn
    [[ ! "$yn" =~ ^[Yy]$ ]] && { info "Cancelled."; return; }

    local latest
    latest=$(ls -td /root/loxprox-backup-[0-9]* 2>/dev/null | head -1) || true  # H6.4: no-match must not abort under pipefail
    [[ -z "$latest" ]] && { error "No backup found."; exit 1; }
    if [[ ! -f "$latest/manifest.txt" ]]; then
        error "Backup '$latest' predates the path-preserving format (no manifest.txt)."
        error "Refusing to restore — the old flat layout would write files to the wrong paths."
        exit 1
    fi

    # H6.1: validate the BACKED-UP nftables file — NOT the live config. Validating
    # the live config aborted rollback in exactly the broken-config case rollback
    # exists for. nginx is validated AFTER restore (a site fragment can't be -t'd alone).
    if [[ -f "$latest/files/etc/nftables.conf" ]] && ! nft -c -f "$latest/files/etc/nftables.conf" 2>/dev/null; then
        error "Backup nftables.conf has syntax errors — aborting rollback."
        exit 1
    fi

    info "Creating pre-rollback snapshot..."
    local snapshot_dir
    snapshot_dir="/root/loxprox-backup-pre-rollback-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$snapshot_dir"
    cp -a /etc/nftables.conf "$snapshot_dir/" 2>/dev/null || true
    cp -a /etc/nginx/sites-available/loxone "$snapshot_dir/" 2>/dev/null || true
    cp -a /etc/crowdsec/config.yaml "$snapshot_dir/" 2>/dev/null || true

    systemctl stop nginx crowdsec crowdsec-firewall-bouncer 2>/dev/null || true

    # H6.2: restore each file to its recorded absolute path (from the manifest).
    local restored=0 path
    while IFS= read -r path; do
        [[ -n "$path" && -f "$latest/files$path" ]] || continue
        mkdir -p "$(dirname "$path")"
        if cp -a "$latest/files$path" "$path"; then
            info "Restored: $path"; restored=$((restored + 1))
        fi
    done < "$latest/manifest.txt"
    info "Restored $restored file(s)."

    # H6.1 (cont.): validate the full nginx config now that the backed-up site is in
    # place; only (re)start nginx if it passes, so a bad restore can't leave it dead-looping.
    if nginx -t 2>/dev/null; then
        ok "nginx config valid after restore."
        systemctl start nginx 2>/dev/null || true
    else
        error "nginx -t FAILS after restore — NOT starting nginx. Inspect with: nginx -t"
    fi

    # H6.3: restart everything that was stopped, not just nginx.
    # The crowdsec-hubupdate.timer mask is deliberately kept: rollback restores
    # config files only — hub-refresh.sh and its cron line stay, and remain
    # the one unattended hub-update path.
    systemctl start crowdsec crowdsec-firewall-bouncer 2>/dev/null || true
    ok "Rollback from $latest complete. Pre-rollback snapshot: $snapshot_dir"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Summary
# ═══════════════════════════════════════════════════════════════════════════════

summary() {
    banner "Deployment Summary"
    cat <<EOF
Platform:           $(_loxprox_os_id) VM (supported: Debian 12, Debian 13)
Loxone backend:     ${LOXONE_IP}:${LOXONE_PORT}
Gateway IP:         ${GATEWAY_IP}
Rate limit:         ${RATE_LIMIT_REQ_PER_SEC} req/s (burst ${RATE_LIMIT_BURST}), ${RATE_LIMIT_CONN_PER_IP} conn/IP
AppSec WAF:         ${ENABLE_APPSEC} (mode: ${APPSEC_MODE})
Tunnel:             ${ENABLE_TUNNEL}$([[ "${ENABLE_TUNNEL,,}" == "true" ]] && echo " → ${TUNNEL_SERVER_ADDR}:${TUNNEL_SERVER_PORT} (${TUNNEL_PROTOCOL})")
Auto-reboot:        ${AUTOREBOOT_TIME} (kernel patches)
Backups:            ${BACKUP_DIR}

Services:
  nginx                     → $(service_active nginx      && echo "running" || echo "NOT RUNNING")
  crowdsec                  → $(service_active crowdsec   && echo "running" || echo "NOT RUNNING")
  crowdsec-firewall-bouncer → $(service_active crowdsec-firewall-bouncer && echo "running" || echo "NOT RUNNING")
  auditd                    → $(service_active auditd     && echo "running" || echo "NOT RUNNING")
  unattended-upgrades       → $(service_active unattended-upgrades && echo "running" || echo "NOT RUNNING")
  network-watchdog          → $(systemctl is-active --quiet network-watchdog.timer 2>/dev/null && echo "armed" || echo "NOT ARMED — re-arm: sudo bash deploy.sh")$([[ "${ENABLE_TUNNEL,,}" == "true" ]] && echo "
  frpc (tunnel)             → $(service_active frpc && echo "running" || echo "NOT RUNNING")
  tunnel-watchdog           → $(systemctl is-active --quiet tunnel-watchdog.timer 2>/dev/null && echo "armed" || echo "NOT ARMED")")

Next steps:
  1. Verify proxy: $(if _loxprox_site_in_tls_mode && [[ -n "$TLS_DOMAIN" ]]; then echo "curl -v --resolve ${TLS_DOMAIN}:1080:127.0.0.1 https://${TLS_DOMAIN}:1080/jdev/cfg/api"; else echo "curl -v http://127.0.0.1:1080/jdev/cfg/api"; fi)
  2. Allow ${GATEWAY_IP} → Loxone:${LOXONE_PORT} in Proxmox firewall
  3. Switch router port forwarding: external 1080 → ${GATEWAY_IP}:1080
  4. Watch traffic: tail -f /var/log/nginx/loxone-access.log
  5. Check blocks:  cscli decisions list

Log: ${LOG_FILE}
EOF
}

# ═══════════════════════════════════════════════════════════════════════════════
# CLI — usage + restore-from-backup
# ═══════════════════════════════════════════════════════════════════════════════

usage() {
    cat <<EOF
LoxProx — Loxone Miniserver security gateway deployment.

Usage:
  sudo bash deploy.sh                    Full deploy (idempotent — safe to re-run).
                                         Reads $LOXPROX_DEPLOY_CONF.

  sudo bash deploy.sh --bootstrap-config Extract a deploy.conf from the live state of
                                         an existing install (upgrade path). Writes the
                                         file after you confirm; does not deploy.
  sudo bash deploy.sh --finalize-ssh     Re-run SSH hardening after installing an
                                         authorized_keys entry (soft → hard mode).
  sudo bash deploy.sh --rollback         Restore the most recent pre-deploy snapshot
                                         from /root/loxprox-backup-*.
  sudo bash deploy.sh --renew-tls        Force an acme.sh certificate renewal now.
  sudo bash deploy.sh --remove-tls       Full TLS removal: site revert, cert files,
                                         acme.sh state and cron.
  sudo bash deploy.sh --remove-tunnel    Full tunnel removal: frpc binary, config,
                                         units, watchdog and the frpc user.
  sudo bash deploy.sh --restore <tarball>
                                         Restore config files from a gateway-backup.sh
                                         archive. Accepts an absolute path or a bare
                                         filename inside /root/loxprox-backups/.
                                         Snapshots every file it touches first.
  bash deploy.sh --help                  This text.

Environment toggles:
  ALLOW_LXC=1                  Deploy inside an LXC container anyway (reduced
                               security posture — sysctls, auditd, AppArmor and
                               nftables silently degrade). VM is the supported target.
  LOXPROX_FORCE_REGEN_NGINX=1  Regenerate the nginx site from the template even when
                               its template-version stamp is already current.
  LOXPROX_KEEP_NGINX_SITE=1    Never touch an existing nginx site. Template fixes and
                               deploy.conf changes (rate limits, backend IP, AppSec
                               wiring) then do NOT reach it — for hand-maintained
                               sites only.
  LOXPROX_BOOTSTRAP_YES=1      Answer "yes" to the --bootstrap-config confirmation
                               (non-interactive use).
  LOXPROX_GPG_QUORUM=N         Independent keyservers that must agree on the CrowdSec
                               signing key before it is imported (default 2).
  LOXPROX_GPG_VERIFY_MODE=soft|hard
                               Behaviour when the quorum is not met: soft (default)
                               warns and falls back to TOFU, hard aborts the install.
                               A fingerprint CONFLICT always aborts, in both modes.

Exit codes:
  0   Deploy finished, all checks passed.
  1   A health check failed (or a core step aborted the run).
  2   Unknown command-line option.
  3   Deployed, but one or more OPTIONAL steps failed — they are listed at the
      end of the run. The gateway proxies; those features are not active.

Log: ${LOG_FILE}
EOF
}

usage_short() {
    cat <<EOF
Usage: deploy.sh [--bootstrap-config | --finalize-ssh | --rollback | --renew-tls |
                  --remove-tls | --remove-tunnel | --restore <tarball> | --help]
Run without arguments for a full deploy. Details: bash deploy.sh --help
EOF
}

# Locate a file by basename inside the extracted archive. Backups are flat
# (gateway-backup.sh copies by basename into one directory), but -print -quit
# also copes with a nested layout from a hand-rolled archive.
_loxprox_restore_locate() {
    local work="$1" name="$2" hit=""
    hit=$(find "$work" -type f -name "$name" -print -quit 2>/dev/null) || true
    [[ -n "$hit" ]] || return 1
    printf '%s\n' "$hit"
}

# --restore <tarball>: put the config files from a gateway-backup.sh archive
# back in place. Deliberately does NOT restart the world — services are
# reconciled by a normal `sudo bash deploy.sh` afterwards, which is also what
# re-derives everything this archive does not carry.
_loxprox_restore_backup() {
    local arg="${1:-}"
    banner "Restore from backup archive"

    if [[ -z "$arg" ]]; then
        error "--restore needs a backup archive."
        usage_short
        return 1
    fi

    # Bare filename → resolve inside the backup directory gateway-backup.sh writes.
    local tarball="$arg"
    [[ "$tarball" == /* ]] || tarball="/root/loxprox-backups/$tarball"
    if [[ ! -f "$tarball" ]]; then
        error "Backup archive not found: $tarball"
        error "Pass an absolute path, or the filename of an archive in /root/loxprox-backups/."
        error "Available archives:"
        ls -1t /root/loxprox-backups/*.tar.gz 2>/dev/null | head -10 | sed 's/^/    /' || true
        return 1
    fi

    check_root

    # /var/tmp, not /tmp: setup_tmp_mount mounts /tmp noexec,nodev,nosuid and
    # a restore must not depend on that policy staying loose.
    local work
    work=$(mktemp -d /var/tmp/loxprox-restore.XXXXXX) || return 1
    # shellcheck disable=SC2064
    trap "rm -rf '$work'; trap - RETURN" RETURN

    if ! tar -xzf "$tarball" -C "$work" 2>>"$LOG_FILE"; then
        error "Could not extract $tarball — not a gzip tar archive, or it is corrupted."
        return 1
    fi
    info "Extracted $tarball to $work"

    local restored=() src

    # Every destination is snapshotted through the normal backup mechanism
    # first, so --rollback (and the nginx revert below) can undo this restore.
    if src=$(_loxprox_restore_locate "$work" "deploy.conf"); then
        backup_file "$LOXPROX_DEPLOY_CONF"
        mkdir -p "$(dirname "$LOXPROX_DEPLOY_CONF")"
        chmod 0750 "$(dirname "$LOXPROX_DEPLOY_CONF")"
        install -m 0640 "$src" "$LOXPROX_DEPLOY_CONF"
        chown root:root "$LOXPROX_DEPLOY_CONF" 2>/dev/null || true
        restored+=("$LOXPROX_DEPLOY_CONF")
    fi

    local pem
    for pem in fullchain.pem privkey.pem; do
        if src=$(_loxprox_restore_locate "$work" "$pem"); then
            backup_file "$LOXPROX_TLS_DIR/$pem"
            mkdir -p "$LOXPROX_TLS_DIR"
            chmod 0750 "$LOXPROX_TLS_DIR"
            install -m 0640 "$src" "$LOXPROX_TLS_DIR/$pem"
            chown root:root "$LOXPROX_TLS_DIR/$pem" 2>/dev/null || true
            restored+=("$LOXPROX_TLS_DIR/$pem")
        fi
    done

    if src=$(_loxprox_restore_locate "$work" "frpc.toml"); then
        backup_file "$FRPC_CONF"
        mkdir -p "$FRP_DIR"
        # Mode first, then ownership — the file carries the tunnel token and
        # must never be world-readable, not even between the two calls.
        install -m 0640 "$src" "$FRPC_CONF"
        chown root:frpc "$FRPC_CONF" 2>/dev/null \
            || warn "Could not chown $FRPC_CONF to root:frpc (user missing?) — fix before enabling the tunnel."
        restored+=("$FRPC_CONF")
    fi

    if src=$(_loxprox_restore_locate "$work" "99-loxprox.conf"); then
        local sshd_drop="$SSHD_DROPIN"
        backup_file "$sshd_drop"
        mkdir -p "$(dirname "$sshd_drop")"
        install -m 0644 "$src" "$sshd_drop"
        if sshd -t 2>>"$LOG_FILE"; then
            systemctl reload ssh 2>>"$LOG_FILE" || systemctl reload sshd 2>>"$LOG_FILE" || true
            restored+=("$sshd_drop")
        else
            warn "sshd -t rejects the restored $sshd_drop — sshd NOT reloaded."
            warn "  The file is in place but inactive; inspect it, then: systemctl reload ssh"
            restored+=("$sshd_drop  (sshd -t FAILED — not reloaded)")
        fi
    fi

    if src=$(_loxprox_restore_locate "$work" "loxone"); then
        backup_file "$NGINX_SITE"
        mkdir -p "$(dirname "$NGINX_SITE")"
        install -m 0644 "$src" "$NGINX_SITE"
        if nginx -t >>"$LOG_FILE" 2>&1; then
            systemctl reload nginx 2>/dev/null || true
            restored+=("$NGINX_SITE")
        else
            error "nginx -t fails with the restored site — reverting to the pre-restore version."
            if [[ -f "$BACKUP_DIR/files$NGINX_SITE" ]]; then
                cp -a "$BACKUP_DIR/files$NGINX_SITE" "$NGINX_SITE"
            else
                rm -f "$NGINX_SITE"
            fi
            nginx -t >>"$LOG_FILE" 2>&1 && systemctl reload nginx 2>/dev/null || true
            warn "nginx site NOT restored — the archived copy is at $src (inspect it manually)."
        fi
    fi

    local pair name dest
    for pair in \
        "config.yaml:/etc/crowdsec/config.yaml" \
        "whitelist-loxone.yaml:/etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml" \
        "nginx.yaml:$CROWDSEC_NGINX_ACQUIS" \
        "ssh.yaml:$CROWDSEC_SSH_ACQUIS" \
        "appsec.yaml:$CROWDSEC_APPSEC_ACQUIS"
    do
        name="${pair%%:*}"
        dest="${pair#*:}"
        src=$(_loxprox_restore_locate "$work" "$name") || continue
        backup_file "$dest"
        mkdir -p "$(dirname "$dest")"
        install -m 0644 "$src" "$dest"
        restored+=("$dest")
    done

    if (( ${#restored[@]} == 0 )); then
        warn "The archive contains none of the files this restore knows about."
        warn "  Expected names: deploy.conf, fullchain.pem, privkey.pem, frpc.toml,"
        warn "  99-loxprox.conf, loxone, config.yaml, whitelist-loxone.yaml, *.yaml acquis."
        return 1
    fi

    ok "Restored ${#restored[@]} file(s) from $tarball:"
    local r
    for r in "${restored[@]}"; do
        ok "    $r"
    done
    ok "Pre-restore snapshot of every touched file: $BACKUP_DIR"
    ok "Services still run the OLD configuration. Reconcile them now with:"
    ok "    sudo bash deploy.sh"
}

# ═══════════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════════

main() {
    # Flag triage before anything touches the filesystem: --help must work for
    # an unprivileged operator, and an unknown flag must NOT fall through to a
    # full deploy (a mistyped --remove-tunnel used to deploy instead).
    case "${1:-}" in
        --help|-h)
            usage
            exit 0
            ;;
        ""|--rollback|--bootstrap-config|--finalize-ssh|--renew-tls|--remove-tls|--remove-tunnel|--restore)
            ;;
        -*)
            # Written straight to stderr, not through error(): the log file may
            # not be writable yet, and the exit code must stay exactly 2.
            printf '[ERROR] Unknown option: %s\n' "$1" >&2
            usage_short >&2
            exit 2
            ;;
    esac

    [[ "${1:-}" == "--rollback" ]] && { rollback; exit 0; }

    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"

    # Re-entry point: extract deploy.conf from the live state of an existing
    # install (the v1.5.0 config-split upgrade path). Does NOT proceed to deploy —
    # operator reviews the file, then runs `sudo bash deploy.sh` normally.
    if [[ "${1:-}" == "--bootstrap-config" ]]; then
        _loxprox_bootstrap_config_interactive
        exit $?
    fi

    # Re-entry point for the SSH hardening bootstrap. Used after the operator
    # installs an authorized_keys entry on a box that was deployed without one
    # (SOFT mode). Swaps the soft drop-in for the hard one and removes the
    # MOTD nag. Safe to run repeatedly.
    if [[ "${1:-}" == "--finalize-ssh" ]]; then
        banner "LoxProx — --finalize-ssh"
        # 2026-10: deploy.conf carries SSH_ALLOW_USERS — load and validate it
        # as a full deploy does, or the AllowUsers line would silently vanish.
        if _loxprox_load_config; then
            _loxprox_validate_hardening_config || exit 1
        else
            warn "No $LOXPROX_DEPLOY_CONF — SSH_ALLOW_USERS is not applied."
        fi
        setup_ssh_hardening
        exit 0
    fi

    # v1.5.0 — TLS re-entry points. --renew-tls forces an acme.sh renewal;
    # --remove-tls does a full nuke (site revert + cert + acme.sh + cron).
    # Both require deploy.conf to be loaded so they know TLS_DOMAIN.
    if [[ "${1:-}" == "--renew-tls" || "${1:-}" == "--remove-tls" ]]; then
        _loxprox_load_config || { error "Need $LOXPROX_DEPLOY_CONF to know TLS_DOMAIN"; exit 1; }
        case "$1" in
            --renew-tls)  _loxprox_tls_renew  ;;
            --remove-tls) _loxprox_tls_remove ;;
        esac
        exit $?
    fi

    # v2.0 — tunnel re-entry point. --remove-tunnel does a full nuke (frpc
    # binary + config + units + watchdog + user). Config not strictly needed,
    # loaded best-effort so path overrides in deploy.conf are honoured.
    if [[ "${1:-}" == "--remove-tunnel" ]]; then
        _loxprox_load_config || true
        _loxprox_tunnel_remove
        exit $?
    fi

    # v2.1 — restore config files from a gateway-backup.sh archive. Config is
    # loaded best-effort so path overrides in deploy.conf are honoured; the
    # archive's own deploy.conf overwrites the live one when present.
    if [[ "${1:-}" == "--restore" ]]; then
        _loxprox_load_config || true
        _loxprox_restore_backup "${2:-}"
        exit $?
    fi

    banner "LoxProx — Debian 12 / 13 VM Deploy"
    info "Log: $LOG_FILE"

    # Load per-host configuration. Refuse to use silent placeholder defaults —
    # that footgun bricked operators who forgot to edit deploy.sh in v1.4 and
    # earlier (nginx pointed at 192.168.1.100, nftables allowed 192.168.1.0/24,
    # whole gateway broken on first run).
    if ! _loxprox_load_config; then
        if _loxprox_detect_live_install; then
            if [[ -t 0 && -t 1 ]]; then
                error "No $LOXPROX_DEPLOY_CONF found, but an existing LoxProx install is detected."
                error "First run on this host since the v1.5.0 config split. Bootstrap your config:"
                error "    sudo bash deploy.sh --bootstrap-config"
                error "Then re-run sudo bash deploy.sh."
                exit 1
            else
                warn "Non-interactive deploy without $LOXPROX_DEPLOY_CONF — auto-bootstrapping from live state."
                LOXPROX_BOOTSTRAP_YES=1 _loxprox_bootstrap_config_interactive || exit 1
                _loxprox_load_config || { error "Bootstrap wrote the file but loading still failed."; exit 1; }
            fi
        else
            error "No $LOXPROX_DEPLOY_CONF and no existing LoxProx install detected."
            error "This looks like a fresh VM. Create your config file:"
            error "    sudo install -d -m 0750 /etc/loxprox"
            error "    sudo cp ${SCRIPT_DIR:-.}/deploy.conf.example $LOXPROX_DEPLOY_CONF"
            error "    sudo \$EDITOR $LOXPROX_DEPLOY_CONF      # fill in [REQUIRED] values"
            error "Then re-run sudo bash deploy.sh."
            exit 1
        fi
    fi
    info "Configuration loaded from $LOXPROX_DEPLOY_CONF"

    # v2.0 — enforce the TLS/Tunnel mutual exclusion BEFORE any module runs.
    # setup_tls executes before setup_tunnel in the pipeline; without this
    # early gate, an invalid combination would burn a real (rate-limited)
    # ACME issuance and mutate the site to `listen 1080 ssl` before the
    # tunnel validation finally aborts the deploy.
    if [[ "${ENABLE_TLS,,}" == "true" && "${ENABLE_TUNNEL,,}" == "true" ]]; then
        error "ENABLE_TLS=true and ENABLE_TUNNEL=true cannot be combined (v2.0)."
        error "The relay terminates TLS for the tunnel path. Set ENABLE_TLS=false,"
        error "or keep the direct port-forward path and disable the tunnel."
        error "Background + roadmap: docs/TUNNEL-SETUP.md."
        exit 1
    fi

    preflight
    # 2026-10: before any root-run code is installed under it. Fatal: putting
    # root-run code into a directory another user controls is worse than not
    # deploying.
    _loxprox_secure_install_dir || { error "Fix $LOXPROX_INSTALL_DIR by hand, then re-run."; exit 1; }
    # H12: core steps (preflight, sysctls, firewall, nginx, CrowdSec install,
    # runtime config) stay bare — their failure is fatal because the gateway
    # cannot do its job without them. Everything optional goes through
    # run_optional_step, which warns, records the step and keeps going, so a
    # failing TLS issuance can never again skip SSH hardening, monitoring,
    # watchdogs and config.env. Degraded steps are printed by health_check,
    # which then exits 3.
    apply_sysctls
    run_optional_step "/tmp hardening"          setup_tmp_mount
    setup_firewall

    # Install and run GeoIP blocklist updater
    local geoip_src="${SCRIPT_DIR:-.}/security-monitoring/geoip-block.sh"
    if [[ -f "$geoip_src" ]]; then
        _loxprox_install_script "$geoip_src" "$LOXPROX_INSTALL_DIR/geoip-block.sh"
        # A short retry schedule here: the nightly cron run uses the full
        # backoff (minutes), which a deploy should not sit through.
        # 2026-10: this run happens before write_runtime_config, so config.env
        # still holds the PREVIOUS run's values (or does not exist yet) — the
        # script is told to skip it and gets this run's GEOIP_* values instead.
        LOXPROX_CONFIG=/nonexistent GEOIP_RETRY_DELAYS="5" GEOIP_MAX_TIME=60 \
            GEOIP_IPV6_ENABLED="$GEOIP_IPV6_ENABLED" GEOIP_URL_BASE6="$GEOIP_URL_BASE6" \
            bash "$LOXPROX_INSTALL_DIR/geoip-block.sh" \
            || warn "GeoIP blocklist load failed — last known-good list kept; the nightly cron run retries"
    fi

    install_nginx
    _loxprox_pause_network_watchdog
    configure_nginx
    run_optional_step "nginx systemd hardening" setup_nginx_hardening
    install_crowdsec
    run_optional_step "CrowdSec configuration"  configure_crowdsec
    run_optional_step "AppSec WAF integration"  configure_appsec_nginx
    run_optional_step "AppArmor"                setup_apparmor
    run_optional_step "TLS (acme.sh)"           setup_tls
    run_optional_step "frp tunnel"              setup_tunnel
    run_optional_step "SSH hardening"           setup_ssh_hardening
    run_optional_step "unattended-upgrades"     setup_unattended_upgrades
    run_optional_step "auditd"                  setup_auditd
    run_optional_step "logrotate"               setup_logrotate
    run_optional_step "journald size cap"       setup_journald
    run_optional_step "alerting"                setup_alerting
    run_optional_step "security monitoring"     setup_security_monitoring
    run_optional_step "persistent deploy source" install_deploy_source
    write_runtime_config
    # 2026-10: after config.env — the watchdog needs TLS_DOMAIN from it to
    # probe through the Host/SNI gate (see _loxprox_pause_network_watchdog).
    run_optional_step "network watchdog"        setup_network_watchdog
    run_optional_step "LoxProx Panel"           setup_gui
    health_check
    summary

    ok "Deployment complete."
}

# Only run main if executed directly (not sourced)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
