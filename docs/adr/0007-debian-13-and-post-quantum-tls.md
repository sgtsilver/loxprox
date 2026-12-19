# 0007. Support Debian 13 next to Debian 12; post-quantum TLS where OpenSSL allows it

- **Status:** accepted
- **Date:** 2026-12-19
- **Amends:** ADR 0001 (the "Debian 12 host" in its decision)

## Context

ADR 0001 put the stack on a Debian 12 (Bookworm) host. Debian 13 (Trixie) has
been the stable release since 2025-08; Debian 12 is oldstable, its regular
security support scheduled to end in mid-2026 with LTS after that. New installs should be
able to start on Debian 13, and existing gateways need a path that does not
require a reinstall.

Four things tied the deploy to Bookworm:

1. **The OS check** in `deploy.sh` grepped `/etc/os-release` for `bookworm`
   or `12` — loose enough to match unrelated fields, and it named only
   Debian 12.
2. **The CrowdSec repository** line used packagecloud's `debian bookworm`
   suite. packagecloud has no `trixie` suite. Debian 13 itself ships
   `crowdsec` 1.4.6 and `crowdsec-firewall-bouncer` 0.0.25 — far too old: no
   AppSec component, which this stack's WAF layer depends on.
3. **The firewall bouncer package name.** `deploy.sh` installed
   `crowdsec-firewall-bouncer`. packagecloud has no package of that name (its
   bouncer is `crowdsec-firewall-bouncer-nftables` /
   `-iptables`), so apt silently took Debian's 0.0.25 — on Bookworm too.
4. **nginx-extras.** `deploy.sh` installed `nginx nginx-extras`. The generated
   configuration uses only modules built into Debian's plain `nginx`
   (`ssl`, `realip`, `auth_request`, `limit_req`, `limit_conn`, `map`, `geo`);
   the AppSec WAF runs over core `auth_request`, bans over the firewall
   bouncer. The extras package added the Lua and Perl modules and a larger
   attack surface for nothing.

Separately, Debian 13's OpenSSL 3.5 implements the hybrid post-quantum key
exchange `X25519MLKEM768` (X25519 + ML-KEM-768, FIPS 203). The gateway's
`:1080` set no `ssl_ecdh_curve`, so it used OpenSSL's defaults. Two facts
shape how a group policy can be added:

- **OpenSSL takes the key-exchange groups from the default server's
  `SSL_CTX`.** nginx's SNI callback switches the certificate context to the
  named server, but the supported-groups list negotiated for the handshake is
  the one of the server that accepted the connection — on `:1080` that is the
  generated scanner trap (`default_server`). A group line only in the real
  server has no effect.
- **OpenSSL 3.0 (Debian 12) rejects an unknown group name**, and does not
  parse 3.5's `/` tuple and `?` optional syntax. An unconditional line makes
  `nginx -t` fail; `setup_tls()` then rolls the site back to plain HTTP on
  `:1080` — a silent downgrade.

## Decision

**Supported OS: Debian 12 and Debian 13**, both as a VM (ADR 0004 unchanged).

- The OS gate parses `ID` and `VERSION_ID` from `/etc/os-release` and accepts
  `debian 12` and `debian 13` silently; anything else keeps the old behaviour
  (warn and continue). `tunnel-relay/install-relay.sh` does the same.
- **CrowdSec** comes from packagecloud's distro-agnostic suite
  `deb [signed-by=…] https://packagecloud.io/crowdsec/crowdsec/any any main`
  on both releases. An apt pin (`/etc/apt/preferences.d/loxprox-crowdsec`,
  priority -1 for `o=Debian`) keeps Debian's own `crowdsec` and
  `crowdsec-firewall-bouncer` from ever being installed. An existing
  `debian bookworm main` line written by an earlier release is rewritten in
  place; any other content of the list file is left alone with a warning.
- **Firewall bouncer:** `crowdsec-firewall-bouncer-nftables`. An existing
  Debian `crowdsec-firewall-bouncer` is replaced (the new package declares
  `Replaces:`), installed with `--force-confold` so the bouncer's YAML is
  kept, then Debian's package is **removed, never purged** — its purge script
  deletes the `.yaml.local` that holds the API key and unregisters the
  bouncer. The registration and key carry over; packagecloud's postinst finds
  the key and registers nothing new. The AppSec include reads the key from
  `.yaml.local` (Debian's layout) and falls back to the main YAML
  (packagecloud's layout).
- **nginx:** new installs get Debian's plain `nginx`. `deploy.sh` does not
  remove `nginx-extras` from existing installs. The AppArmor profile keeps the
  rules the Lua and Perl modules need, so a host that still loads them stays
  confined without denials.
- **TLS groups:** at deploy time `deploy.sh` runs `nginx -t` on a throwaway
  config (in nginx's own config directory, which the AppArmor profile lets
  nginx read) holding only
  `ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1:secp384r1";` on an
  `ssl_reject_handshake` server. Only if that passes is the same line written
  into **both** `:1080` servers — the trap `default_server` (whose groups are
  the ones negotiated) and the real server (so the policy stays right if the
  trap is ever removed). Otherwise nothing is written and OpenSSL's defaults
  apply. The first tuple prefers the hybrid; clients without it fall back to
  X25519, then P-256 / P-384. The probe result is part of the site's render
  fingerprint and the template version is 9, so an existing site regenerates
  once, and again when an OS upgrade changes the result.
- **Observability:** the real TLS server writes a separate
  `/var/log/nginx/loxprox-tls.log` (time, client, SNI, protocol,
  `$ssl_curve`, cipher), rotated after 14 days. The access-log format CrowdSec,
  the Panel and the monitor parse is unchanged — appending a field there would
  break their parsers.
- **CI** runs the container tests on `debian:12` and `debian:13`: config
  generation, logrotate, the AppArmor parser, nginx under the profile, the
  edge/TLS behaviour against a real nginx (including the negotiated group),
  and the nftables / unattended-upgrades / sshd host checks. The Debian 12 legs
  keep their existing job names, so existing required checks stay valid; the
  `nginx-extras` leg on Debian 12 stays as the legacy-install case.

The CIS baseline wording stays "CIS Debian 12" until the hardening has been
re-checked against a CIS Debian 13 benchmark.

## Consequences

- **Positive:** new installs can start on Debian 13. Every install now gets
  the CrowdSec bouncer it was meant to get (packagecloud's current
  release instead of Debian's 0.0.25). Plain `nginx` removes two embedded interpreters from the exposed
  process. On Debian 13, `:1080` prefers a post-quantum hybrid key exchange,
  and the TLS log shows which clients use it.
- **Negative:** an existing Debian 12 install changes packages on its next
  deploy (bouncer swap, repository line). The swap restarts the bouncer; bans
  already in `table ip crowdsec` are re-pulled from the local API. The probe
  adds one `nginx -t` per deploy. Two codenames double the container CI jobs.
- **Neutral:** Debian 12 hosts keep OpenSSL's defaults (no group line) until
  they are upgraded to Debian 13; the next deploy then adds the line by
  itself. `nginx-extras` stays on hosts that already have it until an
  operator removes it.
