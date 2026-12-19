**Language:** [Deutsch](SECURITY.de.md) · English

# Loxone Miniserver Gen 1 — Security Posture & Threat Model

## Responsible Disclosure

**No bug bounty — no money.** If you find a vulnerability, open a Pull Request with the fix. Every contribution is reviewed and analyzed. This is a community-hardened project: the code is the defense, and better code makes everyone safer.

If you can't provide a fix, open an issue with reproduction steps and we'll address it.

---

## Executive Summary

The Loxone Miniserver Gen 1 is **legacy first-generation hardware** with **no TLS support**, **no native authentication hardening**, and **no new security features** (TLS, Remote Connect, Trusts are Gen 2+ only). While Loxone has not formally declared it EOL, firmware updates have slowed significantly — the last known security patch was in 2020 (CVE-2020-27488). It is the definition of a "legacy device that must be protected by the network layer."

This gateway exists because the Miniserver cannot protect itself.

---

## Scope & Design Invariants

These are deliberate boundaries for the **current (Gen 1)** deployment — what this gateway is and isn't trying to do. Revisit them only when the hardware changes (see "v2 / Gen 2" below).

1. **Remote/mobile access goes through the public gateway — no client VPN.** Devices reach the Miniserver via the gateway's public listener, not through a VPN, tunnel, or relay on the device itself. The security ceiling for this path is therefore the gateway stack: TLS + nginx rate/conn limits + CrowdSec + AppSec WAF (+ optional geo-block). The native Loxone app **cannot present client certificates or participate in any gateway-layer auth** (no cookie/OAuth/TOTP), so per-device authentication is not available on Gen 1.

2. **LAN and trusted subnets are never blocked — and never blocked is not trusted.** Every trusted network must be in `CROWDSEC_WHITELIST_IPS` — not just the primary `LAN_SUBNET`. If a trusted device can reach the gateway from a *second* VLAN (e.g. via inter-VLAN routing), that VLAN must be whitelisted too, or the device can be banned even though it's "internal." The whitelist only stops bans. nginx's trust (the admin and unknown paths, no auth or WebSocket limits) covers loopback, `LAN_SUBNET` and `TRUSTED_SOURCES` only. `deploy.sh` refuses a `TRUSTED_SOURCES` entry wider than `/24` (IPv6: `/48`) and warns about a public one: a shared cloud, anycast or CGNAT address must never be trusted. Conversely, **guest/IoT segments are intentionally left out** of both lists: they are untrusted and pass through the full security stack like any remote client.

3. **Harden on the hardware you have.** The goal is maximum security on the existing Gen 1 Miniserver *without buying new hardware*. Native TLS on the Miniserver, Remote Connect, Trusts, and per-user/per-device identity are Gen 2+ features and are **deferred to a future "v2" with new hardware** — explicitly out of scope here.

4. **The availability trade-off is accepted, not engineered away.** Because remote clients roam onto shared or rotating IPs (mobile carriers, iCloud Private Relay / Cloudflare WARP), the CAPI community blocklist can occasionally block a legitimate user for another tenant's behavior — and a rotating IP **cannot be pre-whitelisted**. We keep the community blocklist for its protection value and resolve such cases reactively (see "Legitimate User Blocked").

---

## Threat Model

### What We're Protecting Against

| Threat | Likelihood | Impact | Mitigation |
|--------|-----------|--------|------------|
| **Internet scanning / reconnaissance** | Certain | High | nftables DROP by default, Host/SNI gate + trap (444, no fingerprint), HARD ban ladder (7d → 90d → 365d), CrowdSec CAPI |
| **Brute force on web UI** | High | Critical | nginx rate limits, CrowdSec scenarios |
| **Application-layer DDoS** | Medium | High | nginx conn limits, timeouts, CrowdSec |
| **Volumetric DDoS** | Low | Critical | *Cannot stop at gateway — ISP/cloud only* |
| **Credential stuffing** | High | Critical | Rate limits + CrowdSec http-cve |
| **Exploitation of known web CVEs** | Medium | Critical | AppSec WAF (virtual patching with CrowdSec hub rules — coverage is what the hub ships, not Loxone-specific) |
| **Lateral movement (LAN → Miniserver)** | Low | High | Proxmox firewall, VLAN isolation |
| **Lateral movement (LAN → Gateway via SSH)** | Low | Critical | `setup_ssh_hardening` — CIS §5.2 drop-in, key-only, `PermitRootLogin no` (HARD mode, once a sudo-capable non-root user has a key), `MaxAuthTries 4`, optional `SSH_ALLOW_USERS` |
| **Passive token capture on the gateway → Miniserver hop** | Low | High | *Cleartext by necessity — Gen 1 has no TLS. Isolate this hop on a dedicated VLAN/link so the same on-LAN attacker modeled above cannot sniff the relayed Loxone token. See note below.* |
| **Config file password extraction** | Medium | High | *Physical access control only* |
| **Cloud DNS hijacking (CVE-2020-27488)** | Low | High | Disable Cloud DNS, use static IP |

### Backend hop — gateway → Miniserver is cleartext

The gateway terminates TLS on `:1080` and proxies **plaintext HTTP** to the Miniserver on `:80`, because Gen 1 hardware cannot speak TLS. Everything the gateway relays — the Loxone `gettoken` HMAC, command query arguments, and the **live session token** — therefore crosses the gateway→Miniserver wire unencrypted. The gateway holds no session of its own; it relays Loxone's token, so capturing that token on this hop is equivalent to capturing the session. This is the **same on-LAN attacker** the lateral-movement rows above already model (a compromised IoT device pivoting on the LAN), and the exposure cannot be removed in code (the Miniserver has no TLS). The compensating control is **network isolation**: place the gateway↔Miniserver path on a dedicated VLAN or point-to-point link so no untrusted LAN device shares that broadcast/routing domain.

### SSH model — LAN-side only

The gateway exposes `:22` only to `SSH_ALLOWED_SUBNETS` via nftables. The internet never sees SSH on this host — there is **no** `endlessh`-style tarpit because there is no public attack surface on port 22 to absorb. The hardening matters for the inside-the-LAN attacker scenario only: a compromised laptop, smart-TV, or IoT toaster trying to pivot from the LAN to the gateway. `deploy.sh` ships a CIS Debian 12 §5.2 drop-in (key-only, VERBOSE log; root login off in HARD mode as soon as a sudo-capable non-root user with a key exists, otherwise `prohibit-password` with a warning so the box can never lock you out) with a first-deploy bootstrap that prevents the lock-yourself-out chicken-and-egg (see `CONFIGURATION-GUIDE.md` → "SSH Key Bootstrap").

### Tunnel path (v2.0, optional) — where enforcement lives

With `ENABLE_TUNNEL=true` (see [`docs/TUNNEL-SETUP.md`](docs/TUNNEL-SETUP.md)) external traffic enters via an operator-owned relay VPS and reaches the gateway's nginx **from loopback** (the frpc process). Three consequences matter for the threat model:

1. **Gateway-side nftables bans cannot drop tunneled attackers** — their packets never cross the gateway's WAN interface. Perimeter enforcement therefore lives on the **relay** (its own CrowdSec + firewall bouncer, installed by default by `install-relay.sh`), where the true source IP is visible. The gateway's AppSec WAF, rate limits and CrowdSec *detection* still apply to every tunneled request — real client IPs are restored via `X-Forwarded-For`, trusted from loopback only with `real_ip_recursive off` (a client-supplied header cannot spoof its source). The relay's firewall bouncer drops banned sources on *every* port it fronts, including the frp control port — a ban of the household's shared WAN IP severs the tunnel and operator SSH at the same time. `RELAY_WHITELIST_IPS` is the relay-side counterpart to the gateway's `CROWDSEC_WHITELIST_IPS` (see `CONFIGURATION-GUIDE.md` → "Households behind one IP"); like its gateway counterpart it only suppresses **locally generated** decisions — CAPI/community-blocklist decisions still apply to a whitelisted IP.
2. **The relay is attack surface you own.** It runs the same philosophy as the gateway: nftables input-drop, version-pinned SHA256-verified binaries, sandboxed systemd units, unattended upgrades, CrowdSec with community blocklists. A compromised relay can observe and manipulate external traffic (it terminates TLS) but holds no Miniserver credentials and cannot reach the LAN beyond the single tunneled port.
3. **The tunnel token is a credential.** Anyone holding it can connect a rogue frpc to your relay; `proxyBindAddr = 127.0.0.1` plus `allowPorts` limit the blast radius to hijacking the one loopback port (denial of service / traffic interception at the relay). Stored 0640 on both sides; rotate yearly and on any suspicion.

frpc itself runs on the gateway as a dedicated unprivileged user under a strict systemd sandbox (`ProtectSystem=strict`, empty capability set, `@system-service` syscall filter, `MemoryMax=256M`) — a compromised frpc process cannot write outside its runtime state or escalate.

### What the Miniserver CANNOT Do (Gen 1 Limitations)

- No HTTPS/TLS (hardware can't handle SSL CPU load)
- No WebSocket over WSS
- Passwords in config XML are encrypted, not hashed — decryptable in memory
- No multi-factor authentication
- No session timeout controls
- No built-in rate limiting
- No IP-based access control
- No audit logging
- Firmware updates have slowed; the last known security patch was in 2020 (Cloud DNS vulnerability CVE-2020-27488). New security features (TLS, Remote Connect, Trusts) are Gen 2+ only.

### What the Gateway DOES

The gateway is the **entire security layer**. Every protection the Miniserver lacks is implemented here.

---

## Architecture

```
Internet ──► Router:1080 ──► Gateway VM:1080 ──► Loxone:80
                    │              │
                    │              ├── nginx (proxy, rate limits, headers)
                    │              ├── CrowdSec (IDS, CAPI blocks, AppSec WAF)
                    │              ├── nftables (input DROP, allow :1080 + SSH)
                    │              ├── AppArmor (nginx profile: complain → opt-in enforce)
                    │              ├── auditd (config change monitoring)
                    │              ├── Discord alerts (real-time notifications)
                    │              └── Network watchdog (self-healing monitor)
                    │
                    └── LAN:<LAN_SUBNET> ──► Loxone:80 (direct, bypass)
```

---

## Implemented Protections

### Layer 1: Network Firewall (nftables)

- Input policy: **DROP**
- Allowed inbound: SSH (LAN + site2site only), :1080 (any source)
- Forward policy: DROP
- CrowdSec bouncer manages dynamic `table ip crowdsec` for live blocks
- Static rules in `table inet filter` never wiped on reload
- GeoIP drop sets (`@geoip_blocklist` for IPv4, `@geoip_blocklist6` for IPv6, `/etc/nftables.d/99-geoip.conf`): ipdeny.com lists for CN, RU, KP and IR, loaded at deploy and refreshed nightly at 03:00 by `geoip-block.sh`. Each list is retried with backoff and must pass validation before it can replace the active one (CIDR lines only, so an HTML error page never reaches nftables; a minimum count; no shrink beyond 50 % against the last known-good list). If any list fails, the last known-good set stays loaded and the reason per country (curl error, HTTP status, validation) is logged to `/var/log/loxprox-cron.log`. A list not refreshed for 3 days raises one Discord WARNING and an item in the panel's "what to do" list; the IPv6 list has its own stamps and its own alert. `GEOIP_IPV6_ENABLED="false"` empties the IPv6 set (IPv4 only). Note: a blocked country also blocks your own access from there (travel).
- Egress restriction (output chain rules commented `loxprox-egress`): the policy stays accept, because root needs egress for acme.sh, apt, the CrowdSec CAPI and Discord. nginx's worker (`www-data`) — the internet-facing process — may reach loopback (the AppSec component) and the Miniserver, nothing else; everything else it sends is dropped and rate-limit logged. A compromised worker cannot pivot into the LAN or call home.

### Layer 2: Reverse Proxy (nginx)

- Rate limit: 10 req/s per IP, burst 100
- Connection limit: 20 concurrent per IP
- Slowloris protection: aggressive timeouts (10-15s)
- Security headers: X-Frame-Options, X-Content-Type-Options, Referrer-Policy, **Content-Security-Policy**, **Permissions-Policy**
- **Host/SNI gate (TLS mode).** `:1080` serves only `TLS_DOMAIN` plus `EXTRA_SERVER_NAMES`. A request for anything else — a bare IP, no SNI, a foreign `Host` (which is how Shodan/Censys-style crawlers connect) — lands in a trap default server: a self-signed `CN=invalid` certificate so the handshake completes, then a `444` (connection closed, not one byte of fingerprint) and an entry in `/var/log/nginx/loxprox-trap.log`. `:80` behaves the same; only the real name keeps its ACME HTTP-01 challenge path. Cleartext `http://` to `:1080` for the real name still gets the 301 grace redirect to `https://`. **Consequence: every app and device must use the host name with `https://`, never the IP** — an IP connection is a trap hit and is banned (HARD ladder).
- **Trap exemption (`TRAP_EXEMPT_IPS`, default empty).** For a known service that probes the bare IP, such as a vendor cloud probe. Exempt sources are never written to the trap logs, and the CrowdSec whitelist `loxprox/trap-exempt` keeps every local scenario from alerting on or banning them (community-blocklist decisions still apply). In TLS mode, their cleartext request to `:1080` gets the real server's 301, as before the trap: to `https://$host:1080`, the address they asked for. It never names the gateway, so `TLS_DOMAIN` is not disclosed to the third party. Everything else on the trap servers is still a `444`. Exempt is **not trusted**: these sources stay outside the nginx `$loxprox_lan` geo, so the rate limits, the auth/WebSocket limits and the admin/unknown denials apply to them. `deploy.sh` refuses an entry that is trusted (loopback, `LAN_SUBNET`, `TRUSTED_SOURCES`) or inside a trusted network, and one that overlaps `CROWDSEC_WHITELIST_IPS`.
- **Path classes.** Every request falls into one class: *trap* paths (`/.env`, `/.git`, `*.php`, `/wp-*`, `/cgi-bin/`, `/vendor/phpunit`, `/HNAP1`, `/boaform`, `/actuator`) and the methods `CONNECT`/`TRACE`/`TRACK`/`PROPFIND` get a `444`, the trap log and a HARD ban; *admin* webservices: the plain paths of the file-system and system-control commands (such as `fsget`, `fsdel`, `sys/reboot`, `sps/restart`) are answered with `403` from the internet while `REMOTE_ADMIN_PATHS="deny"` (the default; the LAN and `TRUSTED_SOURCES` are exempt, `CROWDSEC_WHITELIST_IPS` is not). No LoxProx scenario bans on a 403, but repeated 403s/404s still count toward the stock `crowdsecurity/http-probing` scenario, which can lead to a SOFT ban. This filters plain HTTP paths only: the same commands can still reach the Miniserver inside the encrypted command form (`jdev/sys/enc` / `fenc`) or over the authenticated WebSocket, so the Miniserver's own credentials remain the real control; *app* paths are proxied; *unknown* paths are proxied and written to `/var/log/nginx/loxprox-unknown.log` (`UNKNOWN_PATH_MODE="log"`, the learning phase) or answered with a local `404` (`"deny"`). Trap checks run before the rate limits and the AppSec subrequest, so a scanner path never costs a WAF round-trip.
- Authentication endpoints (`getkey`, `getjwt`, `gettoken`, `authwithtoken`, `refreshjwt`) are limited to 3 req/s per untrusted address (burst 30), and at most 6 concurrent `/ws/` connections are allowed per untrusted address. The LAN and `TRUSTED_SOURCES` are never counted; `CROWDSEC_WHITELIST_IPS` entries are.
- `server_tokens off` (set in the http block since the 2026-10 hardening release — **earlier versions of this document claimed it while nothing set it, so the gateway answered `Server: nginx/<version>`**; the line is skipped only if you already set `server_tokens` in `nginx.conf` yourself); `proxy_hide_header Server` and `proxy_hide_header X-Powered-By` to prevent backend version leakage
- The Miniserver's own copies of the headers the gateway sets (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, CSP, `Permissions-Policy`, HSTS) and its deprecated `X-XSS-Protection` are dropped with `proxy_hide_header`, so every security header reaches the client exactly once — the Miniserver's `X-Frame-Options: deny` next to the gateway's `SAMEORIGIN` was a conflicting pair
- Buffer limits to prevent memory exhaustion
- AppSec subrequest: every request evaluated by CrowdSec WAF before proxying

### Layer 3: Intrusion Detection (CrowdSec)

- CAPI community blocklist: IPs that CrowdSec's community reports as malicious are auto-blocked
- Local scenarios: nginx bad requests, SSH brute force, HTTP CVEs
- AppSec WAF: virtual patching for known CVEs, SQLi, XSS, path traversal
- **Two ban ladders** (`/etc/crowdsec/profiles.yaml`, managed by `deploy.sh`; the original is kept as `profiles.yaml.loxprox-orig`): scenarios matching `BAN_HARD_SCENARIOS` — the unambiguous scanner ones (CVE/virtual-patching probes, sensitive-file, backdoor, path-traversal and admin-interface probing, open-proxy probing, and the trap) — ban for `BAN_HARD_LADDER` = 7 days, then 90 days, then 365 days. Everything else uses `BAN_SOFT_LADDER` = 24 hours, 7 days, 30 days, 90 days. `progressive-ban.py` (cron every 15 minutes, under `flock`) extends repeat offenders along the ladder and never shortens a ban. Its extensions carry the reason `repeat-offender-hard-<n>` (HARD) or `repeat-offender-<n>` (SOFT).
- **One-year offence memory**: offences count inside `PROGRESSIVE_BAN_WINDOW_DAYS` (365). CrowdSec's package default forgot every alert after 7 days (and 5000 alerts), so a returning scanner always started at the bottom; `config.yaml.local` now keeps the alert history for at least 400 days.
- **Three LoxProx scenarios** (`crowdsec/scenarios/`, installed to `/etc/crowdsec/scenarios/`): `loxprox/scanner-trap` (one trap-log hit triggers a HARD ban; with `TRAP_BAN_MODE="observe"` it runs in simulation and only alerts, for the first rollout), `loxprox/unknown-path` (six distinct unknown paths from one address; SOFT ladder) and `loxprox/auth-bf` (burst of Loxone authentication requests; SOFT ladder). The last two run in CrowdSec **simulation mode** in this release — they raise alerts but do not ban — while their thresholds are checked against real roaming-phone traffic (`unknown-path` is simulated only while `UNKNOWN_PATH_MODE="log"`).
- Daily hub refresh (04:30, `hub-refresh.sh`), the only unattended hub update. It upgrades every installed hub item (`cscli hub upgrade`, never `--force`): the same daily freshness as CrowdSec's own timer, so new ban scenarios and virtual patches (how new CVEs reach the WAF) keep arriving. It reloads CrowdSec only if an item's version changed. Accepted risk: an upstream parser or scenario change can alter what is banned without a review. Locally modified ("tainted") items are left alone and reported on Discord (*CrowdSec Hub Items Not Upgraded*), once each time that list changes. Before upgrading, it snapshots the hub where CrowdSec says it is (`cscli config show`; the last 7 snapshots are kept in `/var/lib/loxprox/hub-snapshots/`). It upgrades nothing unless the snapshot holds the hub index and every installed item's file; otherwise it sends a WARNING *CrowdSec Hub Snapshot Failed*. If CrowdSec does not come back, it rolls back with a CRITICAL *CrowdSec Rule Update Rolled Back*, *CrowdSec Down — Gateway Serving Errors* or *CrowdSec Rule Rollback Failed* that names the changed items. The CrowdSec package's own `crowdsec-hubupdate.timer`, which upgraded every installed hub item each night with no snapshot and no rollback, is masked by `deploy.sh`.
- **Never-ban and trust are separate lists.** The CrowdSec whitelist (`CROWDSEC_WHITELIST_IPS`) holds the sources that are never banned: the LAN, other internal networks such as a site-to-site VPN, and optionally the household's own uptime monitor. Their requests still get the limits and denials. nginx trusts only loopback, `LAN_SUBNET` and `TRUSTED_SOURCES`, for example a site-to-site VPN the Miniserver is administered from. `TRAP_EXEMPT_IPS` is a third, narrow list: a known prober that is neither trusted nor logged by the trap. Services the Miniserver calls (push notifications, mail) are outbound and belong in none of them.
- **Each log acquired once** (`/etc/crowdsec/acquis.d/`): `nginx.yaml` reads the gateway's access and error logs and nginx's own `access.log`/`error.log` (the `:80` ACME server writes there), `loxprox.yaml` the trap and unknown-path logs; `loxprox-trap-hosts.log` is not read. SSH comes from sshd's journal (`ssh.yaml`, unit `ssh.service`), since Debian 12 has no `/var/log/auth.log` without rsyslog. `deploy.sh` disables the CrowdSec package's own `setup.nginx.yaml` and `setup.sshd.yaml`, which read the same logs a second time (it keeps them as `*.loxprox-disabled`): a log read twice made CrowdSec stop reading it at the nightly logrotate. `test-gateway.sh` checks that each log is acquired once

### Layer 4: Application Security (AppSec WAF)

- Mode: `APPSEC_MODE` — **enforce** (default, blocks matched requests with 403) or **monitor** (alerts via `cscli alerts list`, never blocks; for verifying no false positives before switching to enforce)
- Collection: `crowdsecurity/appsec-virtual-patching` (virtual patching for known CVEs in common software; the rule set is maintained in the CrowdSec hub and refreshed by the daily hub refresh)
- Listens on `127.0.0.1:7422`
- Evaluates every request before it reaches Loxone
- **Authentication**: AppSec requires the CrowdSec firewall bouncer API key in the `X-Crowdsec-Appsec-Api-Key` header
- **Required headers**: `X-Crowdsec-Appsec-Ip`, `X-Crowdsec-Appsec-Uri`, `X-Crowdsec-Appsec-Verb`
- The nginx `auth_request` subrequest passes these headers automatically via `/etc/nginx/crowdsec-appsec.conf`
- **Risk note**: The AppSec API key is stored in `/etc/nginx/crowdsec-appsec.conf` (mode 640, root:www-data). If an attacker achieves local file read (e.g., via LFI in Loxone or a compromised nginx worker), they could extract this key and bypass the WAF. This is a known, accepted risk for this architecture. Mitigation: keep Loxone and nginx fully patched; consider systemd `LoadCredential=` for memory-only secret injection (requires njs/Lua in nginx).
- **Bootstrap-failure behavior**: if the AppSec component can't be brought up at deploy time (e.g. CrowdSec rejects the config), `deploy.sh` installs a pass-through stub in place of the WAF integration instead of leaving nginx answering 500 to every request — traffic keeps flowing, just without WAF inspection, and the run exits `3` to flag the degradation. CrowdSec's IP-level detection (Layer 3) and the firewall bouncer are unaffected; only request-content inspection is down until a re-run fixes the underlying cause.
- AppSec metrics: `cscli metrics | grep -A3 Appsec`

### Layer 5: System Hardening

- AppArmor: nginx profile (`apparmor/usr.sbin.nginx`), loaded in **complain mode** on every deploy — violations are logged, not blocked — until the operator sets `APPARMOR_NGINX_MODE="enforce"` in `deploy.conf` after the soak described in [ADR 0006](docs/adr/0006-apparmor-nginx-profile-complain-first.md)
- systemd: PrivateTmp, NoNewPrivileges, ProtectKernelTunables, etc.
- Kernel: syncookies, rp_filter, dmesg_restrict, kptr_restrict, ASLR
- auditd: monitors nginx/crowdsec/nftables config changes, auth files, sudo, and LoxProx's own state — `/etc/loxprox` (config, TLS), `/etc/apparmor.d` (policy) and the root-run scripts under `/opt/loxprox`
- unattended-upgrades: auto-reboot at 03:00 for kernel patches. Origins are matched by codename and label (`Origins-Pattern`), not by archive name: the old archive-based form matched nothing once Debian 12 became oldstable (its security archive is now `oldstable-security`), so security updates had silently stopped on gateways deployed before this release. The CrowdSec package repository is deliberately excluded — CrowdSec upgrades are staged by hand (the monitor tells you when one is available)
- SSH HARD mode (`--finalize-ssh`): `PermitRootLogin no` only if a non-root account has an authorized key, a login shell and working sudo (`sudo`/`wheel`/`admin` plus a usable password or a `NOPASSWD: ALL` rule); otherwise it stays `prohibit-password` with a warning, so the step does not lock root out. `--finalize-ssh` reads `deploy.conf`, so the optional `SSH_ALLOW_USERS` applies there too: it writes an `AllowUsers` line, refused (with a warning) unless a listed account has a login shell (HARD mode also requires a key) and one listed account can log in and become root, or root is listed and can log in itself

### Layer 6: Monitoring & Alerting

- **Discord webhook**: real-time alerts for blocks, anomalies, service failures
- **Security monitor** (60s cycle): CrowdSec decisions, nginx errors, auth attempts, AppSec detections, system resources
- **Breach-hardening alerts** (same 60s cycle, all Discord): *Remote Session From a New ASN* (a remote client on the Loxone port from a provider network not seen before; the first `ASN_LEARNING_DAYS` days only learn; switch off with `SESSION_ALERT_ENABLED="false"`; client addresses are masked in the alert), *Firewall Integrity Failure* (input policy, GeoIP sets or `loxprox-egress` rules missing — an older deploy that lacks only the new elements raises a WARNING instead), *Security Updates Not Installing* (a Debian-Security update pending longer than `SEC_UPDATE_MAX_AGE_DAYS`), *CrowdSec Update Available* (informational), *High Loxone Auth Request Rate* (more than `AUTH_RATE_ALERT_PER_CYCLE` `getkey`/`getkey2`/`getjwt`/`gettoken`/`authwithtoken`/`refreshjwt` requests, in both the `jdev/` and `dev/` spellings, all clients together, in one cycle) and *GeoIP IPv6 Blocklist Stale*. The firewall set-content check runs hourly; the input policy and the egress rules are checked every cycle. *New CrowdSec Ban* covers SOFT bans only (at most 15 entries per message); HARD bans are summarised in one *Daily HARD Ban Digest* (INFO, 08:00, sent even when the count is 0; in observe mode it adds the number of observed trap hits and a review line)
- **CrowdSec log-reading watchdog** (same 60s cycle): when CrowdSec logs that a log reader died, or a watched log (access, trap, unknown-path) grows three times while CrowdSec reads none of it, the monitor restarts crowdsec and sends *CrowdSec Log Reading Stopped — Restarted* (WARNING, naming the log and the time). It restarts at most once an hour and only on that evidence, because AppSec answers 500 for the seconds of a restart. A repeat within the hour is reported as *CrowdSec Log Reading Still Stopped* (HIGH) without a restart; if crowdsec does not come back, *CrowdSec Down After a Log-Reading Restart* (CRITICAL)
- **Network watchdog** (60s cycle): Detects network-layer failures (dhclient death-spiral, kernel routing corruption, interface desync) that process-level checks miss. Self-heals by restarting services; reboots as last resort with pre/post-reboot Discord reporting and anti-loop protection. A `502`/`504` from the local nginx proves the **listener is alive** (only the Miniserver behind it isn't answering), so it counts as healthy and never triggers a heal or reboot — a Miniserver outage instead raises its own alert-only "Miniserver Unreachable" notice, with a recovery notice once it answers again. In TLS mode the watchdog probes `:1080` under the real host name (resolved to loopback), because the Host/SNI gate answers a request for `127.0.0.1` with `444`. During a TLS-mode deploy the watchdog timer is disabled and re-armed at the end; a run that stops early prints `network-watchdog → NOT ARMED` — re-run `sudo bash deploy.sh`, do not start the timer by hand.
- **Log rotation**: 90-day retention for the nginx access, trap and unknown-path logs (the forensic window for a year-long offence history), 14 days for the nginx error and AppSec logs; LoxProx's own `/var/log/loxprox-*.log` weekly or at 10 MB, 8 compressed generations; the systemd journal is capped at 300 MB
- **Scheduled-job guard**: `deploy.sh`'s health check and `test-gateway.sh` fail when cron has rejected `/etc/cron.d/loxprox` since it was last written — cron ignores a rejected file as a whole, so progressive ban, the daily backup and the GeoIP refresh would otherwise stop silently
- **Config backup**: daily automated backup to `/root/loxprox-backups/`
- **Test suite**: `sudo ./test-gateway.sh` validates all components post-deploy

---

## What Could Be Added (Future Hardening)

### Fail2ban (redundant but extra layer)
- SSH: max 3 failed logins in 10 min = 1 hour ban
- nginx: 404 scanning detection
- Status: Not installed — CrowdSec handles this natively

### TLS Termination on :1080 (shipped in v1.5.0, opt-in)

The Miniserver itself still cannot speak TLS (Gen 1 CPU constraint — unchanged), so the no-TLS device behind the gateway remains the architectural reality. What changed in v1.5.0: **the gateway can now terminate HTTPS on `:1080` toward the public side** via `acme.sh` + HTTP-01, with an automatic renewal cron that's verified after every deploy. The acme.sh installer is pinned by SHA256 (no `curl|bash`), the issued cert lives at `/etc/loxprox/tls/` (mode 0640), and the public surface widens by exactly one listener — `:80`, scoped to `/.well-known/acme-challenge/` plus a 301 redirect to HTTPS-on-1080. Off by default; toggled by a single `ENABLE_TLS` key in `/etc/loxprox/deploy.conf`. The disable path reverts the site and cancels the renewal cron but keeps the cert files, so flipping back is fast. Full runbook: [`docs/TLS-SETUP.md`](docs/TLS-SETUP.md).

### Volumetric DDoS Protection
- **Cannot be done at this gateway** — 1 GB RAM / 1 vCPU
- Options: Cloudflare Spectrum, AWS Shield, ISP-level scrubbing
- Status: Documented limitation

### Network Segmentation
- Place Loxone in isolated VLAN
- Gateway in DMZ VLAN
- Firewall rules: only gateway IP → Loxone:80
- Status: Requires router/Proxmox changes

### Honeypot Endpoints
- Shipped with the 2026-10 hardening release as the scanner trap (see Layer 2 and Layer 3): scanner-only paths, foreign Host/SNI values and scanner methods end in `loxprox-trap.log` and a HARD ban
- Not a fake login page: no Loxone endpoint matches a trap path, and the trap answers with `444` rather than a decoy

---

## Operational Commands

```bash
# Verify all components
sudo bash test-gateway.sh

# Check CrowdSec decisions
sudo cscli decisions list

# Check CrowdSec alerts
sudo cscli alerts list

# Check AppSec metrics
sudo cscli metrics | grep -A3 Appsec

# Check nftables rules
sudo nft list ruleset

# View real-time nginx access log
sudo tail -f /var/log/nginx/loxone-access.log

# View monitor log
sudo tail -f /var/log/loxprox-monitor.log

# Manually ban an IP
sudo cscli decisions add --ip 1.2.3.4 --duration 4h --reason "manual-ban"

# Unban an IP
sudo cscli decisions delete --ip 1.2.3.4

# Re-run full deployment
sudo bash deploy.sh
```

---

## Incident Response Playbook

### Gateway Unresponsive

1. Check Proxmox console: `systemctl status nginx crowdsec`
2. If overwhelmed: revert router forwarding to Loxone IP directly
3. Investigate logs later, restore gateway, re-cutover

### Legitimate User Blocked

1. `cscli decisions list` → find their IP
2. `cscli decisions delete --ip <IP>`
3. Add to whitelist if recurring **and the IP is stable** (a fixed LAN/VLAN subnet, a static remote office, etc.)

**Roaming / shared-egress clients (mobile).** A remote user on a mobile carrier, iCloud Private Relay, or Cloudflare WARP egresses from a **shared, rotating** IP (e.g. `104.28.x.x` for Private Relay). The CAPI community blocklist can list such an IP because of *another* tenant's behavior, blocking your user through no fault of their own. You **cannot** pre-whitelist a rotating IP — there is no stable target. This is an accepted trade-off of keeping the community blocklist on a no-VPN public path (see "Scope & Design Invariants"). Handle it reactively with step 2; if a trusted user is hit repeatedly, advise them to disable Private Relay / WARP so they present a more stable carrier IP.

> **Not a ban — the `https://` migration trap.** If a Loxone app "can't connect" but `cscli decisions list` shows **no** decision for its IP, the cause is almost always the TLS scheme, not a block. See "The Loxone app can't connect after I enabled TLS" in `CONFIGURATION-GUIDE.md`.

> **A ban after the hardening release usually means the IP, not the host name.** In TLS mode, an app or device configured with the gateway's IP address (or a host name that is not in `TLS_DOMAIN` / `EXTRA_SERVER_NAMES`) hits the trap and is banned on the first request with the HARD ladder — 7 days, then 90, then 365. Unban it (step 2), then re-add the connection with `https://<your-domain>:1080`. The plain admin webservice paths are also answered with `403` from the internet now (`REMOTE_ADMIN_PATHS="deny"`; repeated 403s can still feed `crowdsecurity/http-probing`, a SOFT ban) — do remote configuration from the LAN, or set `REMOTE_ADMIN_PATHS="allow"` if you need it.

### Loxone Unreachable Externally

1. Verify router forwarding: external 1080 → `<GATEWAY_IP>:1080`
2. Verify gateway health: `systemctl status nginx`
3. Verify gateway → Loxone reachability: `curl http://<LOXONE_IP>:80/jdev/cfg/api`
4. Probe the gateway listener on the gateway itself. In TLS mode use the real name — a request for `127.0.0.1` hits the trap: `curl --resolve <domain>:1080:127.0.0.1 https://<domain>:1080/jdev/cfg/api`
5. Check nginx error log for backend timeouts
6. Run test suite: `sudo bash test-gateway.sh`

### Discord Webhook Rotation

If a webhook URL is compromised or you need to rotate credentials:
1. In Discord: Server Settings → Integrations → Webhooks → Delete the old webhook
2. Create a new webhook and copy the URL
3. Update `DISCORD_WEBHOOK_URL` in `/etc/loxprox/config.env`
4. Re-run `deploy.sh` or restart the monitor timer: `systemctl restart loxprox-monitor.timer`
5. Verify: trigger a test alert (e.g., `sudo /opt/loxprox/discord-alert.sh INFO "Test" "Rotation verified"`)

**Note**: The webhook URL is stored in `/etc/loxprox/config.env` with mode 640. Only root and the loxprox group can read it.

### AppSec Returning 401 Errors

If you see AppSec 401 errors in nginx logs, the bouncer API key may have changed:
1. Read current key: `sudo awk '/^api_key:/ {print $2}' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` — the first real value wins (installs from v3.0.0 and earlier keep the key in `.yaml.local`, packagecloud's bouncer package writes it into the main `.yaml`; `${API_KEY}` is a placeholder, not a key)
2. Update `/etc/nginx/crowdsec-appsec.conf` with the new key
3. `sudo nginx -s reload`
4. Or simply re-run `deploy.sh` which regenerates the include file automatically

---

## Compliance Notes

- **No GDPR/Privacy compliance** on the Miniserver itself — logs contain IP addresses
- Gateway logs include source IPs (required for security analysis)
- Discord alerts include IP addresses and request details
- Retention: 90 days for the nginx access, trap and unknown-path logs, 14 days for the nginx error and AppSec logs, system logs managed by journald; CrowdSec keeps its alert history (source addresses and scenarios) for at least 400 days to remember repeat offenders
