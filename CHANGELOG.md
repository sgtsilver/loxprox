# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

Debian 13 (Trixie) is now a supported target next to Debian 12, and on
Debian 13 the gateway's `:1080` prefers the post-quantum hybrid key exchange
`X25519MLKEM768`. Decision record: `docs/adr/0007-debian-13-and-post-quantum-tls.md`.

### Upgrade notes for an existing Debian 12 gateway

Run `sudo bash deploy.sh` as usual. On its first run it:

- rewrites `/etc/apt/sources.list.d/crowdsec.list` from the `debian bookworm`
  suite to packagecloud's `any any main` suite (only if the file holds exactly
  the line an earlier `deploy.sh` wrote — anything else is left alone with a
  warning) and adds `/etc/apt/preferences.d/loxprox-crowdsec`;
- replaces Debian's `crowdsec-firewall-bouncer` (0.0.25) with packagecloud's
  `crowdsec-firewall-bouncer-nftables`, keeping the bouncer config and its
  API key, then **removes** (not purges) Debian's package. The bouncer
  restarts once; nothing has to be re-registered. If the removal fails, the
  deploy says so: run `sudo apt-get remove crowdsec-firewall-bouncer` —
  **never `purge`**, which deletes the API key file and unregisters the
  bouncer;
- regenerates the nginx site once (template v9). The result is the same as
  before on Debian 12: OpenSSL 3.0 gets no `ssl_ecdh_curve` line.

`nginx-extras` stays installed; the gateway no longer needs it. Removing it
is optional: `sudo apt-get remove nginx-extras && sudo apt-get install nginx`,
then `sudo nginx -t && sudo systemctl reload nginx`.

After an in-place upgrade to Debian 13, run `sudo bash deploy.sh` again: the
TLS probe now passes and the site regenerates with the hybrid group.

### Added

- **Debian 13 support.** The OS gate parses `ID` / `VERSION_ID` from
  `/etc/os-release` and accepts Debian 12 and 13 silently; any other OS still
  gets a warning and the deploy continues. The old check grepped for
  `bookworm|12` and matched unrelated fields. Same gate in
  `tunnel-relay/install-relay.sh`.
- **Post-quantum TLS on `:1080`.** A deploy-time probe runs `nginx -t` on a
  throwaway config with
  `ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1:secp384r1";`. Only if
  nginx accepts it (OpenSSL ≥ 3.5, Debian 13) is the line written — into both
  `:1080` servers, because OpenSSL takes the groups from the default server
  (the scanner trap), not from the server SNI selects. On OpenSSL 3.0 nothing
  is written, so `nginx -t` can never fail on it and `:1080` can never fall
  back to plain HTTP because of it. The probe result is part of the site's
  render fingerprint; site template v9.
- **`/var/log/nginx/loxprox-tls.log`** — one line per TLS request to the real
  host: time, client, SNI, protocol, `$ssl_curve`, cipher. Rotated after
  14 days, not read by CrowdSec; the access-log format CrowdSec, the Panel and
  the monitor parse is unchanged.
- `test-gateway.sh` checks on OpenSSL ≥ 3.5 that both `:1080` servers carry
  the group line and that `openssl s_client -groups X25519MLKEM768` against
  `:1080` with the real SNI negotiates it; on OpenSSL 3.0 it skips with a note.
- CI runs the container tests on `debian:12` and `debian:13` (config
  generation, logrotate, `apparmor_parser`, nginx under the profile, the
  edge/TLS tests including the negotiated group, nftables / u-u / sshd host
  checks). The Debian 12 jobs keep their names; Debian 12 with `nginx-extras`
  stays as the legacy-install case.

### Changed

- **CrowdSec repository: packagecloud's `any any main` suite** on both
  releases (packagecloud has no `trixie` suite). An apt pin keeps Debian's own
  `crowdsec` (1.4.6, no AppSec) and `crowdsec-firewall-bouncer` out for good.
  Same in `tunnel-relay/install-relay.sh` and the reference
  `phase2-gateway/install-gateway.sh`.
- **New installs get Debian's plain `nginx`** instead of
  `nginx nginx-extras`. The gateway uses only built-in modules (`ssl`,
  `realip`, `auth_request`, `limit_req`, `limit_conn`, `map`, `geo`). The
  AppArmor profile keeps the Lua / Perl rules for hosts that still load them.
- The AppSec include reads the bouncer API key from `.yaml.local` and, if
  that has none, from the main bouncer YAML (where packagecloud's package
  writes it). `SECURITY.md`'s key-rotation step names both files.
- The unattended-upgrades origin check in `test-gateway.sh` models the
  packagecloud `any` suite; `tests/host-integration.sh` reads the security
  codename from the container instead of hard-coding `bookworm-security`.

### Fixed

- **The firewall bouncer was Debian's 0.0.25, not packagecloud's.**
  `deploy.sh` installed `crowdsec-firewall-bouncer`, a name packagecloud does
  not carry (its package is `crowdsec-firewall-bouncer-nftables`), so apt
  silently took Debian's old build. It now installs the `-nftables` package
  and migrates existing installs as described above.
- **Fresh installs aborted at the CrowdSec key check.** The sanity check ran
  `gpg --dry-run --import`, which gnupg 2.4 (Debian 13) fails with exit code 2
  when root has no `~/.gnupg` yet — "Downloaded CrowdSec GPG key is invalid"
  for a valid key. Every gpg call that reads the key (sanity check,
  fingerprint extraction, dearmor into the apt keyring) now runs in a
  throwaway `GNUPGHOME`, and the check looks for a `pub:` record instead of
  trusting gpg's exit code. Same in `tunnel-relay/install-relay.sh`.
- **The AppArmor nginx profile was never loaded on a stock Debian host, while
  the deploy reported it loaded.** Debian 12 and 13 ship `apparmor` but not
  `apparmor-utils`; `deploy.sh` installed the utils only together with a
  missing `apparmor`, so `aa-complain` was "command not found", the failure
  was ignored and the deploy printed `[OK] … COMPLAIN mode`. The utils are now
  installed whenever `aa-complain` or `aa-enforce` is missing, a failing
  `aa-complain` / `aa-enforce` is reported, and the mode is read back from
  `/sys/kernel/security/apparmor/profiles` before anything is reported as
  OK. If `aa-complain` fails, the profile is removed from `/etc/apparmor.d`
  again, because without the flag `aa-complain` writes, the next boot would
  load it in enforce mode.

## [3.0.0] — 2026-11-21

The theme of this release: **scanner elimination — much longer bans and much
less tolerance.**
On 2026-10-18 Loxone, the vendor, was breached and customer data leaked.
Crawlers such as Shodan and Censys fingerprint Loxone endpoints, and a
gateway that answers them politely stays on their lists. This release makes
the gateway stop answering: anything that is not the Loxone app talking to
the real host name gets no response at all, and the address is banned for
much longer. The family's roaming phones (mobile carriers, iCloud Private
Relay) keep working.

An audit of the live gateway for this work also found two protections that
were documented but not real:

- `SECURITY.md` said `server_tokens off` was set. Nothing set it, and the
  gateway answered `Server: nginx/<version>`;
- unattended-upgrades matched Debian's security archive by name. Once
  bookworm became oldstable, the archive was renamed to `oldstable-security`,
  nothing matched, and security updates had silently stopped.

Both are fixed and covered by tests. A v2.3.0 install upgrades in place with
`sudo bash deploy.sh` over SSH; read **Behaviour changes you must act on**
first.

### Behaviour changes you must act on

- **Use the host name with `https://`, never the IP.** With TLS on, `:1080`
  and `:80` answer only `TLS_DOMAIN` plus `EXTRA_SERVER_NAMES`. A bare IP, a
  missing SNI or a foreign `Host` is a trap hit: a 444, an entry in the trap
  log and a HARD ban (7 days on the first offence). Re-add every Loxone app
  and device with the host name. Cleartext `http://<name>:1080` for the real
  name still gets the 301 redirect to HTTPS (grace redirect, never banned).
  Without TLS the gate does not exist and every Host is served as before.
- **The plain admin webservice paths are now answered with `403` from the
  internet.** That covers the file-system and system-control commands
  (`fsget`, `fsdel`, `sys/reboot`, `sps/restart`, the `cfg` setters and so
  on); the LAN and `TRUSTED_SOURCES` are exempt. No LoxProx scenario
  bans on a 403, but repeated 403s/404s still count toward the stock
  `crowdsecurity/http-probing` scenario, which can lead to a SOFT ban. This
  filters plain HTTP paths only: the same commands can still reach the
  Miniserver inside the encrypted command form (`jdev/sys/enc` / `fenc`) or
  over the authenticated WebSocket, so the Miniserver's own credentials
  remain the real control. Set `REMOTE_ADMIN_PATHS="allow"` if you need
  remote Loxone Config access through the gateway.
- **Root SSH login is off in HARD mode.** The deploy and `--finalize-ssh`
  now write `PermitRootLogin no` only when a non-root account has an
  authorized key, a login shell and working sudo: membership in
  sudo/wheel/admin **plus** a usable password or a `NOPASSWD: ALL` rule (an
  account made with `adduser --disabled-password` and no NOPASSWD rule does
  not count). Otherwise (for example when root's key is the only key on the
  box) it stays `prohibit-password` with a warning, so the step cannot lock
  you out. `SSH_ALLOW_USERS` is written only when a listed account can log in
  and become root, or root is listed with a key — `AllowUsers` keeps everyone
  else out, root included. Copy your key to a sudo user, check in a second
  session that `sudo -v` works for it, and re-run
  `sudo bash deploy.sh --finalize-ssh`.
- **Probing `:1080` on the gateway itself changed.** In TLS mode
  `curl http://127.0.0.1:1080` now hits the trap. Use
  `curl --resolve <domain>:1080:127.0.0.1 https://<domain>:1080/jdev/cfg/api`.
  The network watchdog, the tunnel watchdog, `test-gateway.sh` and the
  deploy's own health probe already do this.
- **Bans are much longer.** The first offence of an unambiguous scanner
  scenario now costs 7 days (was 4 hours), repeat offences 90 and then 365
  days. See Security.
- **`CROWDSEC_WHITELIST_IPS` only stops bans; trust is `TRUSTED_SOURCES`.**
  New in this release, nginx exempts a trusted set — loopback, `LAN_SUBNET`
  and the new `TRUSTED_SOURCES` (default empty) — from the admin-path 403,
  the unknown-path deny and the auth and WebSocket limits. Whitelist entries
  are not in that set: the whitelist is where "never ban" addresses go, such
  as a household WAN IP behind CGNAT or a monitoring service, and everyone
  else sending from such an address must not be trusted. Whitelisted
  addresses outside `LAN_SUBNET` therefore get the same 403 and limits as any
  internet source. If a whitelisted network really needs the admin paths,
  add it to `TRUSTED_SOURCES` before you deploy (see Upgrade notes).

### Security

- **Host/SNI gate and trap (TLS mode).** The real `:1080` server answers
  only the gateway's names. Everything else lands in a trap default server:
  a self-signed `CN=invalid` certificate so the handshake completes, then a
  444 (connection closed) and `/var/log/nginx/loxprox-trap.log`. `:80`
  behaves the same except for the ACME HTTP-01 path of the real name. The
  nginx site is regenerated (template version 6).
- **Path classes** (`map $uri $loxprox_path_class`).
  - *Trap* paths (`/.env`, `/.git`, `*.php`, `/wp-*`, `/cgi-bin/`,
    `/vendor/phpunit`, `/HNAP1`, `/boaform`, `/actuator`) and the methods
    CONNECT, TRACE, TRACK and PROPFIND get a 444, the trap log and a HARD
    ban. They are checked before the rate limits and the AppSec subrequest.
  - *Admin* webservices get a 403 from the internet (`REMOTE_ADMIN_PATHS`).
  - *Unknown* paths are proxied and written to
    `/var/log/nginx/loxprox-unknown.log` (`UNKNOWN_PATH_MODE="log"`, the
    learning phase) or answered with a local 404 (`"deny"`).
- **Limits.** Loxone authentication endpoints are limited to 3 requests per
  second per untrusted address (burst 30), and `/ws/` to 6 concurrent
  connections per untrusted address. The LAN and `TRUSTED_SOURCES` are
  never counted.
- **Ban exemption and nginx trust are separate keys.**
  - `CROWDSEC_WHITELIST_IPS` feeds the CrowdSec whitelist only. Each
    deploy names the entries that are never banned but not trusted.
  - `TRUSTED_SOURCES` (new, default empty) is, besides loopback and
    `LAN_SUBNET`, the only input of `geo $loxprox_lan`. `deploy.sh`
    refuses an entry that is not an address or CIDR, or one wider than
    `/24` (IPv6: `/48`) unless `TRUSTED_SOURCES_ALLOW_WIDE="true"`, and
    warns about every public entry. A trusted source is not automatically
    never banned.
  - `test-gateway.sh` fails when the trusted map holds anything besides
    loopback, `LAN_SUBNET` and `TRUSTED_SOURCES`.
  - The panel's "Never ban" list still edits only the whitelist.
    `TRUSTED_SOURCES` is set in `deploy.conf` over SSH, like `LAN_SUBNET`.
- **Two ban ladders and a year of memory.**
  - HARD, for scenarios matching `BAN_HARD_SCENARIOS`: `168h 2160h 8760h`
    (7 days, 90 days, 365 days).
  - SOFT, for everything else: `24h 168h 720h 2160h` (24 hours, 7, 30 and 90
    days).
  - `profiles.yaml` is now managed by `deploy.sh` (the original is kept as
    `profiles.yaml.loxprox-orig`) and issues the first rung;
    `progressive-ban.py` extends repeat offenders and never shortens a ban.
  - Offences are remembered for `PROGRESSIVE_BAN_WINDOW_DAYS` (365).
    CrowdSec's default flush forgot alerts after 7 days, so the old "30-day"
    window was really 7. `config.yaml.local` now keeps alert history for at
    least 400 days.
  - `progressive-ban.py` runs under `flock -n`, so a slow run makes the next
    one skip instead of overlapping.
- **Three CrowdSec scenarios** in the new `crowdsec/` directory, installed to
  `/etc/crowdsec/scenarios/` with their acquisition in
  `/etc/crowdsec/acquis.d/loxprox.yaml`: `loxprox/scanner-trap` (a trigger;
  one trap hit is a HARD ban), `loxprox/unknown-path` and `loxprox/auth-bf`.
  The last two run in CrowdSec **simulation mode** in this release: they
  alert but do not ban, until their thresholds are checked against real
  roaming-phone traffic. (`unknown-path` is simulated only while
  `UNKNOWN_PATH_MODE="log"`.) A CrowdSec that rejects the new files is
  rolled back to the previous ones, so a bad ladder value cannot leave the
  gateway without CrowdSec. If a learning scenario's simulation cannot be
  confirmed, the deploy removes that scenario instead of letting it ban, and
  reports the step degraded. Ladder values may use `d` units; they are
  converted to hours for the CrowdSec profile.
- **Firewall.** An IPv6 GeoIP set (`geoip_blocklist6`) and its drop rule sit
  next to the IPv4 ones; the denylist stays CN, RU, KP and IR. nginx's
  worker (`www-data`) may now reach only loopback and the Miniserver
  (`loxprox-egress` output rules); root keeps its egress for acme.sh, apt,
  the CrowdSec CAPI and Discord.
- **`server_tokens off`** is now actually set (see above). The line is
  skipped only if your own `nginx.conf` already sets `server_tokens`.
- **SSH.** HARD mode turns root login off (see above). The new optional
  `SSH_ALLOW_USERS` writes an `AllowUsers` line, which `deploy.sh` refuses to
  write unless a listed account has a login shell (HARD mode also requires
  a key) and one listed account can log in and become root (or root is
  listed, in HARD mode with a key). `--finalize-ssh` now reads `deploy.conf`, so the key applies there
  too. A drop-in that sshd rejects is now
  replaced by the previous one instead of being deleted.
- **unattended-upgrades** matches by codename and label (`Origins-Pattern`)
  instead of by archive name, so Debian security updates install again. The
  CrowdSec repository is deliberately excluded: its upgrades are staged by
  hand.
- **Log retention.** The access, trap and unknown-path logs are kept 90 days
  (they back a one-year offence history). Error and AppSec logs stay at 14
  days.
- **Token commands are scrubbed from the logs too.** `authwithtoken`,
  `refreshjwt`, `refreshtoken`, `checktoken`, `killtoken` and `getvisusalt`
  paths, and the deprecated `dev/` spelling of every command, are redacted in
  the access, trap and unknown-path logs.

### Added

- **Monitor alerts** (all Discord): *Remote Session From a New ASN*,
  *Firewall Integrity Failure*, *Security Updates Not Installing*,
  *CrowdSec Update Available*, *High Loxone Auth Request Rate* (the
  `getkey`/`getkey2`/`getjwt`/`gettoken`/`authwithtoken`/`refreshjwt`
  commands, `jdev/` and `dev/` spellings) and *GeoIP IPv6 Blocklist Stale*.
  *New CrowdSec Ban* now covers SOFT bans only (at most 15 entries per
  message); HARD bans are summarised in an INFO *Daily HARD Ban Digest* at
  08:00, sent even when the count is 0. The firewall set-content check runs
  hourly. progressive-ban extensions carry the reason
  `repeat-offender-hard-<n>` (HARD) or `repeat-offender-<n>` (SOFT). The session alert learns provider networks
  silently for `ASN_LEARNING_DAYS` days first. `mmdb-bin` and `jq` are
  installed for these checks.
- **Daily CrowdSec hub refresh** (`security-monitoring/hub-refresh.sh`,
  04:30), the only unattended hub update. It upgrades **every installed hub
  item** (`cscli hub upgrade`, never `--force`, so locally modified
  "tainted" items and the LoxProx local scenarios and whitelist stay as
  they are). This keeps the freshness of the package timer it replaces:
  new ban scenarios and virtual patches keep arriving every night. The
  accepted risk is that an upstream parser or scenario change can alter
  what is banned without a review. CrowdSec reloads only if an item's
  version changed; the changed items are logged, and a successful upgrade
  sends no alert. Before the upgrade it snapshots the hub (7 kept in
  `/var/lib/loxprox/hub-snapshots/`). If CrowdSec does not come back, it
  rolls back and sends a CRITICAL *CrowdSec Rule Update Rolled Back*,
  *CrowdSec Down — Gateway Serving Errors* or *CrowdSec Rule Rollback
  Failed* that names the changed items. *CrowdSec Hub Items Not Upgraded*
  (INFO) lists the items left behind (tainted, or still update-available)
  and how to resolve them; it is sent again only when that list changes.
  **It finds the hub where CrowdSec says it is** (`cscli config show`, then
  `config.yaml`; the Debian package uses `/etc/crowdsec/hub`), and it
  upgrades nothing unless the snapshot provably holds the hub index and
  the file behind every installed hub item (WARNING *CrowdSec Hub Snapshot
  Failed* otherwise). As first merged, it looked in `/var/lib/crowdsec/hub`,
  which the package does not use: its snapshot held only the installed-item
  links, so a rollback could not have undone an upgrade. It never ran on a
  gateway. Data files that `cscli hub upgrade` refreshes under `data_dir`
  are not part of the snapshot, because that directory also holds the
  CrowdSec database.
  **The CrowdSec package's own nightly hub upgrade is now disabled.** The
  package ships and enables `crowdsec-hubupdate.timer`, which ran `cscli hub
  update && cscli hub upgrade` every night: every installed hub item
  upgraded and CrowdSec reloaded, with no snapshot and no rollback, so the
  protection above was bypassed. `deploy.sh` masks the timer
  (`systemctl stop`, then `mask`) once `hub-refresh.sh` and its cron line are in
  place; `test-gateway.sh` checks that it stays masked.
- **CrowdSec log-reading watchdog** in `gateway-monitor.sh` (60s cycle).
  It restarts crowdsec when CrowdSec logs that a log reader died, or when a
  watched log (access, trap, unknown-path) grows three times while CrowdSec
  reads none of it. It restarts at most once an hour and only on that
  evidence, because AppSec answers 500 for the seconds of a restart. Discord:
  *CrowdSec Log Reading Stopped — Restarted* (WARNING, names the log and
  the time), *CrowdSec Log Reading Still Stopped* (HIGH, again within the
  hour, no restart) and *CrowdSec Down After a Log-Reading Restart*
  (CRITICAL). While `hub-refresh.sh` holds its lock, the restart waits for
  the next cycle.
- **`test-gateway.sh`** gets an *Edge filtering, bans & host config*
  section; the new checks and scripts have CI tests.
- **`test-gateway.sh` CrowdSec acquisition checks:** every log is acquired
  once, `loxprox-trap-hosts.log` is not acquired, sshd is acquired once, and
  CrowdSec has logged no "file reader died" since it started.
- **New configuration keys** (all optional, documented in
  `deploy.conf.example` and `CONFIGURATION-GUIDE.md`): `EXTRA_SERVER_NAMES`,
  `UNKNOWN_PATH_MODE`, `REMOTE_ADMIN_PATHS`, `BAN_HARD_LADDER`,
  `BAN_SOFT_LADDER`, `BAN_HARD_SCENARIOS`, `PROGRESSIVE_BAN_WINDOW_DAYS`,
  `SESSION_ALERT_ENABLED`, `ASN_LEARNING_DAYS`, `AUTH_RATE_ALERT_PER_CYCLE`
  (default 20), `SEC_UPDATE_MAX_AGE_DAYS`, `GEOIP_IPV6_ENABLED`,
  `GEOIP_URL_BASE6`, `SSH_ALLOW_USERS` and `TRAP_BAN_MODE` (`ban` or `observe`;
  observe withholds trap bans while you check your own devices). Invalid values abort the deploy
  instead of silently selecting another behaviour.
- **`TRAP_EXEMPT_IPS`: exempt a known prober from the trap and its bans,
  without trusting it.** Owner decision of 2026-10-21. The case behind it
  is a vendor cloud probe that sends plain HTTP to `:1080` once a day, with
  the bare IP as `Host`, no SNI and no user agent. Before the gate it got
  the 301 to `https://`; since the gate it was a trap hit and got a HARD
  ban. For the listed addresses or CIDRs:
  - nginx never writes them to `loxprox-trap.log` or
    `loxprox-trap-hosts.log` (`geo $loxprox_trap_exempt`, separate from the
    trusted `$loxprox_lan`);
  - the trap server answers their cleartext request (error 497) exactly as
    the real server did before the trap: a 301 to `https://$host:1080`,
    the address they asked for. It never names the gateway. Everything
    else on the trap servers is still a 444;
  - `deploy.sh` writes the CrowdSec whitelist `loxprox/trap-exempt`
    (`/etc/crowdsec/parsers/s02-enrich/whitelist-loxprox-trap-exempt.yaml`),
    and removes it when the list is empty.
  The rate limits and the admin/unknown denials still apply. An entry that
  is trusted, or lies inside a trusted network (loopback, `LAN_SUBNET`,
  `TRUSTED_SOURCES`), aborts the deploy, and so does one that overlaps
  `CROWDSEC_WHITELIST_IPS`.
  `test-gateway.sh` checks each entry against the whitelist file, the nginx
  geo and the trusted lists. Default empty. The nginx site is regenerated
  (template version 8).
- **`GUI_HOSTS`** — further names the LoxProx Panel answers to,
  space-separated, so it can be opened by the gateway's LAN DNS name.
  Before, the Host-header allowlist held only `GATEWAY_IP`, `TLS_DOMAIN` and
  loopback, and any other name got `403 host not allowed`; the only way
  around it was the undocumented `LOXPROX_GUI_HOSTS` environment variable,
  which still works. Exact host names or addresses only: `deploy.sh` rejects
  a wildcard or a port, the panel drops such an entry, and the key is not
  editable in the panel. `--bootstrap-config` carries it over. Default empty.

### Fixed

- **Network watchdog reboot loop on upgrade.** In TLS mode the Host/SNI gate
  answers a request for `127.0.0.1` with 444, which an older watchdog reads as
  "nginx is dead" (heal, restart networking, reboot). The deploy disables the
  watchdog timer before the gate goes live and re-arms it at the end, once
  the new, Host-aware version is installed. A run that stops early prints
  `network-watchdog → NOT ARMED`; re-run `sudo bash deploy.sh` (do not start
  the timer by hand).
- **The watchdogs and `test-gateway.sh` probe under the real name**, resolved
  to loopback, and probe an app-class path, so `UNKNOWN_PATH_MODE="deny"`
  can never hide a Miniserver outage.
- The deploy summary's "Verify proxy" hint now prints the working command.
- Masking the package's `crowdsec-hubupdate.timer` no longer leaves it in the
  failed state: the deploy stops the timer before masking it (`mask --now`
  made a running timer fail on systemd 252), and `test-gateway.sh` flags a
  failed timer.
- **CrowdSec stopped reading the nginx logs at the nightly logrotate.**
  Log-based detection (trap, unknown-path, auth, the http and CVE
  scenarios) then stayed blind until CrowdSec restarted, which on the
  production gateway happened only every few days. This went back to at
  least 2026-06-15. AppSec and the community blocklist were not affected.
  The cause: the CrowdSec package's `cscli setup` had written
  `/etc/crowdsec/acquis.d/setup.nginx.yaml` (`/var/log/nginx/*.log`) next to
  the deploy's own files, so every LoxProx log was read twice. CrowdSec
  1.8.1's tail library keys its inotify watch by file name, and when
  logrotate renamed a file, its two readers closed that watch for each
  other: one stopped silently, and the other sometimes logged `file reader
  died : … inotify watcher has been closed`. Every log is now acquired
  once. The deploy disables `setup.nginx.yaml` (it keeps it as
  `setup.nginx.yaml.loxprox-disabled` plus a copy in the deploy backup), and
  `nginx.yaml` now also lists nginx's own `access.log` and `error.log`,
  which the ACME server on `:80` writes. `loxprox-trap-hosts.log` is no
  longer read; the glob read it although the documentation said otherwise.
  A new CI step reproduces the defect with the real CrowdSec and logrotate:
  in production's layout, readers were lost after most rotations. With the
  deploy's layout, every log kept being read through every rotation.
- **SSH acquisition reads sshd's journal.** `ssh.yaml` read
  `/var/log/auth.log`, which Debian 12 does not have without rsyslog, so
  SSH events reached CrowdSec only through `cscli setup`'s
  `setup.sshd.yaml`. `ssh.yaml` now reads the journal unit `ssh.service`,
  and the deploy disables `setup.sshd.yaml` the same way. sshd is read
  once, with or without rsyslog.

### Upgrade notes — from v2.3.0

Upgrade in place with `sudo bash deploy.sh` over SSH.

- **Roll out in observe mode first.** Set `TRAP_BAN_MODE="observe"` in
  `deploy.conf` and deploy: the trap still answers 444 and logs, but
  `loxprox/scanner-trap` runs in CrowdSec simulation and bans nothing. After
  a few days check `sudo cscli alerts list -s loxprox/scanner-trap --limit 0` (cscli 1.8.1
  shows only 50 by default) and `/var/log/nginx/loxprox-trap-hosts.log`
  (Host, SNI and user agent per trap hit; not read by CrowdSec, kept 90
  days) for your own devices, fix them, then set
  `TRAP_BAN_MODE="ban"` and redeploy (or `sudo cscli simulation disable
  loxprox/scanner-trap && sudo systemctl reload crowdsec`, and change
  `deploy.conf` too, or the next deploy re-enables observe mode).
- **Before you deploy in `ban` mode, make sure every client uses the host
  name.** A client still on the IP is banned on its first request after the
  deploy (7 days). If one does get banned: `sudo cscli decisions delete --ip <IP>`, then
  re-add the connection with `https://<your-domain>:1080`.
- **List every other name your devices use** — an old DDNS name, a CNAME —
  in `EXTRA_SERVER_NAMES` before you deploy in `ban` mode. With TLS, any
  name other than `TLS_DOMAIN` and `EXTRA_SERVER_NAMES` is a trap hit.
- **Whitelisted addresses are not trusted.** Every `CROWDSEC_WHITELIST_IPS`
  entry outside `LAN_SUBNET` is still never banned, but from now on gets
  the admin-path 403, the auth and WebSocket limits and, with
  `UNKNOWN_PATH_MODE="deny"`, the 404 for unknown paths. The deploy names
  these entries ("Never banned, not trusted by nginx"). Only if one of them
  is a network you administer the Miniserver from (Loxone Config through
  the gateway), add it to `TRUSTED_SOURCES` in `deploy.conf` *before* you
  deploy. Never add a shared address there (cloud, CDN, anycast, CGNAT, a
  monitoring or notification service). An existing `deploy.conf` deploys
  unchanged; the nginx site is regenerated once. Afterwards
  `sudo bash test-gateway.sh` must report "nginx trusts only loopback,
  LAN_SUBNET and TRUSTED_SOURCES".
- **Root SSH:** put your key on a sudo user first and check in a second
  session that `sudo -v` works for it (a usable password or a NOPASSWD
  rule); otherwise HARD mode keeps `prohibit-password` and warns. If you set
  `SSH_ALLOW_USERS`, list at least one such account.
- **Network watchdog.** In TLS mode the deploy disables the network watchdog
  and re-arms it at the end. If a run stops early it prints
  `network-watchdog → NOT ARMED`; the fix is to re-run `sudo bash deploy.sh`,
  not to start the timer by hand.
- **Security updates start installing** after the first deploy, because
  unattended-upgrades matches again. Expect an apt run, and a reboot at
  03:00 if a kernel update is among them.
- **Learning phase.** Leave `UNKNOWN_PATH_MODE="log"` for a few weeks and
  read `/var/log/nginx/loxprox-unknown.log`. Switch to `"deny"` only when
  it shows no path the family's apps really use.
- **Bans already issued** keep their length until `progressive-ban.py`
  (every 15 minutes) finds a longer target for that address; it only ever
  lengthens a ban.
- **CrowdSec acquisition.** The deploy disables the CrowdSec package's
  `setup.nginx.yaml` and `setup.sshd.yaml` in `/etc/crowdsec/acquis.d/`
  (renamed to `*.loxprox-disabled`, with a copy in the deploy backup). It
  warns about any other file there, or in `acquis.yaml`, that still reads
  `/var/log/nginx/`; remove or narrow such an entry, because a log read
  twice stops being read at the next logrotate. Afterwards
  `sudo bash test-gateway.sh` must report "CrowdSec reads every log once"
  and "sshd acquired once".
- **The monitor may now restart crowdsec on its own**, at most once an
  hour, when CrowdSec has stopped reading a log. You get a Discord WARNING
  each time it does. AppSec answers 500 for the few seconds of that
  restart.
- **A known service that probes the bare IP** (for example a vendor cloud
  probe): list it in `TRAP_EXEMPT_IPS` *before* you deploy. A hand-made
  `/etc/crowdsec/parsers/s02-enrich/whitelist-loxprox-trap-exempt.yaml` is
  replaced by the managed file. With an empty list the deploy removes that
  file; it warns and names the entries.

## [2.3.0] — 2026-10-06

The v2.3 theme: **a calm ops console, and protections that actually run.**
The LoxProx Panel became a status-first console that says what to do next.
Three audits — the 2026-07-29 sweep 4, the 2026-10-05 live health audit and
the deploys that followed it — found protections that were documented but
had never worked on a real gateway:

- cron had ignored `/etc/cron.d/loxprox` since v1.3.1, so progressive ban,
  the daily backup and the GeoIP refresh never ran from cron;
- progressive ban never saw a decision on CrowdSec 1.8.1;
- the AppSec detection log had never been written since v1.5.0;
- there was no nginx AppArmor profile at all;
- the Panel's Apply killed its own deploy.

All of these are fixed and covered by CI tests. Fixes that touch cron,
journald, auditd, logrotate, nginx-extras or AppArmor are tested against
the real service. The ban handling is tested against a masked real
CrowdSec 1.8.1 sample.

This release bundles everything merged after the v2.2.0 tag:

- the sweep-4 closure across `deploy.sh`, the watchdogs, progressive ban
  and the relay installer (PR #41);
- the 2026-08-30 maintenance (PR #42);
- the calm-console Panel (PR #43);
- the health-audit fixes and their deploy follow-ups (PRs #44, #45);
- the Panel-data and GeoIP fixes (PR #46).

A v2.2.0 install upgrades in place with `sudo bash deploy.sh` over SSH;
read the upgrade notes at the end first.

### Security

- **AppArmor nginx profile, complain-first (ADR 0006).** Debian ships no
  nginx profile, so `setup_apparmor()`'s enforce-if-present branch never
  fired and the documented AppArmor layer did not exist (0 processes
  confined). `apparmor/usr.sbin.nginx` is authored for exactly the gateway's
  surface (proxy `:1080`, ACME `:80`, AppSec `auth_request` to
  `127.0.0.1:7422`, USR1 log reopen, read-only `/etc/loxprox/tls/`,
  `/var/lib/nginx` temp dirs, dynamic modules): a compromised nginx cannot
  read `/etc/loxprox/` outside `tls/`, touch `/opt/loxprox/` or execute
  anything. Every deploy loads it in **complain** mode; enforce happens only
  behind `APPARMOR_NGINX_MODE="enforce"` in `deploy.conf`, after a soak that
  covers an acme.sh renewal, a logrotate cycle and a full deploy. (PR #42)
- **MED — the AppArmor profile was not enforce-ready.** In complain mode,
  nginx-extras logged ~58 `ALLOWED` events on every start/reload, each of
  them a denial in enforce mode: lua-resty-core under `/usr/share/lua/`, the
  perl module's pragmas under `/usr/share/perl/<version>/`, a NUMA probe in
  `/sys/devices/system/node/`, and the binary upgrade
  (`/run/nginx.pid.oldbin`, re-exec of `/usr/sbin/nginx` under the same
  profile). All are allowed now, read-only except the pid file. The
  complain/enforce default is unchanged; the soak restarts with this deploy. (PR #44)
- **LOW — auditd now watches `/etc/loxprox`, `/etc/apparmor.d` and
  `/opt/loxprox`** (keys `loxprox_config`, `apparmor_config`,
  `loxprox_scripts`). Deploys, Panel config saves and acme.sh renewals write
  there, so expect events in those windows. (PR #44)
- **CI supply chain:** third-party actions are SHA-pinned
  (`ludeeus/action-shellcheck` from a floating `@master` to `2.0.0`,
  `lycheeverse/lychee-action` to `v2.9.0`) and the workflow runs with
  `permissions: contents: read`. (PR #42)
- **CI:** `actions/checkout` and `actions/setup-python` bumped to v7
  (Dependabot, PRs #35 and #37).

### Added

- **TLS certificate expiry monitoring, gateway and relay (sweep-4 H13).**
  `gateway-monitor.sh` now reads the live certificate's expiry whenever the
  nginx site is actually in TLS mode and alerts via the existing Discord
  path — WARNING under 21 days, CRITICAL under 7 days or once expired — at
  most one alert per day per level; acme.sh renewal failures were
  previously silent (its cron mails a mailbox that doesn't exist on the
  gateway). On the relay, new `install-relay.sh --health-check` (services +
  cert expiry, no changes to the box — safe to cron) reports the same
  thresholds and fails the run under 7 days. (PR #41)
- **`RELAY_WHITELIST_IPS` (sweep-4 H10).** The relay's firewall bouncer
  drops banned sources on every port, including the frp control port, so a
  single ban of the shared household WAN IP used to sever both the tunnel
  and operator SSH at once. Listed IPs/CIDRs are written to
  `/etc/crowdsec/parsers/s02-enrich/whitelist-loxprox-relay.yaml`; an empty
  list now warns loudly. (PR #41)
- **On-box version marker.** `write_runtime_config()` writes
  `/etc/loxprox/VERSION` on every deploy — `version=`/`commit=` from the
  release tarball's `VERSION` file, else `git describe`, else `unknown`, plus
  `deployed=` — and `test-gateway.sh` asserts it. (PR #42)
- **ADR 0005** records the provenance check and retirement of the
  2026-05-18 on-box backup directory under `/opt` (every file byte-identical
  to git history; the old monolith deliberately not re-committed). (PR #42)

#### Tests and CI

- `test-gateway.sh`: a *Scheduled Jobs, Log Retention, Audit Coverage*
  section — cron running and not rejecting the LoxProx files, `logrotate -d`
  clean, journald cap, audit watches loaded, the Panel's deploy copy
  root-only, and the AppArmor `ALLOWED` count since nginx started. (PR #44)
- `test-gateway.sh` checks that `/opt/loxprox` is root-only and that the
  LoxProx unit files are regular files. (PR #45)
- CI now runs `deploy.sh`'s own functions against real services on
  throwaway runners: cron (a `MAILTO=` file is rejected and its job never
  runs; `MAILTO=""` runs), journald (reports the 300M ceiling), auditd
  (watches load and fire), a Panel apply job outliving a stop of the Panel's
  own unit (and, as control, the old child-process launch dying with it),
  Debian 12 logrotate with the stock nginx stanza
  present, Debian 12's `apparmor_parser` on the profile, and Debian 12
  nginx-extras under the profile in complain and enforce mode (start,
  reload, USR1, USR2 binary upgrade, TLS proxy request), plus the proxied
  headers through the generated site. (PR #44)
- CI: the pre-existing user-owned install directory (unit test in the root
  Debian 12 container, and on a real host with a real login user and a
  symlinked unit), every acme.sh call carrying `--home` with `HOME=/`,
  `deploy.sh` under `systemd-run` with no HOME and `UMask=0077`, the HOME and
  umask a Panel job sees, the real Panel stopped by `systemctl stop` (with a
  pytest control showing the old handler never returns), and the pipefail
  guard. (PR #45)
- `tests/fixtures/cscli-decisions-list-1.8.1.json`: a masked real `cscli
  decisions list -o json` sample (9 alerts, 8 decisions). Documentation
  addresses only; machine id, UUIDs, AS data and coordinates replaced. The
  Panel, progressive-ban, monitor and Grafana parsers are tested against it,
  with a control showing the old Panel reader produced "?". (PR #46)
- CI (`apparmor-nginx` job, new `host-integration.sh nginx-appsec` section):
  real Debian 12 nginx-extras serves the `deploy.sh`-generated site with the
  real AppSec include in front of an AppSec stand-in that answers like
  CrowdSec (403 + JSON, no header). It checks four things:
  - a blocked request lands in `appsec-detections.log` with client address,
    scrubbed path and `appsec=403`, and an allowed request does not;
  - no query string or credential blob reaches the file;
  - the Panel's own readers count the result;
  - control: the v4 header-based site logs nothing for the same 403. (PR #46)
- `tests/test_geoip_monitor.sh`: `geoip-block.sh` against a fake `curl` and
  `nft` (success, retry then success, the 2026-10-06 failure with the last
  known-good list kept byte for byte, HTML / shrink / syntax rejection,
  disabled marker), and the monitor's staleness alert (deduplication,
  re-arming, pre-stamp installs, never loaded, disabled). (PR #46)
- pytest guards for the front-end: every `/static/` reference resolves,
  only allowlisted file types are shipped, no `vendor/` bundles, no
  external URLs, no inline script/handlers/styles, no HTML-string sinks or
  dynamic code in the JS, no emoji, DE/EN string parity, every editable
  key has a DE/EN label; plus tests for the CSP string, the static cache
  policy and the invite page. (PR #43)

### Changed

- **LoxProx Panel redesigned as a calm, status-first ops console.** The
  overview now answers "is everything OK, and if not, what should I do?":
  one plain-language summary, then a "what to do" list with the fixing
  action on each item (restart a stopped service, renew an expiring
  certificate, check the Miniserver address, open a failed job's log), then
  dense status tiles and the 24h charts. Neutral light/dark themes with
  Loxone green only as a restrained accent; no gradients, glass or glow;
  status is always icon + word, never color alone. DE (default) / EN and the
  light/dark/auto override carry over. It replaces the v2.2.0 tabbed
  dashboard, including the interim plain-language tiles and SYSTEM
  micro-bars that landed in between. (PR #43)
- **Charts are legible and have text equivalents.** Hand-rolled SVG charts
  plot real time (gaps stay gaps), show axis values, a one-sentence summary
  and an hourly "values as a table" view; hover or arrow keys read single
  values. AppSec hits are now shown per hour as bars. (PR #43)
- **Real states everywhere.** Loading, "collecting data" (fresh history),
  failed request vs. empty result, stale data with "last updated" and
  automatic retry, and background jobs as running / ok / finished with
  warnings / failed / result unknown (when the apply restarts the panel
  mid-job). (PR #43)
- **Config editor** is typed from the server schema with per-field format
  hints, client-side checks plus server error mapping (error summary and
  inline messages), a changed-field count, "discard changes", and secrets
  that are never displayed (leave empty to keep, explicit "remove"). Save
  sends only changed keys; Apply offers to save unsaved changes first. (PR #43)
- **Navigation** is four hash-addressable views (`#overview`, `#security`,
  `#config`, `#logs`) with focus moved to the view heading; on phones a
  bottom tab bar that stops being fixed on short (zoomed) viewports. The
  family-invite QR card moved to Configuration; the printable invite stays
  one click away in the header. (PR #43)
- **Password prompt** for `GUI_PASSWORD` is a proper dialog with a
  wrong-password message instead of `window.prompt`; destructive and
  impactful actions (unban, restart, apply, renew) confirm in a dialog and
  report their result in place. (PR #43)
- **`/invite`** renders `lang="en"` for the English page, uses real links
  for the DE/EN switch (no buttons nested in links), keeps an explicit
  `?host=` across the language switch, follows the panel theme, and says
  "QR code could not be generated" instead of "no host" when qrencode fails. (PR #43)
- **Accessibility (targets WCAG 2.2 AA):** skip link, landmarks and heading
  order, visible focus, full keyboard operation (including chart readouts),
  text contrast ≥ 4.5:1 and indicators/control boundaries ≥ 3:1 in both
  themes, 44 px touch targets on touch screens, reflow at 320 px, labelled
  fields with associated errors, and polite live-region announcements for
  status changes and results.
  - Checked in headless Chrome against a mock-API preview: contrast in both
    themes, keyboard and focus order, and reflow at 320 px and 400 % zoom.
  - Not yet tested: a screen reader, Safari, Firefox, and 200 % text-only
    zoom. (PR #43)
- **The Panel's apply job now reports a deploy that finished with degraded
  optional steps (`deploy.sh` exit `3`) as a distinct warning, not a
  failure.** (PR #41)

### Removed

- **three.js and anime.js removed.** The particle-shield scene and the
  vendored `gui/static/vendor/` bundles (~870 KB) are gone; motion is
  limited to short state transitions and a progress spinner, and
  `prefers-reduced-motion` disables those. `deploy.sh` already replaces
  the installed `static/` directory wholesale, so an upgrade deletes the
  stale bundles (now covered by the deploy integration test, and
  `test-gateway.sh` checks they are no longer served). (PR #43)
- **The unconditional `aa-enforce` of any existing nginx profile.** A
  soaking profile can no longer flip to enforce as a side effect of a
  deploy (PR #42).

### Fixed

#### Protections that never ran

- **HIGH — cron ignored `/etc/cron.d/loxprox` entirely.** The file carried a
  bare `MAILTO=` since commit `9bc2fe3` (2026-05-18, the v1.3.0 sweep; first
  tagged in v1.3.1). Debian's cron does not read an empty unquoted
  assignment as an environment line: it parses it as a job, fails with
  "bad minute" and drops the **whole file** ("Syntax error, this crontab
  file will be ignored"). Progressive-ban escalation, the daily config
  backup and the daily GeoIP refresh never ran from cron. The line is now
  `MAILTO=""`. New guard: `deploy.sh` restarts cron after writing its cron
  files, lints them, and its health check — like `test-gateway.sh` — fails
  when cron has logged a rejection of the file since it was last written
  (`journalctl -u cron --since @<mtime>`, so an old rejection never fails a
  fixed file). (PR #44)
- **HIGH — the Panel's ban table was unusable, and progressive ban never
  escalated anything.** On the gateway's CrowdSec 1.8.1, `cscli decisions
  list -o json` prints *alerts*, each with a nested `decisions` list. The
  Panel read `value` / `origin` / `duration` at the top level of each alert,
  so every row showed "?" (and Unban had no address to send), and the count
  was the number of alerts, not of banned addresses. The Panel now flattens
  the alerts into their active decisions: one row per address (deduplicated),
  the scenario taken from the alert when the decision has none, simulated
  decisions skipped, and a flat list still accepted. The row keys the front
  end reads are unchanged. The 24-hour "active bans" series counts decisions
  too. `progressive-ban.py` had the same assumption: it found no `value`
  anywhere and dropped every entry, so its log read "Extended: 0, Skipped:
  0" and no repeat offender was ever escalated. It now reads the nested
  decisions, logs "Active decisions: N (from M listed entries)" and never
  escalates a simulated decision. The Grafana collector's ban count
  (`jq 'length'`, which counted alerts) now counts distinct banned addresses.
  `gateway-monitor.sh`'s "New CrowdSec Ban" alert already searched the JSON
  recursively and was correct; a test now pins that on the real shape. (PR #46)
- **MED — "Attacks blocked today" and the AppSec chart were always 0.**
  `/var/log/nginx/appsec-detections.log` had stayed empty since it was
  introduced on 2026-05-26 (v1.5.0). nginx wrote a line only when the AppSec
  subrequest's `X-Crowdsec-Action` response header said "ban" or similar, but
  CrowdSec's AppSec component never sends that header: it answers 200
  (allow) or 403 (blocked) with a JSON body. Site template v5 takes the
  verdict from the subrequest's HTTP status (`auth_request_set $appsec_status
  $upstream_status`) and logs every 401/403. Only blocked requests are
  logged, not inspected ones. The request line in that log now uses the
  scrubbed path (`$loxone_log_uri`, no query string, Loxone credential paths
  redacted) instead of the raw `$request`. The Panel tile, the AppSec series
  of the 24-hour chart, the monitor's "AppSec Detections" Discord alert and
  Grafana all read this file and work without changes. The history file
  format is unchanged. (PR #46)
- **MED — a failed GeoIP refresh failed silently, without a reason.** On
  2026-10-06 03:00, `cn` and `ru` failed and the last known-good list (22,249
  ranges) was kept, which is correct. But `curl -s` with stderr discarded
  logged only "failed countries: cn ru", there was a single attempt with a
  30 s cap, and nothing reported a list that kept failing. A probe from the
  gateway hours later fetched both lists in under half a second, so this was
  a transient failure at the source. `geoip-block.sh` now:
  - retries each list after 30 s, 120 s and 300 s (`GEOIP_RETRY_DELAYS`),
    with a 120 s transfer limit (`GEOIP_MAX_TIME`);
  - logs the reason per attempt (curl exit code, HTTP status, curl's
    message);
  - validates every list before it can replace the active one: IPv4 CIDR
    lines only, so an HTML error page answered with 200 is rejected; at
    least `GEOIP_MIN_RANGES`; and no shrink of more than
    `GEOIP_MAX_SHRINK_PCT` (50 %) against the last known-good list;
  - stamps `last-success` (epoch and range count) and `last-failure`
    (epoch and reason) in `/var/lib/loxone-geoip/`.

  When the list has not refreshed for 3 days (`GEOIP_STALE_DAYS`),
  `gateway-monitor.sh` sends one Discord WARNING per stale episode. The
  warning gives the age, the kept range count, the last error and the
  command to run, and is re-armed only after a successful refresh. The
  Panel's "what to do" list shows the same (DE/EN). The keep-last-known-good
  behaviour is unchanged. `deploy.sh`'s own run uses a short retry schedule
  so a deploy is not held up for minutes. No second download source was
  added (reasoning in PR #46). (PR #46)
- **Progressive ban counts attack incidents, not lifetime alerts (sweep-4
  M9/M10).** `progressive-ban.py` now scores offenses inside a rolling
  window (`PROGRESSIVE_BAN_WINDOW_DAYS`, default 30) instead of every alert
  CrowdSec ever recorded — only local scenario/AppSec detections count
  (CAPI/community entries, manual bans, and the script's own prior
  extensions are excluded), and alerts within
  `PROGRESSIVE_BAN_DEDUP_MINUTES` (default 60) of each other count once
  **regardless of which scenario triggered them** — one multi-scenario burst
  is one incident, not an instant 30-day ban. IPs covered by the CrowdSec
  whitelist are never escalated. Defaults are deliberately forgiving for
  households behind a single NAT/CGNAT address. (PR #41)
- **AppSec "top offenders" now aggregates the client IP, not the timestamp
  (sweep-4 M7).** The alert `awk` summed field 1 of the log line instead of
  field 2 (`$remote_addr`), making the output useless. (PR #41)

#### Deploy and nginx

- **`--bootstrap-config` no longer tears down TLS or the tunnel (sweep-4
  H1).** The generated `deploy.conf` omitted every `ENABLE_TLS`/`TLS_*`/
  `ENABLE_TUNNEL`/`TUNNEL_*` key, so the first deploy after a bootstrap
  reverted a live HTTPS site to cleartext on a WAN-forwarded `:1080`, or tore
  down a live tunnel. Bootstrap now emits the full key set (TLS, tunnel,
  panel, alerting) — an existing `deploy.conf` wins per key, then live host
  state (nginx TLS marker, acme.sh state, `frpc.toml`, panel unit,
  `config.env`). Secrets are written to the file but redacted from the
  terminal review output. (PR #41)
- **The nginx site is regenerated on upgrade instead of frozen forever
  (sweep-4 H2).** The generated site now carries a template-version stamp and
  a fingerprint of the `deploy.conf` values it renders; a deploy regenerates
  it when the stamp is missing, older, or a rate limit / timeout / backend IP
  changed. Upgraded installs finally receive the credential-scrubbing log
  format, the `/ws/` location, the CSP, and the AppSec detection log.
  Regeneration backs up the old file first, re-applies the TLS block if the
  site was serving HTTPS, and reverts to the backup if `nginx -t` fails.
  `LOXPROX_KEEP_NGINX_SITE=1` freezes a hand-maintained site;
  `LOXPROX_FORCE_REGEN_NGINX=1` regenerates unconditionally. (PR #41)
- **A failed AppSec bootstrap no longer serves 500 to every request (sweep-4
  H3).** The include is now written as a pass-through stub (`return 204`,
  fail-open) instead of being left empty, the degradation is recorded and
  printed at the end of the run, and the deploy's health check performs a
  real HTTP request against the gateway's own listener and fails on a
  genuine 5xx. (PR #41)
- **An optional feature failing no longer aborts the whole deploy (sweep-4
  H12/M19).** TLS, tunnel, and CrowdSec setup now run through a wrapper that
  warns, records, and continues on failure, so trouble in one of them can no
  longer skip SSH hardening, monitoring, the watchdogs, or `config.env`.
  Degraded steps are listed at the end of the run and the deploy now exits
  `3` — `ALL CHECKS PASSED` can no longer print next to a step that silently
  failed. (PR #41)
- **HIGH — the persistent deploy copy was refused on real installs, so the
  Panel's Apply/Renew stayed broken.** `/opt/loxprox` had been created by hand
  before `deploy.sh` managed it and belonged to the SSH login user (uid 1000),
  as did two hand-copied unit files in it; `install_deploy_source` correctly
  refused to put root-run code there. `deploy.sh` now normalises the install
  directory before installing anything into it — `root:root 0755`, nothing
  below it owned by another user or group/world-writable (symlinks are never
  followed) — and installs every root-run script
  as new files (unlinked first, then `install -o root`) instead of `cp`, which
  kept the previous owner of an existing file and rewrote it in place. Unit
  files `deploy.sh` owns are written as regular root-owned files; a symlink in
  their place (the `systemctl link` shape) is replaced instead of written
  through into its target. A symlinked install directory aborts the deploy. (PR #45)
- **HIGH — acme.sh depended on `$HOME`.** A deploy launched without HOME (a
  `systemd-run` unit — which is also how the Panel runs Apply/Renew) made
  acme.sh use `/.acme.sh`: a second Let's Encrypt account and a certificate
  issued outside `/root/.acme.sh`. Every acme.sh call now passes
  `--home "$ACME_HOME"`, `deploy.sh` sets `HOME` to root's home when it runs
  as root without one, Panel jobs get `HOME=/root` and `UMask=0022`, and a
  leftover `/.acme.sh` is named in the TLS step (not deleted — it holds key
  material). (PR #45)
- **MED — inherited umask.** `deploy.sh` ran with its launcher's `umask 077`
  and created `/etc/systemd/journald.conf.d` as `0700`. It now sets
  `umask 022` first thing, and the drop-in directories it owns are created
  with an explicit mode, which also corrects an existing `0700` one. (PR #45)
- **MED — false results under `pipefail`.** `cmd | grep -q …` returns 141
  when grep exits at the first match and the writer dies of SIGPIPE, so a
  match read as a miss: `test-gateway.sh` reported "Decision creation
  failed" for a decision that existed and warned about SSH source
  restrictions and the CrowdSec nftables table; `deploy.sh`'s
  `dpkg -l | grep -q` re-ran `apt-get install`; the relay reported key-only
  SSH as password-enabled. Every such pipeline in the shipped scripts now
  captures first and matches the captured text (`grep -q … <<<"$out"`);
  `head -1` became `awk '… && !n++'` / `sed -n 1p`. A static test rejects
  `| grep -q`, `| grep -m`, `| head`, `| awk …exit` and `| sed …q` in every
  shipped pipefail script. (PR #45)
- **A wrong `GATEWAY_IP` is now rejected at preflight (sweep-4 H6)** —
  checked against `ip -o -4 addr show` instead of just its format, closing
  off a root cause of watchdog reboot loops. (PR #41)
- **acme.sh now extracts and runs from `/var/tmp`, not `/tmp` (sweep-4
  H8)**, which the CIS hardening step mounts `noexec`. (PR #41)
- **`APPSEC_MODE=monitor` actually does something now (sweep-4 H11).** It
  was documented as a false-positive escape hatch but was never wired to
  CrowdSec. `monitor` now writes a local AppSec config carrying the hub's
  virtual-patching rules with `default_remediation: allow` — matches raise a
  CrowdSec alert, never block — and falls back to `enforce` with a loud
  warning if CrowdSec won't start with it. An invalid value now aborts the
  deploy instead of silently enforcing. Detections in monitor mode show up
  in `cscli alerts list`, not in `/var/log/nginx/appsec-detections.log`
  (which nginx only writes to on a BLOCK verdict). (PR #41)
- **`ENABLE_*` toggles are compared case-insensitively (sweep-4 M5)** —
  `True`/`Yes` no longer silently disabled the WAF. (PR #41)
- **LOW — duplicate, conflicting security headers on proxied responses.**
  The Miniserver's own `X-Frame-Options: deny` and `X-XSS-Protection`
  passed through next to the gateway's headers. The site template (now v4 —
  existing sites regenerate on the next deploy, TLS block re-applied) hides
  the upstream copy of every header the gateway sets, plus
  `X-XSS-Protection`. `test-gateway.sh` checks an HTTPS-proxied response, not
  just the 301, for exactly one of each. (PR #44)

#### Panel

- **HIGH (latent) — the Panel's Apply killed its own `deploy.sh`.** The job
  was a child process of the Panel, i.e. inside `loxprox-gui.service`'s
  cgroup; `deploy.sh`'s `setup_gui` restarts that unit, and systemd's default
  `KillMode=control-group` killed the deploy halfway (everything after the
  Panel step, the health check included, never ran) while the restarted
  Panel had forgotten the job. Apply and Renew-TLS now run as their own
  transient unit (`systemd-run --unit loxprox-job-<id> --collect`), outside
  the Panel's cgroup and its `PrivateTmp`; a wrapper records the exit code
  next to the job log and the job's metadata is persisted, so the restarted
  Panel reports the job as still running or finished with its real result.
  `/api/job/<id>` keeps its JSON shape; job files are pruned to the newest 20. (PR #44)
- **MED — the Panel's Apply and Renew-TLS buttons refused after a reboot.**
  `config.env` recorded wherever `deploy.sh` had been run from — typically
  under `/tmp`, which the tmpfs `/tmp` loses on reboot and which the Panel
  (`PrivateTmp`) never saw anyway. `deploy.sh` now persists exactly the
  files it reads at run time to `/opt/loxprox/deploy/` (root:root, `0750`,
  nothing accessible to other users), swaps a new copy in by rename so a
  running copy is never overwritten in place, and records
  `/opt/loxprox/deploy/deploy.sh` in `config.env`. A re-run from that copy —
  the Panel's apply — leaves it as is. The SOFT-SSH login banner now names
  this path instead of a `/opt/loxprox/deploy.sh` that never existed. (PR #44)
- **MED — stopping the Panel hung for 90 s and ended in SIGKILL.** Its
  SIGTERM handler called `server.shutdown()` from the thread running
  `serve_forever()`, which then waited for itself. Shutdown is requested
  from another thread now; the Panel exits within a second and saves its
  chart history. The Panel unit drops `After=nginx.service` (it made every
  nginx stop wait for the Panel — during the reboot nginx answered 500 for
  ~90 s after CrowdSec had already stopped) and gets `TimeoutStopSec=10`. (PR #45)

#### Watchdogs

- **Watchdog no longer reboots the gateway when the Miniserver is down
  (sweep-4 H5).** `check_nginx_local` only accepted 2xx/3xx/401/403, so a
  Miniserver outage produced a 502, escalated through the heal path, and
  rebooted the VM twice an hour. A 502/504 proves the opposite of what it was
  read as — nginx answered, so the listener is alive and only the Miniserver
  behind it is down. Those codes now count as nginx-healthy; a Miniserver
  outage instead raises its own alert-only condition ("Miniserver
  Unreachable — Gateway Healthy", with a "Miniserver Reachable Again"
  recovery notice) that never heals, restarts, or reboots anything. (PR #41)
- **Tunnel watchdog no longer restarts frpc for a backend 502 (sweep-4
  M11).** A public-path 502/504 is now cross-checked against the local
  nginx: if the gateway itself answers 502, the relay is only forwarding it,
  the tunnel transport is fine, and frpc is left alone instead of being
  restarted — which used to kill every live WebSocket and send a misleading
  CRITICAL. A genuine transport failure (no answer, 503) still restarts frpc
  and still alerts. A probe bug in the same path — a failed curl producing a
  two-line status string that matched no branch — used to report a fully
  dead relay as healthy; fixed alongside it. (PR #41)

#### Logs and journal

- **LOW — LoxProx's own logs were never rotated** (`loxprox-monitor.log` had
  reached 41 MB, `loxprox-network-watchdog.log` 25 MB). New
  `/etc/logrotate.d/loxprox` covers `/var/log/loxprox-*.log`: weekly or at
  10 MB, 8 compressed generations, `copytruncate` (the Panel's unit holds
  its log open). (PR #44)
- **The 2026-08-30 logrotate collision is fixed for good.** Debian's stock
  `/etc/logrotate.d/nginx` (`/var/log/nginx/*.log`) also matches the
  `loxone-*.log`/`appsec-detections.log` stanza; logrotate skipped the stock
  file and the nightly run failed. `deploy.sh` now narrows the untouched
  stock glob to `access.log` + `error.log` (in place, backed up first) — the
  same yield that was applied by hand on the production gateway — so fresh
  installs and a restored stock conffile no longer collide. (PR #44)
- **LOW — journald could take 10 % of the disk.** New drop-in
  `/etc/systemd/journald.conf.d/50-loxprox.conf` sets `SystemMaxUse=300M`;
  journald is restarted only when the drop-in changes. (PR #44)

#### Relay

- **Relay re-runs no longer downgrade a live TLS relay to plain HTTP
  (sweep-4 H9).** `install-relay.sh` now detects an existing, still-valid
  certificate covering `RELAY_DOMAIN` alongside a live `:443` site and skips
  the phase-1 `:80`-only rewrite; ACME renewals keep working through the
  phase-2 site's own challenge block. (PR #41)
- **Relay backups keep the original file instead of overwriting it (sweep-4
  M18).** Backups now preserve the full path under
  `/root/loxprox-relay-backup-<timestamp>/files/…` with a manifest, and a
  file backed up twice in one run gets a timestamped copy instead of
  clobbering the first — previously the phase-2 nginx-site backup overwrote
  the pre-install one. (PR #41)
- **Relay auto-renewal check works again (sweep-4 M13).** The acme.sh cron
  probe matched a path-prefixed pattern `--install-cronjob` never writes, so
  it was permanently false; it now matches the same invariant substring
  `deploy.sh` was fixed to use in v2.0.1. (PR #41)

#### `test-gateway.sh`

- `test-gateway.sh`'s proxy test now speaks TLS to the gateway when
  `ENABLE_TLS=true` (fixing a spurious failure against TLS-mode production
  gateways) and additionally asserts the plain-HTTP-on-`:1080` 301 grace
  redirect in that mode; the backup test now cleans up the tarball it
  creates. (PR #41)
- **`test-gateway.sh` read `ENABLE_TLS` from `config.env`, which never
  carries it.** The TLS-mode proxy branch fell back to plain HTTP (a false
  301 failure), and `test_tls()` had been skipped on every TLS-mode gateway
  since v2.0.1. It now reads `deploy.conf`. (PR #42)
- **`test-gateway.sh`'s CrowdSec counters.** It read field 2 of `cscli
  metrics` table rows — the engine/source name, not a count — and cscli
  rounds counts (`1.23k`), so "AppSec metrics did not increment" could never
  clear; in TLS mode its test request also went to `http://` and was
  answered by the 497 → 301 redirect before AppSec ran. Counts now come from
  `cscli metrics -o json` (fallback: CrowdSec's Prometheus endpoint), the
  request uses the listener's scheme, and an unreadable counter is reported
  as such. The decision check reads the whole `ip crowdsec` table (newer
  bouncers keep one set per origin). (PR #45)

#### Documentation

- **Docs:** SECURITY, README and ABOUT (EN + DE) no longer claim the AppArmor
  profile is enforced — it runs in complain mode until the operator opts in. (PR #44)
- **Docs:** `phase4-monitoring` (EN + DE) describes both logrotate files, the
  stock-nginx yield and a full-config `logrotate -d` check. (PR #45)
- **Docs:** `SECURITY` (EN + DE) described geo-blocking as "not enabled by
  default". It is on, so the description moved to Layer 1 with the refresh,
  validation and alerting behaviour. `GUI-PANEL` (EN + DE) describes the ban
  count, the AppSec tile and the GeoIP item. (PR #46)

### Upgrade notes — from v2.2.0

Upgrade in place with `sudo bash deploy.sh` **over SSH**, not with the
Panel's Apply button. The v2.2.0 Panel launches `deploy.sh` as its own child
process and would kill it when the deploy restarts the Panel. The deploy
then changes the following on the box.

- **The nginx site is regenerated.** It moves to template version 5, either
  from the unstamped v2.2.0 site or from v3/v4 on an install that tracked
  `main`.
  - The previous file is backed up first.
  - The TLS block is re-applied when the site serves HTTPS.
  - A site that fails `nginx -t` is reverted to the backup.
  - Hand edits are replaced unless `LOXPROX_KEEP_NGINX_SITE=1` is set.
- **`/opt/loxprox` is normalised.**
  - It becomes `root:root 0755`, with nothing below it owned by another
    user or writable by group/world. Each change is logged.
  - Root-run scripts are installed as new root-owned files.
  - Unit files that were symlinks become regular files.
  - `/opt/loxprox/deploy/` is created, and `config.env` points the Panel
    at it.
- **cron finally runs the LoxProx jobs.** After a one-time cron restart,
  `/etc/cron.d/loxprox` (now `MAILTO=""`) takes effect: progressive ban
  every 15 minutes, the config backup at 02:00 and the GeoIP refresh at
  03:00.
- **Progressive ban escalation is active for the first time.** It now sees
  the active decisions. Its first runs may escalate repeat offenders
  (2 or more incidents within 30 days) to 24 h, 7 d or 30 d. Addresses in
  the CrowdSec whitelist are never escalated.
- **AppSec detections are logged and alerted.**
  - Blocked requests appear in `/var/log/nginx/appsec-detections.log`.
  - The monitor's "AppSec Detections" Discord WARNING starts firing, at
    most once every 5 minutes.
  - The Panel's "Attacks blocked today" tile and chart start counting.
  - With `APPSEC_MODE=monitor`, nothing is blocked, so the file stays empty
    by design.
  - An invalid `APPSEC_MODE` now aborts the deploy instead of silently
    enforcing.
- **journald is capped.**
  - The drop-in `/etc/systemd/journald.conf.d/50-loxprox.conf` sets
    `SystemMaxUse=300M`.
  - journald restarts once and trims the persistent journal.
  - The drop-in directory becomes `0755`.
- **LoxProx logs are rotated.**
  - The new `/etc/logrotate.d/loxprox` rotates weekly or at 10 MB and keeps
    8 compressed generations. Its first nightly run rotates oversized logs
    right away.
  - Debian's stock `/etc/logrotate.d/nginx` is narrowed to `access.log` and
    `error.log`. It is backed up first.
- **auditd** reloads its rules with three more watches: `/etc/loxprox`,
  `/etc/apparmor.d` and `/opt/loxprox`. Expect events during deploys, Panel
  saves and acme.sh renewals.
- **AppArmor stays in complain mode by default.** The nginx profile is
  loaded in complain mode on every deploy. It is enforced only with
  `APPARMOR_NGINX_MODE="enforce"` after a soak (ADR 0006). The profile
  changed in this release, so restart the soak clock.
- **The Panel is replaced, and Apply no longer kills its own deploy.**
  - The calm-console front end replaces the v2.2 dashboard. The installed
    `static/` directory is replaced wholesale, which deletes the three.js
    and anime.js bundles.
  - The Panel unit is rewritten (no `After=nginx.service`,
    `TimeoutStopSec=10`) and restarted. This one stop still runs the old
    code, so it may take 10 s and end in SIGKILL.
  - From then on, Apply and Renew TLS each run as their own transient unit
    (`loxprox-job-<id>`), so a Panel restart no longer kills them. They use
    the deploy copy in `/opt/loxprox/deploy/`, which survives a reboot.
- **TLS.**
  - acme.sh always uses `/root/.acme.sh`.
  - A stray `/.acme.sh` from a run without `HOME` is reported, not deleted,
    because it holds key material.
  - Certificate-expiry alerts start: WARNING under 21 days, CRITICAL under 7
    days.
- **GeoIP.** The deploy runs the new `geoip-block.sh` once with a short retry
  schedule, which writes the first `last-success` stamp.
- **Exit code 3** now means the deploy finished with degraded optional
  steps. The steps are listed at the end of the run, and the Panel shows
  this as a warning, not a failure.
- **`/etc/loxprox/VERSION`** records the deployed version and commit.
- **Relay, if you run one.** It is upgraded separately, by re-running
  `tunnel-relay/install-relay.sh` on the relay VPS.
  - Set `RELAY_WHITELIST_IPS` to the household WAN address.
  - `install-relay.sh --health-check` is new and safe to run from cron.

## [2.2.0] — 2026-07-30

The v2.2 theme: the LoxProx Panel becomes a real dashboard. No gateway,
firewall, or proxy behavior changes — everything in this release lives in the
Panel and its install path; a v2.1.0 install upgrades in place.

### Changed

- **LoxProx Panel v2.2 — the dashboard grew up.** The single inline-HTML
  page became a tabbed dashboard (Overview / Security / Configuration /
  Logs): a status headline over an animated three.js particle-shield scene
  that tints with gateway state, anime.js-driven tab transitions, counters
  and chart draw-ins, live 24-hour SVG charts (requests/min, system load,
  active bans, AppSec hits) plus RAM/disk gauges, a grouped config editor
  with proper toggles/selects, a log viewer with follow mode,
  light/dark/auto theme, and a mobile layout with a bottom tab bar. DE/EN
  switching and every v2.1 function (QR invite, unban, restarts, TLS renew,
  config apply, job log) carry over unchanged.
- **Panel assets are fully vendored.** three.js, anime.js v4 and the
  Inter/Syne/JetBrains Mono variable fonts ship in `gui/static/` and are
  served by the panel itself — zero internet requests, works on an offline
  LAN. `deploy.sh` installs the directory next to the panel script and
  removes it again on `ENABLE_GUI="false"`.
- **Panel CSP hardened.** `script-src` dropped `'unsafe-inline'` — every
  script is now a served file; static serving is path-contained to the
  asset directory with an extension allowlist (pytest-covered).

### Added

- **24-hour metrics history.** The panel samples once a minute (nginx
  access-log growth, load, RAM, disk, CrowdSec decision count, AppSec log
  growth, Miniserver reachability) into a ring buffer persisted at
  `/var/lib/loxprox/gui-history.json` and served at `/api/history` —
  restarts keep the day's charts.
- `test-gateway.sh` now verifies the dashboard assets are actually served
  (`/static/panel.js` must return 200), catching a missing asset install.

### Fixed

- **Config editor could not round-trip `CROWDSEC_WHITELIST_IPS`.** The raw
  bash-array form `("a" "b")` shown in the editor failed validation on
  save; the validator now accepts it (and the editor displays the clean
  space-separated list).

Everything merged to `main` after the v2.2.0 tag — the dated follow-ups of
2026-07-30 to 2026-10-06, PRs #41 to #46 — is released in **[2.3.0]** above.

> **v1.3.0 was withdrawn on 2026-05-18 — do not use.** The systemd unit change in v1.3.0 (moving `StartLimit*` from `[Service]` to `[Unit]`) activated a previously-silent `StartLimitBurst=3` that, combined with the watchdog's 60-second timer and `FailureAction=reboot`, caused an unbounded reboot loop on the 4th start. **v1.3.1 supersedes v1.3.0** and contains the same fixes plus the burst-value correction. Install v1.3.1 or later.

## [2.1.0] — 2026-07-29

The v2.1 theme: a LAN-only operator/family GUI, a real backup/restore path, and
the two highest-severity findings from the 2026-07-29 audit sweep. Everything is
opt-in or backward-compatible; a v2.0.x install upgrades without behavior change
except that the Panel starts on `:1081` (LAN-only) unless `ENABLE_GUI="false"`.

### Security

- **CRIT — the relay VPS installer left SSH wide open and unhardened.**
  `tunnel-relay/install-relay.sh` opened `tcp dport 22` from `0.0.0.0/0` and
  never wrote an sshd drop-in or checked for keys, while most provider images
  ship `PermitRootLogin yes` + `PasswordAuthentication yes` — on the one box
  that holds `TUNNEL_TOKEN`, the public TLS private key, and terminates every
  remote Loxone session. New `setup_ssh_hardening` mirrors the gateway's:
  key-only HARD drop-in when an `authorized_keys` is present, a no-lockout SOFT
  fallback (password kept + login nag + `--finalize-ssh` re-entry) on a keyless
  fresh VPS, `sshd -t` with revert. Optional `RELAY_SSH_ALLOWED_SUBNETS` narrows
  the nftables `:22` source; the relay health check reports residual password
  auth.
- **HIGH — `jq` was a hard dependency of the alerting pipeline but was never
  installed.** `discord-alert.sh` builds its webhook payload with `jq -n` and
  `gateway-monitor.sh` parses `cscli … -o json` with `jq -r`, both under
  `set -euo pipefail`; every caller runs the alert script as `… || true`. On a
  stock Debian 12 box a missing jq made **all** alerts — including the network
  watchdog's pre-reboot CRITICAL — die at exit 127, silently. `deploy.sh`
  preflight now installs jq before anything can alert and `health_check` fails
  loudly if it is still missing; the relay installs it in its base package set.

### Added

- **LoxProx Panel — LAN-only web GUI (`ENABLE_GUI`, default `true`, port 1081).**
  New `gui/loxprox-gui.py` (Python 3.11 stdlib, no pip dependencies) served as
  `loxprox-gui.service`: family QR invitation (`loxone://ms?host=…`, format
  re-verified against the official Loxone KB — host only, never credentials)
  with a printable DE/EN `/invite` page and share-link copy; live status tiles
  (services, TLS cert days remaining, Miniserver reachability, active CrowdSec
  decisions, AppSec hits today, last-backup age, disk/RAM/load, mode); log
  viewer; guarded `deploy.conf` editor (lockout-critical keys `GATEWAY_IP` /
  `LAN_SUBNET` / `SSH_ALLOWED_SUBNETS` deliberately excluded) with one-click
  apply and live job log; support actions — unban IP, restart
  nginx/CrowdSec/bouncer/frpc, force TLS renew, Discord test alert. Security
  model: never internet-reachable (nftables accepts only `LAN_SUBNET` +
  `SSH_ALLOWED_SUBNETS` sources), Host-header allowlist against DNS rebinding,
  `X-LoxProx-Gui` header required on every mutation (CSRF), optional
  `GUI_PASSWORD` enforced on mutations. Docs: `docs/GUI-PANEL.md` (+ `.de`).
- **`deploy.sh --restore <tarball>`** — restore path for the daily backups
  (previously none existed): pre-restore snapshot, `/var/tmp` staging,
  per-file mode/owner restoration, `nginx -t` / `sshd -t` validation with
  revert on failure.
- **`deploy.sh --help`**, and unknown flags now error out (exit 2) instead of
  silently running a full deploy.
- **`test-gateway.sh`: TLS + Panel live checks** — cert presence and >21-day
  validity, `listen 1080 ssl`, `error_page 497` redirect, ACME listener conf,
  renewal cron (quote-tolerant pattern); Panel service/port/HTTP-200/CSRF-403
  checks. TLS previously had zero live-suite coverage.

### Fixed

- **Daily backups could silently never run** — `gateway-backup.sh`'s helper
  returned non-zero for an absent source file, aborting the whole script under
  `set -e` before `tar` (first hit: `appsec.yaml` on `ENABLE_APPSEC=false`
  hosts). Missing files are now skipped with a log line.
- **Daily backups omitted the recovery-critical files** — now also archives
  `/etc/loxprox/deploy.conf`, the TLS cert + key, `/etc/frp/frpc.toml`, and
  the SSH drop-in; the tarball is `chmod 0600` (it now contains key material).
- **Docs corrected:** `SECURITY.md` referenced non-existent `/tmp/deploy.sh`
  paths; `INSTALL-FOR-NEWBIES.md` overstated what `detect-loxone.sh` suggests;
  `FAMILY-ONBOARDING.md` now warns about cleartext HTTP without TLS, iCloud
  Private Relay ban false-positives, the shared household IP (one device can
  ban the family), and QR-scan fallbacks.

### Audit

- Fourth full audit sweep completed (four parallel review streams over
  deploy.sh, the relay installer, the monitoring scripts, and all docs). This
  release ships the backup/restore fixes, the CLI hardening, and the doc
  corrections from it; the remaining findings are tracked in the maintainer's
  local audit log and will land in follow-up releases.

## [2.0.1] — 2026-07-02

### Fixed

- **deploy.sh aborted mid-run on TLS-enabled hosts.** `_loxprox_ensure_acme_cron`
  grepped the root crontab for `"$ACME_HOME/acme.sh --cron"`, but acme.sh's
  `--install-cronjob` writes the home path quoted (`"/root/.acme.sh"/acme.sh --cron …`),
  so the path-prefixed pattern never matched its own cron line. A no-match `grep`
  exits 1, and under `set -euo pipefail` a bare pipe-assignment
  (`cron_line=$(… | grep | head)`) propagates that as a hard exit — aborting the
  deploy immediately after cert install, before the SSH-hardening, tunnel/network
  watchdog, health-check and summary steps could run. Now matches the invariant
  `acme.sh --cron` substring and guards both assignments with `|| true` (the H6.4
  no-match-must-not-abort pattern already used elsewhere in deploy.sh). Verified by
  a full clean deploy on a live TLS host.

## [2.0.0] — 2026-07-02 (tunnel hardening & WebSocket support)

The v2.0 theme: remote access for connections that cannot forward a port
(CGNAT / DS-Lite), plus Tier-2 resilience. Everything is opt-in; a v1.5.x
install upgrades with zero behavior change until `ENABLE_TUNNEL` is flipped.

### Added

- **Zero-open-ports remote access via frp (opt-in, `ENABLE_TUNNEL`)** — the
  gateway dials OUT to an operator-owned relay VPS (ADR-0002); the Loxone app
  connects to the relay's domain. New `deploy.sh` tunnel module: pinned +
  SHA256-verified frpc install (v0.69.1, amd64/arm64), `/etc/frp/frpc.toml`
  (0640, token-authenticated, QUIC or TCP transport), hardened `frpc.service`
  (dedicated unprivileged user, `ProtectSystem=strict`, empty capability set,
  syscall filter, `MemoryMax=256M`), toggle-off + `--remove-tunnel` re-entry
  point. Runbook: `docs/TUNNEL-SETUP.md`.
- **Relay-side installer (`tunnel-relay/install-relay.sh`)** — one-shot
  Debian 12 VPS setup: nftables input-drop, frps (pinned + verified,
  sandboxed, `proxyBindAddr=127.0.0.1` so only nginx is public), nginx TLS
  entry point with WS support and perimeter rate limits, scrubbed access-log
  format (v1.5.1 token-confidentiality carried over to the relay), CrowdSec +
  firewall bouncer (perimeter enforcement — where bans against tunneled
  attackers actually bite), unattended upgrades. Config template:
  `tunnel-relay/relay.conf.example`.
- **Tunnel watchdog (`security-monitoring/tunnel-watchdog.{sh,service,timer}`)**
  — 60s cycle: frpc service + full public-path probe, self-heal via frpc
  restart, Discord CRITICAL alert rate-limited to 1/hour, recovery report.
  Never reboots (a dead tunnel is a relay/ISP problem; LAN access is
  unaffected).
- **Real-IP restoration for tunneled traffic**
  (`/etc/nginx/conf.d/loxprox-tunnel-realip.conf`) — trusts `X-Forwarded-For`
  from loopback only, `real_ip_recursive off`; rate limits, access logs,
  CrowdSec and the AppSec header see true client IPs instead of 127.0.0.1.
- **Dedicated `/ws/` nginx location in the generated site** — the Loxone
  native WebSocket endpoint gets 24h read/send timeouts and
  `proxy_buffering off`; the server-wide ~15s slowloris timeouts previously
  killed idle event sockets on freshly generated configs (production had it
  hand-added; the template now matches). AppSec still inspects the upgrade
  handshake.
- **ACME fallback CA (`TLS_ACME_FALLBACK_SERVER`, default `zerossl`)** — a
  Let's Encrypt outage or rate limit no longer takes cert issuance down;
  applies to gateway (`setup_tls`) and relay alike.
- **Family onboarding guide (`docs/FAMILY-ONBOARDING.md`)** — QR-code deep
  link (`loxone://ms?host=…`), per-member credentials advice, one-URL app
  limitation + split-horizon DNS mitigations.
- **Docs (bilingual EN/DE):** `docs/TUNNEL-SETUP`, `docs/FAMILY-ONBOARDING`,
  `tunnel-relay/README`; new tunnel sections in README, CONFIGURATION-GUIDE
  and SECURITY (threat model: enforcement point moves to the relay for
  tunneled traffic).

### Changed

- `deploy.sh` gains config keys `ENABLE_TUNNEL`, `TUNNEL_SERVER_ADDR`,
  `TUNNEL_SERVER_PORT`, `TUNNEL_PROTOCOL`, `TUNNEL_TOKEN`,
  `TUNNEL_PROXY_NAME`, `TUNNEL_REMOTE_PORT`, `TUNNEL_PUBLIC_HOST`,
  `TLS_ACME_FALLBACK_SERVER` (all defaulted — existing deploy.conf files
  keep working unchanged), health-check/summary coverage for frpc + tunnel
  watchdog, and runtime-config passthrough for the watchdog.
- `ENABLE_TLS=true` + `ENABLE_TUNNEL=true` is refused with a clear error:
  with the tunnel, TLS terminates at the relay (split-horizon wildcard via
  DNS-01 is the tracked follow-up).

## [1.5.2] — 2026-06-14

Full-project audit (`audits/2026-06-09-full-project-audit.md`) remediation: all
HIGH findings plus the mechanical `set -euo pipefail` / `((var++))` error class
across the deploy, monitoring, and ban scripts. Every runtime change was applied
to the maintainer's production gateway and verified live (monitor completes,
watchdog "Cycle passed", ban script clean, nginx/CrowdSec healthy) before release.

### Fixed — HIGH
- **H1 — progressive ban never escalated real attackers.** Offense counting used
  `cscli decisions list -a` (only ever returns *active* decisions) and required
  `origin == "cscli"`, but scenario/AppSec bans are origin `crowdsec`. Now offenses
  come from `cscli alerts list --ip` (durable history) and `crowdsec`-origin bans
  are the ones extended; `-a` dropped. Regression tests rewritten to the new model.
- **H2 — security monitor aborted every clean cycle.** Under `set -euo pipefail` a
  no-match `grep` in the nginx/auth/appsec checks exited non-zero and killed the
  whole cycle (sticky — later checks never ran). `|| true` on each scan pipeline.
- **H3 — watchdog reboot loop.** The give-up path `exit 1` combined with the unit's
  `FailureAction=reboot` to reboot on every failed state; `((count++))` also aborted
  `reboots_in_window` under `set -e`. Give-up now `exit 0`, `FailureAction=reboot`
  removed (the script's own gated reboot remains), arithmetic made safe.
- **H4 — `((retries++))` / `((failures++))` aborted the deploy** on bash ≥ 4.1
  (the expression returns 1 when the var is 0). Switched to `$((var + 1))`.
- **H5 — SSH bootstrap could lock out a root-only box.** The HARD drop-in now uses
  `PermitRootLogin prohibit-password` (key login still works) instead of `no`.
- **H6 — rollback was broken end to end.** Backups now preserve full paths
  (mirror + manifest) and restore to their original locations (not flat into `/etc/`);
  the BACKUP is validated (not the live config); nginx is `-t`'d after restore; and
  every stopped service is restarted, not just nginx. Pre-format flat backups are refused.
- **H7 — `set-static-ip.sh` could strand the box.** Refuses to run with `<placeholder>`
  or invalid IPs, and runs `ifdown`/`ifup` detached (`setsid`+`nohup`) so it survives
  the SSH session dropping the moment the address goes away.

### Fixed — MEDIUM / LOW
- **M6** — new-ban Discord alert no longer swallowed (community-count pipeline
  `|| true`; counts IPs, not lines). **M8** — a cscli/LAPI outage no longer skips the
  rest of the monitor (`|| return 0`). **M9** — backticks stripped from
  attacker-controlled content before the Discord code fence (markdown injection).
  **M11** — Loxone reachability probe uses `:` not `cat` (no false "Cannot reach").
- **L3 + SIGPIPE** — the watchdog interface-IP check now anchors on the `/prefix`
  (so `.5` ≠ `.50/24`) AND is a pure-bash substring match: the old
  `ip addr … | grep -q` false-failed under `pipefail` (grep -q exits on the match →
  `ip` takes SIGPIPE), which could spuriously reboot the box whenever
  `WATCHDOG_EXPECTED_IP` is set. **L13** — sysctls header corrected LXC → VM.

## [1.5.1] — 2026-06-04

Token-confidentiality audit follow-up. A multi-agent session-stealing re-audit
on top of v1.5.0; the residual was confidentiality of the relayed Loxone token,
not the (already-fixed) shell bugs a stale review re-raised. Every change was
applied to the maintainer's production gateway and verified live before release.

### Security — session/token-confidentiality audit (2026-06-04)

A full multi-agent re-audit focused on the confidentiality of the relayed Loxone
token. The five candidate "shell bugs" a stale external review re-raised were
confirmed already fixed in v1.3.2; the real residual was at-rest/in-transit
confidentiality of Loxone auth material. All of the below were applied to the
maintainer's production gateway and verified live (`nginx -t`, real-app traffic
on 5G + WiFi, `cscli explain`) before landing here.

- **MED — access log scrubbed of Loxone auth material (F3).** The `access_log`
  carried no `log_format`, so nginx logged the full `combined` `$request`
  including the query string. Live traffic confirmed the app drives commands as
  `GET /jdev/sys/fenc/<encrypted-blob>?sk=<key>` — secret in **both** path and
  query. New `log_format loxone_scrubbed` reconstructs the request as
  `$request_method $loxone_log_uri $server_protocol` (drops `?query`) and a
  `map $uri $loxone_log_uri` redacts the secret suffix of
  `fenc|enc|gettoken|getjwt|keyexchange|getkey2` path forms → `<redacted>`. Same
  combined shape, so the CrowdSec `type:nginx` parser still parses 100% (verified
  with `cscli explain`). Operators with existing logs should sanitize the current
  log + rotated archives in place (the secrets are already at rest there).
- **MED — TLS forward-secrecy hardening (F6).** The injected TLS block had no
  `ssl_ciphers` and no `ssl_session_tickets off`, so a TLS-1.2 client could pick a
  non-PFS suite and the unrotated session-ticket STEK defeated forward secrecy.
  Added an ECDHE-only `ssl_ciphers` list and `ssl_session_tickets off`. TLS 1.3
  unaffected. Verified live: TLS 1.2 negotiates `ECDHE-…-GCM`, no ticket issued.
- **MED — cleartext backend hop documented in the threat model (F2).** The
  gateway→Miniserver hop is plaintext (Gen 1 has no TLS), carrying the relayed
  token. Added a threat-table row + "Backend hop" note (EN + DE) recommending
  VLAN/point-to-point isolation as the compensating control.
- **LOW — WebSocket transparency in the generated site (F7).** Added
  `map $http_upgrade $connection_upgrade` + `Upgrade`/`Connection` headers so a
  fresh install proxies native ws:// transparently; non-WebSocket requests keep
  the existing empty-Connection keepalive behaviour (no change to the HTTP-API
  path). Existing installs that hand-edited a `/ws/` block keep it (site is
  write-once).
- **LOW — audit tooling excluded from the public repo (F5).** The local audit
  machinery and scratch attack-analysis files were untracked but not gitignored —
  one `git add -A` would have published them. Added to `.gitignore`.

### Fixed

- **Watchdog no longer reboots a healthy VM on an upstream blip (F4).** The
  network watchdog counted router-ping and public-DNS failures toward the reboot
  decision, so an ISP/DNS outage rebooted a healthy VM (dropping every live
  session) for something a reboot can't fix. Reboot now triggers only on
  local-stack failure (`nginx_local`/`interface_ip`); upstream-only failures
  alert once and wait. The dhclient-spiral case this watchdog exists for still
  reboots.
- **Progressive ban is now fail-safe (F9).** `progressive-ban.py` deleted the
  existing decision before adding the extended one, so a failure between the two
  left the IP **unbanned**. Reordered to add-before-delete: a mid-operation
  failure now over-bans (harmless duplicate that expires) rather than un-bans.
  Three regression tests added.
- **CrowdSec collection install failures no longer silent (F8).** `cscli
  collections install … || true` swallowed hub-outage/renamed-item failures;
  `deploy.sh` now asserts each expected collection is present and warns on a gap.

### Changed

- **Preflight warns on cleartext public exposure (F1).** `deploy.sh` now warns
  when `ENABLE_TLS=false`, since a WAN-exposed `:1080` would serve Loxone
  credentials in cleartext (non-fatal — LAN-only gateways legitimately run
  without TLS).
- **Whitelist-breadth warning (F10).** A `CROWDSEC_WHITELIST_IPS` entry broader
  than /24 disables CrowdSec for every host in that range; `deploy.sh` now warns.
- **AppSec fail-closed documented as intentional (F11).** Added an inline note
  that the `auth_request` deny-on-AppSec-outage behaviour is deliberate; do not
  "fix" it into fail-open.

## [1.5.0] — 2026-05-26

Everything from a single intense day: the skills-audit response (SSH hardening, auditd persistence-vector coverage, AppSec audit log, `/tmp` TOCTOU, progressive-ban CAPI filter), the SSH bootstrap flow that solves the lock-yourself-out chicken-and-egg, per-host configuration separated from `deploy.sh` (closing the inline-edit footgun that bricked the maintainer's own VM mid-day), nginx site preservation across upgrades, and optional HTTPS on `:1080` via `acme.sh` + HTTP-01 — plus the three live-deploy fixes that surfaced when the maintainer dogfooded the TLS path on production.

> **Why one big release:** by 21:30 CEST the day had produced six tagged releases (v1.4.0 morning, v1.5.0+v1.5.1 afternoon, v1.6.0+v1.6.1+v1.6.2 evening). That's sloppy. Tags and GitHub releases for all of them were deleted in two consolidation passes; this single v1.5.0 entry is the record. The engineering history (multiple Ezio-style audit-driven fixes, the conf.d-split attempt + revert, the whitespace-regex bug found by the maintainer's own production-VM bootstrap, the firewall-blocking-own-listener footgun, the `if ! cmd; then rc=$?` bash trap, the Loxone-iOS-app self-ban loop from cleartext requests hitting `listen 1080 ssl`) is preserved below and in inline code comments. Future readers may want to know what was tried and why something is shaped the way it is.

The previously-released v1.4.0 (skills-audit response) was consolidated into this entry on the same day — the audit findings are in the **Security** section below.

### Security (skills audit — `audits/2026-05-23-skills-audit.md`)

- **HIGH — SSH daemon hardened by `deploy.sh`.** New `setup_ssh_hardening()` writes `/etc/ssh/sshd_config.d/99-loxprox.conf` with the CIS Debian 12 §5.2 settings: `PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, `MaxAuthTries 4`, `LogLevel VERBOSE`, `ClientAliveInterval 300`, agent/X11/TCP-forward all off. nftables already drops `:22` from anything outside `SSH_ALLOWED_SUBNETS`, so this finding only ever mattered against a compromised LAN host trying to brute-force the gateway from inside the perimeter — but stock Debian shipped `PasswordAuthentication yes`, leaving that window open. Closed now.
- **MED — auditd persistence-vector coverage.** `setup_auditd()` now also watches `/etc/ld.so.preload` + `ld.so.conf{,.d/}` (T1574.006 LD_PRELOAD hijack), `/etc/systemd/system/` + `/lib/systemd/system/` + `/usr/lib/systemd/system/` (T1543.002 unit drops), `/etc/profile{,.d/}` + `/etc/bash.bashrc` + `/root/.bashrc` + `.bash_profile` + `.profile` (T1546.004 shell init), `/root/.ssh/` plus any `/home/<user>/.ssh/` for UID≥1000 (T1098.004 SSH backdoor keys), and the four periodic cron dirs + `/etc/anacrontab` (T1053.003).
- **MED — progressive-ban no longer inflates offense count from CAPI/AppSec.** `progressive-ban.py` was building the per-IP offense counter from every decision in `cscli decisions list -a` regardless of `origin`. An IP that appeared once on the CAPI community blocklist plus once on a local cscli ban was treated as a 2nd-offense local repeat → instant escalation to 24h, defeating the intended "punish proven-local repeats" policy. Counter is now filtered to `origin == "cscli"` only. Regression test `test_capi_history_does_not_inflate_local_offense_count` added.
- **MED — AppSec detections actually get written to disk.** `gateway-monitor.sh:check_appsec_detections()` had been tailing `/var/log/nginx/appsec-detections.log` since v1.x, but nothing ever wrote that file — CrowdSec AppSec returns decisions to nginx via `auth_request`, and nginx was not logging the body. `configure_nginx()` now emits a `map $appsec_action $appsec_blocked` + `log_format appsec_evt` + conditional `access_log` so blocked requests get a parseable per-IP audit trail.
- **LOW — `/tmp` TOCTOU surface closed in monitoring scripts.** `gateway-backup.sh` previously used a predictable `/tmp/${BACKUP_NAME}` work dir; replaced with `mktemp -d` + `trap rm -rf EXIT`. `discord-alert.sh` circuit-breaker state moved from `/tmp/loxprox-discord-cb` to `${LOXPROX_STATE_DIR:-/var/lib/loxprox}/discord-cb` (0750 root).
- **LOW — `/tmp` mounted nosuid,nodev,noexec (CIS §1.1.2).** New `setup_tmp_mount()` writes a `tmp.mount.d` drop-in with `mode=1777,strictatime,nosuid,nodev,noexec` and enables `tmp.mount`. Warns and continues on systems without a `tmp.mount` unit (manual `/etc/fstab` then required).

### Added — SSH bootstrap flow (chicken-and-egg solved)

`setup_ssh_hardening()` detects whether any `authorized_keys` is present (root + UID≥1000 users) **before** disabling password auth. Without this, the HIGH fix above would have bricked any first-time deploy run over a password-only SSH session.

- **Interactive deploy (tty):** four-option menu — `[P]` paste your public key (validated by prefix + `ssh-keygen -l -f` round-trip, echoed back with fingerprint, requires explicit `y` to install at `/root/.ssh/authorized_keys` mode 0600), `[H]` show help (exact `ssh-keygen -t ed25519` + `cat ~/.ssh/id_ed25519.pub` invocations for macOS/Linux/Windows + Google search terms), `[K]` keep password auth + loud login banner, `[A]` abort.
- **Non-interactive (no tty):** falls back automatically to `[K]` mode so Ansible/CI/unattended runs never brick the box.
- **Soft mode** (`[K]` or no-tty) ships a different sshd drop-in that keeps `PasswordAuthentication yes` but still sets `MaxAuthTries 4`, `LogLevel VERBOSE`, key-pref, no forwarding; and installs `/etc/update-motd.d/99-loxprox-ssh-warn` — a red banner on every login until `/var/lib/loxprox/ssh-keys-missing` is removed.
- **`sudo bash deploy.sh --finalize-ssh`** — new re-entry point; rechecks keys, swaps soft→hard drop-in, removes nag, reloads sshd. Run after `ssh-copy-id root@<gateway>`.
- **Private keys are never generated on the server.** The paste flow only accepts a pre-existing public key.

### Changed (breaking — requires one-time migration)

- **Per-host configuration moved to `/etc/loxprox/deploy.conf`** (mode 0640 root). `deploy.sh` no longer carries inline REQUIRED defaults. The tracked template `deploy.conf.example` lives at the repo root; `.gitignore` excludes the populated `deploy.conf` so an accidental copy into the repo never gets committed.
- **`deploy.sh` refuses to run if no config file is present and no live install is detected.** Fresh-VM operators who forget to copy the example get a clear error pointing to `deploy.conf.example` instead of a silently-broken deploy with upstream placeholders. The previous footgun — `LOXONE_IP="192.168.1.100"` shipped inline at line 47 of `deploy.sh`, requiring every operator to edit the script before running and keep that edited copy somewhere safe — bricked the maintainer's own production VM during the morning's skills-audit deploy. No longer reachable.
- **Idempotent upgrades.** `git pull && sudo bash deploy.sh` now actually works the way the README has always claimed — no more re-editing the script every release.
- **Supported substrate narrowed to VM-only.** `deploy.sh` refuses to run inside a container (LXC / systemd-nspawn) unless `ALLOW_LXC=1` is set explicitly. Several gateway defenses — the Fragnesia (CVE-2026-46300) mitigation, `kernel.dmesg_restrict` / `kptr_restrict` / `randomize_va_space`, auditd rule loading, AppArmor profile enforcement, nftables table creation — either no-op or return EPERM from inside an unprivileged container. The previous "warn and continue" behavior made the deploy look green while the actual posture was degraded. New behavior aborts with an explicit explanation. Operators who knowingly accept the reduced posture can opt in with `ALLOW_LXC=1`; the CIS Debian 12 / OWASP IoT Top 10 posture claims do not apply in that configuration.
- **Minimum hardware: 1 GB RAM / 1 vCPU minimum (was 512 MB / 1 core); 2 GB RAM / 2 vCPU recommended.** The previous 512 MB was fiction — reference VM sits at ~850 MB RSS idle. CrowdSec leaky-bucket memory scales linearly with active attacker IPs (256 IPs ≈ 150 MB, 15k IPs ≈ 1.2–1.5 GB). AppSec WAF + Virtual Patching adds ~5 ms / ~50 millicores per request. A second vCPU gives the scheduler room to keep nginx responsive while AppSec catches up during a wide-cardinality scan.

### Added — config bootstrap from existing installs

- **`sudo bash deploy.sh --bootstrap-config`** — for upgrading existing v1.4.0 (and earlier) installs that don't yet have `/etc/loxprox/deploy.conf`. Reads back the operator's current production values from live state:
    - `LOXONE_IP` / `LOXONE_PORT` from `/etc/nginx/sites-available/loxone` (`upstream` block)
    - `GATEWAY_IP` from `hostname -I` (primary interface)
    - `LAN_SUBNET` from `ip route` (first `proto kernel scope link` route)
    - `SSH_ALLOWED_SUBNETS` from `/etc/nftables.conf` (`tcp dport 22 ip saddr {…}` set)
    - `ENABLE_APPSEC` from the presence of `auth_request /crowdsec-appsec` in the nginx site (whitespace-tolerant regex — aligned-column nginx configs like `auth_request      /crowdsec-appsec;` parse correctly)
    - `APPSEC_MODE` from `/etc/crowdsec/acquis.d/appsec.yaml`
    - `CROWDSEC_WHITELIST_IPS` from `/etc/crowdsec/parsers/s02-enrich/whitelist-loxone.yaml`
    - `DISCORD_WEBHOOK_URL` from `/etc/loxprox/config.env`
  Writes the candidate to a temp file, prints it for review, asks for confirmation, then installs at `/etc/loxprox/deploy.conf` (with a `.bak-<timestamp>` of any prior file). Non-interactive mode (`LOXPROX_BOOTSTRAP_YES=1`) writes without prompting.
- **Auto-bootstrap fallback for non-interactive deploys.** If `deploy.sh` runs without a tty, no config exists, and a live install IS detected, it auto-runs `--bootstrap-config` (no prompt) and proceeds. Ansible / CI pipelines no longer need a two-step invocation.

### Changed — nginx config now resists hand-edits

- **`configure_nginx()` preserves `/etc/nginx/sites-available/loxone` if it already exists.** WebSocket location blocks, custom `proxy_set_header` lines, and other operator hand-edits no longer get nuked on every redeploy. Set `LOXPROX_FORCE_REGEN_NGINX=1` to override and regenerate from template.
- **AppSec map + log_format stay inline in the site file.** A `/etc/nginx/conf.d/loxprox-appsec.conf` split was attempted (and reverted in the same branch) because nginx rejects it: `auth_request_set $appsec_action $upstream_http_x_crowdsec_action` is what registers `$appsec_action` with nginx's variable subsystem, and that directive lives inside the location block. Any earlier reference to `$appsec_action` — including in an http-scope `if=` clause or another conf.d file — fails parse-time validation with `unknown "appsec_action" variable`. The map and `log_format appsec_evt` therefore stay where they were placed by the v1.4.0 surgical patch (same file as the `auth_request_set`). A leftover `/etc/nginx/conf.d/loxprox-appsec.conf` from any dev iteration is `rm -f`'d on every deploy.
- **nginx reloaded (`systemctl reload`) instead of restarted** when the config changes during a deploy. Restart burned established `keepalive` to the Miniserver; reload is graceful. Falls back to restart if reload fails.

### Added — optional HTTPS on :1080 via `acme.sh` + HTTP-01

Off by default. Toggle is a `deploy.conf` edit + `sudo bash deploy.sh` re-run; the on→off path is just as clean as off→on. Cert files survive a disable so flipping back doesn't pay re-issuance time.

- **New `deploy.conf` keys** (all optional, sane defaults):
    - `ENABLE_TLS="false"` — master toggle.
    - `TLS_DOMAIN=""` — fully-qualified public hostname (e.g. `loxprox.example.com`). Required when `ENABLE_TLS=true`; refused with a clear error if missing or non-FQDN.
    - `TLS_EMAIL=""` — registered with the ACME provider.
    - `TLS_ACME_SERVER="letsencrypt"` — also accepts `letsencrypt_test` (staging), `zerossl`, `buypass`, `buypass_test`, `sslcom`, or a full directory URL.
    - `TLS_ACME_EXTRA=""` — passthrough to `acme.sh --issue` (e.g. `--keylength ec-256`).
- **`setup_tls()` orchestrator** in `deploy.sh`:
    - Installs `acme.sh 3.1.3` from a **SHA256-pinned GitHub release tarball** — no `curl | bash`. The pin (`ACMESH_VER`, `ACMESH_SHA256`) lives at the top of the script; refresh procedure documented inline.
    - Writes `/etc/nginx/conf.d/loxprox-acme.conf` — a small `:80` `default_server` that serves only `/.well-known/acme-challenge/` from `/var/www/acme/` and 301s everything else to `https://$host:1080$request_uri`. The widened public surface is just the challenge directory.
    - **Opens `:80` in nftables** when `ENABLE_TLS=true` (a v1.6.1 follow-up — v1.6.0 wrote the listener but the default-drop firewall silently swallowed Let's Encrypt's external probe). When TLS is disabled, the rule is omitted and `:80` returns to closed.
    - Issues (or renews) the cert via `acme.sh --issue --webroot --server $TLS_ACME_SERVER`. The `--issue` exit code is captured **outside** the `if` (a v1.6.1 follow-up — the `if ! cmd; then rc=$?; fi` pattern always captured the negation result `0`, so operators saw `acme.sh --issue failed (rc=0)` on every real failure). `case "$rc"` now handles `0`, `2` (skipped — cert still valid), and other-as-error.
    - Installs the cert at `/etc/loxprox/tls/{fullchain.pem,privkey.pem}` (`0640 root`) with `--reloadcmd "systemctl reload nginx"` recorded for the renewal cron.
    - **Mutates the nginx site** between explicit markers (`# LOXPROX-TLS-BEGIN` / `# LOXPROX-TLS-END`) and swaps `listen 1080;` ↔ `listen 1080 ssl;`. This is the one deviation from the site-preservation rule above; operator hand-edits outside the marker block are untouched. Strict regex on the listen line: anything other than the canonical `listen 1080;` is refused with a warning, never silently mutated.
    - **Inside the marker block: `error_page 497` → named-location 301 redirect** (a v1.6.2 follow-up — without it, any plain-HTTP client hitting `:1080 ssl` got nginx's default `400 "The plain HTTP request was sent to HTTPS port"`, which CrowdSec's `http-probing` scenario interprets as scanning and bans the client IP. The Loxone iOS app trips this within seconds when its connection URL is still `http://`). The bare `error_page 497 https://…` form does NOT redirect on nginx 1.22.1 (Debian 12) — the working pattern is `error_page 497 = @loxprox_https_redirect;` plus a named location returning a 301. Clients that follow redirects are unaffected; ones that don't (the Loxone app, notably) still need their connection URL updated from `http://` to `https://`, but the gateway no longer triggers the ban loop while the operator is migrating.
    - **Auto-renewal cron is verified after every TLS-enabled deploy.** `acme.sh`'s `--install` creates the daily cron; `_loxprox_ensure_acme_cron` re-asserts it exists, restores it via `--install-cronjob` if missing, and logs the exact cron line + the manual-renewal recipe.
    - awk (not sed) for both the enable and disable mutations — BSD sed (macOS) and GNU sed (Linux) disagree on `\n` expansion and `\+` support; awk handles it uniformly.
- **`sudo bash deploy.sh --renew-tls`** — manual force-renew (`acme.sh --renew … --force`).
- **`sudo bash deploy.sh --remove-tls`** — full nuke: site revert, conf.d listener removed, `acme.sh --uninstall`, `/etc/loxprox/tls/` deleted, cron cancelled. Operator action remaining: remove the `WAN:80 → gateway:80` router forward.

### Disable path (`ENABLE_TLS=false`)

- Strips the marker block from the site, reverts the listen line to plain `listen 1080;`, removes the ACME `:80` listener, drops the `:80` nftables rule, cancels the per-domain renewal in `acme.sh`. Cert files at `/etc/loxprox/tls/` are kept — re-enable is fast.

### Tests

- 114 deploy-integration assertions (was 64 pre-v1.6). New cases cover:
    - `_loxprox_load_config`, `_loxprox_detect_live_install`, `_loxprox_extract_config_from_live_state` (positive + empty-fixture negative).
    - `configure_nginx` preservation — operator sentinel + WebSocket block survive a redeploy by default; `LOXPROX_FORCE_REGEN_NGINX=1` regenerates from template.
    - `_loxprox_tls_validate_config` — refuses empty `TLS_DOMAIN`, refuses non-FQDN, accepts FQDN.
    - `_loxprox_site_enable_tls` + `_loxprox_site_disable_tls` round-trip: enable → markers + ssl listen + cert directives + HSTS header → disable → marker block stripped + listen reverted → enable again → identical output. Re-enable and re-disable are byte-identical no-ops (hash compared).
    - Refusal path: `listen [::]:1080;` (operator hand-edit) is detected and rejected without touching the site.
    - `_loxprox_write_acme_listener` writes the conf.d block with the right contents.
- pytest progressive-ban suite unchanged: 22/22.
- shellcheck `-S warning` clean.

### Live verification on the maintainer's production VM (2026-05-26)

- Bootstrap: `--bootstrap-config` extracted the seven critical values from live state (after the whitespace-regex fix; aligned-column `auth_request      /crowdsec-appsec;` was the trigger that exposed the bug).
- Staging issuance: succeeded against `letsencrypt_test` once the `:80` nftables rule was in place.
- Production issuance: cert from Let's Encrypt E7 intermediate, valid 2026-05-26 → 2026-08-24, browser-trusted from an external Hetzner host (`TLS_verify 0`, no `-k`).
- Auto-renewal cron: `0 0 * * * "/root/.acme.sh"/acme.sh --cron ...` present.
- End-to-end: Loxone iOS app on cellular connecting through `https://<gateway-fqdn>:1080` after the operator added `:1080` to the URL in the app's connection settings.

### Operator action

**v1.3.4 → v1.5.0 upgrade (existing install):**

```bash
git pull
sudo bash deploy.sh --bootstrap-config        # writes /etc/loxprox/deploy.conf
sudo $EDITOR /etc/loxprox/deploy.conf         # review (recommended)
sudo bash deploy.sh                           # normal deploy, sources the file
```

**Fresh VM install:**

```bash
sudo install -d -m 0750 /etc/loxprox
sudo cp deploy.conf.example /etc/loxprox/deploy.conf
sudo $EDITOR /etc/loxprox/deploy.conf         # fill [REQUIRED] values
sudo bash deploy.sh
```

**Enable HTTPS:**

```bash
# 1. Add a router forward: WAN:80 → gateway:80
# 2. Point public DNS at your WAN IP for TLS_DOMAIN
# 3. Edit /etc/loxprox/deploy.conf:
#      ENABLE_TLS="true"
#      TLS_DOMAIN="loxprox.example.com"
#      TLS_EMAIL="you@example.com"
#      TLS_ACME_SERVER="letsencrypt_test"   # staging first; switch to "letsencrypt" once validated
sudo bash deploy.sh
```

**Toggle TLS off:** `ENABLE_TLS="false"` in `deploy.conf`, `sudo bash deploy.sh`. Cert kept, site reverted, `:80` nftables rule dropped.

**For clients still on `http://`:** the v1.6.2 redirect prevents the ban-loop while you migrate. Update each client's connection URL to `https://<hostname>:1080`. The Loxone iOS/Android apps preserve port in their UI separately from scheme — verify `:1080` is still present after switching to `https`.

Full upgrade walkthrough: [`docs/UPGRADE-to-v1.5.md`](docs/UPGRADE-to-v1.5.md). TLS runbook: [`docs/TLS-SETUP.md`](docs/TLS-SETUP.md).

### Retired tags (deleted, consolidated into v1.5.0)

Six tags + GitHub releases were created during today's iteration and then deleted in two consolidation passes:

| Tag (deleted) | Why it existed |
|---|---|
| `v1.4.0` | Skills-audit response (SSH §5.2, auditd persistence, AppSec log, /tmp, SSH bootstrap). Folded into v1.5.0's **Security** + **Added — SSH bootstrap flow** sections. |
| `v1.5.0` (first cut) | Config-separation + auto-bootstrap upgrade path. Folded in. |
| `v1.5.1` | Whitespace regex bug found by live `--bootstrap-config` on the maintainer's site. Fix folded in. |
| `v1.6.0` | Optional TLS via acme.sh + HTTP-01. Folded in. |
| `v1.6.1` | nftables `:80` open when ENABLE_TLS=true + `acme.sh` rc=0 reporting fix. Folded in. |
| `v1.6.2` | `error_page 497 → @named-location 301` to stop the Loxone-iOS-app ban loop. Folded in. |

All six tags' content is in this v1.5.0 entry. Inline code comments still reference the dev iterations by name (e.g. "v1.5.0-dev iteration") for engineering-history traceability — future readers benefit from knowing what was tried, not just what shipped.

## [1.3.4] — 2026-05-22

### Security

- **HIGH — supply chain**: `deploy.sh` and `phase2-gateway/install-gateway.sh` now cross-verify the CrowdSec packagecloud GPG key against three independent public keyservers (`keys.openpgp.org`, `keyserver.ubuntu.com`, `pgp.surf.nl`) before importing it. Previously the key was Trust-On-First-Use: an attacker with first-install MITM (rogue CA, hostile resolver, CDN compromise) could substitute the key and serve attacker-signed `crowdsec` packages. The verifier extracts the primary fingerprint from the freshly-downloaded primary key, queries each keyserver for the same fingerprint, and refuses to import if any keyserver returns a *different* fingerprint (positive attack signal — always fatal). Below the quorum threshold (`LOXPROX_GPG_QUORUM=2`), behaviour is controlled by `LOXPROX_GPG_VERIFY_MODE`: `soft` (default) warns and falls back to TOFU when keyservers are unreachable; `hard` aborts. No fingerprint is hardcoded — when CrowdSec rotates keys, the keyservers reflect the rotation automatically and no script update is required. Only affects fresh installs (existing deployments keep their already-imported keyring untouched, since the install block is gated by `command -v cscli`).

- **MED — kernel hardening (CVE-2026-46300 "Fragnesia")**: `apply_sysctls()` now sets `kernel.unprivileged_userns_clone = 0`. Fragnesia is an unpatched Linux XFRM ESP-in-TCP LPE (CVSS 7.8, public PoC) that requires unprivileged user namespaces to reach the vulnerable code path. The gateway VM has no legitimate use for unprivileged userns (no containers, no sandboxed browsers, no non-root processes that need them), so disabling them removes the exploit prerequisite at zero functional cost. Mitigation lands as a runtime change on `deploy.sh` re-run; on the production VM it was applied live via `/etc/sysctl.d/95-loxprox-userns.conf` prior to this release.

### Notes — upstream patches applied via apt (not part of this release, but related)

- **DSA-6278-1** (16 May 2026) — nginx `1.22.1-9+deb12u4 → +deb12u7`. Covers CVE-2026-40701, -42934, -42945, **-42946** (SCGI/uWSGI memory disclosure, only exploitable when `scgi_pass`/`uwsgi_pass` is configured — LoxProx does not configure either), -40460. Pulled in by `apt upgrade` on 2026-05-22.
- **DSA-6275-1** (15 May 2026) — linux kernel `6.1.170-1 → 6.1.172-1`. Fixes CVE-2026-46333 (kernel LPE). Reboot required to activate; auto-reboot at `AUTOREBOOT_TIME` (default 03:00) will pick it up.
- **CrowdSec** `1.7.7 → 1.7.8` — routine upstream maintenance release, no security-tracker advisory.

### Tests
- `tests/test_deploy_integration.sh` — added two regression cases:
  - `apply_sysctls()` emits `kernel.unprivileged_userns_clone = 0`
  - `verify_crowdsec_key` function is defined and references all three keyserver hosts
- Deploy integration suite: 68 assertions (was 64). Scanner shell: 11. All green.

### Operator action required

- **No action for existing installs.** The GPG fingerprint pin only fires on fresh installs (when `cscli` is absent). Existing deployments keep their already-trusted keyring.
- **Re-run `deploy.sh`** on existing installs to pick up the Fragnesia sysctl. Or apply manually:
  ```
  echo "kernel.unprivileged_userns_clone = 0" | sudo tee /etc/sysctl.d/95-loxprox-userns.conf
  sudo sysctl --system
  ```
- **Apply kernel + nginx DSAs** via `sudo apt update && sudo apt upgrade` if `unattended-upgrades` has not already done so. Kernel patch activates on reboot.

## [1.3.3] — 2026-05-21

### Fixed
- **HIGH**: `security-monitoring/geoip-block.sh` — the final `nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf` step failed with `netlink: Error: Could not process rule: No buffer space available` once the blocklist passed ~20 000 CIDRs. The error is a netlink message-size limit (independent of `net.core.rmem_max` / `wmem_max` socket buffer sysctls — confirmed live by bumping them to 8 MB with no effect). Symptom: `/etc/nftables.d/99-geoip.conf` updated daily, but kernel state silently stale after first boot. The boot path was not affected (kernel state empty at that point fits in a single transaction). Replaced the single atomic reload with an incremental loader: `nft flush set inet filter geoip_blocklist` followed by `nft add element inet filter geoip_blocklist { … }` in batches of `GEOIP_BATCH_SIZE` (default 1000) — each batch is its own small netlink message. First-deploy path (set not declared yet) still uses the full `nft -f /etc/nftables.conf` reload to declare the set. Fail closed: a failed flush or any failed batch exits non-zero and logs via `logger -p user.err`. (#11)

### Notes
- New optional env var: `GEOIP_BATCH_SIZE` (default `1000`). Lower it on extremely memory-constrained hosts; raise it if you want fewer netlink round-trips.
- Tests: shellcheck/syntax clean. End-to-end validated on the production VM (22 061 CIDRs → 11 031 interval-merged set entries, 23 batches, exit 0).

## [1.3.2] — 2026-05-21

### Fixed (Third-Party Audit Sweep — 5/5 findings resolved)
- **HIGH**: `deploy.sh:validate_network()` — regex was shape-only and accepted impossible CIDRs such as `999.999.1.0/24`. Bad `LAN_SUBNET` or `SSH_ALLOWED_SUBNETS` inputs could pass preflight and produce invalid or unintended firewall behaviour at nftables reload. Tightened to require each octet 0–255 (matching `validate_ip` strictness), with optional `ipcalc -c` fallback. Regression tests added for octet-overflow, 3-octet, and alpha-octet inputs.
- **MED**: `deploy.sh:preflight()` — `LAN_SUBNET` was validated but each entry of `SSH_ALLOWED_SUBNETS` was not. Malformed entries were accepted until nftables reload time, where deployment failed late or behaved unpredictably. Preflight now iterates the array and runs the same CIDR validator on every entry; empty array refuses to deploy.
- **MED**: `security-monitoring/geoip-block.sh` — every `curl` was `|| true`, so a complete (or partial) download outage at ipdeny.com silently shrank coverage while operators believed GeoIP blocking was fresh. Made the update path fail closed: each list downloads to `${cc}.zone.new`; only when `GEOIP_MIN_SUCCESS_RATIO` (default `1.0`) of fetches succeed are the staged files promoted. Otherwise active rules are left untouched, an error is logged via `logger -p user.err`, and the script exits non-zero so cron mail / monitoring picks it up.
- **MED**: `deploy.sh:setup_alerting()` — the 15-minute cron writes `/var/lib/loxprox/last-error-count`, but the directory was only created later by `setup_security_monitoring()`. On a pristine host with `ALERT_EMAIL` set, the first cron tick failed silently. `setup_alerting()` now `mkdir -p /var/lib/loxprox` (mode 0750) up front.
- **LOW**: `deploy.sh:configure_crowdsec()` — comment block claimed "pinned versions" while installs use rolling collection names (cscli does not support `@version` tags on `collections install`). Rewrote the comment to reflect reality: determinism is provided by skipping `cscli hub upgrade` on every deploy and by operator-driven upgrade after staging validation, not by version pins.

### Tests
- `tests/test_deploy_integration.sh` — added four `validate_network()` regression cases (octet >255, 256-edge, 3-octet CIDR, alpha-octet CIDR). Deploy integration suite: 64 assertions (was 60). Scanner shell suite: 11. All green.

## [1.3.1] — 2026-05-18 (supersedes withdrawn v1.3.0)

### Fixed (regression from v1.3.0)
- **CRIT**: `network-watchdog.service` — v1.3.0 moved `StartLimitIntervalSec=600` + `StartLimitBurst=3` from `[Service]` to `[Unit]` per `systemd.unit(5)`. The move was correct, but for the first time the values *activated* — and `3` is far too low when the watchdog timer fires every 60 s. The 4th start inside the 600 s window was blocked as `start-limit-hit`, then `FailureAction=reboot` interpreted that as failure and rebooted the host. Result: production VM rebooted ~10× in ~40 minutes. Set `StartLimitBurst=0` (disabled). The script already has its own anti-loop counter (`MAX_REBOOTS_PER_HOUR=2`); the systemd-level limit was redundant *and* lethal at that burst value. Updated comments in `network-watchdog.sh` (`handle_reboot` block) to match.

### Fixed (Second Bug Sweep — carried over from v1.3.0, 12/12 findings resolved)
- **HIGH**: `progressive-ban.py` — `cscli decisions list -o json` emits `null` (Go nil-slice marshal), not `[]`. `json.loads("null") → None` then `sys.exit(1)` on every cron run on a gateway with no decisions. Normalised to `[]` in `run_cscli`. New regression test `test_run_cscli_null_response_returns_empty_list`.
- **HIGH**: `grafana-integration/loxprox-metrics.sh` — `... | grep -c PATTERN || echo 0` under `pipefail` emitted a two-line string `"0\n0"` that broke node_exporter textfile scraping. Replaced with `|| true` in 3 places.
- **MED**: `network-watchdog.sh` — `EXPECTED_IP` fallback chained to `GATEWAY_IP`, which by then has been reassigned to the upstream router IP. Configs without an explicit `WATCHDOG_EXPECTED_IP` would trip `check_interface_ip` forever and trigger reboot loops (capped at 2/hr by anti-loop). Default to `UNSET` and skip the check.
- **MED**: `deploy.sh` first-deploy ordering — `setup_firewall` restarted nftables while `/etc/nftables.conf` referenced `@geoip_blocklist`, which was only defined later when `geoip-block.sh` runs. Pre-seed an empty placeholder set so the include resolves and nftables loads on a clean VM.
- **MED**: `deploy.sh` was missing the install-monitoring step — `gateway-monitor.sh`, `gateway-backup.sh`, the monitor systemd timer, and the cron file. Added `setup_security_monitoring()` so a fresh deploy matches what operators had been installing by hand.
- **LOW**: `gateway-monitor.sh:86` fragile `[ "$count" -gt 0 ] 2>/dev/null` (which does NOT suppress `set -e` from `[`'s rc=2 on empty `$count`). Use `[[ "${count:-0}" -gt 0 ]]`.
- **LOW**: `network-watchdog.service` — `StartLimitIntervalSec` + `StartLimitBurst` directives moved from `[Service]` to `[Unit]` per `systemd.unit(5)`. (See the **CRIT** entry above for the burst-value follow-up that this move forced.)

### Changed (polish / dedup, from v1.3.0)
- `detect-loxone.sh` — `scan_subnet_cidr` and `scan_range` were ~95% duplicated; factored into shared `scan_int_range` + `print_match` (−40 LOC, same behaviour).
- `detect-loxone.sh:probe_loxone` — `/jdev/cfg/api` was GET'd twice on OUI miss; one call now.
- `detect-loxone.sh` — throttle `wait` fired at iter 0 with only 1 background spawned (first 50-batch never actually parallel); counter-based now.
- `progressive-ban.py` — `save_state` moved out of the escalation loop.
- `test-gateway.sh` — dropped dead `bc`-as-monitor-dep check (LOW-011 removed the `bc` dependency in v1.2.1); updated paths/timer to `/opt/loxprox/` and `loxprox-monitor.timer`.

### Renamed (install footprint, from v1.3.0)
- `/opt/loxone-security/*` → `/opt/loxprox/*`
- `/var/lib/loxone-monitor/*` → `/var/lib/loxprox/*`
- `loxone-security-monitor.{service,timer}` → `loxprox-monitor.{service,timer}`
- `/etc/cron.d/loxone-security` → `/etc/cron.d/loxprox`

For operators on an earlier install, see PR #5 for a step-by-step migration.

### Docs (carried + extended)
- `CONFIGURATION-GUIDE.md`, `RUNDOWN.md`, `deploy.sh`, `network-watchdog.sh` — replaced specific network examples with RFC-style documentation ranges (`192.168.1.x`, `203.0.113.x`, `198.51.100.x`). No behaviour change.
- `README.md`, `ABOUT.md`, `RUNDOWN.md` — replaced stale "29 automated checks" with "50+ automated checks" (`test-gateway.sh` has grown to ~51 assertions). Fixed stale backup path `/root/gateway-backups/` → `/root/loxprox-backups/`. Added `progressive-ban.py` to the README file tree. Refreshed deploy.sh line count (~1240 lines) and the cumulative test-assertion stat (88 total).
- `GITHUB-METADATA.md` — dropped the stale v1.0.0 release-notes draft and the `curl ... | sudo bash` install line (would have reintroduced the supply-chain vector that v1.1.0's CRIT-001 fix removed from `deploy.sh`). Releases are sourced from `CHANGELOG.md` at tag time now.

### Tests
- pytest: 21 (was 20). Scanner shell: 11. Deploy integration: 54. All green. `systemd-analyze verify` clean on all units.

## [1.3.0] — 2026-05-18 — **WITHDRAWN**

This release was withdrawn ~3 hours after publication. The systemd-unit fix it contained activated a previously-silent `StartLimitBurst=3` that, combined with the 60-second watchdog timer and `FailureAction=reboot`, caused an unbounded reboot loop on the 4th start. See `[1.3.1]` for the corrected release; all v1.3.0 content is included there.

## [1.2.1] — 2026-05-10

### Fixed (Handover Bug Sweep — 10/10 findings resolved)
- **HIGH-005**: `gateway-backup.sh` — `tar` archived a `mktemp`-generated path that never matched `$BACKUP_NAME`, producing empty backups. Replaced `mktemp -d` with deterministic `WORK_DIR="/tmp/${BACKUP_NAME}"`.
- **MED-007**: `progressive-ban.py` — Re-extended already-escalated bans on every cron run because `target in current_duration` checked remaining time (not original duration) and suffered false-positive substring matches. Replaced with JSON state file.
- **MED-008**: `geoip-block.sh` — Blocklists downloaded over plain HTTP (MITM risk). Upgraded to HTTPS. Added `nft -f /etc/nftables.conf` reload.
- **MED-009**: `discord-alert.sh` — JSON payload built via unsafe heredoc string interpolation. Replaced with `jq -n --arg` construction.
- **LOW-010**: `gateway-monitor.sh` — Missing `LC_ALL=C` before `free` caused empty `mem_pct` on German locales.
- **LOW-011**: `gateway-monitor.sh` — `bc` dependency silently disabled load alerts. Replaced with `awk`.
- **MED-012**: `progressive-ban.py` — State keyed by decision ID caused infinite re-extension loop. CrowdSec creates a new ID on every delete+add, so the old ID was pruned and the new ID re-processed. Fixed by keying state by **IP address**.
- **MED-013**: `geoip-block.sh` + `deploy.sh` — GeoIP blocking was a complete no-op. The set was never loaded into a table context, `/etc/nftables.conf` had no include, and no rule referenced the set. Fixed: `deploy.sh` now generates the include + `ip saddr @geoip_blocklist drop` rule, and runs `geoip-block.sh` at deploy time.
- **LOW-012**: `deploy.sh` — Email alert checked total nginx error log line count, not delta. After a few days of uptime the log always exceeded 100 lines, emailing every 15 minutes indefinitely. Fixed with stored baseline (`last-error-count`).
- **MED-014**: `deploy.sh` — Rollback glob `loxprox-backup-*` matched pre-rollback snapshot dirs (`loxprox-backup-pre-rollback-*`). On a second rollback the snapshot — containing the post-deploy state — was restored instead of the real backup. Fixed: glob restricted to `loxprox-backup-[0-9]*`.

### Changed
- `tests/test_progressive_ban.py` expanded from 17 to 20 cases: added 4 state-file tests (creation, re-run skip, new-ID-after-extend, stale pruning).

## [1.2.0] — 2026-05-07

### Added
- **Network Stack Self-Healing Watchdog** (`security-monitoring/network-watchdog.sh`):
  - Detects network-layer failures (dhclient death-spiral, kernel routing corruption, interface desync) that process-level health checks miss.
  - State-aware: reads `/etc/network/interfaces` to know whether DHCP or static is expected; never kills dhclient on DHCP-configured systems.
  - Heal path: restart nginx → restart `networking.service` → re-evaluate.
  - Reboot path: if healing fails, sends Discord alert with diagnostics, waits 30s, reboots. Post-reboot cycle sends recovery report.
  - Two-layer anti-reboot-loop protection: script-level (max 2/hour) + systemd-level (`FailureAction=reboot` as last-resort safety net; `StartLimitBurst=0` because a finite burst limit conflicts with a 60-second timer).
  - Runs as systemd **system** service (root by default) — no sudo, no passwordless access, same privilege model as nginx/networking services.
  - Fully documented in `RUNDOWN.md` with transparency statement, disable instructions, and forensics commands.
- `deploy.sh` now installs and enables the network watchdog automatically.

## [1.1.0] — 2026-05-06

### Security (Ezio Audit Fix Sweep — 23/23 findings resolved)
- **CRIT-001**: Eliminated `curl | bash` supply-chain vector. CrowdSec install now uses GPG-key-pinned apt repository (`gpgkey` downloaded to temp file, verified, then dearmored to `/etc/apt/keyrings/`).
- **HIGH-002**: Added `Content-Security-Policy` and `Permissions-Policy` headers; removed deprecated `X-XSS-Protection`.
- **HIGH-001**: Documented AppSec API key exposure risk in `SECURITY.md` with threat model and mitigation guidance.
- **MED-001**: Removed unconditional `cscli hub upgrade` — hub components are installed at hub-index version; upgrades are intentional operator actions, not automatic surprises.
- **MED-002**: Rollback now validates backup files with `nginx -t`, `nft -c`, and creates a pre-rollback snapshot.
- **MED-003 / MED-004**: `progressive-ban.py` — added `timeout=30` to all `subprocess.run()` calls; return codes checked and stderr logged.
- **LOW-001 / LOW-002**: Replaced predictable temp files with `mktemp` in `detect-loxone.sh` and `gateway-backup.sh`.
- **LOW-003**: `validate_ip()` now uses strict RFC-style regex (0–255 per octet) with `ipcalc` fallback.
- **LOW-005**: Added `/var/log/nginx/appsec-detections.log` to logrotate config.
- **LOW-006**: Discord alert circuit breaker — skips alerts for 15 min after 3 consecutive failures.
- **LOW-007**: Added `proxy_hide_header Server` and `proxy_hide_header X-Powered-By`.
- **LOW-009**: Documented Discord webhook rotation procedure in `SECURITY.md`.

### Added
- Full test infrastructure: `tests/test_progressive_ban.py` (17 pytest cases), `tests/test_deploy_integration.sh` (54 assertions), `tests/test_detect_loxone.sh` (11 assertions).
- Unified test runner: `tests/run-tests.sh`.
- CI integration test job: validates config generation inside a Debian 12 Docker container.
- CI Python test job: runs pytest on every PR.

### Fixed
- `deploy.sh` internal path variables (`SYSCTL_CONF`, `NFTABLES_CONF`, `NGINX_SITE`, etc.) now use `${VAR:-default}` syntax so CI integration tests can override them when sourcing the script.
- **DHCP → Static IP transition now fully safe**: `set-static-ip.sh` actively removes `isc-dhcp-client` and kills stale `dhclient` processes before applying static config. Prevents the 24-hour lease-renewal death-spiral that caused a full network outage.

### Changed
- `deploy.sh` and `detect-loxone.sh` now guard `main()` with `[[ "${BASH_SOURCE[0]}" == "${0}" ]]` to enable sourcing for unit tests.

## [1.0.0] — 2026-05-06

### Added
- Complete six-layer security stack: nftables → nginx → CrowdSec → Firewall Bouncer → AppSec WAF → AppArmor/auditd
- `deploy.sh` — idempotent Debian 12 hardening script (870 lines)
- `test-gateway.sh` — 29-check automated validation suite
- `set-static-ip.sh` — VM network pre-configuration
- `security-monitoring/` — Discord alerts, health monitor, config backup, GeoIP blocking
- CrowdSec AppSec WAF integration with nginx `auth_request` (200+ CVE virtual patches)
- Discord webhook alerting for security events
- Configurable via `.env` pattern
- Raspberry Pi compatibility research and documentation
- Full threat model and incident response playbook in `SECURITY.md`

### Fixed
- CrowdSec AppSec HTTP 401 "missing API key" — discovered required `X-Crowdsec-Appsec-*` headers and bouncer API key authentication flow
- Monitor script locale bug (`LC_ALL=C free` for non-English systems)
- deploy.sh `set -e` compatibility (fixed `check_root` and `backup_file` functions)
- CrowdSec whitelist CIDR parser (was using `ip:` for ranges, caused FATAL error)
- nginx rate limit 503s on Loxone UI assets (burst increased 20→100)

### Security
- AppSec WAF switched from `monitor` to `enforce` mode
- nftables input policy: DROP
- SSH restricted to LAN + site-to-site subnets
- Kernel hardening: syncookies, rp_filter, dmesg_restrict, ASLR
- AppArmor nginx profile enforced
- auditd monitoring for config changes and privilege escalation
- unattended-upgrades with auto-reboot for kernel patches

## [0.9.0] — 2026-05-05

### Added
- Initial gateway deployment with nginx reverse proxy
- CrowdSec IDS + firewall bouncer (nftables)
- Basic rate limiting and connection caps
- Security headers via nginx

### Fixed
- IP migration from DHCP to a static LAN IP
- Router cutover: external port 1080 forwarded to gateway
- SSH multiplexing with ControlMaster (`%C` hash format)
