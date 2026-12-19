**Language:** [Deutsch](TLS-SETUP.de.md) · English

# LoxProx TLS — Optional HTTPS on :1080

LoxProx v1.5.0 adds optional HTTPS termination on the gateway itself, via
[`acme.sh`](https://github.com/acmesh-official/acme.sh) and the standard
HTTP-01 challenge. Disabled by default — the gateway keeps speaking plain
HTTP on `:1080` until you opt in.

When enabled:

- `:1080` is the same port you already forward to from the router, but it
  serves HTTPS instead of HTTP.
- Renewal is fully automatic via `acme.sh`'s cron (daily check, renews
  anything within ~30 days of expiry, reloads nginx on success).
- Toggling between HTTP and HTTPS later is a single deploy.conf edit + a
  re-run of `sudo bash deploy.sh`. Cert files survive a disable so you
  don't pay re-issuance time when flipping back.

---

## Prerequisites — once, before `ENABLE_TLS=true`

### 1. A public DNS name pointing at your router's WAN IP

Examples that work today:

- A dynamic-DNS hostname from a provider you already use (`selfhost.eu`,
  `ddnss.de`, Cloudflare, etc.).
- A static A record at your registrar pointing at the WAN.

The cert is issued for this FQDN. The ACME server validates it by
connecting to `http://<your-domain>/.well-known/acme-challenge/<token>`,
so the name must resolve publicly **before** you run the deploy.

```bash
# Sanity check — should return your router's public IP:
dig +short A loxprox.example.com
```

### 2. A router port forward `WAN:80 → gateway:80`

In addition to the existing `WAN:1080 → gateway:1080` forward. This is
**only used for ACME validation**. The gateway's `:80` listener answers
exactly one thing: `/.well-known/acme-challenge/*` (served from
`/var/www/acme/`). Everything else on `:80` gets a permanent 301 to
`https://<your-domain>:1080$request_uri` — so a casual visitor hitting
`http://your-domain/` lands on the HTTPS-on-1080 endpoint, which is what
you want. (That holds for your own host name; a request for the bare IP on
`:80` is answered with 444 and logged by the trap.)

The widened public surface is just the challenge directory; same threat
profile as any vanilla Let's Encrypt deployment.

### 3. Fill in `deploy.conf`

Add (or edit) these keys in `/etc/loxprox/deploy.conf`:

```bash
ENABLE_TLS="true"
TLS_DOMAIN="loxprox.example.com"
TLS_EMAIL="you@example.com"
TLS_ACME_SERVER="letsencrypt"        # or "letsencrypt_test" while debugging
TLS_ACME_EXTRA=""                    # optional --keylength ec-256 etc.
```

> **Use `letsencrypt_test` (staging) first** if you're unsure about DNS or
> the :80 forward. Staging has no rate limits and won't burn your weekly
> production issuance budget. When everything works, switch to
> `letsencrypt` and re-run.


> **Use the host name, never the IP.** With TLS on, `:1080` and `:80` serve
> only `TLS_DOMAIN` plus `EXTRA_SERVER_NAMES`. A request for the bare IP, with
> no SNI, or for a foreign host name goes to a trap server: self-signed
> `CN=invalid` certificate, connection closed (444), a line in
> `/var/log/nginx/loxprox-trap.log`, and a HARD ban (7 days, then 90, then
> 365). Every app, browser and monitoring probe must use
> `https://<your-domain>:1080`. `http://<your-domain>:1080` still gets the
> 301 to `https://`. Direct probes from the gateway itself need the name too:
> `curl --resolve <your-domain>:1080:127.0.0.1 https://<your-domain>:1080/jdev/cfg/api`.
>
> **Roll out in observe mode first.** Set `TRAP_BAN_MODE="observe"` in
> `deploy.conf` for the first deploy: the trap still answers 444 and logs,
> but bans are withheld. After a few days check
> `sudo cscli alerts list -s loxprox/scanner-trap --limit 0` and
> `/var/log/nginx/loxprox-trap-hosts.log` (Host, SNI and user agent per hit)
> for your own devices, fix them, then set `TRAP_BAN_MODE="ban"` and redeploy. See
> [`CONFIGURATION-GUIDE.md`](../CONFIGURATION-GUIDE.md) → "`TRAP_BAN_MODE`".
---

## Run the deploy

```bash
sudo bash deploy.sh
```

What happens:

1. **Pre-flight + nftables + nginx + CrowdSec + AppArmor** — unchanged from v1.3.x.
2. **TLS step:**
    - `acme.sh` is installed at `/root/.acme.sh/` from a SHA256-pinned
      tarball (version + hash in `deploy.sh`; no `curl | bash`).
    - `/etc/nginx/conf.d/loxprox-acme.conf` is written — the `:80`
      challenge listener.
    - nginx is reloaded; the listener is live.
    - `acme.sh --issue` runs HTTP-01. The ACME server fetches the
      challenge token from your gateway. On success, a cert is issued and
      stored in `~/.acme.sh/<domain>/`.
    - `acme.sh --install-cert` copies the cert + key to
      `/etc/loxprox/tls/{fullchain.pem,privkey.pem}` (mode 0640 root) and
      records `systemctl reload nginx` as the reload command for future
      automatic renewals.
    - `acme.sh`'s daily renewal cron (created at `--install` time) is
      verified and restored if missing.
    - The nginx site (`/etc/nginx/sites-available/loxone`) gets a marker
      block + a `listen 1080;` → `listen 1080 ssl;` swap. This is the
      one deviation from v1.5.0's "site is fully preserved" rule. Your
      hand-edits outside the marker block (WebSocket location, etc.) are
      untouched.
    - nginx -t, reload. HTTPS is live.

After the deploy succeeds, test from outside the LAN:

```bash
curl -vI https://loxprox.example.com:1080/
```

You should see a `200 OK` (or whatever the Loxone Miniserver returns) and
a valid TLS cert chain.

---

## Post-quantum key exchange (Debian 13)

On a host whose nginx is linked against **OpenSSL 3.5 or newer** — Debian 13
(Trixie) — the deploy makes `:1080` prefer the hybrid post-quantum key
exchange **X25519MLKEM768** (classical X25519 combined with ML-KEM-768,
FIPS 203). That protects the key exchange against "record now, decrypt
later with a quantum computer". Clients that do not offer it (older apps, browsers,
`curl` on older systems) keep using X25519 or the NIST curves, unchanged.

How the deploy decides: before it writes the site, it runs `nginx -t` on a
throwaway config that contains only the group line. If nginx accepts it,
both `:1080` server blocks get

```nginx
ssl_ecdh_curve      "X25519MLKEM768 / X25519:prime256v1:secp384r1";
```

If nginx rejects it — Debian 12's OpenSSL 3.0 does not know the group — the
line is left out and OpenSSL's defaults apply, exactly as before. It is never
written where it would make `nginx -t` fail (which would drop `:1080` back to
plain HTTP). The probe result is part of the site's render fingerprint, so
the next deploy after an upgrade from Debian 12 to 13 adds the line by itself.

Both `:1080` servers carry it on purpose: OpenSSL picks the key-exchange
group from the *default* server's settings (the scanner trap), before SNI
selects the real server. A group line only in the real server would have no
effect. Details: [ADR 0007](adr/0007-debian-13-and-post-quantum-tls.md).

**Verify on the gateway** (Debian 13):

```bash
openssl version                       # OpenSSL 3.5.x or newer
grep -c 'ssl_ecdh_curve .*X25519MLKEM768' /etc/nginx/sites-available/loxone   # 2
openssl s_client -connect 127.0.0.1:1080 -servername loxprox.example.com \
    -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Temp Key'
# → Negotiated TLS1.3 group: X25519MLKEM768
```

`sudo bash test-gateway.sh` runs the same check (and skips it with a note on
OpenSSL 3.0).

**What clients actually use:** the real server writes one line per
connection to `/var/log/nginx/loxprox-tls.log` — time, client IP, SNI, TLS
version, key-exchange group, cipher:

```text
2026-12-19T10:15:02+01:00 203.0.113.7 sni="loxprox.example.com" TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384
```

Debian 13's nginx (1.26) may print the hybrid group as its code point
**`0x11ec`** instead of its name — that is the same X25519MLKEM768. The log
is kept for 14 days and is not read by CrowdSec; the access log CrowdSec
parses keeps its format.

---

## Renewals — fully automatic

`acme.sh` ships with a daily cron entry that runs `acme.sh --cron`. That
inspects every installed cert and renews anything within ~30 days of
expiry, then runs the `--reloadcmd` (`systemctl reload nginx`) on
success. You don't need to do anything.

**Verify the cron is in place** (the deploy logs it explicitly):

```bash
crontab -l | grep acme.sh
# 0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null
```

**Force a renewal manually** if you want to test the path or rotate keys:

```bash
sudo bash deploy.sh --renew-tls
```

---

## Certificate expiry alerting

`gateway-monitor.sh` (60s cycle) backstops the cron above: whenever the
nginx site is actually in TLS mode, it reads the live certificate's expiry
every cycle and sends a Discord alert — **WARNING** under 21 days,
**CRITICAL** under 7 days or once expired — capped at one alert per day
per level so a stuck renewal doesn't spam you. Nothing is emitted while
`ENABLE_TLS=false`. This exists because `acme.sh`'s own renewal failures
are silent in practice: its cron mails a root mailbox that doesn't exist
on the gateway (no MTA installed). If you get one of these alerts, the
automatic renewal above didn't happen — check, in order, the `WAN:80 →
gateway:80` forward, that DNS still resolves to your WAN IP, and the cron
entry above, then force it with `sudo bash deploy.sh --renew-tls`.

---

## Toggling later

### Switch off (back to plain HTTP)

```bash
sudo $EDITOR /etc/loxprox/deploy.conf      # ENABLE_TLS="false"
sudo bash deploy.sh
```

What happens:

- The marker block in the nginx site is stripped.
- `listen 1080 ssl;` is reverted to `listen 1080;`.
- `/etc/nginx/conf.d/loxprox-acme.conf` is removed.
- The `acme.sh` cert is removed for the domain (the cron stops touching
  it), but the cert files at `/etc/loxprox/tls/` are **kept**.
- nginx is reloaded.

A subsequent re-enable is fast because the cert is still valid and acme.sh
re-uses it.

### Switch back on

Set `ENABLE_TLS="true"`, re-run `sudo bash deploy.sh`. Same path as the
first time, but `acme.sh --issue` will skip re-issuing if the existing
cert is still well within its validity window.

### Switch domain or ACME provider

Edit `TLS_DOMAIN` or `TLS_ACME_SERVER` in `deploy.conf`, re-run
`sudo bash deploy.sh`. `acme.sh` will issue a new cert and `--install-cert`
will overwrite the files at `/etc/loxprox/tls/`. The site's cert paths
don't change (they always point at the same files), so no site mutation
is needed.

### Full nuke — cert files, acme.sh, everything

```bash
sudo bash deploy.sh --remove-tls
```

This reverts the site, removes the ACME conf.d listener, uninstalls
`acme.sh` (and its cron), and deletes `/etc/loxprox/tls/`. After this you
can also drop the `WAN:80 → gateway:80` router forward — it's no longer
needed.

---

## Troubleshooting

### `acme.sh --issue failed`

Most common causes, in order:

1. **`:80` not reachable.** From outside the LAN:
   ```bash
   curl -vI http://loxprox.example.com/.well-known/acme-challenge/test
   ```
   Should hit your gateway and return `404` (the challenge file doesn't
   exist yet) — *not* time out. If it times out, the `WAN:80` forward
   isn't in place.

2. **DNS doesn't resolve.** Verify with `dig +short A` from a system
   outside your LAN (your phone on cellular works).

3. **Let's Encrypt rate limit.** If you've been retrying a lot, swap to
   `TLS_ACME_SERVER="letsencrypt_test"` for diagnosis, then back when
   everything works. The rate limit is per-domain per-week, not per-IP.

4. **CrowdSec / AppSec blocking the ACME server.** Check
   `cscli alerts list` — the ACME server's IPs occasionally show up if
   they probe other paths. Whitelist if needed.

Detailed acme.sh logs: `tail -100 /var/log/loxprox-deploy.log`.

### `nginx -t failed after TLS site mutation`

Should self-revert (the enable path has a rollback). If you see this and
the gateway is broken, manual recovery:

```bash
sudo /opt/loxprox/gateway-backup.sh        # snapshot just in case
# Inspect the marker block:
sudo sed -n '/LOXPROX-TLS-BEGIN/,/LOXPROX-TLS-END/p' /etc/nginx/sites-available/loxone
# If it's mangled, delete the block + revert the listen line by hand, then:
sudo nginx -t && sudo systemctl reload nginx
```

### Cert file permissions / nginx can't read key

The deploy sets `/etc/loxprox/tls/*` to `0640 root:root`. nginx workers
run as `www-data` and don't need to read the key — only the master process
(root) does, before forking. If you customised nginx to drop privileges
earlier, adjust the perms accordingly.

---

## What this does NOT add

- No HSTS preload submission. The `Strict-Transport-Security: max-age=31536000`
  header is set, but you have to submit the domain to
  [hstspreload.org](https://hstspreload.org) yourself if you want it baked
  into browsers.
- No OCSP stapling configuration. Modern Let's Encrypt + nginx defaults
  handle this acceptably; tighten in the site config if you need stricter
  guarantees.
- No CT log monitoring. v1.x's threat model didn't include this; once you
  have a public hostname and a cert, consider running `certspotter` or
  polling crt.sh for unexpected issuance. (Recorded in the skills audit
  Known Limits as deferred.)
- No DNS-01 challenge support. HTTP-01 only in v1.5.0. DNS-01 is a
  future extension if your setup can't open `:80`.

---

## Reference

- Source: `setup_tls()` in `deploy.sh`
- acme.sh upstream: https://github.com/acmesh-official/acme.sh
- HTTP-01 challenge spec: RFC 8555 §8.3
- Tested against `letsencrypt` (production) and `letsencrypt_test`
  (staging). `zerossl` and `buypass` should work via the same code path
  but aren't part of the regression matrix.
