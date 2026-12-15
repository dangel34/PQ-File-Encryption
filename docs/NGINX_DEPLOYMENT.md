# Deploying pqfile on Ubuntu + nginx under a subdomain

This guide covers a full production deployment of the pqfile web GUI on an Ubuntu server
running nginx, with privacy-preserving logging and security headers tuned for
WebAssembly. All cryptographic operations run entirely in the visitor's browser; no
file data or key material is ever transmitted to the server.

**The nginx config itself is not reproduced here.** The version-controlled files in
[`nginx/`](../nginx/) are the only copy: the site config `nginx/sites-available/pqfile`
plus the header snippets in `nginx/snippets/`. They are exactly what the live
`pqfile.nappi.work` server runs (the `deploy` job in `.github/workflows/publish.yml`
installs them on every release, see [`nginx/README.md`](../nginx/README.md)). Copy those
files rather than retyping directives from a guide, so your security headers and cache
policy stay identical to production.

Two TLS topologies are covered:

- **A. Cloudflare Tunnel (what production uses, and what `nginx/` is written for).**
  nginx listens on `127.0.0.1:80` only, `cloudflared` carries traffic in from the
  Cloudflare edge, and TLS terminates at Cloudflare. No inbound ports other than SSH
  need to be open, and sections 3 and 4 (certbot, DH parameters) do not apply.
- **B. TLS on the origin with Let's Encrypt.** nginx is exposed directly on ports 80
  and 443. Section 5.3 lists the only changes to make to the repo's site config.

---

## Prerequisites

- Ubuntu 22.04 LTS or 24.04 LTS
- A domain name you control (e.g. `pqfile.example.com`)
- A DNS `A` record (and optionally `AAAA`) pointing the subdomain to your server's IP
- Root or sudo access on the server
- Rust and trunk installed locally for building

---

## 1. Harden the server before anything else

### Firewall (ufw)

Allow only SSH, HTTP (for the ACME challenge), and HTTPS. Drop everything else. With
topology A (Cloudflare Tunnel), skip the two `80/tcp` and `443/tcp` rules: `cloudflared`
makes an outbound connection, so nginx never needs to be reachable from outside.

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp      # SSH - change this if you use a non-standard port
sudo ufw allow 80/tcp      # Let's Encrypt ACME HTTP-01 challenge
sudo ufw allow 443/tcp     # HTTPS
sudo ufw enable
sudo ufw status
```

### SSH hardening

Edit `/etc/ssh/sshd_config` and set or verify:

```
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
X11Forwarding no
AllowTcpForwarding no
MaxAuthTries 3
```

Reload SSH after editing:

```bash
sudo systemctl reload ssh
```

Make sure your public key is in `~/.ssh/authorized_keys` before disabling password auth
or you will lock yourself out.

### Brute-force protection (fail2ban)

```bash
sudo apt install fail2ban -y
```

Create `/etc/fail2ban/jail.local`:

```ini
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
port    = ssh
```

```bash
sudo systemctl enable --now fail2ban
```

### Automatic security updates

```bash
sudo apt install unattended-upgrades -y
sudo dpkg-reconfigure --priority=low unattended-upgrades
```

Accept the prompt to enable automatic security updates. Configuration is at
`/etc/apt/apt.conf.d/50unattended-upgrades`.

---

## 2. Install nginx and the brotli module

```bash
sudo apt update
sudo apt install nginx libnginx-mod-http-brotli-filter libnginx-mod-http-brotli-static -y
sudo systemctl enable nginx
```

The brotli module ships as a dynamic module in Ubuntu 22.04+. It loads automatically once installed; no `load_module` directive is needed.

### AppArmor adjustment (required if using a custom nginx profile)

If nginx runs under a custom AppArmor profile (e.g. `/etc/apparmor.d/usr.sbin.nginx`), it
will be denied access to the brotli module files even as root. Two paths need to be
added: the `.so` binary and the symlink target in `/usr/share/nginx/`:

```bash
sudo sed -i '/# Nginx binaries/a\  \/usr\/lib\/nginx\/modules\/*.so mr,' /etc/apparmor.d/usr.sbin.nginx
sudo sed -i '/# Config files/a\  \/usr\/share\/nginx\/modules-available\/*.conf r,' /etc/apparmor.d/usr.sbin.nginx
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.nginx
```

The `modules-enabled/` symlinks point to targets under `/usr/share/nginx/modules-available/`;
AppArmor checks the symlink target path, so both directories must be explicitly allowed.

---

## 3. Obtain a TLS certificate with Certbot (topology B only)

```bash
sudo apt install certbot python3-certbot-nginx -y
```

Run Certbot in standalone mode first (before configuring nginx, so there is no conflict):

```bash
sudo systemctl stop nginx
sudo certbot certonly --standalone -d pqfile.example.com
sudo systemctl start nginx
```

Certificates are written to `/etc/letsencrypt/live/pqfile.example.com/`.

Verify the auto-renewal timer is active:

```bash
sudo systemctl status certbot.timer
```

If it is not running:

```bash
sudo systemctl enable --now certbot.timer
```

---

## 4. Generate strong DH parameters (topology B only)

This is used by TLS 1.2 DHE cipher suites. Only needs to be done once per server.

```bash
sudo openssl dhparam -out /etc/nginx/dhparam.pem 4096
```

This takes several minutes. TLS 1.3 does not use these parameters, but having them
ensures forward secrecy for any TLS 1.2 clients.

---

## 5. Configure nginx

### 5.1 Global settings the site config expects

`nginx/sites-available/pqfile` references two names that must be defined once in the
`http {}` block of `/etc/nginx/nginx.conf` (or a file in `/etc/nginx/conf.d/`): the
`general` rate-limit zone (`limit_req zone=general burst=50 nodelay;`) and the
`cloudflare` log format (`access_log /var/log/nginx/access.log cloudflare;`). These are
server-wide settings and are not version-controlled; `nginx -t` fails until both exist.
Example definitions (pick your own rate; the names must match):

```nginx
# Hide nginx version from headers and error pages
server_tokens off;

# Rate-limiting zone referenced by the site config as zone=general
limit_req_zone $binary_remote_addr zone=general:10m rate=20r/s;

# Privacy: anonymize the last octet of IPv4 and the last 80 bits of IPv6 before logging.
# Referenced by the site config as the "cloudflare" format.
map $remote_addr $remote_addr_anon {
    ~(?P<ip>\d+\.\d+\.\d+)\.    $ip.0;
    ~(?P<ip>[^:]+:[^:]+):        $ip::;
    default                      0.0.0.0;
}

log_format cloudflare '$remote_addr_anon - $remote_user [$time_local] '
                      '"$request" $status $body_bytes_sent '
                      '"$http_referer" "$http_user_agent"';
```

Behind Cloudflare (topology A), `$remote_addr` is the edge or tunnel address unless you
also restore the visitor address with nginx's realip module (`set_real_ip_from` for the
ranges in `nginx/snippets/cloudflare-ips.conf` plus `real_ip_header CF-Connecting-IP;`).
Without it, the rate limit and the logs see Cloudflare, not visitors.

Make sure `/etc/nginx/mime.types` maps `application/wasm` to `.wasm` (stock Ubuntu
nginx does); browsers refuse to stream-compile WebAssembly served with any other type.

### 5.2 Install the site config and snippets

From a checkout of this repository, on the server:

```bash
sudo install -m 0644 nginx/snippets/security-headers-pqfile.conf /etc/nginx/snippets/security-headers-pqfile.conf
sudo install -m 0644 nginx/snippets/wasm-headers.conf            /etc/nginx/snippets/wasm-headers.conf
sudo install -m 0644 nginx/snippets/cloudflare-ips.conf          /etc/nginx/snippets/cloudflare-ips.conf
sudo install -m 0644 nginx/sites-available/pqfile                /etc/nginx/sites-available/pqfile
sudo ln -sf /etc/nginx/sites-available/pqfile /etc/nginx/sites-enabled/pqfile
sudo nginx -t && sudo systemctl reload nginx
```

These are the same commands the release `deploy` job runs. Edit `server_name` (and
`root`, if you use a different web root) in your installed copy if you are not deploying
`pqfile.nappi.work`. What the files do, in brief (the comments in each file are the
detailed reference):

- `snippets/security-headers-pqfile.conf`: HSTS, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` and the
  Content-Security-Policy, kept in sync with the `<meta>` CSP backstop in
  `pqfile-gui/index.html`.
- `snippets/wasm-headers.conf`: COOP and COEP, which make the page cross-origin
  isolated so the threaded WASM code paths can use `SharedArrayBuffer`.
- `snippets/cloudflare-ips.conf`: allows only Cloudflare's published ranges and
  `127.0.0.1` (the tunnel), denies everything else.
- `sites-available/pqfile`: re-`include`s both header snippets in **every** location
  that sets its own `Cache-Control`, because nginx drops inherited `add_header`
  directives in such a block. `index.html`, `sw.js` and `bootstrap.js` are served
  `no-cache, must-revalidate`; only the content-hashed `.wasm`/`.js` output and static
  assets get the one-year `immutable` cache. The dotfile deny comes before the
  static-file regex locations so `/.env.js` cannot slip through as a cached asset.

The deploy job and `nginx/README.md` also cover the sudoers entry a self-hosted runner
needs to keep these files in sync automatically.

### 5.3 Topology B: terminate TLS on the origin

Make these changes to your installed copy of `sites-available/pqfile` and nothing else,
so the header snippets and cache policy stay identical to production:

1. Replace `listen 127.0.0.1:80;` with the TLS listener and settings below.
2. Remove `include snippets/cloudflare-ips.conf;` (it would deny every visitor that
   does not arrive through Cloudflare).
3. Add the port-80 redirect server block below.

```nginx
# Inside the existing server { } block, in place of `listen 127.0.0.1:80;`
listen 443 ssl;
listen [::]:443 ssl;
http2 on;

ssl_certificate         /etc/letsencrypt/live/pqfile.example.com/fullchain.pem;
ssl_certificate_key     /etc/letsencrypt/live/pqfile.example.com/privkey.pem;
ssl_trusted_certificate /etc/letsencrypt/live/pqfile.example.com/chain.pem;

# TLS 1.2 and 1.3 only; modern AEAD suites
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:'
            'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:'
            'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:'
            'DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384';
ssl_prefer_server_ciphers off;  # let clients pick; TLS 1.3 ignores this anyway
ssl_dhparam /etc/nginx/dhparam.pem;

ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;        # tickets require careful key rotation

# OCSP stapling
ssl_stapling on;
ssl_stapling_verify on;
resolver 1.1.1.1 8.8.8.8 valid=300s;
resolver_timeout 5s;
```

```nginx
# Separate server block: HTTP only answers the ACME challenge and redirects.
server {
    listen 80;
    listen [::]:80;
    server_name pqfile.example.com;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}
```

Run `sudo nginx -t && sudo systemctl reload nginx` afterwards. Keep these edits out of
the repo's `nginx/` directory: the deploy job would push them to the Cloudflare-fronted
production server.

---

## 6. Build the WASM app locally

```bash
# Install trunk if you do not already have it
cargo install trunk

# Add the WASM compile target if you do not already have it
rustup target add wasm32-unknown-unknown

# Build from inside pqfile-gui/
cd pqfile-gui
trunk build --release --public-url /
```

The output is in `pqfile-gui/dist/`. The release build hashes asset filenames (e.g.
`pqfile-abc123.wasm`), which is what makes the aggressive 1-year cache headers safe:
a new build produces new filenames, bypassing any cached copies.

---

## 7. Create the web root and deploy

On the server:

```bash
sudo mkdir -p /var/www/pqfile
sudo chown www-data:www-data /var/www/pqfile
sudo chmod 755 /var/www/pqfile
```

From your local machine:

```bash
rsync -av --delete pqfile-gui/dist/ user@yourserver.com:/var/www/pqfile/
```

The `--delete` flag removes any stale files from previous deployments.

---

## 8. DNS

Add the following records at your DNS registrar or DNS provider:

| Type | Name                   | Value           | TTL  |
|------|------------------------|-----------------|------|
| A    | pqfile.example.com     | your.server.ip  | 300  |
| AAAA | pqfile.example.com     | your::ipv6      | 300  |

### CAA record (optional but recommended)

A CAA record restricts which certificate authorities are permitted to issue certificates
for your domain. This prevents a rogue CA from issuing a certificate for your subdomain
without your knowledge.

| Type | Name               | Value                               |
|------|--------------------|-------------------------------------|
| CAA  | example.com        | 0 issue "letsencrypt.org"           |
| CAA  | example.com        | 0 issuewild ";"                     |

The second record with `";"` disables wildcard certificate issuance by any CA.

---

## 9. Verify the deployment

### Certificate and TLS grade

Run your domain through [SSL Labs](https://www.ssllabs.com/ssltest/) or use the
command-line equivalent:

```bash
curl -sI https://pqfile.example.com | grep -E "HTTP|Strict|Content-Security|X-Frame|X-Content"
```

Expected headers:

```
HTTP/2 200
strict-transport-security: max-age=63072000; includeSubDomains; preload
x-frame-options: DENY
x-content-type-options: nosniff
content-security-policy: default-src 'self'; ...
```

The values come from `nginx/snippets/security-headers-pqfile.conf`; compare against that
file rather than this example if they differ. Check the cache policy too: `index.html`,
`sw.js` and `bootstrap.js` must return `cache-control: no-cache, must-revalidate`, and a
hashed `.wasm` file `public, max-age=31536000, immutable`, each still carrying the
security headers:

```bash
for p in / /index.html /sw.js /bootstrap.js; do
  echo "== $p"; curl -sI "https://pqfile.example.com$p" | grep -iE "cache-control|content-security|cross-origin"
done
```

### Security headers grade

Submit your URL to [securityheaders.com](https://securityheaders.com) for a full header
audit. The configuration above should produce an A or A+ rating.

### Check rate limiting

```bash
for i in $(seq 1 80); do curl -s -o /dev/null -w "%{http_code}\n" https://pqfile.example.com/; done
```

Requests beyond the burst allowance (`burst=50` in the site config, on top of the rate
you set for the `general` zone) should receive `503`. Behind Cloudflare this only works
per visitor if the realip settings from section 5.1 are in place.

---

## 10. Certificate renewal

Certbot installs a systemd timer that renews certificates automatically. To verify
renewal works without actually renewing:

```bash
sudo certbot renew --dry-run
```

After each renewal, certbot's post-hook reloads nginx. The default hook at
`/etc/letsencrypt/renewal-hooks/deploy/` should contain a script calling
`systemctl reload nginx`. If it does not, create one:

```bash
sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh <<'EOF'
#!/bin/bash
systemctl reload nginx
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

---

## 11. Redeploying after a code update

If the self-hosted GitHub Actions runner is configured for this repository, deployment is
**automatic**. Running `bump-version.ps1` pushes a version tag, which triggers
`.github/workflows/release.yml` to build the artifacts and open a *draft* release. When a
maintainer publishes that release, the `deploy` job in `.github/workflows/publish.yml`
runs on the self-hosted runner: it downloads `pqfile-web.tar.gz` from the release,
verifies the cosign signature on `checksums.txt` and the tarball's hash, rsyncs it to
`/var/www/pqfile/` with `--delete`, installs the `nginx/` config (reloading only if
`nginx -t` passes), and purges the Cloudflare cache (`purge_everything`) so visitors
immediately receive the new build rather than a stale cached copy.

For manual redeployment (e.g. if the runner is offline or you are deploying from a different
machine):

```bash
# Build locally
cd pqfile-gui
trunk build --release --public-url /

# Push to server (--delete removes stale hashed assets)
rsync -av --delete dist/ user@yourserver.com:/var/www/pqfile/
```

If Cloudflare is in front of the server, also purge the cache manually from the Cloudflare
dashboard (Caching → Configuration → Purge Everything) or via the API:

```bash
curl -X POST "https://api.cloudflare.com/client/v4/zones/${CF_ZONE_ID}/purge_cache" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{"purge_everything":true}'
```

No nginx reload is required unless `nginx/` changed; in that case repeat the install
commands from section 5.2.

---

## 12. Privacy notes

- **No file data leaves the browser.** All encryption, decryption, and key generation
  runs inside the WebAssembly module. The nginx server only serves static assets; it
  never sees plaintext files or private keys.
- **Access logs anonymize client IPs.** The example `cloudflare` log format in section 5.1 zeroes
  the last octet of IPv4 addresses and the last 80 bits of IPv6 addresses before writing
  to disk. This is consistent with GDPR guidance from several EU data protection
  authorities on server-side anonymization.
- **No third-party resources.** The Content Security Policy's `default-src 'self'`
  blocks any external scripts, fonts, or analytics beacons. There is no CDN, no Google
  Fonts, and no tracking pixel loaded by the page.
- **Log retention.** Consider configuring logrotate to delete nginx logs after a short
  retention window (e.g. 7 days). Edit `/etc/logrotate.d/nginx` and set `rotate 1`
  with `daily` and `maxage 7`.

---

## Summary of what is hardened and why

| Measure                          | Reason                                                              |
|----------------------------------|---------------------------------------------------------------------|
| ufw - SSH only (A) or 22/80/443 (B) | Reduces attack surface to the minimum required                   |
| SSH key-only, no root login      | Eliminates credential brute-force against the most privileged account|
| fail2ban                         | Bans IPs that repeatedly fail SSH authentication                    |
| Unattended upgrades              | Applies OS security patches without manual intervention             |
| Cloudflare-only allowlist (A)    | Origin is reachable only through the tunnel/edge                    |
| TLS 1.2/1.3 only, modern ciphers (B) | Eliminates known-vulnerable protocol versions and weak ciphers  |
| OCSP stapling (B)                | Hides client IP from the CA's OCSP server during certificate checks |
| ssl_session_tickets off (B)      | Prevents forward-secrecy breaks from leaked ticket keys             |
| DH params (4096-bit) (B)         | Ensures DHE cipher suites have strong key exchange parameters       |
| CAA DNS record                   | Prevents unauthorized CAs from issuing certificates for your domain |
| HSTS with preload                | Forces HTTPS even on the first visit; prevents SSL stripping        |
| X-Frame-Options: DENY            | Prevents clickjacking via iframe embedding                          |
| X-Content-Type-Options: nosniff  | Prevents MIME confusion attacks                                     |
| Referrer-Policy: no-referrer     | Prevents the subdomain URL from leaking to third-party servers      |
| Permissions-Policy               | Disables browser hardware APIs the app does not use                 |
| COOP + COEP headers              | Isolates the page from cross-origin data (Spectre mitigation)       |
| CSP with wasm-unsafe-eval only   | Allows WASM instantiation without granting full eval to JS          |
| Headers re-included per location | Cached and no-cache responses carry the same security headers       |
| no-cache on index.html/sw.js/bootstrap.js | A deploy is picked up immediately; only hashed files are immutable |
| Rate limiting                    | Limits abusive request rates per IP                                 |
| server_tokens off                | Hides nginx version from attackers doing reconnaissance             |
| Anonymized access logs           | Reduces personal data stored at rest on the server                  |

---

## Service status

The live deployment is monitored at **[status.nappi.work/status/pqfile](https://status.nappi.work/status/pqfile)**. Check this page to see current uptime, incident history, and response-time metrics for the hosted web GUI.
