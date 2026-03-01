# DNS Setup & Troubleshooting

## How it works

The blocker runs a local DNS server that intercepts domain lookups.
When you visit a blocked domain, the DNS server returns your machine's local IP instead of
the real address, and your browser lands on the "Access Blocked" page served by the dashboard.

For this to work, **your OS and browser must be configured to use the local DNS server.**

---

## Required setup steps

### 1. Run the server (requires sudo)

```bash
source .venv/bin/activate
sudo .venv/bin/python sniffblock.py serve
```

This starts:
- DNS server on port 53 (`0.0.0.0:53`)
- Web dashboard on port 8080 (`http://localhost:8080`)

### 2. Point macOS DNS to 127.0.0.1

**Option A — System Settings (GUI)**

1. System Settings → Network → Wi-Fi → Details → DNS tab
2. Click **+** and add `127.0.0.1`
3. Move it to the **top** of the list
4. Click OK → Apply

**Option B — Terminal**

```bash
sudo networksetup -setdnsservers Wi-Fi 127.0.0.1
```

To restore the original DNS later:

```bash
python sniffblock.py dns reset
# or manually:
sudo networksetup -setdnsservers Wi-Fi Empty
```

### 3. Disable DNS-over-HTTPS (DoH) in your browser

Modern browsers bypass local DNS using encrypted DoH. You must disable it per browser.

#### Chrome / Brave / Edge

1. Open `chrome://settings/security` (or the equivalent for your browser)
2. Scroll to **"Use secure DNS"**
3. Toggle it **Off**

To re-enable later:
1. Open `chrome://settings/security`
2. Toggle **"Use secure DNS"** back **On**
3. Select your preferred provider (e.g. "With your current service provider" or "Cloudflare")

#### Firefox

1. Open Settings → Privacy & Security
2. Scroll to **"DNS over HTTPS"**
3. Set to **Off**

#### Safari

Safari does not use DoH by default — no change needed.

### 4. Flush the DNS cache

After changing DNS settings, flush the system cache so old lookups don't linger:

```bash
sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
```

---

## Verify it's working

```bash
# Should return YOUR LAN IP (e.g. 192.168.1.x), not the real server IP
dig @127.0.0.1 xvideos.com

# Should show a blocked page instead of the real site
curl -s http://xvideos.com | head -5
```

Then visit `http://localhost/logs` — a new entry should appear for every blocked query.

---

## Troubleshooting

### Blocked site still loads normally

**Check 1 — Is the DNS server running?**
```bash
sudo lsof -i :53
```
You should see a Python process listening. If not, restart with `sudo python sniffblock.py serve`.

**Check 2 — Is the server blocking?**
```bash
dig @127.0.0.1 xvideos.com
```
The `ANSWER SECTION` must show your LAN IP. If it shows the real IP or NXDOMAIN, the blocklist
may not have loaded — check `http://localhost/blocklist`.

**Check 3 — Is macOS using 127.0.0.1?**
```bash
scutil --dns | head -20
```
The first `nameserver[0]` should be `127.0.0.1`. If not, repeat step 2 of the setup.

**Check 4 — Is the browser using DoH?**
Disable DoH in the browser (see step 3 above), then flush the DNS cache (step 4).

### Port 53 already in use

```bash
sudo lsof -i :53
```

If `mDNSResponder` or another process owns port 53, run the server on a non-privileged port
instead and tell macOS to use it explicitly (note: networksetup does not support custom ports,
so this requires a `pfctl` redirect):

```bash
# Start DNS on port 5353 instead
DNS_PORT=5353 sudo .venv/bin/python sniffblock.py serve

# Redirect port 53 → 5353 via pf (requires sudo)
echo "rdr pass on lo0 proto udp from any to 127.0.0.1 port 53 -> 127.0.0.1 port 5353" \
  | sudo pfctl -ef -
```

### Blocked page shows a browser error instead of the custom page

The blocked page is served by Flask on port 8080. If the browser hits port 80 (standard HTTP),
it will get a connection refused error because sniffblock listens on 8080 by default.

Either add a `pfctl` redirect from 80 → 8080 as above, or set `WEB_PORT=80` and run with `sudo`
to bind to port 80 directly.

### Restoring everything to normal

```bash
# Reset macOS DNS
python sniffblock.py dns reset

# Re-enable DoH in Chrome
# chrome://settings/security → "Use secure DNS" → On

# Flush cache
sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
```

---

## Customising the blocked page

Edit `src/web/templates/blocked.html`.
The template variable `{{ blocked_domain }}` contains the domain the user tried to visit.
