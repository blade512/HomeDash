# HomeDash

A self-hosted network dashboard that scans your local network for open ports and services. Built with Node.js and a single-page vanilla JS frontend.


<img width="2870" height="1610" alt="image" src="https://github.com/user-attachments/assets/3b10773a-cd46-4ac8-9b15-e6e4ce3e1b1c" />

(Resolved multiple vulnerabilities. Added authentication flow. Added ignore ports option to scan config.)
## Features

- Scan watched hosts for open ports and services
- Auto-refresh on a configurable interval
- Subnet discovery (CIDR scan with live SSE progress)
- OS detection via TTL, SSH banner, and HTTP banner
- MAC address vendor lookup
- Custom port ranges (presets or manual entry)
- Exclude specific ports or port ranges from scans
- Pin, hide, and rename hosts and service tiles
- Reset dashboard to defaults
- Persists preferences to `localStorage`
- Password-protected with a first-run setup flow

## Quick start

### Node.js (local)

```bash
git clone https://github.com/blade512/HomeDash
cd /HomeDash
npm install
npm start
```

Open [http://127.0.0.1:3131](http://127.0.0.1:3131). On first visit you will be prompted to create a username and password.

### Docker (Linux — recommended for full LAN scanning)

```bash
docker compose up -d
```

Open [http://localhost:3131](http://localhost:3131).

> **Note:** `network_mode: host` is used so the container can reach your LAN and perform ARP/ping lookups. This mode only works on Linux. On macOS/Windows Docker, localhost scanning still works but LAN host discovery (ARP, ping TTL) will be limited.

### Docker without Compose

```bash
docker build -t homedash .
docker run -d --name homedash --network host --restart unless-stopped \
  -e DASH_PASSWORD=yourpassword homedash
```

## Configuration

| Env var | Default | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Interface to bind to |
| `PORT` | `3131` | Port to listen on |
| `DASH_USER` | `admin` | Username (env var override — skips setup flow) |
| `DASH_PASSWORD` | *(none)* | Password (env var override — skips setup flow) |
| `SESSION_SECRET` | *(random)* | Secret for signing session cookies. Set this to keep sessions valid across server restarts. |

## Authentication

On first run, HomeDash redirects to `/setup` where you create a username and password. Credentials are hashed with `scrypt` and stored in `auth.json` (gitignored).

**For Docker/CI deployments**, skip the setup flow by setting `DASH_USER` and `DASH_PASSWORD` environment variables directly. If both are set, `auth.json` is not used.

To **reset credentials**, delete `auth.json` and restart the server. The next visit will redirect to `/setup` again.

## Scan configuration

All scan settings are in the **Scan Configuration** panel (collapsible, top of the dashboard).

### Port range

Choose a preset or enter a custom range:

| Preset | Ports scanned |
|---|---|
| Common | ~50 well-known service ports |
| Well-known | 1–1023 |
| Web services | Common HTTP/HTTPS and dev ports |
| All ports | 1–65535 (slow on remote hosts) |
| Custom | Comma-separated list or ranges, e.g. `22,80,8000-8100` |

### Excluded ports

Enter a comma-separated list of ports or ranges to skip during every scan, regardless of the active port range. Examples:

```
22
22,80,443
9000-9100
22,80,9000-9100
```

Click **Apply** to activate. The badge shows how many ports are currently excluded. Click **Clear** to remove all exclusions. Exclusions are reset when the dashboard is reset.

### Subnet scan

Enter a private CIDR block (`/24` to `/32`) to discover all hosts with open ports on that subnet. Results stream in live as each host is scanned.

## Security notes

- Only private IP ranges (`10.x`, `172.16–31.x`, `192.168.x`) and localhost are accepted — public IPs are rejected.
- Shell commands (`arp`, `ping`) use `execFile` with argument arrays — no shell interpolation.
- Session cookies are `httpOnly` and `sameSite: strict`.
- Security headers are set on every response: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a `Content-Security-Policy`.
- Do not expose this tool to the public internet.
