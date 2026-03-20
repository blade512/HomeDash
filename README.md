# HomeDash

A self-hosted network dashboard that scans your local network for open ports and services. Built with Node.js and a single-page vanilla JS frontend.

<img width="2870" height="1610" alt="image" src="https://github.com/user-attachments/assets/3b10773a-cd46-4ac8-9b15-e6e4ce3e1b1c" />


## Features

- Scan watched hosts for open ports and services
- Auto-refresh on a configurable interval
- Subnet discovery (CIDR scan with live SSE progress)
- OS detection via TTL, SSH banner, and HTTP banner
- MAC address vendor lookup
- Custom port ranges (presets or manual)
- Pin, hide, and rename hosts and service tiles
- Persists preferences to `localStorage`

## Quick start

### Node.js (local)

```bash
npm install
npm start
```

Open [http://127.0.0.1:3131](http://127.0.0.1:3131).

### Docker (Linux — recommended for full LAN scanning)

```bash
docker compose up -d
```

Open [http://localhost:3131](http://localhost:3131).

> **Note:** `network_mode: host` is used so the container can reach your LAN and perform ARP/ping lookups. This mode only works on Linux. On macOS/Windows Docker, localhost scanning still works but LAN host discovery (ARP, ping TTL) will be limited.

### Docker without Compose

```bash
docker build -t homedash .
docker run -d --name homedash --network host --restart unless-stopped homedash
```

## Configuration

| Env var | Default     | Description              |
|---------|-------------|--------------------------|
| `HOST`  | `127.0.0.1` | Interface to bind to     |
| `PORT`  | `3131`      | Port to listen on        |

## Security

This tool is designed for **private/home networks only**. It only accepts private IP ranges (`10.x`, `172.16–31.x`, `192.168.x`) and localhost. Do not expose it to the public internet.
