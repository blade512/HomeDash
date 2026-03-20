const express = require('express');
const session = require('express-session');
const fs = require('fs');
const net = require('net');
const path = require('path');
const os = require('os');
const dns = require('dns');
const crypto = require('crypto');
const { execFile } = require('child_process');

// ── Auth ──────────────────────────────────────────────────────────────────────

const AUTH_FILE = path.join(__dirname, 'auth.json');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// authConfig: null = setup required
//   scrypt mode: { username, salt, hash }
//   env mode:    { username, password, mode: 'env' }
let authConfig = (() => {
  // 1. Prefer auth.json (created via the setup flow)
  try {
    const data = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'));
    if (data.username && data.salt && data.hash) return data;
  } catch {}
  // 2. Fall back to env vars (Docker / CI)
  if (process.env.DASH_PASSWORD) {
    return { username: process.env.DASH_USER || 'admin', password: process.env.DASH_PASSWORD, mode: 'env' };
  }
  // 3. First run — setup required
  return null;
})();

function verifyPassword(input) {
  if (!authConfig) return Promise.resolve(false);
  if (authConfig.mode === 'env') {
    const a = Buffer.alloc(512);
    const b = Buffer.alloc(512);
    Buffer.from(String(input || ''), 'utf8').copy(a, 0, 0, 512);
    Buffer.from(authConfig.password, 'utf8').copy(b, 0, 0, 512);
    return Promise.resolve(
      crypto.timingSafeEqual(a, b) && String(input || '').length === authConfig.password.length
    );
  }
  return new Promise(resolve => {
    const salt = Buffer.from(authConfig.salt, 'hex');
    crypto.scrypt(String(input || ''), salt, 64, (err, derived) => {
      if (err) return resolve(false);
      resolve(crypto.timingSafeEqual(derived, Buffer.from(authConfig.hash, 'hex')));
    });
  });
}

function saveAuth(username, password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(32);
    crypto.scrypt(password, salt, 64, (err, hash) => {
      if (err) return reject(err);
      const config = { username, salt: salt.toString('hex'), hash: hash.toString('hex') };
      fs.writeFileSync(AUTH_FILE, JSON.stringify(config, null, 2));
      authConfig = config;
      resolve();
    });
  });
}

function requireAuth(req, res, next) {
  if (!authConfig) return res.redirect('/setup');
  if (req.session?.authenticated) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Unauthorized' });
  return res.redirect('/login');
}

const app = express();
app.use((_, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:;");
  next();
});
app.use(express.json());
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict' },
}));

// ── Auth routes (public — no requireAuth) ─────────────────────────────────────

app.get('/setup', (req, res) => {
  if (authConfig) return res.redirect('/login');
  res.sendFile(path.join(__dirname, 'setup.html'));
});

app.post('/setup', express.urlencoded({ extended: false }), async (req, res) => {
  if (authConfig) return res.redirect('/login');
  const { username, password, confirm } = req.body;
  const u = (username || '').trim();
  if (!u || u.length < 3 || u.length > 32 || !/^[A-Za-z0-9_-]+$/.test(u))
    return res.redirect('/setup?error=username');
  if (!password || password.length < 8)
    return res.redirect('/setup?error=password');
  if (password !== confirm)
    return res.redirect('/setup?error=confirm');
  try {
    await saveAuth(u, password);
    res.redirect('/login?welcome=1');
  } catch (err) {
    console.error('[Auth] Setup failed:', err);
    res.redirect('/setup?error=save');
  }
});

app.get('/login', (req, res) => {
  if (!authConfig) return res.redirect('/setup');
  if (req.session?.authenticated) return res.redirect('/');
  res.sendFile(path.join(__dirname, 'login.html'));
});

app.post('/login', express.urlencoded({ extended: false }), async (req, res) => {
  const { username, password } = req.body;
  if (username === authConfig?.username && await verifyPassword(password)) {
    req.session.regenerate((err) => {
      if (err) return res.redirect('/login?error=1');
      req.session.authenticated = true;
      res.redirect('/');
    });
  } else {
    res.redirect('/login?error=1');
  }
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

// ── Auth gate — everything below requires a valid session ─────────────────────

app.use(requireAuth);
app.use(express.static(path.join(__dirname, 'public')));

const PORT_NAMES = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
  80: 'HTTP', 110: 'POP3', 111: 'RPCBind', 135: 'MS-RPC', 139: 'NetBIOS',
  143: 'IMAP', 161: 'SNMP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS',
  514: 'Syslog', 587: 'SMTP-Sub', 631: 'CUPS', 993: 'IMAPS', 995: 'POP3S',
  1080: 'SOCKS', 1433: 'MSSQL', 1521: 'Oracle', 1883: 'MQTT', 2181: 'Zookeeper',
  2375: 'Docker', 2376: 'Docker-TLS', 2379: 'etcd', 3000: 'Dev/Grafana', 3306: 'MySQL',
  4200: 'Angular', 4369: 'EPMD', 5000: 'Flask/Registry', 5432: 'PostgreSQL', 5601: 'Kibana',
  5672: 'RabbitMQ', 5900: 'VNC', 6379: 'Redis', 6443: 'Kubernetes', 7474: 'Neo4j',
  8080: 'HTTP-Alt', 8081: 'HTTP-Alt', 8443: 'HTTPS-Alt', 8888: 'Jupyter', 9000: 'SonarQube',
  9090: 'Prometheus', 9200: 'Elasticsearch', 9300: 'ES-Cluster', 27017: 'MongoDB',
};

const DEFAULT_PORTS = Object.keys(PORT_NAMES).map(Number);

// In-memory state
let watchedHosts = ['127.0.0.1'];
let activePorts = DEFAULT_PORTS; // current port set
let activePortLabel = 'common';
let excludedPorts = new Set(); // ports to skip during scans
const scanCache = new Map(); // `${host}` -> { result, timestamp, portLabel }
const CACHE_TTL = 5000;
let subnetScanInProgress = false;

// ── Port parsing ─────────────────────────────────────────────────────────────

function parsePorts(str) {
  const ports = new Set();
  for (const part of str.split(',')) {
    const t = part.trim();
    if (/^\d+$/.test(t)) {
      const p = parseInt(t);
      if (p >= 1 && p <= 65535) ports.add(p);
    } else if (/^\d+-\d+$/.test(t)) {
      const [a, b] = t.split('-').map(Number);
      if (a <= b && b <= 65535) {
        for (let p = Math.max(1, a); p <= Math.min(65535, b); p++) {
          ports.add(p);
        }
      }
    }
  }
  return [...ports].sort((a, b) => a - b);
}

function getPresetPorts(preset) {
  switch (preset) {
    case 'common': return DEFAULT_PORTS;
    case 'well-known': return Array.from({ length: 1023 }, (_, i) => i + 1);
    case 'web': return parsePorts('80,443,3000,4200,5000,5601,7474,8000,8080,8081,8082,8083,8443,8888,9000,9090,9200,27017');
    case 'all': return Array.from({ length: 65535 }, (_, i) => i + 1);
    default: return null;
  }
}

// ── CIDR expansion ────────────────────────────────────────────────────────────

function expandCIDR(cidr) {
  const match = cidr.trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
  if (!match) return null;

  const [, ip, prefixStr] = match;
  const prefix = parseInt(prefixStr);
  if (prefix < 24 || prefix > 32) return { error: 'Subnet prefix must be /24 to /32 (max 254 hosts)' };

  const parts = ip.split('.').map(Number);
  if (parts.some(p => isNaN(p) || p < 0 || p > 255)) return null;
  if (!isPrivateCIDR(parts, prefix)) return { error: 'Only private address ranges allowed (10.x, 172.16-31.x, 192.168.x)' };

  const ipInt = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const mask = (prefix === 32 ? 0xffffffff : ~((1 << (32 - prefix)) - 1)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;

  if (prefix === 32) return [ip]; // single host

  const hosts = [];
  for (let i = network + 1; i < broadcast; i++) {
    hosts.push([(i >>> 24) & 0xff, (i >>> 16) & 0xff, (i >>> 8) & 0xff, i & 0xff].join('.'));
  }
  return hosts;
}

function isPrivateCIDR(parts, prefix) {
  const [a, b] = parts;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127
  );
}

function isPrivateOrLocalhost(host) {
  if (host === 'localhost') return true;
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) return false;
  return isPrivateCIDR(parts, 24);
}

// ── Port probe ────────────────────────────────────────────────────────────────

function probePort(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      const latency = Date.now() - start;
      socket.destroy();
      resolve({ port, name: PORT_NAMES[port] || `Port ${port}`, open: true, latency });
    });

    const fail = () => {
      socket.destroy();
      resolve({ port, name: PORT_NAMES[port] || `Port ${port}`, open: false, latency: null });
    };

    socket.on('error', fail);
    socket.on('timeout', fail);
    socket.connect(port, host);
  });
}

function getMac(host) {
  return new Promise((resolve) => {
    // Loopback — pull MAC from local network interfaces instead
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1') {
      const ifaces = os.networkInterfaces();
      for (const iface of Object.values(ifaces).flat()) {
        if (!iface.internal && iface.mac && iface.mac !== '00:00:00:00:00:00') {
          return resolve(iface.mac.toLowerCase());
        }
      }
      return resolve(null);
    }

    // Use arp cache — works on macOS and Linux
    // host is already validated as a private IPv4 dotted-decimal string
    execFile('arp', ['-n', host], { timeout: 2000 }, (err, stdout) => {
      if (err) return resolve(null);
      const match = stdout.match(/([0-9a-f]{1,2}[:\-]){5}[0-9a-f]{1,2}/i);
      resolve(match ? match[0].toLowerCase().replace(/-/g, ':') : null);
    });
  });
}

// ── MAC vendor (OUI) lookup ───────────────────────────────────────────────────
const OUI = {
  '00:00:0c':'Cisco','00:01:42':'Cisco','00:1a:a1':'Cisco','00:1b:54':'Cisco',
  '00:50:56':'VMware','00:0c:29':'VMware','00:05:69':'VMware',
  'b8:27:eb':'Raspberry Pi','dc:a6:32':'Raspberry Pi','e4:5f:01':'Raspberry Pi',
  '00:17:f2':'Apple','00:1c:b3':'Apple','00:23:12':'Apple','00:25:bc':'Apple',
  'a4:83:e7':'Apple','a8:bb:cf':'Apple','f0:18:98':'Apple','3c:22:fb':'Apple',
  'ac:de:48':'Apple','f4:f1:5a':'Apple','8c:85:90':'Apple','00:3e:e1':'Apple',
  'b4:f0:ab':'Apple','c8:2a:14':'Apple','34:c0:59':'Apple','d8:96:95':'Apple',
  '28:cf:e9':'Apple','90:b2:1f':'Apple','78:31:c1':'Apple',
  '00:15:5d':'Microsoft','00:17:fa':'Microsoft','28:18:78':'Microsoft',
  '3c:52:82':'Microsoft','60:45:bd':'Microsoft',
  '00:16:3e':'Xen','08:00:27':'VirtualBox','52:54:00':'QEMU/KVM',
  '00:1a:4b':'Intel','00:21:6a':'Intel','8c:ec:4b':'Intel','a4:c3:f0':'Intel',
  '00:e0:4c':'Realtek','52:54:00':'Realtek',
  '00:18:8b':'Dell','00:21:70':'Dell','b0:83:fe':'Dell','18:db:f2':'Dell',
  '00:25:90':'Super Micro','ac:1f:6b':'Super Micro',
  '00:04:96':'Extreme Networks','00:1f:45':'Extreme Networks',
  'fc:ec:da':'Ubiquiti','dc:9f:db':'Ubiquiti','24:a4:3c':'Ubiquiti','80:2a:a8':'Ubiquiti',
  '00:18:0a':'TP-Link','50:c7:bf':'TP-Link','1c:61:b4':'TP-Link','08:95:2a':'TP-Link',
  'c4:e9:84':'TP-Link','f4:f2:6d':'TP-Link',
  '00:24:01':'Netgear','20:e5:2a':'Netgear','a0:40:a0':'Netgear','c4:04:15':'Netgear',
  '00:18:f8':'D-Link','1c:7e:e5':'D-Link','28:10:7b':'D-Link',
  '00:0f:66':'Asus','04:92:26':'Asus','10:c3:7b':'Asus','2c:4d:54':'Asus',
  '74:d0:2b':'Asus','ac:22:0b':'Asus',
  '00:90:fb':'Synology','00:11:32':'Synology',
  '00:26:18':'HP','3c:d9:2b':'HP','10:60:4b':'HP','98:e7:f4':'HP',
  '00:04:4b':'Nvidia','04:4b:ed':'Nvidia',
  '80:1f:02':'Samsung','f8:04:2e':'Samsung','78:bd:bc':'Samsung',
  '00:17:88':'Philips Hue','ec:b5:fa':'Philips Hue',
  '00:0a:e4':'Eero','f8:bb:bf':'Google','54:60:09':'Google','3c:5a:b4':'Google',
  'b4:77:79':'Amazon','fc:65:de':'Amazon','44:65:0d':'Amazon',
};

function macVendor(mac) {
  if (!mac) return null;
  const oui = mac.slice(0, 8).toLowerCase();
  return OUI[oui] || OUI[mac.slice(0, 5).toLowerCase()] || null;
}

// ── Host information gathering ────────────────────────────────────────────────

function reverseDNS(ip) {
  if (ip === '127.0.0.1' || ip === 'localhost') return Promise.resolve(os.hostname());
  return new Promise(resolve => dns.reverse(ip, (err, names) => resolve(err ? null : names[0])));
}

function pingTTL(host) {
  return new Promise(resolve => {
    const isWin = process.platform === 'win32';
    const [bin, args] = isWin
      ? ['ping', ['-n', '1', '-w', '1000', host]]
      : ['ping', ['-c', '1', '-W', '1', host]];
    execFile(bin, args, { timeout: 3000 }, (err, stdout) => {
      const m = (stdout || '').match(/ttl[= ](\d+)/i);
      resolve(m ? parseInt(m[1]) : null);
    });
  });
}

function grabBanner(host, port, send = null, timeoutMs = 1500) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let buf = '';
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => { if (send) socket.write(send); });
    socket.on('data', d => { buf += d.toString(); if (buf.length > 800) socket.destroy(); });
    socket.on('close', () => resolve(buf || null));
    socket.on('error', () => resolve(buf || null));
    socket.on('timeout', () => { socket.destroy(); });
    socket.connect(port, host);
  });
}

function inferOS(ttl, sshBanner, httpBanner, openPorts) {
  if (sshBanner) {
    const b = sshBanner.toLowerCase();
    if (b.includes('ubuntu'))                    return 'Linux (Ubuntu)';
    if (b.includes('debian'))                    return 'Linux (Debian)';
    if (b.includes('centos'))                    return 'Linux (CentOS)';
    if (b.includes('fedora'))                    return 'Linux (Fedora)';
    if (b.includes('arch'))                      return 'Linux (Arch)';
    if (b.includes('alpine'))                    return 'Linux (Alpine)';
    if (b.includes('raspbian') || b.includes('raspberry')) return 'Linux (Raspberry Pi)';
    if (b.includes('freebsd'))                   return 'FreeBSD';
    if (b.includes('openbsd'))                   return 'OpenBSD';
    if (b.includes('netbsd'))                    return 'NetBSD';
    if (b.includes('windows') || b.includes('microsoft')) return 'Windows';
    if (b.startsWith('ssh-'))                    return 'Linux / Unix';
  }
  if (httpBanner) {
    const m = httpBanner.match(/^Server:\s*(.+)/im);
    if (m) {
      const s = m[1].toLowerCase();
      if (s.includes('ubuntu'))   return 'Linux (Ubuntu)';
      if (s.includes('debian'))   return 'Linux (Debian)';
      if (s.includes('centos'))   return 'Linux (CentOS)';
      if (s.includes('win'))      return 'Windows';
      if (s.includes('mikrotik')) return 'RouterOS (MikroTik)';
      if (s.includes('synology')) return 'Synology DSM';
      if (s.includes('dd-wrt'))   return 'DD-WRT';
      if (s.includes('openwrt'))  return 'OpenWrt';
    }
  }
  const p = new Set(openPorts);
  if (p.has(3389) || p.has(5985) || p.has(5986)) return 'Windows';
  if (p.has(548))                                 return 'macOS';
  if (p.has(62078))                               return 'iOS';
  if (ttl !== null) {
    if (ttl >= 240) return 'Network Device';
    if (ttl >= 120) return 'Windows';
    if (ttl >= 50)  return 'Linux / macOS';
  }
  return null;
}

async function gatherHostInfo(host, openPorts) {
  if (host === '127.0.0.1' || host === 'localhost') {
    const platform = process.platform;
    const osName = platform === 'darwin' ? 'macOS' : platform === 'win32' ? 'Windows' : 'Linux';
    return { hostname: os.hostname(), os: osName, ttl: null };
  }

  const [hostname, ttl] = await Promise.all([reverseDNS(host), pingTTL(host)]);

  const bannerPromises = [];
  let sshBanner = null, httpBanner = null;

  if (openPorts.includes(22))
    bannerPromises.push(grabBanner(host, 22).then(b => { sshBanner = b; }));

  const httpPort = [80, 8080, 8000, 8081].find(p => openPorts.includes(p));
  if (httpPort)
    bannerPromises.push(grabBanner(host, httpPort, `HEAD / HTTP/1.0\r\nHost: ${host}\r\n\r\n`)
      .then(b => { httpBanner = b; }));

  await Promise.all(bannerPromises);

  return { hostname, os: inferOS(ttl, sshBanner, httpBanner, openPorts), ttl };
}

async function scanHost(host, ports = null, timeoutMs = 800) {
  const base = ports || activePorts;
  const portsToScan = excludedPorts.size > 0 ? base.filter(p => !excludedPorts.has(p)) : base;
  const cached = scanCache.get(host);
  const cacheKey = activePortLabel + '|excl:' + [...excludedPorts].sort((a,b)=>a-b).join(',');
  if (cached && Date.now() - cached.timestamp < CACHE_TTL && cached.portLabel === cacheKey) {
    return cached.result;
  }

  // Scan ports in batches to avoid exhausting OS file descriptors
  const BATCH = 500;
  const services = [];
  for (let i = 0; i < portsToScan.length; i += BATCH) {
    const batch = portsToScan.slice(i, i + BATCH);
    const batchResults = await Promise.all(batch.map(p => probePort(host, p, timeoutMs)));
    services.push(...batchResults);
  }

  // Run MAC lookup and host info gathering in parallel (after port scan)
  const openPorts = services.filter(s => s.open).map(s => s.port);
  const [mac, info] = await Promise.all([getMac(host), gatherHostInfo(host, openPorts)]);

  const result = {
    host, mac, vendor: macVendor(mac),
    hostname: info.hostname, os: info.os, ttl: info.ttl,
    scannedAt: new Date().toISOString(), services,
  };
  scanCache.set(host, { result, timestamp: Date.now(), portLabel: cacheKey });
  return result;
}

// ── Routes ────────────────────────────────────────────────────────────────────

app.get('/api/hosts', (req, res) => res.json(watchedHosts));

app.post('/api/hosts', (req, res) => {
  const { host } = req.body;
  if (!host || typeof host !== 'string') return res.status(400).json({ error: 'host required' });
  const trimmed = host.trim();
  if (!isPrivateOrLocalhost(trimmed)) return res.status(400).json({ error: 'Only private/localhost addresses are allowed' });
  if (!watchedHosts.includes(trimmed)) {
    watchedHosts.push(trimmed);
    scanCache.delete(trimmed);
  }
  res.json({ host: trimmed, hosts: watchedHosts });
});

app.delete('/api/hosts/:host', (req, res) => {
  const host = decodeURIComponent(req.params.host);
  watchedHosts = watchedHosts.filter(h => h !== host);
  scanCache.delete(host);
  res.json({ hosts: watchedHosts });
});

app.get('/api/scan-all', async (req, res) => {
  try {
    const results = await Promise.all(watchedHosts.map(h => scanHost(h)));
    res.json(results);
  } catch (err) {
    console.error('[scan-all]', err);
    res.status(500).json({ error: 'Scan failed' });
  }
});

// Port range management
app.get('/api/port-range', (req, res) => {
  res.json({ label: activePortLabel, ports: activePorts, count: activePorts.length });
});

app.post('/api/port-range', (req, res) => {
  const { preset, custom } = req.body;

  if (preset && preset !== 'custom') {
    const ports = getPresetPorts(preset);
    if (!ports) return res.status(400).json({ error: 'Unknown preset' });
    activePorts = ports;
    activePortLabel = preset;
    scanCache.clear();
    return res.json({ label: activePortLabel, ports: activePorts, count: activePorts.length });
  }

  if (custom !== undefined) {
    const ports = parsePorts(String(custom));
    if (ports.length === 0) return res.status(400).json({ error: 'No valid ports in range' });
    activePorts = ports;
    activePortLabel = 'custom:' + custom;
    scanCache.clear();
    return res.json({ label: 'custom', ports: activePorts, count: activePorts.length });
  }

  res.status(400).json({ error: 'Provide preset or custom' });
});

// Subnet scan — streams results via SSE (GET so EventSource works)
app.get('/api/scan-subnet', async (req, res) => {
  if (subnetScanInProgress) {
    return res.status(409).json({ error: 'A subnet scan is already in progress' });
  }

  const { cidr, portPreset, customPorts: customPortStr } = req.query;
  if (!cidr) return res.status(400).json({ error: 'cidr required' });

  const expanded = expandCIDR(cidr);
  if (!expanded || expanded.error) {
    // EventSource expects 200 + text/event-stream — send error as event then close
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.flushHeaders();
    res.write(`data: ${JSON.stringify({ type: 'error', message: expanded ? expanded.error : 'Invalid CIDR notation' })}\n\n`);
    return res.end();
  }

  let portsToScan = activePorts;
  if (portPreset && portPreset !== 'current') {
    const p = getPresetPorts(portPreset);
    if (p) portsToScan = p;
  }
  if (customPortStr) {
    const p = parsePorts(String(customPortStr));
    if (p.length > 0) portsToScan = p;
  }

  // Use shorter timeout for subnet scans to keep it snappy
  const timeoutMs = 500;
  const CONCURRENCY = 15; // hosts scanned in parallel

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const send = (obj) => { if (!res.destroyed) res.write(`data: ${JSON.stringify(obj)}\n\n`); };

  send({ type: 'start', total: expanded.length, cidr, ports: portsToScan.length });
  subnetScanInProgress = true;

  try {
    let completed = 0;
    for (let i = 0; i < expanded.length; i += CONCURRENCY) {
      if (res.destroyed) break;
      const batch = expanded.slice(i, i + CONCURRENCY);
      const results = await Promise.all(batch.map(h => scanHost(h, portsToScan, timeoutMs)));
      for (const r of results) {
        completed++;
        send({ type: 'host', ...r, completed, total: expanded.length });
      }
    }
    send({ type: 'done' });
  } catch (err) {
    console.error('[scan-subnet]', err);
    send({ type: 'error', message: 'Subnet scan failed' });
  } finally {
    subnetScanInProgress = false;
    res.end();
  }
});

// Excluded ports management
app.get('/api/excluded-ports', (_req, res) => {
  res.json({ ports: [...excludedPorts].sort((a, b) => a - b) });
});

app.post('/api/excluded-ports', (req, res) => {
  const { ports } = req.body;
  if (ports === undefined) return res.status(400).json({ error: 'ports required' });
  if (ports === '' || (Array.isArray(ports) && ports.length === 0)) {
    excludedPorts = new Set();
  } else {
    const parsed = parsePorts(String(ports));
    excludedPorts = new Set(parsed);
  }
  scanCache.clear();
  res.json({ ports: [...excludedPorts].sort((a, b) => a - b) });
});

app.post('/api/reset', (_req, res) => {
  watchedHosts = ['127.0.0.1'];
  activePorts = DEFAULT_PORTS;
  activePortLabel = 'common';
  excludedPorts = new Set();
  scanCache.clear();
  res.json({ ok: true });
});

app.get('/api/ports', (req, res) => res.json(PORT_NAMES));

const HOST = process.env.HOST || '127.0.0.1';
const PORT = parseInt(process.env.PORT || '3131');

const server = app.listen(PORT, HOST, () => {
  console.log(`Network Dashboard running at http://${HOST}:${PORT}`);
});

process.on('SIGTERM', () => server.close());
process.on('SIGINT', () => { server.close(); process.exit(0); });
