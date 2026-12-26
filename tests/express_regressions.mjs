import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function startExpressServer(extraEnv = {}) {
  const port = await getFreePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-test-'));
  const logs = [];

  const cleanEnv = { ...process.env };
  delete cleanEnv.K_SERVICE;

  const child = spawn(process.execPath, [path.join(ROOT_DIR, 'node_modules/.bin/tsx'), 'server.ts'], {
    cwd: ROOT_DIR,
    env: {
      ...cleanEnv,
      PORT: String(port),
      SENTINEL_DATA_DIR: dataDir,
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  child.stdout.on('data', (chunk) => logs.push(chunk.toString('utf-8')));
  child.stderr.on('data', (chunk) => logs.push(chunk.toString('utf-8')));

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited early (${child.exitCode}):\n${logs.join('')}`);
    }
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) {
        return {
          baseUrl,
          dataDir,
          getLogs: () => logs.join(''),
          stop: async () => {
            try {
              fs.chmodSync(dataDir, 0o755);
            } catch {
              // Ignore
            }
            child.kill('SIGTERM');
            await new Promise((r) => child.once('exit', r));
            fs.rmSync(dataDir, { recursive: true, force: true });
          },
        };
      }
    } catch {
      // Wait for listen
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill('SIGKILL');
  fs.rmSync(dataDir, { recursive: true, force: true });
  throw new Error(`Timed out waiting for server on ${baseUrl}:\n${logs.join('')}`);
}

function sendWsTextFrame(socket, text) {
  const payload = Buffer.from(text, 'utf-8');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x81, len]);
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  }
  socket.write(Buffer.concat([header, payload]));
}

test('Production aborts fail-closed when no TLS layer is configured', async () => {
  await assert.rejects(async () => {
    await startExpressServer({
      NODE_ENV: 'production',
      SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
      SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
      EXTERNAL_TLS_PROXY: 'false',
      TLS_CERT_PATH: '',
      TLS_KEY_PATH: '',
    });
  }, /TLS_CERT_PATH\/TLS_KEY_PATH or EXTERNAL_TLS_PROXY=true/);
});

test('Production blocks arbitrary first-visitor admin setup and enforces HTTPS via trusted proxy', async () => {
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    SOC_ADMIN_PASSWORD: '',
    SOC_TOKEN_SECRET: '',
    SOC_BOOTSTRAP_TOKEN: '',
    FASTAPI_BACKEND_URL: '',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  try {
    // Health endpoint remains accessible publicly
    const healthRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);

    // Non-HTTPS auth request MUST fail with 403 in production
    const plainStatusRes = await fetch(`${srv.baseUrl}/api/auth/status`);
    assert.equal(plainStatusRes.status, 403);

    const tlsHeaders = { 'X-Forwarded-Proto': 'https' };
    const statusRes = await fetch(`${srv.baseUrl}/api/auth/status`, { headers: tlsHeaders });
    assert.equal(statusRes.status, 200);
    const statusBody = await statusRes.json();
    assert.equal(statusBody.setupRequired, true);
    assert.equal(statusBody.bootstrapRequired, true);
    assert.equal(statusBody.isProduction, true);

    const badSetup = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'StrongAdminPass!123' }),
    });
    assert.equal(badSetup.status, 403);

    const match = srv.getLogs().match(/Production one-time SOC bootstrap token[^:]*:\s*(\S+)/);
    assert.ok(match && match[1], 'Expected one-time bootstrap token in startup console logs');
    const bootstrapToken = match[1];

    const okSetup = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'StrongAdminPass!123', bootstrapToken }),
    });
    assert.equal(okSetup.status, 200);
    const setupJson = await okSetup.json();
    assert.ok(setupJson.token);

    const replaySetup = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'AnotherStrongPass!123', bootstrapToken }),
    });
    assert.equal(replaySetup.status, 409);
  } finally {
    await srv.stop();
  }
});

test('Production aborts startup when FASTAPI_BACKEND_URL is enabled without strong env secrets or non-loopback HTTP', async () => {
  await assert.rejects(async () => {
    await startExpressServer({
      NODE_ENV: 'production',
      EXTERNAL_TLS_PROXY: 'true',
      TRUSTED_PROXIES: '127.0.0.1',
      FASTAPI_BACKEND_URL: 'http://127.0.0.1:8000',
      SOC_ADMIN_PASSWORD: '',
      SOC_TOKEN_SECRET: '',
    });
  }, /SOC_ADMIN_PASSWORD must be configured/);

  await assert.rejects(async () => {
    await startExpressServer({
      NODE_ENV: 'production',
      EXTERNAL_TLS_PROXY: 'true',
      TRUSTED_PROXIES: '127.0.0.1',
      FASTAPI_BACKEND_URL: 'http://backend.internal:8000',
      SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
      SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
      BFF_TOKEN_SECRET: 'fedcba9876543210fedcba9876543210fedcba9876543210',
      ALLOW_INTERNAL_HTTP_BACKEND: 'false',
    });
  }, /FASTAPI_BACKEND_URL must use https:\/\//);
});

test('Development preserves setup, redacts secrets, and returns HTTP 500 when persistence directory fails', async () => {
  const srv = await startExpressServer({
    NODE_ENV: 'development',
    SOC_ADMIN_PASSWORD: '',
    SOC_TOKEN_SECRET: '',
    FASTAPI_BACKEND_URL: '',
  });
  try {
    const setupRes = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'devpass123' }),
    });
    assert.equal(setupRes.status, 200);
    const { token } = await setupRes.json();

    const ingestRes = await fetch(`${srv.baseUrl}/api/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        method: 'GET',
        endpoint: "/api/v1/search?q=1' UNION SELECT 1,2--&token=tok_secret_abc&api_key=key_999&password=pw_xyz",
        payload: "access_token=tok_body_777&q=1' UNION SELECT 1,2--",
      }),
    });
    assert.equal(ingestRes.status, 200);
    const ingestJson = await ingestRes.json();
    assert.equal(ingestJson.detected, true);
    assert.ok(!ingestJson.event.endpoint.includes('tok_secret_abc'));
    assert.ok(ingestJson.event.endpoint.includes('token=[REDACTED]'));

    // Replace sentinel-state.json with a directory so saveState renameSync fails (EISDIR) even under root UID 0
    const statePath = path.join(srv.dataDir, 'sentinel-state.json');
    fs.rmSync(statePath, { force: true });
    fs.mkdirSync(statePath);
    fs.writeFileSync(path.join(statePath, 'lock'), '1');

    const failPersistRes = await fetch(`${srv.baseUrl}/api/rules/RULE-SQLI-01`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(failPersistRes.status, 500);
  } finally {
    await srv.stop();
  }
});

test('FastAPI mode forwards trusted client IP on ingest and bridges live WebSocket alerts (via ticket) to multiple SSE clients', async () => {
  const calls = [];
  const wsRequests = [];
  const wsSockets = [];

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      calls.push({ method: req.method, url: req.url, headers: req.headers, body: bodyStr });
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/api/v1/auth/login') {
        res.end(JSON.stringify({ ok: true, token: 'mock-fastapi-jwt', username: 'admin', role: 'admin' }));
        return;
      }
      if (req.url === '/api/v1/auth/ws-ticket') {
        res.end(JSON.stringify({ ticket: `wst_${wsRequests.length + 1}`, expires_in: 30 }));
        return;
      }
      if (req.url === '/api/v1/ingest' && req.method === 'POST') {
        res.end(JSON.stringify({ detected: true, finding: { event_code: 'EVT-LIVE1', attack_type: 'SQLi' } }));
        return;
      }
      if (req.url === '/api/v1/snapshot') {
        res.end(
          JSON.stringify({
            dataSourceMode: 'fastapi',
            events: [
              {
                id: 'EVT-LIVE1',
                timestamp: new Date().toISOString(),
                sourceIp: '203.0.113.99',
                origin: 'Dashboard Live Ingest',
                method: 'GET',
                endpoint: '/api/v1/items',
                attackType: 'SQLi',
                severity: 'Critical',
                ruleId: 'RULE-SQLI-01',
                ruleName: 'SQLi',
                payload: 'UNION SELECT',
                matchedPattern: 'UNION SELECT',
                status: 'Blocked',
                autoBlocked: true,
                isSimulated: false,
              },
            ],
            blockedIps: [],
            whitelist: [],
            fimFiles: [
              {
                id: '1',
                path: '/app/app/core/config.py',
                service: 'Core',
                baselineSha256: 'aaa',
                currentSha256: 'bbb',
                lastChecked: new Date().toISOString(),
                status: 'Modified',
                isSimulated: false,
              },
            ],
            vulns: [],
            rules: [],
            trafficSeries: [],
            roadmap: [],
            stats: { totalEvents24h: 1, criticalAlerts: 1, activeBlockedIps: 0, fimAlerts: 1, openVulns: 0 },
          }),
        );
        return;
      }
      if (req.url === '/api/v1/vulns/scan') {
        res.statusCode = 502;
        res.end(JSON.stringify({ detail: 'pip-audit thất bại (mã thoát 2).' }));
        return;
      }
      if (req.url === '/api/v1/fim/1/restore' && req.method === 'POST') {
        res.statusCode = 409;
        res.end(JSON.stringify({ detail: 'Tệp trên đĩa vẫn khác baseline gốc.' }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  mockFastApi.on('upgrade', (req, socket) => {
    wsRequests.push(req.url || '');
    const key = req.headers['sec-websocket-key'];
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    wsSockets.push(socket);
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockAddr = mockFastApi.address();
  const mockUrl = `http://127.0.0.1:${mockAddr.port}`;

  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    FASTAPI_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });

  const tlsHeaders = { 'X-Forwarded-Proto': 'https' };

  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'SuperStrongAdmin!2026' }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = await loginRes.json();
    const authHeader = { ...tlsHeaders, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

    // 1) Verified X-Forwarded-For forwarding on ingest
    const ingestRes = await fetch(`${srv.baseUrl}/api/ingest`, {
      method: 'POST',
      headers: { ...authHeader, 'X-Forwarded-For': '203.0.113.99' },
      body: JSON.stringify({ method: 'GET', endpoint: '/api/v1/items', payload: "id=1' UNION SELECT 1--" }),
    });
    assert.equal(ingestRes.status, 200);
    const ingestCall = calls.find((c) => c.url === '/api/v1/ingest');
    assert.ok(ingestCall);
    assert.equal(ingestCall.headers['x-forwarded-for'], '203.0.113.99');
    assert.equal(ingestCall.headers['x-real-ip'], '203.0.113.99');

    // 2) Connect two concurrent SSE clients and verify WS-to-SSE bridge via ticket (not Bearer token in URL)
    const ac1 = new AbortController();
    const ac2 = new AbortController();
    const sse1 = await fetch(`${srv.baseUrl}/api/stream`, { headers: authHeader, signal: ac1.signal });
    const sse2 = await fetch(`${srv.baseUrl}/api/stream`, { headers: authHeader, signal: ac2.signal });
    assert.equal(sse1.status, 200);
    assert.equal(sse2.status, 200);

    const reader1 = sse1.body.getReader();
    const reader2 = sse2.body.getReader();
    const decoder = new TextDecoder();

    // Wait for mockFastApi WS bridge to connect
    const waitDeadline = Date.now() + 5000;
    while (wsSockets.length === 0 && Date.now() < waitDeadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(wsSockets.length, 1);
    assert.match(wsRequests[0], /^\/ws\/alerts\?ticket=wst_/);
    assert.ok(!wsRequests[0].includes('mock-fastapi-jwt'), 'Bearer token must NEVER appear in WebSocket URL');

    // Push live alert from FastAPI WS and confirm both SSE clients receive `event: alert`
    sendWsTextFrame(wsSockets[0], JSON.stringify({ event_code: 'EVT-WS-99', attack_type: 'XSS', source_ip: '198.51.100.77' }));

    const readUntilAlert = async (reader) => {
      let buf = '';
      const d = Date.now() + 4000;
      while (Date.now() < d) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        if (buf.includes('EVT-WS-99')) return buf;
      }
      return buf;
    };

    const [out1, out2] = await Promise.all([readUntilAlert(reader1), readUntilAlert(reader2)]);
    assert.ok(out1.includes('event: alert') && out1.includes('EVT-WS-99'));
    assert.ok(out2.includes('event: alert') && out2.includes('EVT-WS-99'));

    // 3) Simulate FastAPI WS disconnect and confirm bridge auto-reconnects using a new ticket
    wsSockets[0].destroy();
    const reconDeadline = Date.now() + 5000;
    while (wsSockets.length < 2 && Date.now() < reconDeadline) {
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(wsSockets.length >= 2, 'Expected Express WS bridge to reconnect after FastAPI WS drop');

    ac1.abort();
    ac2.abort();
    await Promise.allSettled([reader1.cancel(), reader2.cancel()]);

    // 4) Vuln 502 and FIM 409 still truthfully forwarded
    const vulnFailRes = await fetch(`${srv.baseUrl}/api/vulns/scan`, { method: 'POST', headers: authHeader });
    assert.equal(vulnFailRes.status, 502);
    const restoreFimRes = await fetch(`${srv.baseUrl}/api/fim/1/restore`, {
      method: 'POST',
      headers: authHeader,
      body: JSON.stringify({ mode: 'recheck_file' }),
    });
    assert.equal(restoreFimRes.status, 409);
  } finally {
    for (const s of wsSockets) {
      try {
        s.destroy();
      } catch {
        // Ignore
      }
    }
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('Phase 6: Helmet headers, dev setup loopback restriction, strict firewall/rule validation', async () => {
  const srv = await startExpressServer({
    NODE_ENV: 'development',
    SOC_ADMIN_PASSWORD: '',
    SOC_TOKEN_SECRET: '',
    SOC_BOOTSTRAP_TOKEN: 'dev-bootstrap-secret-1234',
    TRUSTED_PROXIES: '127.0.0.1',
    FASTAPI_BACKEND_URL: '',
  });
  try {
    const healthRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-powered-by'), null);

    // Non-loopback peer in dev without bootstrapToken must be rejected (403)
    const remoteBadSetup = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.55',
      },
      body: JSON.stringify({ password: 'devpass123' }),
    });
    assert.equal(remoteBadSetup.status, 403);

    // Loopback peer in dev succeeds
    const localSetup = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'devpass123' }),
    });
    assert.equal(localSetup.status, 200);
    const { token } = await localSetup.json();
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    const badLayer = await fetch(`${srv.baseUrl}/api/firewall/block`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ ip: '198.51.100.20', layer: 'Cloudflare', ttlMinutes: 60 }),
    });
    assert.equal(badLayer.status, 400);

    const badTtl = await fetch(`${srv.baseUrl}/api/firewall/block`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ ip: '198.51.100.20', layer: 'WAF Nginx', ttlMinutes: -1 }),
    });
    assert.equal(badTtl.status, 400);

    const floatTtl = await fetch(`${srv.baseUrl}/api/firewall/block`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ ip: '198.51.100.20', layer: 'WAF Nginx', ttlMinutes: 1.5 }),
    });
    assert.equal(floatTtl.status, 400);

    const badThreshold = await fetch(`${srv.baseUrl}/api/rules/RULE-SQLI-01`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ thresholdValue: 0 }),
    });
    assert.equal(badThreshold.status, 400);

    const badRuleMode = await fetch(`${srv.baseUrl}/api/rules/RULE-SQLI-01`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ mode: 'bypass' }),
    });
    assert.equal(badRuleMode.status, 400);
  } finally {
    await srv.stop();
  }
});

function verifyBffSignedRequest(req, bodyStr, expectedToken, seenNonces, expectedKeyId = 'current') {
  if (req.headers['x-service-token']) {
    return { ok: false, reason: 'legacy_x_service_token' };
  }
  const keyId = String(req.headers['x-bff-key-id'] || '');
  const ts = String(req.headers['x-bff-timestamp'] || '');
  const nonce = String(req.headers['x-bff-nonce'] || '');
  const sig = String(req.headers['x-bff-signature'] || '');
  const actUser = String(req.headers['x-acting-user'] || '');
  const actRole = String(req.headers['x-acting-role'] || '');
  const actVer = String(req.headers['x-acting-ver'] || '');
  if (!keyId || keyId !== expectedKeyId || !ts || !nonce || !sig || !actUser || !actRole || !actVer) {
    return { ok: false, reason: 'missing_headers' };
  }
  if (seenNonces.has(`${keyId}:${nonce}`)) {
    return { ok: false, reason: 'replayed_nonce' };
  }
  seenNonces.add(`${keyId}:${nonce}`);
  const hkdfKey = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(expectedToken, 'utf8'),
      Buffer.from('appsec-sentinel-bff-salt-v1', 'utf8'),
      Buffer.from('appsec-sentinel-bff-hmac-v1', 'utf8'),
      32,
    ),
  );
  const bodyHash = crypto.createHash('sha256').update(Buffer.from(bodyStr || '', 'utf8')).digest('hex');
  const rawUrl = req.url || '/';
  const qIdx = rawUrl.indexOf('?');
  const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : rawUrl.slice(qIdx + 1);
  const decodedPath = rawPath
    .split('/')
    .map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch {
        return seg;
      }
    })
    .join('/');
  let target = path.posix.normalize(decodedPath);
  if (target !== '/' && target.endsWith('/')) target = target.slice(0, -1);
  if (rawQuery) {
    const pairs = rawQuery.split('&').filter(Boolean).map((p) => {
      const i = p.indexOf('=');
      return i === -1 ? [decodeURIComponent(p), ''] : [decodeURIComponent(p.slice(0, i)), decodeURIComponent(p.slice(i + 1))];
    });
    pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
    const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
    target = `${target}?${pairs.map(([k, v]) => `${enc(k)}=${enc(v)}`).join('&')}`;
  }
  const canonical = [(req.method || 'GET').toUpperCase(), target, bodyHash, ts, nonce.toLowerCase(), actUser, actRole, actVer, keyId].join('\n');
  const expectedSig = crypto.createHmac('sha256', hkdfKey).update(canonical, 'utf8').digest('hex');
  if (sig !== expectedSig) {
    return { ok: false, reason: 'bad_signature', expectedSig, sig };
  }
  return { ok: true, actUser, actRole, actVer, nonce, keyId };
}

test('Phase 6: FASTAPI_SERVICE_TOKEN HKDF X-BFF-* signing, 429 retry backoff, and WS burst snapshot debounce', async () => {
  let loginCalls = 0;
  let snapshotCalls = 0;
  let vulnAttempt = 0;
  const wsSockets = [];
  const seenNonces = new Set();

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/auth/login') {
        loginCalls += 1;
        res.end(JSON.stringify({ ok: true, token: 'should-not-be-needed', username: 'admin', role: 'admin' }));
        return;
      }
      const check = verifyBffSignedRequest(req, bodyStr, 'svc-secret-token-2026-xyz', seenNonces, 'key-v2');
      if (!check.ok) {
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: `Invalid BFF signature: ${check.reason}` }));
        return;
      }
      if (req.url === '/api/v1/auth/ws-ticket') {
        res.end(JSON.stringify({ ticket: 'wst_svc_1', expires_in: 30 }));
        return;
      }
      if (req.url === '/api/v1/vulns/scan') {
        vulnAttempt += 1;
        if (vulnAttempt === 1) {
          res.statusCode = 429;
          res.setHeader('Retry-After', '0');
          res.end(JSON.stringify({ detail: 'Rate limit' }));
          return;
        }
        res.end(JSON.stringify({ ok: true, added_count: 0, resolved_count: 0, findings: [] }));
        return;
      }
      if (req.url === '/api/v1/snapshot') {
        snapshotCalls += 1;
        res.end(
          JSON.stringify({
            dataSourceMode: 'fastapi',
            events: [],
            blockedIps: [],
            whitelist: [],
            fimFiles: [],
            vulns: [],
            rules: [],
            trafficSeries: [],
            roadmap: [],
            stats: { totalEvents24h: 0, criticalAlerts: 0, activeBlockedIps: 0, fimAlerts: 0, openVulns: 0 },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  mockFastApi.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    wsSockets.push(socket);
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: 'svc-secret-token-2026-xyz',
    FASTAPI_SERVICE_KEY_ID: 'key-v2',
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });

  const tlsHeaders = { 'X-Forwarded-Proto': 'https' };
  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'SuperStrongAdmin!2026' }),
    });
    const { token } = await loginRes.json();
    const authHeader = { ...tlsHeaders, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

    // Retry on 429 succeeds with fresh nonce and without calling /api/v1/auth/login
    const vulnRes = await fetch(`${srv.baseUrl}/api/vulns/scan`, { method: 'POST', headers: authHeader });
    assert.equal(vulnRes.status, 200);
    assert.equal(vulnAttempt, 2);
    assert.equal(loginCalls, 1);

    // Connect SSE and send a burst of 6 WS alerts; snapshot fetches must be debounced (< 6)
    const ac = new AbortController();
    const sse = await fetch(`${srv.baseUrl}/api/stream`, { headers: authHeader, signal: ac.signal });
    assert.equal(sse.status, 200);
    const reader = sse.body.getReader();

    const deadline = Date.now() + 4000;
    while (wsSockets.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.equal(wsSockets.length, 1);

    const beforeBurstSnapshots = snapshotCalls;
    for (let i = 0; i < 6; i += 1) {
      sendWsTextFrame(wsSockets[0], JSON.stringify({ event_code: `EVT-BURST-${i}`, attack_type: 'DDoS' }));
    }
    await new Promise((r) => setTimeout(r, 400));
    assert.ok(snapshotCalls - beforeBurstSnapshots <= 2, `Expected debounced snapshot fetch, got ${snapshotCalls - beforeBurstSnapshots}`);

    ac.abort();
    await Promise.allSettled([reader.cancel()]);
  } finally {
    for (const s of wsSockets) {
      try {
        s.destroy();
      } catch {
        // Ignore
      }
    }
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('Stage 5: Express BFF enforces multi-user RBAC (viewer/analyst/admin) and signs X-BFF-* + X-Acting-* headers', async () => {
  const svcToken = 'svc-rbac-signing-secret-2026-xyz';
  const forwardedCalls = [];
  const seenNonces = new Set();

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      forwardedCalls.push({ method: req.method, url: req.url, headers: req.headers, body: bodyStr });
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/api/v1/auth/login' && req.method === 'POST') {
        const parsed = JSON.parse(bodyStr || '{}');
        if (parsed.username === 'viewer1' && parsed.password === 'ViewerStrong!2026') {
          res.end(JSON.stringify({ ok: true, token: 'fa-jwt-v', username: 'viewer1', role: 'viewer', token_version: 2 }));
          return;
        }
        if (parsed.username === 'analyst1' && parsed.password === 'AnalystStrong!2026') {
          res.end(JSON.stringify({ ok: true, token: 'fa-jwt-a', username: 'analyst1', role: 'analyst', token_version: 3 }));
          return;
        }
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: 'Invalid credentials' }));
        return;
      }

      const check = verifyBffSignedRequest(req, bodyStr, svcToken, seenNonces, 'current');
      if (!check.ok) {
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: `Invalid BFF signature: ${check.reason}` }));
        return;
      }

      if (req.url === '/api/v1/snapshot') {
        res.end(
          JSON.stringify({
            dataSourceMode: 'fastapi',
            events: [],
            blockedIps: [],
            whitelist: [],
            fimFiles: [],
            vulns: [],
            rules: [],
            trafficSeries: [],
            roadmap: [],
            stats: { totalEvents24h: 0, criticalAlerts: 0, activeBlockedIps: 0, fimAlerts: 0, openVulns: 0 },
          }),
        );
        return;
      }
      if (req.url === '/api/v1/events/EVT-RBAC' && req.method === 'PATCH') {
        res.end(JSON.stringify({ ok: true, status: 'Acknowledged' }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: svcToken,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });

  const tlsHeaders = { 'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json' };
  try {
    // 1. Viewer role: allowed on /api/snapshot, rejected (403) on analyst & admin routes
    const viewerLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'viewer1', password: 'ViewerStrong!2026' }),
    });
    assert.equal(viewerLogin.status, 200);
    const viewerJson = await viewerLogin.json();
    assert.equal(viewerJson.role, 'viewer');

    const viewerSnap = await fetch(`${srv.baseUrl}/api/snapshot`, {
      headers: { ...tlsHeaders, Authorization: `Bearer ${viewerJson.token}` },
    });
    assert.equal(viewerSnap.status, 200);

    const viewerAck = await fetch(`${srv.baseUrl}/api/events/EVT-RBAC`, {
      method: 'PATCH',
      headers: { ...tlsHeaders, Authorization: `Bearer ${viewerJson.token}` },
      body: JSON.stringify({ action: 'acknowledge' }),
    });
    assert.equal(viewerAck.status, 403);

    const viewerBlock = await fetch(`${srv.baseUrl}/api/firewall/block`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: `Bearer ${viewerJson.token}` },
      body: JSON.stringify({ ip: '198.51.100.88', layer: 'WAF Nginx', ttlMinutes: 60 }),
    });
    assert.equal(viewerBlock.status, 403);

    // 2. Analyst role: allowed to acknowledge (forwarding HKDF X-BFF-* + X-Acting-*), rejected (403) on block_ip and admin rules
    const analystLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'analyst1', password: 'AnalystStrong!2026' }),
    });
    assert.equal(analystLogin.status, 200);
    const analystJson = await analystLogin.json();
    assert.equal(analystJson.role, 'analyst');

    const analystAck = await fetch(`${srv.baseUrl}/api/events/EVT-RBAC`, {
      method: 'PATCH',
      headers: { ...tlsHeaders, Authorization: `Bearer ${analystJson.token}` },
      body: JSON.stringify({ action: 'acknowledge' }),
    });
    assert.equal(analystAck.status, 200);

    const ackCall = forwardedCalls.find((c) => c.url === '/api/v1/events/EVT-RBAC');
    assert.ok(ackCall);
    assert.equal(ackCall.headers['x-service-token'], undefined);
    assert.equal(ackCall.headers['x-acting-user'], 'analyst1');
    assert.equal(ackCall.headers['x-acting-role'], 'analyst');
    assert.equal(ackCall.headers['x-acting-ver'], '3');
    assert.equal(ackCall.headers['x-bff-key-id'], 'current');
    assert.match(String(ackCall.headers['x-bff-nonce']), /^[0-9a-f]{32}$/);
    assert.match(String(ackCall.headers['x-bff-signature']), /^[0-9a-f]{64}$/);

    const analystBlockEvt = await fetch(`${srv.baseUrl}/api/events/EVT-RBAC`, {
      method: 'PATCH',
      headers: { ...tlsHeaders, Authorization: `Bearer ${analystJson.token}` },
      body: JSON.stringify({ action: 'block_ip' }),
    });
    assert.equal(analystBlockEvt.status, 403);

    const analystRulePatch = await fetch(`${srv.baseUrl}/api/rules/RULE-SQLI-01`, {
      method: 'PATCH',
      headers: { ...tlsHeaders, Authorization: `Bearer ${analystJson.token}` },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(analystRulePatch.status, 403);
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('P0.1: Admin login without totp_code ALWAYS forwards to FastAPI (no local 2FA bypass)', async () => {
  let loginHitCount = 0;
  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf-8') || '{}');
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/auth/login' && req.method === 'POST') {
        loginHitCount += 1;
        if (!body.totp_code) {
          res.statusCode = 401;
          res.end(JSON.stringify({ detail: 'Yêu cầu mã 2FA (TOTP).' }));
          return;
        }
        if (body.totp_code === '123456') {
          res.end(JSON.stringify({ ok: true, token: 'fa-admin-2fa', username: 'admin', role: 'admin' }));
          return;
        }
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: 'Mã 2FA không hợp lệ.' }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  const tlsHeaders = { 'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json' };
  try {
    const noTotp = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'admin', password: 'SuperStrongAdmin!2026' }),
    });
    assert.equal(noTotp.status, 401);
    const noTotpJson = await noTotp.json();
    assert.equal(noTotpJson.token, undefined);
    assert.equal(loginHitCount, 1);

    const withTotp = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'admin', password: 'SuperStrongAdmin!2026', totp_code: '123456' }),
    });
    assert.equal(withTotp.status, 200);
    const withTotpJson = await withTotp.json();
    assert.ok(withTotpJson.token);
    assert.equal(loginHitCount, 2);
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('P1.5 & P1.10: Express forwards real client IP to FastAPI and returns 503 when FastAPI is unavailable', async () => {
  const seenNonces = new Set();
  const seenCalls = [];
  let snapshotDown = false;
  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/auth/login') {
        res.end(JSON.stringify({ ok: true, token: 'fa-admin', username: 'admin', role: 'admin' }));
        return;
      }
      const check = verifyBffSignedRequest(req, bodyStr, 'svc-ip-secret-2026-xyz', seenNonces, 'current');
      if (!check.ok) {
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: check.reason }));
        return;
      }
      seenCalls.push({ url: req.url, headers: req.headers });
      if (req.url === '/api/v1/snapshot') {
        if (snapshotDown) {
          res.statusCode = 502;
          res.end(JSON.stringify({ detail: 'Backend error' }));
          return;
        }
        res.end(
          JSON.stringify({
            dataSourceMode: 'fastapi',
            events: [],
            blockedIps: [],
            whitelist: [],
            fimFiles: [],
            vulns: [],
            rules: [],
            trafficSeries: [],
            roadmap: [],
            stats: { totalEvents24h: 0, criticalAlerts: 0, activeBlockedIps: 0, fimAlerts: 0, openVulns: 0 },
          }),
        );
        return;
      }
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: 'svc-ip-secret-2026-xyz',
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  const headers = {
    'X-Forwarded-Proto': 'https',
    'X-Forwarded-For': '203.0.113.55',
    'Content-Type': 'application/json',
  };
  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'SuperStrongAdmin!2026' }),
    });
    const { token } = await loginRes.json();

    // P1.5: Trusted client IP forwarded to FastAPI
    const blockCall = await fetch(`${srv.baseUrl}/api/firewall/block`, {
      method: 'POST',
      headers: { ...headers, Authorization: `Bearer ${token}` },
      body: JSON.stringify({ ip: '198.51.100.77', layer: 'WAF Nginx', ttlMinutes: 30 }),
    });
    assert.equal(blockCall.status, 200);
    const forwarded = seenCalls.find((c) => c.url === '/api/v1/firewall/block');
    assert.ok(forwarded);
    assert.equal(forwarded.headers['x-forwarded-for'], '203.0.113.55');
    assert.equal(forwarded.headers['x-real-ip'], '203.0.113.55');

    // P1.10: Snapshot must return 503 backendUnavailable instead of simulation data
    snapshotDown = true;
    const snapRes = await fetch(`${srv.baseUrl}/api/snapshot`, {
      headers: { ...headers, Authorization: `Bearer ${token}` },
    });
    assert.equal(snapRes.status, 503);
    const snapBody = await snapRes.json();
    assert.equal(snapBody.backendUnavailable, true);
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('P1.9: BFF token iss/aud/kid, secret rotation, and fail-closed tryRevokeToken (no FIFO eviction)', async () => {
  const rbac = await import('../server/rbac.ts');
  const { SOC_TOKEN_SECRET_OLD = 'old-bff-secret-0123456789abcdef0123456789' } = {};
  const token = rbac.issueBearerToken('ops', 'analyst', 300);
  const claims = rbac.verifyBearerToken(token);
  assert.ok(claims);
  assert.equal(claims.iss, 'appsec-sentinel-bff');
  assert.equal(claims.aud, 'appsec-sentinel-bff');
  assert.ok(claims.kid);

  // Secret rotation: verify token signed with previous secret (must include iss, aud, kid, ver)
  const payloadB64 = Buffer.from(
    JSON.stringify({
      sub: 'legacy',
      role: 'viewer',
      ver: 1,
      iss: rbac.BFF_TOKEN_ISSUER,
      aud: rbac.BFF_TOKEN_AUDIENCE,
      kid: 'old-key',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
      jti: 'rot_jti_1',
    }),
    'utf-8',
  ).toString('base64url');
  const oldSig = crypto.createHmac('sha256', SOC_TOKEN_SECRET_OLD).update(payloadB64, 'ascii').digest('base64url');
  const rotatedToken = `${payloadB64}.${oldSig}`;
  assert.equal(rbac.verifyBearerToken(rotatedToken), null);
  assert.ok(rbac.verifyBearerToken(rotatedToken, { previousSecrets: [SOC_TOKEN_SECRET_OLD] }));

  // Item 7: Tokens missing ANY of iss, aud, kid, or ver MUST be rejected
  const baseClaims = {
    sub: 'ops',
    role: 'analyst',
    ver: 2,
    iss: rbac.BFF_TOKEN_ISSUER,
    aud: rbac.BFF_TOKEN_AUDIENCE,
    kid: 'k1',
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 300,
    jti: 'req_claims_jti',
  };
  const signWith = (obj, secret) => {
    const b64 = Buffer.from(JSON.stringify(obj), 'utf-8').toString('base64url');
    const sig = crypto.createHmac('sha256', secret).update(b64, 'ascii').digest('base64url');
    return `${b64}.${sig}`;
  };
  for (const field of ['iss', 'aud', 'kid', 'ver']) {
    const missing = { ...baseClaims };
    delete missing[field];
    const tok = signWith(missing, SOC_TOKEN_SECRET_OLD);
    assert.equal(
      rbac.verifyBearerToken(tok, { previousSecrets: [SOC_TOKEN_SECRET_OLD] }),
      null,
      `Token missing ${field} must be rejected`,
    );
  }
  const invalidVerTok = signWith({ ...baseClaims, ver: 0 }, SOC_TOKEN_SECRET_OLD);
  assert.equal(rbac.verifyBearerToken(invalidVerTok, { previousSecrets: [SOC_TOKEN_SECRET_OLD] }), null);

  // Fail-closed revocation store when full (no FIFO eviction)
  const backup = new Map(rbac.revokedTokens);
  rbac.revokedTokens.clear();
  try {
    const future = Math.floor(Date.now() / 1000) + 3600;
    for (let i = 0; i < rbac.MAX_REVOKED_TOKENS; i += 1) {
      rbac.revokedTokens.set(`jti-${i}`, future);
    }
    const ok = rbac.tryRevokeToken('jti-overflow', future);
    assert.equal(ok, false);
    assert.equal(rbac.revokedTokens.has('jti-0'), true);
    assert.equal(rbac.revokedTokens.has('jti-overflow'), false);
  } finally {
    rbac.revokedTokens.clear();
    for (const [k, v] of backup) rbac.revokedTokens.set(k, v);
  }
});

test('P2.15: SSE stream enforces MAX_SSE_CLIENTS cap with HTTP 503', async () => {
  const srv = await startExpressServer({
    NODE_ENV: 'development',
    SOC_ADMIN_PASSWORD: '',
    SOC_TOKEN_SECRET: '',
    FASTAPI_BACKEND_URL: '',
    MAX_SSE_CLIENTS: '1',
  });
  const ac1 = new AbortController();
  try {
    const setupRes = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'devpass123' }),
    });
    const { token } = await setupRes.json();
    const authHeader = { Authorization: `Bearer ${token}` };

    const sse1 = await fetch(`${srv.baseUrl}/api/stream`, { headers: authHeader, signal: ac1.signal });
    assert.equal(sse1.status, 200);
    const sse2 = await fetch(`${srv.baseUrl}/api/stream`, { headers: authHeader });
    assert.equal(sse2.status, 503);
    ac1.abort();
  } finally {
    ac1.abort();
    await srv.stop();
  }
});

test('B2c & B5: 2FA enrollment forwarding, /api/auth/password, /api/users admin RBAC, and 503 backendUnavailable without simulation fallback', async () => {
  const svcToken = 'svc-b2c-signing-secret-2026-xyz-012';
  const seenNonces = new Set();
  const seenCalls = [];
  let fastApiDown = false;

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      seenCalls.push({ method: req.method, url: req.url, headers: req.headers, body: bodyStr });
      res.setHeader('Content-Type', 'application/json');

      if (fastApiDown) {
        res.statusCode = 500;
        res.end(JSON.stringify({ detail: 'Simulated outage' }));
        return;
      }

      if (req.url === '/api/v1/auth/login' && req.method === 'POST') {
        const parsed = JSON.parse(bodyStr || '{}');
        if (parsed.username === 'new_op') {
          res.statusCode = 403;
          res.end(JSON.stringify({
            detail: 'Yêu cầu kích hoạt 2FA',
            enrollment_required: true,
            enrollment_token: 'enroll-tok-xyz',
            username: 'new_op',
            role: 'analyst',
          }));
          return;
        }
        if (parsed.username === 'analyst1') {
          res.end(JSON.stringify({ ok: true, token: 'fa-a', username: 'analyst1', role: 'analyst' }));
          return;
        }
        res.end(JSON.stringify({ ok: true, token: 'fa-admin', username: 'admin', role: 'admin' }));
        return;
      }

      if (req.url === '/api/v1/auth/2fa/setup' && req.headers.authorization === 'Bearer enroll-tok-xyz') {
        res.end(JSON.stringify({ ok: true, secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/AppSec:new_op?secret=JBSWY3DPEHPK3PXP', totp_enabled: false }));
        return;
      }
      if (req.url === '/api/v1/auth/2fa/verify' && req.headers.authorization === 'Bearer enroll-tok-xyz') {
        res.end(JSON.stringify({ ok: true, totp_enabled: true, recovery_codes: ['AAAA-BBBB'], username: 'new_op', role: 'analyst' }));
        return;
      }

      const check = verifyBffSignedRequest(req, bodyStr, svcToken, seenNonces, 'current');
      if (!check.ok) {
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: check.reason }));
        return;
      }
      if (req.url === '/api/v1/auth/password') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/api/v1/users' && req.method === 'GET') {
        res.end(JSON.stringify([{ username: 'admin', role: 'admin', totp_enabled: true }]));
        return;
      }
      if (req.url === '/api/v1/snapshot') {
        res.end(JSON.stringify({
          dataSourceMode: 'fastapi',
          events: [],
          blockedIps: [],
          whitelist: [],
          fimFiles: [],
          vulns: [],
          rules: [],
          trafficSeries: [],
          roadmap: [],
          stats: { totalEvents24h: 0, criticalAlerts: 0, activeBlockedIps: 0, fimAlerts: 0, openVulns: 0 },
        }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: svcToken,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    BFF_TOKEN_SECRET: 'bff-distinct-secret-0123456789abcdef0123456789ab',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  const tlsHeaders = { 'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json' };
  try {
    // 1. Enrollment flow forwarded cleanly
    const enrollLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'new_op', password: 'StrongPassword!2026' }),
    });
    assert.equal(enrollLogin.status, 403);
    const enrollData = await enrollLogin.json();
    assert.equal(enrollData.enrollmentRequired, true);
    assert.equal(enrollData.enrollmentToken, 'enroll-tok-xyz');

    const setupRes = await fetch(`${srv.baseUrl}/api/auth/2fa/setup`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ enrollmentToken: 'enroll-tok-xyz' }),
    });
    assert.equal(setupRes.status, 200);
    const setupJson = await setupRes.json();
    assert.equal(setupJson.secret, 'JBSWY3DPEHPK3PXP');

    const verifyRes = await fetch(`${srv.baseUrl}/api/auth/2fa/verify`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ enrollmentToken: 'enroll-tok-xyz', code: '123456' }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyJson = await verifyRes.json();
    assert.ok(verifyJson.token);
    assert.deepEqual(verifyJson.recoveryCodes, ['AAAA-BBBB']);

    // 2. /api/auth/password forwards with acting user, /api/users requires admin
    const analystLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'analyst1', password: 'StrongPassword!2026' }),
    });
    const { token: analystToken } = await analystLogin.json();
    const pwChange = await fetch(`${srv.baseUrl}/api/auth/password`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({ oldPassword: 'OldStrongPassword!2026', newPassword: 'NewStrongPassword!2026' }),
    });
    assert.equal(pwChange.status, 200);
    const pwCall = seenCalls.find((c) => c.url === '/api/v1/auth/password');
    assert.equal(pwCall.headers['x-acting-user'], 'analyst1');

    const analystUsers = await fetch(`${srv.baseUrl}/api/users`, {
      headers: { ...tlsHeaders, Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystUsers.status, 403);

    const adminLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'admin', password: 'SuperStrongAdmin!2026' }),
    });
    const { token: adminToken } = await adminLogin.json();
    const adminUsers = await fetch(`${srv.baseUrl}/api/users`, {
      headers: { ...tlsHeaders, Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminUsers.status, 200);

    // 3. B5: FastAPI outage returns 503 + backendUnavailable: true (never simulation data)
    fastApiDown = true;
    const snapRes = await fetch(`${srv.baseUrl}/api/snapshot`, {
      headers: { ...tlsHeaders, Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(snapRes.status, 503);
    const snapBody = await snapRes.json();
    assert.equal(snapBody.backendUnavailable, true);
    assert.equal(snapBody.dataSourceMode, undefined);
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('Item 7: Production rejects missing/shared BFF_TOKEN_SECRET and BFF rejects tokens signed with SOC_TOKEN_SECRET', async () => {
  const sharedSecret = 'shared-secret-value-0123456789abcdef0123456789ab';

  // 1. Missing BFF_TOKEN_SECRET when FASTAPI_BACKEND_URL is enabled -> startup abort
  await assert.rejects(async () => {
    await startExpressServer({
      NODE_ENV: 'production',
      EXTERNAL_TLS_PROXY: 'true',
      TRUSTED_PROXIES: '127.0.0.1',
      FASTAPI_BACKEND_URL: 'http://127.0.0.1:8000',
      SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
      SOC_TOKEN_SECRET: sharedSecret,
      BFF_TOKEN_SECRET: '',
    });
  }, /BFF_TOKEN_SECRET must be configured/);

  // 2. BFF_TOKEN_SECRET === SOC_TOKEN_SECRET -> startup abort
  await assert.rejects(async () => {
    await startExpressServer({
      NODE_ENV: 'production',
      EXTERNAL_TLS_PROXY: 'true',
      TRUSTED_PROXIES: '127.0.0.1',
      FASTAPI_BACKEND_URL: 'http://127.0.0.1:8000',
      SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
      SOC_TOKEN_SECRET: sharedSecret,
      BFF_TOKEN_SECRET: sharedSecret,
    });
  }, /BFF_TOKEN_SECRET must be distinct from SOC_TOKEN_SECRET/);

  // 3. Running BFF with distinct secrets rejects a token forged with SOC_TOKEN_SECRET
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
    FASTAPI_BACKEND_URL: '',
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    SOC_TOKEN_SECRET: sharedSecret,
    BFF_TOKEN_SECRET: 'bff-only-secret-value-fedcba9876543210fedcba9876',
  });
  try {
    const forgedPayload = Buffer.from(
      JSON.stringify({
        sub: 'admin',
        role: 'admin',
        ver: 1,
        iss: 'appsec-sentinel-bff',
        aud: 'appsec-sentinel-bff',
        kid: 'current',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        jti: 'forged_soc_secret_jti',
      }),
      'utf-8',
    ).toString('base64url');
    const forgedSig = crypto
      .createHmac('sha256', sharedSecret)
      .update(forgedPayload, 'ascii')
      .digest('base64url');
    const forgedRes = await fetch(`${srv.baseUrl}/api/snapshot`, {
      headers: {
        'X-Forwarded-Proto': 'https',
        Authorization: `Bearer ${forgedPayload}.${forgedSig}`,
      },
    });
    assert.equal(forgedRes.status, 401);
  } finally {
    await srv.stop();
  }
});

test('Item 8: safePathSegment rejects .., dot-only, slashes, encoded %, and invalid IPs while allowing IPv6', async () => {
  const rbac = await import('../server/rbac.ts');

  // Unit tests for safePathSegment & USERNAME_RE
  for (const bad of ['', '.', '..', '...', 'a/b', 'a\\b', 'foo%2e', 'id with space', 'bad$char', 'evil\x00id']) {
    assert.equal(rbac.safePathSegment(bad), null, `safePathSegment must reject ${JSON.stringify(bad)}`);
  }
  assert.equal(rbac.safePathSegment('EVT-123_abc.1'), 'EVT-123_abc.1');
  assert.equal(rbac.safePathSegment('2001:db8::1'), null);
  assert.equal(rbac.safePathSegment('2001:db8::1', { allowIpv6: true }), '2001:db8::1');
  assert.equal(rbac.USERNAME_RE.test('..'), false);
  assert.equal(rbac.USERNAME_RE.test('...'), false);
  assert.equal(rbac.USERNAME_RE.test('alice.soc'), true);

  // HTTP integration tests against Express BFF + mock FastAPI
  const svcToken = 'svc-item8-secret-2026-xyz-012345';
  const forwardedPaths = [];
  const seenNonces = new Set();

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/auth/login') {
        res.end(JSON.stringify({ ok: true, token: 'fa-admin', username: 'admin', role: 'admin', token_version: 1 }));
        return;
      }
      const check = verifyBffSignedRequest(req, bodyStr, svcToken, seenNonces, 'current');
      if (!check.ok) {
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: check.reason }));
        return;
      }
      forwardedPaths.push(`${req.method} ${req.url}`);
      if (req.url === '/api/v1/snapshot') {
        res.end(JSON.stringify({
          dataSourceMode: 'fastapi',
          events: [],
          blockedIps: [],
          whitelist: [],
          fimFiles: [],
          vulns: [],
          rules: [],
          trafficSeries: [],
          roadmap: [],
          stats: { totalEvents24h: 0, criticalAlerts: 0, activeBlockedIps: 0, fimAlerts: 0, openVulns: 0 },
        }));
        return;
      }
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: svcToken,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    BFF_TOKEN_SECRET: 'bff-item8-distinct-secret-0123456789abcdef012345',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  const tlsHeaders = { 'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json' };
  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'admin', password: 'SuperStrongAdmin!2026' }),
    });
    const { token } = await loginRes.json();
    const authHeaders = { ...tlsHeaders, Authorization: `Bearer ${token}` };

    // 1. Dot-only username on create/patch/password/delete -> 400
    const badCreate = await fetch(`${srv.baseUrl}/api/users`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ username: '...', role: 'analyst', password: 'StrongPassword!2026' }),
    });
    assert.equal(badCreate.status, 400);

    const rawHttpRequest = (method, rawPath, bodyObj = null) =>
      new Promise((resolve, reject) => {
        const u = new URL(srv.baseUrl);
        const bodyStr = bodyObj ? JSON.stringify(bodyObj) : '';
        const req = http.request(
          {
            hostname: u.hostname,
            port: Number(u.port),
            path: rawPath,
            method,
            headers: {
              ...authHeaders,
              ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {}),
            },
          },
          (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
          },
        );
        req.on('error', reject);
        if (bodyStr) req.write(bodyStr);
        req.end();
      });

    for (const seg of ['%2e%2e', '...', '%252e%252e', 'bad%2fuser']) {
      assert.equal(await rawHttpRequest('PATCH', `/api/users/${seg}`, { role: 'viewer' }), 400, `PATCH /api/users/${seg} must return 400`);
      assert.equal(await rawHttpRequest('DELETE', `/api/users/${seg}`), 400, `DELETE /api/users/${seg} must return 400`);
      assert.equal(await rawHttpRequest('PATCH', `/api/events/${seg}`, { action: 'acknowledge' }), 400, `PATCH /api/events/${seg} must return 400`);
      assert.equal(await rawHttpRequest('PATCH', `/api/rules/${seg}`, { enabled: false }), 400, `PATCH /api/rules/${seg} must return 400`);
      assert.equal(await rawHttpRequest('DELETE', `/api/firewall/block/${seg}`), 400, `DELETE /api/firewall/block/${seg} must return 400`);
      assert.equal(await rawHttpRequest('DELETE', `/api/firewall/whitelist/${seg}`), 400, `DELETE /api/firewall/whitelist/${seg} must return 400`);
    }

    // Ensure NONE of those traversal requests reached FastAPI
    assert.equal(forwardedPaths.length, 0);

    // 2. Valid IPv6 address encoded in URL IS allowed and forwarded cleanly
    const okIpv6 = await fetch(`${srv.baseUrl}/api/firewall/block/${encodeURIComponent('2001:db8::1')}`, {
      method: 'DELETE',
      headers: authHeaders,
    });
    assert.equal(okIpv6.status, 200);
    assert.ok(forwardedPaths.includes('DELETE /api/v1/firewall/block/2001%3Adb8%3A%3A1'));
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});

test('Item 10: resolveEnrollmentOrSession handles both BFF session Bearer token and FastAPI enrollment Bearer header without premature 401', async () => {
  const svcToken = 'svc-item10-secret-2026-xyz-01234';
  const seenNonces = new Set();
  const seenSetupAuthModes = [];
  const seenVerifyAuthModes = [];

  const mockFastApi = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf-8');
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/api/v1/auth/login' && req.method === 'POST') {
        res.end(JSON.stringify({ ok: true, token: 'fa-jwt', username: 'analyst1', role: 'analyst', token_version: 4 }));
        return;
      }

      if (req.url === '/api/v1/auth/2fa/setup' && req.method === 'POST') {
        if (req.headers.authorization === 'Bearer fastapi-enroll-header-token') {
          seenSetupAuthModes.push('enrollment_header');
          res.end(JSON.stringify({
            ok: true,
            secret: 'JBSWY3DPEHPK3PXP',
            otpauth_uri: 'otpauth://totp/AppSec:enroll_user?secret=JBSWY3DPEHPK3PXP',
            totp_enabled: false,
            verify_token: 'fastapi-verify-header-token',
          }));
          return;
        }
        const check = verifyBffSignedRequest(req, bodyStr, svcToken, seenNonces, 'current');
        if (check.ok) {
          seenSetupAuthModes.push(`bff:${check.actUser}:${check.actRole}:v${check.actVer}`);
          res.end(JSON.stringify({
            ok: true,
            secret: 'NB2HI4DTHIXS653X',
            otpauth_uri: 'otpauth://totp/AppSec:analyst1?secret=NB2HI4DTHIXS653X',
            totp_enabled: false,
          }));
          return;
        }
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: 'Unauthorized setup' }));
        return;
      }

      if (req.url === '/api/v1/auth/2fa/verify' && req.method === 'POST') {
        if (req.headers.authorization === 'Bearer fastapi-verify-header-token') {
          seenVerifyAuthModes.push('enrollment_header');
          res.end(JSON.stringify({
            ok: true,
            totp_enabled: true,
            recovery_codes: ['1111-2222'],
            username: 'enroll_user',
            role: 'analyst',
            token_version: 2,
          }));
          return;
        }
        const check = verifyBffSignedRequest(req, bodyStr, svcToken, seenNonces, 'current');
        if (check.ok) {
          seenVerifyAuthModes.push(`bff:${check.actUser}:${check.actRole}:v${check.actVer}`);
          res.end(JSON.stringify({
            ok: true,
            totp_enabled: true,
            recovery_codes: ['3333-4444'],
            username: check.actUser,
            role: check.actRole,
            token_version: 5,
          }));
          return;
        }
        res.statusCode = 401;
        res.end(JSON.stringify({ detail: 'Unauthorized verify' }));
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  await new Promise((resolve) => mockFastApi.listen(0, '127.0.0.1', resolve));
  const mockUrl = `http://127.0.0.1:${mockFastApi.address().port}`;
  const srv = await startExpressServer({
    NODE_ENV: 'production',
    FASTAPI_BACKEND_URL: mockUrl,
    FASTAPI_SERVICE_TOKEN: svcToken,
    SOC_ADMIN_PASSWORD: 'SuperStrongAdmin!2026',
    BFF_TOKEN_SECRET: 'bff-item10-distinct-secret-0123456789abcdef01234',
    EXTERNAL_TLS_PROXY: 'true',
    TRUSTED_PROXIES: '127.0.0.1',
  });
  const tlsHeaders = { 'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json' };
  try {
    // 1. Missing Authorization & missing body token -> 401
    const unauthRes = await fetch(`${srv.baseUrl}/api/auth/2fa/setup`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(unauthRes.status, 401);

    // 2. Branch A: FastAPI enrollment/verify tokens sent via Authorization: Bearer header
    const enrollSetup = await fetch(`${srv.baseUrl}/api/auth/2fa/setup`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: 'Bearer fastapi-enroll-header-token' },
      body: JSON.stringify({}),
    });
    assert.equal(enrollSetup.status, 200);
    const enrollSetupJson = await enrollSetup.json();
    assert.equal(enrollSetupJson.secret, 'JBSWY3DPEHPK3PXP');
    assert.equal(enrollSetupJson.verifyToken, 'fastapi-verify-header-token');

    const enrollVerify = await fetch(`${srv.baseUrl}/api/auth/2fa/verify`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: 'Bearer fastapi-verify-header-token' },
      body: JSON.stringify({ code: '123456' }),
    });
    assert.equal(enrollVerify.status, 200);
    const enrollVerifyJson = await enrollVerify.json();
    assert.equal(enrollVerifyJson.totpEnabled, true);
    assert.ok(enrollVerifyJson.token);

    // 3. Branch B: Active BFF session Bearer token -> signed X-BFF-* + X-Acting-* headers
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify({ username: 'analyst1', password: 'StrongPassword!2026' }),
    });
    assert.equal(loginRes.status, 200);
    const { token: bffToken } = await loginRes.json();

    const sessionSetup = await fetch(`${srv.baseUrl}/api/auth/2fa/setup`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: `Bearer ${bffToken}` },
      body: JSON.stringify({}),
    });
    assert.equal(sessionSetup.status, 200);
    const sessionSetupJson = await sessionSetup.json();
    assert.equal(sessionSetupJson.secret, 'NB2HI4DTHIXS653X');

    const sessionVerify = await fetch(`${srv.baseUrl}/api/auth/2fa/verify`, {
      method: 'POST',
      headers: { ...tlsHeaders, Authorization: `Bearer ${bffToken}` },
      body: JSON.stringify({ code: '654321' }),
    });
    assert.equal(sessionVerify.status, 200);
    const sessionVerifyJson = await sessionVerify.json();
    assert.equal(sessionVerifyJson.token_version, 5);

    assert.deepEqual(seenSetupAuthModes, ['enrollment_header', 'bff:analyst1:analyst:v4']);
    assert.deepEqual(seenVerifyAuthModes, ['enrollment_header', 'bff:analyst1:analyst:v4']);
  } finally {
    await srv.stop();
    mockFastApi.closeAllConnections?.();
    await new Promise((r) => mockFastApi.close(r));
  }
});
