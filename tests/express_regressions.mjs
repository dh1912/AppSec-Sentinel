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
        res.end(JSON.stringify({ ok: true, token: 'mock-fastapi-jwt' }));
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
