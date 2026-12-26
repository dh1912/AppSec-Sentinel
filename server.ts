import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import type {
  AttackEvent,
  AttackType,
  EnforcementLayer,
  FimFileEntry,
  SentinelSnapshot,
} from './src/types.ts';
import { createInitialState, formatClock } from './server/seed/simulationData.ts';
import {
  ALLOW_INTERNAL_HTTP_BACKEND,
  AUTH_FILE,
  BOOTSTRAP_FILE,
  DATA_DIR,
  DIRECT_TLS_CONFIGURED,
  ENV_ADMIN_PASSWORD,
  ENV_BOOTSTRAP_TOKEN,
  EXTERNAL_TLS_PROXY,
  FASTAPI_BACKEND_URL,
  FASTAPI_SERVICE_KEY_ID,
  FASTAPI_SERVICE_TOKEN,
  IS_MANAGED_CLOUD_RUN,
  INSECURE_PASSWORDS,
  IS_PRODUCTION,
  PersistenceError,
  PORT,
  PUBLIC_WS_ORIGIN,
  STATE_FILE,
  TLS_CERT_PATH,
  TLS_KEY_PATH,
  clearBootstrapToken,
  initControlledProductionBootstrap,
  isRequestHttps,
  isTrustedProxyIp,
  loadClaimedAdminCredential,
  normalizeRemoteIp,
  redactSensitiveText,
  resolveTrustedIp,
  saveClaimedAdminCredential,
  validateExpressStartupSecurity,
  verifyBootstrapToken,
  verifyDevBootstrapToken,
  verifyPasswordConstantTime,
} from './server/config.ts';
import { signBffRequest } from './server/bffSigning.ts';
import type { ActingUser } from './server/routes/types.ts';
import { registerAuthRoutes } from './server/routes/auth.ts';
import { registerEventRoutes } from './server/routes/events.ts';
import { registerFirewallRoutes } from './server/routes/firewall.ts';
import { registerFimVulnRoutes } from './server/routes/fimVuln.ts';
import { registerMiscRoutes } from './server/routes/misc.ts';
import { registerUserRoutes } from './server/routes/users.ts';
import { resetSimulationState } from './server/simulation.ts';
import {
  type RbacRole,
  VALID_RBAC_ROLES,
  asyncHandler,
  checkRateLimit,
  issueBearerToken,
  pruneRevokedTokens,
  requireAdmin,
  requireAnalyst,
  requireAuth,
  revokedTokens,
  verifyBearerToken,
} from './server/rbac.ts';
import { broadcast, sseClients } from './server/sse.ts';
import {
  applyBlockIp,
  computeSnapshot,
  expireBlockedIps,
  generateUniqueId,
  ingestDetection,
  isWhitelisted,
  minutesFromNowIso,
  saveState,
  sha256,
  slidingWindows,
  state,
} from './server/simulation.ts';


export class BackendUnavailableError extends Error {
  readonly backendUnavailable = true;
  constructor(message = 'Backend không khả dụng.') {
    super(message);
    this.name = 'BackendUnavailableError';
  }
}

let activeDataMode: 'simulation' | 'fastapi' = FASTAPI_BACKEND_URL ? 'fastapi' : 'simulation';
let cachedFastApiToken: string | null = null;
let tokenRefreshPromise: Promise<string> | null = null;
let fastApiWs: WebSocket | null = null;
let wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
let wsReconnectAttempt = 0;
let wsConnecting = false;
let snapshotDebounceTimer: ReturnType<typeof setTimeout> | null = null;
let snapshotBroadcastInFlight = false;
let snapshotBroadcastPending = false;
let lastSnapshotBroadcastAt = 0;

function buildFastApiWsUrl(ticket: string): string {
  const parsed = new URL(FASTAPI_BACKEND_URL);
  const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${wsProto}//${parsed.host}/ws/alerts?ticket=${encodeURIComponent(ticket)}`;
}

function scheduleFastApiSnapshotBroadcast(): void {
  if (sseClients.size === 0 || activeDataMode !== 'fastapi') return;
  if (snapshotDebounceTimer) return;
  const elapsed = Date.now() - lastSnapshotBroadcastAt;
  const delayMs = elapsed >= 1500 ? 50 : 1500 - elapsed;
  snapshotDebounceTimer = setTimeout(async () => {
    snapshotDebounceTimer = null;
    if (sseClients.size === 0 || activeDataMode !== 'fastapi') return;
    if (snapshotBroadcastInFlight) {
      snapshotBroadcastPending = true;
      return;
    }
    snapshotBroadcastInFlight = true;
    try {
      const snap = await resolveCurrentSnapshot();
      lastSnapshotBroadcastAt = Date.now();
      broadcast('snapshot', snap);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Backend không khả dụng.';
      broadcast('backend_error', { error: msg, backendUnavailable: true });
    } finally {
      snapshotBroadcastInFlight = false;
      if (snapshotBroadcastPending) {
        snapshotBroadcastPending = false;
        scheduleFastApiSnapshotBroadcast();
      }
    }
  }, delayMs);
}

function stopFastApiWsBridge(): void {
  if (wsReconnectTimer) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  if (snapshotDebounceTimer) {
    clearTimeout(snapshotDebounceTimer);
    snapshotDebounceTimer = null;
  }
  snapshotBroadcastPending = false;
  wsConnecting = false;
  wsReconnectAttempt = 0;
  if (fastApiWs) {
    const target = fastApiWs;
    fastApiWs = null;
    try {
      target.close();
    } catch {
      // Ignore close error
    }
  }
}

function scheduleFastApiWsReconnect(): void {
  if (wsReconnectTimer || activeDataMode !== 'fastapi' || !FASTAPI_BACKEND_URL || sseClients.size === 0) {
    return;
  }
  const delayMs = Math.min(15_000, 1000 * 2 ** Math.min(wsReconnectAttempt, 4));
  wsReconnectTimer = setTimeout(() => {
    wsReconnectTimer = null;
    void ensureFastApiWsBridge();
  }, delayMs);
}

async function ensureFastApiWsBridge(): Promise<void> {
  if (activeDataMode !== 'fastapi' || !FASTAPI_BACKEND_URL || sseClients.size === 0) {
    return;
  }
  if (
    wsConnecting ||
    (fastApiWs && (fastApiWs.readyState === WebSocket.OPEN || fastApiWs.readyState === WebSocket.CONNECTING))
  ) {
    return;
  }

  wsConnecting = true;
  try {
    const ticketResp = await callFastApi('/api/v1/auth/ws-ticket', { method: 'POST' });
    if (!ticketResp.ok) {
      throw new Error(`ws-ticket HTTP ${ticketResp.status}`);
    }
    const ticketData = (await ticketResp.json()) as { ticket?: string };
    if (!ticketData.ticket) {
      throw new Error('ws-ticket missing ticket');
    }

    const ws = new WebSocket(buildFastApiWsUrl(ticketData.ticket));
    fastApiWs = ws;

    ws.addEventListener('open', () => {
      wsConnecting = false;
      wsReconnectAttempt = 0;
    });

    ws.addEventListener('message', (ev) => {
      try {
        const parsed = typeof ev.data === 'string' ? JSON.parse(ev.data) : ev.data;
        broadcast('alert', parsed);
      } catch {
        // Ignore unparseable WS frame
      }
      scheduleFastApiSnapshotBroadcast();
    });

    const handleDisconnect = () => {
      wsConnecting = false;
      if (fastApiWs === ws) {
        fastApiWs = null;
      }
      wsReconnectAttempt = Math.min(wsReconnectAttempt + 1, 5);
      scheduleFastApiWsReconnect();
    };

    ws.addEventListener('close', handleDisconnect);
    ws.addEventListener('error', handleDisconnect);
  } catch (err) {
    wsConnecting = false;
    wsReconnectAttempt = Math.min(wsReconnectAttempt + 1, 5);
    console.warn('[WS-BRIDGE] FastAPI WebSocket bridge reconnect scheduled:', err instanceof Error ? err.message : err);
    scheduleFastApiWsReconnect();
  }
}


async function callFastApi(
  apiPath: string,
  init: RequestInit = {},
  actingUser?: ActingUser,
): Promise<globalThis.Response> {
  if (!FASTAPI_BACKEND_URL) {
    throw new Error('FASTAPI_BACKEND_URL chưa được cấu hình.');
  }
  const fastApiPassword = (process.env.FASTAPI_ADMIN_PASSWORD || ENV_ADMIN_PASSWORD).trim();
  const ensureToken = async (forceRefresh = false): Promise<string> => {
    if (cachedFastApiToken && !forceRefresh) return cachedFastApiToken;
    if (tokenRefreshPromise) return tokenRefreshPromise;
    if (!fastApiPassword) {
      throw new Error('Thiếu FASTAPI_ADMIN_PASSWORD hoặc FASTAPI_SERVICE_TOKEN để xác thực với backend FastAPI.');
    }
    tokenRefreshPromise = (async () => {
      const loginRes = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: fastApiPassword }),
      });
      if (!loginRes.ok) {
        throw new Error(`Không thể xác thực với FastAPI (${loginRes.status}).`);
      }
      const loginJson = (await loginRes.json()) as { token?: string };
      cachedFastApiToken = loginJson.token || '';
      return cachedFastApiToken;
    })();
    try {
      return await tokenRefreshPromise;
    } finally {
      tokenRefreshPromise = null;
    }
  };

  let token = FASTAPI_SERVICE_TOKEN ? '' : await ensureToken(false);
  const rawBodyBuf =
    typeof init.body === 'string'
      ? Buffer.from(init.body, 'utf8')
      : init.body instanceof Uint8Array
        ? Buffer.from(init.body)
        : init.body instanceof ArrayBuffer
          ? Buffer.from(init.body)
          : Buffer.alloc(0);
  const bodySha256Hex = crypto.createHash('sha256').update(rawBodyBuf).digest('hex');

  const send = (bearer: string) => {
    const headers: Record<string, string> = {
      ...((init.headers as Record<string, string> | undefined) || {}),
    };
    delete headers['X-Service-Token'];
    delete headers['x-service-token'];
    if (FASTAPI_SERVICE_TOKEN) {
      const actingSub = (actingUser?.sub || 'express-ws-bridge').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'express-ws-bridge';
      const actingRole: RbacRole = actingUser?.role && VALID_RBAC_ROLES.has(actingUser.role) ? actingUser.role : 'viewer';
      const actingVer =
        typeof actingUser?.ver === 'number' && Number.isInteger(actingUser.ver) && actingUser.ver >= 1
          ? actingUser.ver
          : 1;
      const ts = Math.floor(Date.now() / 1000);
      const nonce = crypto.randomBytes(16).toString('hex');
      const method = (init.method || 'GET').toUpperCase();
      const sig = signBffRequest({
        serviceToken: FASTAPI_SERVICE_TOKEN,
        method,
        pathWithQuery: apiPath,
        bodySha256Hex,
        timestamp: ts,
        nonce,
        actingUser: actingSub,
        actingRole,
        actingVer,
        keyId: FASTAPI_SERVICE_KEY_ID,
      });
      headers['X-BFF-Key-Id'] = FASTAPI_SERVICE_KEY_ID;
      headers['X-BFF-Timestamp'] = String(ts);
      headers['X-BFF-Nonce'] = nonce;
      headers['X-BFF-Signature'] = sig;
      headers['X-Acting-User'] = actingSub;
      headers['X-Acting-Role'] = actingRole;
      headers['X-Acting-Ver'] = String(actingVer);
    }
    if (actingUser?.clientIp && !headers['X-Forwarded-For'] && !headers['x-forwarded-for']) {
      headers['X-Forwarded-For'] = actingUser.clientIp;
    }
    if (actingUser?.clientIp && !headers['X-Real-IP'] && !headers['x-real-ip']) {
      headers['X-Real-IP'] = actingUser.clientIp;
    }
    if (bearer) {
      headers.Authorization = `Bearer ${bearer}`;
    }
    return fetch(`${FASTAPI_BACKEND_URL}${apiPath}`, {
      ...init,
      headers,
    });
  };

  let resp = await send(token);
  if (resp.status === 401 && fastApiPassword) {
    cachedFastApiToken = '';
    token = await ensureToken(true);
    resp = await send(token);
  }
  for (let attempt = 0; attempt < 2 && resp.status === 429; attempt += 1) {
    const retryAfterSec = Number(resp.headers.get('retry-after') || '');
    const delayMs =
      Number.isFinite(retryAfterSec) && retryAfterSec > 0
        ? Math.min(2000, Math.max(100, retryAfterSec * 1000))
        : 200 * (attempt + 1);
    await new Promise((r) => setTimeout(r, delayMs));
    resp = await send(token);
  }
  return resp;
}

async function resolveCurrentSnapshot(actingUser?: ActingUser): Promise<SentinelSnapshot> {
  if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
    let resp: globalThis.Response;
    try {
      resp = await callFastApi('/api/v1/snapshot', {}, actingUser);
    } catch {
      throw new BackendUnavailableError('Backend không khả dụng.');
    }
    if (!resp.ok) {
      throw new BackendUnavailableError(`Backend không khả dụng (HTTP ${resp.status}).`);
    }
    const live = (await resp.json()) as SentinelSnapshot;
    return {
      ...live,
      dataSourceMode: 'fastapi',
      fastapiConfigured: true,
      roadmap: state.roadmap,
    };
  }
  return computeSnapshot();
}

async function startServer() {
  validateExpressStartupSecurity();

  const app = express();
  app.disable('x-powered-by');
  const connectSrc = ["'self'", ...(PUBLIC_WS_ORIGIN ? [PUBLIC_WS_ORIGIN] : [])];
  app.use(
    helmet({
      frameguard: IS_PRODUCTION ? { action: 'deny' } : false,
      referrerPolicy: { policy: 'no-referrer' },
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: IS_PRODUCTION ? ["'self'"] : ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc,
          objectSrc: ["'none'"],
          frameAncestors: IS_PRODUCTION ? ["'none'"] : null,
        },
      },
    }),
  );
  app.use(express.json({ limit: '256kb' }));



  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    if (IS_PRODUCTION && req.path !== '/health' && !DIRECT_TLS_CONFIGURED && !isRequestHttps(req)) {
      res.status(403).json({
        error: 'Môi trường production yêu cầu kết nối HTTPS cho thông tin xác thực và API quản trị.',
      });
      return;
    }
    const clientIp = resolveTrustedIp(req);
    if (!checkRateLimit(`api:${clientIp}`, 180)) {
      res.status(429).json({ error: 'Vượt quá giới hạn tần suất yêu cầu (Rate limit).' });
      return;
    }
    next();
  });

  const getActingUser = (req: Request): ActingUser | undefined => {
    const p = (req as Request & { authPayload?: { sub: string; role: RbacRole; ver?: number } }).authPayload;
    return p ? { sub: p.sub, role: p.role, ver: p.ver, clientIp: resolveTrustedIp(req) } : undefined;
  };

  const routeCtx = {
    app,
    getActiveDataMode: () => activeDataMode,
    setActiveDataMode: (mode: 'simulation' | 'fastapi') => {
      activeDataMode = mode;
    },
    getActingUser,
    callFastApi,
    resolveCurrentSnapshot,
    ensureFastApiWsBridge,
    stopFastApiWsBridge,
    resetSimulationState,
  };
  registerAuthRoutes(routeCtx);
  registerEventRoutes(routeCtx);
  registerFirewallRoutes(routeCtx);
  registerFimVulnRoutes(routeCtx);
  registerMiscRoutes(routeCtx);
  registerUserRoutes(routeCtx);

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof BackendUnavailableError) {
      res.status(503).json({ error: err.message, backendUnavailable: true });
      return;
    }
    if (err instanceof PersistenceError) {
      res.status(500).json({ error: err.message });
      return;
    }
    console.error('[EXPRESS] Unhandled route error:', err);
    res.status(500).json({ error: 'Lỗi nội bộ máy chủ.' });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  if (IS_PRODUCTION && DIRECT_TLS_CONFIGURED) {
    const cert = fs.readFileSync(TLS_CERT_PATH);
    const key = fs.readFileSync(TLS_KEY_PATH);
    https.createServer({ cert, key }, app).listen(PORT, '0.0.0.0', () => {
      console.log(`AppSec Sentinel HTTPS server listening on https://0.0.0.0:${PORT}`);
    });
  } else {
    http.createServer(app).listen(PORT, '0.0.0.0', () => {
      console.log(`AppSec Sentinel server listening on http://0.0.0.0:${PORT}`);
    });
  }
}

startServer();
