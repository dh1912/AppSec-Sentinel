import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import type { Request } from 'express';

export const PORT = Number(process.env.PORT || 3000);
export const IS_PRODUCTION = process.env.NODE_ENV === 'production';
export const IS_MANAGED_CLOUD_RUN = Boolean(process.env.K_SERVICE);
export const DATA_DIR = path.resolve(process.env.SENTINEL_DATA_DIR || path.join(process.cwd(), '.data'));
export const STATE_FILE = path.join(DATA_DIR, 'sentinel-state.json');
export const AUTH_FILE = path.join(DATA_DIR, 'sentinel-auth.json');
export const BOOTSTRAP_FILE = path.join(DATA_DIR, 'sentinel-bootstrap.json');
export const REVOKED_TOKENS_FILE = path.join(DATA_DIR, 'sentinel-revoked.json');

export const TLS_CERT_PATH = (process.env.TLS_CERT_PATH || '').trim();
export const TLS_KEY_PATH = (process.env.TLS_KEY_PATH || '').trim();
export const EXTERNAL_TLS_PROXY = process.env.EXTERNAL_TLS_PROXY === 'true';
export const ALLOW_INTERNAL_HTTP_BACKEND = process.env.ALLOW_INTERNAL_HTTP_BACKEND === 'true';
export const PUBLIC_WS_ORIGIN = (process.env.PUBLIC_WS_ORIGIN || '').trim();

export const INSECURE_PASSWORDS = new Set([
  '',
  'admin',
  '123456',
  'password',
  'changeme',
  'sentinel_dev_password',
  'replace_me',
]);

export const TOKEN_KEY_FILE = path.join(DATA_DIR, 'sentinel-token.key');
export const BFF_TOKEN_KEY_FILE = path.join(DATA_DIR, 'sentinel-bff-token.key');
export const scryptAsync = promisify(crypto.scrypt);

export const ENV_ADMIN_PASSWORD = (process.env.SOC_ADMIN_PASSWORD || '').trim();
export const ENV_TOKEN_SECRET = (process.env.SOC_TOKEN_SECRET || '').trim();
export const ENV_TOKEN_SECRET_PREVIOUS = (process.env.SOC_TOKEN_SECRET_PREVIOUS || '').trim();
export const TOKEN_KEY_ID = (process.env.SOC_TOKEN_KEY_ID || 'current').trim() || 'current';
export const ENV_BFF_TOKEN_SECRET = (process.env.BFF_TOKEN_SECRET || '').trim();
export const ENV_BFF_TOKEN_SECRET_PREVIOUS = (process.env.BFF_TOKEN_SECRET_PREVIOUS || '').trim();
export const BFF_TOKEN_KEY_ID = (process.env.BFF_TOKEN_KEY_ID || 'current').trim() || 'current';
export const ENV_BOOTSTRAP_TOKEN = (process.env.SOC_BOOTSTRAP_TOKEN || '').trim();
export const FASTAPI_SERVICE_TOKEN = (process.env.FASTAPI_SERVICE_TOKEN || '').trim();
export const FASTAPI_SERVICE_KEY_ID = (process.env.FASTAPI_SERVICE_KEY_ID || 'current').trim() || 'current';
export const FASTAPI_BACKEND_URL = (() => {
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
export const TRUSTED_PROXY_LIST = (process.env.TRUSTED_PROXIES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

function loadOrCreateSecretFile(envValue: string, keyFile: string): string {
  if (envValue) return envValue;
  try {
    if (fs.existsSync(keyFile)) {
      const existing = fs.readFileSync(keyFile, 'utf-8').trim();
      if (existing.length >= 64) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${keyFile}.tmp`;
    fs.writeFileSync(tmp, generated, { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmp, keyFile);
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

export const TOKEN_SECRET = loadOrCreateSecretFile(ENV_TOKEN_SECRET, TOKEN_KEY_FILE);
export const BFF_TOKEN_SECRET = loadOrCreateSecretFile(ENV_BFF_TOKEN_SECRET, BFF_TOKEN_KEY_FILE);
let activeBootstrapTokenHash: string | null = null;

export function initControlledProductionBootstrap(): void {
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

export function verifyBootstrapToken(candidate: string): boolean {
  if (!activeBootstrapTokenHash || !candidate) return false;
  const candidateHash = crypto.createHash('sha256').update(candidate, 'utf-8').digest();
  const expectedHash = Buffer.from(activeBootstrapTokenHash, 'hex');
  if (candidateHash.length !== expectedHash.length) return false;
  return crypto.timingSafeEqual(candidateHash, expectedHash);
}

export function clearBootstrapToken(): void {
  activeBootstrapTokenHash = null;
  try {
    if (fs.existsSync(BOOTSTRAP_FILE)) {
      fs.unlinkSync(BOOTSTRAP_FILE);
    }
  } catch {
    // Ignore cleanup errors
  }
}

export function verifyDevBootstrapToken(candidate: string): boolean {
  if (!ENV_BOOTSTRAP_TOKEN || !candidate) return false;
  const a = crypto.createHash('sha256').update(candidate, 'utf-8').digest();
  const b = crypto.createHash('sha256').update(ENV_BOOTSTRAP_TOKEN, 'utf-8').digest();
  return crypto.timingSafeEqual(a, b);
}

export class PersistenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PersistenceError';
  }
}

export function hasDirectTlsCertificates(): boolean {
  return Boolean(
    TLS_CERT_PATH &&
      TLS_KEY_PATH &&
      fs.existsSync(TLS_CERT_PATH) &&
      fs.existsSync(TLS_KEY_PATH) &&
      fs.statSync(TLS_CERT_PATH).isFile() &&
      fs.statSync(TLS_KEY_PATH).isFile(),
  );
}

export const DIRECT_TLS_CONFIGURED = hasDirectTlsCertificates();

export function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1';
  } catch {
    return false;
  }
}

export function validateExpressStartupSecurity(): void {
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

  if (ENV_BFF_TOKEN_SECRET) {
    if (ENV_BFF_TOKEN_SECRET.length < 32) {
      throw new Error(
        'Production startup aborted: BFF_TOKEN_SECRET must be >= 32 characters.',
      );
    }
  } else if (FASTAPI_BACKEND_URL) {
    throw new Error(
      'Production startup aborted: BFF_TOKEN_SECRET must be configured (>= 32 characters, distinct from SOC_TOKEN_SECRET) when FASTAPI_BACKEND_URL is enabled.',
    );
  }

  if (ENV_TOKEN_SECRET && ENV_TOKEN_SECRET.length < 32) {
    throw new Error(
      'Production startup aborted: SOC_TOKEN_SECRET must be >= 32 characters.',
    );
  }

  if (ENV_BFF_TOKEN_SECRET && ENV_TOKEN_SECRET && ENV_BFF_TOKEN_SECRET === ENV_TOKEN_SECRET) {
    throw new Error(
      'Production startup aborted: BFF_TOKEN_SECRET must be distinct from SOC_TOKEN_SECRET.',
    );
  }

  if (ENV_BFF_TOKEN_SECRET_PREVIOUS) {
    if (ENV_BFF_TOKEN_SECRET_PREVIOUS.length < 32) {
      throw new Error(
        'Production startup aborted: BFF_TOKEN_SECRET_PREVIOUS must be >= 32 characters when configured.',
      );
    }
    if (ENV_TOKEN_SECRET && ENV_BFF_TOKEN_SECRET_PREVIOUS === ENV_TOKEN_SECRET) {
      throw new Error(
        'Production startup aborted: BFF_TOKEN_SECRET_PREVIOUS must be distinct from SOC_TOKEN_SECRET.',
      );
    }
  }

  if (ENV_BOOTSTRAP_TOKEN) {
    if (INSECURE_PASSWORDS.has(ENV_BOOTSTRAP_TOKEN.toLowerCase()) || ENV_BOOTSTRAP_TOKEN.length < 16) {
      throw new Error(
        'Production startup aborted: SOC_BOOTSTRAP_TOKEN must be >= 16 characters and non-default.',
      );
    }
  }

  if (FASTAPI_SERVICE_TOKEN) {
    if (INSECURE_PASSWORDS.has(FASTAPI_SERVICE_TOKEN.toLowerCase()) || FASTAPI_SERVICE_TOKEN.length < 16) {
      throw new Error(
        'Production startup aborted: FASTAPI_SERVICE_TOKEN must be >= 16 characters and non-default when configured.',
      );
    }
  }

  if ((TLS_CERT_PATH && !TLS_KEY_PATH) || (!TLS_CERT_PATH && TLS_KEY_PATH)) {
    throw new Error('Production startup aborted: both TLS_CERT_PATH and TLS_KEY_PATH must be provided together.');
  }
  if (TLS_CERT_PATH && TLS_KEY_PATH && !DIRECT_TLS_CONFIGURED) {
    throw new Error('Production startup aborted: TLS_CERT_PATH or TLS_KEY_PATH file does not exist.');
  }

  if (!DIRECT_TLS_CONFIGURED && !EXTERNAL_TLS_PROXY && !IS_MANAGED_CLOUD_RUN) {
    throw new Error(
      'Production startup aborted: TLS_CERT_PATH/TLS_KEY_PATH or EXTERNAL_TLS_PROXY=true (with TRUSTED_PROXIES) must be configured in production.',
    );
  }
  if (!DIRECT_TLS_CONFIGURED && EXTERNAL_TLS_PROXY && TRUSTED_PROXY_LIST.length === 0) {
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

export interface AdminCredentialRecord {
  salt: string;
  hash: string;
  updatedAt: string;
}

let memoryClaimedCredential: AdminCredentialRecord | null = null;

export function loadClaimedAdminCredential(): AdminCredentialRecord | null {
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

export async function saveClaimedAdminCredential(password: string): Promise<void> {
  const salt = crypto.randomBytes(16).toString('base64');
  const derived = (await scryptAsync(password, Buffer.from(salt, 'base64'), 32)) as Buffer;
  const hash = derived.toString('base64');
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

export async function verifyPasswordConstantTime(
  input: string,
  envPass: string,
  stored: AdminCredentialRecord | null,
): Promise<boolean> {
  if (envPass) {
    const aDigest = crypto.createHash('sha256').update(input, 'utf-8').digest();
    const bDigest = crypto.createHash('sha256').update(envPass, 'utf-8').digest();
    return crypto.timingSafeEqual(aDigest, bDigest);
  }
  if (!stored) return false;
  const derived = (await scryptAsync(input, Buffer.from(stored.salt, 'base64'), 32)) as Buffer;
  const expected = Buffer.from(stored.hash, 'base64');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}


export function redactSensitiveText(raw: string): string {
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

export const trustedBlockList = new net.BlockList();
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

export function normalizeRemoteIp(raw: string | undefined): string {
  const value = (raw || '127.0.0.1').trim();
  return value.startsWith('::ffff:') ? value.slice(7) : value;
}

export function isTrustedProxyIp(ip: string): boolean {
  const family = net.isIPv6(ip) ? 'ipv6' : net.isIPv4(ip) ? 'ipv4' : null;
  if (!family) return false;
  return trustedBlockList.check(ip, family);
}

export function resolveTrustedIp(req: Request): string {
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

export function isRequestHttps(req: Request): boolean {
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


