import crypto from 'node:crypto';
import fs from 'node:fs';
import type { NextFunction, Request, Response } from 'express';
import {
  BFF_TOKEN_KEY_ID,
  BFF_TOKEN_SECRET,
  DATA_DIR,
  ENV_BFF_TOKEN_SECRET_PREVIOUS,
  REVOKED_TOKENS_FILE,
} from './config.ts';

export type RbacRole = 'viewer' | 'analyst' | 'admin';

export const BFF_TOKEN_ISSUER = 'appsec-sentinel-bff';
export const BFF_TOKEN_AUDIENCE = 'appsec-sentinel-bff';
export const MAX_REVOKED_TOKENS = 4096;
export const MAX_RATE_BUCKETS = 4096;
export const revokedTokens = new Map<string, number>();
export const VALID_RBAC_ROLES = new Set<RbacRole>(['viewer', 'analyst', 'admin']);
export const rateBuckets = new Map<string, number[]>();

export const USERNAME_RE = /^(?!\.+$)[a-zA-Z0-9._-]{2,64}$/;

export function safePathSegment(
  raw: unknown,
  opts?: { allowIpv6?: boolean; maxLength?: number },
): string | null {
  if (typeof raw !== 'string') return null;
  const clean = raw.trim();
  const maxLen = opts?.maxLength ?? 128;
  if (!clean || clean.length > maxLen) return null;
  if (clean === '.' || clean === '..' || /^\.+$/.test(clean)) return null;
  if (clean.includes('/') || clean.includes('\\') || clean.includes('%') || clean.includes('\0')) {
    return null;
  }
  const allowedRe = opts?.allowIpv6 ? /^[A-Za-z0-9._:-]+$/ : /^[A-Za-z0-9._-]+$/;
  if (!allowedRe.test(clean)) return null;
  return clean;
}

function loadRevokedTokens(): void {
  try {
    if (!fs.existsSync(REVOKED_TOKENS_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(REVOKED_TOKENS_FILE, 'utf-8')) as Record<string, unknown>;
    const nowSec = Math.floor(Date.now() / 1000);
    if (raw && typeof raw === 'object') {
      for (const [jti, exp] of Object.entries(raw)) {
        if (typeof jti === 'string' && typeof exp === 'number' && exp > nowSec) {
          revokedTokens.set(jti, exp);
        }
      }
    }
  } catch {
    // Ignore corrupted revocation file on startup; fail-closed on full writes
  }
}

function persistRevokedTokens(): boolean {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const obj: Record<string, number> = {};
    for (const [jti, exp] of revokedTokens) {
      obj[jti] = exp;
    }
    const tmp = `${REVOKED_TOKENS_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj), { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmp, REVOKED_TOKENS_FILE);
    return true;
  } catch {
    return false;
  }
}

loadRevokedTokens();

export function pruneRevokedTokens(nowSec = Math.floor(Date.now() / 1000)): void {
  for (const [jti, exp] of revokedTokens) {
    if (exp <= nowSec) revokedTokens.delete(jti);
  }
}

export function tryRevokeToken(jti: string, exp: number, nowSec = Math.floor(Date.now() / 1000)): boolean {
  pruneRevokedTokens(nowSec);
  if (!jti) return false;
  if (!revokedTokens.has(jti) && revokedTokens.size >= MAX_REVOKED_TOKENS) {
    return false;
  }
  revokedTokens.set(jti, exp);
  persistRevokedTokens();
  return true;
}

function verifySignatureWithSecret(encodedPayload: string, sigB64: string, secret: string): boolean {
  if (!secret) return false;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(encodedPayload, 'ascii')
    .digest();
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return false;
  }
  return providedSig.length === expectedSig.length && crypto.timingSafeEqual(providedSig, expectedSig);
}

export function issueBearerToken(
  subject: string,
  role: RbacRole,
  ttlSeconds = 28800,
  tokenVersion = 1,
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const safeVer = Number.isInteger(tokenVersion) && tokenVersion >= 1 ? tokenVersion : 1;
  const payload = {
    sub: subject,
    role,
    ver: safeVer,
    iss: BFF_TOKEN_ISSUER,
    aud: BFF_TOKEN_AUDIENCE,
    kid: BFF_TOKEN_KEY_ID,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
    jti: crypto.randomBytes(12).toString('hex'),
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', BFF_TOKEN_SECRET)
    .update(encodedPayload, 'ascii')
    .digest('base64url');
  return `${encodedPayload}.${signature}`;
}

export function verifyBearerToken(
  token: string,
  opts?: { previousSecrets?: string[] },
): { sub: string; role: RbacRole; ver: number; exp: number; jti: string; iss: string; aud: string; kid: string } | null {
  if (!token || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, sigB64] = parts;
  const candidates = [
    BFF_TOKEN_SECRET,
    ...(opts?.previousSecrets ?? (ENV_BFF_TOKEN_SECRET_PREVIOUS ? [ENV_BFF_TOKEN_SECRET_PREVIOUS] : [])),
  ];
  const sigValid = candidates.some((secret) => verifySignatureWithSecret(encodedPayload, sigB64, secret));
  if (!sigValid) return null;
  try {
    const decoded = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf-8')) as {
      sub?: unknown;
      role?: unknown;
      ver?: unknown;
      exp?: unknown;
      jti?: unknown;
      iss?: unknown;
      aud?: unknown;
      kid?: unknown;
    };
    const roleVal = String(decoded.role || '');
    const nowSec = Math.floor(Date.now() / 1000);
    if (decoded.iss !== BFF_TOKEN_ISSUER) return null;
    if (decoded.aud !== BFF_TOKEN_AUDIENCE) return null;
    if (typeof decoded.kid !== 'string' || !decoded.kid.trim()) return null;
    if (typeof decoded.ver !== 'number' || !Number.isInteger(decoded.ver) || decoded.ver < 1) return null;
    if (
      typeof decoded.sub !== 'string' ||
      !decoded.sub ||
      !VALID_RBAC_ROLES.has(roleVal as RbacRole) ||
      typeof decoded.exp !== 'number' ||
      decoded.exp <= nowSec ||
      typeof decoded.jti !== 'string' ||
      !decoded.jti ||
      revokedTokens.has(decoded.jti)
    ) {
      return null;
    }
    return {
      sub: decoded.sub,
      role: roleVal as RbacRole,
      ver: decoded.ver,
      exp: decoded.exp,
      jti: decoded.jti,
      iss: decoded.iss,
      aud: decoded.aud,
      kid: decoded.kid.trim(),
    };
  } catch {
    return null;
  }
}

export function pruneRateBuckets(now = Date.now()): void {
  const cutoff = now - 60_000;
  for (const [key, timestamps] of rateBuckets) {
    const fresh = timestamps.filter((t) => t >= cutoff);
    if (fresh.length === 0) {
      rateBuckets.delete(key);
    } else if (fresh.length !== timestamps.length) {
      rateBuckets.set(key, fresh);
    }
  }
  if (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const excess = rateBuckets.size - MAX_RATE_BUCKETS + 1;
    let removed = 0;
    for (const key of rateBuckets.keys()) {
      rateBuckets.delete(key);
      removed += 1;
      if (removed >= excess) break;
    }
  }
}

export function checkRateLimit(bucketKey: string, limitPerMin: number): boolean {
  const now = Date.now();
  pruneRateBuckets(now);
  const cutoff = now - 60_000;
  const recent = (rateBuckets.get(bucketKey) || []).filter((t) => t >= cutoff);
  if (recent.length >= limitPerMin) {
    rateBuckets.set(bucketKey, recent);
    return false;
  }
  recent.push(now);
  rateBuckets.set(bucketKey, recent);
  return true;
}

export const asyncHandler =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };

export const requireAuth = (req: Request, res: Response, next: () => void) => {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Yêu cầu xác thực Bearer token hợp lệ.' });
    return;
  }
  const token = header.slice(7).trim();
  const claims = verifyBearerToken(token);
  if (!claims) {
    res.status(401).json({ error: 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.' });
    return;
  }
  (req as Request & { authPayload?: { sub: string; role: RbacRole; jti: string; exp: number } }).authPayload = claims;
  next();
};

export const requireRole = (...allowedRoles: RbacRole[]) => [
  requireAuth,
  (req: Request, res: Response, next: () => void) => {
    const user = (req as Request & { authPayload?: { sub: string; role: RbacRole } }).authPayload;
    if (!user || !allowedRoles.includes(user.role)) {
      res.status(403).json({
        error: `Không đủ quyền RBAC cho thao tác này (yêu cầu: ${allowedRoles.join('/')}).`,
      });
      return;
    }
    next();
  },
];

export const requireAdmin = requireRole('admin');
export const requireAnalyst = requireRole('analyst', 'admin');
