import crypto from 'node:crypto';
import path from 'node:path';

export const BFF_HKDF_SALT = Buffer.from('appsec-sentinel-bff-salt-v1', 'utf8');
export const BFF_HKDF_INFO = Buffer.from('appsec-sentinel-bff-hmac-v1', 'utf8');

export function deriveBffHmacKey(serviceToken: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(serviceToken, 'utf8'), BFF_HKDF_SALT, BFF_HKDF_INFO, 32),
  );
}

export function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function decodeSegmentSafe(seg: string): string {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function decodeQueryComponentSafe(s: string): string {
  const plusAsSpace = s.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    return plusAsSpace;
  }
}

export function canonicalizeRequestTarget(pathWithQuery: string): string {
  const qIdx = pathWithQuery.indexOf('?');
  const rawPath = qIdx === -1 ? pathWithQuery : pathWithQuery.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : pathWithQuery.slice(qIdx + 1);
  const decodedPath = rawPath
    .split('/')
    .map((seg) => decodeSegmentSafe(seg))
    .join('/');
  const prefixed = decodedPath.startsWith('/') ? decodedPath : `/${decodedPath}`;
  // Collapse consecutive slashes (POSIX normpath keeps leading "//", Node collapses it).
  let normPath = path.posix.normalize(prefixed).replace(/\/{2,}/g, '/');
  if (!normPath.startsWith('/')) {
    normPath = `/${normPath}`;
  }
  if (normPath !== '/' && normPath.endsWith('/')) {
    normPath = normPath.slice(0, -1);
  }
  if (!rawQuery) return normPath;
  const pairs: Array<[string, string]> = [];
  for (const part of rawQuery.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    const k = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const v = eqIdx === -1 ? '' : part.slice(eqIdx + 1);
    pairs.push([decodeQueryComponentSafe(k), decodeQueryComponentSafe(v)]);
  }
  if (pairs.length === 0) return normPath;
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const encoded = pairs.map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`).join('&');
  return `${normPath}?${encoded}`;
}

export function signBffRequest(params: {
  serviceToken: string;
  method: string;
  pathWithQuery: string;
  bodySha256Hex: string;
  timestamp: number;
  nonce: string;
  actingUser: string;
  actingRole: string;
  actingVer: string | number;
  keyId: string;
}): string {
  const canonicalTarget = canonicalizeRequestTarget(params.pathWithQuery);
  const canonicalMsg = [
    params.method.trim().toUpperCase(),
    canonicalTarget,
    params.bodySha256Hex.trim().toLowerCase(),
    String(params.timestamp),
    params.nonce.trim().toLowerCase(),
    params.actingUser.trim(),
    params.actingRole.trim(),
    String(params.actingVer).trim(),
    params.keyId.trim(),
  ].join('\n');
  return crypto.createHmac('sha256', deriveBffHmacKey(params.serviceToken)).update(canonicalMsg, 'utf8').digest('hex');
}
