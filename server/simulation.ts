import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AttackEvent,
  AttackType,
  BlockedIpEntry,
  DetectionRule,
  EnforcementLayer,
  SentinelSnapshot,
  Severity,
} from '../src/types.ts';
import {
  createInitialState,
  formatClock,
  type PersistedState,
} from './seed/simulationData.ts';
import { DATA_DIR, FASTAPI_BACKEND_URL, PersistenceError, STATE_FILE, redactSensitiveText } from './config.ts';
import { pruneRateBuckets, pruneRevokedTokens } from './rbac.ts';
import { broadcast } from './sse.ts';

export function sha256(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function minutesFromNowIso(mins: number): string {
  return new Date(Date.now() + mins * 60_000).toISOString();
}

export function generateUniqueId(prefix: string, existingIds: Set<string>): string {
  let candidate = '';
  do {
    candidate = `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  } while (existingIds.has(candidate));
  existingIds.add(candidate);
  return candidate;
}

export function loadState(): PersistedState {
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

export function saveState(stateToSave: PersistedState): void {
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

export const state: PersistedState = loadState();
export const slidingWindows = new Map<string, number[]>();

export function computeSnapshot(): SentinelSnapshot {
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
      detectionSource: ev.detectionSource ?? 'rule',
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


export function isWhitelisted(ip: string): boolean {
  return state.whitelist.some((w) => w.ip === ip);
}

export function applyBlockIp(params: {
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

export function decodeMultiPass(raw: string): string {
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

export const SQLI_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'UNION SELECT', regex: /\bunion\s+(all\s+)?select\b/i },
  { name: 'Boolean Tautology', regex: /('\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|"\s*or\s+1\s*=\s*1)/i },
  { name: 'SQL Comment / Stacked Query', regex: /(;\s*(drop|delete|update|insert)\s+|--(\s|$)|\/\*.*?\*\/)/i },
  { name: 'Time-Based Blind SQLi', regex: /\b(sleep|pg_sleep)\s*\(|\bwaitfor\s+delay\b/i },
];

export const XSS_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: '<script> tag', regex: /<\s*script\b[^>]*>/i },
  {
    name: 'Inline Event Handler (onerror/onload)',
    regex: /\bon(error|load|mouseover|focus|click|toggle|input|submit|animationstart)\s*=/i,
  },
  { name: 'javascript: URI', regex: /javascript\s*:/i },
];

export function recordWindowHit(key: string, windowSeconds: number): number {
  const now = Date.now();
  const cutoff = now - windowSeconds * 1000;
  const list = (slidingWindows.get(key) || []).filter((ts) => ts >= cutoff);
  list.push(now);
  slidingWindows.set(key, list);
  return list.length;
}

export function ingestDetection(input: {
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
    detectionSource: 'rule',
    mlScore: null,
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

export function expireBlockedIps(): void {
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
let tokenRefreshPromise: Promise<string> | null = null;
let fastApiWs: WebSocket | null = null;
let wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
let wsConnecting = false;
let wsReconnectAttempt = 0;
let snapshotDebounceTimer: ReturnType<typeof setTimeout> | null = null;
let snapshotBroadcastInFlight = false;
let snapshotBroadcastPending = false;
let lastSnapshotBroadcastAt = 0;


export function resetSimulationState(): void {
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
}
