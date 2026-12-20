export type AttackType =
  | 'SQLi'
  | 'XSS'
  | 'Brute-force'
  | 'DDoS'
  | 'FIM'
  | 'Path Traversal'
  | 'CMDi'
  | 'SSRF'
  | 'NoSQLi'
  | 'SSTI'
  | 'Malformed-Input'
  | 'ML-Anomaly';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type EventStatus = 'Blocked' | 'Logged' | 'Acknowledged';

export type EnforcementLayer = 'WAF Nginx' | 'Firewall iptables';

export interface AttackEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  origin: string;
  method: string;
  endpoint: string;
  attackType: AttackType;
  severity: Severity;
  ruleId: string;
  ruleName: string;
  payload: string;
  matchedPattern: string;
  status: EventStatus;
  autoBlocked: boolean;
  detectionSource?: 'rule' | 'ml' | 'hybrid';
  mlScore?: number | null;
  isSimulated?: boolean;
}

export interface BlockedIpEntry {
  ip: string;
  reason: string;
  triggerType: 'Auto-Rule' | 'Manual';
  attackType: AttackType | 'Policy';
  layer: EnforcementLayer;
  enforcementStatus?: string;
  blockedAt: string;
  expiresAt: string | null;
  hitCount: number;
}

export interface WhitelistEntry {
  ip: string;
  label: string;
  addedAt: string;
}

export interface FimFileEntry {
  id: string;
  path: string;
  service: string;
  baselineSha256: string;
  currentSha256: string;
  lastChecked: string;
  status: 'Verified' | 'Modified' | 'Missing' | 'PendingApproval';
  changedBy?: string;
  isSimulated?: boolean;
}

export interface VulnFinding {
  id: string;
  cveId: string;
  title: string;
  component: string;
  cvss: number | null;
  severity: Severity | 'Unknown';
  remediation: string;
  status: 'Open' | 'Mitigated' | 'Resolved';
  detectedAt: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  attackType: AttackType;
  mechanism: string;
  thresholdText: string;
  thresholdValue: number;
  windowSeconds: number;
  severity: Severity;
  enabled: boolean;
  autoBlock: boolean;
  blockTtlMinutes: number;
  mode?: 'enforce' | 'detect_only';
}

export interface TrafficPoint {
  time: string;
  normalRps: number;
  attackRps: number;
  blockedCount: number;
}

export interface RoadmapTask {
  id: string;
  phaseId: string;
  phaseTitle: string;
  weeks: string;
  title: string;
  deliverable: string;
  stackTags: string[];
  completed: boolean;
}

export interface SentinelSnapshot {
  dataSourceMode?: 'simulation' | 'fastapi';
  fastapiConfigured?: boolean;
  events: AttackEvent[];
  blockedIps: BlockedIpEntry[];
  whitelist: WhitelistEntry[];
  fimFiles: FimFileEntry[];
  vulns: VulnFinding[];
  rules: DetectionRule[];
  trafficSeries: TrafficPoint[];
  roadmap: RoadmapTask[];
  stats: {
    totalEvents24h: number;
    criticalAlerts: number;
    activeBlockedIps: number;
    fimAlerts: number;
    openVulns: number;
  };
}
