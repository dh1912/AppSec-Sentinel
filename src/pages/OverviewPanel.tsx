import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Play,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { AttackEvent, AttackType, SentinelSnapshot, Severity } from '../types';
import { TrafficChart } from '../components/TrafficChart';

interface OverviewPanelProps {
  snapshot: SentinelSnapshot;
  loading: boolean;
  onSimulate: (scenario: 'sqli' | 'xss' | 'bruteforce' | 'ddos' | 'fim_tamper') => Promise<void>;
  onIngestCustom: (data: {
    method: string;
    endpoint: string;
    payload: string;
  }) => Promise<void>;
  onEventAction: (eventId: string, action: 'acknowledge' | 'block_ip') => Promise<void>;
  onNavigateTab: (tab: 'overview' | 'firewall' | 'fim' | 'rules' | 'roadmap') => void;
}

const ATTACK_FILTERS: Array<{ id: 'ALL' | AttackType; label: string }> = [
  { id: 'ALL', label: 'Tất cả' },
  { id: 'SQLi', label: 'SQLi' },
  { id: 'XSS', label: 'XSS' },
  { id: 'Path Traversal', label: 'Path Traversal' },
  { id: 'CMDi', label: 'CMDi' },
  { id: 'SSRF', label: 'SSRF' },
  { id: 'Brute-force', label: 'Brute-force' },
  { id: 'DDoS', label: 'DDoS' },
  { id: 'FIM', label: 'FIM' },
  { id: 'ML-Anomaly', label: 'ML' },
];

function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString('vi-VN', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function severityText(sev: Severity): { label: string; className: string } {
  switch (sev) {
    case 'Critical':
      return { label: 'Nghiêm trọng', className: 'text-red-600 dark:text-red-400 font-medium' };
    case 'High':
      return { label: 'Cao', className: 'text-amber-600 dark:text-amber-400 font-medium' };
    case 'Medium':
      return { label: 'Trung bình', className: 'text-blue-600 dark:text-blue-400 font-medium' };
    default:
      return { label: 'Thấp', className: 'text-slate-600 dark:text-slate-400 font-medium' };
  }
}

function statusText(status: AttackEvent['status']): { label: string; className: string } {
  if (status === 'Blocked') {
    return { label: 'Đã chặn IP', className: 'text-red-600 dark:text-red-400' };
  }
  if (status === 'Acknowledged') {
    return { label: 'Đã xử lý', className: 'text-emerald-600 dark:text-emerald-400' };
  }
  return { label: 'Cảnh báo mở', className: 'text-amber-600 dark:text-amber-400' };
}

export function OverviewPanel({
  snapshot,
  loading,
  onSimulate,
  onIngestCustom,
  onEventAction,
  onNavigateTab,
}: OverviewPanelProps) {
  const [attackFilter, setAttackFilter] = useState<'ALL' | AttackType>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [simulating, setSimulating] = useState<string | null>(null);
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customMethod, setCustomMethod] = useState('GET');
  const [customEndpoint, setCustomEndpoint] = useState('/api/v1/users?id=1');
  const [customPayload, setCustomPayload] = useState("id=1' OR 1=1--");

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return snapshot.events.filter((ev) => {
      if (attackFilter !== 'ALL' && ev.attackType !== attackFilter) return false;
      if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
      if (q) {
        const hay = `${ev.sourceIp} ${ev.endpoint} ${ev.payload} ${ev.attackType} ${ev.id}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [snapshot.events, attackFilter, severityFilter, searchQuery]);

  const selectedEvent = useMemo(
    () => snapshot.events.find((e) => e.id === selectedEventId) || null,
    [snapshot.events, selectedEventId],
  );

  const handleRunScenario = async (
    scenario: 'sqli' | 'xss' | 'bruteforce' | 'ddos' | 'fim_tamper',
  ) => {
    setSimulating(scenario);
    try {
      await onSimulate(scenario);
    } finally {
      setSimulating(null);
    }
  };

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSimulating('custom');
    try {
      await onIngestCustom({
        method: customMethod,
        endpoint: customEndpoint,
        payload: customPayload,
      });
    } finally {
      setSimulating(null);
    }
  };

  const isLiveFastApi = snapshot.dataSourceMode === 'fastapi';

  return (
    <div className="space-y-6">
      <div
        className={`px-4 py-2.5 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
          isLiveFastApi
            ? 'bg-emerald-50/70 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200'
            : 'bg-amber-50/70 dark:bg-amber-950/30 border-amber-200 dark:border-amber-900 text-amber-900 dark:text-amber-200'
        }`}
      >
        <span>
          {isLiveFastApi
            ? 'Đang kết nối trực tiếp tới FastAPI Backend — hiển thị sự kiện và trạng thái chặn thực tế.'
            : 'Đang chạy ở Chế độ Mô phỏng (Simulation) — dữ liệu mẫu và kịch bản thử nghiệm nội bộ, không phải lưu lượng chặn hệ thống thật.'}
        </span>
        <span className="font-mono text-[11px] font-semibold uppercase">
          {isLiveFastApi ? 'LIVE: FASTAPI' : 'SIMULATION'}
        </span>
      </div>

      {/* 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Sự kiện phát hiện (24 giờ)</span>
            <ShieldAlert className="w-4 h-4 text-blue-500" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {snapshot.stats.totalEvents24h}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {isLiveFastApi
              ? 'Thu thập qua FastAPI Ingestion · PostgreSQL / Redis'
              : 'Dữ liệu mô phỏng · Bộ đếm sự kiện thực tế'}
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Cảnh báo mức Cao & Nghiêm trọng</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {snapshot.stats.criticalAlerts}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Chưa đánh dấu hoàn tất xử lý
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigateTab('firewall')}
          className="text-left bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 rounded-lg p-5 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>IP đang bị chặn (WAF / Firewall)</span>
            <Ban className="w-4 h-4 text-red-500" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {snapshot.stats.activeBlockedIps}
          </div>
          <div className="mt-1 text-xs text-blue-600 dark:text-blue-400">
            Xem danh sách chặn & Whitelist →
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigateTab('fim')}
          className="text-left bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 rounded-lg p-5 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Toàn vẹn tệp & Lỗ hổng mở</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {snapshot.stats.fimAlerts} FIM · {snapshot.stats.openVulns} CVE
          </div>
          <div className="mt-1 text-xs text-blue-600 dark:text-blue-400">
            Kiểm tra SHA-256 & khắc phục →
          </div>
        </button>
      </div>

      {/* Traffic Chart + Interactive Attack Simulator */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-stretch">
        <div className="xl:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <TrafficChart data={snapshot.trafficSeries} />
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Kiểm thử & Mô phỏng Tấn công
              </h3>
              <button
                type="button"
                onClick={() => setShowCustomForm((prev) => !prev)}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                {showCustomForm ? 'Kịch bản nhanh' : 'Gửi Payload tùy chỉnh'}
              </button>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {isLiveFastApi
                ? 'Đang ở FastAPI Live: sử dụng "Gửi Payload tùy chỉnh" để kiểm thử bộ phát hiện thực tế; kịch bản mô phỏng nhanh bị tắt.'
                : 'Bắn sự kiện qua động cơ phát hiện để kiểm chứng cảnh báo trực tiếp và tự động chặn IP.'}
            </p>

            {!showCustomForm ? (
              <div className="mt-4 space-y-2">
                {isLiveFastApi && (
                  <div className="px-3 py-2 text-[11px] rounded-md bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400">
                    Các kịch bản mô phỏng mẫu đã khóa trong chế độ Live. Hãy chuyển sang tab{' '}
                    <button
                      type="button"
                      onClick={() => setShowCustomForm(true)}
                      className="text-blue-600 dark:text-blue-400 font-medium underline cursor-pointer"
                    >
                      Gửi Payload tùy chỉnh
                    </button>
                    .
                  </div>
                )}
                <button
                  type="button"
                  disabled={simulating !== null || isLiveFastApi}
                  onClick={() => handleRunScenario('sqli')}
                  className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Thử nghiệm SQL Injection (UNION SELECT)</span>
                  <Play className="w-3.5 h-3.5 text-red-500 shrink-0" />
                </button>
                <button
                  type="button"
                  disabled={simulating !== null || isLiveFastApi}
                  onClick={() => handleRunScenario('xss')}
                  className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Thử nghiệm Stored XSS (&lt;script&gt;)</span>
                  <Play className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                </button>
                <button
                  type="button"
                  disabled={simulating !== null || isLiveFastApi}
                  onClick={() => handleRunScenario('bruteforce')}
                  className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Thử nghiệm Brute-force Đăng nhập (16 req)</span>
                  <Play className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                </button>
                <button
                  type="button"
                  disabled={simulating !== null || isLiveFastApi}
                  onClick={() => handleRunScenario('ddos')}
                  className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Thử nghiệm HTTP DDoS Flood (214 req/10s)</span>
                  <Play className="w-3.5 h-3.5 text-red-500 shrink-0" />
                </button>
                <button
                  type="button"
                  disabled={simulating !== null || isLiveFastApi}
                  onClick={() => handleRunScenario('fim_tamper')}
                  className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Giả lập sửa đổi tệp cấu hình FIM</span>
                  <Play className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                </button>
              </div>
            ) : (
              <form onSubmit={handleCustomSubmit} className="mt-4 space-y-2.5">
                <div className="grid grid-cols-3 gap-2 items-center">
                  <div className="col-span-2 px-2.5 py-1.5 text-[11px] rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-950 text-slate-500 dark:text-slate-400 truncate">
                    IP nguồn: Máy chủ tự xác định từ kết nối
                  </div>
                  <select
                    value={customMethod}
                    onChange={(e) => setCustomMethod(e.target.value)}
                    className="px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                  </select>
                </div>
                <input
                  type="text"
                  value={customEndpoint}
                  onChange={(e) => setCustomEndpoint(e.target.value)}
                  placeholder="/api/v1/..."
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
                <textarea
                  rows={2}
                  value={customPayload}
                  onChange={(e) => setCustomPayload(e.target.value)}
                  placeholder="Nhập payload cần kiểm tra SQLi/XSS..."
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
                <button
                  type="submit"
                  disabled={simulating !== null}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white transition-colors cursor-pointer disabled:opacity-50"
                >
                  <Send className="w-3.5 h-3.5" />
                  Gửi qua Bộ phân tích
                </button>
              </form>
            )}
          </div>

          <div className="mt-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
            Ghi chú bảo mật: IP nguồn luôn được máy chủ xác định từ proxy tin cậy; thử chặn IP trong Whitelist (<span className="font-mono">10.0.0.10</span>) ở tab Firewall để kiểm chứng chống tự khóa nhầm.
          </div>
        </div>
      </div>

      {/* Live Alert Feed + Investigation Drawer */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
        <div
          className={`${
            selectedEvent ? 'xl:col-span-2' : 'xl:col-span-3'
          } bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg`}
        >
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md">
              {ATTACK_FILTERS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setAttackFilter(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    attackFilter === tab.id
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Tìm IP, URI, payload..."
                  className="pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 w-48"
                />
              </div>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as 'ALL' | Severity)}
                className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value="ALL">Mọi mức độ</option>
                <option value="Critical">Nghiêm trọng</option>
                <option value="High">Cao</option>
                <option value="Medium">Trung bình</option>
                <option value="Low">Thấp</option>
              </select>
            </div>
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3, 4].map((row) => (
                <div
                  key={row}
                  className="h-10 rounded bg-slate-100 dark:bg-slate-800/60 animate-pulse"
                />
              ))}
            </div>
          ) : filteredEvents.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                Không có cảnh báo nào khớp bộ lọc hiện tại.
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Hãy xóa từ khóa tìm kiếm hoặc chạy một kịch bản mô phỏng tấn công phía trên.
              </p>
              <button
                type="button"
                onClick={() => {
                  setAttackFilter('ALL');
                  setSeverityFilter('ALL');
                  setSearchQuery('');
                }}
                className="mt-4 px-4 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Đặt lại bộ lọc
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-4 font-medium">Thời gian</th>
                    <th className="py-3 px-4 font-medium">IP nguồn</th>
                    <th className="py-3 px-4 font-medium">Loại & Đích</th>
                    <th className="py-3 px-4 font-medium">Mức độ</th>
                    <th className="py-3 px-4 font-medium text-right">Trạng thái</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {filteredEvents.map((ev) => {
                    const sev = severityText(ev.severity);
                    const st = statusText(ev.status);
                    const isSelected = ev.id === selectedEventId;
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEventId(ev.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-blue-50/70 dark:bg-blue-950/30'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatTime(ev.timestamp)}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 font-medium">
                            {ev.sourceIp}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {ev.origin}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 max-w-xs">
                          <div className="text-slate-900 dark:text-slate-100 font-medium truncate flex items-center gap-1.5">
                            <span>{ev.attackType}</span>
                            {ev.detectionSource === 'ml' && (
                              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-violet-100 dark:bg-violet-950 text-violet-800 dark:text-violet-300 border border-violet-200 dark:border-violet-800 shrink-0">
                                ML
                              </span>
                            )}
                            {ev.isSimulated && (
                              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800 shrink-0">
                                Mô phỏng
                              </span>
                            )}
                            <span>·</span>
                            <span className="font-mono font-normal truncate">{ev.method} {ev.endpoint}</span>
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {ev.detectionSource === 'ml' ? 'Nguồn: ML' : 'Nguồn: Luật'}
                            {typeof ev.mlScore === 'number' ? ` · tin cậy ${(ev.mlScore * 100).toFixed(1)}%` : ''}
                            {' · '}{ev.ruleId} · {ev.matchedPattern}
                          </div>
                        </td>
                        <td className={`py-2.5 px-4 whitespace-nowrap ${sev.className}`}>
                          {sev.label}
                        </td>
                        <td className={`py-2.5 px-4 text-right whitespace-nowrap font-medium ${st.className}`}>
                          {st.label}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Investigation Detail Pane */}
        {selectedEvent && (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono flex items-center gap-2">
                  <span>{selectedEvent.id} · {formatTime(selectedEvent.timestamp)}</span>
                  {selectedEvent.isSimulated && (
                    <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800">
                      Mô phỏng
                    </span>
                  )}
                </div>
                <h3 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
                  {selectedEvent.ruleName}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEventId(null)}
                aria-label="Đóng chi tiết"
                className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs border-y border-slate-200 dark:border-slate-800 py-3">
              <div>
                <div className="text-slate-500 dark:text-slate-400">Địa chỉ IP nguồn</div>
                <div className="mt-0.5 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                  {selectedEvent.sourceIp}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Loại tấn công</div>
                <div className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                  {selectedEvent.attackType} · {severityText(selectedEvent.severity).label}
                </div>
              </div>
              <div className="col-span-2">
                <div className="text-slate-500 dark:text-slate-400">Nguồn phát hiện & Độ tin cậy ML</div>
                <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {selectedEvent.detectionSource === 'ml' ? 'ML Classifier' : 'Luật (Rule Engine)'}
                  {typeof selectedEvent.mlScore === 'number'
                    ? ` · ${(selectedEvent.mlScore * 100).toFixed(1)}%`
                    : ' · không có điểm ML'}
                </div>
              </div>
              <div className="col-span-2">
                <div className="text-slate-500 dark:text-slate-400">Đích truy cập</div>
                <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                  {selectedEvent.method} {selectedEvent.endpoint}
                </div>
              </div>
            </div>

            <div>
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Payload thu thập & Mẫu khớp ({selectedEvent.matchedPattern})
              </div>
              <pre className="p-3 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-red-600 dark:text-red-400 whitespace-pre-wrap break-all">
                {selectedEvent.payload}
              </pre>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              {selectedEvent.status !== 'Acknowledged' && (
                <button
                  type="button"
                  onClick={() => onEventAction(selectedEvent.id, 'acknowledge')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                  Đánh dấu đã xử lý
                </button>
              )}
              {selectedEvent.status !== 'Blocked' && selectedEvent.attackType !== 'FIM' && (
                <button
                  type="button"
                  onClick={() => onEventAction(selectedEvent.id, 'block_ip')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-red-600 hover:bg-red-700 text-white cursor-pointer"
                >
                  <Ban className="w-3.5 h-3.5" />
                  Chặn IP trên WAF/Firewall
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
