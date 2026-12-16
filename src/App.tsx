import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Download,
  FileCheck2,
  Menu,
  Moon,
  RotateCcw,
  Shield,
  ShieldBan,
  SlidersHorizontal,
  Sun,
  X,
  Zap,
} from 'lucide-react';
import { FirewallPanel } from './pages/FirewallPanel';
import { FimVulnPanel } from './pages/FimVulnPanel';
import { OverviewPanel } from './pages/OverviewPanel';
import { RoadmapBlueprintPanel } from './pages/RoadmapBlueprintPanel';
import { RulesPanel } from './pages/RulesPanel';
import type { EnforcementLayer, SentinelSnapshot } from './types';

type TabId = 'overview' | 'firewall' | 'fim' | 'rules' | 'roadmap';

const NAV_ITEMS: Array<{
  id: TabId;
  label: string;
  icon: typeof Activity;
}> = [
  { id: 'overview', label: 'Tổng quan & Cảnh báo', icon: Activity },
  { id: 'firewall', label: 'Firewall & WAF', icon: ShieldBan },
  { id: 'fim', label: 'Toàn vẹn tệp & Lỗ hổng', icon: FileCheck2 },
  { id: 'rules', label: 'Quy tắc phát hiện', icon: SlidersHorizontal },
  { id: 'roadmap', label: 'Lộ trình & Mã Python', icon: BookOpen },
];

const EMPTY_SNAPSHOT: SentinelSnapshot = {
  events: [],
  blockedIps: [],
  whitelist: [],
  fimFiles: [],
  vulns: [],
  rules: [],
  trafficSeries: [],
  roadmap: [],
  stats: {
    totalEvents24h: 0,
    criticalAlerts: 0,
    activeBlockedIps: 0,
    fimAlerts: 0,
    openVulns: 0,
  },
};

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [snapshot, setSnapshot] = useState<SentinelSnapshot>(EMPTY_SNAPSHOT);
  const [loading, setLoading] = useState(true);
  const [streamConnected, setStreamConnected] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(true);
  const [toast, setToast] = useState<{ kind: 'info' | 'error'; message: string } | null>(null);

  const showToast = useCallback((message: string, kind: 'info' | 'error' = 'info') => {
    setToast({ kind, message });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/snapshot')
      .then((res) => res.json())
      .then((data: SentinelSnapshot) => {
        if (!cancelled) {
          setSnapshot(data);
          setLoading(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setLoading(false);
          showToast('Không thể tải dữ liệu từ máy chủ phân tích.', 'error');
        }
      });

    const es = new EventSource('/api/stream');
    es.onopen = () => {
      if (!cancelled) setStreamConnected(true);
    };
    es.onerror = () => {
      if (!cancelled) setStreamConnected(false);
    };
    es.addEventListener('snapshot', (ev) => {
      if (cancelled) return;
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as SentinelSnapshot;
        setSnapshot(parsed);
        setLoading(false);
        setStreamConnected(true);
      } catch {
        // Ignore malformed SSE packet
      }
    });

    return () => {
      cancelled = true;
      es.close();
    };
  }, [showToast]);

  const handleSimulate = async (
    scenario: 'sqli' | 'xss' | 'bruteforce' | 'ddos' | 'fim_tamper',
  ) => {
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Mô phỏng thất bại.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.event) {
        showToast(
          `Phát hiện ${data.event.attackType} từ ${data.event.sourceIp}${data.event.autoBlocked ? ' — đã tự động chặn IP' : ''}.`,
        );
      } else {
        showToast('Yêu cầu không khớp quy tắc nào đang bật.');
      }
    } catch {
      showToast('Lỗi kết nối khi chạy kịch bản mô phỏng.', 'error');
    }
  };

  const handleIngestCustom = async (payload: {
    sourceIp: string;
    method: string;
    endpoint: string;
    payload: string;
  }) => {
    try {
      const res = await fetch('/api/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể phân tích payload.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.detected && data.event) {
        showToast(
          data.blockNote
            ? `Phát hiện ${data.event.attackType}. ${data.blockNote}`
            : `Phát hiện ${data.event.attackType} (${data.event.matchedPattern})${data.event.autoBlocked ? ' — đã tự động chặn IP' : ''}.`,
        );
      } else {
        showToast('Payload hợp lệ, không phát hiện dấu hiệu tấn công.');
      }
    } catch {
      showToast('Lỗi kết nối máy chủ khi phân tích payload.', 'error');
    }
  };

  const handleEventAction = async (eventId: string, action: 'acknowledge' | 'block_ip') => {
    try {
      const res = await fetch(`/api/events/${eventId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      if (action === 'block_ip' && data.message) {
        showToast(data.message, 'error');
        return;
      }
      showToast(
        action === 'acknowledge'
          ? `Đã đánh dấu xử lý sự kiện ${eventId}.`
          : `Đã đưa IP vào danh sách chặn WAF/Firewall.`,
      );
    } catch {
      showToast('Không thể cập nhật trạng thái sự kiện.', 'error');
    }
  };

  const handleManualBlock = async (body: {
    ip: string;
    reason: string;
    layer: EnforcementLayer;
    ttlMinutes: number;
  }): Promise<boolean> => {
    try {
      const res = await fetch('/api/firewall/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể chặn IP.', 'error');
        return false;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã chặn ${body.ip} trên ${body.layer}.`);
      return true;
    } catch {
      showToast('Lỗi kết nối khi cập nhật danh sách chặn.', 'error');
      return false;
    }
  };

  const handleUnblock = async (ip: string) => {
    try {
      const res = await fetch(`/api/firewall/block/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã gỡ chặn IP ${ip}.`);
    } catch {
      showToast('Không thể gỡ chặn IP.', 'error');
    }
  };

  const handleAddWhitelist = async (ip: string, label: string): Promise<boolean> => {
    try {
      const res = await fetch('/api/firewall/whitelist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, label }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể thêm vào Whitelist.', 'error');
        return false;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã thêm ${ip} vào Whitelist bảo vệ.`);
      return true;
    } catch {
      showToast('Lỗi khi cập nhật Whitelist.', 'error');
      return false;
    }
  };

  const handleRemoveWhitelist = async (ip: string) => {
    try {
      const res = await fetch(`/api/firewall/whitelist/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã xóa ${ip} khỏi Whitelist.`);
    } catch {
      showToast('Không thể xóa IP khỏi Whitelist.', 'error');
    }
  };

  const handleRestoreFim = async (
    id: string,
    mode: 'restore_baseline' | 'accept_new_baseline',
  ) => {
    try {
      const res = await fetch(`/api/fim/${id}/restore`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(
        mode === 'restore_baseline'
          ? 'Đã khôi phục tệp về mã băm baseline gốc.'
          : 'Đã cập nhật mã băm mới làm baseline hợp lệ.',
      );
    } catch {
      showToast('Không thể xử lý trạng thái FIM.', 'error');
    }
  };

  const handleAddFimFile = async (path: string, service: string): Promise<boolean> => {
    try {
      const res = await fetch('/api/fim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path, service }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể thêm tệp FIM.', 'error');
        return false;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã tạo baseline SHA-256 cho ${path}.`);
      return true;
    } catch {
      showToast('Lỗi kết nối khi thêm tệp FIM.', 'error');
      return false;
    }
  };

  const handleScanFim = async () => {
    try {
      const res = await fetch('/api/fim/scan', { method: 'POST' });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã kiểm tra lại SHA-256 cho ${data.checkedCount ?? 0} tệp giám sát.`);
    } catch {
      showToast('Không thể kiểm tra toàn bộ tệp FIM.', 'error');
    }
  };

  const handleScanVulns = async () => {
    try {
      const res = await fetch('/api/vulns/scan', { method: 'POST' });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(
        data.addedCount > 0
          ? `Phát hiện thêm ${data.addedCount} lỗ hổng mới (tổng ${data.total ?? 0} mục).`
          : `Đã rà soát pip-audit & cấu hình — không phát sinh lỗ hổng mới (${data.total ?? 0} mục).`,
      );
    } catch {
      showToast('Lỗi khi chạy quét lỗ hổng.', 'error');
    }
  };

  const handleToggleVuln = async (id: string) => {
    try {
      const res = await fetch(`/api/vulns/${id}`, { method: 'PATCH' });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast('Đã cập nhật trạng thái lỗ hổng.');
    } catch {
      showToast('Lỗi khi cập nhật lỗ hổng.', 'error');
    }
  };

  const handleUpdateRule = async (
    id: string,
    patch: {
      enabled?: boolean;
      autoBlock?: boolean;
      thresholdValue?: number;
      blockTtlMinutes?: number;
    },
  ) => {
    try {
      const res = await fetch(`/api/rules/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã cập nhật quy tắc ${id}.`);
    } catch {
      showToast('Lỗi khi lưu cấu hình quy tắc.', 'error');
    }
  };

  const handleToggleRoadmapTask = async (taskId: string) => {
    try {
      const res = await fetch(`/api/roadmap/${taskId}`, { method: 'PATCH' });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
    } catch {
      showToast('Không thể cập nhật tiến độ lộ trình.', 'error');
    }
  };

  const handleResetDemo = async () => {
    try {
      const res = await fetch('/api/reset', { method: 'POST' });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast('Đã khôi phục dữ liệu mẫu ban đầu.');
    } catch {
      showToast('Không thể đặt lại dữ liệu.', 'error');
    }
  };

  const handleExportCsv = () => {
    const csvCell = (raw: string) => {
      const safe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const header = ['ID', 'Thoi_gian', 'IP_nguon', 'Phuong_thuc', 'Dich', 'Loai', 'Muc_do', 'Trang_thai'];
    const rows = snapshot.events.map((e) =>
      [
        csvCell(e.id),
        csvCell(e.timestamp),
        csvCell(e.sourceIp),
        csvCell(e.method),
        csvCell(e.endpoint),
        csvCell(e.attackType),
        csvCell(e.severity),
        csvCell(e.status),
      ].join(','),
    );
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([`\uFEFF${csv}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `appsec-sentinel-events-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) || NAV_ITEMS[0];

  const SidebarContent = (
    <div className="h-full flex flex-col justify-between p-4 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      <div className="space-y-6">
        <div className="px-2 pt-1 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-blue-600 dark:text-blue-500 shrink-0" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              AppSec Sentinel
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
            aria-label="Đóng menu"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = item.id === activeTab;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-400'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs">
        <div className="px-2 flex items-center gap-2 text-slate-600 dark:text-slate-400">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              streamConnected ? 'bg-emerald-500' : 'bg-amber-500'
            }`}
          />
          <span className="truncate">
            {streamConnected ? 'Luồng cảnh báo trực tiếp' : 'Đang kết nối lại luồng'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Giao diện sáng' : 'Giao diện tối'}</span>
          </button>
          <button
            type="button"
            onClick={handleResetDemo}
            title="Khôi phục dữ liệu mẫu"
            aria-label="Khôi phục dữ liệu mẫu"
            className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[252px] shrink-0 sticky top-0 h-screen">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/50"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-64 max-w-[80vw] h-full z-50">{SidebarContent}</div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 flex items-center justify-between gap-4 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
              aria-label="Mở menu điều hướng"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs sm:text-sm truncate">
              <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">
                AppSec Sentinel
              </span>
              <span className="text-slate-400">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
                {activeNav.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportCsv}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Xuất CSV
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('overview');
                handleSimulate('sqli');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              Thử nghiệm tấn công
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewPanel
              snapshot={snapshot}
              loading={loading}
              onSimulate={handleSimulate}
              onIngestCustom={handleIngestCustom}
              onEventAction={handleEventAction}
              onNavigateTab={setActiveTab}
            />
          )}

          {activeTab === 'firewall' && (
            <FirewallPanel
              blockedIps={snapshot.blockedIps}
              whitelist={snapshot.whitelist}
              onManualBlock={handleManualBlock}
              onUnblock={handleUnblock}
              onAddWhitelist={handleAddWhitelist}
              onRemoveWhitelist={handleRemoveWhitelist}
            />
          )}

          {activeTab === 'fim' && (
            <FimVulnPanel
              fimFiles={snapshot.fimFiles}
              vulns={snapshot.vulns}
              onRestoreFim={handleRestoreFim}
              onSimulateFimTamper={() => handleSimulate('fim_tamper')}
              onAddFimFile={handleAddFimFile}
              onScanFim={handleScanFim}
              onScanVulns={handleScanVulns}
              onToggleVuln={handleToggleVuln}
            />
          )}

          {activeTab === 'rules' && (
            <RulesPanel rules={snapshot.rules} onUpdateRule={handleUpdateRule} />
          )}

          {activeTab === 'roadmap' && (
            <RoadmapBlueprintPanel
              roadmap={snapshot.roadmap}
              onToggleTask={handleToggleRoadmapTask}
            />
          )}
        </main>
      </div>

      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 max-w-sm px-4 py-3 rounded-lg border text-xs font-medium shadow-lg ${
            toast.kind === 'error'
              ? 'bg-red-950 text-red-100 border-red-800'
              : 'bg-slate-900 text-slate-100 border-slate-700'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
