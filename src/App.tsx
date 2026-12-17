import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Download,
  FileCheck2,
  KeyRound,
  Lock,
  LogOut,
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

interface AuthStatusResponse {
  setupRequired: boolean;
  bootstrapRequired: boolean;
  isProduction: boolean;
  fastapiConfigured: boolean;
}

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
  dataSourceMode: 'simulation',
  fastapiConfigured: false,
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

  // Bearer token kept strictly in React state (RAM only)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse & { checked: boolean }>({
    checked: false,
    setupRequired: false,
    bootstrapRequired: false,
    isProduction: false,
    fastapiConfigured: false,
  });
  const [authPassword, setAuthPassword] = useState('');
  const [authConfirmPassword, setAuthConfirmPassword] = useState('');
  const [authBootstrapToken, setAuthBootstrapToken] = useState('');
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [switchingMode, setSwitchingMode] = useState(false);

  const showToast = useCallback((message: string, kind: 'info' | 'error' = 'info') => {
    setToast({ kind, message });
  }, []);

  const refreshAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      const data = (await res.json()) as AuthStatusResponse;
      setAuthStatus({
        checked: true,
        setupRequired: Boolean(data.setupRequired),
        bootstrapRequired: Boolean(data.bootstrapRequired),
        isProduction: Boolean(data.isProduction),
        fastapiConfigured: Boolean(data.fastapiConfigured),
      });
    } catch {
      setAuthStatus((prev) => ({ ...prev, checked: true }));
    }
  }, []);

  useEffect(() => {
    refreshAuthStatus();
  }, [refreshAuthStatus]);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  const handleSessionExpired = useCallback(() => {
    setAuthToken(null);
    setStreamConnected(false);
    setSnapshot(EMPTY_SNAPSHOT);
    showToast('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.', 'error');
    refreshAuthStatus();
  }, [refreshAuthStatus, showToast]);

  const authFetch = useCallback(
    async (input: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers || {});
      if (authToken) {
        headers.set('Authorization', `Bearer ${authToken}`);
      }
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(input, { ...init, headers });
      if (res.status === 401) {
        handleSessionExpired();
      }
      return res;
    },
    [authToken, handleSessionExpired],
  );

  useEffect(() => {
    if (!authToken) {
      setLoading(false);
      setStreamConnected(false);
      return;
    }

    let cancelled = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let streamController: AbortController | null = null;

    setLoading(true);
    authFetch('/api/snapshot')
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as SentinelSnapshot;
      })
      .then((data) => {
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

    const connectSse = async () => {
      streamController = new AbortController();
      try {
        const res = await fetch('/api/stream', {
          headers: { Authorization: `Bearer ${authToken}` },
          signal: streamController.signal,
        });
        if (res.status === 401) {
          if (!cancelled) handleSessionExpired();
          return;
        }
        if (!res.ok || !res.body) {
          throw new Error(`SSE HTTP ${res.status}`);
        }
        if (!cancelled) setStreamConnected(true);

        const reader = res.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        while (!cancelled) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          let separatorIndex = buffer.indexOf('\n\n');
          while (separatorIndex !== -1) {
            const rawFrame = buffer.slice(0, separatorIndex);
            buffer = buffer.slice(separatorIndex + 2);
            separatorIndex = buffer.indexOf('\n\n');

            if (!rawFrame.trim() || rawFrame.startsWith(':')) continue;
            let eventName = 'message';
            const dataLines: string[] = [];
            for (const line of rawFrame.split(/\r?\n/)) {
              if (line.startsWith('event:')) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith('data:')) {
                dataLines.push(line.slice(5).trimStart());
              }
            }
            if (eventName === 'snapshot' && dataLines.length > 0) {
              try {
                const parsed = JSON.parse(dataLines.join('\n')) as SentinelSnapshot;
                if (!cancelled) {
                  setSnapshot(parsed);
                  setLoading(false);
                  setStreamConnected(true);
                }
              } catch {
                // Ignore malformed SSE packet
              }
            } else if (eventName === 'alert' && dataLines.length > 0) {
              try {
                const alert = JSON.parse(dataLines.join('\n')) as {
                  attack_type?: string;
                  source_ip?: string;
                  path?: string;
                };
                if (!cancelled && alert.attack_type) {
                  showToast(
                    alert.path
                      ? `Cảnh báo ${alert.attack_type}: ${alert.path}`
                      : `Cảnh báo ${alert.attack_type} từ ${alert.source_ip || 'mạng ngoài'}.`,
                  );
                }
              } catch {
                // Ignore malformed alert packet
              }
            }
          }
        }
      } catch {
        // Reconnect below unless aborted/unmounted
      }

      if (!cancelled) {
        setStreamConnected(false);
        reconnectTimer = setTimeout(connectSse, 3000);
      }
    };

    connectSse();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (streamController) streamController.abort();
    };
  }, [authFetch, authToken, handleSessionExpired, showToast]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);

    if (authStatus.setupRequired && authPassword !== authConfirmPassword) {
      setAuthError('Mật khẩu xác nhận không khớp.');
      return;
    }

    setAuthSubmitting(true);
    try {
      const endpoint = authStatus.setupRequired ? '/api/auth/setup' : '/api/auth/login';
      const payload =
        authStatus.setupRequired && authStatus.bootstrapRequired
          ? { password: authPassword, bootstrapToken: authBootstrapToken }
          : { password: authPassword };
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as { ok?: boolean; token?: string; error?: string };
      if (!res.ok || !data.token) {
        setAuthError(data.error || 'Xác thực không thành công.');
        if (res.status === 409) {
          await refreshAuthStatus();
        }
        return;
      }
      setAuthPassword('');
      setAuthConfirmPassword('');
      setAuthBootstrapToken('');
      setAuthError(null);
      setAuthToken(data.token);
      setAuthStatus((prev) => ({ ...prev, setupRequired: false, bootstrapRequired: false }));
    } catch {
      setAuthError('Không thể kết nối tới máy chủ xác thực.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = async () => {
    try {
      if (authToken) {
        await authFetch('/api/auth/logout', { method: 'POST' });
      }
    } catch {
      // Clear local RAM token regardless of network failure
    } finally {
      setAuthToken(null);
      setStreamConnected(false);
      setSnapshot(EMPTY_SNAPSHOT);
      refreshAuthStatus();
    }
  };

  const handleToggleDataMode = async () => {
    if (!snapshot.fastapiConfigured || switchingMode) return;
    const nextMode = snapshot.dataSourceMode === 'fastapi' ? 'simulation' : 'fastapi';
    setSwitchingMode(true);
    try {
      const res = await authFetch('/api/mode', {
        method: 'POST',
        body: JSON.stringify({ mode: nextMode }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể chuyển chế độ dữ liệu.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(
        nextMode === 'fastapi'
          ? 'Đã chuyển sang dữ liệu trực tiếp từ FastAPI Backend.'
          : 'Đã chuyển sang Chế độ Mô phỏng (Simulation).',
      );
    } catch {
      showToast('Không thể kết nối máy chủ khi chuyển chế độ.', 'error');
    } finally {
      setSwitchingMode(false);
    }
  };

  const handleSimulate = async (
    scenario: 'sqli' | 'xss' | 'bruteforce' | 'ddos' | 'fim_tamper',
  ) => {
    try {
      const res = await authFetch('/api/simulate', {
        method: 'POST',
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
          `[Mô phỏng] Phát hiện ${data.event.attackType} từ ${data.event.sourceIp}${data.event.autoBlocked ? ' — đã tự động chặn IP' : ''}.`,
        );
      } else {
        showToast('Yêu cầu không khớp quy tắc nào đang bật.');
      }
    } catch {
      showToast('Lỗi kết nối khi chạy kịch bản mô phỏng.', 'error');
    }
  };

  const handleIngestCustom = async (payload: {
    method: string;
    endpoint: string;
    payload: string;
  }) => {
    try {
      const res = await authFetch('/api/ingest', {
        method: 'POST',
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
      const res = await authFetch(`/api/events/${eventId}`, {
        method: 'PATCH',
        body: JSON.stringify({ action }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể cập nhật trạng thái sự kiện.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      if (action === 'block_ip' && data.ok === false) {
        showToast(data.message || 'Không thể đưa IP vào danh sách chặn.', 'error');
        return;
      }
      if (action === 'block_ip' && data.message) {
        showToast(`Đã áp dụng chặn IP. ${data.message}`);
        return;
      }
      showToast(
        action === 'acknowledge'
          ? `Đã đánh dấu xử lý sự kiện ${eventId}.`
          : 'Đã đưa IP vào danh sách chặn WAF/Firewall.',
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
      const res = await authFetch('/api/firewall/block', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as {
        error?: string;
        note?: string;
        enforcement_status?: string;
        snapshot?: SentinelSnapshot;
      };
      if (!res.ok) {
        showToast(data.error || 'Không thể chặn IP.', 'error');
        return false;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(
        data.note
          ? `Đã chặn ${body.ip}. ${data.note}`
          : snapshot.dataSourceMode === 'fastapi'
            ? `Đã chặn ${body.ip} (trạng thái: ${data.enforcement_status || body.layer}).`
            : `[Mô phỏng] Đã thêm ${body.ip} vào danh sách chặn thử nghiệm.`,
      );
      return true;
    } catch {
      showToast('Lỗi kết nối khi cập nhật danh sách chặn.', 'error');
      return false;
    }
  };

  const handleUnblock = async (ip: string) => {
    try {
      const res = await authFetch(`/api/firewall/block/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      if (!res.ok) {
        showToast(data.error || 'Không thể gỡ chặn IP.', 'error');
        return;
      }
      showToast(`Đã gỡ chặn IP ${ip}.`);
    } catch {
      showToast('Không thể gỡ chặn IP.', 'error');
    }
  };

  const handleResyncFirewall = async () => {
    try {
      const res = await authFetch('/api/firewall/resync', { method: 'POST' });
      const data = (await res.json()) as {
        error?: string;
        reaped?: number;
        active_synced?: number;
        snapshot?: SentinelSnapshot;
      };
      if (data.snapshot) setSnapshot(data.snapshot);
      if (!res.ok) {
        showToast(data.error || 'Đồng bộ lại lớp chặn thất bại.', 'error');
        return;
      }
      showToast(
        `Đã đồng bộ lại lớp chặn (gỡ ${data.reaped ?? 0} TTL hết hạn, đồng bộ ${data.active_synced ?? 0} IP).`,
      );
    } catch {
      showToast('Không thể đồng bộ lại lớp chặn.', 'error');
    }
  };

  const handleAddWhitelist = async (ip: string, label: string): Promise<boolean> => {
    try {
      const res = await authFetch('/api/firewall/whitelist', {
        method: 'POST',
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
      const res = await authFetch(`/api/firewall/whitelist/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể xóa IP khỏi Whitelist.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã xóa ${ip} khỏi Whitelist.`);
    } catch {
      showToast('Không thể xóa IP khỏi Whitelist.', 'error');
    }
  };

  const handleRestoreFim = async (
    id: string,
    mode: 'recheck_file' | 'accept_new_baseline',
  ) => {
    try {
      const res = await authFetch(`/api/fim/${id}/restore`, {
        method: 'POST',
        body: JSON.stringify({ mode }),
      });
      const data = (await res.json()) as {
        error?: string;
        message?: string;
        isSimulated?: boolean;
        snapshot?: SentinelSnapshot;
      };
      if (data.snapshot) setSnapshot(data.snapshot);
      if (!res.ok) {
        showToast(data.error || 'Không thể xử lý trạng thái FIM.', 'error');
        return;
      }
      if (data.message) {
        showToast(data.message);
        return;
      }
      showToast(
        data.isSimulated
          ? mode === 'recheck_file'
            ? '[Mô phỏng] Đã đặt lại trạng thái FIM trong dữ liệu mô phỏng.'
            : '[Mô phỏng] Đã chấp nhận giá trị hiện tại làm baseline mô phỏng.'
          : mode === 'recheck_file'
            ? 'Tệp trên đĩa đã khớp với mã băm baseline gốc.'
            : 'Đã cập nhật mã băm trên đĩa làm baseline mới.',
      );
    } catch {
      showToast('Không thể xử lý trạng thái FIM.', 'error');
    }
  };

  const handleAddFimFile = async (path: string, service: string): Promise<boolean> => {
    try {
      const res = await authFetch('/api/fim', {
        method: 'POST',
        body: JSON.stringify({ path, service }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể thêm tệp FIM.', 'error');
        return false;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(
        data.isSimulated
          ? `[Mô phỏng] Đã thêm ${path} vào danh sách FIM mô phỏng.`
          : `Đã tạo baseline SHA-256 thực tế cho ${path}.`,
      );
      return true;
    } catch {
      showToast('Lỗi kết nối khi thêm tệp FIM.', 'error');
      return false;
    }
  };

  const handleScanFim = async () => {
    try {
      const res = await authFetch('/api/fim/scan', { method: 'POST' });
      const data = (await res.json()) as {
        error?: string;
        isSimulated?: boolean;
        checkedCount?: number;
        modifiedCount?: number;
        missingCount?: number;
        snapshot?: SentinelSnapshot;
      };
      if (!res.ok) {
        showToast(data.error || 'Không thể kiểm tra toàn bộ tệp FIM.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.isSimulated) {
        showToast(`[Mô phỏng] Đã làm mới mốc kiểm tra cho ${data.checkedCount ?? 0} tệp mô phỏng.`);
      } else {
        showToast(
          `Đã quét SHA-256 trên đĩa cho ${data.checkedCount ?? 0} tệp (${data.modifiedCount ?? 0} bị sửa, ${data.missingCount ?? 0} bị thiếu).`,
        );
      }
    } catch {
      showToast('Không thể kiểm tra toàn bộ tệp FIM.', 'error');
    }
  };

  const handleScanVulns = async () => {
    try {
      const res = await authFetch('/api/vulns/scan', { method: 'POST' });
      const data = (await res.json()) as {
        error?: string;
        isSimulated?: boolean;
        addedCount?: number;
        resolvedCount?: number;
        total?: number;
        snapshot?: SentinelSnapshot;
      };
      if (data.snapshot) setSnapshot(data.snapshot);
      if (!res.ok) {
        showToast(data.error || 'Lỗi khi chạy quét lỗ hổng.', 'error');
        return;
      }
      const added = data.addedCount ?? 0;
      const resolved = data.resolvedCount ?? 0;
      if (data.isSimulated) {
        showToast(
          added > 0
            ? `[Mô phỏng] Đã thêm ${added} CVE mẫu vào danh sách (tổng ${data.total ?? 0} mục).`
            : `[Mô phỏng] Không phát sinh CVE mẫu mới (tổng ${data.total ?? 0} mục).`,
        );
      } else {
        showToast(
          `Đã chạy pip-audit: thêm ${added} mục mới, ${resolved} mục đã được vá (${data.total ?? 0} phát hiện hiện tại).`,
        );
      }
    } catch {
      showToast('Lỗi khi chạy quét lỗ hổng.', 'error');
    }
  };

  const handleToggleVuln = async (id: string) => {
    try {
      const res = await authFetch(`/api/vulns/${id}`, { method: 'PATCH' });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Lỗi khi cập nhật lỗ hổng.', 'error');
        return;
      }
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
      const res = await authFetch(`/api/rules/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Lỗi khi lưu cấu hình quy tắc.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Đã cập nhật quy tắc ${id}.`);
    } catch {
      showToast('Lỗi khi lưu cấu hình quy tắc.', 'error');
    }
  };

  const handleToggleRoadmapTask = async (taskId: string) => {
    try {
      const res = await authFetch(`/api/roadmap/${taskId}`, { method: 'PATCH' });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể cập nhật tiến độ lộ trình.', 'error');
        return;
      }
      if (data.snapshot) setSnapshot(data.snapshot);
    } catch {
      showToast('Không thể cập nhật tiến độ lộ trình.', 'error');
    }
  };

  const handleResetDemo = async () => {
    try {
      const res = await authFetch('/api/reset', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Không thể đặt lại dữ liệu.', 'error');
        return;
      }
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
            disabled={snapshot.dataSourceMode === 'fastapi'}
            title={
              snapshot.dataSourceMode === 'fastapi'
                ? 'Chỉ áp dụng cho Chế độ Mô phỏng'
                : 'Khôi phục dữ liệu mẫu'
            }
            aria-label="Khôi phục dữ liệu mẫu"
            className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );

  if (!authToken) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 p-4">
        <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 shadow-sm space-y-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <Shield className="w-6 h-6 text-blue-600 dark:text-blue-500 shrink-0" />
              <div>
                <h1 className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  AppSec Sentinel
                </h1>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Bảng điều khiển An ninh Ứng dụng &amp; WAF
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              aria-label="Chuyển giao diện sáng tối"
              className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>

          {!authStatus.checked ? (
            <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Đang kiểm tra cấu hình xác thực máy chủ...
            </div>
          ) : (
            <form onSubmit={handleAuthSubmit} className="space-y-4">
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {authStatus.setupRequired ? (
                    <>
                      <KeyRound className="w-4 h-4 text-blue-500 shrink-0" />
                      <span>Thiết lập mật khẩu quản trị lần đầu</span>
                    </>
                  ) : (
                    <>
                      <Lock className="w-4 h-4 text-blue-500 shrink-0" />
                      <span>Đăng nhập Quản trị SOC</span>
                    </>
                  )}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  {authStatus.setupRequired
                    ? authStatus.bootstrapRequired
                      ? `Môi trường Production yêu cầu mã Bootstrap (SOC_BOOTSTRAP_TOKEN hoặc mã một lần in trong log máy chủ) cùng mật khẩu mạnh từ 10 ký tự trở lên.`
                      : `Chưa có mật khẩu quản trị trên máy chủ. Đặt mật khẩu mạnh từ ${authStatus.isProduction ? 10 : 6} ký tự trở lên để khóa toàn bộ API, SSE và thao tác cấu hình.`
                    : 'Nhập mật khẩu quản trị để nhận Bearer token phiên làm việc (chỉ lưu trong bộ nhớ RAM trình duyệt).'}
                </p>
              </div>

              {authStatus.setupRequired && authStatus.bootstrapRequired && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Mã Bootstrap (Production)
                  </label>
                  <input
                    type="password"
                    value={authBootstrapToken}
                    onChange={(e) => setAuthBootstrapToken(e.target.value)}
                    placeholder="Nhập SOC_BOOTSTRAP_TOKEN hoặc mã từ log khởi động..."
                    autoComplete="off"
                    required
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Mật khẩu quản trị
                </label>
                <input
                  type="password"
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  placeholder={`Nhập tối thiểu ${authStatus.setupRequired && authStatus.isProduction ? 10 : 6} ký tự...`}
                  autoComplete={authStatus.setupRequired ? 'new-password' : 'current-password'}
                  minLength={authStatus.setupRequired && authStatus.isProduction ? 10 : 6}
                  maxLength={128}
                  required
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              {authStatus.setupRequired && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Xác nhận mật khẩu
                  </label>
                  <input
                    type="password"
                    value={authConfirmPassword}
                    onChange={(e) => setAuthConfirmPassword(e.target.value)}
                    placeholder="Nhập lại mật khẩu..."
                    autoComplete="new-password"
                    minLength={authStatus.isProduction ? 10 : 6}
                    maxLength={128}
                    required
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
              )}

              {authError && (
                <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
                  {authError}
                </div>
              )}

              <button
                type="submit"
                disabled={authSubmitting}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white transition-colors cursor-pointer disabled:opacity-50"
              >
                <Lock className="w-3.5 h-3.5" />
                {authSubmitting
                  ? 'Đang xác thực...'
                  : authStatus.setupRequired
                    ? 'Lưu mật khẩu & Mở bảng điều khiển'
                    : 'Đăng nhập SOC'}
              </button>
            </form>
          )}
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
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 flex items-center justify-between gap-3 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800">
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

          <div className="flex items-center gap-2 shrink-0">
            {snapshot.fastapiConfigured ? (
              <button
                type="button"
                onClick={handleToggleDataMode}
                disabled={switchingMode}
                title="Chuyển đổi giữa dữ liệu FastAPI thật và chế độ Mô phỏng"
                className={`hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded-md border whitespace-nowrap cursor-pointer ${
                  snapshot.dataSourceMode === 'fastapi'
                    ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                    : 'bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    snapshot.dataSourceMode === 'fastapi' ? 'bg-emerald-500' : 'bg-amber-500'
                  }`}
                />
                {snapshot.dataSourceMode === 'fastapi' ? 'FASTAPI LIVE' : 'CHẾ ĐỘ MÔ PHỎNG'}
              </button>
            ) : (
              <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded-md border bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800 whitespace-nowrap">
                <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                CHẾ ĐỘ MÔ PHỎNG
              </span>
            )}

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
              disabled={snapshot.dataSourceMode === 'fastapi'}
              title={
                snapshot.dataSourceMode === 'fastapi'
                  ? 'Chuyển sang Chế độ Mô phỏng để chạy kịch bản mô phỏng nhanh'
                  : 'Chạy thử kịch bản tấn công mô phỏng'
              }
              onClick={() => {
                setActiveTab('overview');
                handleSimulate('sqli');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Zap className="w-3.5 h-3.5" />
              Thử nghiệm tấn công
            </button>
            <button
              type="button"
              onClick={handleLogout}
              title="Đăng xuất phiên quản trị"
              aria-label="Đăng xuất"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Đăng xuất</span>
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
              dataSourceMode={snapshot.dataSourceMode}
              onManualBlock={handleManualBlock}
              onUnblock={handleUnblock}
              onResync={handleResyncFirewall}
              onAddWhitelist={handleAddWhitelist}
              onRemoveWhitelist={handleRemoveWhitelist}
            />
          )}

          {activeTab === 'fim' && (
            <FimVulnPanel
              fimFiles={snapshot.fimFiles}
              vulns={snapshot.vulns}
              dataSourceMode={snapshot.dataSourceMode}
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
