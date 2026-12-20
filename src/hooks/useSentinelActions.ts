import { useState } from 'react';
import type { EnforcementLayer, SentinelSnapshot } from '../types';

interface UseSentinelActionsOptions {
  snapshot: SentinelSnapshot;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  onSnapshot: (snapshot: SentinelSnapshot) => void;
  onToast: (message: string, kind?: 'info' | 'error') => void;
}

export function useSentinelActions({
  snapshot,
  authFetch,
  onSnapshot,
  onToast,
}: UseSentinelActionsOptions) {
  const [switchingMode, setSwitchingMode] = useState(false);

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
        onToast(data.error || 'Không thể chuyển chế độ dữ liệu.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(
        nextMode === 'fastapi'
          ? 'Đã chuyển sang dữ liệu trực tiếp từ FastAPI Backend.'
          : 'Đã chuyển sang Chế độ Mô phỏng (Simulation).',
      );
    } catch {
      onToast('Không thể kết nối máy chủ khi chuyển chế độ.', 'error');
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
        onToast(data.error || 'Mô phỏng thất bại.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      if (data.event) {
        onToast(
          `[Mô phỏng] Phát hiện ${data.event.attackType} từ ${data.event.sourceIp}${data.event.autoBlocked ? ' — đã tự động chặn IP' : ''}.`,
        );
      } else {
        onToast('Yêu cầu không khớp quy tắc nào đang bật.');
      }
    } catch {
      onToast('Lỗi kết nối khi chạy kịch bản mô phỏng.', 'error');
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
        onToast(data.error || 'Không thể phân tích payload.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      if (data.detected && data.event) {
        onToast(
          data.blockNote
            ? `Phát hiện ${data.event.attackType}. ${data.blockNote}`
            : `Phát hiện ${data.event.attackType} (${data.event.matchedPattern})${data.event.autoBlocked ? ' — đã tự động chặn IP' : ''}.`,
        );
      } else {
        onToast('Payload hợp lệ, không phát hiện dấu hiệu tấn công.');
      }
    } catch {
      onToast('Lỗi kết nối máy chủ khi phân tích payload.', 'error');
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
        onToast(data.error || 'Không thể cập nhật trạng thái sự kiện.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      if (action === 'block_ip' && data.ok === false) {
        onToast(data.message || 'Không thể đưa IP vào danh sách chặn.', 'error');
        return;
      }
      if (action === 'block_ip' && data.message) {
        onToast(`Đã áp dụng chặn IP. ${data.message}`);
        return;
      }
      onToast(
        action === 'acknowledge'
          ? `Đã đánh dấu xử lý sự kiện ${eventId}.`
          : 'Đã đưa IP vào danh sách chặn WAF/Firewall.',
      );
    } catch {
      onToast('Không thể cập nhật trạng thái sự kiện.', 'error');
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
        onToast(data.error || 'Không thể chặn IP.', 'error');
        return false;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(
        data.note
          ? `Đã chặn ${body.ip}. ${data.note}`
          : snapshot.dataSourceMode === 'fastapi'
            ? `Đã chặn ${body.ip} (trạng thái: ${data.enforcement_status || body.layer}).`
            : `[Mô phỏng] Đã thêm ${body.ip} vào danh sách chặn thử nghiệm.`,
      );
      return true;
    } catch {
      onToast('Lỗi kết nối khi cập nhật danh sách chặn.', 'error');
      return false;
    }
  };

  const handleUnblock = async (ip: string) => {
    try {
      const res = await authFetch(`/api/firewall/block/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data.snapshot) onSnapshot(data.snapshot);
      if (!res.ok) {
        onToast(data.error || 'Không thể gỡ chặn IP.', 'error');
        return;
      }
      onToast(`Đã gỡ chặn IP ${ip}.`);
    } catch {
      onToast('Không thể gỡ chặn IP.', 'error');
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
      if (data.snapshot) onSnapshot(data.snapshot);
      if (!res.ok) {
        onToast(data.error || 'Đồng bộ lại lớp chặn thất bại.', 'error');
        return;
      }
      onToast(
        `Đã đồng bộ lại lớp chặn (gỡ ${data.reaped ?? 0} TTL hết hạn, đồng bộ ${data.active_synced ?? 0} IP).`,
      );
    } catch {
      onToast('Không thể đồng bộ lại lớp chặn.', 'error');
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
        onToast(data.error || 'Không thể thêm vào Whitelist.', 'error');
        return false;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(`Đã thêm ${ip} vào Whitelist bảo vệ.`);
      return true;
    } catch {
      onToast('Lỗi khi cập nhật Whitelist.', 'error');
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
        onToast(data.error || 'Không thể xóa IP khỏi Whitelist.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(`Đã xóa ${ip} khỏi Whitelist.`);
    } catch {
      onToast('Không thể xóa IP khỏi Whitelist.', 'error');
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
      if (data.snapshot) onSnapshot(data.snapshot);
      if (!res.ok) {
        onToast(data.error || 'Không thể xử lý trạng thái FIM.', 'error');
        return;
      }
      if (data.message) {
        onToast(data.message);
        return;
      }
      onToast(
        data.isSimulated
          ? mode === 'recheck_file'
            ? '[Mô phỏng] Đã đặt lại trạng thái FIM trong dữ liệu mô phỏng.'
            : '[Mô phỏng] Đã chấp nhận giá trị hiện tại làm baseline mô phỏng.'
          : mode === 'recheck_file'
            ? 'Tệp trên đĩa đã khớp với mã băm baseline gốc.'
            : 'Đã cập nhật mã băm trên đĩa làm baseline mới.',
      );
    } catch {
      onToast('Không thể xử lý trạng thái FIM.', 'error');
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
        onToast(data.error || 'Không thể thêm tệp FIM.', 'error');
        return false;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(
        data.isSimulated
          ? `[Mô phỏng] Đã thêm ${path} vào danh sách FIM mô phỏng.`
          : `Đã tạo baseline SHA-256 thực tế cho ${path}.`,
      );
      return true;
    } catch {
      onToast('Lỗi kết nối khi thêm tệp FIM.', 'error');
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
        onToast(data.error || 'Không thể kiểm tra toàn bộ tệp FIM.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      if (data.isSimulated) {
        onToast(`[Mô phỏng] Đã làm mới mốc kiểm tra cho ${data.checkedCount ?? 0} tệp mô phỏng.`);
      } else {
        onToast(
          `Đã quét SHA-256 trên đĩa cho ${data.checkedCount ?? 0} tệp (${data.modifiedCount ?? 0} bị sửa, ${data.missingCount ?? 0} bị thiếu).`,
        );
      }
    } catch {
      onToast('Không thể kiểm tra toàn bộ tệp FIM.', 'error');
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
      if (data.snapshot) onSnapshot(data.snapshot);
      if (!res.ok) {
        onToast(data.error || 'Lỗi khi chạy quét lỗ hổng.', 'error');
        return;
      }
      const added = data.addedCount ?? 0;
      const resolved = data.resolvedCount ?? 0;
      if (data.isSimulated) {
        onToast(
          added > 0
            ? `[Mô phỏng] Đã thêm ${added} CVE mẫu vào danh sách (tổng ${data.total ?? 0} mục).`
            : `[Mô phỏng] Không phát sinh CVE mẫu mới (tổng ${data.total ?? 0} mục).`,
        );
      } else {
        onToast(
          `Đã chạy pip-audit: thêm ${added} mục mới, ${resolved} mục đã được vá (${data.total ?? 0} phát hiện hiện tại).`,
        );
      }
    } catch {
      onToast('Lỗi khi chạy quét lỗ hổng.', 'error');
    }
  };

  const handleToggleVuln = async (id: string) => {
    try {
      const res = await authFetch(`/api/vulns/${id}`, { method: 'PATCH' });
      const data = await res.json();
      if (!res.ok) {
        onToast(data.error || 'Lỗi khi cập nhật lỗ hổng.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast('Đã cập nhật trạng thái lỗ hổng.');
    } catch {
      onToast('Lỗi khi cập nhật lỗ hổng.', 'error');
    }
  };

  const handleUpdateRule = async (
    id: string,
    patch: {
      enabled?: boolean;
      autoBlock?: boolean;
      thresholdValue?: number;
      blockTtlMinutes?: number;
      mode?: 'enforce' | 'detect_only';
    },
  ) => {
    try {
      const res = await authFetch(`/api/rules/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      const data = await res.json();
      if (!res.ok) {
        onToast(data.error || 'Lỗi khi lưu cấu hình quy tắc.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast(`Đã cập nhật quy tắc ${id}.`);
    } catch {
      onToast('Lỗi khi lưu cấu hình quy tắc.', 'error');
    }
  };

  const handleToggleRoadmapTask = async (taskId: string) => {
    try {
      const res = await authFetch(`/api/roadmap/${taskId}`, { method: 'PATCH' });
      const data = await res.json();
      if (!res.ok) {
        onToast(data.error || 'Không thể cập nhật tiến độ lộ trình.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
    } catch {
      onToast('Không thể cập nhật tiến độ lộ trình.', 'error');
    }
  };

  const handleResetDemo = async () => {
    try {
      const res = await authFetch('/api/reset', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        onToast(data.error || 'Không thể đặt lại dữ liệu.', 'error');
        return;
      }
      if (data.snapshot) onSnapshot(data.snapshot);
      onToast('Đã khôi phục dữ liệu mẫu ban đầu.');
    } catch {
      onToast('Không thể đặt lại dữ liệu.', 'error');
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

  return {
    switchingMode,
    handleToggleDataMode,
    handleSimulate,
    handleIngestCustom,
    handleEventAction,
    handleManualBlock,
    handleUnblock,
    handleResyncFirewall,
    handleAddWhitelist,
    handleRemoveWhitelist,
    handleRestoreFim,
    handleAddFimFile,
    handleScanFim,
    handleScanVulns,
    handleToggleVuln,
    handleUpdateRule,
    handleToggleRoadmapTask,
    handleResetDemo,
    handleExportCsv,
  };
}
