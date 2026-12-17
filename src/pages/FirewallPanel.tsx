import { useMemo, useState } from 'react';
import { Ban, Check, Copy, Plus, RefreshCw, ShieldCheck, Trash2, Unlock } from 'lucide-react';
import type { BlockedIpEntry, EnforcementLayer, WhitelistEntry } from '../types';

interface FirewallPanelProps {
  blockedIps: BlockedIpEntry[];
  whitelist: WhitelistEntry[];
  dataSourceMode?: 'simulation' | 'fastapi';
  onManualBlock: (data: {
    ip: string;
    reason: string;
    layer: EnforcementLayer;
    ttlMinutes: number;
  }) => Promise<boolean>;
  onUnblock: (ip: string) => Promise<void>;
  onResync?: () => Promise<void>;
  onAddWhitelist: (ip: string, label: string) => Promise<boolean>;
  onRemoveWhitelist: (ip: string) => Promise<void>;
}

function enforcementStatusLabel(
  status: string | undefined,
  dataSourceMode: 'simulation' | 'fastapi' | undefined,
): { label: string; className: string } {
  if (status === 'simulation_only' || (!status && dataSourceMode !== 'fastapi')) {
    return {
      label: 'Chỉ mô phỏng (Simulation)',
      className: 'text-amber-600 dark:text-amber-400',
    };
  }
  switch (status) {
    case 'iptables_and_nginx_enforced':
      return {
        label: 'Đã đồng bộ Nginx WAF & iptables',
        className: 'text-emerald-600 dark:text-emerald-400',
      };
    case 'iptables_disabled_nginx_only':
      return {
        label: 'Nginx WAF (iptables đang tắt)',
        className: 'text-blue-600 dark:text-blue-400',
      };
    case 'iptables_unsupported_nginx_only':
      return {
        label: 'Nginx WAF (iptables không khả dụng)',
        className: 'text-amber-600 dark:text-amber-400',
      };
    case 'iptables_permission_denied_nginx_only':
      return {
        label: 'Nginx WAF (thiếu quyền iptables)',
        className: 'text-amber-600 dark:text-amber-400',
      };
    case 'nginx_conf_synced':
      return {
        label: 'Đã ghi blocked_ips.conf (Nginx WAF)',
        className: 'text-blue-600 dark:text-blue-400',
      };
    case 'redis_failed_nginx_only':
      return {
        label: 'Chỉ ghi Nginx WAF (Redis lỗi)',
        className: 'text-amber-600 dark:text-amber-400',
      };
    case 'redis_only_nginx_sync_failed':
      return {
        label: 'Chỉ lưu Redis (lỗi ghi Nginx conf)',
        className: 'text-red-600 dark:text-red-400',
      };
    case 'iptables_only_redis_nginx_failed':
      return {
        label: 'Chỉ chặn iptables (Redis/Nginx lỗi)',
        className: 'text-amber-600 dark:text-amber-400',
      };
    case 'unblock_redis_failed':
      return {
        label: 'Gỡ chặn chưa hoàn tất (Redis lỗi — cần đồng bộ lại)',
        className: 'text-red-600 dark:text-red-400',
      };
    case 'unblock_nginx_sync_failed':
      return {
        label: 'Gỡ chặn chưa đồng bộ Nginx conf',
        className: 'text-red-600 dark:text-red-400',
      };
    case 'trusted_proxy_protected':
      return {
        label: 'Proxy tin cậy được miễn trừ tự động chặn',
        className: 'text-blue-600 dark:text-blue-400',
      };
    default:
      return {
        label: 'Chưa xác định trạng thái lớp chặn',
        className: 'text-slate-500 dark:text-slate-400',
      };
  }
}

function formatRemaining(expiresAt: string | null): string {
  if (!expiresAt) return 'Vĩnh viễn';
  const diffMs = new Date(expiresAt).getTime() - Date.now();
  if (diffMs <= 0) return 'Sắp gỡ';
  const mins = Math.ceil(diffMs / 60_000);
  return `Còn ${mins} phút`;
}

export function FirewallPanel({
  blockedIps,
  whitelist,
  dataSourceMode = 'simulation',
  onManualBlock,
  onUnblock,
  onResync,
  onAddWhitelist,
  onRemoveWhitelist,
}: FirewallPanelProps) {
  const [blockIp, setBlockIp] = useState('');
  const [blockLayer, setBlockLayer] = useState<EnforcementLayer>('WAF Nginx');
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [reason, setReason] = useState('');
  const [wlIp, setWlIp] = useState('');
  const [wlLabel, setWlLabel] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [ruleFormat, setRuleFormat] = useState<'nginx' | 'iptables'>('nginx');
  const [copiedRules, setCopiedRules] = useState(false);

  const generatedRules = useMemo(() => {
    if (blockedIps.length === 0) {
      return ruleFormat === 'nginx'
        ? '# Chưa có IP nào đang bị chặn trong blocked_ips.conf'
        : '# Chưa có quy tắc DROP nào trong bảng INPUT';
    }
    if (ruleFormat === 'nginx') {
      return blockedIps.map((b) => `deny ${b.ip}; # ${b.reason}`).join('\n');
    }
    return blockedIps
      .map((b) => `iptables -I INPUT 1 -s ${b.ip} -j DROP # ${b.attackType}`)
      .join('\n');
  }, [blockedIps, ruleFormat]);

  const handleCopyRules = async () => {
    await navigator.clipboard.writeText(generatedRules);
    setCopiedRules(true);
    setTimeout(() => setCopiedRules(false), 1800);
  };

  const handleBlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockIp.trim()) return;
    setSubmitting(true);
    try {
      const ok = await onManualBlock({
        ip: blockIp.trim(),
        reason: reason.trim() || 'Chặn thủ công qua bảng điều khiển SOC',
        layer: blockLayer,
        ttlMinutes,
      });
      if (ok) {
        setBlockIp('');
        setReason('');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleWhitelistSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wlIp.trim()) return;
    setSubmitting(true);
    try {
      const ok = await onAddWhitelist(wlIp.trim(), wlLabel.trim() || 'IP nội bộ tin cậy');
      if (ok) {
        setWlIp('');
        setWlLabel('');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
        {/* Active Blocklist */}
        <div className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Danh sách IP Đang Bị Chặn ({blockedIps.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {dataSourceMode === 'fastapi'
                  ? 'Đồng bộ Redis TTL sang Nginx WAF (`blocked_ips.conf`) và hiển thị trạng thái thực thi `iptables` thực tế'
                  : 'Chế độ mô phỏng: danh sách chặn lưu nội bộ để kiểm thử, chưa áp dụng lên Nginx WAF hoặc iptables thật'}
              </p>
            </div>
            {dataSourceMode === 'fastapi' && onResync && (
              <button
                type="button"
                onClick={onResync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Đồng bộ lại lớp chặn
              </button>
            )}
          </div>

          <form
            onSubmit={handleBlockSubmit}
            className="p-4 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 sm:grid-cols-12 gap-2.5 bg-slate-50/70 dark:bg-slate-950/50"
          >
            <input
              type="text"
              value={blockIp}
              onChange={(e) => setBlockIp(e.target.value)}
              placeholder="Địa chỉ IP (VD: 198.51.100.24)"
              className="sm:col-span-3 px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              required
            />
            <select
              value={blockLayer}
              onChange={(e) => setBlockLayer(e.target.value as EnforcementLayer)}
              className="sm:col-span-3 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value="WAF Nginx">WAF Nginx</option>
              <option value="Firewall iptables">Firewall iptables</option>
            </select>
            <select
              value={ttlMinutes}
              onChange={(e) => setTtlMinutes(Number(e.target.value))}
              className="sm:col-span-2 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value={15}>15 phút</option>
              <option value={60}>60 phút</option>
              <option value={1440}>24 giờ</option>
              <option value={0}>Vĩnh viễn</option>
            </select>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Lý do chặn..."
              className="sm:col-span-2 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={submitting}
              className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md bg-red-600 hover:bg-red-700 text-white whitespace-nowrap cursor-pointer disabled:opacity-50"
            >
              <Ban className="w-3.5 h-3.5" />
              Chặn IP
            </button>
          </form>

          {blockedIps.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
              Hiện chưa có địa chỉ IP nào đang bị chặn trên Firewall hoặc WAF.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-4 font-medium">Địa chỉ IP</th>
                    <th className="py-3 px-4 font-medium">Lý do & Lớp thực thi</th>
                    <th className="py-3 px-4 font-medium">Thời hạn (TTL)</th>
                    <th className="py-3 px-4 font-medium text-right">Thao tác</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {blockedIps.map((item) => {
                    const enf = enforcementStatusLabel(item.enforcementStatus, dataSourceMode);
                    return (
                      <tr key={item.ip} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                            {item.ip}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                            {item.triggerType === 'Auto-Rule' ? 'Tự động' : 'Thủ công'} · {item.hitCount} lượt vi phạm
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-800 dark:text-slate-200">{item.reason}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {item.layer} · {item.attackType} ·{' '}
                            <span className={`font-medium ${enf.className}`}>{enf.label}</span>
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-amber-600 dark:text-amber-400 whitespace-nowrap">
                          {formatRemaining(item.expiresAt)}
                        </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                        <button
                          type="button"
                          onClick={() => onAddWhitelist(item.ip, 'Chuyển từ danh sách chặn')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                          Whitelist
                        </button>
                        <button
                          type="button"
                          onClick={() => onUnblock(item.ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          <Unlock className="w-3.5 h-3.5" />
                          Gỡ chặn
                        </button>
                      </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Whitelist Guard */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Danh sách Ngoại lệ (Whitelist)
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Các IP trong danh sách này được miễn trừ hoàn toàn khỏi cơ chế tự động chặn nhằm chống tự khóa nhầm quản trị viên.
            </p>
          </div>

          <form onSubmit={handleWhitelistSubmit} className="space-y-2">
            <input
              type="text"
              value={wlIp}
              onChange={(e) => setWlIp(e.target.value)}
              placeholder="IP tin cậy (VD: 10.0.0.50)"
              className="w-full px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              required
            />
            <input
              type="text"
              value={wlLabel}
              onChange={(e) => setWlLabel(e.target.value)}
              placeholder="Ghi chú (VD: Máy giảng viên phản biện)"
              className="w-full px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white cursor-pointer disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5" />
              Thêm vào Whitelist
            </button>
          </form>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
            {whitelist.map((item) => (
              <div
                key={item.ip}
                className="py-3 flex items-center justify-between gap-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                    {item.ip}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {item.label}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onRemoveWhitelist(item.ip)}
                  aria-label={`Xóa ${item.ip} khỏi Whitelist`}
                  className="p-1.5 text-slate-400 hover:text-red-500 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live Enforcement Config Output */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Cấu hình Thực thi Sinh tự động (Nginx WAF &amp; iptables)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Kết xuất trực tiếp từ trạng thái danh sách chặn của mô-đun Enforcer Giai đoạn 3
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md">
              <button
                type="button"
                onClick={() => setRuleFormat('nginx')}
                className={`px-3 py-1 text-xs font-mono rounded transition-colors cursor-pointer ${
                  ruleFormat === 'nginx'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                blocked_ips.conf
              </button>
              <button
                type="button"
                onClick={() => setRuleFormat('iptables')}
                className={`px-3 py-1 text-xs font-mono rounded transition-colors cursor-pointer ${
                  ruleFormat === 'iptables'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                iptables
              </button>
            </div>
            <button
              type="button"
              onClick={handleCopyRules}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              {copiedRules ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                  Đã sao chép
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Sao chép
                </>
              )}
            </button>
          </div>
        </div>
        <pre className="p-3.5 rounded-md bg-slate-950 text-slate-100 border border-slate-800 text-xs font-mono overflow-x-auto leading-relaxed">
          <code>{generatedRules}</code>
        </pre>
      </div>
    </div>
  );
}
