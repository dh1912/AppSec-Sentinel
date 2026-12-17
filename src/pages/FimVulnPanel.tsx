import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileWarning,
  Plus,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import type { FimFileEntry, Severity, VulnFinding } from '../types';

interface FimVulnPanelProps {
  fimFiles: FimFileEntry[];
  vulns: VulnFinding[];
  dataSourceMode?: 'simulation' | 'fastapi';
  onRestoreFim: (id: string, mode: 'recheck_file' | 'accept_new_baseline') => Promise<void>;
  onSimulateFimTamper: () => Promise<void>;
  onAddFimFile: (path: string, service: string) => Promise<boolean>;
  onScanFim: () => Promise<void>;
  onScanVulns: () => Promise<void>;
  onToggleVuln: (id: string) => Promise<void>;
}

function shortHash(hash: string): string {
  if (!hash) return '—';
  if (hash.length <= 22) return hash;
  return `${hash.slice(0, 12)}...${hash.slice(-8)}`;
}

function formatVulnSeverity(sev: Severity | 'Unknown'): { label: string; className: string } {
  switch (sev) {
    case 'Critical':
      return { label: 'Nghiêm trọng', className: 'text-red-600 dark:text-red-400 font-medium' };
    case 'High':
      return { label: 'Cao', className: 'text-red-600 dark:text-red-400 font-medium' };
    case 'Medium':
      return { label: 'Trung bình', className: 'text-amber-600 dark:text-amber-400 font-medium' };
    case 'Low':
      return { label: 'Thấp', className: 'text-slate-500 dark:text-slate-400' };
    default:
      return { label: 'Không xác định', className: 'text-slate-500 dark:text-slate-400 font-medium' };
  }
}

export function FimVulnPanel({
  fimFiles,
  vulns,
  dataSourceMode = 'simulation',
  onRestoreFim,
  onSimulateFimTamper,
  onAddFimFile,
  onScanFim,
  onScanVulns,
  onToggleVuln,
}: FimVulnPanelProps) {
  const [newPath, setNewPath] = useState('');
  const [newService, setNewService] = useState('');
  const [busy, setBusy] = useState(false);
  const isLiveFastApi = dataSourceMode === 'fastapi';

  const handleAddFim = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPath.trim()) return;
    setBusy(true);
    try {
      const ok = await onAddFimFile(newPath.trim(), newService.trim() || 'FastAPI App Service');
      if (ok) {
        setNewPath('');
        setNewService('');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* FIM Section */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Giám sát Toàn vẹn Tệp Hệ thống (FIM · SHA-256)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {isLiveFastApi
                ? 'Daemon Python Watchdog đối chiếu mã băm SHA-256 thực tế trên đĩa với baseline lưu trên PostgreSQL'
                : 'Chế độ mô phỏng: danh sách tệp và mã băm SHA-256 phục vụ minh họa, không đọc tệp thật trên máy chủ'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onScanFim}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Kiểm tra toàn bộ
            </button>
            <button
              type="button"
              disabled={isLiveFastApi}
              onClick={onSimulateFimTamper}
              title={
                isLiveFastApi
                  ? 'Nút giả lập bị tắt trong chế độ FastAPI Live'
                  : 'Giả lập thay đổi hash tệp trong dữ liệu mô phỏng'
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <FileWarning className="w-3.5 h-3.5 text-amber-500" />
              Giả lập sửa tệp trái phép
            </button>
          </div>
        </div>

        <form
          onSubmit={handleAddFim}
          className="p-4 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 sm:grid-cols-12 gap-2.5 bg-slate-50/70 dark:bg-slate-950/50"
        >
          <input
            type="text"
            value={newPath}
            onChange={(e) => setNewPath(e.target.value)}
            placeholder={
              isLiveFastApi
                ? 'Đường dẫn tệp thật trong thư mục FIM_WATCH_PATHS (VD: /app/app/core/config.py)'
                : 'Đường dẫn tệp mô phỏng (VD: /etc/nginx/conf.d/ssl.conf)'
            }
            className="sm:col-span-6 px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            required
          />
          <input
            type="text"
            value={newService}
            onChange={(e) => setNewService(e.target.value)}
            placeholder="Dịch vụ liên quan (VD: FastAPI Core Config)"
            className="sm:col-span-4 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
          />
          <button
            type="submit"
            disabled={busy}
            className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            Thêm Baseline
          </button>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-4 font-medium">Đường dẫn tệp &amp; Dịch vụ</th>
                <th className="py-3 px-4 font-medium">Baseline SHA-256</th>
                <th className="py-3 px-4 font-medium">Hiện tại SHA-256</th>
                <th className="py-3 px-4 font-medium">Trạng thái</th>
                <th className="py-3 px-4 font-medium text-right">Xử lý</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {fimFiles.map((file) => {
                const isPending = file.status === 'PendingApproval';
                const isModified = file.status !== 'Verified';
                const rowSimulated = file.isSimulated ?? !isLiveFastApi;
                return (
                  <tr key={file.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-4">
                      <div className="font-mono font-medium text-slate-900 dark:text-slate-100 flex items-center gap-2">
                        <span>{file.path}</span>
                        {rowSimulated && (
                          <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800 shrink-0">
                            Mô phỏng
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {file.service}
                        {file.changedBy ? ` · ${file.changedBy}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {shortHash(file.baselineSha256)}
                    </td>
                    <td
                      className={`py-3 px-4 font-mono tabular-nums whitespace-nowrap ${
                        isPending
                          ? 'text-amber-600 dark:text-amber-400 font-semibold'
                          : isModified
                            ? 'text-red-600 dark:text-red-400 font-semibold'
                            : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {shortHash(file.currentSha256)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {isPending ? (
                        <span className="inline-flex items-center gap-1.5 text-amber-600 dark:text-amber-400 font-medium">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Chờ duyệt Baseline
                        </span>
                      ) : file.status === 'Missing' ? (
                        <span className="inline-flex items-center gap-1.5 text-red-600 dark:text-red-400 font-medium">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Tệp bị thiếu
                        </span>
                      ) : isModified ? (
                        <span className="inline-flex items-center gap-1.5 text-red-600 dark:text-red-400 font-medium">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Đã bị sửa đổi
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Khớp Baseline
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      {isPending ? (
                        <button
                          type="button"
                          onClick={() => onRestoreFim(file.id, 'accept_new_baseline')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          Duyệt làm Baseline
                        </button>
                      ) : isModified ? (
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onRestoreFim(file.id, 'recheck_file')}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                          >
                            <RefreshCw className="w-3 h-3" />
                            {isLiveFastApi ? 'Kiểm tra lại tệp' : 'Đặt lại trạng thái'}
                          </button>
                          <button
                            type="button"
                            onClick={() => onRestoreFim(file.id, 'accept_new_baseline')}
                            className="px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            Chấp nhận Baseline mới
                          </button>
                        </div>
                      ) : (
                        <span className="text-slate-400 dark:text-slate-500">Không có sai lệch</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Vulnerability Findings Section */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Quét Lỗ hổng Phụ thuộc &amp; Cấu hình Ứng dụng ({vulns.filter((v) => v.status === 'Open').length} đang mở)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {isLiveFastApi
                ? 'Kết quả quét thực tế từ `pip-audit` và kiểm tra cấu hình CORS FastAPI (hiển thị CVSS/mức độ theo dữ liệu thực)'
                : 'Chế độ mô phỏng: danh sách CVE mẫu và giả lập thêm lỗ hổng để minh họa quy trình vá'}
            </p>
          </div>
          <button
            type="button"
            onClick={onScanVulns}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            {isLiveFastApi ? 'Chạy quét pip-audit' : 'Mô phỏng quét pip-audit'}
          </button>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {vulns.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Chưa có lỗ hổng nào được ghi nhận. Nhấn nút quét phía trên để kiểm tra.
            </div>
          ) : (
            vulns.map((v) => {
              const isOpen = v.status === 'Open';
              const sevInfo = formatVulnSeverity(v.severity);
              return (
                <div
                  key={v.id}
                  className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4"
                >
                  <div className="space-y-1 max-w-3xl">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {v.cveId}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                        {v.cvss !== null && v.cvss !== undefined
                          ? `CVSS ${v.cvss.toFixed(1)}`
                          : 'CVSS Chưa xác định'}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className={sevInfo.className}>Mức độ {sevInfo.label}</span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {v.component}
                      </span>
                    </div>
                    <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      {v.title}
                    </div>
                    <div className="text-xs text-slate-600 dark:text-slate-400">
                      Khuyến nghị: {v.remediation}
                    </div>
                  </div>

                  <div className="shrink-0">
                    {v.status === 'Resolved' ? (
                      <span className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Đã vá (Hết ảnh hưởng)
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onToggleVuln(v.id)}
                        className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                          isOpen
                            ? 'border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
                            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        {isOpen ? 'Đánh dấu đã vá' : 'Đã khắc phục (Mở lại)'}
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
