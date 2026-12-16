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
import type { FimFileEntry, VulnFinding } from '../types';

interface FimVulnPanelProps {
  fimFiles: FimFileEntry[];
  vulns: VulnFinding[];
  onRestoreFim: (id: string, mode: 'restore_baseline' | 'accept_new_baseline') => Promise<void>;
  onSimulateFimTamper: () => Promise<void>;
  onAddFimFile: (path: string, service: string) => Promise<boolean>;
  onScanFim: () => Promise<void>;
  onScanVulns: () => Promise<void>;
  onToggleVuln: (id: string) => Promise<void>;
}

function shortHash(hash: string): string {
  return `${hash.slice(0, 12)}...${hash.slice(-8)}`;
}

export function FimVulnPanel({
  fimFiles,
  vulns,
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
              Daemon Python Watchdog đối chiếu mã băm SHA-256 theo thời gian thực với baseline lưu trên PostgreSQL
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
              onClick={onSimulateFimTamper}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer"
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
            placeholder="Đường dẫn tệp giám sát mới (VD: /app/backend/requirements.txt)"
            className="sm:col-span-6 px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            required
          />
          <input
            type="text"
            value={newService}
            onChange={(e) => setNewService(e.target.value)}
            placeholder="Dịch vụ liên quan (VD: Python Dependencies)"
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
                <th className="py-3 px-4 font-medium text-right">Khắc phục</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {fimFiles.map((file) => {
                const isModified = file.status !== 'Verified';
                return (
                  <tr key={file.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-4">
                      <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {file.path}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {file.service}
                        {file.changedBy ? ` · Thay đổi bởi ${file.changedBy}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {shortHash(file.baselineSha256)}
                    </td>
                    <td
                      className={`py-3 px-4 font-mono tabular-nums whitespace-nowrap ${
                        isModified
                          ? 'text-red-600 dark:text-red-400 font-semibold'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {shortHash(file.currentSha256)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {isModified ? (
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
                      {isModified ? (
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onRestoreFim(file.id, 'restore_baseline')}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                          >
                            <RefreshCw className="w-3 h-3" />
                            Khôi phục bản gốc
                          </button>
                          <button
                            type="button"
                            onClick={() => onRestoreFim(file.id, 'accept_new_baseline')}
                            className="px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            Cập nhật Baseline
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
              Tổng hợp kết quả rà soát từ `pip-audit`, cấu hình CORS FastAPI và chính sách header Nginx
            </p>
          </div>
          <button
            type="button"
            onClick={onScanVulns}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            Chạy quét pip-audit
          </button>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {vulns.map((v) => {
            const isOpen = v.status === 'Open';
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
                      CVSS {v.cvss.toFixed(1)}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span
                      className={
                        v.severity === 'High' || v.severity === 'Critical'
                          ? 'text-red-600 dark:text-red-400 font-medium'
                          : v.severity === 'Medium'
                            ? 'text-amber-600 dark:text-amber-400 font-medium'
                            : 'text-slate-500 dark:text-slate-400'
                      }
                    >
                      Mức độ {v.severity === 'High' ? 'Cao' : v.severity === 'Medium' ? 'Trung bình' : 'Thấp'}
                    </span>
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
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
