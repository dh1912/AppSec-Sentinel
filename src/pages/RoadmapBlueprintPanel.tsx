import { useMemo, useState } from 'react';
import { Check, CheckSquare, Copy, Download, Square } from 'lucide-react';
import { PYTHON_BLUEPRINT_FILES } from '../data/pythonBlueprint';
import type { RoadmapTask } from '../types';

interface RoadmapBlueprintPanelProps {
  roadmap: RoadmapTask[];
  onToggleTask: (taskId: string) => Promise<void>;
}

export function RoadmapBlueprintPanel({
  roadmap,
  onToggleTask,
}: RoadmapBlueprintPanelProps) {
  const [activeFileId, setActiveFileId] = useState(PYTHON_BLUEPRINT_FILES[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const phases = useMemo(() => {
    const map = new Map<
      string,
      { phaseId: string; phaseTitle: string; weeks: string; tasks: RoadmapTask[] }
    >();
    for (const task of roadmap) {
      const existing = map.get(task.phaseId);
      if (existing) {
        existing.tasks.push(task);
      } else {
        map.set(task.phaseId, {
          phaseId: task.phaseId,
          phaseTitle: task.phaseTitle,
          weeks: task.weeks,
          tasks: [task],
        });
      }
    }
    return Array.from(map.values());
  }, [roadmap]);

  const completedCount = roadmap.filter((t) => t.completed).length;
  const progressPct = roadmap.length
    ? Math.round((completedCount / roadmap.length) * 100)
    : 0;

  const activeFile =
    PYTHON_BLUEPRINT_FILES.find((f) => f.id === activeFileId) ||
    PYTHON_BLUEPRINT_FILES[0];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(activeFile.code);
    setCopiedId(activeFile.id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleDownload = () => {
    const blob = new Blob([activeFile.code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeFile.filename.split('/').pop() || 'module.py';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Thesis Implementation Roadmap */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Lộ trình Triển khai Đồ án Môn học (8 Tuần · 4 Giai đoạn)
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Đánh dấu tiến độ từng hạng mục khi bạn cài đặt cụm Python FastAPI, PostgreSQL và Redis ngoài thực tế.
            </p>
          </div>
          <div className="text-right font-mono tabular-nums">
            <div className="text-lg font-bold text-slate-900 dark:text-slate-100">
              {completedCount}/{roadmap.length} ({progressPct}%)
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              Mốc công việc hoàn thành
            </div>
          </div>
        </div>

        <div className="w-full h-2 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
          <div
            className="h-full bg-blue-600 transition-all duration-300"
            style={{ width: `${progressPct}%` }}
          />
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {phases.map((phase) => (
            <div key={phase.phaseId} className="py-4 first:pt-2 last:pb-0 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {phase.phaseTitle}
                </h4>
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  {phase.weeks}
                </span>
              </div>

              <div className="space-y-2">
                {phase.tasks.map((task) => (
                  <button
                    key={task.id}
                    type="button"
                    onClick={() => onToggleTask(task.id)}
                    className="w-full text-left flex items-start gap-3 p-3 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                  >
                    {task.completed ? (
                      <CheckSquare className="w-4 h-4 text-blue-500 shrink-0 mt-0.5" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div
                        className={`text-xs font-medium ${
                          task.completed
                            ? 'line-through text-slate-400 dark:text-slate-500'
                            : 'text-slate-900 dark:text-slate-100'
                        }`}
                      >
                        {task.title}
                      </div>
                      <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        {task.deliverable} · <span className="font-mono">{task.stackTags.join(' / ')}</span>
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Python FastAPI + PostgreSQL + Redis Reference Code */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Mã nguồn Tham chiếu Python (FastAPI · PostgreSQL · Redis · Docker)
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Các module lõi sẵn sàng đưa vào thư mục đồ án của bạn để chạy với Docker Compose.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              {copiedId === activeFile.id ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                  Đã sao chép
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Sao chép mã
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Tải tệp
            </button>
          </div>
        </div>

        <div className="px-5 pt-3 border-b border-slate-200 dark:border-slate-800 flex items-center gap-1 overflow-x-auto bg-slate-50/70 dark:bg-slate-950/60">
          {PYTHON_BLUEPRINT_FILES.map((file) => {
            const active = file.id === activeFile.id;
            return (
              <button
                key={file.id}
                type="button"
                onClick={() => setActiveFileId(file.id)}
                className={`px-3 py-2 text-xs font-mono border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'border-blue-500 text-blue-600 dark:text-blue-400 font-semibold'
                    : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {file.filename}
              </button>
            );
          })}
        </div>

        <div className="p-5 space-y-3">
          <div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {activeFile.title}
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {activeFile.summary}
            </div>
          </div>

          <pre className="p-4 rounded-md bg-slate-950 text-slate-100 border border-slate-800 text-xs font-mono overflow-x-auto leading-relaxed">
            <code>{activeFile.code}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
