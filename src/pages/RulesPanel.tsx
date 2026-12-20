import { useEffect, useState } from 'react';
import type { DetectionRule } from '../types';

interface RulesPanelProps {
  rules: DetectionRule[];
  onUpdateRule: (
    id: string,
    patch: {
      enabled?: boolean;
      autoBlock?: boolean;
      thresholdValue?: number;
      blockTtlMinutes?: number;
      mode?: 'enforce' | 'detect_only';
    },
  ) => Promise<void>;
}

interface RuleRowProps {
  rule: DetectionRule;
  onUpdateRule: RulesPanelProps['onUpdateRule'];
}

function RuleRow({ rule, onUpdateRule }: RuleRowProps) {
  const isWindowRule = rule.attackType === 'Brute-force' || rule.attackType === 'DDoS';
  const [thresholdDraft, setThresholdDraft] = useState(String(rule.thresholdValue));
  const [ttlDraft, setTtlDraft] = useState(String(rule.blockTtlMinutes));

  useEffect(() => {
    setThresholdDraft(String(rule.thresholdValue));
  }, [rule.thresholdValue]);

  useEffect(() => {
    setTtlDraft(String(rule.blockTtlMinutes));
  }, [rule.blockTtlMinutes]);

  const commitThreshold = () => {
    const parsed = Number(thresholdDraft);
    if (!Number.isFinite(parsed) || parsed < 3) {
      setThresholdDraft(String(rule.thresholdValue));
      return;
    }
    const clamped = Math.min(1000, Math.round(parsed));
    if (clamped !== rule.thresholdValue) {
      onUpdateRule(rule.id, { thresholdValue: clamped });
    }
  };

  const commitTtl = () => {
    const parsed = Number(ttlDraft);
    if (!Number.isFinite(parsed) || parsed < 0) {
      setTtlDraft(String(rule.blockTtlMinutes));
      return;
    }
    const clamped = Math.min(1440, Math.round(parsed));
    if (clamped !== rule.blockTtlMinutes) {
      onUpdateRule(rule.id, { blockTtlMinutes: clamped });
    }
  };

  return (
    <div className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
      <div className="space-y-1 max-w-2xl">
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
            {rule.id}
          </span>
          <span>·</span>
          <span>{rule.attackType}</span>
          <span>·</span>
          <span>{rule.mechanism}</span>
        </div>
        <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          {rule.name}
        </div>
        <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
          Điều kiện kích hoạt: {rule.thresholdText}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-4 text-xs shrink-0">
        {isWindowRule && (
          <label className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
            <span>Ngưỡng:</span>
            <input
              type="number"
              min={3}
              max={1000}
              value={thresholdDraft}
              onChange={(e) => setThresholdDraft(e.target.value)}
              onBlur={commitThreshold}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.currentTarget.blur();
                }
              }}
              className="w-20 px-2.5 py-1.5 font-mono tabular-nums rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </label>
        )}

        {rule.attackType !== 'FIM' && (
          <label className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
            <span>TTL (phút):</span>
            <input
              type="number"
              min={0}
              max={1440}
              value={ttlDraft}
              onChange={(e) => setTtlDraft(e.target.value)}
              onBlur={commitTtl}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.currentTarget.blur();
                }
              }}
              className="w-20 px-2.5 py-1.5 font-mono tabular-nums rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </label>
        )}

        {rule.attackType !== 'FIM' && (
          <button
            type="button"
            onClick={() =>
              onUpdateRule(rule.id, {
                mode: (rule.mode || 'enforce') === 'detect_only' ? 'enforce' : 'detect_only',
              })
            }
            className={`px-3 py-1.5 rounded-md border font-medium transition-colors whitespace-nowrap cursor-pointer ${
              (rule.mode || 'enforce') === 'detect_only'
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400'
                : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
            }`}
          >
            {(rule.mode || 'enforce') === 'detect_only' ? 'Chỉ cảnh báo' : 'Thực thi chặn'}
          </button>
        )}

        {rule.attackType !== 'FIM' && (
          <button
            type="button"
            onClick={() => onUpdateRule(rule.id, { autoBlock: !rule.autoBlock })}
            className={`px-3 py-1.5 rounded-md border font-medium transition-colors whitespace-nowrap cursor-pointer ${
              rule.autoBlock
                ? 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400'
                : 'border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400'
            }`}
          >
            Tự động chặn: {rule.autoBlock ? 'Bật' : 'Tắt'}
          </button>
        )}

        <button
          type="button"
          onClick={() => onUpdateRule(rule.id, { enabled: !rule.enabled })}
          className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap cursor-pointer ${
            rule.enabled
              ? 'bg-blue-600 hover:bg-blue-700 text-white'
              : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
          }`}
        >
          {rule.enabled ? 'Đang kích hoạt' : 'Đã tạm dừng'}
        </button>
      </div>
    </div>
  );
}

export function RulesPanel({ rules, onUpdateRule }: RulesPanelProps) {
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
      <div className="p-5 border-b border-slate-200 dark:border-slate-800">
        <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Cấu hình Bộ Quy tắc Phát hiện Đa lớp
        </h3>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Điều chỉnh ngưỡng kích hoạt Redis Sliding Window, bật/tắt tự động chặn IP và thời gian giữ chặn (TTL) cho từng loại tấn công. Nhấn Enter hoặc rời ô nhập để lưu.
        </p>
      </div>

      <div className="divide-y divide-slate-200 dark:divide-slate-800">
        {rules.map((rule) => (
          <RuleRow key={rule.id} rule={rule} onUpdateRule={onUpdateRule} />
        ))}
      </div>
    </div>
  );
}
