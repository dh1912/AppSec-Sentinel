import { useState } from 'react';
import type { TrafficPoint } from '../types';

interface TrafficChartProps {
  data: TrafficPoint[];
}

export function TrafficChart({ data }: TrafficChartProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  if (data.length === 0) {
    return (
      <div className="h-56 flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        Chưa có dữ liệu lưu lượng mạng.
      </div>
    );
  }

  const width = 760;
  const height = 220;
  const padLeft = 40;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const maxVal = Math.max(
    100,
    ...data.map((d) => Math.max(d.normalRps, d.attackRps)),
  );
  const yMax = Math.ceil(maxVal / 20) * 20;

  const xFor = (idx: number) =>
    data.length === 1
      ? padLeft + innerW / 2
      : padLeft + (idx / (data.length - 1)) * innerW;

  const yFor = (val: number) => padTop + innerH - (val / yMax) * innerH;

  const normalLine = data
    .map((d, i) => `${i === 0 ? 'M' : 'L'} ${xFor(i).toFixed(1)} ${yFor(d.normalRps).toFixed(1)}`)
    .join(' ');

  const attackLine = data
    .map((d, i) => `${i === 0 ? 'M' : 'L'} ${xFor(i).toFixed(1)} ${yFor(d.attackRps).toFixed(1)}`)
    .join(' ');

  const attackArea = `${attackLine} L ${xFor(data.length - 1).toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${xFor(0).toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`;

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((r) => Math.round(yMax * r));
  const validHoverIndex = hoverIndex !== null && hoverIndex < data.length ? hoverIndex : null;
  const activePoint = validHoverIndex !== null ? data[validHoverIndex] : null;

  return (
    <div className="relative">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Lưu lượng Yêu cầu theo Thời gian thực (req/s)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Đối chiếu lưu lượng hợp lệ và lưu lượng bất thường bị phát hiện qua cửa sổ trượt
          </p>
        </div>
        <div className="flex items-center gap-5 text-xs text-slate-600 dark:text-slate-300">
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-0.5 bg-blue-500 inline-block" />
            Lưu lượng hợp lệ
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-0.5 bg-red-500 inline-block" />
            Lưu lượng tấn công
          </span>
        </div>
      </div>

      <div className="w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-56 select-none"
          onMouseLeave={() => setHoverIndex(null)}
        >
          {yTicks.map((tick) => {
            const y = yFor(tick);
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  className="stroke-slate-200 dark:stroke-slate-800"
                  strokeWidth="1"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono tabular-nums"
                >
                  {tick}
                </text>
              </g>
            );
          })}

          <path d={attackArea} className="fill-red-500/12" />
          <path
            d={normalLine}
            fill="none"
            className="stroke-blue-500"
            strokeWidth="2"
            strokeLinejoin="round"
          />
          <path
            d={attackLine}
            fill="none"
            className="stroke-red-500"
            strokeWidth="2"
            strokeLinejoin="round"
          />

          {data.map((point, idx) => {
            const x = xFor(idx);
            const showLabel = idx === 0 || idx === data.length - 1 || idx % 4 === 0;
            return (
              <g key={`${point.time}-${idx}`}>
                {showLabel && (
                  <text
                    x={x}
                    y={height - 6}
                    textAnchor="middle"
                    className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono tabular-nums"
                  >
                    {point.time}
                  </text>
                )}
                <rect
                  x={x - innerW / (data.length * 2)}
                  y={padTop}
                  width={innerW / data.length}
                  height={innerH}
                  fill="transparent"
                  onMouseEnter={() => setHoverIndex(idx)}
                />
              </g>
            );
          })}

          {validHoverIndex !== null && activePoint && (
            <g>
              <line
                x1={xFor(validHoverIndex)}
                y1={padTop}
                x2={xFor(validHoverIndex)}
                y2={padTop + innerH}
                className="stroke-slate-400 dark:stroke-slate-600"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              <circle
                cx={xFor(validHoverIndex)}
                cy={yFor(activePoint.normalRps)}
                r="4"
                className="fill-blue-500 stroke-white dark:stroke-slate-900"
                strokeWidth="1.5"
              />
              <circle
                cx={xFor(validHoverIndex)}
                cy={yFor(activePoint.attackRps)}
                r="4"
                className="fill-red-500 stroke-white dark:stroke-slate-900"
                strokeWidth="1.5"
              />
            </g>
          )}
        </svg>
      </div>

      {activePoint && (
        <div className="mt-2 flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-300 font-mono tabular-nums border-t border-slate-200 dark:border-slate-800 pt-2">
          <span>Thời điểm: {activePoint.time}</span>
          <span>·</span>
          <span className="text-blue-600 dark:text-blue-400">
            Hợp lệ: {activePoint.normalRps} req/s
          </span>
          <span>·</span>
          <span className="text-red-600 dark:text-red-400">
            Tấn công: {activePoint.attackRps} req/s
          </span>
          <span>·</span>
          <span>Đã chặn: {activePoint.blockedCount} yêu cầu</span>
        </div>
      )}
    </div>
  );
}
