import type { ThroughputSample } from '../types/ipc';

interface SpeedChartProps {
  samples: ThroughputSample[];
  ariaLabel: string;
}

export function SpeedChart({ samples, ariaLabel }: SpeedChartProps) {
  const width = 560;
  const height = 96;
  const pad = 6;
  const list = samples.length >= 2 ? samples : [{ rxBps: 0, txBps: 0 }, ...samples];
  const maxVal = Math.max(1024, ...list.map((s) => Math.max(s.rxBps, s.txBps)));

  const buildPath = (pick: (s: ThroughputSample) => number) =>
    list
      .map((s, i) => {
        const x = pad + (i / Math.max(1, list.length - 1)) * (width - 2 * pad);
        const y = height - pad - (pick(s) / maxVal) * (height - 2 * pad);
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  return (
    <div className="speed-chart-wrap">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height="100%"
        role="img"
        aria-label={ariaLabel}
        preserveAspectRatio="none"
      >
        <line
          x1={pad}
          y1={height / 2}
          x2={width - pad}
          y2={height / 2}
          stroke="var(--border-hairline)"
          strokeDasharray="4 4"
        />
        <path
          d={buildPath((s) => s.txBps)}
          fill="none"
          stroke="var(--accent)"
          strokeWidth="2"
          vectorEffect="non-scaling-stroke"
        />
        <path
          d={buildPath((s) => s.rxBps)}
          fill="none"
          stroke="var(--status-safe)"
          strokeWidth="2.2"
          vectorEffect="non-scaling-stroke"
        />
      </svg>
    </div>
  );
}
