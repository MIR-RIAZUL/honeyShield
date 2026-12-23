import type { LatencySample, ThroughputSample } from '../types/ipc';

interface SeriesDef<T> {
  pick: (item: T) => number;
  stroke: string;
  strokeWidth?: number;
}

interface SvgLineChartProps<T> {
  items: T[];
  minFloor: number;
  series: SeriesDef<T>[];
  ariaLabel: string;
}

function SvgLineChart<T>({ items, minFloor, series, ariaLabel }: SvgLineChartProps<T>) {
  const width = 560;
  const height = 96;
  const pad = 6;
  const maxVal = Math.max(
    minFloor,
    ...items.flatMap((it) => series.map((s) => Math.max(0, s.pick(it)))),
  );

  const buildPath = (pick: (item: T) => number) =>
    items
      .map((it, i) => {
        const x = pad + (i / Math.max(1, items.length - 1)) * (width - 2 * pad);
        const y = height - pad - (Math.max(0, pick(it)) / maxVal) * (height - 2 * pad);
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
          x2-unit="px"
          y2={height / 2}
          stroke="var(--border-hairline)"
          strokeDasharray="4 4"
        />
        {series.map((s, idx) => (
          <path
            key={idx}
            d={buildPath(s.pick)}
            fill="none"
            stroke={s.stroke}
            strokeWidth={String(s.strokeWidth ?? 2)}
            vectorEffect="non-scaling-stroke"
          />
        ))}
      </svg>
    </div>
  );
}

interface SpeedChartProps {
  samples: ThroughputSample[];
  ariaLabel: string;
}

export function SpeedChart({ samples, ariaLabel }: SpeedChartProps) {
  const list = samples.length >= 2 ? samples : [{ rxBps: 0, txBps: 0 }, ...samples];
  return (
    <SvgLineChart
      items={list}
      minFloor={1024}
      ariaLabel={ariaLabel}
      series={[
        { pick: (s) => s.txBps, stroke: 'var(--accent)', strokeWidth: 2 },
        { pick: (s) => s.rxBps, stroke: 'var(--status-safe)', strokeWidth: 2.2 },
      ]}
    />
  );
}

export function LatencyChart({
  samples,
  ariaLabel,
}: {
  samples: LatencySample[];
  ariaLabel: string;
}) {
  const list: LatencySample[] =
    samples.length >= 2
      ? samples
      : [{ timestampUnix: 0, pingMs: 0, jitterMs: 0, lossPct: 0 }, ...samples];
  return (
    <SvgLineChart
      items={list}
      minFloor={20}
      ariaLabel={ariaLabel}
      series={[
        { pick: (s) => s.jitterMs ?? 0, stroke: 'var(--accent)', strokeWidth: 1.8 },
        { pick: (s) => s.pingMs ?? 0, stroke: 'var(--status-safe)', strokeWidth: 2.2 },
      ]}
    />
  );
}

export function LossChart({
  samples,
  ariaLabel,
}: {
  samples: LatencySample[];
  ariaLabel: string;
}) {
  const list: LatencySample[] =
    samples.length >= 2
      ? samples
      : [{ timestampUnix: 0, pingMs: 0, jitterMs: 0, lossPct: 0 }, ...samples];
  return (
    <SvgLineChart
      items={list}
      minFloor={5}
      ariaLabel={ariaLabel}
      series={[{ pick: (s) => s.lossPct, stroke: 'var(--status-danger)', strokeWidth: 2 }]}
    />
  );
}
