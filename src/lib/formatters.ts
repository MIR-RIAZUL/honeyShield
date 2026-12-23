export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${val >= 10 || exp === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[exp]}`;
}

export function formatSpeed(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
  return `${formatBytes(bps)}/s`;
}

export function formatElapsedSeconds(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds <= 0) return '00:00:00';
  const total = Math.floor(totalSeconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  return [h, m, s].map((v) => String(v).padStart(2, '0')).join(':');
}

export function formatDuration(sinceUnix: number | null, nowUnix: number): string {
  if (!sinceUnix || nowUnix < sinceUnix) return '00:00:00';
  return formatElapsedSeconds(nowUnix - sinceUnix);
}

export function formatTimeAgo(unixTs: number | null, nowUnix: number): string | null {
  if (!unixTs || nowUnix < unixTs) return null;
  const delta = Math.floor(nowUnix - unixTs);
  if (delta < 60) return `${delta}s`;
  const mins = Math.floor(delta / 60);
  if (mins < 60) return `${mins}m ${delta % 60}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function formatClockTime(unixTs: number): string {
  if (!Number.isFinite(unixTs) || unixTs <= 0) return '--:--:--';
  return new Date(unixTs * 1000).toLocaleTimeString();
}
