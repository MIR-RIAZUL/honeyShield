interface StatusPillProps {
  tone: 'neutral' | 'safe' | 'warn' | 'danger';
  label: string;
}

export function StatusPill({ tone, label }: StatusPillProps) {
  return (
    <span className={`status-pill status-pill--${tone}`} role="status">
      <span className="status-dot" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
