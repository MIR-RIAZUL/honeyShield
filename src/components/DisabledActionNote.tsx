interface DisabledActionNoteProps {
  id: string;
  prefix: string;
  reason: string;
}

export function DisabledActionNote({ id, prefix, reason }: DisabledActionNoteProps) {
  return (
    <p id={id} className="disabled-note">
      <strong>{prefix}</strong> {reason}
    </p>
  );
}
