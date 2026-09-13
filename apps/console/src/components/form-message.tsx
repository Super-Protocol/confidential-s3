export interface FormMessageProps {
  /** The control plane's own message, or null while nothing has failed. */
  error?: string | null;
  id?: string;
}

/**
 * The one place a failed form says what went wrong. `role="alert"` so a screen reader
 * hears it when it appears — a red line below a button that was just pressed is
 * otherwise silent.
 */
export function FormMessage({ error, id }: FormMessageProps) {
  if (!error) return null;

  return (
    <p id={id} role="alert" className="text-destructive text-sm">
      {error}
    </p>
  );
}
