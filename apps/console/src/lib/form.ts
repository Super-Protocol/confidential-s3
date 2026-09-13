import { ApiError } from './api-error';

/**
 * What every server action in the console returns.
 *
 * `nonce` is what lets a dialog react to a *repeated* outcome: two failed submissions
 * with the same message are two events, and a `useEffect` keyed on the state object
 * alone would not see the second one if React reused the value.
 */
export type FormState = {
  status: 'idle' | 'ok' | 'error';
  error: string | null;
  nonce: number;
  /** Set by actions whose result the screen shows once — a freshly issued key. */
  payload?: unknown;
};

export const IDLE: FormState = { status: 'idle', error: null, nonce: 0 };

export function succeeded(previous: FormState, payload?: unknown): FormState {
  return { status: 'ok', error: null, nonce: previous.nonce + 1, payload };
}

export function failed(previous: FormState, error: unknown, fallback: string): FormState {
  return {
    status: 'error',
    // Only messages the control plane wrote are shown: anything else may carry an
    // internal hostname or a stack frame.
    error: error instanceof ApiError ? error.message : fallback,
    nonce: previous.nonce + 1,
  };
}
