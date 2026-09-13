import { ApiError } from './api-error';
import { failed, IDLE, succeeded } from './form';

describe('form state', () => {
  it('advances the nonce on every outcome so a repeat is a new event', () => {
    const first = failed(IDLE, new ApiError(409, 'taken'), 'fallback');
    const second = failed(first, new ApiError(409, 'taken'), 'fallback');

    expect(second.nonce).toBe(first.nonce + 1);
  });

  it('shows the control plane’s own message and hides anything else', () => {
    expect(failed(IDLE, new ApiError(409, 'the bucket name is taken'), 'fallback').error).toBe(
      'the bucket name is taken',
    );
    expect(failed(IDLE, new TypeError('fetch failed: 10.0.0.4:3000'), 'fallback').error).toBe('fallback');
  });

  it('carries a payload a screen shows once', () => {
    expect(succeeded(IDLE, { secretKey: 's' })).toMatchObject({ status: 'ok', payload: { secretKey: 's' } });
  });
});
