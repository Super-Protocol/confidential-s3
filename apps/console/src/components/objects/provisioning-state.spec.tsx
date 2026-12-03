import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, vi } from 'vitest';
import { ProvisioningState } from './provisioning-state';

const refresh = vi.fn();
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh }) }));

describe('ProvisioningState', () => {
  beforeEach(() => {
    refresh.mockClear();
  });

  it('says the bucket is being provisioned, and never that access was denied', () => {
    render(<ProvisioningState bucketName="photos" />);

    expect(screen.getByText('This bucket is still being provisioned')).toBeInTheDocument();
    expect(screen.getByText('photos')).toBeInTheDocument();
    // The whole point of the screen (SUP-1010): the reader is not sent after a
    // permission problem, because there isn't one.
    expect(document.body.textContent).not.toContain('AccessDenied');
    expect(document.body.textContent).not.toContain('refused');
  });

  it('is announced to a screen reader rather than only drawn', () => {
    render(<ProvisioningState bucketName="photos" />);

    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('retries when asked', async () => {
    render(<ProvisioningState bucketName="photos" />);

    await userEvent.click(screen.getByRole('button', { name: /try again/i }));

    expect(refresh).toHaveBeenCalled();
  });

  describe('on its own', () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    it('refreshes the page without being clicked, inside the gateway cache TTL', () => {
      render(<ProvisioningState bucketName="photos" />);
      expect(refresh).not.toHaveBeenCalled();

      // Five seconds is the gateway's default TTL, so a reader who has just created a
      // bucket has to see the browser appear by itself rather than learn to reload.
      vi.advanceTimersByTime(2_500);

      expect(refresh).toHaveBeenCalledTimes(1);
    });

    it('keeps retrying, because a refresh that is still early re-renders this screen', () => {
      render(<ProvisioningState bucketName="photos" />);

      // What a single timer got wrong: `router.refresh()` re-renders the same component
      // rather than remounting it, so one retry is all a deployment with a longer cache
      // TTL would ever get.
      vi.advanceTimersByTime(10_000);

      expect(refresh).toHaveBeenCalledTimes(4);
    });

    it('cancels its retries when the reader navigates away', () => {
      const { unmount } = render(<ProvisioningState bucketName="photos" />);
      unmount();

      vi.advanceTimersByTime(5_000);

      expect(refresh).not.toHaveBeenCalled();
    });
  });
});
