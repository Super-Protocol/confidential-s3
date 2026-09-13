import { render, screen } from '@testing-library/react';
import { BUCKET_MODES, BucketModeBadge, BucketModes, bucketModeInfo, needsBackend } from './bucket-modes';

describe('BucketModes', () => {
  it('shows every mode the ADR defines', () => {
    render(<BucketModes />);

    for (const mode of BUCKET_MODES) {
      expect(screen.getByText(mode.name)).toBeInTheDocument();
      expect(screen.getByText(mode.summary)).toBeInTheDocument();
    }
  });

  it('names external-encrypted as the only mode that keeps the backend blind', () => {
    render(<BucketModes />);

    expect(screen.getByText(/ciphertext and opaque object names/)).toBeInTheDocument();
    expect(screen.getByText(/backend owner sees plaintext/)).toBeInTheDocument();
  });
});

describe('bucketModeInfo', () => {
  it('uses the control plane’s own mode ids, so a bucket can be rendered from its row', () => {
    expect(BUCKET_MODES.map((mode) => mode.id)).toEqual(['internal', 'external', 'external_encrypted']);
    expect(bucketModeInfo('external_encrypted').name).toBe('External, encrypted');
  });

  it('falls back to the raw value for a mode this build has never heard of', () => {
    expect(bucketModeInfo('something_new' as never).name).toBe('something_new');
  });
});

describe('needsBackend', () => {
  it('is what decides whether the create form asks for a backend', () => {
    expect(needsBackend('internal')).toBe(false);
    expect(needsBackend('external')).toBe(true);
    expect(needsBackend('external_encrypted')).toBe(true);
  });
});

describe('BucketModeBadge', () => {
  it('names the mode in a table row', () => {
    render(<BucketModeBadge mode="internal" />);
    expect(screen.getByText('Internal')).toBeInTheDocument();
  });
});
