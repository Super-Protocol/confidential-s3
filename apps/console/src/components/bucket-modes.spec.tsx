import { render, screen } from '@testing-library/react';
import { BUCKET_MODES, BucketModes } from './bucket-modes';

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
