import { formatBytes, formatDate } from './format';

describe('formatBytes', () => {
  it('shows small sizes exactly', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1023)).toBe('1023 B');
  });

  it('climbs to binary units with a decimal only while it helps', () => {
    expect(formatBytes(1024)).toBe('1.0 KiB');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatBytes(512 * 1024 * 1024)).toBe('512 MiB');
    expect(formatBytes(3 * 1024 ** 4)).toBe('3.0 TiB');
  });

  it('says nothing rather than something wrong about a size it was not given', () => {
    expect(formatBytes(Number.NaN)).toBe('—');
    expect(formatBytes(-1)).toBe('—');
  });
});

describe('formatDate', () => {
  it('formats in UTC so the server and the browser agree', () => {
    // The month's abbreviation is the ICU build's business ("Sep" or "Sept"), so the
    // assertion is on the parts this function decides: the day, the year, and a time
    // that has not been shifted into the runner's own zone.
    const formatted = formatDate('2026-09-12T06:30:00.000Z');

    expect(formatted).toMatch(/^12 \w+ 2026, 06:30$/);
  });

  it('handles a missing or unparseable value', () => {
    expect(formatDate(null)).toBe('—');
    expect(formatDate('not a date')).toBe('—');
  });
});
