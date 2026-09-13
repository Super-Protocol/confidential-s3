import { contentDisposition } from './content-disposition';

describe('contentDisposition', () => {
  it('uses the last path segment of the key as the file name', () => {
    expect(contentDisposition('photos/2026/holiday.jpg')).toContain('filename="holiday.jpg"');
  });

  it('carries a non-ASCII name in filename* and a safe fallback in filename', () => {
    const header = contentDisposition('отчёт.pdf');

    expect(header).toContain(`filename*=UTF-8''${encodeURIComponent('отчёт.pdf')}`);
    expect(header).toMatch(/filename="_+\.pdf"/);
  });

  it('cannot be used to inject a second header', () => {
    const header = contentDisposition('evil";\r\nX-Injected: 1;x="');

    expect(header).not.toContain('\r');
    expect(header).not.toContain('\n');
    // One quoted `filename` value, so the parameters after it are the ones we wrote.
    expect(header.match(/"/g)).toHaveLength(2);
  });

  it('falls back to a name when the key ends in a slash', () => {
    expect(contentDisposition('folder/')).toContain('filename="folder"');
    expect(contentDisposition('/')).toContain('filename="download"');
  });
});
