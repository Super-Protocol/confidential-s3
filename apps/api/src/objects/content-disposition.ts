/**
 * `Content-Disposition` for a download whose name is an S3 key — which may contain
 * anything at all.
 *
 * The plain `filename` is stripped to printable ASCII with quotes and backslashes
 * removed: an unescaped quote or a newline there is a header-injection primitive. The
 * real name rides in `filename*` as percent-encoded UTF-8, which every current browser
 * prefers when both are present.
 *
 * `attachment` rather than `inline` is not a detail: the console links straight at the
 * download route, and an HTML object from a tenant's bucket rendered on the console's
 * own origin would be script running with the viewer's session.
 */
export function contentDisposition(key: string): string {
  const base = key.split('/').filter(Boolean).pop() || 'download';
  const ascii = base.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(base)}`;
}
