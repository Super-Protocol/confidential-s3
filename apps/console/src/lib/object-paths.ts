import type { Folder } from './types';

/**
 * Folder arithmetic for the object browser.
 *
 * S3 has no directories. `photos/2026/a.jpg` is one key; `photos/2026/` is a folder only
 * because a listing with a delimiter reports it as a common prefix. Every function here
 * is that translation, kept out of the components so the tree the console draws can be
 * tested without rendering anything.
 */

/** Normalize a prefix from the URL: no leading slash, trailing slash unless at the root. */
export function normalizePrefix(raw: string | undefined | null): string {
  const trimmed = (raw ?? '').replace(/^\/+/, '');
  if (trimmed === '') return '';
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}

/** The folder one level up, or `null` at the bucket root. */
export function parentPrefix(prefix: string): string | null {
  const normalized = normalizePrefix(prefix);
  if (normalized === '') return null;

  const segments = normalized.slice(0, -1).split('/');
  segments.pop();
  return segments.length === 0 ? '' : `${segments.join('/')}/`;
}

export type Crumb = { name: string; prefix: string };

/** The path back to the bucket root, for the browser's breadcrumb trail. */
export function prefixCrumbs(prefix: string): Crumb[] {
  const normalized = normalizePrefix(prefix);
  if (normalized === '') return [];

  const segments = normalized.slice(0, -1).split('/');
  return segments.map((name, index) => ({ name, prefix: `${segments.slice(0, index + 1).join('/')}/` }));
}

/** The key an upload of `fileName` into the folder being browsed should get. */
export function keyForUpload(prefix: string, fileName: string): string {
  // A browser hands back `folder/file.txt` for a directory drop and `..\x` for nothing
  // legitimate; the key is built from the leaf so an upload cannot climb out of the
  // folder the viewer is looking at.
  const leaf = fileName.split(/[/\\]/).filter(Boolean).pop() ?? 'file';
  return `${normalizePrefix(prefix)}${leaf}`;
}

/** Sort folders before files, then by name, the way a file manager does. */
export function byName(a: { name: string }, b: { name: string }): number {
  return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
}

/** A folder row's link target. */
export function folderHref(bucketId: string, folder: Folder): string {
  return `/buckets/${bucketId}?prefix=${encodeURIComponent(folder.prefix)}`;
}
