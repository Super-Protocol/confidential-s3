/** One object under the prefix being browsed. */
export type ObjectView = {
  /** The full S3 key. */
  key: string;
  /** The key with the browsed prefix removed — what the file browser shows in the row. */
  name: string;
  size: number;
  lastModified: string | null;
  etag: string | null;
};

/** A common prefix: a folder, as far as anyone looking at the browser is concerned. */
export type FolderView = {
  /** The full prefix, trailing `/` included — pass it back to descend. */
  prefix: string;
  name: string;
};

export type ObjectListView = {
  /** Echoed so the client can tell a stale response from the current one. */
  prefix: string;
  folders: FolderView[];
  objects: ObjectView[];
  /** Present while the listing is truncated; pass it back to fetch the next page. */
  nextContinuationToken: string | null;
};

/**
 * The part of a key or prefix that belongs to the folder being browsed.
 *
 * S3 has no directories: `a/b/c.txt` is one key, and `a/b/` is a "folder" only because
 * a listing with `delimiter=/` reports it as a common prefix. Stripping the browsed
 * prefix is what turns a flat namespace into the tree the console draws.
 */
export function relativeName(fullKey: string, prefix: string): string {
  const name = fullKey.startsWith(prefix) ? fullKey.slice(prefix.length) : fullKey;
  return name.endsWith('/') ? name.slice(0, -1) : name;
}

/**
 * Normalize a browse prefix: no leading slash, and a trailing one unless it is the
 * bucket root. `/photos` and `photos` name the same folder in the address bar, but
 * only `photos/` lists it in S3.
 */
export function normalizePrefix(raw: string | undefined): string {
  const trimmed = (raw ?? '').replace(/^\/+/, '');
  if (trimmed === '') return '';
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}
