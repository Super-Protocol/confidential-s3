import { Badge } from '@confidential-router/ui/components/badge';
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from '@confidential-router/ui/components/breadcrumb';
import { Button } from '@confidential-router/ui/components/button';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@confidential-router/ui/components/table';
import { Download, File, Folder } from 'lucide-react';
import Link from 'next/link';
import { formatBytes, formatDate } from '../../lib/format';
import { byName, folderHref, parentPrefix, prefixCrumbs } from '../../lib/object-paths';
import type { Bucket, ObjectListing, UserRole } from '../../lib/types';
import { DeleteObjectButton } from './delete-object-button';
import { NewFolderDialog } from './new-folder-dialog';
import { lockBadge } from './object-lock';
import { ObjectLockDialog } from './object-lock-dialog';
import { UploadButton } from './upload-button';

export interface ObjectBrowserProps {
  bucket: Bucket;
  listing: ObjectListing;
  /** Decides whether a governance override is offered at all (ADR-002 §6). */
  role: UserRole;
}

/**
 * The file browser.
 *
 * Rendered on the server: the listing comes from the control plane, which signs an
 * ordinary `ListObjectsV2` to the gateway. Whatever the bucket's mode does to the bytes
 * — nothing, re-signing to an external backend, or decryption — happens down there, so
 * this screen is the same on all three.
 */
export function ObjectBrowser({ bucket, listing, role }: ObjectBrowserProps) {
  const crumbs = prefixCrumbs(listing.prefix);
  const up = parentPrefix(listing.prefix);
  const folders = [...listing.folders].sort(byName);
  const objects = [...listing.objects].sort(byName);
  const empty = folders.length === 0 && objects.length === 0;
  // Name, size, last modified, actions — plus the lock column where there can be a lock.
  const columns = bucket.objectLockEnabled ? 5 : 4;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <Breadcrumb>
          <BreadcrumbList>
            <BreadcrumbItem>
              {crumbs.length === 0 ? (
                <BreadcrumbPage className="font-mono">{bucket.name}</BreadcrumbPage>
              ) : (
                <BreadcrumbLink asChild>
                  <Link href={`/buckets/${bucket.id}`} className="font-mono">
                    {bucket.name}
                  </Link>
                </BreadcrumbLink>
              )}
            </BreadcrumbItem>
            {crumbs.map((crumb, index) => (
              <span key={crumb.prefix} className="flex items-center gap-1.5">
                <BreadcrumbSeparator />
                <BreadcrumbItem>
                  {index === crumbs.length - 1 ? (
                    <BreadcrumbPage className="font-mono">{crumb.name}</BreadcrumbPage>
                  ) : (
                    <BreadcrumbLink asChild>
                      <Link href={folderHref(bucket.id, crumb)} className="font-mono">
                        {crumb.name}
                      </Link>
                    </BreadcrumbLink>
                  )}
                </BreadcrumbItem>
              </span>
            ))}
          </BreadcrumbList>
        </Breadcrumb>

        <div className="flex shrink-0 items-center gap-2">
          <NewFolderDialog bucketId={bucket.id} prefix={listing.prefix} />
          <UploadButton bucketId={bucket.id} prefix={listing.prefix} />
        </div>
      </div>

      {empty ? (
        <EmptyState
          icon={<Folder className="size-5" aria-hidden="true" />}
          title={listing.prefix === '' ? 'This bucket is empty' : 'This folder is empty'}
          description="Upload a file, or write to the bucket from any S3 client with an access key."
        />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead className="w-32">Size</TableHead>
              <TableHead className="w-48">Last modified</TableHead>
              {bucket.objectLockEnabled ? <TableHead className="w-56">Object Lock</TableHead> : null}
              <TableHead className="w-0" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {up !== null ? (
              <TableRow>
                <TableCell colSpan={columns}>
                  <Link
                    href={folderHref(bucket.id, { prefix: up, name: '..' })}
                    className="flex items-center gap-2 text-muted-foreground text-sm underline-offset-4 hover:underline"
                  >
                    <Folder className="size-4" aria-hidden="true" /> Up one level
                  </Link>
                </TableCell>
              </TableRow>
            ) : null}

            {folders.map((folder) => (
              <TableRow key={folder.prefix}>
                <TableCell colSpan={columns - 1}>
                  <Link
                    href={folderHref(bucket.id, folder)}
                    className="flex items-center gap-2 font-medium font-mono text-sm underline-offset-4 hover:underline"
                  >
                    <Folder className="size-4 text-brand-emphasis" aria-hidden="true" />
                    {folder.name}
                  </Link>
                </TableCell>
                {/* A folder is not a thing that can be deleted: it exists only while
                    something is under it, so there is nothing to act on here. */}
                <TableCell />
              </TableRow>
            ))}

            {objects.map((object) => {
              const badge = lockBadge(object.lock);

              return (
                <TableRow key={object.key}>
                  <TableCell>
                    <span className="flex items-center gap-2 font-mono text-sm">
                      <File className="size-4 text-muted-foreground" aria-hidden="true" />
                      {object.name}
                    </span>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-sm">{formatBytes(object.size)}</TableCell>
                  <TableCell className="text-muted-foreground text-sm">{formatDate(object.lastModified)}</TableCell>
                  {bucket.objectLockEnabled ? (
                    <TableCell className="text-sm">
                      {badge ? (
                        // The badge's own text is the short form; the sentence behind it
                        // is what a screen reader and a hovering pointer get, so the row
                        // never says "locked" without saying by what and until when.
                        <Badge variant={badge.tone} title={badge.detail}>
                          {badge.label}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">Not locked</span>
                      )}
                    </TableCell>
                  ) : null}
                  <TableCell>
                    <div className="flex items-center justify-end gap-1">
                      <Button variant="ghost" size="icon" asChild aria-label={`Download ${object.name}`}>
                        {/* A plain link, not a fetch: the browser streams the body to disk
                            and the console never holds the object in memory. */}
                        <a
                          href={`/bff/buckets/${bucket.id}/objects/download?key=${encodeURIComponent(object.key)}`}
                          download={object.name}
                        >
                          <Download className="size-4" aria-hidden="true" />
                        </a>
                      </Button>
                      {bucket.objectLockEnabled ? (
                        <ObjectLockDialog bucket={bucket} object={object} role={role} />
                      ) : null}
                      <DeleteObjectButton bucket={bucket} object={object} role={role} />
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}

      {listing.nextContinuationToken ? (
        <div className="flex items-center justify-between gap-3 text-muted-foreground text-sm">
          <span>This folder holds more than one page of entries.</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" asChild>
              <Link href={folderHref(bucket.id, { prefix: listing.prefix, name: '' })}>First page</Link>
            </Button>
            <Button variant="outline" size="sm" asChild>
              <Link
                href={`${folderHref(bucket.id, { prefix: listing.prefix, name: '' })}&token=${encodeURIComponent(
                  listing.nextContinuationToken,
                )}`}
              >
                Next page
              </Link>
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
