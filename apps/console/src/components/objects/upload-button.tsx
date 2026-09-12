'use client';

import { Button } from '@confidential-router/ui/components/button';
import { Upload } from 'lucide-react';
import { useRouter } from 'next/navigation';
import * as React from 'react';
import { toast } from 'sonner';
import { keyForUpload } from '../../lib/object-paths';

export interface UploadButtonProps {
  bucketId: string;
  /** The folder being browsed. The upload lands here. */
  prefix: string;
}

type Progress = { name: string; percent: number } | null;

/**
 * Upload one or more files into the folder being browsed.
 *
 * `XMLHttpRequest` rather than `fetch`: it is still the only browser API that reports
 * how much of a request body has been sent, and an upload of a file large enough to need
 * multipart on the other side is exactly the one that must not look frozen. The console's
 * own route handler streams the body on to the control plane, which switches to a
 * multipart upload once the body passes a part — nothing on this path buffers a file.
 */
export function UploadButton({ bucketId, prefix }: UploadButtonProps) {
  const router = useRouter();
  const input = React.useRef<HTMLInputElement>(null);
  const [progress, setProgress] = React.useState<Progress>(null);

  const uploadOne = (file: File) =>
    new Promise<void>((resolve, reject) => {
      const key = keyForUpload(prefix, file.name);
      const request = new XMLHttpRequest();

      request.open('PUT', `/bff/buckets/${bucketId}/objects?key=${encodeURIComponent(key)}`);
      request.setRequestHeader('Content-Type', file.type || 'application/octet-stream');

      request.upload.addEventListener('progress', (event) => {
        if (event.lengthComputable) {
          setProgress({ name: file.name, percent: Math.round((event.loaded / event.total) * 100) });
        }
      });
      request.addEventListener('load', () =>
        request.status >= 200 && request.status < 300
          ? resolve()
          : reject(new Error(messageOf(request) ?? `Upload failed (${request.status}).`)),
      );
      request.addEventListener('error', () => reject(new Error('Upload failed: the console could not be reached.')));
      request.send(file);
    });

  const handleFiles = async (files: FileList) => {
    try {
      for (const file of Array.from(files)) {
        setProgress({ name: file.name, percent: 0 });
        await uploadOne(file);
      }
      toast.success(files.length === 1 ? `Uploaded ${files[0].name}.` : `Uploaded ${files.length} files.`);
      // The listing is rendered on the server, so the new object appears only once the
      // route is fetched again.
      router.refresh();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Upload failed.');
    } finally {
      setProgress(null);
      if (input.current) input.current.value = '';
    }
  };

  return (
    <>
      <input
        ref={input}
        type="file"
        multiple
        className="sr-only"
        aria-label="Files to upload"
        onChange={(event) => {
          const { files } = event.target;
          if (files && files.length > 0) void handleFiles(files);
        }}
      />
      <Button variant="brand" onClick={() => input.current?.click()} disabled={progress !== null}>
        <Upload aria-hidden="true" />
        {progress ? `Uploading ${progress.name} — ${progress.percent}%` : 'Upload'}
      </Button>
    </>
  );
}

/** The control plane's message, when the failure carried one. */
function messageOf(request: XMLHttpRequest): string | null {
  try {
    const body = JSON.parse(request.responseText);
    return typeof body?.message === 'string' ? body.message : null;
  } catch {
    return null;
  }
}
