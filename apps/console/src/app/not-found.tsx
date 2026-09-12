import { Button } from '@confidential-router/ui/components/button';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import { FileQuestion } from 'lucide-react';
import Link from 'next/link';

export default function NotFound() {
  return (
    <div className="flex min-h-svh items-center justify-center px-4">
      <EmptyState
        className="max-w-md"
        icon={<FileQuestion className="size-5" aria-hidden="true" />}
        title="Not found"
        description="This bucket, key or page does not exist in your workspace — or it was deleted while you were looking at it."
        action={
          <Button asChild variant="outline">
            <Link href="/">Back to the console</Link>
          </Button>
        }
      />
    </div>
  );
}
