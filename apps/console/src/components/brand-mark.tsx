import { cn } from '@confidential-router/ui/lib/utils';
import type * as React from 'react';

/**
 * A bucket under a shield: the product in one mark. Decorative wherever it sits next to
 * the product name, hence `aria-hidden` by default.
 */
export function BrandMark({ className, ...props }: React.ComponentProps<'svg'>) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2.1}
      strokeLinejoin="round"
      aria-hidden="true"
      className={cn('size-4', className)}
      {...props}
    >
      <path d="M12 2.5l7.5 3v5.7c0 4.4-3 8.1-7.5 9.3-4.5-1.2-7.5-4.9-7.5-9.3V5.5l7.5-3z" />
      <path d="M8.2 9h7.6l-.9 6.1a1.2 1.2 0 01-1.2 1h-3.4a1.2 1.2 0 01-1.2-1L8.2 9z" strokeLinecap="round" />
    </svg>
  );
}
