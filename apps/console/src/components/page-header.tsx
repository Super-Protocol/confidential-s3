import type * as React from 'react';

export interface PageHeaderProps {
  title: string;
  description?: React.ReactNode;
  /** The screen's primary action, right-aligned on anything wider than a phone. */
  action?: React.ReactNode;
}

/** One heading shape for every screen, so the console does not drift page by page. */
export function PageHeader({ title, description, action }: PageHeaderProps) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="flex flex-col gap-1">
        <h1 className="font-semibold text-xl tracking-tight">{title}</h1>
        {description ? <p className="max-w-2xl text-muted-foreground text-sm">{description}</p> : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
