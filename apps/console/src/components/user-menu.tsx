'use client';

import { Button } from '@confidential-router/ui/components/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@confidential-router/ui/components/dropdown-menu';
import { LogOut, Settings, UserRound } from 'lucide-react';
import Link from 'next/link';
import * as React from 'react';
import type { UserRole } from '../lib/types';
import { signOutAction } from './auth/actions';

export interface UserMenuProps {
  email: string;
  role: UserRole;
  workspaceName: string;
}

/** The sidebar footer: who is signed in, where, and the way out. */
export function UserMenu({ email, role, workspaceName }: UserMenuProps) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" className="h-auto w-full justify-start gap-2.5 px-2 py-2 text-left">
          <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted text-muted-foreground">
            <UserRound className="size-3.5" aria-hidden="true" />
          </span>
          <span className="flex min-w-0 flex-col">
            <span className="truncate font-medium text-sm leading-tight">{email}</span>
            <span className="truncate text-muted-foreground text-xs leading-tight">
              {workspaceName} · {role}
            </span>
          </span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-56">
        <DropdownMenuLabel className="font-normal text-muted-foreground text-xs">{email}</DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link href="/settings">
            <Settings className="size-4" aria-hidden="true" /> Settings
          </Link>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <SignOutItem />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/**
 * Sign out.
 *
 * A form, not an `onClick`: the session is an httpOnly cookie, so only the server can
 * clear it. The submission is driven from `onSelect` with the menu's own default
 * prevented, because Radix unmounts the menu's content the moment an item is selected —
 * and a form that is unmounted mid-click never posts.
 */
function SignOutItem() {
  const form = React.useRef<HTMLFormElement>(null);

  return (
    <form ref={form} action={signOutAction}>
      <DropdownMenuItem
        asChild
        onSelect={(event) => {
          event.preventDefault();
          form.current?.requestSubmit();
        }}
      >
        <button type="button" className="w-full">
          <LogOut className="size-4" aria-hidden="true" /> Sign out
        </button>
      </DropdownMenuItem>
    </form>
  );
}
