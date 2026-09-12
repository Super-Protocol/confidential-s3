import { Boxes, HardDrive, KeyRound, LayoutDashboard, Settings, Users } from 'lucide-react';
import type { UserRole } from '../lib/types';

export type NavItem = {
  href: string;
  label: string;
  icon: typeof Boxes;
  /** Omitted means every member sees it. */
  role?: UserRole;
};

export type NavGroup = { label: string; items: NavItem[] };

/**
 * The console's navigation, grouped the way ADR-001 §7 divides the product: what a user
 * does with their data, and what an admin does to the workspace around it.
 */
export const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Storage',
    items: [
      { href: '/', label: 'Overview', icon: LayoutDashboard },
      { href: '/buckets', label: 'Buckets', icon: Boxes },
      { href: '/service-accounts', label: 'Access keys', icon: KeyRound },
    ],
  },
  {
    label: 'Workspace',
    items: [
      { href: '/storages', label: 'Back storages', icon: HardDrive },
      { href: '/users', label: 'Members', icon: Users, role: 'admin' },
      { href: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

/** What a role may see. An admin sees everything; a user sees the unrestricted items. */
export function navGroupsFor(role: UserRole): NavGroup[] {
  return NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => item.role === undefined || item.role === role),
  })).filter((group) => group.items.length > 0);
}

/**
 * Whether a nav item is the one being looked at. `/` matches only itself — every other
 * path starts with it, and an overview link highlighted on every screen says nothing.
 */
export function isNavItemActive(item: NavItem, pathname: string): boolean {
  if (item.href === '/') return pathname === '/';
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}
