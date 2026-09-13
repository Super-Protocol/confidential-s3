import { isNavItemActive, NAV_GROUPS, navGroupsFor } from './navigation';

describe('navGroupsFor', () => {
  it('shows an admin everything', () => {
    const items = navGroupsFor('admin').flatMap((group) => group.items);
    expect(items).toHaveLength(NAV_GROUPS.flatMap((group) => group.items).length);
  });

  it('hides the member roster from a user, which is admin-only in the API', () => {
    const hrefs = navGroupsFor('user')
      .flatMap((group) => group.items)
      .map((item) => item.href);

    expect(hrefs).not.toContain('/users');
    expect(hrefs).toContain('/buckets');
  });
});

describe('isNavItemActive', () => {
  const overview = { href: '/', label: 'Overview', icon: NAV_GROUPS[0].items[0].icon };
  const buckets = { href: '/buckets', label: 'Buckets', icon: NAV_GROUPS[0].items[1].icon };

  it('matches a section and everything under it', () => {
    expect(isNavItemActive(buckets, '/buckets')).toBe(true);
    expect(isNavItemActive(buckets, '/buckets/abc')).toBe(true);
    expect(isNavItemActive(buckets, '/storages')).toBe(false);
  });

  it('does not light up the overview on every other screen', () => {
    expect(isNavItemActive(overview, '/')).toBe(true);
    expect(isNavItemActive(overview, '/buckets')).toBe(false);
  });
});
