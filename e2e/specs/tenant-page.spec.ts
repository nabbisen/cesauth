/**
 * The tenancy console's overview, tenant list and tenant page (RFC 189
 * §3.3–3.7), in a browser with stubbed `.json`: what is offered to whom, and what is said when
 * something is missing or could not be read.
 *
 * No sign-in: this tests the browser app, not the Worker's routes behind it.
 */
import { test, expect, type Page } from '@playwright/test';
import { openStubbed, type Answers } from './support';

const T = 1_700_000_000;
const AT = '/admin/tenancy/tenants/t-1';
const DATA = `${AT}`;

const tenant = {
  id: 't-1', slug: 'acme', display_name: 'Acme', status: 'active',
  created_at: T, updated_at: T,
};
const subscription = {
  id: 's-1', tenant_id: 't-1', plan_id: 'p-1', lifecycle: 'trial', status: 'expired',
  started_at: T, current_period_end: null, trial_ends_at: T, status_changed_at: T, updated_at: T,
  plan: { slug: 'free', display_name: 'Free' },
};
const detail = { tenant, home_users: 7, subscription, can_manage: true };
const organizations = {
  items: [{
    id: 'o-1', tenant_id: 't-1', slug: 'sales', display_name: 'Acme Sales',
    status: 'deleted', parent_organization_id: null, created_at: T, updated_at: T,
  }],
  next: null,
};
const groups = {
  items: [{
    id: 'g-1', tenant_id: 't-1', parent: { kind: 'tenant' }, slug: 'all-staff',
    display_name: 'All staff', status: 'active', created_at: T, updated_at: T,
  }],
  next: null,
};
const member = (user_id: string) => ({ tenant_id: 't-1', user_id, role: 'member', joined_at: T });
const members = { items: [member('u-1')], next: null };

const answers = (over: Answers = {}): Answers => ({
  [`${DATA}/detail.json`]: detail,
  [`${DATA}/organizations.json`]: organizations,
  [`${DATA}/groups.json`]: groups,
  [`${DATA}/members.json`]: members,
  ...over,
});

const section = (page: Page, heading: string) =>
  page.locator('section', { has: page.getByRole('heading', { name: heading, exact: true }) });

const hrefs = (page: Page) =>
  page.locator('main a').evaluateAll((els) => els.map((a) => a.getAttribute('href') ?? ''));

/** The address of every link that leads to a form that changes something. */
const FORMS = /\/(new|status|delete|plan)$/;

test('every part is shown, and the actions stand at their part', async ({ page }) => {
  await openStubbed(page, AT, answers());

  await expect(section(page, 'Summary')).toContainText('Users whose home is this tenant7');
  await expect(section(page, 'Subscription')).toContainText('Expired');
  await expect(section(page, 'Subscription'))
    .toContainText("Only the plan's limits on organizations and groups have an effect.");
  await expect(section(page, 'Organizations')).toContainText('Deleted');
  await expect(section(page, 'Groups directly under the tenant')).toContainText('all-staff');
  await expect(section(page, 'Members')).toContainText('u-1');
  await expect(section(page, 'Members')).toContainText('Member since (UTC)');

  await expect(section(page, 'Summary').getByRole('link', { name: 'Change status' }))
    .toHaveAttribute('href', `${AT}/status`);
  await expect(section(page, 'Subscription').getByRole('link', { name: 'Change plan' }))
    .toHaveAttribute('href', `${AT}/subscription/plan`);
  await expect(section(page, 'Organizations').getByRole('link', { name: 'New organization' }))
    .toHaveAttribute('href', `${AT}/organizations/new`);
  await expect(section(page, 'Groups directly under the tenant').getByRole('link', { name: 'New group' }))
    .toHaveAttribute('href', `${AT}/groups/new`);
  await expect(section(page, 'Members').getByRole('link', { name: 'Remove' }))
    .toHaveAttribute('href', `${AT}/memberships/u-1/delete`);
  // Nothing was suspended or deleted.
  await expect(page.getByText('can still sign in')).toHaveCount(0);
});

test('without a subscription there is no plan or history to open', async ({ page }) => {
  await openStubbed(page, AT, answers({ [`${DATA}/detail.json`]: { ...detail, subscription: null } }));

  await expect(section(page, 'Subscription')).toContainText('No subscription. No plan limits apply.');
  await expect(section(page, 'Members')).toContainText('u-1');
  expect((await hrefs(page)).filter((h) => h.includes('/subscription'))).toEqual([]);
});

test('a role that may not change anything gets no link to a form', async ({ page }) => {
  await openStubbed(page, AT, answers({ [`${DATA}/detail.json`]: { ...detail, can_manage: false } }));

  await expect(page.getByText('can look, but not change anything')).toBeVisible();
  await expect(section(page, 'Members')).toContainText('u-1');
  await expect(section(page, 'Organizations')).toContainText('sales');
  await expect(section(page, 'Groups directly under the tenant')).toContainText('all-staff');
  const all = await hrefs(page);
  expect(all.filter((h) => FORMS.test(h))).toEqual([]);
  // Reading is still offered.
  expect(all).toContain(`${AT}/subscription/history`);
  expect(all).toContain('/admin/tenancy/users/u-1/role_assignments');
});

for (const status of ['suspended', 'deleted']) {
  test(`a ${status} tenant says that its users can still sign in`, async ({ page }) => {
    await openStubbed(page, AT, answers({
      [`${DATA}/detail.json`]: { ...detail, tenant: { ...tenant, status } },
    }));
    await expect(page.getByText('Users of this tenant can still sign in.')).toBeVisible();
  });
}

const LISTS = [
  { file: 'organizations', heading: 'Organizations', row: 'sales' },
  { file: 'groups', heading: 'Groups directly under the tenant', row: 'all-staff' },
  { file: 'members', heading: 'Members', row: 'u-1' },
];

for (const failing of LISTS) {
  test(`only the ${failing.file} list says it failed when it did`, async ({ page }) => {
    await openStubbed(page, AT, answers({ [`${DATA}/${failing.file}.json`]: 500 }));

    for (const list of LISTS) {
      const part = section(page, list.heading);
      if (list === failing) {
        await expect(part.getByRole('alert')).toHaveText('Failed to load. Please reload.');
        await expect(part.locator('table')).toHaveCount(0);
      } else {
        await expect(part.locator('table')).toContainText(list.row);
        await expect(part.getByRole('alert')).toHaveCount(0);
      }
    }
  });
}

test('empty lists say there is nothing, which a failed one does not', async ({ page }) => {
  const none = { items: [], next: null };
  await openStubbed(page, AT, answers({
    [`${DATA}/organizations.json`]: none,
    [`${DATA}/groups.json`]: none,
    [`${DATA}/members.json`]: none,
  }));

  await expect(page.getByText('This tenant has no organizations.')).toBeVisible();
  await expect(page.getByText('No groups directly under this tenant.')).toBeVisible();
  await expect(page.getByText('Nobody is listed as a member.')).toBeVisible();
});

test('"Show more" adds the next page, and keeps the rows when it fails', async ({ page }) => {
  const asked: string[] = [];
  let failNext = true;
  await openStubbed(page, AT, answers({
    [`${DATA}/members.json`]: (after) => {
      asked.push(after ?? '');
      if (after === null) return { items: [member('u-1')], next: 'u-1' };
      if (failNext) return 500;
      return { items: [member('u-2')], next: null };
    },
  }));
  const part = section(page, 'Members');
  const more = part.getByRole('button', { name: 'Show more' });
  await expect(part.locator('tbody tr')).toHaveCount(1);

  await more.click();
  await expect(part.getByRole('alert')).toHaveText('Failed to load. Please reload.');
  await expect(part.locator('tbody tr')).toHaveCount(1);

  failNext = false;
  await more.click();
  await expect(part.locator('tbody tr')).toHaveCount(2);
  await expect(part.getByRole('alert')).toHaveCount(0);
  await expect(more).toHaveCount(0);
  expect(asked).toEqual(['', 'u-1', 'u-1']);
});

/** Three pages of members: two rows after the first, one more at the end. */
const pages = (after: string | null) =>
  after === null ? { items: [member('u-1')], next: 'u-1' }
    : after === 'u-1' ? { items: [member('u-2'), member('u-3')], next: 'u-3' }
      : { items: [member('u-4')], next: null };

test('with the keyboard, "Show more" leads on to the first new row', async ({ page }) => {
  await openStubbed(page, AT, answers({ [`${DATA}/members.json`]: pages }));
  const part = section(page, 'Members');
  const rows = part.locator('tbody tr');
  const more = part.getByRole('button', { name: 'Show more' });
  await expect(rows).toHaveCount(1);

  await more.focus();
  await page.keyboard.press('Enter');
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(1)).toBeFocused();
  // Tab goes on from there, not from the top of the page.
  await page.keyboard.press('Tab');
  await expect(rows.nth(1).getByRole('link', { name: 'u-2' })).toBeFocused();

  // The last page takes the button away.
  await more.focus();
  await page.keyboard.press('Enter');
  await expect(rows).toHaveCount(4);
  await expect(more).toHaveCount(0);
  await expect(rows.nth(3)).toBeFocused();
});

test('after a failure "Show more" has the focus, and Enter asks again', async ({ page }) => {
  let asked = 0;
  await openStubbed(page, AT, answers({
    [`${DATA}/members.json`]: (after) => {
      if (after === null) return pages(after);
      asked += 1;
      return asked < 3 ? 500 : pages(after);
    },
  }));
  const part = section(page, 'Members');
  const more = part.getByRole('button', { name: 'Show more' });
  await expect(part.locator('tbody tr')).toHaveCount(1);

  await more.focus();
  for (const request of [1, 2]) {
    await page.keyboard.press('Enter');
    await expect.poll(() => asked).toBe(request);
    await expect(part.getByRole('alert')).toHaveText('Failed to load. Please reload.');
    await expect(more).toBeFocused();
  }
  await page.keyboard.press('Enter');
  await expect(part.locator('tbody tr')).toHaveCount(3);
});

test('while a page is on its way, "Show more" keeps the focus and asks once', async ({ page }) => {
  const asked: string[] = [];
  let arrive = () => {};
  const held = new Promise<void>((resolve) => { arrive = resolve; });
  await openStubbed(page, AT, answers({
    [`${DATA}/members.json`]: async (after) => {
      asked.push(after ?? '');
      if (after !== null) await held;
      return pages(after);
    },
  }));
  const part = section(page, 'Members');
  const more = part.getByRole('button', { name: 'Show more' });
  await expect(part.locator('tbody tr')).toHaveCount(1);

  await more.focus();
  await page.keyboard.press('Enter');
  await expect(more).toHaveAttribute('aria-disabled', 'true');
  await expect(more).toBeFocused();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');

  arrive();
  await expect(part.locator('tbody tr')).toHaveCount(3);
  await expect(more).not.toHaveAttribute('aria-disabled', 'true');
  expect(asked).toEqual(['', 'u-1']);
});

for (const [status, text] of [
  [404, 'There is no such tenant.'],
  [401, 'You are not signed in any more.'],
  [500, 'Failed to load. Please reload.'],
] as const) {
  test(`a tenant page that gets ${status} says "${text}"`, async ({ page }) => {
    await openStubbed(page, AT, answers({ [`${DATA}/detail.json`]: status }));

    await expect(page.getByRole('alert')).toContainText(text);
    await expect(page.locator('section')).toHaveCount(0);
    const signIn = page.getByRole('link', { name: 'Sign in' });
    await expect(signIn).toHaveCount(status === 401 ? 1 : 0);
  });
}

for (const canManage of [true, false]) {
  test(`the tenant list, can_manage ${canManage}`, async ({ page }) => {
    await openStubbed(page, '/admin/tenancy/tenants', {
      '/admin/tenancy/tenants.json': {
        items: [{ ...tenant, status: 'deleted' }], next: null, can_manage: canManage,
      },
    });

    await expect(page.locator('tbody tr')).toContainText('Deleted');
    await expect(page.getByRole('link', { name: 'Details' })).toHaveAttribute('href', AT);
    await expect(page.getByRole('link', { name: 'Create tenant' })).toHaveCount(canManage ? 1 : 0);
    await expect(page.getByText('can look, but not change anything')).toHaveCount(canManage ? 0 : 1);
  });
}

const counts = { pending: 1, active: 5, suspended: 2, deleted: 3, total: 11 };

for (const canManage of [true, false]) {
  test(`the overview, can_manage ${canManage}`, async ({ page }) => {
    await openStubbed(page, '/admin/tenancy', {
      '/admin/tenancy.json': { ...counts, can_manage: canManage },
    });

    await expect(page.getByRole('row')).toHaveText([
      'StatusNumber of tenants', 'Pending1', 'Active5', 'Suspended2', 'Deleted3', 'Total11',
    ]);
    await expect(page.getByRole('link', { name: 'Create tenant' })).toHaveCount(canManage ? 1 : 0);
    await expect(page.getByText('can look, but not change anything')).toHaveCount(canManage ? 0 : 1);
  });
}

for (const [status, text] of [
  [401, 'You are not signed in any more.'],
  [500, 'Failed to load. Please reload.'],
] as const) {
  test(`an overview that gets ${status} shows no number`, async ({ page }) => {
    await openStubbed(page, '/admin/tenancy', { '/admin/tenancy.json': status });

    await expect(page.getByRole('alert')).toContainText(text);
    await expect(page.getByRole('table')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Create tenant' })).toHaveCount(0);
  });
}
