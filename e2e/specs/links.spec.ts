/**
 * Every link of every page of the browser app is followed by the browser
 * (RFC 189 §3.1).
 *
 * The client router used to take the click, so a link to a page the Worker
 * renders ended at "Page not found". No check saw it, because each one opened
 * an address and nobody clicked.
 *
 * No sign-in: the page's own address is answered with the real HTML shell,
 * which loads the real bundle, and its `.json` with a stub. The links are
 * taken from the page, so there is no list of them to keep. The pages are
 * taken from `app.rs`, and a route without a stub fails.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test, expect, type Locator, type Page } from '@playwright/test';
import { openStubbed, type Answers } from './support';

type Stub = {
  /** What this variant of the page shows, when a route has more than one. */
  variant?: string;
  /** The address to open. */
  at: string;
  /** Answers by pathname. A number is a failure with that status. */
  json?: Answers;
  /** Appears only when the page has taken the stub, not with an error text. */
  ready: (page: Page) => Locator;
  /** A page that has links must show some. */
  links: boolean;
};

const T = 1_700_000_000;
const tenant = {
  id: 't-1', slug: 'acme', display_name: 'Acme', status: 'active',
  created_at: T, updated_at: T,
};
const organization = {
  id: 'o-1', tenant_id: 't-1', slug: 'sales', display_name: 'Acme Sales',
  status: 'active', parent_organization_id: null, created_at: T, updated_at: T,
};
const user = {
  id: 'u-1', tenant_id: 't-1', email: 'alex@example.invalid', email_verified: true,
  display_name: null, account_type: 'human_user', status: 'active',
  created_at: T, updated_at: T,
};
const security = {
  primary_method: 'magic_link', totp_enabled: true, recovery_codes_remaining: 0,
  active_sessions_count: 2, pending_deletion_scheduled_at: null, csrf_token: 'c',
};

const tenantPage: Answers = {
  '/admin/tenancy/tenants/t-1/detail.json': {
    tenant, home_users: 1, can_manage: true,
    subscription: {
      id: 's-1', tenant_id: 't-1', plan_id: 'p-1', lifecycle: 'paid', status: 'active',
      started_at: T, current_period_end: T, trial_ends_at: null, status_changed_at: T,
      updated_at: T, plan: { slug: 'free', display_name: 'Free' },
    },
  },
  '/admin/tenancy/tenants/t-1/organizations.json': { items: [organization], next: null },
  '/admin/tenancy/tenants/t-1/groups.json': {
    items: [{
      id: 'g-1', tenant_id: 't-1', parent: { kind: 'tenant' }, slug: 'all-staff',
      display_name: 'All staff', status: 'active', created_at: T, updated_at: T,
    }],
    next: null,
  },
  '/admin/tenancy/tenants/t-1/members.json': {
    items: [{ tenant_id: 't-1', user_id: 'u-1', role: 'owner', joined_at: T }],
    next: null,
  },
};
// Each list arrives by itself: wait for all three before looking for links.
const allOfTheTenantPage = (page: Page) => page.locator(
  'main:has(code:text("sales")):has(code:text("all-staff")):has(a[href$="/memberships/u-1/delete"])');

const h1 = (page: Page) => page.locator('h1');

const STUBS: Record<string, Stub[]> = {
  '/': [{ at: '/', ready: h1, links: false }],
  '/login': [{ at: '/login', ready: h1, links: false }],

  '/me/security': [
    {
      variant: 'two-factor on, no recovery codes left',
      at: '/me/security',
      json: { '/me/security.json': security },
      ready: (p) => p.getByText('recovery codes remaining'),
      links: true,
    },
    {
      variant: 'two-factor off',
      at: '/me/security',
      json: { '/me/security.json': { ...security, totp_enabled: false, active_sessions_count: null } },
      ready: (p) => p.getByText('Not enabled'),
      links: true,
    },
    {
      variant: 'signed out',
      at: '/me/security',
      json: { '/me/security.json': 401 },
      ready: (p) => p.getByRole('heading', { name: 'Session expired' }),
      links: true,
    },
    {
      variant: 'failed to load',
      at: '/me/security',
      json: { '/me/security.json': 500 },
      ready: (p) => p.getByRole('heading', { name: 'Unable to load security status' }),
      links: true,
    },
  ],
  '/me/security/sessions': [
    {
      at: '/me/security/sessions',
      json: {
        '/me/security/sessions.json': {
          sessions: [{
            session_id: 's-1', auth_method: 'magic_link', client_id: '',
            created_at: T, last_seen_at: T, is_current: true,
          }],
          current_session_id: 's-1',
          csrf_token: 'c',
        },
      },
      ready: (p) => p.getByText('(this device)'),
      links: true,
    },
    {
      variant: 'signed out',
      at: '/me/security/sessions',
      json: { '/me/security/sessions.json': 401 },
      ready: (p) => p.getByRole('heading', { name: 'Session expired' }),
      links: true,
    },
    {
      variant: 'failed to load',
      at: '/me/security/sessions',
      json: { '/me/security/sessions.json': 500 },
      ready: (p) => p.getByRole('heading', { name: 'Unable to load sessions' }),
      links: true,
    },
  ],
  '/me/security/totp/enroll': [
    {
      at: '/me/security/totp/enroll',
      json: {
        '/me/security/totp/enroll.json': {
          qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
          secret_b32: 'JBSWY3DPEHPK3PXP', csrf_token: 'c',
        },
      },
      ready: (p) => p.getByRole('button', { name: 'Confirm' }),
      links: true,
    },
    {
      variant: 'failed to load',
      at: '/me/security/totp/enroll',
      json: { '/me/security/totp/enroll.json': 500 },
      ready: (p) => p.getByRole('heading', { name: 'Error' }),
      links: true,
    },
  ],
  '/me/security/totp/disable': [
    {
      at: '/me/security/totp/disable',
      json: { '/me/security/totp/disable.json': { csrf_token: 'c' } },
      ready: (p) => p.getByRole('button', { name: 'Disable two-factor authentication' }),
      links: true,
    },
    {
      variant: 'signed out',
      at: '/me/security/totp/disable',
      json: { '/me/security/totp/disable.json': 401 },
      ready: (p) => p.getByRole('heading', { name: 'Session expired' }),
      links: true,
    },
  ],

  '/admin/t/:slug': [
    {
      at: '/admin/t/acme',
      json: {
        '/admin/t/acme/detail.json': {
          tenant, counts: { organizations: 1, users: 1, groups: 0, current_plan: 'free' },
        },
      },
      ready: (p) => p.getByText('Tenant slug:'),
      links: true,
    },
    {
      variant: 'refused',
      at: '/admin/t/acme',
      json: { '/admin/t/acme/detail.json': 403 },
      ready: (p) => p.getByRole('heading', { name: 'Access denied' }),
      links: false,
    },
    {
      variant: 'failed',
      at: '/admin/t/acme',
      json: { '/admin/t/acme/detail.json': 500 },
      ready: (p) => p.getByRole('heading', { name: 'This page could not be loaded' }),
      links: false,
    },
  ],
  '/admin/t/:slug/users': [{
    at: '/admin/t/acme/users',
    json: { '/admin/t/acme/users.json': { tenant, users: [user] } },
    ready: (p) => p.getByRole('cell', { name: user.email }),
    links: true,
  }],
  '/admin/t/:slug/organizations': [{
    at: '/admin/t/acme/organizations',
    json: { '/admin/t/acme/organizations.json': { tenant, organizations: [organization] } },
    ready: (p) => p.getByText('Acme Sales'),
    links: true,
  }],
  '/admin/t/:slug/subscription': [{
    at: '/admin/t/acme/subscription',
    json: { '/admin/t/acme/subscription.json': { tenant } },
    ready: (p) => p.getByRole('heading', { name: 'Subscription — Acme' }),
    links: true,
  }],
  '/admin/t/:slug/invitations': [{
    at: '/admin/t/acme/invitations',
    json: {
      '/admin/t/acme/invitations.json': {
        csrf_token: 'c',
        invitations: [{ id: 'i-1', email: 'new@example.invalid', role: 'member', issued_at: T, expires_at: T }],
      },
    },
    ready: (p) => p.getByRole('cell', { name: 'new@example.invalid' }),
    links: true,
  }],
  '/admin/t/:slug/organizations/new': [{
    at: '/admin/t/acme/organizations/new',
    json: { '/admin/t/acme/organizations/new.json': { csrf_token: 'c' } },
    ready: (p) => p.getByRole('button', { name: 'Create' }),
    links: true,
  }],
  '/admin/t/:slug/memberships/new': [{
    at: '/admin/t/acme/memberships/new',
    json: { '/admin/t/acme/memberships/new.json': { csrf_token: 'c' } },
    ready: (p) => p.getByRole('button', { name: 'Add member' }),
    links: true,
  }],

  '/admin/console': [{
    at: '/admin/console',
    json: { '/admin/console.json': {} },
    ready: (p) => p.locator('.status-ok'),
    links: true,
  }],
  '/admin/console/operations': [{ at: '/admin/console/operations', ready: h1, links: true }],
  '/admin/console/audit': [{
    at: '/admin/console/audit',
    json: {
      '/admin/console/audit.json': {
        entries: [{ ts: T, kind: 'auth_success', key: '1' }],
        csrf_token: 'c', older_cursor: '1', has_newer: true, export_max_rows: 10,
      },
    },
    ready: (p) => p.getByRole('cell', { name: 'auth_success' }),
    links: true,
  }],
  '/admin/console/audit/chain': [{
    at: '/admin/console/audit/chain',
    json: {
      '/admin/console/audit/chain.json': {
        current_chain_length: 4242, growth_since_checkpoint: true, csrf_token: 'c',
      },
    },
    ready: (p) => p.getByText('4242'),
    links: true,
  }],
  '/admin/console/safety': [{ at: '/admin/console/safety', ready: h1, links: true }],
  '/admin/console/cost': [{ at: '/admin/console/cost', ready: h1, links: true }],
  '/admin/console/tokens': [{
    at: '/admin/console/tokens',
    json: { '/admin/console/tokens.json': { csrf_token: 'c' } },
    ready: (p) => p.locator('form[action="/admin/console/tokens/disable"]'),
    links: true,
  }],
  '/admin/console/alerts': [{ at: '/admin/console/alerts', ready: h1, links: true }],
  '/admin/console/config': [{ at: '/admin/console/config', ready: h1, links: true }],
  '/admin/console/clients': [{
    at: '/admin/console/clients',
    json: {
      '/admin/console/clients.json': {
        csrf_token: 'c',
        clients: [{
          id: 'client-1', name: 'App', client_type: 'public', redirect_uris: [],
          allowed_scopes: [], token_auth_method: 'none', created_at: T,
        }],
      },
    },
    ready: (p) => p.getByRole('cell', { name: 'client-1' }),
    links: true,
  }],

  '/admin/tenancy': [{
    at: '/admin/tenancy',
    json: {
      '/admin/tenancy.json': {
        pending: 0, active: 3, suspended: 0, deleted: 0, total: 3, can_manage: true,
      },
    },
    ready: (p) => p.getByRole('table'),
    links: true,
  }],
  '/admin/tenancy/tenants': [{
    at: '/admin/tenancy/tenants',
    json: { '/admin/tenancy/tenants.json': { items: [tenant], next: null, can_manage: true } },
    ready: (p) => p.getByRole('cell', { name: 'Acme', exact: true }),
    links: true,
  }],
  '/admin/tenancy/tenants/:tid': [
    {
      at: '/admin/tenancy/tenants/t-1',
      json: tenantPage,
      ready: allOfTheTenantPage,
      links: true,
    },
    {
      variant: 'read only, no subscription',
      at: '/admin/tenancy/tenants/t-1',
      json: {
        ...tenantPage,
        '/admin/tenancy/tenants/t-1/detail.json': {
          tenant, home_users: 1, subscription: null, can_manage: false,
        },
      },
      ready: (p) => p.locator('main:has(code:text("sales")):has(code:text("all-staff")):has(code:text("u-1"))'),
      links: true,
    },
    {
      variant: 'signed out',
      at: '/admin/tenancy/tenants/t-1',
      json: { '/admin/tenancy/tenants/t-1/detail.json': 401 },
      ready: (p) => p.getByRole('alert'),
      links: true,
    },
    {
      variant: 'no such tenant',
      at: '/admin/tenancy/tenants/t-1',
      json: { '/admin/tenancy/tenants/t-1/detail.json': 404 },
      ready: (p) => p.getByRole('alert'),
      links: true,
    },
  ],
};

/** The paths of the `<Route>`s in `app.rs`. */
function routesOfTheApp(): string[] {
  const source = readFileSync(resolve(__dirname, '../../crates/frontend/src/app.rs'), 'utf8')
    .split('\n').filter((line) => !line.trim().startsWith('//')).join('\n');
  const paths = [...source.matchAll(/<Route\s+path=path!\("([^"]+)"\)/g)].map((m) => m[1]);
  // A route written another way must not drop out of the list unseen.
  const tags = source.match(/<Route\b/g)?.length ?? 0;
  if (paths.length === 0 || paths.length !== tags) {
    throw new Error(`read ${paths.length} paths from ${tags} <Route> tags in app.rs`);
  }
  return paths;
}

/** Open the stubbed page, and wait until it has taken the stub. */
async function open(page: Page, stub: Stub): Promise<void> {
  await openStubbed(page, stub.at, stub.json);
  await expect(stub.ready(page).first()).toBeVisible({ timeout: 30_000 });
}

test('every page of app.rs has a stub', () => {
  expect(Object.keys(STUBS).sort()).toEqual(routesOfTheApp().sort());
});

for (const [route, stubs] of Object.entries(STUBS)) {
  for (const stub of stubs) {
    const name = stub.variant ? `${route} (${stub.variant})` : route;

    test(`the browser follows every link: ${name}`, async ({ context, page, baseURL }) => {
      test.setTimeout(120_000);
      const origin = new URL(baseURL!).origin;

      await open(page, stub);
      const all = await page.locator('a[href]:visible')
        .evaluateAll((els) => els.map((a) => (a as HTMLAnchorElement).href));
      const own = all.map((href, nth) => ({ href, nth }))
        .filter(({ href }) => new URL(href).origin === origin);
      if (stub.links) {
        expect(own.length, `${name}: no link to click; is the stub right?`).toBeGreaterThan(0);
      }

      const notFollowed: string[] = [];
      for (const { href, nth } of own) {
        const fresh = await context.newPage();
        await open(fresh, stub);
        // The browser asks the Worker at once. The router would not ask at all.
        const asked = fresh.waitForRequest(
          (r) => r.isNavigationRequest() && r.url() === href,
          { timeout: 3_000 },
        ).then(() => true, () => false);
        await fresh.locator('a[href]:visible').nth(nth).click();
        if (!(await asked)) notFollowed.push(href.slice(origin.length));
        await fresh.close();
      }

      expect(notFollowed, `${name}: the browser did not ask for these`).toEqual([]);
    });
  }
}
