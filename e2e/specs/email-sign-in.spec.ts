/**
 * The email form on the login page, sent the way a person sends it.
 *
 * The other specs load the page and never submit it, which is how a form that
 * the Worker refused went unnoticed. Needs no configuration: the answer to a
 * sign-in request is the code page whether or not mail can be delivered.
 */
import { test, expect } from '@playwright/test';
import { PUBLIC_ROUTES, gotoMounted } from './support';

for (const route of PUBLIC_ROUTES) {
  test(`the email form reaches the page for the code: ${route}`, async ({ page }) => {
    await gotoMounted(page, route);

    await page.getByLabel('Email address').fill('browser-test@example.invalid');
    const send = page.getByRole('button', { name: 'Send sign-in code' });
    await expect(send).toBeEnabled();
    await send.click();

    await expect(page.locator('input[name="code"]')).toBeVisible();
  });
}

test('a second sign-in tab does not break the first', async ({ context }) => {
  const first = await context.newPage();
  await gotoMounted(first, '/login');
  const send = first.getByRole('button', { name: 'Send sign-in code' });
  await expect(send).toBeEnabled();

  const second = await context.newPage();
  await gotoMounted(second, '/login');
  await expect(second.getByRole('button', { name: 'Send sign-in code' })).toBeEnabled();

  await first.bringToFront();
  await first.getByLabel('Email address').fill('two-tabs@example.invalid');
  await send.click();

  await expect(first.locator('input[name="code"]')).toBeVisible();
});
