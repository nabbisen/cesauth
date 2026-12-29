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
