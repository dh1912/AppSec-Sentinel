import { expect, test } from '@playwright/test';

const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD || 'E2eStrongPass!2026';

test.describe('Simulation Mode Auth & TOTP Flow', () => {
  test('logs in with admin credentials, enters TOTP field when visible, and loads dashboard', async ({ page }) => {
    await page.goto('/');

    // Confirm login / auth shell is visible
    await expect(page.getByRole('button', { name: /Đăng nhập|Thiết lập|Đăng ký/i })).toBeVisible();

    const usernameInput = page.locator('input[autocomplete="username"], input[name="username"]').first();
    if (await usernameInput.isVisible().catch(() => false)) {
      await usernameInput.fill('admin');
    }

    const passwordInput = page.locator('input[type="password"]').first();
    await passwordInput.fill(ADMIN_PASSWORD);

    // If a TOTP input is rendered on screen (e.g. FastAPI 2FA or Simulation TOTP prompt),
    // verify it accepts a 6-digit code cleanly when E2E_TOTP_CODE is supplied.
    const totpInput = page
      .locator('input[autocomplete="one-time-code"], input[placeholder*="2FA"], input[placeholder*="TOTP"]')
      .first();
    if (await totpInput.isVisible().catch(() => false)) {
      const totpCode = process.env.E2E_TOTP_CODE || '123456';
      await totpInput.fill(totpCode);
    }

    await page.getByRole('button', { name: /Đăng nhập/i }).click();

    // Verify authenticated dashboard appears with Simulation controls & overview panel
    await expect(page.getByText(/Tổng quan & Cảnh báo/i).first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole('button', { name: /Thử nghiệm tấn công/i })).toBeVisible();

    // Verify lazy-loaded panels render cleanly on navigation
    await page.getByRole('button', { name: /Firewall & WAF/i }).first().click();
    await expect(page.getByText(/Chặn|Whitelist/i).first()).toBeVisible();

    await page.getByRole('button', { name: /Quy tắc phát hiện/i }).first().click();
    await expect(page.getByText(/RULE-/i).first()).toBeVisible();
  });

  test('rejects invalid password cleanly without entering dashboard', async ({ page }) => {
    await page.goto('/');
    const passwordInput = page.locator('input[type="password"]').first();
    await passwordInput.fill('WrongPassword!000');
    await page.getByRole('button', { name: /Đăng nhập/i }).click();

    await expect(page.getByText(/không đúng|không chính xác|sai|thất bại/i).first()).toBeVisible();
    await expect(page.getByRole('button', { name: /Thử nghiệm tấn công/i })).toHaveCount(0);
  });
});
