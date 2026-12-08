import { expect, test } from "@playwright/test";

// Run against a live stack (web + API): `E2E_BASE_URL=http://localhost:3000 npx playwright test playground`.

test.describe("interactive playground", () => {
  test("steps through the ML-KEM demo with Next and Previous", async ({ page }) => {
    await page.goto("/lab/playground");
    await expect(page.getByRole("heading", { level: 1, name: "Interactive playground" })).toBeVisible();

    const live = page.getByRole("main").locator('p[aria-live="polite"]').first();
    await expect(live).toContainText("Step 1 of 9: Key generation");

    await page.getByRole("button", { name: "Next step" }).click();
    await expect(live).toContainText("Step 2 of 9: Public key transfer");
    await page.getByRole("button", { name: "Next step" }).click();
    await expect(live).toContainText("Step 3 of 9: Encapsulation");
    await page.getByRole("button", { name: "Previous step" }).click();
    await expect(live).toContainText("Step 2 of 9");

    await page.getByRole("button", { name: /Go to step 9/ }).click();
    await expect(live).toContainText("Step 9 of 9: Decryption and authentication");
    await expect(page.getByRole("button", { name: "Next step" })).toBeDisabled();
  });

  test("keyboard shortcuts move between steps", async ({ page }) => {
    await page.goto("/lab/playground");
    await page.getByRole("region", { name: /interactive walkthrough/ }).focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    await expect(page.getByRole("main").locator('p[aria-live="polite"]').first()).toContainText("Step 3 of 9");
  });

  test("real-operations mode shows real hex from the engine", async ({ page }) => {
    await page.goto("/lab/playground");
    const toggle = page.getByRole("switch", { name: /Use real operations/ });
    await expect(toggle).toBeEnabled({ timeout: 15_000 });
    await toggle.click();

    await expect(page.getByText("Real operation · measured").first()).toBeVisible({ timeout: 20_000 });
    // Step 1 binds the real public key (hex) and its SHA-256 fingerprint.
    await expect(page.getByText(/^Public key \(first 48 of \d+ bytes, hex\)$/)).toBeVisible();
    await expect(page.locator("pre").first()).toHaveText(/^[0-9a-f]{20,}/);

    await page.getByRole("button", { name: /Go to step 6/ }).click();
    await expect(page.getByText("Fingerprints match")).toBeVisible();
    await page.getByRole("button", { name: /Go to step 8/ }).click();
    await expect(page.getByText(/Nonce \(AES-256-GCM, hex\)/)).toBeVisible();
    await page.getByRole("button", { name: /Go to step 9/ }).click();
    await expect(page.getByText("Tag verified", { exact: true })).toBeVisible();
  });

  test("AES-GCM module: flipping a bit makes authentication fail", async ({ page }) => {
    await page.goto("/lab/playground#aes-gcm");
    await expect(page.getByText("Tag verified. Plaintext released.")).toBeVisible();
    await page.getByRole("button", { name: /^Ciphertext byte 1,/ }).click();
    await expect(page.getByText("Authentication failed. No plaintext released.")).toBeVisible();
  });
});

test.describe("quantum threat simulator", () => {
  test("Mosca sliders change the urgency text", async ({ page }) => {
    await page.goto("/research/threats");
    await expect(page.getByText("Educational simulation").first()).toBeVisible();

    const urgency = page.getByTestId("urgency");
    const text = page.getByTestId("urgency-text");
    await expect(urgency).toHaveText("Moderate");
    const before = await text.textContent();

    const z = page.getByRole("slider", { name: /Z: your assumed/ });
    await z.focus();
    for (let i = 0; i < 5; i++) await page.keyboard.press("ArrowLeft");
    await expect(urgency).toHaveText("Act now");
    await expect(text).not.toHaveText(before ?? "");

    for (let i = 0; i < 15; i++) await page.keyboard.press("ArrowRight");
    await expect(urgency).toHaveText("Low");
  });
});
