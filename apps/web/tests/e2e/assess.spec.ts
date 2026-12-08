import { expect, test, type Page } from "@playwright/test";

/**
 * Runs against a live stack (API + web). Demo data is seeded through the UI so the
 * flow also covers the seed and remove actions. Scans of real hosts are not started here.
 */

async function ensureDemoData(page: Page) {
  const dashboard = page.waitForResponse((r) => r.url().includes("/api/v1/dashboard"));
  await page.goto("/");
  await dashboard;
  const marker = page.getByText("Demo data is included in these figures");
  const hasDemo = await marker
    .waitFor({ timeout: 3000 })
    .then(() => true)
    .catch(() => false);
  if (hasDemo) return;
  await seedDemoData(page);
  await page.goto("/");
  await expect(marker).toBeVisible();
}

/** Replace the demo records with a fresh set. The dashboard only offers this when nothing has been measured; Settings always does. */
async function seedDemoData(page: Page) {
  await page.goto("/settings");
  await page.getByRole("button", { name: "Load demo data" }).click();
  await expect(page.getByText(/Loaded [\d,]+ demo records/)).toBeVisible();
}

test.describe("assessment flow with demo data", () => {
  // These share one set of demo scans and the last test deletes one, so run them in order.
  test.describe.configure({ mode: "serial" });

  test("dashboard shows demo badge and charts, then a demo scan opens", async ({ page }) => {
    await ensureDemoData(page);
    await expect(page.getByRole("button", { name: "Remove demo data" })).toBeVisible();
    await expect(page.getByText("Demo data").first()).toBeVisible();
    await expect(page.getByText("Readiness score distribution")).toBeVisible();
    await expect(page.getByRole("button", { name: "Show data table" }).first()).toBeVisible();

    await page.getByRole("link", { name: /demo\.invalid/ }).first().click();
    await expect(page).toHaveURL(/\/assess\/scans\/.+/);
    await expect(page.getByRole("heading", { level: 1, name: "Scan result" })).toBeVisible();
    await expect(page.getByText("Demo data").first()).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Findings" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Probes" })).toBeVisible();
  });

  test("readiness breakdown, roadmap and JSON export", async ({ page }) => {
    await ensureDemoData(page);
    await page.getByRole("link", { name: /demo\.invalid/ }).first().click();

    await page.getByRole("main").getByRole("link", { name: "Readiness breakdown" }).click();
    await expect(page).toHaveURL(/\/assess\/readiness\?scan=/);
    await expect(page.getByRole("heading", { level: 2, name: "Six categories" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Exactly how this was calculated" })).toBeVisible();
    // "quantum-safe" may appear only in a disclaimer, never as a claim.
    for (const text of await page.getByText(/quantum-safe/i).allTextContents()) {
      expect(text).toMatch(/\b(not|no|never)\b/i);
    }

    await page.goBack();
    await page.getByRole("main").getByRole("link", { name: "Migration roadmap" }).click();
    await expect(page).toHaveURL(/\/assess\/roadmap\?scan=/);
    await expect(page.getByRole("list", { name: "Migration stages" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Discovery" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Validation" })).toBeVisible();

    await page.goBack();
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "Export JSON" }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/\.json$/);
  });

  test("history lists demo scans and deletes one after confirmation", async ({ page }) => {
    // Earlier runs may have deleted demo scans; start from the full set so some remain afterwards.
    await seedDemoData(page);
    await page.goto("/assess/history");
    await expect(page.getByRole("heading", { level: 1, name: "Scan history" })).toBeVisible();
    const rows = page.getByRole("table").getByRole("row");
    await expect(rows.nth(1)).toBeVisible();
    const before = await rows.count();

    await page.getByRole("button", { name: /^Delete scan of / }).first().click();
    const dialog = page.getByRole("dialog", { name: "Delete this scan?" });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Delete scan" }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole("table").getByRole("row")).toHaveCount(before - 1);
  });
});

test.describe("scanner form", () => {
  test("validates required fields", async ({ page }) => {
    await page.goto("/assess/scanner");
    await page.getByRole("button", { name: "Start scan" }).click();
    await expect(page.getByText("Enter a domain or an https URL")).toBeVisible();
    await expect(page.getByText("Confirm that you are authorised")).toBeVisible();
  });

  test("shows the API error when a private address is rejected", async ({ page }) => {
    await page.goto("/assess/scanner");
    const target = page.getByLabel("Target domain or URL");
    await target.fill("http://127.0.0.1");
    await page.getByRole("checkbox").check();
    await page.getByRole("button", { name: "Start scan" }).click();
    await expect(target).toHaveAttribute("aria-invalid", "true");
    await expect(page.locator("[id$='-target-err']")).toBeVisible();
    await expect(page).toHaveURL(/\/assess\/scanner$/);
  });
});

test("reports page offers the report types and the no-secrets guarantee", async ({ page }) => {
  await page.goto("/reports");
  await expect(page.getByRole("radio", { name: /Website quantum readiness/ })).toBeChecked();
  await expect(page.getByText(/never include private keys/)).toBeVisible();
  await page.getByRole("radio", { name: /Digital signature verification/ }).click();
  await expect(page.getByRole("link", { name: "Open the signatures lab" })).toBeVisible();
});
