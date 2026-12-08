import { expect, test } from "@playwright/test";

// Run against a live stack (web on E2E_BASE_URL, API behind /api/v1).

test.describe("algorithm explorer", () => {
  test("search, filter and open a detail page", async ({ page }) => {
    await page.goto("/research/algorithms");
    await expect(page.getByRole("heading", { level: 1, name: "Algorithm explorer" })).toBeVisible();

    const count = page.getByRole("status").filter({ hasText: /algorithms$/ });
    await expect(count).toContainText(/\d+ of \d+ algorithms/);

    await page.getByLabel("Search algorithms").fill("ML-KEM");
    await expect(page.getByRole("heading", { name: /ML-KEM/ }).first()).toBeVisible();

    await page.getByRole("button", { name: "Signature" }).click();
    await expect(page.getByRole("button", { name: "Signature" })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByText("No algorithms match")).toBeVisible();

    await page.getByRole("button", { name: "Clear filters" }).first().click();
    await page.getByLabel("Search algorithms").fill("ML-KEM-768");
    await page.getByRole("link", { name: /ML-KEM/ }).first().click();
    // Search matches parameter sets; the detail page is per family.
    await expect(page).toHaveURL(/\/research\/algorithms\/ml-kem$/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("ML-KEM");
    await expect(page.getByRole("heading", { name: "Parameter sets" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Migration alternatives" })).toBeVisible();
  });
});

test.describe("benchmarks", () => {
  test("run a tiny KEM benchmark, see charts and a table, export CSV", async ({ page }) => {
    await page.goto("/research/benchmarks");
    await expect(page.getByRole("heading", { level: 1, name: "Benchmarking" })).toBeVisible();

    await page.getByRole("radio", { name: "KEM" }).click();
    await page.getByLabel("Iterations").fill("5");
    await page.getByLabel("Warm-up").fill("1");
    await page.getByRole("button", { name: "Run benchmark" }).click();

    const results = page.getByTestId("benchmark-results");
    await expect(results).toBeVisible({ timeout: 90_000 });
    await expect(results.getByRole("figure").first()).toBeVisible();
    await expect(results.getByRole("heading", { name: "All statistics" })).toBeVisible();
    await expect(results.getByRole("columnheader", { name: "p95 (ms)" })).toBeVisible();

    // Chart has a table alternative.
    await results.getByRole("button", { name: "Show data table" }).first().click();
    await expect(results.getByRole("columnheader", { name: "Median (ms)" }).first()).toBeVisible();

    const download = page.waitForEvent("download");
    await results.getByRole("button", { name: "Export CSV" }).click();
    expect((await download).suggestedFilename()).toMatch(/\.csv$/);
  });
});

test.describe("settings", () => {
  test("retention persists after save and reload", async ({ page }) => {
    await page.goto("/settings");
    const retention = page.getByLabel("Retention (days)");
    await expect(retention).toBeVisible();
    const next = String(100 + Math.floor(Math.random() * 100));
    await retention.fill(next);
    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(page.getByText("Settings saved")).toBeVisible();

    await page.reload();
    await expect(page.getByLabel("Retention (days)")).toHaveValue(next);
  });

  test("theme choice persists", async ({ page }) => {
    await page.goto("/settings");
    await page.getByRole("radio", { name: "Light" }).click();
    await expect(page.locator("html")).not.toHaveClass(/dark/);
    await page.reload();
    await expect(page.locator("html")).not.toHaveClass(/dark/);
    await expect(page.getByRole("radio", { name: "Light" })).toBeChecked();
    await page.getByRole("radio", { name: "Dark" }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
  });
});
