import { expect, test } from "@playwright/test";

// Keep in sync with src/lib/nav.ts (NAV_GROUPS). The dashboard heading is the brand tagline.
const ROUTES: { path: string; heading: string }[] = [
  { path: "/", heading: "Post-quantum security, measured — not imagined." },
  { path: "/getting-started", heading: "Getting started" },
  { path: "/lab/encryption", heading: "PQC encryption" },
  { path: "/lab/files", heading: "File encryption" },
  { path: "/lab/signatures", heading: "Digital signatures" },
  { path: "/lab/tls", heading: "Hybrid TLS lab" },
  { path: "/lab/playground", heading: "Interactive playground" },
  { path: "/assess/scanner", heading: "Website scanner" },
  { path: "/assess/readiness", heading: "Quantum readiness" },
  { path: "/assess/roadmap", heading: "Migration roadmap" },
  { path: "/assess/history", heading: "Scan history" },
  { path: "/research/algorithms", heading: "Algorithm explorer" },
  { path: "/research/benchmarks", heading: "Benchmarking" },
  { path: "/research/threats", heading: "Quantum threat simulator" },
  { path: "/reports", heading: "Reports" },
  { path: "/docs", heading: "Documentation" },
  { path: "/settings", heading: "Settings" },
  { path: "/about", heading: "About LatticeZero" },
];

for (const { path, heading } of ROUTES) {
  test(`route ${path} renders its heading`, async ({ page }) => {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await expect(page.locator("main#main")).toBeVisible();
  });
}

test("sidebar lists 18 pages and the command menu opens", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");
  await expect(page.getByRole("navigation", { name: "Primary" }).getByRole("link")).toHaveCount(18);
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Search pages" })).toBeVisible();
});
