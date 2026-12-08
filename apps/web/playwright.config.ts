import { defineConfig, devices } from "@playwright/test";

/**
 * E2E config. Browsers are not downloaded by the scaffold: run
 * `npx playwright install chromium` once before `npm run test:e2e`.
 *
 * Needs the API, the TLS lab and the web app running. Every browser request reaches the API
 * through the same local proxy, so a parallel run exceeds the default limit of 120 API calls
 * a minute: start the API with `LZ_RATE_LIMIT_PER_MINUTE=5000` for test runs.
 *
 * The orchestrator starts the app. To let Playwright start it instead,
 * uncomment `webServer` (build first with `npm run build`):
 */
export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: true,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:3000",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  // webServer: {
  //   command: "npm run start",
  //   url: "http://localhost:3000",
  //   reuseExistingServer: true,
  //   timeout: 120_000,
  // },
});
