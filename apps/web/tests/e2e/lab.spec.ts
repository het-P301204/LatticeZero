import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";

/*
 * Lab flows against a live stack (web on E2E_BASE_URL, API behind /api/v1).
 * Every assertion depends on a real engine response. Desktop viewport so the sidebar is visible:
 * keys generated in-memory on one page stay available when navigating through sidebar links
 * (a full page load would clear them by design).
 */
test.use({ viewport: { width: 1280, height: 900 } });
test.describe.configure({ timeout: 90_000 });

const MESSAGE = "Meet at the lattice, 09:00. Bring the second key.";

async function openLab(page: Page, linkName: string) {
  await page.getByRole("navigation", { name: "Primary" }).getByRole("link", { name: linkName }).click();
}

test.describe("PQC encryption", () => {
  test("generate key, encrypt, decrypt, then tamper", async ({ page }) => {
    await page.goto("/lab/encryption");
    await expect(page.getByRole("heading", { level: 1, name: "PQC encryption" })).toBeVisible();

    await page.getByRole("button", { name: "Generate key pair" }).click();
    await expect(page.getByText("ML-KEM-768 key pair ready")).toBeVisible();
    await expect(page.getByText("Public key (PEM)")).toBeVisible();
    // Private key is blurred and its value is not in the DOM until revealed.
    await expect(page.getByText(/^Secret material./)).toBeVisible();

    await page.getByRole("button", { name: "Encrypt message" }).click();
    await expect(page.getByText("Armored package")).toBeVisible();
    await expect(page.getByText("Encrypted", { exact: true })).toBeVisible();
    await expect(page.getByRole("group", { name: "Package breakdown by field" })).toBeVisible();

    await page.getByRole("button", { name: "Decrypt", exact: true }).click();
    await expect(page.getByText("Authenticated", { exact: true })).toBeVisible();
    await expect(page.getByRole("paragraph").filter({ hasText: MESSAGE })).toBeVisible();

    // Tamper: flip a bit, authentication must fail with the generic error.
    await page.getByRole("switch", { name: /Tamper: flip one bit/ }).click();
    await page.getByRole("button", { name: "Decrypt tampered package" }).click();
    await expect(page.getByText("Could not authenticate the package")).toBeVisible();
    await expect(page.getByText(/authentication_failed/)).toBeVisible();
  });

  test("KEM only: fingerprints match, then differ after a flipped ciphertext bit", async ({ page }) => {
    await page.goto("/lab/encryption");
    await page.getByRole("button", { name: "Generate key pair" }).click();
    await expect(page.getByText("ML-KEM-768 key pair ready")).toBeVisible();

    await page.getByRole("button", { name: "Encapsulate" }).click();
    await page.getByRole("button", { name: "Decapsulate" }).click();
    await expect(page.getByText(/Fingerprints match/)).toBeVisible();

    await page.getByRole("button", { name: "Encapsulate" }).click();
    await page.getByRole("switch", { name: /Flip one bit of the ciphertext/ }).click();
    await page.getByRole("button", { name: "Decapsulate" }).click();
    await expect(page.getByText(/Fingerprints differ/)).toBeVisible();
  });

  test("clear session wipes the generated key", async ({ page }) => {
    await page.goto("/lab/encryption");
    await page.getByRole("button", { name: "Generate key pair" }).click();
    await expect(page.getByText("ML-KEM-768 key pair ready")).toBeVisible();
    await page.getByRole("button", { name: "Clear session" }).click();
    await expect(page.getByText("ML-KEM-768 key pair ready")).toHaveCount(0);
  });
});

test.describe("Digital signatures", () => {
  test("sign, verify valid, export the attested PDF, edit the message, verify invalid", async ({ page }) => {
    await page.goto("/lab/signatures");
    const sign = page.getByRole("tabpanel", { name: "Sign" });
    await sign.getByRole("button", { name: "Generate key" }).click();
    await expect(sign.getByText("ML-DSA-65 key pair ready")).toBeVisible();
    await sign.getByRole("button", { name: "Sign message" }).click();
    await expect(sign.getByText("Signed", { exact: true })).toBeVisible();
    await expect(sign.getByText("Signature (base64)")).toBeVisible();

    await sign.getByRole("button", { name: "Verify this signature" }).click();
    const verify = page.getByRole("tabpanel", { name: "Verify" });
    await verify.getByRole("button", { name: "Verify signature" }).click();
    await expect(verify.getByText("Signature valid")).toBeVisible();
    // The report is built from the server's signed copy of this result.
    const [report] = await Promise.all([
      page.waitForEvent("download"),
      verify.getByRole("button", { name: "Export PDF" }).click(),
    ]);
    expect(report.suggestedFilename()).toMatch(/\.pdf$/);
    const pdfBytes = await (await report.createReadStream()).toArray();
    expect(Buffer.concat(pdfBytes).subarray(0, 5).toString()).toBe("%PDF-");

    // The prefilled message is the first textbox in step 1; change one character.
    await verify.getByRole("textbox", { name: "Message" }).fill("I approve release 2.4.1 of the LatticeZero lab.");
    await verify.getByRole("button", { name: "Verify signature" }).click();
    await expect(verify.getByText("Signature invalid")).toBeVisible();
  });

  test("tamper demo runs all five steps", async ({ page }) => {
    await page.goto("/lab/signatures");
    await page.getByRole("tab", { name: "Tamper demo" }).click();
    const demo = page.getByRole("tabpanel", { name: "Tamper demo" });
    await demo.getByRole("button", { name: "Sign sample text" }).click();
    await demo.getByRole("button", { name: "Verify original" }).click();
    await expect(demo.getByText("Valid", { exact: true })).toBeVisible();
    await demo.getByRole("button", { name: "Change one character" }).click();
    await expect(demo.getByText(/Edited sentence/)).toBeVisible();
    await demo.getByRole("button", { name: "Verify modified text" }).click();
    await expect(demo.getByText("Invalid", { exact: true })).toBeVisible();
    await expect(demo.getByText(/proof that the signer held the private key/)).toBeVisible();
  });

  test("compare charts render with a data table alternative", async ({ page }) => {
    await page.goto("/lab/signatures");
    await page.getByRole("tab", { name: "Compare" }).click();
    const cmp = page.getByRole("tabpanel", { name: "Compare" });
    await cmp.getByRole("button", { name: "Run comparison" }).click();
    // Real signing with every algorithm, SLH-DSA included: slow when tests run in parallel.
    await expect(cmp.getByText("Signature size").first()).toBeVisible({ timeout: 30_000 });
    await cmp.getByRole("button", { name: "Show data table" }).first().click();
    await expect(cmp.getByRole("table").first()).toContainText("SLH-DSA-SHA2-128s");
  });
});

test.describe("File encryption", () => {
  test("encrypt a small file with a session key, then decrypt it back", async ({ page }, testInfo) => {
    const original = "LatticeZero e2e file contents\n".repeat(20);

    // Generate a key on the encryption page, then reach File encryption via the sidebar to keep it in memory.
    await page.goto("/lab/encryption");
    await page.getByRole("button", { name: "Generate key pair" }).click();
    await expect(page.getByText("ML-KEM-768 key pair ready")).toBeVisible();
    await openLab(page, "File encryption");
    await expect(page.getByRole("heading", { level: 1, name: "File encryption" })).toBeVisible();

    const enc = page.getByRole("tabpanel", { name: "Encrypt" });
    await enc.getByRole("combobox", { name: /session for Recipient public key/ }).click();
    await page.getByRole("option").first().click();
    await expect(enc.getByText(/Public key, ML-KEM-768/)).toBeVisible();

    await enc.locator('input[type="file"][aria-hidden="true"]').setInputFiles({
      name: "hello.txt",
      mimeType: "text/plain",
      buffer: Buffer.from(original),
    });
    await enc.getByRole("button", { name: "Encrypt file" }).click();
    await expect(enc.getByText("Done", { exact: true })).toBeVisible();
    await expect(enc.getByRole("group", { name: "Size comparison" })).toBeVisible();
    await expect(enc.getByText(/SHA-256 of the original/)).toBeVisible();

    const [packaged] = await Promise.all([
      page.waitForEvent("download"),
      enc.getByRole("button", { name: /Download hello\.txt\.lzero/ }).click(),
    ]);
    const lzeroPath = testInfo.outputPath("hello.txt.lzero");
    await packaged.saveAs(lzeroPath);

    // Inspect shows the byte map.
    await page.getByRole("tab", { name: "Inspect" }).click();
    const inspect = page.getByRole("tabpanel", { name: "Inspect" });
    await inspect.locator('input[type="file"][aria-hidden="true"]').setInputFiles(lzeroPath);
    await expect(inspect.getByRole("group", { name: "Byte map of the .lzero file" })).toBeVisible();
    await expect(inspect.getByText("Header parsed without a key")).toBeVisible();

    // Decrypt it again.
    await page.getByRole("tab", { name: "Decrypt" }).click();
    const dec = page.getByRole("tabpanel", { name: "Decrypt" });
    await dec.getByRole("combobox", { name: /session for Recipient private key/ }).click();
    await page.getByRole("option").first().click();
    await dec.locator('input[type="file"][aria-hidden="true"]').setInputFiles(lzeroPath);
    await dec.getByRole("button", { name: "Decrypt file" }).click();
    await expect(dec.getByText("Integrity verified")).toBeVisible();

    const [restored] = await Promise.all([
      page.waitForEvent("download"),
      dec.getByRole("button", { name: /Download hello\.txt/ }).click(),
    ]);
    expect(restored.suggestedFilename()).toBe("hello.txt");
    const restoredPath = testInfo.outputPath("restored.txt");
    await restored.saveAs(restoredPath);
    expect(await readFile(restoredPath, "utf8")).toBe(original);
  });
});

test.describe("Hybrid TLS lab", () => {
  test("lists endpoints and compares classical against hybrid", async ({ page }) => {
    await page.goto("/lab/tls");
    await expect(page.getByRole("heading", { level: 1, name: "Hybrid TLS lab" })).toBeVisible();

    const labDown = page.getByText("The lab endpoints are not running");
    const radios = page.getByRole("radiogroup", { name: "Lab endpoint" });
    await expect(labDown.or(radios)).toBeVisible();
    test.skip(await labDown.isVisible(), "TLS lab endpoints are not running on this stack");

    await page.getByRole("button", { name: "Run handshake" }).click();
    await expect(page.getByRole("heading", { name: "Key exchange" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Authentication" })).toBeVisible();

    await page.getByRole("button", { name: "Compare classical vs hybrid" }).click();
    await expect(page.getByRole("heading", { name: "Classical vs hybrid" })).toBeVisible();
    await expect(page.getByRole("group", { name: "Handshake time" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Hybrid handshake: message order" })).toBeVisible();

    // Verification section is honest about what is unverified.
    await expect(page.getByRole("heading", { name: "Deployment verification" })).toBeVisible();
    await expect(page.getByRole("table").getByText("Unverified").first()).toBeVisible();
  });
});
