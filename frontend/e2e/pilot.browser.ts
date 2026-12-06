import { createHash, randomUUID } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

// Only generated fictional JSON is downloaded; Playwright removes its temporary file.
test.use({ acceptDownloads: true });

// These identities are supported exclusively by the fresh development fixture.
// Never read an operator's token, storageState, API URL or environment credentials.
const headers = (role: string, subject: string, organization?: string) => ({
  Authorization: `Bearer development:${role}:${subject}${organization ? `#${organization}` : ""}`,
});
const subject = (role: string) => `browser-${role}-${randomUUID().slice(0, 8)}`;
const authenticate = async (page: Page, role: string, principal: string) => {
  await page.getByRole("combobox", { name: "Role", exact: true }).selectOption(role);
  await page.getByLabel("Subject", { exact: true }).fill(principal);
  await page.getByRole("button", { name: "Sign in to development", exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Sign out", exact: true })).toBeVisible();
};
const login = async (page: Page, role: string, principal: string) => {
  await page.goto("/");
  await authenticate(page, role, principal);
};
const investigation = (page: Page) => page.locator("section.panel").filter({ has: page.getByRole("heading", { name: "Incident investigation", exact: true }) });
const inventoryCount = async (page: Page, principal: string) => {
  const response = await page.request.get("/api/v1/inventory", { headers: headers("admin", principal) });
  expect(response.status()).toBe(200);
  return Number((await response.json()).assets);
};

test("anonymous and viewer boundaries, keyboard login and memory-only sign-out", async ({ page }) => {
  await page.goto("/#/operations");
  await expect(page.getByRole("heading", { name: "Command Center access" })).toBeVisible();
  expect((await page.request.get("/api/v1/incidents")).status()).toBe(401);
  const principal = subject("viewer");
  await login(page, "viewer", principal);
  await page.getByRole("button", { name: "Operations", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Security operations.", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Authorized telemetry intake", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run evidence triage", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Priorities", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Import your inventory", exact: true })).toHaveCount(0);
  const forbidden = await page.request.post("/api/v1/inventory/import", {
    headers: headers("viewer", principal),
    data: { assets: [{ asset_id: randomUUID(), name: "viewer-must-not-write", asset_type: "compute", environment: "shadow", provider: "example" }] },
  });
  expect(forbidden.status()).toBe(403);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Command Center access" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Command Center access" })).toBeVisible();
  expect(await page.evaluate(() => Object.keys(localStorage).some((key) => /token|credential/i.test(key)))).toBe(false);
  expect(await page.evaluate(() => Object.keys(sessionStorage).some((key) => /token|credential/i.test(key)))).toBe(false);
});

test("real inventory preview, explicit observation, triage, verification, closure and export", async ({ page }) => {
  const principal = subject("admin");
  const asset = randomUUID();
  await login(page, "admin", principal);
  const before = await inventoryCount(page, principal);
  await page.getByRole("button", { name: "Priorities", exact: true }).click();
  await page.getByLabel("Inventory JSON", { exact: true }).fill(JSON.stringify({ assets: [{
    asset_id: asset, name: "browser-synthetic-asset", asset_type: "compute", environment: "shadow", provider: "example",
  }] }));
  await page.getByRole("button", { name: "Validate and preview", exact: true }).click();
  await expect(page.getByRole("region", { name: "Import preview", exact: true })).toBeVisible();
  expect(await inventoryCount(page, principal)).toBe(before);
  await page.getByRole("button", { name: "Confirm inventory import", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Import saved." })).toBeVisible();
  expect(await inventoryCount(page, principal)).toBe(before + 1);
  const foreign = await page.request.get("/api/v1/inventory", { headers: headers("admin", principal, "browser-foreign") });
  expect(foreign.status()).toBe(200);
  expect((await foreign.json()).assets).toBe(0);

  await page.getByRole("button", { name: "Operations", exact: true }).click();
  await page.getByRole("button", { name: "Choose from inventory", exact: true }).click();
  await page.getByRole("combobox", { name: "Inventory asset", exact: true }).selectOption(asset);
  await page.getByLabel("Source alias", { exact: true }).fill("browser-export");
  await page.getByLabel("Observed at (ISO 8601 with timezone)", { exact: true }).fill(new Date(Date.now() - 60_000).toISOString());
  await page.getByLabel("Evidence references (one per line)", { exact: true }).fill("browser:configuration-fixture");
  const getEvents = async () => {
    const result = await page.request.get("/api/v1/telemetry/events", { headers: headers("admin", principal) });
    expect(result.status()).toBe(200);
    return Number((await result.json()).total);
  };
  const initialEvents = await getEvents();
  await page.getByRole("button", { name: "Prepare observation preview", exact: true }).click();
  await expect(page.getByRole("region", { name: "Observation preview", exact: true })).toBeVisible();
  expect(await getEvents()).toBe(initialEvents);
  await page.getByRole("button", { name: "Confirm observation submission", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Accepted 1; replayed 0; created 1 detections and 1 incidents." })).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm observation submission", exact: true })).toBeDisabled();
  expect(await getEvents()).toBe(initialEvents + 1);
  await page.getByRole("button", { name: "Reported insecure configuration", exact: true }).click();
  await expect(page).toHaveURL(/#\/operations\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  let pane = investigation(page);
  await expect(pane.getByText(/Status: open/)).toBeVisible();
  await pane.getByText(/^Source evidence \(/).click();
  await expect(pane.getByText("browser:configuration-fixture", { exact: true })).toBeVisible();
  await pane.getByRole("button", { name: "Run evidence triage", exact: true }).click();
  await expect(pane.locator("summary").filter({ hasText: "incident-triage" })).toBeVisible();
  await pane.getByLabel("Incident update reason", { exact: true }).fill("Reviewing this synthetic browser investigation.");
  await pane.getByRole("button", { name: "Save incident update", exact: true }).click();
  await expect(pane.getByText(/Status: investigating/)).toBeVisible();

  await page.getByRole("button", { name: "Start another observation", exact: true }).click();
  await page.getByRole("combobox", { name: "Observation category", exact: true }).selectOption("verification");
  await page.getByRole("combobox", { name: "Inventory asset", exact: true }).selectOption(asset);
  await page.getByLabel("Source alias", { exact: true }).fill("browser-export");
  await page.getByRole("combobox", { name: "Observed outcome", exact: true }).selectOption("success");
  await page.getByLabel("Evidence references (one per line)", { exact: true }).fill("browser:verification-fixture");
  await page.getByRole("button", { name: "Prepare observation preview", exact: true }).click();
  const verification = JSON.parse(await page.getByRole("region", { name: "Observation preview", exact: true }).locator("pre").innerText()).events[0].event_id as string;
  await page.getByRole("button", { name: "Confirm observation submission", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Accepted 1; replayed 0; created 0 detections and 0 incidents." })).toBeVisible();
  await page.getByRole("button", { name: "Refresh operations", exact: true }).click();
  await page.getByRole("button", { name: "Reported insecure configuration", exact: true }).click();
  pane = investigation(page);
  await pane.getByRole("combobox", { name: "Retained verification observation", exact: true }).selectOption(verification);
  await pane.getByRole("combobox", { name: "Next incident status", exact: true }).selectOption("resolved");
  await pane.getByLabel("Incident update reason", { exact: true }).fill("Matching synthetic source supplied post-change verification.");
  await pane.getByRole("button", { name: "Save incident update", exact: true }).click();
  await expect(pane.getByText(/Status: resolved/)).toBeVisible();
  await pane.getByLabel("Incident update reason", { exact: true }).fill("Closing the verified synthetic browser case.");
  await pane.getByRole("button", { name: "Save incident update", exact: true }).click();
  await expect(pane.getByText(/Status: closed/)).toBeVisible();
  await expect(pane.getByRole("button", { name: "Save incident update", exact: true })).toHaveCount(0);

  const caseRoute = new URL(page.url()).hash;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Command Center access", exact: true })).toBeVisible();
  await authenticate(page, "admin", principal);
  expect(new URL(page.url()).hash).toBe(caseRoute);
  pane = investigation(page);
  await expect(pane.getByText(/Status: closed/)).toBeVisible();

  const downloadPromise = page.waitForEvent("download");
  await pane.getByRole("button", { name: "Export verified evidence", exact: true }).click();
  const download = await downloadPromise;
  const stream = await download.createReadStream();
  expect(stream).not.toBeNull();
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of stream!) {
    const buffer = Buffer.from(chunk);
    bytes += buffer.length;
    expect(bytes).toBeLessThanOrEqual(2 * 1024 * 1024);
    chunks.push(buffer);
  }
  const envelope = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const exported = JSON.parse(envelope.content);
  expect(createHash("sha256").update(envelope.content, "utf8").digest("hex")).toBe(envelope.sha256);
  expect(exported.incident.asset_id).toBe(asset);
  expect(exported.incident.status).toBe("closed");
  expect(exported.events).toHaveLength(2);
  expect(download.suggestedFilename()).toBe(`incident-${exported.incident.incident_id}.json`);
  await download.delete();
});

for (const role of ["viewer", "admin"]) {
  test(`${role} mobile navigation remains actionable without horizontal document overflow`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await login(page, role, subject("mobile"));
    await page.getByRole("button", { name: "Operations", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Security operations.", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Security incidents", exact: true })).toBeVisible();
    const layout = await page.evaluate(() => ({ width: window.innerWidth, document: document.documentElement.scrollWidth,
      overflowing: Array.from(document.querySelectorAll("body *")).filter((element) => {
        const box = element.getBoundingClientRect();
        return box.width > 0 && box.left >= 0 && box.right > window.innerWidth + 1;
      }).slice(0, 12).map((element) => element.tagName + "." + element.className) }));
    expect(layout.document, JSON.stringify(layout)).toBeLessThanOrEqual(layout.width + 1);
    const operations = await page.getByRole("button", { name: "Operations", exact: true }).boundingBox();
    expect(operations).not.toBeNull();
    expect(operations!.y + operations!.height).toBeLessThanOrEqual(844);
    await page.getByRole("button", { name: "Priorities", exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "What to fix first.", exact: true })).toBeVisible();
    if (role === "admin") {
      await page.getByRole("button", { name: "Governance", exact: true }).focus();
      await page.keyboard.press("Enter");
      await expect(page.getByRole("heading", { name: "Governance", exact: true })).toBeVisible();
    }
  });
}
