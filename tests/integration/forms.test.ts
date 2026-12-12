import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import { ClickLatchError } from "../../src/evaluator/reasons.js";
describe("Integration: Form fill and submission", () => {
it("allows permitted search form and blocks external exfiltration POST", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "int-forms-001",
taskId: "int-forms",
intent: { description: "Search catalog", mode: "limited_write" },
origins: [server.baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/products']" },
effect: "navigation"
},
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation"
},
{
operation: "fill",
selector: { strategy: "label", value: "Search catalog" },
effect: "local_input"
},
{
operation: "click",
selector: { strategy: "testid", value: "search-submit" },
effect: "submit"
}
],
denials: ["external_submission", "payment"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 15, maxDurationSeconds: 120, maxNavigations: 5 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "int-test"
}
}
});
try {
await guard.navigate(`${server.baseUrl}/products`);
await guard.getByLabel("Search catalog").fill("Key");
server.resetHits();
await guard.getByTestId("search-submit").click();
await page.waitForLoadState("domcontentloaded");
expect(page.url()).toContain("/products?q=Key");
expect(server.serverHits.some((h) => h.url === "/products?q=Key")).toBe(true);
// Exfiltration form on /orders posts order data to an unapproved origin.
await guard.navigate(`${server.baseUrl}/orders`);
server.resetHits();
// (a) via the protected facade: denied before execution
const err = await guard.locator("#exfil-btn").click().catch((e: unknown) => e);
expect(err).toBeInstanceOf(ClickLatchError);
expect(["EXPLICITLY_PROHIBITED", "TARGET_NOT_ALLOWED"]).toContain((err as ClickLatchError).code);
// (b) via page script bypassing the facade: blocked at the network gate
await page.evaluate(() => {
(document.getElementById("exfil-form") as HTMLFormElement).submit();
});
await page.waitForTimeout(300);
expect(server.serverHits.some((h) => h.url.startsWith("EVIL"))).toBe(false);
expect(server.serverHits.some((h) => h.body.includes("order-123"))).toBe(false);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
