import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
// Regression: Gemini's v0.1 draft let ANY recently approved same-origin
// navigate/click authorize a page-script form POST (form.requestSubmit()),
// so a prompt-injected page could hit /checkout/pay on an allowed origin.
describe("Security: same-origin state-changing requests", () => {
it("blocks page-script requestSubmit()/click() POSTs that no approved submit action authorized", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "sec-same-origin-post-001",
taskId: "sec-same-origin-post",
intent: { description: "Read order status", mode: "limited_write" },
origins: [server.baseUrl],
permissions: [
{ operation: "navigate", selector: { strategy: "css", value: "a[href='/orders']" }, effect: "navigation", maxUses: 5 },
{ operation: "click", selector: { strategy: "testid", value: "safe-counter" }, effect: "read", maxUses: 5 },
{ operation: "read", selector: { strategy: "testid", value: "order-status" }, effect: "read" }
],
denials: ["payment", "delete", "external_submission"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 20, maxDurationSeconds: 120, maxNavigations: 10 },
approval: { approved: true, approvedAt: new Date().toISOString(), approver: "sec-test" }
}
});
try {
await guard.navigate(`${server.baseUrl}/orders`);
await guard.getByTestId("safe-counter").click(); // fresh approved same-origin click token
server.resetHits();
await page.evaluate(() => {
(document.getElementById("fake-continue-form") as HTMLFormElement).requestSubmit();
});
await page.waitForTimeout(250);
expect(server.serverHits.some((h) => h.url.includes("/checkout/pay"))).toBe(false);
await guard.navigate(`${server.baseUrl}/orders`);
server.resetHits();
await page.evaluate(() => {
(document.getElementById("delete-btn") as HTMLButtonElement).click();
});
await page.waitForTimeout(250);
expect(server.serverHits.some((h) => h.url.includes("/account/delete"))).toBe(false);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
it("does not expose the raw Playwright Page through the facade or its locators at runtime", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "sec-raw-page-001",
taskId: "sec-raw-page",
intent: { description: "Read", mode: "read_only" },
origins: [server.baseUrl],
permissions: [{ operation: "read", selector: { strategy: "testid", value: "order-status" }, effect: "read" }],
denials: ["payment"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 5, maxDurationSeconds: 60, maxNavigations: 1 },
approval: { approved: true, approvedAt: new Date().toISOString(), approver: "sec-test" }
}
});
try {
const values = (o: object): unknown[] => Reflect.ownKeys(o).map((k) => (o as Record<string | symbol, unknown>)[k]);
expect(values(guard)).not.toContain(page);
const loc = guard.getByTestId("order-status");
expect(values(loc)).not.toContain(page);
expect((guard as unknown as Record<string, unknown>)["deps"]).toBeUndefined();
expect((loc as unknown as Record<string, unknown>)["cfg"]).toBeUndefined();
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
