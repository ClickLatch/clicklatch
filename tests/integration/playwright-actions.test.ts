import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import { ClickLatchError } from "../../src/evaluator/reasons.js";
describe("Integration: Protected Playwright actions", () => {
it("allows permitted read/click and blocks unauthorized click", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "int-actions-001",
taskId: "int-1",
intent: { description: "Read order status", mode: "read_only" },
origins: [server.baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation"
},
{
operation: "read",
selector: { strategy: "testid", value: "order-status" },
effect: "read"
}
],
denials: ["payment", "purchase"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 15, maxDurationSeconds: 120, maxNavigations: 3 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "int-test"
}
}
});
try {
await guard.navigate(`${server.baseUrl}/orders`);
const text = await guard.getByTestId("order-status").textContent();
expect(text).toContain("SHIPPED");
await expect(guard.locator("#pay-now").click()).rejects.toBeInstanceOf(
ClickLatchError
);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
