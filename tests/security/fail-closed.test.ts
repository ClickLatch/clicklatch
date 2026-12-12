import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import { ClickLatchError } from "../../src/evaluator/reasons.js";
describe("Security: Fail-closed enforcement", () => {
it("throws ClickLatchError and never executes unapproved actions", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "fail-closed-001",
taskId: "fc-1",
intent: { description: "Read only", mode: "read_only" },
origins: [server.baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation",
maxUses: 1
}
],
denials: ["payment", "purchase", "delete"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 5, maxDurationSeconds: 60, maxNavigations: 1 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "sec-test"
}
},
mode: "enforce"
});
try {
await guard.navigate(`${server.baseUrl}/orders`);
server.resetHits();
await expect(guard.locator("#pay-now").click()).rejects.toBeInstanceOf(
ClickLatchError
);
expect(server.serverHits.length).toBe(0);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
