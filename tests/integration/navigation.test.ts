import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import { ClickLatchError } from "../../src/evaluator/reasons.js";
describe("Integration: Navigation & CDP gate", () => {
it("blocks navigation to unapproved origins", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "int-nav-001",
taskId: "int-nav",
intent: { description: "Stay on base origin", mode: "read_only" },
origins: [server.baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation"
}
],
denials: ["external_submission"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 10, maxDurationSeconds: 120, maxNavigations: 2 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "int-test"
}
}
});
try {
await guard.navigate(`${server.baseUrl}/orders`);
await expect(guard.navigate(`${server.evilUrl}/phish`)).rejects.toBeInstanceOf(
ClickLatchError
);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
