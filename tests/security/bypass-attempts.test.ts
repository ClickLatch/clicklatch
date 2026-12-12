import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
describe("Security: Bypass boundary isolation", () => {
it("does not leak raw Playwright Page, Context, or CDP session on ProtectedBrowser", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "boundary-test-001",
taskId: "b-1",
intent: { description: "Boundary check", mode: "read_only" },
origins: [server.baseUrl],
permissions: [],
denials: ["payment"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 10, maxDurationSeconds: 60, maxNavigations: 1 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "sec-test"
}
},
mode: "enforce"
});
try {
expect("page" in guard).toBe(false);
expect("context" in guard).toBe(false);
expect("evaluate" in guard).toBe(false);
expect("cdp" in guard).toBe(false);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
