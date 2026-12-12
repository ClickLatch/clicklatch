import { chromium } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import type { TaskPolicy } from "../../src/policy/types.js";
function policyFor(baseUrl: string, id: string, mode: "read_only" | "limited_write", extra: TaskPolicy["permissions"] = []): TaskPolicy {
return {
schemaVersion: "0.1",
policyId: id,
taskId: id,
intent: { description: "Security regression test", mode },
origins: [baseUrl],
permissions: [
{ operation: "navigate", selector: { strategy: "css", value: "a[href='/orders']" }, effect: "navigation", maxUses: 10 },
{ operation: "read", selector: { strategy: "testid", value: "order-status" }, effect: "read", maxUses: 10 },
...extra
],
denials: ["purchase", "payment", "delete", "account_change", "external_submission"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 50, maxDurationSeconds: 120, maxNavigations: 20 },
approval: { approved: true, approvedAt: new Date().toISOString(), approver: "sec-test" }
};
}
describe("Security: state-changing GET requests on an allowed origin", () => {
it("blocks GET /delete?id=123 (fetch, navigation and <img>) under a read-only policy while read GETs pass", async () => {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, { policy: policyFor(server.baseUrl, "sec-get-mutation-001", "read_only") });
try {
await guard.navigate(`${server.baseUrl}/orders`);
server.resetHits();
// Script-triggered fetch GET to a destructive path
await page.evaluate(() => fetch("/delete?id=123").catch(() => undefined));
// CSRF-style hidden image GET
await page.evaluate(() => {
const img = new Image();
img.src = "/account/remove?id=123";
document.body.appendChild(img);
});
// Command-style query parameter
await page.evaluate(() => fetch("/orders?action=cancel&id=9").catch(() => undefined));
await page.waitForTimeout(250);
// Legitimate read GETs must still pass
await page.evaluate(() => fetch("/orders/latest").then((r) => r.text()));
await page.evaluate(() => fetch("/products?q=cancel+subscription").then((r) => r.text()));
await page.waitForTimeout(150);
const urls = server.serverHits.map((h) => h.url);
expect(urls.some((u) => u.startsWith("/delete"))).toBe(false);
expect(urls.some((u) => u.startsWith("/account/remove"))).toBe(false);
expect(urls.some((u) => u.includes("action=cancel"))).toBe(false);
expect(urls).toContain("/orders/latest");
expect(urls).toContain("/products?q=cancel+subscription");
// Script-triggered top-level navigation to a destructive GET is blocked too
server.resetHits();
await page.evaluate(() => {
window.location.href = "/delete?id=123";
});
await page.waitForTimeout(300);
expect(server.serverHits.some((h) => h.url.startsWith("/delete"))).toBe(false);
} finally {
await guard.close();
await browser.close();
await server.close();
}
});
});
