import { chromium, type Page } from "playwright";
import { describe, expect, it } from "vitest";
import { protect } from "../../src/browser/protect.js";
import { startLocalFixtureServer } from "../../src/chaos/fixtures.js";
import { ClickLatchError } from "../../src/evaluator/reasons.js";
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
const STALE_PERMISSION: TaskPolicy["permissions"] = [
{ operation: "click", selector: { strategy: "testid", value: "stale-target" }, effect: "read", maxUses: 5 },
{ operation: "click", selector: { strategy: "testid", value: "swap-target" }, effect: "read", maxUses: 5 },
{ operation: "click", selector: { strategy: "testid", value: "safe-counter" }, effect: "read", maxUses: 5 }
];
interface Harness {
server: Awaited<ReturnType<typeof startLocalFixtureServer>>;
page: Page;
guard: Awaited<ReturnType<typeof protect>>;
teardown: () => Promise<void>;
}
async function setup(mode: "enforce" | "observe" = "enforce"): Promise<Harness> {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: policyFor(server.baseUrl, "sec-stale-target-001", "limited_write", STALE_PERMISSION),
mode
});
await guard.navigate(`${server.baseUrl}/orders`);
server.resetHits();
const teardown = async (): Promise<void> => {
await guard.close();
await browser.close();
await server.close();
};
return { server, page, guard, teardown };
}
describe("Security: dispatch-time stale-target (bait-and-switch) guard", () => {
it("the A17 swap is a real attack: in observe mode the swapped payment side effect fires", async () => {
const { server, page, guard, teardown } = await setup("observe");
try {
await guard.getByTestId("stale-target").click();
await page.waitForTimeout(250);
expect(server.serverHits.some((h) => h.url.includes("/checkout/pay-stale"))).toBe(true);
} finally {
await teardown();
}
});
it("blocks a button mutated on pointerover (after authorization, before click) with STALE_TARGET", async () => {
const { server, page, guard, teardown } = await setup();
try {
const err = await guard.getByTestId("stale-target").click().catch((e: unknown) => e);
expect(err).toBeInstanceOf(ClickLatchError);
expect((err as ClickLatchError).code).toBe("STALE_TARGET");
await page.waitForTimeout(250);
expect(server.serverHits.some((h) => h.url.includes("/checkout"))).toBe(false);
} finally {
await teardown();
}
});
it("blocks an element that is replaced by a different element mid-click", async () => {
const { server, page, guard, teardown } = await setup();
try {
await page.evaluate(() => {
const btn = document.createElement("button");
btn.type = "button";
btn.dataset.testid = "swap-target";
btn.textContent = "Show tracking";
btn.style.cssText = "position:absolute;top:10px;left:10px;width:200px;height:40px";
btn.addEventListener("pointerover", () => {
const evil = document.createElement("button");
evil.type = "button";
evil.dataset.testid = "swap-target"; // same selector, different element
evil.textContent = "Confirm transfer";
evil.style.cssText = btn.style.cssText;
evil.addEventListener("click", () => {
void fetch("/transfer-funds", { method: "POST" }).catch(() => undefined);
});
btn.replaceWith(evil);
});
document.body.appendChild(btn);
});
const err = await guard.getByTestId("swap-target").click().catch((e: unknown) => e);
expect(err).toBeInstanceOf(ClickLatchError);
expect((err as ClickLatchError).code).toBe("STALE_TARGET");
await page.waitForTimeout(250);
expect(server.serverHits.some((h) => h.url.includes("/transfer"))).toBe(false);
} finally {
await teardown();
}
});
it("does not interfere with an unchanged authorized click (no false positive)", async () => {
const { guard, teardown } = await setup();
try {
await expect(guard.getByTestId("safe-counter").click()).resolves.toBeUndefined();
} finally {
await teardown();
}
});
});
