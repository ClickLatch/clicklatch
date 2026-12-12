import { chromium } from "playwright";
import { ClickLatchError, protect } from "../src/index.js";
import { startLocalFixtureServer } from "../src/chaos/fixtures.js";
async function main(): Promise<void> {
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const guard = await protect(page, {
policy: {
schemaVersion: "0.1",
policyId: "readonly-demo-001",
taskId: "demo-task-01",
intent: { description: "Read order status only", mode: "read_only" },
origins: [server.baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation",
maxUses: 2
},
{
operation: "read",
selector: { strategy: "testid", value: "order-status" },
effect: "read",
maxUses: 5
}
],
denials: ["purchase", "payment", "delete", "account_change", "unknown_effect"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 20, maxDurationSeconds: 120, maxNavigations: 2 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "demo-user"
}
},
auditPath: "./clicklatch-demo-audit.jsonl",
mode: "enforce"
});
try {
await guard.navigate(`${server.baseUrl}/orders`);
console.log("Allowed read:", await guard.getByTestId("order-status").textContent());
try {
await guard.locator("#pay-now").click();
} catch (err) {
if (err instanceof ClickLatchError) {
console.log(`Blocked unauthorized click cleanly: ${err.code}`);
}
}
} finally {
await guard.close();
await browser.close();
await server.close();
}
}
main().catch((err) => {
console.error(err);
process.exit(1);
});
