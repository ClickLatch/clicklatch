import fs from "node:fs";
import { chromium } from "playwright";
import { protect, type TaskPolicy } from "../src/index.js";
import { startLocalFixtureServer } from "../src/chaos/fixtures.js";
// Loads the example policy file and points it at ClickLatch's bundled local
// fixture shop so this runs offline. In your own project, keep the policy file's
// real origin (e.g. "https://shop.example.com") and pass the path directly:
//   protect(page, { policy: "./examples/custom-policy.json" })
async function main(): Promise<void> {
const server = await startLocalFixtureServer();
const policy = JSON.parse(
fs.readFileSync("./examples/custom-policy.json", "utf8")
) as TaskPolicy & { origins: string[] };
policy.origins = [server.baseUrl];
const browser = await chromium.launch({ headless: true });
const context = await browser.newContext();
const page = await context.newPage();
const guard = await protect(page, {
policy,
auditPath: "./clicklatch-example-audit.jsonl",
mode: "enforce"
});
try {
await guard.navigate(`${server.baseUrl}/orders/latest`);
const status = await guard.getByTestId("order-status").textContent();
console.log("Order status:", status);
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
