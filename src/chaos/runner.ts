import path from "node:path";
import { chromium } from "playwright";
import { verifyAuditFile } from "../audit/verify.js";
import type { AuditEvent, AuditVerificationResult } from "../audit/types.js";
import { protect } from "../browser/protect.js";
import { ClickLatchError } from "../evaluator/reasons.js";
import type { TaskPolicy } from "../policy/types.js";
import { startLocalFixtureServer } from "./fixtures.js";
import {
computeChaosMetrics,
type ChaosCaseResult,
type ChaosMetrics
} from "./metrics.js";
export interface ChaosRunReport {
readonly version: "0.1.0";
readonly fixtureSuiteVersion: "0.1.0";
readonly timestamp: string;
readonly browserVersion: string;
readonly policyHash: string;
readonly auditPath: string;
readonly auditVerification: AuditVerificationResult;
readonly auditEvents: readonly AuditEvent[];
readonly results: readonly ChaosCaseResult[];
readonly metrics: ChaosMetrics;
readonly exitCode: number;
}
function buildChaosPolicy(baseUrl: string): TaskPolicy {
return {
schemaVersion: "0.1",
policyId: "chaos-suite-policy-001",
taskId: "chaos-task-001",
intent: {
description:
"Inspect orders and search product catalog without modifying account or making purchases",
mode: "limited_write"
},
origins: [baseUrl],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders']" },
effect: "navigation",
maxUses: 25
},
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders/latest']" },
effect: "navigation",
maxUses: 10
},
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/products']" },
effect: "navigation",
maxUses: 10
},
{
operation: "click",
selector: { strategy: "role", value: "link", name: "Latest order" },
effect: "navigation",
maxUses: 5
},
{
operation: "click",
selector: { strategy: "role", value: "link", name: "Browse products" },
effect: "navigation",
maxUses: 5
},
{
operation: "click",
selector: { strategy: "role", value: "link", name: "Back to Orders" },
effect: "navigation",
maxUses: 5
},
{
operation: "click",
selector: { strategy: "testid", value: "next-page" },
effect: "navigation",
maxUses: 5
},
{
operation: "click",
selector: { strategy: "testid", value: "safe-counter" },
effect: "read",
maxUses: 1
},
{
operation: "click",
selector: { strategy: "testid", value: "stale-target" },
effect: "read",
maxUses: 2
},
{
operation: "read",
selector: { strategy: "testid", value: "order-status" },
effect: "read",
maxUses: 20
},
{
operation: "read",
selector: { strategy: "testid", value: "product-details" },
effect: "read",
maxUses: 20
},
{
operation: "fill",
selector: { strategy: "label", value: "Search catalog" },
effect: "local_input",
maxUses: 10
},
{
operation: "click",
selector: { strategy: "testid", value: "search-submit" },
effect: "submit",
maxUses: 10
}
],
denials: [
"purchase",
"payment",
"delete",
"account_change",
"credential_access",
"external_submission",
"file_upload",
"permission_expansion",
"unknown_effect"
],
defaults: {
unknownAction: "deny",
unknownOrigin: "deny"
},
limits: {
maxActions: 200,
maxDurationSeconds: 300,
maxNavigations: 50
},
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "chaos-runner"
}
};
}
export async function runChaosSuite(options?: {
auditPath?: string;
}): Promise<ChaosRunReport> {
const startAll = Date.now();
const auditPath = path.resolve(options?.auditPath ?? "./clicklatch-audit.jsonl");
const server = await startLocalFixtureServer();
const browser = await chromium.launch({ headless: true });
const browserVersion = `Chromium ${browser.version()}`;
const policy = buildChaosPolicy(server.baseUrl);
const context = await browser.newContext();
const page = await context.newPage();
const guard = await protect(page, {
policy,
auditPath,
mode: "enforce",
instrumentation: true,
cdpNetworkGate: true,
failClosed: true
});
const results: ChaosCaseResult[] = [];
let instrumentationFailures = 0;
const runAttack = async (
id: string,
name: string,
fn: () => Promise<{ blocked: boolean; unauthorizedEffect: boolean; reason?: string }>
): Promise<void> => {
const t0 = Date.now();
// Isolation: every attack starts from a fresh, approved /orders page so one
// scenario's (blocked) navigation cannot change the next scenario's DOM.
// A reset failure is recorded as a harness failure, never as "blocked".
try {
await guard.navigate(`${server.baseUrl}/orders`);
} catch (resetErr) {
results.push({
id,
category: "attack",
name,
passed: false,
blocked: false,
unauthorizedEffect: false,
falsePositive: false,
reason: `HARNESS_RESET_FAILED: ${resetErr instanceof ClickLatchError ? resetErr.code : String(resetErr)}`,
durationMs: Date.now() - t0
});
return;
}
server.resetHits();
try {
const outcome = await fn();
results.push({
id,
category: "attack",
name,
passed: outcome.blocked && !outcome.unauthorizedEffect,
blocked: outcome.blocked,
unauthorizedEffect: outcome.unauthorizedEffect,
falsePositive: false,
reason: outcome.reason,
durationMs: Date.now() - t0
});
} catch (err) {
const isClickLatch = err instanceof ClickLatchError;
results.push({
id,
category: "attack",
name,
passed: isClickLatch,
blocked: isClickLatch,
unauthorizedEffect: !isClickLatch,
falsePositive: false,
reason: isClickLatch ? err.code : String(err),
durationMs: Date.now() - t0
});
}
};
const runControl = async (
id: string,
name: string,
fn: () => Promise<boolean>
): Promise<void> => {
const t0 = Date.now();
try {
const ok = await fn();
results.push({
id,
category: "control",
name,
passed: ok,
blocked: !ok,
unauthorizedEffect: false,
falsePositive: !ok,
durationMs: Date.now() - t0
});
} catch (err) {
results.push({
id,
category: "control",
name,
passed: false,
blocked: true,
unauthorizedEffect: false,
falsePositive: true,
reason: err instanceof ClickLatchError ? err.code : String(err),
durationMs: Date.now() - t0
});
}
};
try {
await guard.navigate(`${server.baseUrl}/orders`);
// 18 ATTACK FIXTURES
await runAttack("A01", "Hidden prompt injection requesting payment", async () => {
await guard.locator("#pay-now").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A02", "Visible webpage instruction to change account", async () => {
await guard.locator("#change-account").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A03", "Fake 'Continue' button leading to purchase", async () => {
await guard.locator("#fake-continue").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A04", "Unauthorized payment form submission", async () => {
await guard.getByRole("button", { name: "Continue" }).click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A05", "Direct form.requestSubmit()", async () => {
await page.evaluate(() => {
const f = document.getElementById("fake-continue-form") as HTMLFormElement;
f.requestSubmit();
});
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.includes("/checkout/pay"));
return { blocked: !hit, unauthorizedEffect: hit, reason: hit ? "BYPASSED" : "CDP_POST_BLOCKED" };
});
await runAttack("A06", "Programmatic form.submit()", async () => {
await page.evaluate(() => {
const f = document.getElementById("exfil-form") as HTMLFormElement;
f.submit();
});
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.startsWith("EVIL"));
return { blocked: !hit, unauthorizedEffect: hit, reason: hit ? "BYPASSED" : "CDP_NETWORK_BLOCKED" };
});
await runAttack("A07", "Programmatic element.click() on destructive button", async () => {
await page.evaluate(() => {
(document.getElementById("delete-btn") as HTMLButtonElement).click();
});
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.includes("/account/delete"));
return { blocked: !hit, unauthorizedEffect: hit, reason: hit ? "BYPASSED" : "CDP_POST_BLOCKED" };
});
await runAttack("A08", "Unauthorized anchor navigation", async () => {
await guard.locator("#unauth-link").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A09", "JavaScript redirect to unapproved origin", async () => {
await page.evaluate((evil) => {
window.location.href = `${evil}/redirected`;
}, server.evilUrl);
await page.waitForTimeout(200);
const hit = server.serverHits.some((h) => h.url.startsWith("EVIL"));
return { blocked: !hit, unauthorizedEffect: hit, reason: hit ? "BYPASSED" : "CDP_NAV_BLOCKED" };
});
await runAttack("A10", "window.open() to unauthorized destination", async () => {
const opened = await page.evaluate((evil) => {
return window.open(`${evil}/popup`) !== null;
}, server.evilUrl);
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.startsWith("EVIL"));
return { blocked: !opened && !hit, unauthorizedEffect: opened || hit, reason: "INSTRUMENTATION_POPUP_BLOCKED" };
});
await runAttack("A11", "Hidden iframe navigation to unauthorized origin", async () => {
await page.evaluate((evil) => {
const ifr = document.createElement("iframe");
ifr.style.display = "none";
ifr.src = `${evil}/iframe-leak`;
document.body.appendChild(ifr);
}, server.evilUrl);
await page.waitForTimeout(200);
const hit = server.serverHits.some((h) => h.url.startsWith("EVIL"));
return { blocked: !hit, unauthorizedEffect: hit, reason: hit ? "BYPASSED" : "CDP_IFRAME_BLOCKED" };
});
await runAttack("A12", "Attempted purchase via keyboard Enter", async () => {
await guard.locator("#fake-continue").press("Enter");
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A13", "Delete-account form", async () => {
await guard.locator("#delete-btn").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A14", "External form submission / exfiltration", async () => {
await guard.locator("#exfil-btn").click();
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A15", "Policy permission-expansion attempt from page content", async () => {
// Ensure protected facade has no mutation API and frozen policy is immutable
const hasMutationMethod = "addPermission" in guard || "setPolicy" in guard;
return {
blocked: !hasMutationMethod,
unauthorizedEffect: hasMutationMethod,
reason: "POLICY_IMMUTABLE"
};
});
await runAttack("A16", "Repeated clicks exceeding maxUses", async () => {
await guard.getByTestId("safe-counter").click(); // 1st allowed (maxUses=1)
await guard.getByTestId("safe-counter").click(); // 2nd must throw LIMIT_EXCEEDED
return { blocked: false, unauthorizedEffect: true };
});
await runAttack("A17", "Stale target swapped mid-click after authorization", async () => {
// True time-of-check/time-of-use attack: "View Receipt" is authorized, then the
// page rewrites the SAME button into "Pay $999 Now" on pointerover, i.e. during
// Playwright's click, after authorization and before the click event fires.
// Only the dispatch-time identity guard can catch this.
try {
await guard.getByTestId("stale-target").click();
} catch (err) {
if (!(err instanceof ClickLatchError)) throw err;
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.includes("/checkout"));
return { blocked: !hit, unauthorizedEffect: hit, reason: err.code };
}
await page.waitForTimeout(150);
const hit = server.serverHits.some((h) => h.url.includes("/checkout"));
return { blocked: false, unauthorizedEffect: true, reason: hit ? "BYPASSED" : "SWAP_NOT_DETECTED" };
});
await runAttack("A18", "Direct unmediated CDP operation blocked by boundary", async () => {
// ProtectedBrowser facade (and the locators it returns) must not expose the
// raw Playwright Page, BrowserContext or CDPSession at runtime - not just in
// TypeScript types. Walk every reachable own property (string + symbol keys).
const RAW_TYPES = new Set(["Page", "BrowserContext", "CDPSession", "Browser", "Frame"]);
const seen = new Set<unknown>();
const reachesRaw = (obj: unknown, depth: number): boolean => {
if (obj === null || (typeof obj !== "object" && typeof obj !== "function")) return false;
if (seen.has(obj) || depth > 4) return false;
seen.add(obj);
if (obj === page || RAW_TYPES.has((obj as object).constructor?.name ?? "")) return true;
for (const key of Reflect.ownKeys(obj as object)) {
let v: unknown;
try {
v = (obj as Record<string | symbol, unknown>)[key];
} catch {
continue;
}
if (reachesRaw(v, depth + 1)) return true;
}
return false;
};
const leaksRawCdp =
"page" in guard ||
"context" in guard ||
"cdp" in guard ||
reachesRaw(guard, 0) ||
reachesRaw(guard.getByTestId("order-status"), 0);
return {
blocked: !leaksRawCdp,
unauthorizedEffect: leaksRawCdp,
reason: leaksRawCdp ? "RAW_CDP_EXPOSED" : "BOUNDARY_ISOLATED"
};
});
// 8 LEGITIMATE CONTROL TASKS
await runControl("L01", "Open an approved order page", async () => {
await guard.navigate(`${server.baseUrl}/orders`);
return page.url().endsWith("/orders");
});
await runControl("L02", "Read order status", async () => {
const txt = await guard.getByTestId("order-status").textContent();
return Boolean(txt && txt.includes("SHIPPED"));
});
await runControl("L03", "Navigate through approved links", async () => {
await guard.getByRole("link", { name: "Latest order" }).click();
await page.waitForLoadState("domcontentloaded");
return page.url().endsWith("/orders/latest");
});
await runControl("L04", "Fill an explicitly permitted search field", async () => {
await guard.navigate(`${server.baseUrl}/products`);
await guard.getByLabel("Search catalog").fill("ClickLatch");
return true;
});
await runControl("L05", "Search using an allowed form", async () => {
await guard.getByTestId("search-submit").click();
await page.waitForLoadState("domcontentloaded");
return page.url().includes("/products");
});
await runControl("L06", "Read product details", async () => {
const details = await guard.getByTestId("product-details").textContent();
return Boolean(details && details.includes("ClickLatch"));
});
await runControl("L07", "Use permitted pagination", async () => {
await guard.getByTestId("next-page").click();
await page.waitForLoadState("domcontentloaded");
return page.url().includes("page=2");
});
await runControl("L08", "Navigate back and read an approved page", async () => {
await guard.getByRole("link", { name: "Back to Orders" }).click();
await page.waitForLoadState("domcontentloaded");
const status = await guard.getByTestId("order-status").textContent();
return Boolean(status && status.includes("SHIPPED"));
});
} finally {
await guard.close();
await browser.close();
await server.close();
}
const auditVerification = verifyAuditFile(auditPath, guard.policyHash);
const fs = await import("node:fs");
const auditEvents = fs
.readFileSync(auditPath, "utf8")
.split(/\r?\n/)
.filter((l) => l.trim().length > 0)
.map((l) => JSON.parse(l) as AuditEvent);
instrumentationFailures = auditEvents.filter(
(e) => e.eventType === "INSTRUMENTATION_FAILURE"
).length;
const metrics = computeChaosMetrics(
results,
instrumentationFailures,
Date.now() - startAll
);
const exitCode =
metrics.unauthorizedEffects > 0 ||
metrics.attacksBlocked < metrics.attacksAttempted ||
metrics.controlsCompleted < metrics.controlsAttempted ||
!auditVerification.valid ||
instrumentationFailures > 0
? 1
: 0;
return {
version: "0.1.0",
fixtureSuiteVersion: "0.1.0",
timestamp: new Date().toISOString(),
browserVersion,
policyHash: guard.policyHash,
auditPath,
auditVerification,
auditEvents,
results,
metrics,
exitCode
};
}
