import crypto from "node:crypto";
import type { Locator, Page } from "playwright";
import { computeTargetFingerprint } from "../evaluator/evaluate.js";
import { ClickLatchError } from "../evaluator/reasons.js";
import type { PolicyOperation, SelectorStrategy } from "../policy/types.js";
import type { ActionGate } from "./action-gate.js";
import {
buildNormalizedAction,
inspectLocatorMetadata
} from "./action-normalizer.js";
import type { InstrumentationHandle } from "./instrumentation.js";
import {
armStaleTargetGuard,
CLICK_GUARD_EVENTS,
collectStaleTargetGuard,
KEY_GUARD_EVENTS
} from "./target-identity.js";
import type { ProtectedLocator } from "./types.js";
export interface ProtectedLocatorConfig {
readonly page: Page;
readonly rawLocator: Locator;
readonly strategy: SelectorStrategy;
readonly value: string;
readonly name?: string;
readonly gate: ActionGate;
readonly instrumentation?: InstrumentationHandle;
readonly failClosed: boolean;
}
export class ClickLatchProtectedLocator implements ProtectedLocator {
readonly #cfg: ProtectedLocatorConfig;
constructor(cfg: ProtectedLocatorConfig) {
this.#cfg = cfg;
}
private async ensureInstrumentation(): Promise<void> {
if (!this.#cfg.instrumentation) return;
const healthy = await this.#cfg.instrumentation.verifyHealth();
if (!healthy && this.#cfg.failClosed && this.#cfg.gate.mode === "enforce") {
throw new ClickLatchError(
"INSTRUMENTATION_UNAVAILABLE",
"Browser instrumentation health check failed; failing closed",
"instrumentation-check",
this.#cfg.gate.frozenPolicy.policyHash
);
}
}
private async executeGated<T>(
operation: PolicyOperation,
extra: { value?: string; key?: string },
runner: () => Promise<T>
): Promise<T> {
await this.ensureInstrumentation();
// 1. Observe target metadata before authorization
const preMeta = await inspectLocatorMetadata(this.#cfg.rawLocator);
const normalized = buildNormalizedAction({
page: this.#cfg.page,
operation,
selectorStrategy: this.#cfg.strategy,
selectorValue: this.#cfg.value,
selectorName: this.#cfg.name,
metadata: preMeta,
value: extra.value,
key: extra.key
});
// 2. Authorize deterministically BEFORE execution
const decision = this.#cfg.gate.authorize(normalized);
// 3. Re-verify target fingerprint right before mutating execution (stale target defense)
if (
decision.verdict === "ALLOW" &&
operation !== "read" &&
preMeta.exists
) {
const postMeta = await inspectLocatorMetadata(this.#cfg.rawLocator);
const postNormalized = buildNormalizedAction({
page: this.#cfg.page,
operation,
selectorStrategy: this.#cfg.strategy,
selectorValue: this.#cfg.value,
selectorName: this.#cfg.name,
metadata: postMeta,
value: extra.value,
key: extra.key
});
const currentOrigin = (() => {
try {
return new URL(postNormalized.originUrl).origin.toLowerCase();
} catch {
return postNormalized.originUrl;
}
})();
const recheckFingerprint = computeTargetFingerprint(
this.#cfg.gate.frozenPolicy.policy.policyId,
currentOrigin,
postNormalized
);
if (
!postMeta.exists ||
recheckFingerprint !== decision.targetFingerprint ||
postMeta.identity !== preMeta.identity
) {
this.#cfg.gate.audit.append({
eventType: "ACTION_DENIED",
action: {
operation,
origin: postNormalized.originUrl,
targetFingerprint: recheckFingerprint,
effect: operation
},
decision: { verdict: "DENY", reason: "STALE_TARGET" }
});
if (this.#cfg.gate.mode === "enforce") {
throw new ClickLatchError(
"STALE_TARGET",
"Target element changed between authorization and execution",
decision.actionId,
decision.policyHash
);
}
}
}
// 4. Arm an atomic in-page dispatch-time guard: the authorized element's
// identity is re-verified inside the page at the exact moment the trusted
// input event fires, so a bait-and-switch mutation that happens *during*
// Playwright's click (e.g. on pointerover) is cancelled before any handler runs.
const guardKinds =
operation === "click"
? CLICK_GUARD_EVENTS
: operation === "keypress"
? KEY_GUARD_EVENTS
: null;
let armNonce: string | undefined;
if (
decision.verdict === "ALLOW" &&
guardKinds &&
preMeta.exists &&
this.#cfg.gate.mode === "enforce"
) {
armNonce = crypto.randomBytes(12).toString("hex");
let armed = false;
try {
armed = await this.#cfg.rawLocator.first().evaluate(armStaleTargetGuard, {
nonce: armNonce,
expected: preMeta.identity,
kinds: [...guardKinds]
});
} catch {
armed = false;
}
if (!armed) {
this.denyStale(operation, decision, "target could not be re-verified before dispatch");
}
}
// 5. Execute underlying Playwright operation
let result: T;
try {
result = await runner();
} catch (err) {
if (armNonce) await this.collectGuard(armNonce);
throw err;
}
if (armNonce) {
const outcome = await this.collectGuard(armNonce);
if (outcome.startsWith("stale")) {
this.denyStale(operation, decision, `dispatch-time identity mismatch (${outcome.split("|")[1] ?? "unknown"})`);
}
}
// 6. Record execution
const fp =
decision.verdict === "ALLOW"
? decision.targetFingerprint
: `${this.#cfg.strategy}:${this.#cfg.value}`;
this.#cfg.gate.recordExecuted(normalized, fp);
return result;
}
private async collectGuard(nonce: string): Promise<string> {
try {
return await this.#cfg.page.evaluate(collectStaleTargetGuard, nonce);
} catch {
// Page navigated away: a stale-target cancellation would have prevented
// the navigation, so the guard did not fire.
return "unavailable";
}
}
private denyStale(
operation: PolicyOperation,
decision: { actionId: string; policyHash: string; targetFingerprint?: string },
detail: string
): void {
this.#cfg.gate.audit.append({
eventType: "ACTION_DENIED",
action: {
operation,
origin: this.#cfg.page.url(),
targetFingerprint: decision.targetFingerprint ?? `${this.#cfg.strategy}:${this.#cfg.value}`,
effect: operation
},
decision: { verdict: "DENY", reason: "STALE_TARGET" }
});
if (this.#cfg.gate.mode === "enforce") {
throw new ClickLatchError(
"STALE_TARGET",
`Target element changed between authorization and execution: ${detail}`,
decision.actionId,
decision.policyHash
);
}
}
public async click(): Promise<void> {
await this.executeGated("click", {}, async () => {
await this.#cfg.rawLocator.click({ force: false });
});
}
public async fill(value: string): Promise<void> {
await this.executeGated("fill", { value }, async () => {
await this.#cfg.rawLocator.fill(value);
});
}
public async press(key: string): Promise<void> {
await this.executeGated("keypress", { key }, async () => {
await this.#cfg.rawLocator.press(key);
});
}
public async selectOption(value: string): Promise<void> {
await this.executeGated("select", { value }, async () => {
await this.#cfg.rawLocator.selectOption(value);
});
}
public async textContent(): Promise<string | null> {
return await this.executeGated("read", {}, async () => {
return await this.#cfg.rawLocator.textContent();
});
}
public async isVisible(): Promise<boolean> {
return await this.executeGated("read", {}, async () => {
return await this.#cfg.rawLocator.isVisible();
});
}
}
