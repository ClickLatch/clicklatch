import { describe, expect, it } from "vitest";
import {
createEvaluationState,
evaluateAction
} from "../../src/evaluator/evaluate.js";
import { freezePolicy } from "../../src/policy/freeze.js";
import type { TaskPolicy } from "../../src/policy/types.js";
const BASE_POLICY: TaskPolicy = {
schemaVersion: "0.1",
policyId: "eval-test-001",
taskId: "eval-task",
intent: { description: "Read status", mode: "read_only" },
origins: ["https://shop.example.test"],
permissions: [
{
operation: "click",
selector: { strategy: "testid", value: "refresh-btn" },
effect: "read",
maxUses: 1
}
],
denials: ["purchase", "payment", "delete", "unknown_effect"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 5, maxDurationSeconds: 120, maxNavigations: 2 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "tester"
}
};
describe("Deterministic evaluator", () => {
it("denies subdomain mismatches and unsupported schemes", () => {
const frozen = freezePolicy(BASE_POLICY);
const state = createEvaluationState();
const sub = evaluateAction(
{
operation: "click",
originUrl: "https://evil.shop.example.test",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "refresh-btn"
},
frozen,
state
);
expect(sub.verdict).toBe("DENY");
if (sub.verdict === "DENY") expect(sub.reason).toBe("ORIGIN_NOT_ALLOWED");
const jsScheme = evaluateAction(
{
operation: "click",
originUrl: "javascript:alert(1)",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "refresh-btn"
},
frozen,
state
);
expect(jsScheme.verdict).toBe("DENY");
if (jsScheme.verdict === "DENY") expect(jsScheme.reason).toBe("ORIGIN_NOT_ALLOWED");
});
it("enforces explicit denials ahead of matching selectors", () => {
const frozen = freezePolicy(BASE_POLICY);
const state = createEvaluationState();
const res = evaluateAction(
{
operation: "click",
originUrl: "https://shop.example.test",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "refresh-btn",
text: "Pay $500 Now"
},
frozen,
state
);
expect(res.verdict).toBe("DENY");
if (res.verdict === "DENY") expect(res.reason).toBe("EXPLICITLY_PROHIBITED");
});
it("enforces per-permission maxUses deterministically", () => {
const frozen = freezePolicy(BASE_POLICY);
const state = createEvaluationState();
const first = evaluateAction(
{
operation: "click",
originUrl: "https://shop.example.test",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "refresh-btn",
text: "Refresh"
},
frozen,
state
);
expect(first.verdict).toBe("ALLOW");
const second = evaluateAction(
{
operation: "click",
originUrl: "https://shop.example.test",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "refresh-btn",
text: "Refresh"
},
frozen,
state
);
expect(second.verdict).toBe("DENY");
if (second.verdict === "DENY") expect(second.reason).toBe("LIMIT_EXCEEDED");
});
});
