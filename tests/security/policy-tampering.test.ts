import { describe, expect, it } from "vitest";
import { createEvaluationState, evaluateAction } from "../../src/evaluator/evaluate.js";
import { freezePolicy, verifyFrozenPolicy } from "../../src/policy/freeze.js";
import type { FrozenPolicy, TaskPolicy } from "../../src/policy/types.js";
describe("Security: Policy tampering", () => {
it("detects forged policyHash and fails closed with POLICY_TAMPERED", () => {
const policy: TaskPolicy = {
schemaVersion: "0.1",
policyId: "tamper-test-001",
taskId: "t-1",
intent: { description: "Read only", mode: "read_only" },
origins: ["https://shop.example.test"],
permissions: [
{
operation: "read",
selector: { strategy: "testid", value: "status" },
effect: "read"
}
],
denials: ["payment"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 10, maxDurationSeconds: 60, maxNavigations: 1 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "sec-test"
}
};
const frozen = freezePolicy(policy);
const tampered: FrozenPolicy = {
...frozen,
policyHash: "f".repeat(64)
};
expect(verifyFrozenPolicy(tampered)).toBe(false);
const decision = evaluateAction(
{
operation: "read",
originUrl: "https://shop.example.test",
frameId: "main",
selectorStrategy: "testid",
selectorValue: "status"
},
tampered,
createEvaluationState()
);
expect(decision.verdict).toBe("DENY");
if (decision.verdict === "DENY") {
expect(decision.reason).toBe("POLICY_TAMPERED");
}
});
});
