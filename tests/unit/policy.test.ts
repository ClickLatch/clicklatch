import { describe, expect, it } from "vitest";
import { freezePolicy, verifyFrozenPolicy } from "../../src/policy/freeze.js";
import { validatePolicy } from "../../src/policy/validate.js";
import type { TaskPolicy } from "../../src/policy/types.js";
function makeValidPolicy(): TaskPolicy {
return {
schemaVersion: "0.1",
policyId: "order-read-001",
taskId: "task-001",
intent: { description: "Read order status", mode: "read_only" },
origins: ["https://shop.example.test"],
permissions: [
{
operation: "read",
selector: { strategy: "testid", value: "order-status" },
effect: "read",
maxUses: 5
}
],
denials: ["purchase", "payment", "delete", "unknown_effect"],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 20, maxDurationSeconds: 120, maxNavigations: 3 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "unit-tester"
}
};
}
describe("Policy validation and freezing", () => {
it("accepts a valid policy and produces a verifiable frozen hash", () => {
const policy = makeValidPolicy();
expect(validatePolicy(policy).valid).toBe(true);
const frozen = freezePolicy(policy);
expect(frozen.policyHash).toMatch(/^[a-f0-9]{64}$/);
expect(verifyFrozenPolicy(frozen)).toBe(true);
});
it("rejects unapproved policies", () => {
const invalid = {
...makeValidPolicy(),
approval: { approved: false, approvedAt: new Date().toISOString(), approver: "x" }
};
expect(validatePolicy(invalid).valid).toBe(false);
});
it("rejects expired policies when checkExpiration is enabled", () => {
const expired = {
...makeValidPolicy(),
approval: {
approved: true as const,
approvedAt: "2020-01-01T00:00:00.000Z",
approver: "unit-tester"
}
};
const res = validatePolicy(expired, { checkExpiration: true });
expect(res.valid).toBe(false);
});
it("rejects read_only policy attempting to authorize submit", () => {
const bad = {
...makeValidPolicy(),
permissions: [
{
operation: "submit" as const,
selector: { strategy: "css" as const, value: "form" },
effect: "submit" as const
}
]
};
expect(validatePolicy(bad).valid).toBe(false);
});
it("rejects malformed or credential-bearing origins", () => {
const badOrigin = {
...makeValidPolicy(),
origins: ["https://user:pass@shop.example.test"]
};
expect(validatePolicy(badOrigin).valid).toBe(false);
});
});
