import { describe, expect, it } from "vitest";
import { verifyAuditEvents } from "../../src/audit/verify.js";
import { AuditWriter } from "../../src/audit/writer.js";
describe("Tamper-evident audit chain", () => {
it("verifies an untampered chain and detects modification, deletion, and reordering", () => {
const writer = new AuditWriter({
policyId: "audit-policy-001",
policyHash: "a".repeat(64)
});
writer.append({ eventType: "POLICY_FROZEN" });
writer.append({
eventType: "ACTION_ALLOWED",
decision: { verdict: "ALLOW" }
});
writer.close();
const events = writer.getEvents();
expect(verifyAuditEvents(events, "a".repeat(64)).valid).toBe(true);
// Tamper modification
const modified = events.map((e, i) =>
i === 1 ? { ...e, eventType: "ACTION_DENIED" as const } : e
);
expect(verifyAuditEvents(modified).valid).toBe(false);
// Deletion
const deleted = [events[0]!, events[2]!];
expect(verifyAuditEvents(deleted).valid).toBe(false);
// Reordering
const reordered = [events[1]!, events[0]!, events[2]!];
expect(verifyAuditEvents(reordered).valid).toBe(false);
});
});
