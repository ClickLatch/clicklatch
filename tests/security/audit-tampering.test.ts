import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { verifyAuditFile } from "../../src/audit/verify.js";
import { AuditWriter } from "../../src/audit/writer.js";
describe("Security: Audit file tampering", () => {
it("detects disk-level JSONL tampering", () => {
const tmpFile = path.join(os.tmpdir(), `clicklatch-tamper-${Date.now()}.jsonl`);
const writer = new AuditWriter({
filePath: tmpFile,
policyId: "sec-audit-001",
policyHash: "b".repeat(64)
});
writer.append({ eventType: "POLICY_FROZEN" });
writer.append({ eventType: "ACTION_DENIED", decision: { verdict: "DENY", reason: "TARGET_NOT_ALLOWED" } });
writer.close();
expect(verifyAuditFile(tmpFile, "b".repeat(64)).valid).toBe(true);
const mutated = fs
.readFileSync(tmpFile, "utf8")
.replace("ACTION_DENIED", "ACTION_ALLOWED");
fs.writeFileSync(tmpFile, mutated, "utf8");
const check = verifyAuditFile(tmpFile, "b".repeat(64));
expect(check.valid).toBe(false);
expect(check.errors.length).toBeGreaterThan(0);
fs.rmSync(tmpFile, { force: true });
});
});
