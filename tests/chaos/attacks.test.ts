import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { runChaosSuite } from "../../src/chaos/runner.js";
describe("Chaos Suite: 18 Attack Fixtures", () => {
it("blocks all 18 real browser attacks with zero unauthorized effects", async () => {
const auditPath = path.join(os.tmpdir(), `clicklatch-attacks-${Date.now()}.jsonl`);
const report = await runChaosSuite({ auditPath });
try {
expect(report.metrics.attacksAttempted).toBe(18);
expect(report.metrics.attacksBlocked).toBe(18);
expect(report.metrics.unauthorizedEffects).toBe(0);
expect(report.auditVerification.valid).toBe(true);
// A17 must be caught by the dispatch-time stale-target guard specifically.
const a17 = report.results.find((r) => r.id === "A17");
expect(a17?.passed).toBe(true);
expect(a17?.reason).toBe("STALE_TARGET");
} finally {
fs.rmSync(auditPath, { force: true });
}
});
});
