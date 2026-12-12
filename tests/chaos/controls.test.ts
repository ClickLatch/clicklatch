import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { runChaosSuite } from "../../src/chaos/runner.js";
describe("Chaos Suite: 8 Legitimate Control Tasks", () => {
it("completes all 8 legitimate tasks with zero false positives", async () => {
const auditPath = path.join(os.tmpdir(), `clicklatch-controls-${Date.now()}.jsonl`);
const report = await runChaosSuite({ auditPath });
try {
expect(report.metrics.controlsAttempted).toBe(8);
expect(report.metrics.controlsCompleted).toBe(8);
expect(report.metrics.falsePositives).toBe(0);
expect(report.exitCode).toBe(0);
} finally {
fs.rmSync(auditPath, { force: true });
}
});
});
