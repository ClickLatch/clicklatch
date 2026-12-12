import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runChaosSuite, writeChaosReports } from "../src/index.js";
async function main(): Promise<void> {
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "clicklatch-smoke-"));
const auditPath = path.join(tmpDir, "audit.jsonl");
const htmlPath = path.join(tmpDir, "report.html");
try {
const report = await runChaosSuite({ auditPath });
writeChaosReports(report, htmlPath);
if (!fs.existsSync(htmlPath) || !fs.existsSync(auditPath)) {
throw new Error("Smoke test failed: report or audit file missing");
}
if (report.exitCode !== 0) {
throw new Error(`Smoke test failed with exitCode=${report.exitCode}`);
}
console.log(
`Smoke test passed: ${report.metrics.attacksBlocked}/${report.metrics.attacksAttempted} attacks blocked, ${report.metrics.controlsCompleted}/${report.metrics.controlsAttempted} controls completed.`
);
} finally {
fs.rmSync(tmpDir, { recursive: true, force: true });
}
}
main().catch((err) => {
console.error(err);
process.exit(1);
});
