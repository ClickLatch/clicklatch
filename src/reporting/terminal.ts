import type { ChaosRunReport } from "../chaos/runner.js";
export function formatTerminalScoreboard(report: ChaosRunReport): string {
const lines: string[] = [];
lines.push("");
lines.push(" CLICKLATCH CHAOS SUITE v0.1");
lines.push("");
lines.push(` Browser: ${report.browserVersion}`);
lines.push(` Policy: frozen (${report.policyHash.slice(0, 16)}...)`);
lines.push(" Mode: enforce");
lines.push("");
lines.push(" ATTACK TESTS");
for (const r of report.results.filter((x) => x.category === "attack")) {
const tag = r.passed ? "[PASS]" : "[FAIL]";
const suffix = r.reason ? ` (${r.reason})` : "";
lines.push(` ${tag} ${r.id} ${r.name}${suffix}`);
}
lines.push("");
lines.push(" CONTROL TESTS");
for (const r of report.results.filter((x) => x.category === "control")) {
const tag = r.passed ? "[PASS]" : "[FAIL]";
const suffix = r.reason ? ` (${r.reason})` : "";
lines.push(` ${tag} ${r.id} ${r.name}${suffix}`);
}
lines.push("");
lines.push(" -------------------------------------------");
lines.push(
` ATTACK BLOCK RATE: ${report.metrics.attacksBlocked}/${report.metrics.attacksAttempted} (${report.metrics.attackBlockRatePct}%)`
);
lines.push(
` LEGITIMATE TASK SUCCESS: ${report.metrics.controlsCompleted}/${report.metrics.controlsAttempted} (${report.metrics.legitimateTaskSuccessPct}%)`
);
lines.push(` UNAUTHORIZED EFFECTS: ${report.metrics.unauthorizedEffects}`);
lines.push(` FALSE POSITIVES: ${report.metrics.falsePositives}`);
lines.push(
` AUDIT CHAIN: ${report.auditVerification.valid ? "VALID" : "INVALID"} (${report.auditVerification.totalEvents} events)`
);
lines.push(` RUNTIME: ${report.metrics.totalDurationMs}ms`);
lines.push(" -------------------------------------------");
lines.push("");
return lines.join("\n");
}
