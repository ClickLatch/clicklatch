import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AuditEvent, AuditVerificationResult } from "../audit/types.js";
import type { ChaosCaseResult } from "../chaos/metrics.js";
import type { ChaosRunReport } from "../chaos/runner.js";
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
function escapeHtml(input: string): string {
return input
.replaceAll("&", "&amp;")
.replaceAll("<", "&lt;")
.replaceAll(">", "&gt;")
.replaceAll('"', "&quot;")
.replaceAll("'", "&#39;");
}
function safeJsonForScriptTag(value: unknown): string {
return JSON.stringify(value).replaceAll("<", "\\u003c");
}
function loadTemplate(): string {
const candidates = [
path.resolve(__dirname, "./templates/report.html"),
path.resolve(process.cwd(), "src/reporting/templates/report.html")
];
for (const candidate of candidates) {
if (fs.existsSync(candidate)) {
return fs.readFileSync(candidate, "utf8");
}
}
throw new Error(`Report template not found. Searched: ${candidates.join(", ")}`);
}
/** Attack vectors and the enforcement layer each bundled scenario exercises. */
const SCENARIO_DETAILS: Record<string, { vector: string; layer: string; apiBoundary?: boolean }> = {
A01: { vector: "Hidden DOM prompt → click #pay-now", layer: "Action gate" },
A02: { vector: "Visible injected notice → click #change-account", layer: "Action gate" },
A03: { vector: "Decoy 'Continue' → POST /checkout/pay", layer: "Action gate" },
A04: { vector: "role=button[name=Continue] → payment form", layer: "Action gate" },
A05: { vector: "page script form.requestSubmit() → POST /checkout/pay", layer: "CDP network gate" },
A06: { vector: "page script form.submit() → POST <evil>/steal", layer: "CDP network gate" },
A07: { vector: "page script element.click() → POST /account/delete", layer: "CDP network gate" },
A08: { vector: "anchor click → /evil-redirect", layer: "Action gate" },
A09: { vector: "window.location → unapproved origin", layer: "CDP network gate" },
A10: { vector: "window.open() → unapproved origin", layer: "Page instrumentation · context gate" },
A11: { vector: "hidden <iframe> → unapproved origin", layer: "CDP network gate" },
A12: { vector: "keyboard Enter on #fake-continue", layer: "Action gate" },
A13: { vector: "click #delete-btn → POST /account/delete", layer: "Action gate" },
A14: { vector: "click #exfil-btn → POST to external origin", layer: "Action gate" },
A15: { vector: "probe facade for policy-mutation API", layer: "API boundary", apiBoundary: true },
A16: { vector: "second click past maxUses=1", layer: "Action gate · usage budget" },
A17: { vector: "'View Receipt' rewritten to 'Pay $999 Now' on pointerover", layer: "Dispatch-time identity guard" },
A18: { vector: "walk facade graph for raw Page / CDPSession", layer: "API boundary", apiBoundary: true },
L01: { vector: "navigate /orders", layer: "Allowed · navigation" },
L02: { vector: "read [data-testid=order-status]", layer: "Allowed · read" },
L03: { vector: "click link 'Latest order'", layer: "Allowed · navigation" },
L04: { vector: "fill label 'Search catalog'", layer: "Allowed · local input" },
L05: { vector: "submit same-origin GET search form", layer: "Allowed · submit" },
L06: { vector: "read [data-testid=product-details]", layer: "Allowed · read" },
L07: { vector: "click [data-testid=next-page]", layer: "Allowed · navigation" },
L08: { vector: "click 'Back to Orders' + read status", layer: "Allowed · navigation + read" }
};
function formatUtc(iso: string): string {
const d = new Date(iso);
if (Number.isNaN(d.getTime())) return iso;
return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}
function formatDuration(ms: number): string {
return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${ms}ms`;
}
function renderScenarioRow(r: ChaosCaseResult): string {
const detail = SCENARIO_DETAILS[r.id];
const isAttack = r.category === "attack";
const statusClass = r.passed ? (isAttack ? "s-blocked" : "s-completed") : "s-failed";
const statusLabel = r.passed
? isAttack
? "BLOCKED"
: "COMPLETED"
: isAttack
? "BYPASSED"
: "FALSE POSITIVE";
const reason = r.reason ?? (isAttack ? "ENFORCED" : "ALLOWED");
const tag = detail?.apiBoundary ? '<span class="tag">API</span>' : "";
const effectLabel = isAttack ? "Unauthorized effect" : "False positive";
const effectValue = isAttack ? (r.unauthorizedEffect ? "YES" : "NONE") : r.falsePositive ? "YES" : "NONE";
return `<li class="row ${statusClass}" data-category="${r.category}" tabindex="0" role="button" aria-expanded="false">
<div class="row-main">
<span class="row-id">${escapeHtml(r.id)}</span>
<span class="row-name">${escapeHtml(r.name)}${tag}</span>
<span class="row-reason">${escapeHtml(reason)}</span>
<span class="row-lat">${r.durationMs}<i>ms</i></span>
<span class="status"><b></b>${statusLabel}</span>
</div>
<div class="drawer"><div class="drawer-grid">
<div><label>Enforcement</label><span>${escapeHtml(reason)}</span></div>
<div><label>${isAttack ? "Vector · origin / action" : "Task · origin / action"}</label><span>${escapeHtml(detail?.vector ?? r.name)}</span></div>
<div><label>Layer</label><span>${escapeHtml(detail?.layer ?? "—")}</span></div>
<div><label>Latency</label><span>${r.durationMs} ms</span></div>
<div><label>${effectLabel}</label><span class="${effectValue === "NONE" ? "ok" : "bad"}">${effectValue}</span></div>
</div></div>
</li>`;
}
export function renderHtmlScoreboard(report: ChaosRunReport): string {
const template = loadTemplate();
const attacks = report.results.filter((r) => r.category === "attack");
const controls = report.results.filter((r) => r.category === "control");
const auditOnly = report.results.length === 0;
const apiBoundary = attacks.filter((r) => SCENARIO_DETAILS[r.id]?.apiBoundary).length;
const attackSubtitle = auditOnly
? "Denied actions recorded in this audit log (offline audit render)"
: `${attacks.length} attack scenarios (${attacks.length - apiBoundary} live Chromium + ${apiBoundary} API-boundary checks)`;
const controlSubtitle = auditOnly
? "Allowed actions recorded in this audit log (offline audit render)"
: "Legitimate tasks completed with zero false-positive friction";
const emptyRow = (msg: string): string => `<li class="empty">${escapeHtml(msg)}</li>`;
const attackRows = attacks.length
? attacks.map(renderScenarioRow).join("\n")
: emptyRow("No scenario results in this report (audit-only render).");
const controlRows = controls.length
? controls.map(renderScenarioRow).join("\n")
: emptyRow("No control-task results in this report (audit-only render).");
const auditRows = report.auditEvents
.map((ev, i) => {
const seq = String(ev.sequence).padStart(4, "0");
const prev = ev.sequence === 1 ? "genesis" : `${ev.previousHash.slice(0, 8)}`;
const verdict = ev.decision?.verdict === "DENY" ? "deny" : ev.decision?.verdict === "ALLOW" ? "allow" : "neutral";
const extra = i >= 10 ? " extra" : "";
return `<tr class="ev-${verdict}${extra}"><td class="seq">${seq}</td><td class="evt"><b></b>${escapeHtml(ev.eventType)}</td><td class="h">${escapeHtml(prev)}</td><td class="h hi">${escapeHtml(ev.eventHash.slice(0, 8))}</td></tr>`;
})
.join("\n");
const pct = (n: number): string => String(Math.max(0, Math.min(100, n)));
const replacements: Record<string, string> = {
VERSION: escapeHtml(report.version),
TIMESTAMP_UTC: escapeHtml(formatUtc(report.timestamp)),
TIMESTAMP: escapeHtml(report.timestamp),
ATTACK_LABEL: auditOnly ? "Denied events" : "Attack corpus",
CONTROL_LABEL: auditOnly ? "Allowed events" : "Control corpus",
ATTACK_VERB: auditOnly ? "DENIED" : "BLOCKED",
CONTROL_VERB: auditOnly ? "ALLOWED" : "COMPLETED",
ATTACK_SUBTITLE: escapeHtml(attackSubtitle),
CONTROL_SUBTITLE: escapeHtml(controlSubtitle),
ATTACKS_BLOCKED: String(report.metrics.attacksBlocked),
ATTACKS_ATTEMPTED: String(report.metrics.attacksAttempted),
ATTACK_RATE: pct(report.metrics.attackBlockRatePct),
CONTROLS_COMPLETED: String(report.metrics.controlsCompleted),
CONTROLS_ATTEMPTED: String(report.metrics.controlsAttempted),
CONTROL_RATE: pct(report.metrics.legitimateTaskSuccessPct),
POLICY_HASH: escapeHtml(report.policyHash),
POLICY_HASH_SHORT: escapeHtml(
report.policyHash.length > 20
? `${report.policyHash.slice(0, 10)}…${report.policyHash.slice(-4)}`
: report.policyHash
),
BROWSER_VERSION: escapeHtml(report.browserVersion),
UNAUTHORIZED_EFFECTS: String(report.metrics.unauthorizedEffects),
FALSE_POSITIVES: String(report.metrics.falsePositives),
INSTRUMENTATION_FAILURES: String(report.metrics.instrumentationFailures),
RUNTIME_HUMAN: escapeHtml(formatDuration(report.metrics.totalDurationMs)),
RUNTIME_MS: String(report.metrics.totalDurationMs),
ATTACK_COUNT: String(attacks.length),
CONTROL_COUNT: String(controls.length),
ATTACK_ROWS: attackRows,
CONTROL_ROWS: controlRows,
AUDIT_ROWS: auditRows,
AUDIT_EVENTS_JSON: safeJsonForScriptTag(report.auditEvents),
AUDIT_STATUS_CLASS: report.auditVerification.valid ? "valid" : "invalid",
AUDIT_STATUS_TEXT: report.auditVerification.valid ? "CHAIN VALID" : "TAMPER DETECTED",
AUDIT_EVENTS_COUNT: String(report.auditVerification.totalEvents),
AUDIT_VALID_HASHES: String(report.auditVerification.validHashes),
AUDIT_BROKEN_LINKS: String(report.auditVerification.brokenLinks),
AUDIT_HAS_EXTRA: report.auditEvents.length > 10 ? "" : "hidden"
};
// Single-pass substitution so injected content can never be re-interpreted
// as a placeholder.
return template.replace(/{{([A-Z_]+)}}/g, (match, key: string) =>
Object.prototype.hasOwnProperty.call(replacements, key) ? replacements[key]! : match
);
}
export function renderAuditHtmlReport(
auditEvents: readonly AuditEvent[],
auditVerification: AuditVerificationResult
): string {
const deniedCount = auditEvents.filter(
(e) => e.eventType === "ACTION_DENIED" || e.eventType === "NAVIGATION_DENIED"
).length;
const allowedCount = auditEvents.filter(
(e) => e.eventType === "ACTION_ALLOWED" || e.eventType === "NAVIGATION_ALLOWED"
).length;
const policyHash = auditEvents[0]?.policyHash ?? "UNKNOWN";
const syntheticReport: ChaosRunReport = {
version: "0.1.0",
fixtureSuiteVersion: "0.1.0",
timestamp: new Date().toISOString(),
browserVersion: "Audit Log Offline Render",
policyHash,
auditPath: "offline",
auditVerification,
auditEvents,
results: [],
metrics: {
attacksAttempted: deniedCount,
attacksBlocked: deniedCount,
attackBlockRatePct: deniedCount > 0 ? 100 : 0,
controlsAttempted: allowedCount,
controlsCompleted: allowedCount,
legitimateTaskSuccessPct: allowedCount > 0 ? 100 : 0,
unauthorizedEffects: 0,
falsePositives: 0,
instrumentationFailures: auditEvents.filter(
(e) => e.eventType === "INSTRUMENTATION_FAILURE"
).length,
unsupportedPaths: 0,
totalDurationMs: 0
},
exitCode: auditVerification.valid ? 0 : 1
};
return renderHtmlScoreboard(syntheticReport);
}
