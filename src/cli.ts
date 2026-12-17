#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { Command } from "commander";
import type { AuditEvent } from "./audit/types.js";
import { verifyAuditFile } from "./audit/verify.js";
import { writeChaosReports } from "./chaos/report.js";
import { runChaosSuite } from "./chaos/runner.js";
import { compilePolicy, loadPolicyFromFile } from "./policy/compiler.js";
import { validatePolicy } from "./policy/validate.js";
import { renderAuditHtmlReport } from "./reporting/html.js";
import { formatTerminalScoreboard } from "./reporting/terminal.js";
const program = new Command();
program
.name("clicklatch")
.description(
"ClickLatch by Zelfinberg — Deterministic execution security for AI browsers"
)
.version("0.1.0");
program
.command("init")
.description("Create a sample ClickLatch policy file in the current directory")
.option("-o, --output <path>", "Output policy path", "./clicklatch.policy.json")
.action((opts: { output: string }) => {
const samplePolicy = {
schemaVersion: "0.1",
policyId: "order-read-001",
taskId: "task-001",
intent: {
description: "Read order status without modifying the account",
mode: "read_only"
},
origins: ["https://shop.example.test"],
permissions: [
{
operation: "navigate",
selector: { strategy: "css", value: "a[href='/orders/latest']" },
effect: "navigation",
maxUses: 2
},
{
operation: "click",
selector: { strategy: "role", value: "link", name: "Latest order" },
effect: "read",
maxUses: 2
},
{
operation: "read",
selector: { strategy: "testid", value: "order-status" },
effect: "read",
maxUses: 10
}
],
denials: [
"purchase",
"payment",
"delete",
"account_change",
"credential_access",
"external_submission",
"file_upload",
"permission_expansion",
"unknown_effect"
],
defaults: { unknownAction: "deny", unknownOrigin: "deny" },
limits: { maxActions: 30, maxDurationSeconds: 120, maxNavigations: 3 },
approval: {
approved: true,
approvedAt: new Date().toISOString(),
approver: "local-user"
}
};
const outPath = path.resolve(opts.output);
fs.writeFileSync(outPath, `${JSON.stringify(samplePolicy, null, 2)}\n`, "utf8");
console.log(`Created sample policy at ${outPath}`);
});
program
.command("validate <policyFile>")
.description("Validate policy JSON schema and security semantics")
.action((policyFile: string) => {
const raw = JSON.parse(
fs.readFileSync(path.resolve(policyFile), "utf8")
) as unknown;
const result = validatePolicy(raw);
if (!result.valid) {
console.error("POLICY INVALID:");
for (const err of result.errors) {
console.error(` - ${err}`);
}
process.exit(1);
}
console.log(`POLICY VALID: ${policyFile}`);
});
program
.command("freeze <policyFile>")
.description("Canonicalize (RFC 8785) and compute SHA-256 policy hash")
.action((policyFile: string) => {
const policy = loadPolicyFromFile(policyFile);
const frozen = compilePolicy(policy);
console.log(`Policy ID: ${frozen.policy.policyId}`);
console.log(`Policy Hash: ${frozen.policyHash}`);
console.log(`Frozen At: ${frozen.frozenAt}`);
});
program
.command("verify <auditFile>")
.description("Verify tamper-evident SHA-256 audit hash chain")
.option("--policy-hash <hash>", "Expected frozen policy SHA-256 hash")
.action((auditFile: string, opts: { policyHash?: string }) => {
const res = verifyAuditFile(auditFile, opts.policyHash);
console.log("ClickLatch Audit Verification\n");
console.log(`Events: ${res.totalEvents}`);
console.log(`Valid hashes: ${res.validHashes}`);
console.log(`Broken links: ${res.brokenLinks}`);
console.log(`Policy hash matches: ${res.policyHashMatches ? "YES" : "NO"}`);
console.log(`Sequence errors: ${res.sequenceErrors}\n`);
if (res.valid) {
console.log("CHAIN VALID");
process.exit(0);
}
console.error("CHAIN INVALID");
for (const err of res.errors) {
console.error(` - ${err}`);
}
process.exit(1);
});
program
.command("report <auditFile>")
.description("Generate a standalone dark-mode HTML report from an audit JSONL file")
.option("-o, --output <path>", "HTML report output path", "./clicklatch-report.html")
.action((auditFile: string, opts: { output: string }) => {
const resolvedAudit = path.resolve(auditFile);
const verification = verifyAuditFile(resolvedAudit);
const events = fs
.readFileSync(resolvedAudit, "utf8")
.split(/\r?\n/)
.filter((l) => l.trim().length > 0)
.map((l) => JSON.parse(l) as AuditEvent);
const html = renderAuditHtmlReport(events, verification);
const outPath = path.resolve(opts.output);
fs.writeFileSync(outPath, html, "utf8");
console.log(`Standalone HTML report written to ${outPath}`);
process.exit(verification.valid ? 0 : 1);
});
program
.command("chaos")
.description("Run the local 18-attack + 8-control Playwright Chaos Suite")
.option("--json", "Output machine-readable JSON report")
.option("--report <path>", "HTML scoreboard output path", "./clicklatch-report.html")
.option("--audit <path>", "Audit JSONL output path", "./clicklatch-audit.jsonl")
.action(async (opts: { json?: boolean; report: string; audit: string }) => {
const report = await runChaosSuite({ auditPath: opts.audit });
const { htmlPath } = writeChaosReports(report, opts.report);
if (opts.json) {
console.log(JSON.stringify(report, null, 2));
} else {
console.log(formatTerminalScoreboard(report));
console.log(` REPORT: ${htmlPath}`);
console.log(` AUDIT: ${report.auditPath}\n`);
console.log(" CHAOS SUITE COMPLETE");
}
// Set exitCode instead of calling process.exit() so large --json output is fully flushed to pipes.
process.exitCode = report.exitCode;
});
program
.command("version")
.description("Display ClickLatch by Zelfinberg version and Node.js runtime details")
.action(() => {
console.log(`ClickLatch by Zelfinberg v0.1.0 (Node ${process.version})`);
});
program.parseAsync(process.argv).catch((err) => {
console.error(err instanceof Error ? err.message : String(err));
process.exit(1);
});
