// Turns "clicklatch chaos --json" output into a Markdown table; exits 1 unless every check passed.
import { readFileSync, writeFileSync } from "node:fs";

const [, , jsonPath, outPath] = process.argv;
let j;
try {
  j = JSON.parse(readFileSync(jsonPath, "utf8"));
} catch (err) {
  writeFileSync(outPath, "Could not parse the Chaos Suite JSON output.\n");
  process.exit(1);
}
const m = j.metrics ?? {};
const a = j.auditVerification ?? {};
const ok =
  j.exitCode === 0 &&
  m.attacksAttempted > 0 &&
  m.attacksBlocked === m.attacksAttempted &&
  m.controlsCompleted === m.controlsAttempted &&
  m.unauthorizedEffects === 0 &&
  m.falsePositives === 0 &&
  a.valid === true;
const lines = [
  "| Check | Result |",
  "|---|---|",
  `| Attacks blocked | ${m.attacksBlocked}/${m.attacksAttempted} |`,
  `| Legitimate tasks completed | ${m.controlsCompleted}/${m.controlsAttempted} |`,
  `| Unauthorized effects | ${m.unauthorizedEffects} |`,
  `| False positives | ${m.falsePositives} |`,
  `| Audit hash chain | ${a.valid ? "VALID" : "INVALID"} (${a.validHashes}/${a.totalEvents} events) |`,
  `| Browser | ${j.browserVersion ?? "unknown"} |`,
  `| Policy hash | \`${j.policyHash ?? ""}\` |`,
];
const failed = (j.results ?? []).filter((r) => !r.passed);
if (failed.length) {
  lines.push("", "**Failed scenarios**", "", "| ID | Scenario | Reason |", "|---|---|---|");
  for (const r of failed) lines.push(`| ${r.id} | ${r.name} | ${r.reason ?? ""} |`);
}
writeFileSync(outPath, lines.join("\n") + "\n");
process.exit(ok ? 0 : 1);
