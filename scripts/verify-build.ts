import fs from "node:fs";
import path from "node:path";
const requiredArtifacts = [
"dist/index.js",
"dist/index.d.ts",
"dist/cli.js",
"dist/reporting/templates/report.html",
"schemas/policy.schema.json"
];
let missing = 0;
for (const rel of requiredArtifacts) {
const abs = path.resolve(rel);
if (!fs.existsSync(abs)) {
console.error(`[MISSING] ${rel}`);
missing += 1;
} else {
console.log(`[OK] ${rel}`);
}
}
if (missing > 0) {
process.exit(1);
}
console.log("ClickLatch by Zelfinberg build verification passed.");
