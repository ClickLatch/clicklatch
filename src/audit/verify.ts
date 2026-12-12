import fs from "node:fs";
import path from "node:path";
import { GENESIS_PREVIOUS_HASH, verifyAuditEventHash } from "./hash-chain.js";
import type { AuditEvent, AuditVerificationResult } from "./types.js";
export function verifyAuditEvents(
events: readonly AuditEvent[],
expectedPolicyHash?: string
): AuditVerificationResult {
const errors: string[] = [];
let validHashes = 0;
let brokenLinks = 0;
let sequenceErrors = 0;
let policyHashMatches = true;
let expectedPrevHash = GENESIS_PREVIOUS_HASH;
let referencePolicyHash = expectedPolicyHash;
for (let i = 0; i < events.length; i++) {
const event = events[i];
if (!event) {
errors.push(`Event at index ${i} is missing`);
continue;
}
const expectedSeq = i + 1;
if (event.sequence !== expectedSeq) {
sequenceErrors += 1;
errors.push(
`Sequence error at index ${i}: expected ${expectedSeq}, got ${event.sequence}`
);
}
if (event.previousHash !== expectedPrevHash) {
brokenLinks += 1;
errors.push(
`Broken hash link at sequence ${event.sequence}: expected previousHash=${expectedPrevHash}, got ${event.previousHash}`
);
}
if (verifyAuditEventHash(event)) {
validHashes += 1;
} else {
errors.push(
`Hash mismatch at sequence ${event.sequence} (eventId=${event.eventId})`
);
}
if (!referencePolicyHash) {
referencePolicyHash = event.policyHash;
} else if (event.policyHash !== referencePolicyHash) {
policyHashMatches = false;
errors.push(
`Policy hash mismatch at sequence ${event.sequence}: expected ${referencePolicyHash}, got ${event.policyHash}`
);
}
expectedPrevHash = event.eventHash;
}
const valid =
events.length > 0 &&
validHashes === events.length &&
brokenLinks === 0 &&
sequenceErrors === 0 &&
policyHashMatches &&
errors.length === 0;
return {
valid,
totalEvents: events.length,
validHashes,
brokenLinks,
sequenceErrors,
policyHashMatches,
errors
};
}
export function verifyAuditFile(
filePath: string,
expectedPolicyHash?: string
): AuditVerificationResult {
const resolved = path.resolve(filePath);
const raw = fs.readFileSync(resolved, "utf8");
const lines = raw
.split(/\r?\n/)
.map((line) => line.trim())
.filter((line) => line.length > 0);
const events: AuditEvent[] = [];
const parseErrors: string[] = [];
for (let i = 0; i < lines.length; i++) {
try {
events.push(JSON.parse(lines[i]!) as AuditEvent);
} catch (err) {
parseErrors.push(
`Line ${i + 1}: invalid JSON (${err instanceof Error ? err.message : String(err)})`
);
}
}
if (parseErrors.length > 0) {
return {
valid: false,
totalEvents: lines.length,
validHashes: 0,
brokenLinks: 0,
sequenceErrors: 0,
policyHashMatches: false,
errors: parseErrors
};
}
return verifyAuditEvents(events, expectedPolicyHash);
}
