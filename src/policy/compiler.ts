import fs from "node:fs";
import path from "node:path";
import { freezePolicy } from "./freeze.js";
import { validatePolicy, type ValidatePolicyOptions } from "./validate.js";
import type { FrozenPolicy, TaskPolicy } from "./types.js";
export function loadPolicyFromFile(filePath: string): TaskPolicy {
const resolved = path.resolve(filePath);
const raw = fs.readFileSync(resolved, "utf-8");
const parsed: unknown = JSON.parse(raw);
const validation = validatePolicy(parsed);
if (!validation.valid) {
throw new Error(
`Invalid policy file "${resolved}":\n- ${validation.errors.join("\n- ")}`
);
}
return parsed as TaskPolicy;
}
export function compilePolicy(
policyOrPath: string | TaskPolicy,
options: ValidatePolicyOptions = {}
): FrozenPolicy {
const policyObj =
typeof policyOrPath === "string"
? loadPolicyFromFile(policyOrPath)
: policyOrPath;
return freezePolicy(policyObj, options);
}
