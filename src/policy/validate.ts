import { validatePolicyJsonSchema, taskPolicyZodSchema } from "./schema.js";
import type { PolicyValidationResult, TaskPolicy } from "./types.js";
const ALLOWED_SCHEMES = new Set(["http:", "https:"]);
export function normalizeOriginString(rawOrigin: string): string {
let parsed: URL;
try {
parsed = new URL(rawOrigin);
} catch {
throw new Error(`Malformed origin URL: "${rawOrigin}"`);
}
if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
throw new Error(
`Unsupported origin scheme "${parsed.protocol}" in "${rawOrigin}"`
);
}
if (parsed.username !== "" || parsed.password !== "") {
throw new Error(`Credentials are forbidden in origin URL: "${rawOrigin}"`);
}
if (
parsed.pathname !== "/" ||
parsed.search !== "" ||
parsed.hash !== ""
) {
throw new Error(
`Origin must not contain path, query, or fragment: "${rawOrigin}"`
);
}
return parsed.origin.toLowerCase();
}
export function isPolicyExpired(
policy: TaskPolicy,
nowMs: number = Date.now()
): boolean {
const approvedMs = Date.parse(policy.approval.approvedAt);
if (Number.isNaN(approvedMs)) {
return true;
}
const expiresAtMs = approvedMs + policy.limits.maxDurationSeconds * 1000;
return nowMs > expiresAtMs;
}
export interface ValidatePolicyOptions {
readonly checkExpiration?: boolean;
readonly nowMs?: number;
}
export function validatePolicy(
input: unknown,
options: ValidatePolicyOptions = {}
): PolicyValidationResult {
const errors: string[] = [];
const schemaCheck = validatePolicyJsonSchema(input);
if (!schemaCheck.valid) {
errors.push(...schemaCheck.errors);
return { valid: false, errors };
}
const zodCheck = taskPolicyZodSchema.safeParse(input);
if (!zodCheck.success) {
for (const issue of zodCheck.error.issues) {
errors.push(`${issue.path.join(".") || "/"}: ${issue.message}`);
}
return { valid: false, errors };
}
const policy = zodCheck.data as TaskPolicy;
// Semantic check 1: Origin normalization and uniqueness
const normalizedOrigins = new Set<string>();
for (const rawOrigin of policy.origins) {
try {
const normalized = normalizeOriginString(rawOrigin);
if (normalizedOrigins.has(normalized)) {
errors.push(`Duplicate normalized origin: "${normalized}"`);
}
normalizedOrigins.add(normalized);
} catch (err) {
errors.push(err instanceof Error ? err.message : String(err));
}
}
// Semantic check 2: read_only mode must not permit submit or external_side_effect
if (policy.intent.mode === "read_only") {
for (const [index, perm] of policy.permissions.entries()) {
if (
perm.operation === "submit" ||
perm.effect === "submit" ||
perm.effect === "external_side_effect"
) {
errors.push(
`permissions[${index}]: read_only policy cannot authorize operation="${perm.operation}" with effect="${perm.effect}"`
);
}
}
}
// Semantic check 3: approval timestamp validity & optional expiration check
const approvedMs = Date.parse(policy.approval.approvedAt);
if (Number.isNaN(approvedMs)) {
errors.push("approval.approvedAt is not a valid ISO-8601 timestamp");
} else if (options.checkExpiration && isPolicyExpired(policy, options.nowMs)) {
errors.push(
`Policy "${policy.policyId}" has expired (approvedAt=${policy.approval.approvedAt}, maxDurationSeconds=${policy.limits.maxDurationSeconds})`
);
}
// Semantic check 4: unique denials
const denialSet = new Set(policy.denials);
if (denialSet.size !== policy.denials.length) {
errors.push("denials array must not contain duplicate entries");
}
return {
valid: errors.length === 0,
errors
};
}
