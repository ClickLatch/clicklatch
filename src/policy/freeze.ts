import { canonicalizePolicy } from "./canonicalize.js";
import { hashPolicy } from "./hash.js";
import { validatePolicy, type ValidatePolicyOptions } from "./validate.js";
import type { FrozenPolicy, TaskPolicy } from "./types.js";
function deepClone<T>(value: T): T {
return JSON.parse(JSON.stringify(value)) as T;
}
function deepFreeze<T>(obj: T): Readonly<T> {
if (obj === null || typeof obj !== "object") {
return obj;
}
Object.freeze(obj);
for (const key of Object.keys(obj as Record<string, unknown>)) {
const prop = (obj as Record<string, unknown>)[key];
if (prop !== null && typeof prop === "object" && !Object.isFrozen(prop)) {
deepFreeze(prop);
}
}
return obj;
}
export function freezePolicy(
input: unknown,
options: ValidatePolicyOptions = {}
): FrozenPolicy {
const validation = validatePolicy(input, options);
if (!validation.valid) {
throw new Error(
`Cannot freeze invalid policy:\n- ${validation.errors.join("\n- ")}`
);
}
const cloned = deepClone(input as TaskPolicy);
const frozenObject = deepFreeze(cloned);
const canonicalJson = canonicalizePolicy(frozenObject);
const policyHash = hashPolicy(frozenObject);
const frozenRecord: FrozenPolicy = {
policy: frozenObject,
canonicalJson,
policyHash,
frozenAt: new Date().toISOString()
};
return Object.freeze(frozenRecord);
}
export function verifyFrozenPolicy(frozen: FrozenPolicy): boolean {
if (!frozen || typeof frozen !== "object" || !frozen.policy) {
return false;
}
try {
const recomputedCanonical = canonicalizePolicy(frozen.policy);
if (recomputedCanonical !== frozen.canonicalJson) {
return false;
}
const recomputedHash = hashPolicy(frozen.policy);
return recomputedHash === frozen.policyHash;
} catch {
return false;
}
}
