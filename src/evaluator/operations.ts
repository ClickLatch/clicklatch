import type {
PolicyOperation,
PolicyPermission,
PolicySelector,
SelectorStrategy
} from "../policy/types.js";
const VALID_OPERATIONS: ReadonlySet<string> = new Set<PolicyOperation>([
"navigate",
"click",
"fill",
"select",
"submit",
"keypress",
"read"
]);
export function normalizeOperation(raw: string): PolicyOperation | null {
const lowered = raw.trim().toLowerCase();
if (VALID_OPERATIONS.has(lowered)) {
return lowered as PolicyOperation;
}
return null;
}
export interface TargetMatchContext {
readonly strategy: SelectorStrategy;
readonly value: string;
readonly name?: string;
readonly role?: string;
readonly label?: string;
readonly testId?: string;
readonly text?: string;
readonly cssSelector?: string;
readonly href?: string;
}
export function matchesSelector(
policySelector: PolicySelector,
target: TargetMatchContext
): boolean {
switch (policySelector.strategy) {
case "role": {
const targetRole = (
target.strategy === "role" ? target.value : target.role ?? ""
).toLowerCase();
if (targetRole !== policySelector.value.toLowerCase()) {
return false;
}
if (policySelector.name !== undefined) {
const targetName = (target.name ?? target.text ?? "").trim();
return targetName === policySelector.name.trim();
}
return true;
}
case "label": {
const targetLabel = (
target.strategy === "label" ? target.value : target.label ?? ""
).trim();
return targetLabel === policySelector.value.trim();
}
case "testid": {
const targetTestId = (
target.strategy === "testid" ? target.value : target.testId ?? ""
).trim();
return targetTestId === policySelector.value.trim();
}
case "text": {
const targetText = (
target.strategy === "text" ? target.value : target.text ?? ""
).trim();
return targetText === policySelector.value.trim();
}
case "css": {
if (target.strategy === "css" && target.value === policySelector.value) {
return true;
}
if (target.cssSelector && target.cssSelector === policySelector.value) {
return true;
}
// Support anchor href matching like a[href='/orders/latest']
if (target.href && policySelector.value.includes(target.href)) {
return true;
}
return false;
}
default:
return false;
}
}
export function findMatchingPermissionIndex(
permissions: readonly PolicyPermission[],
operation: PolicyOperation,
target: TargetMatchContext
): number {
for (let i = 0; i < permissions.length; i++) {
const perm = permissions[i];
if (!perm) continue;
if (perm.operation !== operation) continue;
if (matchesSelector(perm.selector, target)) {
return i;
}
}
return -1;
}
