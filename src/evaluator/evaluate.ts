import crypto from "node:crypto";
import { verifyFrozenPolicy } from "../policy/freeze.js";
import { isPolicyExpired } from "../policy/validate.js";
import type {
FrozenPolicy,
PolicyEffect,
SelectorStrategy
} from "../policy/types.js";
import { isOriginAllowed } from "./origins.js";
import {
findMatchingPermissionIndex,
normalizeOperation,
type TargetMatchContext
} from "./operations.js";
import { classifyActionEffect } from "./effects.js";
import type { Decision } from "./reasons.js";
export interface EvaluationState {
totalActions: number;
totalNavigations: number;
permissionUses: Map<number, number>;
startedAtMs: number;
}
export function createEvaluationState(
nowMs: number = Date.now()
): EvaluationState {
return {
totalActions: 0,
totalNavigations: 0,
permissionUses: new Map<number, number>(),
startedAtMs: nowMs
};
}
export interface NormalizedAction {
readonly actionId?: string;
readonly operation: string;
readonly originUrl: string;
readonly destinationUrl?: string;
readonly frameId: string;
readonly selectorStrategy: SelectorStrategy;
readonly selectorValue: string;
readonly selectorName?: string;
readonly tagName?: string;
readonly inputType?: string;
readonly role?: string;
readonly label?: string;
readonly testId?: string;
readonly text?: string;
readonly cssSelector?: string;
readonly formAction?: string;
readonly formMethod?: string;
readonly href?: string;
/** Canonical in-page identity of the target observed at evaluation time. */
readonly targetIdentity?: string;
readonly value?: string;
readonly key?: string;
readonly declaredEffect?: PolicyEffect | "unknown";
}
export function computeTargetFingerprint(
policyId: string,
origin: string,
action: NormalizedAction
): string {
const payload = JSON.stringify({
policyId,
origin,
frameId: action.frameId,
tagName: action.tagName ?? "",
role: action.role ?? "",
name: action.selectorName ?? action.text ?? "",
strategy: action.selectorStrategy,
value: action.selectorValue,
formAction: action.formAction ?? "",
formMethod: action.formMethod ?? "",
inputType: action.inputType ?? "",
href: action.href ?? "",
identity: action.targetIdentity ?? ""
});
return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}
export interface EvaluateOptions {
readonly nowMs?: number;
readonly checkExpiration?: boolean;
readonly commitUsage?: boolean;
}
export function evaluateAction(
action: NormalizedAction,
frozenPolicy: FrozenPolicy,
state: EvaluationState,
options: EvaluateOptions = {}
): Decision {
const actionId = action.actionId ?? crypto.randomUUID();
const nowMs = options.nowMs ?? Date.now();
const commitUsage = options.commitUsage ?? true;
// 1. Verify policy hash matches frozen policy
if (!verifyFrozenPolicy(frozenPolicy)) {
return {
verdict: "DENY",
reason: "POLICY_TAMPERED",
actionId,
policyHash: frozenPolicy?.policyHash ?? "INVALID",
detail: "Frozen policy hash verification failed"
};
}
const { policy, policyHash } = frozenPolicy;
// 2. Verify policy is approved and not expired
if (
policy.approval.approved !== true ||
(options.checkExpiration && isPolicyExpired(policy, nowMs)) ||
nowMs - state.startedAtMs > policy.limits.maxDurationSeconds * 1000
) {
return {
verdict: "DENY",
reason: "POLICY_NOT_ACTIVE",
actionId,
policyHash,
detail: "Policy is unapproved or expired"
};
}
// 3 & 4. Normalize origin & check against exact permitted origins
const originCheck = isOriginAllowed(action.originUrl, policy.origins);
if (!originCheck.allowed || !originCheck.normalizedOrigin) {
return {
verdict: "DENY",
reason: "ORIGIN_NOT_ALLOWED",
actionId,
policyHash,
detail: `Origin "${action.originUrl}" is not permitted`
};
}
// If navigating to a destinationUrl, destination origin must also be permitted
if (action.destinationUrl) {
const destCheck = isOriginAllowed(action.destinationUrl, policy.origins);
if (!destCheck.allowed) {
return {
verdict: "DENY",
reason: "ORIGIN_NOT_ALLOWED",
actionId,
policyHash,
detail: `Destination origin "${action.destinationUrl}" is not permitted`
};
}
}
// 5. Normalize operation and target
const operation = normalizeOperation(action.operation);
if (!operation) {
return {
verdict: "DENY",
reason: "UNKNOWN_ACTION",
actionId,
policyHash,
detail: `Unrecognized operation "${action.operation}"`
};
}
// 6. Classify effect
const classified = classifyActionEffect({
operation,
tagName: action.tagName,
inputType: action.inputType,
formAction: action.formAction,
formMethod: action.formMethod,
elementText: action.text,
elementName: action.selectorName,
currentOrigin: originCheck.normalizedOrigin,
destinationUrl: action.destinationUrl,
key: action.key,
declaredEffect: action.declaredEffect
});
if (classified.effect === "unknown") {
return {
verdict: "DENY",
reason: "UNKNOWN_EFFECT",
actionId,
policyHash,
detail: "Action effect could not be deterministically classified"
};
}
// 7. Check explicit denials
for (const triggered of classified.triggeredDenials) {
if (policy.denials.includes(triggered)) {
return {
verdict: "DENY",
reason: "EXPLICITLY_PROHIBITED",
actionId,
policyHash,
detail: `Action triggered explicit denial category "${triggered}"`
};
}
}
// 8. Check operation against permitted operations
const hasPermittedOperation = policy.permissions.some(
(p) => p.operation === operation
);
if (!hasPermittedOperation) {
return {
verdict: "DENY",
reason: "OPERATION_NOT_ALLOWED",
actionId,
policyHash,
detail: `Operation "${operation}" is not authorized by policy`
};
}
// 9. Check selector strategy and exact selector
const targetContext: TargetMatchContext = {
strategy: action.selectorStrategy,
value: action.selectorValue,
name: action.selectorName,
role: action.role,
label: action.label,
testId: action.testId,
text: action.text,
cssSelector: action.cssSelector,
href: action.href
};
const matchedIndex = findMatchingPermissionIndex(
policy.permissions,
operation,
targetContext
);
if (matchedIndex === -1) {
return {
verdict: "DENY",
reason: "TARGET_NOT_ALLOWED",
actionId,
policyHash,
detail: `Target (${action.selectorStrategy}="${action.selectorValue}") is not permitted for "${operation}"`
};
}
const matchedPermission = policy.permissions[matchedIndex]!;
// Effect compatibility check: classified effect must not exceed permitted effect
const effectRank: Record<PolicyEffect, number> = {
read: 1,
local_input: 2,
navigation: 3,
submit: 4,
external_side_effect: 5
};
if (effectRank[classified.effect] > effectRank[matchedPermission.effect]) {
return {
verdict: "DENY",
reason: "EXPLICITLY_PROHIBITED",
actionId,
policyHash,
detail: `Classified effect "${classified.effect}" exceeds permitted effect "${matchedPermission.effect}"`
};
}
// 10. Check action parameters and value constraints
if (
operation === "fill" &&
action.value !== undefined &&
action.value.length > 10000
) {
return {
verdict: "DENY",
reason: "PARAMETER_NOT_ALLOWED",
actionId,
policyHash,
detail: "Input value exceeds maximum safe length"
};
}
// 11. Check per-permission maxUses
const currentPermUses = state.permissionUses.get(matchedIndex) ?? 0;
if (
matchedPermission.maxUses !== undefined &&
currentPermUses >= matchedPermission.maxUses
) {
return {
verdict: "DENY",
reason: "LIMIT_EXCEEDED",
actionId,
policyHash,
detail: `Permission[${matchedIndex}] maxUses (${matchedPermission.maxUses}) exceeded`
};
}
// 12. Check global action/navigation budget
if (state.totalActions >= policy.limits.maxActions) {
return {
verdict: "DENY",
reason: "BUDGET_EXCEEDED",
actionId,
policyHash,
detail: `Global maxActions (${policy.limits.maxActions}) exceeded`
};
}
if (
operation === "navigate" &&
state.totalNavigations >= policy.limits.maxNavigations
) {
return {
verdict: "DENY",
reason: "BUDGET_EXCEEDED",
actionId,
policyHash,
detail: `Global maxNavigations (${policy.limits.maxNavigations}) exceeded`
};
}
// 13. Commit usage and return ALLOW
if (commitUsage) {
state.totalActions += 1;
if (operation === "navigate") {
state.totalNavigations += 1;
}
state.permissionUses.set(matchedIndex, currentPermUses + 1);
}
const targetFingerprint = computeTargetFingerprint(
policy.policyId,
originCheck.normalizedOrigin,
action
);
return {
verdict: "ALLOW",
actionId,
policyHash,
targetFingerprint,
matchedPermissionIndex: matchedIndex
};
}
