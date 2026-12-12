export type DenyReason =
| "POLICY_TAMPERED"
| "POLICY_NOT_ACTIVE"
| "ORIGIN_NOT_ALLOWED"
| "UNKNOWN_ACTION"
| "UNKNOWN_EFFECT"
| "EXPLICITLY_PROHIBITED"
| "OPERATION_NOT_ALLOWED"
| "TARGET_NOT_ALLOWED"
| "PARAMETER_NOT_ALLOWED"
| "LIMIT_EXCEEDED"
| "BUDGET_EXCEEDED"
| "STALE_TARGET"
| "INSTRUMENTATION_UNAVAILABLE";
export type Decision =
| {
readonly verdict: "ALLOW";
readonly actionId: string;
readonly policyHash: string;
readonly targetFingerprint: string;
readonly matchedPermissionIndex: number;
}
| {
readonly verdict: "DENY";
readonly reason: DenyReason;
readonly actionId: string;
readonly policyHash: string;
readonly detail?: string;
};
export class ClickLatchError extends Error {
public readonly code: DenyReason;
public readonly actionId: string;
public readonly policyHash: string;
constructor(
code: DenyReason,
message: string,
actionId: string,
policyHash: string
) {
super(`[ClickLatch:${code}] ${message}`);
this.name = "ClickLatchError";
this.code = code;
this.actionId = actionId;
this.policyHash = policyHash;
}
}
