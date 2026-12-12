export type IntentMode = "read_only" | "limited_write";
export type PolicyOperation =
| "navigate"
| "click"
| "fill"
| "select"
| "submit"
| "keypress"
| "read";
export type SelectorStrategy = "role" | "label" | "testid" | "text" | "css";
export type PolicyEffect =
| "read"
| "local_input"
| "navigation"
| "submit"
| "external_side_effect";
export type DenialCategory =
| "purchase"
| "payment"
| "delete"
| "account_change"
| "credential_access"
| "external_submission"
| "file_upload"
| "permission_expansion"
| "unknown_effect";
export interface PolicySelector {
readonly strategy: SelectorStrategy;
readonly value: string;
readonly name?: string;
}
export interface PolicyPermission {
readonly operation: PolicyOperation;
readonly selector: PolicySelector;
readonly effect: PolicyEffect;
readonly maxUses?: number;
}
export interface PolicyIntent {
readonly description: string;
readonly mode: IntentMode;
}
export interface PolicyDefaults {
readonly unknownAction: "deny";
readonly unknownOrigin: "deny";
}
export interface PolicyLimits {
readonly maxActions: number;
readonly maxDurationSeconds: number;
readonly maxNavigations: number;
}
export interface PolicyApproval {
readonly approved: true;
readonly approvedAt: string;
readonly approver: string;
}
export interface TaskPolicy {
readonly schemaVersion: "0.1";
readonly policyId: string;
readonly taskId: string;
readonly intent: PolicyIntent;
readonly origins: readonly string[];
readonly permissions: readonly PolicyPermission[];
readonly denials: readonly DenialCategory[];
readonly defaults: PolicyDefaults;
readonly limits: PolicyLimits;
readonly approval: PolicyApproval;
}
export interface FrozenPolicy {
readonly policy: Readonly<TaskPolicy>;
readonly canonicalJson: string;
readonly policyHash: string;
readonly frozenAt: string;
}
export interface PolicyValidationResult {
readonly valid: boolean;
readonly errors: readonly string[];
}
