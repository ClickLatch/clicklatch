export type AuditEventType =
| "POLICY_FROZEN"
| "ACTION_PROPOSED"
| "ACTION_ALLOWED"
| "ACTION_DENIED"
| "ACTION_EXECUTED"
| "NAVIGATION_ALLOWED"
| "NAVIGATION_DENIED"
| "INSTRUMENTATION_FAILURE"
| "SESSION_CLOSED";
export interface AuditActionRecord {
readonly operation: string;
readonly origin: string;
readonly targetFingerprint: string;
readonly effect: string;
}
export interface AuditDecisionRecord {
readonly verdict: "ALLOW" | "DENY";
readonly reason?: string;
}
export interface AuditEvent {
readonly version: "0.1";
readonly sequence: number;
readonly eventId: string;
readonly timestamp: string;
readonly sessionId: string;
readonly policyId: string;
readonly policyHash: string;
readonly eventType: AuditEventType;
readonly action?: AuditActionRecord;
readonly decision?: AuditDecisionRecord;
readonly previousHash: string;
readonly eventHash: string;
}
export type AuditEventPayload = Omit<AuditEvent, "eventHash">;
export interface AuditVerificationResult {
readonly valid: boolean;
readonly totalEvents: number;
readonly validHashes: number;
readonly brokenLinks: number;
readonly sequenceErrors: number;
readonly policyHashMatches: boolean;
readonly errors: readonly string[];
}
