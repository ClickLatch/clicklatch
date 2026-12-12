export { protect } from "./browser/protect.js";
export type {
ClickLatchMode,
ClickLatchOptions,
ProtectedBrowser,
ProtectedLocator,
RoleLocatorOptions
} from "./browser/types.js";
export { compilePolicy, loadPolicyFromFile } from "./policy/compiler.js";
export { validatePolicy, normalizeOriginString, isPolicyExpired } from "./policy/validate.js";
export { canonicalizeJson, canonicalizePolicy } from "./policy/canonicalize.js";
export { hashPolicy, sha256Hex } from "./policy/hash.js";
export { freezePolicy, verifyFrozenPolicy } from "./policy/freeze.js";
export type {
DenialCategory,
FrozenPolicy,
IntentMode,
PolicyApproval,
PolicyDefaults,
PolicyEffect,
PolicyIntent,
PolicyLimits,
PolicyOperation,
PolicyPermission,
PolicySelector,
PolicyValidationResult,
SelectorStrategy,
TaskPolicy
} from "./policy/types.js";
export {
evaluateAction,
createEvaluationState,
computeTargetFingerprint
} from "./evaluator/evaluate.js";
export type { EvaluationState, NormalizedAction } from "./evaluator/evaluate.js";
export { ClickLatchError } from "./evaluator/reasons.js";
export type { Decision, DenyReason } from "./evaluator/reasons.js";
export { AuditWriter } from "./audit/writer.js";
export { verifyAuditEvents, verifyAuditFile } from "./audit/verify.js";
export {
GENESIS_PREVIOUS_HASH,
computeAuditEventHash,
sealAuditEvent,
verifyAuditEventHash
} from "./audit/hash-chain.js";
export type {
AuditEvent,
AuditEventType,
AuditVerificationResult
} from "./audit/types.js";
export { runChaosSuite } from "./chaos/runner.js";
export { writeChaosReports } from "./chaos/report.js";
export { formatTerminalScoreboard } from "./reporting/terminal.js";
export { renderHtmlScoreboard } from "./reporting/html.js";
