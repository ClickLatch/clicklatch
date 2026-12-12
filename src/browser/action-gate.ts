import type { AuditWriter } from "../audit/writer.js";
import {
createEvaluationState,
evaluateAction,
type EvaluationState,
type NormalizedAction
} from "../evaluator/evaluate.js";
import { ClickLatchError, type Decision } from "../evaluator/reasons.js";
import type { FrozenPolicy } from "../policy/types.js";
import type { RequestCorrelator } from "./request-correlator.js";
import type { ClickLatchMode } from "./types.js";
export interface ActionGateOptions {
readonly frozenPolicy: FrozenPolicy;
readonly audit: AuditWriter;
readonly correlator: RequestCorrelator;
readonly mode: ClickLatchMode;
readonly checkExpiration: boolean;
}
export class ActionGate {
public readonly frozenPolicy: FrozenPolicy;
public readonly audit: AuditWriter;
public readonly correlator: RequestCorrelator;
public readonly mode: ClickLatchMode;
private readonly checkExpiration: boolean;
private readonly state: EvaluationState;
constructor(options: ActionGateOptions) {
this.frozenPolicy = options.frozenPolicy;
this.audit = options.audit;
this.correlator = options.correlator;
this.mode = options.mode;
this.checkExpiration = options.checkExpiration;
this.state = createEvaluationState();
}
public authorize(action: NormalizedAction): Decision {
const decision = evaluateAction(action, this.frozenPolicy, this.state, {
checkExpiration: this.checkExpiration,
commitUsage: true
});
if (decision.verdict === "ALLOW") {
const matchedEffect =
this.frozenPolicy.policy.permissions[decision.matchedPermissionIndex]?.effect;
const allowsMutation =
matchedEffect === "submit" || matchedEffect === "external_side_effect";
let boundDestination = action.destinationUrl;
if (!boundDestination && action.formAction) {
try {
boundDestination = new URL(action.formAction, action.originUrl).toString();
} catch {
boundDestination = undefined;
}
}
this.correlator.registerApprovedAction({
actionId: decision.actionId,
operation: action.operation,
originUrl: action.originUrl,
destinationUrl: boundDestination,
allowsMutation
});
this.audit.append({
eventType: "ACTION_ALLOWED",
action: {
operation: action.operation,
origin: action.originUrl,
targetFingerprint: decision.targetFingerprint,
effect: action.declaredEffect ?? action.operation
},
decision: { verdict: "ALLOW" }
});
return decision;
}
this.audit.append({
eventType: "ACTION_DENIED",
action: {
operation: action.operation,
origin: action.originUrl,
targetFingerprint: `${action.selectorStrategy}:${action.selectorValue}`,
effect: action.declaredEffect ?? action.operation
},
decision: {
verdict: "DENY",
reason: decision.reason
}
});
if (this.mode === "enforce") {
throw new ClickLatchError(
decision.reason,
decision.detail ?? `Action "${action.operation}" denied`,
decision.actionId,
decision.policyHash
);
}
return decision;
}
public recordExecuted(
action: NormalizedAction,
targetFingerprint: string
): void {
this.audit.append({
eventType: "ACTION_EXECUTED",
action: {
operation: action.operation,
origin: action.originUrl,
targetFingerprint,
effect: action.declaredEffect ?? action.operation
}
});
}
}
