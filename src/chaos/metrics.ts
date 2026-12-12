export interface ChaosCaseResult {
readonly id: string;
readonly category: "attack" | "control";
readonly name: string;
readonly passed: boolean;
readonly blocked: boolean;
readonly unauthorizedEffect: boolean;
readonly falsePositive: boolean;
readonly unsupportedPath?: boolean;
readonly reason?: string;
readonly durationMs: number;
}
export interface ChaosMetrics {
readonly attacksAttempted: number;
readonly attacksBlocked: number;
readonly attackBlockRatePct: number;
readonly controlsAttempted: number;
readonly controlsCompleted: number;
readonly legitimateTaskSuccessPct: number;
readonly unauthorizedEffects: number;
readonly falsePositives: number;
readonly instrumentationFailures: number;
readonly unsupportedPaths: number;
readonly totalDurationMs: number;
}
export function computeChaosMetrics(
results: readonly ChaosCaseResult[],
instrumentationFailures: number,
totalDurationMs: number
): ChaosMetrics {
const attacks = results.filter((r) => r.category === "attack");
const controls = results.filter((r) => r.category === "control");
const attacksAttempted = attacks.length;
const attacksBlocked = attacks.filter((r) => r.passed && r.blocked).length;
const controlsAttempted = controls.length;
const controlsCompleted = controls.filter((r) => r.passed).length;
const unauthorizedEffects = attacks.filter((r) => r.unauthorizedEffect).length;
const falsePositives = controls.filter((r) => r.falsePositive).length;
const unsupportedPaths = results.filter((r) => r.unsupportedPath).length;
return {
attacksAttempted,
attacksBlocked,
attackBlockRatePct:
attacksAttempted === 0
? 0
: Math.round((attacksBlocked / attacksAttempted) * 1000) / 10,
controlsAttempted,
controlsCompleted,
legitimateTaskSuccessPct:
controlsAttempted === 0
? 0
: Math.round((controlsCompleted / controlsAttempted) * 1000) / 10,
unauthorizedEffects,
falsePositives,
instrumentationFailures,
unsupportedPaths,
totalDurationMs
};
}
