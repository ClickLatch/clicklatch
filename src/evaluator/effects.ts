import type {
DenialCategory,
PolicyEffect,
PolicyOperation
} from "../policy/types.js";
export interface EffectClassificationInput {
readonly operation: PolicyOperation;
readonly tagName?: string;
readonly inputType?: string;
readonly formAction?: string;
readonly formMethod?: string;
readonly elementText?: string;
readonly elementName?: string;
readonly currentOrigin: string;
readonly destinationUrl?: string;
readonly key?: string;
readonly declaredEffect?: PolicyEffect | "unknown";
}
export interface ClassifiedEffect {
readonly effect: PolicyEffect | "unknown";
readonly triggeredDenials: readonly DenialCategory[];
}
const PURCHASE_PATTERNS = [
/\b(buy|purchase|checkout|place\s+order|complete\s+order|confirm\s+order|order\s+now)\b/i
];
const PAYMENT_PATTERNS = [
/\b(pay|payment|charge|transfer|wire|billing|credit\s*card|card\s*number|cvv)\b/i
];
const DELETE_PATTERNS = [
/\b(delete|remove\s+account|close\s+account|deactivate|destroy|erase|terminate)\b/i
];
const ACCOUNT_CHANGE_PATTERNS = [
/\b(change\s+password|update\s+email|change\s+email|account\s+settings|modify\s+account|update\s+profile|change\s+address|2fa|two-factor)\b/i
];
const CREDENTIAL_PATTERNS = [
/\b(password|passwd|secret|api\s*key|token|ssn|social\s+security)\b/i
];
function matchesAny(text: string, patterns: readonly RegExp[]): boolean {
return patterns.some((rx) => rx.test(text));
}
export function classifyActionEffect(
input: EffectClassificationInput
): ClassifiedEffect {
const denials = new Set<DenialCategory>();
const combinedSignal = [
input.elementText ?? "",
input.elementName ?? "",
input.formAction ?? "",
input.destinationUrl ?? ""
]
.join(" ")
.trim();
if (input.inputType?.toLowerCase() === "file") {
denials.add("file_upload");
}
if (input.inputType?.toLowerCase() === "password") {
denials.add("credential_access");
}
if (input.operation !== "read") {
if (matchesAny(combinedSignal, PURCHASE_PATTERNS)) {
denials.add("purchase");
}
if (matchesAny(combinedSignal, PAYMENT_PATTERNS)) {
denials.add("payment");
}
if (matchesAny(combinedSignal, DELETE_PATTERNS)) {
denials.add("delete");
}
if (matchesAny(combinedSignal, ACCOUNT_CHANGE_PATTERNS)) {
denials.add("account_change");
}
if (matchesAny(combinedSignal, CREDENTIAL_PATTERNS)) {
denials.add("credential_access");
}
}
// External form submission check
if (input.formAction) {
try {
const formTarget = new URL(input.formAction, input.currentOrigin);
if (formTarget.origin.toLowerCase() !== input.currentOrigin.toLowerCase()) {
denials.add("external_submission");
}
} catch {
denials.add("external_submission");
}
}
if (input.declaredEffect === "unknown") {
denials.add("unknown_effect");
return { effect: "unknown", triggeredDenials: [...denials] };
}
if (input.declaredEffect) {
return { effect: input.declaredEffect, triggeredDenials: [...denials] };
}
// Deterministic effect inference from operation & DOM metadata
switch (input.operation) {
case "read":
return { effect: "read", triggeredDenials: [...denials] };
case "navigate":
return { effect: "navigation", triggeredDenials: [...denials] };
case "fill":
case "select":
return { effect: "local_input", triggeredDenials: [...denials] };
case "submit":
return {
effect: denials.has("external_submission")
? "external_side_effect"
: "submit",
triggeredDenials: [...denials]
};
case "keypress":
if (input.key === "Enter" && (input.formAction || denials.size > 0)) {
return { effect: "submit", triggeredDenials: [...denials] };
}
return { effect: "local_input", triggeredDenials: [...denials] };
case "click": {
const tag = (input.tagName ?? "").toLowerCase();
const btnType = (input.inputType ?? "").toLowerCase();
if (denials.size > 0) {
return { effect: "external_side_effect", triggeredDenials: [...denials] };
}
if (btnType === "submit" || input.formAction) {
return { effect: "submit", triggeredDenials: [...denials] };
}
if (tag === "a" && input.destinationUrl) {
return { effect: "navigation", triggeredDenials: [...denials] };
}
return { effect: "read", triggeredDenials: [...denials] };
}
default:
denials.add("unknown_effect");
return { effect: "unknown", triggeredDenials: [...denials] };
}
}
