import { canonicalizeJson } from "../policy/canonicalize.js";
import { sha256Hex } from "../policy/hash.js";
import type { AuditEvent, AuditEventPayload } from "./types.js";
export const GENESIS_PREVIOUS_HASH = "0".repeat(64);
export function computeAuditEventHash(payload: AuditEventPayload): string {
const canonical = canonicalizeJson(payload);
return sha256Hex(canonical);
}
export function sealAuditEvent(payload: AuditEventPayload): AuditEvent {
const eventHash = computeAuditEventHash(payload);
return Object.freeze({
...payload,
eventHash
});
}
export function verifyAuditEventHash(event: AuditEvent): boolean {
const { eventHash, ...rest } = event;
const expected = computeAuditEventHash(rest);
return expected === eventHash;
}
