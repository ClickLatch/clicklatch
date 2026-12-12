import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { GENESIS_PREVIOUS_HASH, sealAuditEvent } from "./hash-chain.js";
import type {
AuditActionRecord,
AuditDecisionRecord,
AuditEvent,
AuditEventType
} from "./types.js";
export interface AuditWriterOptions {
readonly filePath?: string;
readonly sessionId?: string;
readonly policyId: string;
readonly policyHash: string;
readonly maxBufferedEvents?: number;
}
export class AuditWriter {
public readonly sessionId: string;
public readonly policyId: string;
public readonly policyHash: string;
public readonly filePath?: string;
private sequence = 0;
private previousHash = GENESIS_PREVIOUS_HASH;
private readonly events: AuditEvent[] = [];
private readonly maxBufferedEvents: number;
private closed = false;
constructor(options: AuditWriterOptions) {
this.sessionId = options.sessionId ?? crypto.randomUUID();
this.policyId = options.policyId;
this.policyHash = options.policyHash;
this.filePath = options.filePath
? path.resolve(options.filePath)
: undefined;
this.maxBufferedEvents = options.maxBufferedEvents ?? 5000;
if (this.filePath) {
fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
fs.writeFileSync(this.filePath, "", "utf8");
}
}
public append(input: {
eventType: AuditEventType;
action?: AuditActionRecord;
decision?: AuditDecisionRecord;
timestamp?: string;
}): AuditEvent {
if (this.closed) {
throw new Error("Cannot append to a closed AuditWriter");
}
const sequence = ++this.sequence;
const payload = {
version: "0.1" as const,
sequence,
eventId: crypto.randomUUID(),
timestamp: input.timestamp ?? new Date().toISOString(),
sessionId: this.sessionId,
policyId: this.policyId,
policyHash: this.policyHash,
eventType: input.eventType,
...(input.action ? { action: input.action } : {}),
...(input.decision ? { decision: input.decision } : {}),
previousHash: this.previousHash
};
const sealed = sealAuditEvent(payload);
this.previousHash = sealed.eventHash;
if (this.events.length < this.maxBufferedEvents) {
this.events.push(sealed);
}
if (this.filePath) {
fs.appendFileSync(this.filePath, `${JSON.stringify(sealed)}\n`, "utf8");
}
return sealed;
}
public getEvents(): readonly AuditEvent[] {
return [...this.events];
}
public close(): AuditEvent | null {
if (this.closed) {
return null;
}
const closingEvent = this.append({ eventType: "SESSION_CLOSED" });
this.closed = true;
return closingEvent;
}
}
