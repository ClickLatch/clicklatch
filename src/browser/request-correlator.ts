/**
 * Correlates browser network requests with actions that the ActionGate has
 * already authorized.
 *
 * Security model (hardened after v0.1 chaos testing):
 * - Only actions whose matched permission carries a mutating effect
 *   ("submit" or "external_side_effect") produce a token that can authorize a
 *   non-GET (state-changing) request. A navigate/click/read permission can NEVER
 *   authorize a POST/PUT/PATCH/DELETE, even on the same origin.
 * - A mutating token is bound to the resolved destination (form action or
 *   destination URL) when one is known, and to the source origin otherwise.
 * - Tokens are single-use and expire after a short TTL.
 */
export interface ApprovedActionToken {
readonly actionId: string;
readonly operation: string;
readonly destinationUrl?: string;
readonly originUrl: string;
readonly allowsMutation: boolean;
readonly expiresAtMs: number;
}
const SAFE_METHODS = new Set(["GET", "HEAD"]);
function stripQueryAndHash(raw: string): string | null {
try {
const u = new URL(raw);
return `${u.origin.toLowerCase()}${u.pathname}`;
} catch {
return null;
}
}
function originOf(raw: string): string | null {
try {
return new URL(raw).origin.toLowerCase();
} catch {
return null;
}
}
export class RequestCorrelator {
private readonly tokens: ApprovedActionToken[] = [];
private readonly ttlMs: number;
constructor(ttlMs = 5000) {
this.ttlMs = ttlMs;
}
public registerApprovedAction(params: {
actionId: string;
operation: string;
originUrl: string;
destinationUrl?: string;
allowsMutation?: boolean;
}): void {
const now = Date.now();
this.pruneExpired(now);
this.tokens.push({
actionId: params.actionId,
operation: params.operation,
originUrl: params.originUrl,
destinationUrl: params.destinationUrl,
allowsMutation: params.allowsMutation === true,
expiresAtMs: now + this.ttlMs
});
}
/**
 * Returns the authorizing token for a request, or null. Tokens used to
 * authorize a state-changing request are consumed (single use).
 */
public matchRequest(
requestUrl: string,
method: string = "POST"
): ApprovedActionToken | null {
const now = Date.now();
this.pruneExpired(now);
const upperMethod = method.toUpperCase();
const reqOrigin = originOf(requestUrl);
const reqPath = stripQueryAndHash(requestUrl);
if (!reqOrigin || !reqPath) return null;
for (let i = this.tokens.length - 1; i >= 0; i--) {
const token = this.tokens[i];
if (!token) continue;
if (SAFE_METHODS.has(upperMethod)) {
if (token.destinationUrl && token.destinationUrl === requestUrl) {
return token;
}
if (originOf(token.originUrl) === reqOrigin) {
return token;
}
continue;
}
// State-changing request: only a mutating token may authorize it.
if (!token.allowsMutation) continue;
const bound = token.destinationUrl
? stripQueryAndHash(token.destinationUrl) === reqPath
: originOf(token.originUrl) === reqOrigin;
if (bound) {
this.tokens.splice(i, 1); // single use
return token;
}
}
return null;
}
/**
 * Authorizes a state-changing GET (e.g. `/delete?id=1`) exactly like a
 * POST: only a single-use mutating token bound to that destination counts.
 */
public matchMutation(requestUrl: string): ApprovedActionToken | null {
return this.matchRequest(requestUrl, "POST");
}
private pruneExpired(nowMs: number): void {
for (let i = this.tokens.length - 1; i >= 0; i--) {
if (this.tokens[i]!.expiresAtMs < nowMs) this.tokens.splice(i, 1);
}
}
}
