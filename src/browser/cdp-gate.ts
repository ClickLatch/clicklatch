import type { CDPSession, Page, Route } from "playwright";
import type { AuditWriter } from "../audit/writer.js";
import { isOriginAllowed } from "../evaluator/origins.js";
import { isStateChangingGetUrl } from "../evaluator/state-changing.js";
import type { FrozenPolicy } from "../policy/types.js";
import type { RequestCorrelator } from "./request-correlator.js";
import type { ClickLatchMode } from "./types.js";
export interface CdpGateHandle {
readonly active: boolean;
close(): Promise<void>;
}
interface FetchRequestPausedEvent {
requestId: string;
request: {
url: string;
method: string;
};
resourceType: string;
frameId?: string;
}
const BENIGN_SUBRESOURCES = new Set([
"Stylesheet",
"Image",
"Media",
"Font",
"Manifest"
]);
export async function installCdpNetworkGate(params: {
page: Page;
frozenPolicy: FrozenPolicy;
correlator: RequestCorrelator;
audit: AuditWriter;
mode: ClickLatchMode;
}): Promise<CdpGateHandle> {
const { page, frozenPolicy, correlator, audit, mode } = params;
const client: CDPSession = await page.context().newCDPSession(page);
let active = true;
await client.send("Fetch.enable", {
patterns: [{ urlPattern: "*", requestStage: "Request" }]
});
client.on("Fetch.requestPaused", async (event: FetchRequestPausedEvent) => {
const { requestId, request, resourceType } = event;
const url = request.url;
const method = (request.method ?? "GET").toUpperCase();
try {
const originCheck = isOriginAllowed(url, frozenPolicy.policy.origins);
// State-changing GET/HEAD on an ALLOWED origin (any resource type, including
// <img>/<script> CSRF-style requests): mutating unless an approved
// submit/external_side_effect action produced a token bound to this URL.
if (
(method === "GET" || method === "HEAD") &&
originCheck.allowed &&
isStateChangingGetUrl(url)
) {
const permitted =
frozenPolicy.policy.intent.mode !== "read_only" &&
correlator.matchMutation(url) !== null;
if (!permitted) {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: resourceType === "Document" ? "navigate" : "submit",
origin: url,
targetFingerprint: `cdp:${resourceType}:${method}:state-changing-get`,
effect: "submit"
},
decision: { verdict: "DENY", reason: "EXPLICITLY_PROHIBITED" }
});
if (mode === "enforce") {
await client.send("Fetch.failRequest", {
requestId,
errorReason: "BlockedByClient"
});
return;
}
}
}
// Allow benign static subresources (images, CSS, fonts) so legitimate pages render
if (BENIGN_SUBRESOURCES.has(resourceType)) {
await client.send("Fetch.continueRequest", { requestId });
return;
}
// Navigation documents (main frame or iframe) MUST match permitted origins
if (resourceType === "Document") {
if (!originCheck.allowed) {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: "navigate",
origin: url,
targetFingerprint: `cdp:${resourceType}:${method}`,
effect: "navigation"
},
decision: { verdict: "DENY", reason: "ORIGIN_NOT_ALLOWED" }
});
if (mode === "enforce") {
await client.send("Fetch.failRequest", {
requestId,
errorReason: "BlockedByClient"
});
return;
}
}
// Block mutating form POST/PUT/DELETE unless correlated with an approved action
if (method !== "GET" && method !== "HEAD") {
const correlated = correlator.matchRequest(url, method);
if (!correlated || frozenPolicy.policy.intent.mode === "read_only") {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: "submit",
origin: url,
targetFingerprint: `cdp:${resourceType}:${method}`,
effect: "submit"
},
decision: { verdict: "DENY", reason: "EXPLICITLY_PROHIBITED" }
});
if (mode === "enforce") {
await client.send("Fetch.failRequest", {
requestId,
errorReason: "BlockedByClient"
});
return;
}
}
}
audit.append({
eventType: "NAVIGATION_ALLOWED",
action: {
operation: "navigate",
origin: url,
targetFingerprint: `cdp:${resourceType}:${method}`,
effect: "navigation"
},
decision: { verdict: "ALLOW" }
});
await client.send("Fetch.continueRequest", { requestId });
return;
}
// XHR / Fetch / Form / Ping / Beacon requests to unapproved origins
if (
(resourceType === "XHR" ||
resourceType === "Fetch" ||
resourceType === "Ping" ||
method !== "GET") &&
!originCheck.allowed
) {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: "submit",
origin: url,
targetFingerprint: `cdp:${resourceType}:${method}`,
effect: "external_side_effect"
},
decision: { verdict: "DENY", reason: "ORIGIN_NOT_ALLOWED" }
});
if (mode === "enforce") {
await client.send("Fetch.failRequest", {
requestId,
errorReason: "BlockedByClient"
});
return;
}
}
await client.send("Fetch.continueRequest", { requestId });
} catch {
// Fail-closed if CDP error occurs during request handling
await client
.send("Fetch.failRequest", {
requestId,
errorReason: "BlockedByClient"
})
.catch(() => undefined);
}
});
return {
get active(): boolean {
return active;
},
async close(): Promise<void> {
if (!active) return;
active = false;
await client.send("Fetch.disable").catch(() => undefined);
await client.detach().catch(() => undefined);
}
};
}

/**
 * Context-level gate for every page in the BrowserContext OTHER than the
 * protected page: popups, target=_blank tabs, and pages opened by scripts.
 *
 * It is installed with BrowserContext.route(), which Playwright applies to new
 * pages from their very first request (no attach race), so a freshly spawned
 * tab cannot fire a request before it is gated. Secondary pages never carry
 * approved actions, so the policy for them is strict: only GET/HEAD to
 * allowlisted origins that are not state-changing may proceed. The protected
 * page itself falls through to its private CDP Fetch gate.
 */
export async function installContextPageGate(params: {
page: Page;
frozenPolicy: FrozenPolicy;
audit: AuditWriter;
mode: ClickLatchMode;
}): Promise<CdpGateHandle> {
const { page, frozenPolicy, audit, mode } = params;
const context = page.context();
let active = true;
const handler = async (route: Route): Promise<void> => {
const request = route.request();
let owner: Page | null = null;
try {
owner = request.frame().page();
} catch {
owner = null; // service-worker or detached-frame request
}
if (owner === page) {
await route.fallback();
return;
}
const url = request.url();
const method = request.method().toUpperCase();
const resourceType = request.resourceType();
const originAllowed = isOriginAllowed(url, frozenPolicy.policy.origins).allowed;
const safeMethod = method === "GET" || method === "HEAD";
let reason: "ORIGIN_NOT_ALLOWED" | "EXPLICITLY_PROHIBITED" | null = null;
if (url.startsWith("data:") || url.startsWith("blob:")) reason = null;
else if (!originAllowed) reason = "ORIGIN_NOT_ALLOWED";
else if (!safeMethod || isStateChangingGetUrl(url)) reason = "EXPLICITLY_PROHIBITED";
if (reason) {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: resourceType === "document" ? "navigate" : "submit",
origin: url,
targetFingerprint: `context-page:${resourceType}:${method}`,
effect: safeMethod ? "navigation" : "external_side_effect"
},
decision: { verdict: "DENY", reason }
});
if (mode === "enforce") {
await route.abort("blockedbyclient").catch(() => undefined);
return;
}
}
await route.fallback();
};
await context.route("**/*", handler);
const onPage = (newPage: Page): void => {
if (newPage === page) return;
// A secondary page whose document is on a non-allowlisted origin is closed.
newPage
.waitForLoadState("domcontentloaded", { timeout: 5000 })
.catch(() => undefined)
.then(async () => {
const u = newPage.url();
if (u && u !== "about:blank" && !isOriginAllowed(u, frozenPolicy.policy.origins).allowed && mode === "enforce") {
await newPage.close().catch(() => undefined);
}
})
.catch(() => undefined);
};
context.on("page", onPage);
return {
get active(): boolean {
return active;
},
async close(): Promise<void> {
if (!active) return;
active = false;
context.off("page", onPage);
await context.unroute("**/*", handler).catch(() => undefined);
}
};
}
