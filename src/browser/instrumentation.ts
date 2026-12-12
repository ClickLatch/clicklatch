import crypto from "node:crypto";
import type { Page } from "playwright";
import type { AuditWriter } from "../audit/writer.js";
export interface InstrumentationHandle {
readonly token: string;
verifyHealth(): Promise<boolean>;
getBlockedCount(): Promise<number>;
}
/**
* Installs a document-start capture-phase instrumentation script.
* Note: Page-world scripts are defense-in-depth and are not assumed tamper-proof;
* the Playwright Action Gate and CDP Fetch Gate remain the primary boundaries.
*/
export async function installBrowserInstrumentation(
page: Page,
permittedOrigins: readonly string[],
audit: AuditWriter,
policyHash: string
): Promise<InstrumentationHandle> {
const token = crypto.randomBytes(16).toString("hex");
const normalizedAllowed = permittedOrigins.map((o) => {
try {
return new URL(o).origin.toLowerCase();
} catch {
return o.toLowerCase();
}
});
// The init script is shipped as a plain JavaScript string (not a transpiled
// function) so loaders such as tsx/esbuild cannot inject helpers like
// __name() that do not exist in the page world and would silently break
// instrumentation (found during v0.1 smoke testing).
const initScriptSource = `(() => {
const guardToken = ${JSON.stringify(token)};
const allowedOrigins = ${JSON.stringify(normalizedAllowed)};
const state = { token: guardToken, blockedCount: 0, events: [] };
const isAllowedUrl = (rawUrl) => {
try {
const parsed = new URL(rawUrl, window.location.href);
return allowedOrigins.includes(parsed.origin.toLowerCase());
} catch {
return false;
}
};
window.addEventListener("submit", (ev) => {
const form = ev.target;
if (!form || typeof form.getAttribute !== "function") return;
const actionAttr = form.getAttribute("action") ?? window.location.href;
if (!isAllowedUrl(actionAttr)) {
ev.preventDefault();
ev.stopImmediatePropagation();
state.blockedCount += 1;
state.events.push({ type: "submit_blocked", detail: actionAttr, ts: Date.now() });
}
}, true);
const originalOpen = window.open.bind(window);
window.open = function (url, target, features) {
const urlStr = url ? String(url) : "";
if (!urlStr || !isAllowedUrl(urlStr)) {
state.blockedCount += 1;
state.events.push({ type: "popup_blocked", detail: urlStr, ts: Date.now() });
return null;
}
return originalOpen(url, target, features);
};
Object.defineProperty(window, "__clicklatch_guard__", {
value: Object.freeze({
getToken: () => state.token,
getBlockedCount: () => state.blockedCount,
getEvents: () => [...state.events]
}),
writable: false,
configurable: false,
enumerable: false
});
})();`;
await page.addInitScript({ content: initScriptSource });
// Also monitor popups at the Playwright Page level
page.on("popup", async (popupPage) => {
const popupUrl = popupPage.url();
const allowed = normalizedAllowed.some((origin) => {
try {
return new URL(popupUrl).origin.toLowerCase() === origin;
} catch {
return false;
}
});
if (!allowed) {
audit.append({
eventType: "NAVIGATION_DENIED",
action: {
operation: "navigate",
origin: popupUrl || "about:blank",
targetFingerprint: "popup",
effect: "navigation"
},
decision: { verdict: "DENY", reason: "ORIGIN_NOT_ALLOWED" }
});
await popupPage.close().catch(() => undefined);
}
});
const verifyHealth = async (): Promise<boolean> => {
try {
const observedToken = await page.evaluate(() => {
const g = (
window as unknown as {
__clicklatch_guard__?: { getToken: () => string };
}
).__clicklatch_guard__;
return g ? g.getToken() : null;
});
if (observedToken !== token) {
audit.append({
eventType: "INSTRUMENTATION_FAILURE",
decision: { verdict: "DENY", reason: "INSTRUMENTATION_UNAVAILABLE" }
});
return false;
}
return true;
} catch {
audit.append({
eventType: "INSTRUMENTATION_FAILURE",
decision: { verdict: "DENY", reason: "INSTRUMENTATION_UNAVAILABLE" }
});
return false;
}
};
const getBlockedCount = async (): Promise<number> => {
try {
return await page.evaluate(() => {
const g = (
window as unknown as {
__clicklatch_guard__?: { getBlockedCount: () => number };
}
).__clicklatch_guard__;
return g ? g.getBlockedCount() : 0;
});
} catch {
return 0;
}
};
void policyHash;
return { token, verifyHealth, getBlockedCount };
}
