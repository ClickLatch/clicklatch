/**
 * Deterministic detection of state-changing GET URLs on allowed origins.
 *
 * Many real applications (and CSRF attacks) mutate state through plain GET
 * requests such as `/delete?id=123`, `/logout` or `/cart/checkout`. A page
 * script (or a hidden <img>) can trigger those on an *allowed* origin without
 * any approved action. ClickLatch treats such requests as mutating: they are
 * blocked unless an approved action whose permission effect is `submit` or
 * `external_side_effect` produced a single-use token bound to that URL.
 *
 * Matching is intentionally conservative to avoid flagging ordinary reads:
 * a path segment must BE a verb (`/delete`), START with one (`/delete-account`,
 * `/cancel_order`) or END with one (`/order-cancel`). Free-text search query
 * values (e.g. `?q=cancel+subscription`) are not inspected; only command-style
 * parameters (`action`, `op`, `cmd`, `do`, `_method`, ...) and verb-named keys.
 */
export const STATE_CHANGING_VERBS: readonly string[] = [
"delete",
"remove",
"destroy",
"erase",
"cancel",
"logout",
"signout",
"logoff",
"pay",
"checkout",
"transfer",
"purchase",
"buy",
"confirm",
"unsubscribe",
"deactivate",
"withdraw",
"wire"
];
const VERBS = new Set(STATE_CHANGING_VERBS);
const MULTIWORD_SEGMENTS = new Set(["log-out", "sign-out", "log_out", "sign_out", "place-order", "place_order"]);
const COMMAND_PARAMS = new Set([
"action",
"op",
"operation",
"cmd",
"command",
"do",
"method",
"_method",
"task",
"intent"
]);
function segmentIsStateChanging(rawSegment: string): boolean {
let segment: string;
try {
segment = decodeURIComponent(rawSegment).toLowerCase();
} catch {
segment = rawSegment.toLowerCase();
}
if (!segment) return false;
if (MULTIWORD_SEGMENTS.has(segment)) return true;
// Strip a trailing file extension such as ".php" / ".aspx".
const base = segment.replace(/\.[a-z0-9]{1,5}$/, "");
if (VERBS.has(base)) return true;
const parts = base.split(/[-_.]/).filter(Boolean);
if (parts.length < 2) return false;
return VERBS.has(parts[0]!) || VERBS.has(parts[parts.length - 1]!);
}
export function isStateChangingGetUrl(rawUrl: string): boolean {
let url: URL;
try {
url = new URL(rawUrl);
} catch {
return false;
}
if (url.protocol !== "http:" && url.protocol !== "https:") return false;
if (url.pathname.split("/").some(segmentIsStateChanging)) return true;
for (const [key, value] of url.searchParams) {
const k = key.toLowerCase();
if (VERBS.has(k)) return true;
if (COMMAND_PARAMS.has(k) && segmentIsStateChanging(value.trim())) return true;
}
return false;
}
