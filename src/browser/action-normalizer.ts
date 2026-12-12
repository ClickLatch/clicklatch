import type { Locator, Page } from "playwright";
import type { NormalizedAction } from "../evaluator/evaluate.js";
import type { PolicyOperation, SelectorStrategy } from "../policy/types.js";
import { readTargetMetadata } from "./target-identity.js";
import type { ObservedDomMetadata } from "./types.js";
const EMPTY_METADATA: ObservedDomMetadata = {
tagName: "",
inputType: "",
role: "",
name: "",
label: "",
testId: "",
text: "",
href: "",
formAction: "",
formMethod: "",
identity: "",
exists: false
};
/**
 * Reads target metadata AND its canonical identity in a single atomic
 * page-world evaluation, so the identity used for the dispatch-time stale
 * target check is exactly the one the authorization decision was based on.
 */
export async function inspectLocatorMetadata(
locator: Locator
): Promise<ObservedDomMetadata> {
try {
const count = await locator.count();
if (count === 0) return EMPTY_METADATA;
return await locator.first().evaluate(readTargetMetadata);
} catch {
return EMPTY_METADATA;
}
}
export function buildNormalizedAction(params: {
page: Page;
operation: PolicyOperation;
selectorStrategy: SelectorStrategy;
selectorValue: string;
selectorName?: string;
metadata?: ObservedDomMetadata;
destinationUrl?: string;
value?: string;
key?: string;
}): NormalizedAction {
const currentUrl = params.page.url();
// Browser-internal documents (about:blank before the first navigation, or the
// chrome-error page left behind after ClickLatch blocks a navigation) have no
// web origin. Only an explicit facade navigate() may recover from them, and the
// destination origin is still fully checked by the evaluator.
const isInternalDocument =
!currentUrl ||
currentUrl === "about:blank" ||
currentUrl.startsWith("chrome-error://");
const originUrl =
isInternalDocument && params.operation === "navigate" && params.destinationUrl
? params.destinationUrl
: currentUrl;
const meta = params.metadata;
let resolvedDestination = params.destinationUrl;
if (!resolvedDestination && meta?.href) {
try {
resolvedDestination = new URL(meta.href, originUrl).toString();
} catch {
resolvedDestination = meta.href;
}
}
return {
operation: params.operation,
originUrl,
destinationUrl: resolvedDestination,
frameId: "main",
selectorStrategy: params.selectorStrategy,
selectorValue: params.selectorValue,
selectorName: params.selectorName ?? meta?.name,
tagName: meta?.tagName,
inputType: meta?.inputType,
role: meta?.role,
label: meta?.label,
testId: meta?.testId,
text: meta?.text,
cssSelector:
params.selectorStrategy === "css" ? params.selectorValue : undefined,
formAction: meta?.formAction || undefined,
formMethod: meta?.formMethod || undefined,
href: meta?.href || undefined,
targetIdentity: meta?.identity || undefined,
value: params.value,
key: params.key
};
}
