import type { Page } from "playwright";
import { AuditWriter } from "../audit/writer.js";
import { compilePolicy } from "../policy/compiler.js";
import { ActionGate } from "./action-gate.js";
import {
installCdpNetworkGate,
installContextPageGate,
type CdpGateHandle
} from "./cdp-gate.js";
import {
installBrowserInstrumentation,
type InstrumentationHandle
} from "./instrumentation.js";
import { ClickLatchProtectedPage } from "./protected-page.js";
import { RequestCorrelator } from "./request-correlator.js";
import type { ClickLatchOptions, ProtectedBrowser } from "./types.js";
export async function protect(
page: Page,
options: ClickLatchOptions
): Promise<ProtectedBrowser> {
const mode = options.mode ?? "enforce";
const failClosed = options.failClosed ?? true;
const enableInstrumentation = options.instrumentation ?? true;
const enableCdpGate = options.cdpNetworkGate ?? true;
const checkExpiration = options.checkExpiration ?? false;
const frozenPolicy = compilePolicy(options.policy, { checkExpiration });
const audit = new AuditWriter({
filePath: options.auditPath,
policyId: frozenPolicy.policy.policyId,
policyHash: frozenPolicy.policyHash
});
audit.append({ eventType: "POLICY_FROZEN" });
const correlator = new RequestCorrelator();
let instrumentation: InstrumentationHandle | undefined;
if (enableInstrumentation) {
instrumentation = await installBrowserInstrumentation(
page,
frozenPolicy.policy.origins,
audit,
frozenPolicy.policyHash
);
}
let cdpGate: CdpGateHandle | undefined;
if (enableCdpGate) {
// Secondary pages (popups / new tabs) are gated at the BrowserContext level
// from their first request; the protected page uses the private CDP gate.
const contextGate = await installContextPageGate({
page,
frozenPolicy,
audit,
mode
});
const pageGate = await installCdpNetworkGate({
page,
frozenPolicy,
correlator,
audit,
mode
});
cdpGate = {
get active(): boolean {
return pageGate.active && contextGate.active;
},
async close(): Promise<void> {
await pageGate.close();
await contextGate.close();
}
};
}
const gate = new ActionGate({
frozenPolicy,
audit,
correlator,
mode,
checkExpiration
});
return new ClickLatchProtectedPage({
page,
gate,
audit,
cdpGate,
instrumentation,
failClosed
});
}
