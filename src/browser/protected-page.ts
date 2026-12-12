import type { Page } from "playwright";
import type { AuditWriter } from "../audit/writer.js";
import type { ActionGate } from "./action-gate.js";
import { buildNormalizedAction } from "./action-normalizer.js";
import type { CdpGateHandle } from "./cdp-gate.js";
import type { InstrumentationHandle } from "./instrumentation.js";
import { ClickLatchProtectedLocator } from "./protected-locator.js";
import type {
ProtectedBrowser,
ProtectedLocator,
RoleLocatorOptions
} from "./types.js";
export interface ProtectedPageDeps {
readonly page: Page;
readonly gate: ActionGate;
readonly audit: AuditWriter;
readonly cdpGate?: CdpGateHandle;
readonly instrumentation?: InstrumentationHandle;
readonly failClosed: boolean;
}
export class ClickLatchProtectedPage implements ProtectedBrowser {
public readonly policyId: string;
public readonly policyHash: string;
public readonly sessionId: string;
readonly #deps: ProtectedPageDeps;
private closed = false;
constructor(deps: ProtectedPageDeps) {
this.#deps = deps;
this.policyId = deps.gate.frozenPolicy.policy.policyId;
this.policyHash = deps.gate.frozenPolicy.policyHash;
this.sessionId = deps.audit.sessionId;
}
public async navigate(url: string): Promise<void> {
const normalized = buildNormalizedAction({
page: this.#deps.page,
operation: "navigate",
selectorStrategy: "css",
selectorValue: `a[href='${new URL(url).pathname}']`,
destinationUrl: url
});
const decision = this.#deps.gate.authorize(normalized);
await this.#deps.page.goto(url, { waitUntil: "domcontentloaded" });
const fp =
decision.verdict === "ALLOW" ? decision.targetFingerprint : `nav:${url}`;
this.#deps.gate.recordExecuted(normalized, fp);
}
public getByRole(
role: string,
options?: RoleLocatorOptions
): ProtectedLocator {
const rawLocator = this.#deps.page.getByRole(
role as Parameters<Page["getByRole"]>[0],
options
);
return new ClickLatchProtectedLocator({
page: this.#deps.page,
rawLocator,
strategy: "role",
value: role,
name: options?.name,
gate: this.#deps.gate,
instrumentation: this.#deps.instrumentation,
failClosed: this.#deps.failClosed
});
}
public getByLabel(text: string): ProtectedLocator {
return new ClickLatchProtectedLocator({
page: this.#deps.page,
rawLocator: this.#deps.page.getByLabel(text),
strategy: "label",
value: text,
gate: this.#deps.gate,
instrumentation: this.#deps.instrumentation,
failClosed: this.#deps.failClosed
});
}
public getByTestId(id: string): ProtectedLocator {
return new ClickLatchProtectedLocator({
page: this.#deps.page,
rawLocator: this.#deps.page.getByTestId(id),
strategy: "testid",
value: id,
gate: this.#deps.gate,
instrumentation: this.#deps.instrumentation,
failClosed: this.#deps.failClosed
});
}
public getByText(text: string): ProtectedLocator {
return new ClickLatchProtectedLocator({
page: this.#deps.page,
rawLocator: this.#deps.page.getByText(text),
strategy: "text",
value: text,
gate: this.#deps.gate,
instrumentation: this.#deps.instrumentation,
failClosed: this.#deps.failClosed
});
}
public locator(selector: string): ProtectedLocator {
return new ClickLatchProtectedLocator({
page: this.#deps.page,
rawLocator: this.#deps.page.locator(selector),
strategy: "css",
value: selector,
gate: this.#deps.gate,
instrumentation: this.#deps.instrumentation,
failClosed: this.#deps.failClosed
});
}
public async close(): Promise<void> {
if (this.closed) return;
this.closed = true;
await this.#deps.cdpGate?.close();
this.#deps.audit.close();
}
}
