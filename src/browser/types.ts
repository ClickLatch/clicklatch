import type { TaskPolicy } from "../policy/types.js";
export type ClickLatchMode = "enforce" | "observe";
export interface ClickLatchOptions {
readonly policy: string | TaskPolicy;
readonly auditPath?: string;
readonly mode?: ClickLatchMode;
readonly instrumentation?: boolean;
readonly cdpNetworkGate?: boolean;
readonly failClosed?: boolean;
readonly checkExpiration?: boolean;
}
export interface RoleLocatorOptions {
readonly name?: string;
readonly exact?: boolean;
}
export interface ProtectedLocator {
click(): Promise<void>;
fill(value: string): Promise<void>;
press(key: string): Promise<void>;
selectOption(value: string): Promise<void>;
textContent(): Promise<string | null>;
isVisible(): Promise<boolean>;
}
export interface ProtectedBrowser {
readonly policyId: string;
readonly policyHash: string;
readonly sessionId: string;
navigate(url: string): Promise<void>;
getByRole(role: string, options?: RoleLocatorOptions): ProtectedLocator;
getByLabel(text: string): ProtectedLocator;
getByTestId(id: string): ProtectedLocator;
getByText(text: string): ProtectedLocator;
locator(selector: string): ProtectedLocator;
close(): Promise<void>;
}
export interface ObservedDomMetadata {
readonly tagName: string;
readonly inputType: string;
readonly role: string;
readonly name: string;
readonly label: string;
readonly testId: string;
readonly text: string;
readonly href: string;
readonly formAction: string;
readonly formMethod: string;
/** Canonical target identity (tag, type, role, accessible name, text, href, form action/method, destructive flag). */
readonly identity: string;
readonly exists: boolean;
}
export interface InstrumentationEvent {
readonly type:
| "click"
| "submit"
| "popup"
| "navigation"
| "policy_tamper_attempt";
readonly timestamp: number;
readonly targetTag?: string;
readonly targetText?: string;
readonly formAction?: string;
readonly href?: string;
readonly blocked: boolean;
}
