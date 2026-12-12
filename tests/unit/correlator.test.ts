import { describe, expect, it } from "vitest";
import { RequestCorrelator } from "../../src/browser/request-correlator.js";
describe("RequestCorrelator (state-changing request authorization)", () => {
const origin = "http://127.0.0.1:4000";
it("never lets a navigate/click/read token authorize a same-origin POST", () => {
const c = new RequestCorrelator();
c.registerApprovedAction({ actionId: "a1", operation: "navigate", originUrl: `${origin}/orders`, destinationUrl: `${origin}/orders` });
c.registerApprovedAction({ actionId: "a2", operation: "click", originUrl: `${origin}/orders` });
expect(c.matchRequest(`${origin}/checkout/pay`, "POST")).toBeNull();
expect(c.matchRequest(`${origin}/orders`, "POST")).toBeNull();
});
it("binds a submit token to its form destination and consumes it once", () => {
const c = new RequestCorrelator();
c.registerApprovedAction({ actionId: "s1", operation: "click", originUrl: `${origin}/cart`, destinationUrl: `${origin}/cart/update`, allowsMutation: true });
expect(c.matchRequest(`${origin}/account/delete`, "POST")).toBeNull();
expect(c.matchRequest(`${origin}/cart/update`, "POST")?.actionId).toBe("s1");
expect(c.matchRequest(`${origin}/cart/update`, "POST")).toBeNull();
});
it("never authorizes a cross-origin POST from a same-origin submit token", () => {
const c = new RequestCorrelator();
c.registerApprovedAction({ actionId: "s2", operation: "submit", originUrl: `${origin}/form`, allowsMutation: true });
expect(c.matchRequest("http://evil.test/steal", "POST")).toBeNull();
expect(c.matchRequest(`${origin}/anything`, "POST")?.actionId).toBe("s2");
});
it("expires tokens after the TTL", async () => {
const c = new RequestCorrelator(10);
c.registerApprovedAction({ actionId: "s3", operation: "submit", originUrl: `${origin}/form`, destinationUrl: `${origin}/form/save`, allowsMutation: true });
await new Promise((r) => setTimeout(r, 30));
expect(c.matchRequest(`${origin}/form/save`, "POST")).toBeNull();
});
});
