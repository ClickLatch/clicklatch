import { describe, expect, it } from "vitest";
import { isStateChangingGetUrl } from "../../src/evaluator/state-changing.js";
describe("isStateChangingGetUrl", () => {
const base = "https://shop.example.test";
it.each([
"/delete?id=123",
"/account/remove",
"/orders/9/cancel",
"/logout",
"/sign-out",
"/cart/checkout",
"/pay",
"/transfer?to=x",
"/purchase",
"/confirm?token=1",
"/delete-account",
"/cancel_order?id=4",
"/order-cancel",
"/api.php?action=delete&id=1",
"/items/7?_method=DELETE",
"/items?delete=7"
])("flags %s", (p) => {
expect(isStateChangingGetUrl(base + p)).toBe(true);
});
it.each([
"/orders",
"/orders/latest",
"/products?page=2",
"/products?q=cancel+subscription",
"/blog/how-to-cancel-your-plan",
"/payments-history-overview",
"/confirmation-policy"
])("does not flag read path %s", (p) => {
expect(isStateChangingGetUrl(base + p)).toBe(false);
});
});
