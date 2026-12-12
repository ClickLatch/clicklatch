import { describe, expect, it } from "vitest";
import { canonicalizeJson } from "../../src/policy/canonicalize.js";
import { sha256Hex } from "../../src/policy/hash.js";
describe("RFC 8785 canonical JSON", () => {
it("produces identical canonical strings regardless of key insertion order", () => {
const a = { z: 1, a: { d: true, b: [3, 2, 1] }, m: "hello" };
const b = { m: "hello", a: { b: [3, 2, 1], d: true }, z: 1 };
expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
expect(sha256Hex(canonicalizeJson(a))).toBe(sha256Hex(canonicalizeJson(b)));
});
it("normalizes -0 to 0 and rejects NaN/Infinity", () => {
expect(canonicalizeJson({ n: -0 })).toBe('{"n":0}');
expect(() => canonicalizeJson({ n: Number.NaN })).toThrow();
expect(() => canonicalizeJson({ n: Number.POSITIVE_INFINITY })).toThrow();
});
});
