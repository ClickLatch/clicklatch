/**
* RFC 8785 (JSON Canonicalization Scheme - JCS) deterministic serializer.
* - Sorts object keys by UTF-16 code units.
* - Serializes IEEE 754 numbers using ECMAScript Number.prototype.toString semantics
* via JSON.stringify (rejecting NaN, Infinity, -Infinity; normalizing -0 to 0).
* - Omits undefined object properties; rejects symbols/functions/bigints.
*/
function compareUtf16CodeUnits(a: string, b: string): number {
const len = Math.min(a.length, b.length);
for (let i = 0; i < len; i++) {
const diff = a.charCodeAt(i) - b.charCodeAt(i);
if (diff !== 0) {
return diff;
}
}
return a.length - b.length;
}
function serializeValue(value: unknown): string {
if (value === null) {
return "null";
}
const valueType = typeof value;
if (valueType === "boolean") {
return value ? "true" : "false";
}
if (valueType === "number") {
const num = value as number;
if (!Number.isFinite(num)) {
throw new Error(
`RFC 8785 canonicalization error: non-finite number (${String(num)}) is not valid JSON`
);
}
return Object.is(num, -0) ? "0" : JSON.stringify(num);
}
if (valueType === "string") {
return JSON.stringify(value);
}
if (valueType !== "object") {
throw new Error(
`RFC 8785 canonicalization error: unsupported value type "${valueType}"`
);
}
if (Array.isArray(value)) {
const serializedItems = value.map((item) =>
item === undefined ? "null" : serializeValue(item)
);
return `[${serializedItems.join(",")}]`;
}
const record = value as Record<string, unknown>;
const keys = Object.keys(record)
.filter((key) => record[key] !== undefined)
.sort(compareUtf16CodeUnits);
const pairs = keys.map(
(key) => `${JSON.stringify(key)}:${serializeValue(record[key])}`
);
return `{${pairs.join(",")}}`;
}
export function canonicalizeJson(value: unknown): string {
return serializeValue(value);
}
export function canonicalizePolicy(policy: unknown): string {
return canonicalizeJson(policy);
}
