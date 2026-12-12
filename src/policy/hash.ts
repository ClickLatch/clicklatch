import crypto from "node:crypto";
import { canonicalizeJson } from "./canonicalize.js";
import type { TaskPolicy } from "./types.js";
export function sha256Hex(input: string): string {
return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}
export function hashPolicy(policy: TaskPolicy): string {
const canonical = canonicalizeJson(policy);
return sha256Hex(canonical);
}
