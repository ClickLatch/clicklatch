import { normalizeOriginString } from "../policy/validate.js";
const ALLOWED_SCHEMES = new Set(["http:", "https:"]);
export function extractNormalizedOrigin(rawUrl: string): string | null {
if (!rawUrl || typeof rawUrl !== "string") {
return null;
}
let parsed: URL;
try {
parsed = new URL(rawUrl);
} catch {
return null;
}
if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
return null;
}
if (parsed.username !== "" || parsed.password !== "") {
return null;
}
if (parsed.origin === "null" || !parsed.hostname) {
return null;
}
return parsed.origin.toLowerCase();
}
export function isOriginAllowed(
rawUrl: string,
permittedOrigins: readonly string[]
): { allowed: boolean; normalizedOrigin: string | null } {
const normalized = extractNormalizedOrigin(rawUrl);
if (!normalized) {
return { allowed: false, normalizedOrigin: null };
}
for (const allowedRaw of permittedOrigins) {
try {
const allowedNormalized = normalizeOriginString(allowedRaw);
if (normalized === allowedNormalized) {
return { allowed: true, normalizedOrigin: normalized };
}
} catch {
continue;
}
}
return { allowed: false, normalizedOrigin: normalized };
}
