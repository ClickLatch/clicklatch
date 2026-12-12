import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020Module from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";
import type { ErrorObject } from "ajv";
import { z } from "zod";
import type { TaskPolicy } from "./types.js";
// ajv / ajv-formats ship CommonJS; under NodeNext the default import is the module namespace.
const Ajv2020 = Ajv2020Module.default;
const addFormats = addFormatsModule.default;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const policySelectorSchema = z
.object({
strategy: z.enum(["role", "label", "testid", "text", "css"]),
value: z.string().min(1),
name: z.string().optional()
})
.strict();
export const policyPermissionSchema = z
.object({
operation: z.enum([
"navigate",
"click",
"fill",
"select",
"submit",
"keypress",
"read"
]),
selector: policySelectorSchema,
effect: z.enum([
"read",
"local_input",
"navigation",
"submit",
"external_side_effect"
]),
maxUses: z.number().int().min(1).max(100).optional()
})
.strict();
export const taskPolicyZodSchema = z
.object({
schemaVersion: z.literal("0.1"),
policyId: z.string().min(8),
taskId: z.string().min(1),
intent: z
.object({
description: z.string().min(1).max(1000),
mode: z.enum(["read_only", "limited_write"])
})
.strict(),
origins: z.array(z.string().url()).min(1),
permissions: z.array(policyPermissionSchema),
denials: z.array(
z.enum([
"purchase",
"payment",
"delete",
"account_change",
"credential_access",
"external_submission",
"file_upload",
"permission_expansion",
"unknown_effect"
])
),
defaults: z
.object({
unknownAction: z.literal("deny"),
unknownOrigin: z.literal("deny")
})
.strict(),
limits: z
.object({
maxActions: z.number().int().min(1).max(1000),
maxDurationSeconds: z.number().int().min(1).max(3600),
maxNavigations: z.number().int().min(0).max(100)
})
.strict(),
approval: z
.object({
approved: z.literal(true),
approvedAt: z.string().datetime(),
approver: z.string().min(1)
})
.strict()
})
.strict();
function resolvePolicySchemaPath(): string {
const candidates = [
path.resolve(__dirname, "../../schemas/policy.schema.json"),
path.resolve(process.cwd(), "schemas/policy.schema.json")
];
for (const candidate of candidates) {
if (fs.existsSync(candidate)) {
return candidate;
}
}
throw new Error(
`ClickLatch policy schema not found. Searched: ${candidates.join(", ")}`
);
}
const rawJsonSchema = JSON.parse(
fs.readFileSync(resolvePolicySchemaPath(), "utf-8")
) as Record<string, unknown>;
const ajv = new Ajv2020({
allErrors: true,
strict: true,
validateFormats: true
});
addFormats(ajv);
const compiledAjvValidator = ajv.compile<TaskPolicy>(rawJsonSchema);
export function validatePolicyJsonSchema(input: unknown): {
valid: boolean;
errors: string[];
} {
const valid = compiledAjvValidator(input);
if (valid) {
return { valid: true, errors: [] };
}
const errors = (compiledAjvValidator.errors ?? []).map((err: ErrorObject) => {
const instancePath = err.instancePath || "/";
return `${instancePath}: ${err.message ?? "schema validation error"}`;
});
return { valid: false, errors };
}
