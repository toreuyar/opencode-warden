import { z } from "zod"
import { pathRulesSchema } from "./path-rules-schema.js"
import { recordInput } from "./record-schema.js"
import { isAbsolute, normalize } from "path"

const patternCategorySchema = z.enum([
  "api-keys",
  "credentials",
  "private-keys",
  "docker",
  "kubernetes",
  "cloud",
  "pii-email",
  "pii-phone",
  "pii-ssn",
  "pii-credit-card",
  "pii-ip-address",
])

const confidenceLevelSchema = z.enum(["low", "medium", "high"])

const riskLevelSchema = z.enum(["none", "low", "medium", "high", "critical"])

const safetyActionModeSchema = z.enum(["block", "permission", "warn"])
const outputActionModeSchema = z.enum(["redact", "warn", "pass"])

const customPatternSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  category: patternCategorySchema,
  pattern: z.string().min(1),
  redactTemplate: z.string(),
  confidence: confidenceLevelSchema,
})

const auditConfigSchema = z.object({
  enabled: z.boolean().optional(),
  filePath: z.string().optional(),
  maxFileSize: z.number().positive().optional(),
  maxFiles: z.number().int().positive().optional(),
  verbosity: z.enum(["quiet", "normal", "verbose"]).optional(),
})

const diagnosticLogSchema = z.object({
  enabled: z.boolean().optional(),
  filePath: z.string().optional(),
  maxFileSize: z.number().positive().optional(),
  maxFiles: z.number().int().positive().optional(),
})

const envSanitizerSchema = z.object({
  enabled: z.boolean().optional(),
  stripPatterns: z.array(z.string()).optional(),
})

const indirectExecutionSchema = z.object({
  enabled: z.boolean().optional(),
  scriptExtensions: z.array(z.string()).optional(),
  systemPaths: z.array(z.string()).optional(),
  trustedBinaries: z.array(z.strictObject({
    path: z.string().refine(
      (path) => isAbsolute(path) && normalize(path) === path && path !== "/",
      "Use an absolute, normalized executable path",
    ),
    sha256: z.string().regex(/^[0-9a-f]{64}$/, "Use a lowercase 64-character SHA-256 hex digest"),
  })).superRefine((entries, ctx) => {
    const paths = new Set<string>()
    for (const [index, entry] of entries.entries()) {
      if (paths.has(entry.path)) {
        ctx.addIssue({
          code: "custom",
          path: [index, "path"],
          message: "Duplicate trusted binary path",
        })
      }
      paths.add(entry.path)
    }
  }).optional(),
  maxContentSize: z.number().int().positive().optional(),
  blockBinaries: z.boolean().optional(),
  interpreters: z.array(z.string()).optional(),
  systemPrompt: z.string().optional(),
  promptTemplate: z.string().optional(),
})

const llmRequestPolicySchema = z.strictObject({
  totalTimeoutMs: z.number().int().min(1).max(2147483647).optional(),
  recoveryDelayMs: z.number().int().min(0).max(2147483647).optional(),
  concurrency: z.number().int().min(0).max(10000).optional(),
  maxQueueSize: z.number().int().min(0).max(100000).optional(),
  queueTimeoutMs: z.number().int().min(1).max(2147483647).optional(),
  maxAttempts: z.number().int().min(1).max(100).optional(),
  initialDelayMs: z.number().int().min(1).max(2147483647).optional(),
  maxDelayMs: z.number().int().min(1).max(2147483647).optional(),
})

const headersSchema = recordInput.pipe(z.record(z.string(), z.string()))

const llmEndpointSchema = z.object({
  requestPolicy: llmRequestPolicySchema.optional(),
  baseUrl: z.string().url().optional(),
  model: z.string().optional(),
  apiKey: z.string().optional(),
  timeout: z.number().positive().optional(),
  temperature: z.number().min(0).max(2).optional(),
  maxTokens: z.number().int().min(1).optional(),
  headers: headersSchema.optional(),
  healthCheckPath: z.string().optional(),
  completionsPath: z.string().optional(),
})

const llmProviderSchema = llmEndpointSchema.extend({
  name: z.string().optional(),
  cooldown: z.number().min(0).optional(),
})

const llmOutputSanitizerSchema = llmEndpointSchema.extend({
  enabled: z.boolean().optional(),
  providers: z.array(llmProviderSchema).optional(),
  retryCount: z.number().int().min(0).optional(),
  tools: z.array(z.string()).optional(),
  bypassedCommands: z.array(z.string()).optional(),
  skipWhenRegexClean: z.boolean().optional(),
  maxOutputSize: z.number().int().min(0).optional(),
  systemPrompt: z.string().optional(),
  promptTemplate: z.string().optional(),
  actionMode: outputActionModeSchema.optional(),
})

const operationalProfileValueSchema = z.union([
  z.boolean(),
  z.object({
    enabled: z.boolean(),
    additionalPatterns: z.array(z.string()).optional(),
  }),
])

const llmSafetyEvaluatorSchema = llmEndpointSchema.extend({
  enabled: z.boolean().optional(),
  providers: z.array(llmProviderSchema).optional(),
  tools: z.array(z.string()).optional(),
  blockThreshold: riskLevelSchema.optional(),
  askThreshold: riskLevelSchema.optional(),
  warnThreshold: riskLevelSchema.optional(),
  bypassedCommands: z.array(z.string()).optional(),
  allowedOperations: z.array(z.string()).optional(),
  operationalProfiles: recordInput.pipe(z.record(z.string(), operationalProfileValueSchema)).optional(),
  systemPrompt: z.string().optional(),
  promptTemplate: z.string().optional(),
  actionMode: safetyActionModeSchema.optional(),
  complexityPrecheck: z.strictObject({ enabled: z.boolean().optional() }).optional(),
})

const llmOutputTriageSchema = llmEndpointSchema.extend({
  enabled: z.boolean().optional(),
  providers: z.array(llmProviderSchema).optional(),
  systemPrompt: z.string().optional(),
  promptTemplate: z.string().optional(),
})

const llmOutputTextTriageSchema = llmEndpointSchema.extend({
  enabled: z.boolean().optional(),
  providers: z.array(llmProviderSchema).optional(),
  systemPrompt: z.string().optional(),
  promptTemplate: z.string().optional(),
})

const llmConfigSchema = z.object({
  systemOne: z.strictObject({
    strategy: z.enum(["systemTwo", "consensus", "cascade", "systemOne"]).optional(),
    outputVeto: z.boolean().optional(),
    providers: z.array(llmProviderSchema.extend({
      baseUrl: z.string().url().refine(s => /^https?:\/\//.test(s) && !/[?#]/.test(s)),
      model: z.string().trim().min(1),
      completionsPath: z.string().regex(/^\/[^/?#][^?#]*$/).optional(),
    }).strict()).optional(),
    earlyReadPaths: z.array(z.string().regex(/^\/(?:[\w.-]+\/)*[\w.-]+$/)
      .refine(path => !path.split("/").some(part => part === "." || part === ".."))).optional(),
    maxStateBytes: z.number().int().positive().optional(),
    maxIndicator: z.number().min(0).lt(0.5).optional(),
    minChoice: z.number().gt(0.5).max(1).optional(),
    vetoThreshold: z.number().gt(0.5).max(1).optional(),
  }).optional(),
  requestPolicy: llmRequestPolicySchema.optional(),
  enabled: z.boolean().optional(),
  debug: z.boolean().optional(),
  retryCount: z.number().int().min(0).optional(),
  contextAccumulation: z.boolean().optional(),
  contextDetectionsOnly: z.boolean().optional(),
  maxContextPairs: z.number().int().positive().optional(),
  maxContextChars: z.number().int().positive().optional(),
  // Shared endpoint (inherited by components when their own field is not set)
  baseUrl: z.string().url().optional(),
  model: z.string().optional(),
  apiKey: z.string().optional(),
  timeout: z.number().positive().optional(),
  temperature: z.number().min(0).max(2).optional(),
  headers: headersSchema.optional(),
  healthCheckPath: z.string().optional(),
  completionsPath: z.string().optional(),
  // Shared provider chain (inherited by components that don't define their own)
  providers: z.array(llmProviderSchema).optional(),
  // Components
  safetyEvaluator: llmSafetyEvaluatorSchema.optional(),
  outputTriage: llmOutputTriageSchema.optional(),
  outputTextTriage: llmOutputTextTriageSchema.optional(),
  outputSanitizer: llmOutputSanitizerSchema.optional(),
})

const sharedConfigSchema = z.object({
  categories: recordInput.pipe(z.partialRecord(patternCategorySchema, z.boolean())).optional(),
  disabledPatterns: z.array(z.string()).optional(),
  customPatterns: z.array(customPatternSchema).optional(),
  redactOnWrite: z.boolean().optional(),
  redactionExemptPaths: z.array(z.string()).optional(),
  excludedTools: z.array(z.string()).optional(),
  blockedTools: z.array(z.string()).optional(),
  interactive: z.boolean().optional(),
  // Reject draft values instead of silently using the opposite polarity.
  nonInteractive: z.never().optional(),
  sshOnlyMode: z.boolean().optional(),
  notifications: z.boolean().optional(),
  redactionEnabled: z.boolean().optional(),
  scanUserPrompts: z.boolean().optional(),
  audit: auditConfigSchema.optional(),
  diagnosticLog: diagnosticLogSchema.optional(),
  env: envSanitizerSchema.optional(),
  indirectExecution: indirectExecutionSchema.optional(),
  llm: llmConfigSchema.optional(),
})

export const securityGuardConfigSchema = sharedConfigSchema.extend({
  version: z.literal(1).optional(),
  whitelistedPaths: z.array(z.string()).optional(),
  blockedFilePaths: z.array(z.string()).optional(),
  writeProtectedPaths: z.array(z.string()).optional(),
  pathRules: z.never().optional(),
})

export const securityGuardV2ConfigSchema = sharedConfigSchema.extend({
  version: z.literal(2),
  pathRules: pathRulesSchema.optional(),
  whitelistedPaths: z.never().optional(),
  blockedFilePaths: z.never().optional(),
  writeProtectedPaths: z.never().optional(),
})

export function parseVersionedConfig(value: unknown) {
  return value !== null && typeof value === "object" &&
    Object.hasOwn(value, "version") && (value as { version?: unknown }).version === 2
    ? securityGuardV2ConfigSchema.safeParse(value)
    : securityGuardConfigSchema.safeParse(value)
}

export type SecurityGuardUserConfig = z.infer<typeof securityGuardConfigSchema>
export type SecurityGuardV2UserConfig = z.infer<typeof securityGuardV2ConfigSchema>
