import { DEFAULT_CONFIG } from "./defaults.js"
import { pathRulesSchema } from "./path-rules-schema.js"
import { parseVersionedConfig, securityGuardV2ConfigSchema } from "./schema.js"
import type { SecurityGuardUserConfig } from "./schema.js"
import type { PathRules } from "../types.js"

const LEGACY_FIELDS = ["blockedFilePaths", "writeProtectedPaths", "whitelistedPaths"] as const
const REPLACED_FIELDS = new Set<string>(["version", ...LEGACY_FIELDS])

export type MigrationSourceName = "global" | "project"
export type MigrationSource =
  | { kind: "absent" | "unreadable" }
  | { kind: "present"; text: string }
export type MigrationSources = Record<MigrationSourceName, MigrationSource>
type MigrationBlocker = {
  source: MigrationSourceName | "inline"
  reason: "unreadable" | "invalid" | "duplicate-key" | "inline-would-be-shadowed" |
    "exact-whitelist" | "project-replaces-legacy-list" | "unrepresentable-selector"
  field?: (typeof LEGACY_FIELDS)[number]
}

export type ConfigMigrationPlan =
  | { kind: "blocked"; blocker: MigrationBlocker }
  | { kind: "ready"; documents: Readonly<Partial<Record<MigrationSourceName, string>>> }

interface JsonMember {
  key: string
  member: string
  value: string
}

// The caller has already parsed the JSON. Retain raw property values rather
// than serializing parsed numbers, unknown settings, or nested objects again.
function objectMembers(text: string): JsonMember[] {
  const members: JsonMember[] = []
  let i = text.indexOf("{") + 1
  const skipSpace = () => { while (i < text.length && /\s/.test(text[i])) i++ }
  const skipString = () => {
    i++
    while (text[i] !== '"') {
      if (text[i++] === "\\") i++
    }
    i++
  }
  skipSpace()
  while (text[i] !== "}") {
    const start = i
    skipString()
    const key = JSON.parse(text.slice(start, i)) as string
    skipSpace()
    i++ // :
    skipSpace()
    const valueStart = i
    let depth = 0
    for (;;) {
      const char = text[i]
      if (depth === 0 && (char === "," || char === "}")) break
      if (char === '"') {
        skipString()
        continue
      }
      if (char === "{" || char === "[") depth++
      if (char === "}" || char === "]") depth--
      i++
    }
    members.push({
      key,
      member: text.slice(start, i).trimEnd(),
      value: text.slice(valueStart, i).trimEnd(),
    })
    if (text[i] === ",") i++
    skipSpace()
  }
  return members
}

function hasDuplicates(members: readonly JsonMember[]): boolean {
  return new Set(members.map(({ key }) => key)).size !== members.length
}

/** Reject JSON spelling that would silently overwrite a V2 decision. */
export function hasDuplicateV2PolicyKeys(text: string): boolean {
  const members = objectMembers(text)
  if (hasDuplicates(members)) return true
  const pathRules = members.find(({ key }) => key === "pathRules")
  if (!pathRules) return false
  const selectors = objectMembers(pathRules.value)
  return hasDuplicates(selectors) || selectors.some(({ value }) => hasDuplicates(objectMembers(value)))
}

type ParsedSource =
  | { kind: "absent" | "v2" }
  | { kind: "legacy"; members: JsonMember[]; config: SecurityGuardUserConfig }
  | { kind: "blocked"; reason: "invalid" | "unreadable" | "duplicate-key" }

function validateSource(source: MigrationSource): ParsedSource {
  if (source.kind === "absent") return { kind: "absent" }
  if (source.kind !== "present") return { kind: "blocked", reason: "unreadable" }
  let raw: unknown
  try {
    raw = JSON.parse(source.text)
  } catch {
    return { kind: "blocked", reason: "invalid" }
  }
  const validated = parseVersionedConfig(raw)
  if (!validated.success) return { kind: "blocked", reason: "invalid" }
  const members = objectMembers(source.text)
  if (hasDuplicates(members)) return { kind: "blocked", reason: "duplicate-key" }
  if (validated.data.version === 2) {
    if (hasDuplicateV2PolicyKeys(source.text)) return { kind: "blocked", reason: "duplicate-key" }
    return { kind: "v2" }
  }
  return { kind: "legacy", members, config: validated.data }
}

function globalPathRules(config?: SecurityGuardUserConfig): PathRules {
  // Earlier read/write blocks must take priority over write-only selectors.
  // Explicit global arrays (including []) replace the entire built-in list.
  const entries = new Map<string, PathRules[string]>()
  for (const selector of config?.blockedFilePaths ?? DEFAULT_CONFIG.blockedFilePaths) {
    entries.set(selector, { read: "block", write: "block" })
  }
  for (const selector of config?.writeProtectedPaths ?? DEFAULT_CONFIG.writeProtectedPaths) {
    if (!entries.has(selector)) entries.set(selector, { write: "block" })
  }
  return Object.fromEntries(entries)
}

function renderV2(members: readonly JsonMember[], rules: PathRules): string {
  const middle = members.filter(({ key }) => !REPLACED_FIELDS.has(key)).map(({ member }) => member)
  return `{\n  ${[
    '"version": 2',
    `"pathRules": ${JSON.stringify(rules, null, 2).replace(/\n/g, "\n  ")}`,
    ...middle,
  ].join(",\n  ")}\n}\n`
}

function wouldShadowInline(value: unknown): boolean {
  if (value === undefined) return false
  // A nonempty options object can carry unknown future settings as well.
  return value === null || typeof value !== "object" || Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
    Reflect.ownKeys(value).length !== 0
}

/**
 * Plan both files as a unit; an ambiguity in either blocks all staging. A
 * ready plan is a candidate only, not permission to replace either live file.
 * The returned documents may contain credentials and must not be logged.
 */
export function planConfigMigration(sources: MigrationSources, inlineOptions?: unknown): ConfigMigrationPlan {
  const global = validateSource(sources.global)
  const project = validateSource(sources.project)
  if (global.kind === "blocked") return { kind: "blocked", blocker: { source: "global", reason: global.reason } }
  if (project.kind === "blocked") return { kind: "blocked", blocker: { source: "project", reason: project.reason } }
  if (global.kind === "absent" && project.kind === "absent" && wouldShadowInline(inlineOptions)) {
    return { kind: "blocked", blocker: { source: "inline", reason: "inline-would-be-shadowed" } }
  }

  if (global.kind === "legacy" && global.config.whitelistedPaths?.length) {
    return { kind: "blocked", blocker: { source: "global", reason: "exact-whitelist", field: "whitelistedPaths" } }
  }
  if (project.kind === "legacy") {
    if (project.config.whitelistedPaths?.length) {
      return { kind: "blocked", blocker: { source: "project", reason: "exact-whitelist", field: "whitelistedPaths" } }
    }
    // Even when a replacement happens to equal the current lower layer, it
    // means "do not inherit this list," including on future global edits.
    const field = LEGACY_FIELDS.find((key) => project.config[key] !== undefined)
    if (field) return { kind: "blocked", blocker: { source: "project", reason: "project-replaces-legacy-list", field } }
  }

  const documents: Partial<Record<MigrationSourceName, string>> = {}
  if (global.kind !== "v2") {
    const rules = globalPathRules(global.kind === "legacy" ? global.config : undefined)
    if (!pathRulesSchema.safeParse(rules).success) {
      return { kind: "blocked", blocker: { source: "global", reason: "unrepresentable-selector" } }
    }
    documents.global = renderV2(global.kind === "legacy" ? global.members : [], rules)
  }
  if (project.kind === "legacy") documents.project = renderV2(project.members, {})
  for (const source of ["global", "project"] as const) {
    const document = documents[source]
    if (document !== undefined && !securityGuardV2ConfigSchema.safeParse(JSON.parse(document)).success) {
      return { kind: "blocked", blocker: { source, reason: "invalid" } }
    }
  }
  return { kind: "ready", documents }
}
