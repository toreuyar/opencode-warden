import { afterEach, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { planConfigMigration } from "../src/config/config-migration.js"
import { DEFAULT_CONFIG } from "../src/config/defaults.js"
import { loadConfig } from "../src/config/index.js"
import { parseVersionedConfig } from "../src/config/schema.js"
import { readMigrationSnapshot, stageConfigMigration } from "../src/config/stage-migration.js"

const absent = { kind: "absent" } as const
const present = (text: string) => ({ kind: "present", text }) as const
const dirs: string[] = []
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "warden-migration-test-"))
  dirs.push(root)
  const paths = { global: join(root, "global.json"), project: join(root, ".opencode/opencode-warden.json") }
  mkdirSync(dirname(paths.project))
  const staging = join(root, "staging")
  mkdirSync(staging)
  return { root, paths, staging }
}

describe("versioned configuration", () => {
  test.each([{}, { version: 1 }, { version: 2, pathRules: {} }, { version: 2 }])("validates %j", (config) => {
    expect(parseVersionedConfig(config).success).toBe(true)
  })
  test.each([
    { version: 0 },
    { version: null },
    { version: "2" },
    { version: 1, pathRules: {} },
    { pathRules: {} },
    { version: 2, blockedFilePaths: [] },
    { version: 2, writeProtectedPaths: [] },
    { version: 2, whitelistedPaths: [] },
    { version: 2, pathRules: { "**": { execute: "block" } } },
  ])("rejects unsupported versions and mixed policy fields: %j", (config) => {
    expect(parseVersionedConfig(config).success).toBe(false)
  })

  test("runtime keeps v1 active, rejects project-only v2, and does not echo selector keys", () => {
    const { root, paths } = fixture()
    writeFileSync(paths.project, '{"version":1,"blockedFilePaths":["**/sample.txt"],"llm":{"enabled":false}}')
    const options = { skipGlobalConfig: true }
    const legacy = loadConfig(root, options)
    expect(legacy.failure).toBeNull()
    expect(legacy.config.blockedFilePaths).toEqual(["**/sample.txt"])
    expect(legacy.config.llm.enabled).toBe(false)
    expect(legacy.config).not.toHaveProperty("version")

    writeFileSync(paths.project, '{"version":2,"pathRules":{},"llm":{"enabled":false}}')
    const incompatible = loadConfig(root, options)
    expect(incompatible.failure?.issues[0].code).toBe("incompatible_sources")
    expect(incompatible.failure?.failClosed).toBe(true)

    writeFileSync(paths.project, '{"version":2,"pathRules":{"/sensitive-selector":{"read":"invalid"}}}')
    const invalid = loadConfig(root, options)
    expect(invalid.failure?.issues[0].path).toBe("pathRules")
    expect(JSON.stringify(invalid.warnings)).not.toContain("sensitive-selector")
  })
})

describe("migration plan", () => {
  test("materializes built-ins only in a missing global candidate", () => {
    const plan = planConfigMigration({ global: absent, project: present('{"notifications":false}') })
    expect(plan.kind).toBe("ready")
    if (plan.kind !== "ready") return
    const global = JSON.parse(plan.documents.global!)
    expect(global.version).toBe(2)
    expect(Object.keys(global.pathRules)).toEqual([...DEFAULT_CONFIG.blockedFilePaths, ...DEFAULT_CONFIG.writeProtectedPaths])
    expect(global.pathRules["**/.env"]).toEqual({ read: "block", write: "block" })
    expect(global.pathRules["**/var/log/**"]).toEqual({ write: "block" })
    expect(JSON.parse(plan.documents.project!)).toEqual({ version: 2, pathRules: {}, notifications: false })
  })

  test("honors v1 global replacement, preserves unrelated settings raw, and retains only missing built-ins", () => {
    const original = '{"version":1,"blockedFilePaths":[],"llm":{"apiKey":"synthetic-test-key"},' +
      '"future":{"integer":900719925474099312345,"punctuation":"\\\" }, ["},"interactive":false}'
    const plan = planConfigMigration({ global: present(original), project: absent })
    expect(plan.kind).toBe("ready")
    if (plan.kind !== "ready") return
    const text = plan.documents.global!
    expect(text).toContain('"future":{"integer":900719925474099312345,"punctuation":"\\\" }, ["}')
    expect(JSON.parse(text)).toMatchObject({
      version: 2, interactive: false, pathRules: { "**/var/log/**": { write: "block" } },
      llm: { apiKey: "synthetic-test-key" },
    })
    expect(Object.keys(JSON.parse(text).pathRules)).toEqual(["**/var/log/**"])
    expect(plan.documents.project).toBeUndefined()
  })

  test("converts explicit v1 selectors in block-before-write order without broadening read rules", () => {
    const plan = planConfigMigration({
      global: present('{"blockedFilePaths":["**/private/key"],"writeProtectedPaths":["**/private/**","**/private/key"]}'),
      project: absent,
    })
    expect(plan.kind).toBe("ready")
    if (plan.kind !== "ready") return
    const rules = JSON.parse(plan.documents.global!).pathRules
    expect(Object.entries(rules)).toEqual([
      ["**/private/key", { read: "block", write: "block" }],
      ["**/private/**", { write: "block" }],
    ])
  })

  test("never rewrites an intentionally empty valid v2 global", () => {
    const plan = planConfigMigration({ global: present('{"version":2,"pathRules":{}}'), project: present('{"version":1}') })
    expect(plan.kind).toBe("ready")
    if (plan.kind !== "ready") return
    expect(plan.documents.global).toBeUndefined()
    expect(JSON.parse(plan.documents.project!)).toEqual({ version: 2, pathRules: {} })
  })

  test.each(["blockedFilePaths", "writeProtectedPaths", "whitelistedPaths"] as const)(
    "does not flatten the project replacement semantics for %s (even [])", (field) => {
      expect(planConfigMigration({ global: absent, project: present(JSON.stringify({ [field]: [] })) })).toEqual({
        kind: "blocked", blocker: { source: "project", field, reason: "project-replaces-legacy-list" },
      })
    },
  )

  test("does not approximate a legacy exact whitelist or an unrepresentable selector", () => {
    expect(planConfigMigration({ global: present('{"whitelistedPaths":["notes.txt"]}'), project: absent })).toEqual({
      kind: "blocked", blocker: { source: "global", field: "whitelistedPaths", reason: "exact-whitelist" },
    })
    expect(planConfigMigration({ global: present('{"blockedFilePaths":["1"]}'), project: absent })).toEqual({
      kind: "blocked", blocker: { source: "global", reason: "unrepresentable-selector" },
    })
  })

  test("does not shadow inline settings or copy them into the global file", () => {
    expect(planConfigMigration({ global: absent, project: absent }, { notifications: false })).toEqual({
      kind: "blocked", blocker: { source: "inline", reason: "inline-would-be-shadowed" },
    })
    expect(planConfigMigration({ global: absent, project: present("{}") }, { notifications: false }).kind).toBe("ready")
    expect(planConfigMigration({ global: absent, project: absent }, {}).kind).toBe("ready")
  })

  test.each([
    ["{broken", "invalid"],
    ['{"version":5}', "invalid"],
    ['{"nonInteractive":true}', "invalid"],
    ['{"blockedFilePaths":[],"blockedFilePaths":["**/sample"]}', "duplicate-key"],
    ['{"version":2,"pathRules":{"sample":{"read":"allow"},"sampl\\u0065":{"read":"block"}}}', "duplicate-key"],
    ['{"version":2,"pathRules":{"sample":{"write":"allow","write":"block"}}}', "duplicate-key"],
  ])("invalid or ambiguous source %s blocks the whole plan", (text, reason) => {
    expect(planConfigMigration({ global: absent, project: present(text) })).toEqual({
      kind: "blocked", blocker: { source: "project", reason },
    })
  })
})

describe("migration writer (staging only)", () => {
  test("writes private candidates and never creates or replaces either live source", () => {
    const { paths, staging } = fixture()
    const original = '{"llm":{"enabled":false,"apiKey":"synthetic-test-key"}}'
    writeFileSync(paths.project, original)
    const result = stageConfigMigration(paths, readMigrationSnapshot(paths), staging)
    expect(result.kind).toBe("staged")
    if (result.kind !== "staged") return
    expect(statSync(result.directory).mode & 0o777).toBe(0o700)
    for (const file of Object.values(result.files)) expect(statSync(file).mode & 0o777).toBe(0o600)
    expect(JSON.parse(readFileSync(result.files.project!, "utf8")).llm.apiKey).toBe("synthetic-test-key")
    expect(readFileSync(paths.project, "utf8")).toBe(original)
    expect(readMigrationSnapshot(paths).global.kind).toBe("absent")
  })

  test("refuses stale sources, including a global file created after planning", () => {
    const { paths, staging } = fixture()
    writeFileSync(paths.project, "{}")
    const expected = readMigrationSnapshot(paths)
    const current = '{"version":2,"pathRules":{}}'
    writeFileSync(paths.global, current)
    expect(stageConfigMigration(paths, expected, staging)).toEqual({ kind: "sources-changed" })
    expect(readFileSync(paths.global, "utf8")).toBe(current)
    expect(readdirSync(staging)).toEqual([])
  })

  test("leaves invalid and non-regular sources untouched", () => {
    const { paths, staging } = fixture()
    writeFileSync(paths.project, "bad json")
    symlinkSync(paths.project, paths.global)
    expect(readMigrationSnapshot(paths).global.kind).toBe("unreadable")
    expect(stageConfigMigration(paths, readMigrationSnapshot(paths), staging)).toEqual({
      kind: "blocked", blocker: { source: "global", reason: "unreadable" },
    })
    expect(readFileSync(paths.project, "utf8")).toBe("bad json")
    expect(readdirSync(staging)).toEqual([])
  })
})
