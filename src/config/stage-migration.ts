import { closeSync, constants, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs"
import type { BigIntStats } from "node:fs"
import { join } from "node:path"
import { planConfigMigration } from "./config-migration.js"
import type { ConfigMigrationPlan, MigrationSource, MigrationSourceName } from "./config-migration.js"

export type MigrationPaths = Readonly<Record<MigrationSourceName, string>>
type Snapshot = MigrationSource & { readonly identity?: string }
export type MigrationSnapshot = Readonly<Record<MigrationSourceName, Snapshot>>

const NAMES = ["global", "project"] as const
const OUTPUT_NAMES = { global: "global.v2.json", project: "project.v2.json" } as const

function identity(stat: BigIntStats): string {
  return `${stat.dev}:${stat.ino}:${stat.mode}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`
}

function snapshot(path: string): Snapshot {
  let before: BigIntStats
  try {
    before = lstatSync(path, { bigint: true })
  } catch (error) {
    return { kind: (error as NodeJS.ErrnoException).code === "ENOENT" ? "absent" : "unreadable" }
  }
  if (!before.isFile()) return { kind: "unreadable" }

  let fd: number | undefined
  try {
    // Refuse symlinks and do not block if a racing writer swaps in a FIFO.
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    const expected = identity(before)
    const opened = fstatSync(fd, { bigint: true })
    if (!opened.isFile() || identity(opened) !== expected) return { kind: "unreadable" }
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(fd))
    if (identity(fstatSync(fd, { bigint: true })) !== expected ||
        identity(lstatSync(path, { bigint: true })) !== expected) return { kind: "unreadable" }
    return { kind: "present", text, identity: expected }
  } catch {
    return { kind: "unreadable" }
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

/** Sensitive snapshot for explicitly staged migration only. Do not log it. */
export function readMigrationSnapshot(paths: MigrationPaths): MigrationSnapshot {
  return { global: snapshot(paths.global), project: snapshot(paths.project) }
}

function unchanged(expected: MigrationSnapshot, current: MigrationSnapshot): boolean {
  return NAMES.every((name) => {
    const a = expected[name]
    const b = current[name]
    if (a.kind === "absent" && b.kind === "absent") return true
    return a.kind === "present" && b.kind === "present" &&
      a.identity === b.identity && a.text === b.text
  })
}

export type StageMigrationResult =
  | Extract<ConfigMigrationPlan, { kind: "blocked" }>
  | { kind: "unchanged" | "sources-changed" | "staging-failed" }
  | { kind: "staged"; directory: string; files: Readonly<Partial<Record<MigrationSourceName, string>>> }

/**
 * Write candidates to a new private directory under a trusted caller-chosen
 * parent. No writes to live paths, no promotion, and no claim of a two-file
 * filesystem transaction. Source rechecks only bound the snapshot's age.
 */
export function stageConfigMigration(
  paths: MigrationPaths,
  expected: MigrationSnapshot,
  stagingParent: string,
  inlineOptions?: unknown,
): StageMigrationResult {
  const plan = planConfigMigration(expected, inlineOptions)
  if (plan.kind === "blocked") return plan
  if (!unchanged(expected, readMigrationSnapshot(paths))) return { kind: "sources-changed" }
  if (Object.keys(plan.documents).length === 0) return { kind: "unchanged" }

  let directory: string | undefined
  const files: Partial<Record<MigrationSourceName, string>> = {}
  const discard = () => {
    for (const file of Object.values(files)) {
      try { unlinkSync(file) } catch { /* best effort, files remain private */ }
    }
    if (directory !== undefined) {
      try { rmdirSync(directory) } catch { /* best effort, directory remains private */ }
    }
  }
  try {
    directory = mkdtempSync(join(stagingParent, "warden-migration-"))
    for (const name of NAMES) {
      const document = plan.documents[name]
      if (document === undefined) continue
      const file = join(directory, OUTPUT_NAMES[name])
      files[name] = file
      writeFileSync(file, document, { flag: "wx", mode: 0o600 })
    }
    if (!unchanged(expected, readMigrationSnapshot(paths))) {
      discard()
      return { kind: "sources-changed" }
    }
    return { kind: "staged", directory, files }
  } catch {
    discard()
    return { kind: "staging-failed" }
  }
}
