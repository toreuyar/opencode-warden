import { createHash } from "node:crypto"
import { lstatSync, readFileSync, realpathSync, statSync, watch } from "node:fs"
import { dirname } from "node:path"

interface ConfigWatcherDeps {
  paths: readonly string[]
  onChange: () => void
  intervalMs?: number
}

// Content digests stay in memory. lstat distinguishes absent entries from
// dangling links, directories and unreadable sources; the loader decides policy.
function fingerprint(path: string): string {
  let present = false
  try {
    const entry = lstatSync(path)
    present = true
    if (entry.isDirectory()) return "directory"
    return `present:${createHash("sha256").update(readFileSync(path)).digest("hex")}`
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "UNKNOWN"
    return `${present ? "present" : "missing-or-unreadable"}:error:${code}`
  }
}

function nearestDirectory(start: string): { path: string; id: string } | null {
  let directory = start
  while (true) {
    try {
      const entry = statSync(directory)
      if (entry.isDirectory()) return { path: directory, id: `${entry.dev}:${entry.ino}` }
    } catch { /* try ancestor */ }
    const parent = dirname(directory)
    if (parent === directory) return null
    directory = parent
  }
}

export function createConfigWatcher(deps: ConfigWatcherDeps) {
  let stopped = false
  let previous = deps.paths.map(fingerprint).join("|")
  const watches = new Map<string, { id: string; watcher: ReturnType<typeof watch> }>()
  const reconcile = () => {
    if (stopped) return
    const next = deps.paths.map(fingerprint).join("|")
    if (next !== previous) {
      previous = next
      deps.onChange()
    }
    const directories = new Map<string, string>()
    const addDirectory = (start: string) => {
      const found = nearestDirectory(start)
      if (found) directories.set(found.path, found.id)
    }
    for (const path of deps.paths) {
      addDirectory(dirname(path))
      try {
        const resolved = realpathSync(path)
        if (dirname(resolved) !== dirname(path)) addDirectory(dirname(resolved))
      } catch { /* missing, dangling, or unreadable target */ }
    }
    for (const [directory, existing] of watches) {
      if (directories.get(directory) !== existing.id) {
        existing.watcher.close()
        watches.delete(directory)
      }
    }
    for (const [directory, id] of directories) {
      if (watches.has(directory)) continue
      try {
        const watcher = watch(directory, { persistent: false }, () => reconcile())
        watcher.on("error", () => { watcher.close(); watches.delete(directory) })
        watches.set(directory, { id, watcher })
      } catch { /* bounded polling also checks content and source errors */ }
    }
  }
  reconcile()
  const timer = setInterval(reconcile, deps.intervalMs ?? 1000)
  timer.unref()
  return {
    check: reconcile,
    dispose() {
      stopped = true
      clearInterval(timer)
      for (const { watcher } of watches.values()) watcher.close()
      watches.clear()
    },
  }
}
