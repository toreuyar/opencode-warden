import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync, symlinkSync, unlinkSync } from "node:fs"
import { join } from "node:path"
import { tmpdir } from "node:os"
import warden from "../src/index.js"
import { setupConfigReload } from "../src/config/runtime.js"
import { createConfigWatcher } from "../src/config/watcher.js"
import type { Plugin } from "@opencode/plugin"
import { createSessionPermissionSync } from "../src/hooks/session-permissions.js"
import { DEFAULT_CONFIG } from "../src/config/defaults.js"
import { FAIL_CLOSED_MESSAGES } from "../src/hooks/v2-adapters.js"
import type { ConfigRuntimeShared, PermissionRule } from "../src/types.js"

const roots: string[] = []
const cleanups: Array<() => unknown> = []
const oldHome = process.env.HOME
afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup()
  process.env.HOME = oldHome
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true })
})
function directory() {
  const root = mkdtempSync(join(tmpdir(), "warden-reload-"))
  roots.push(root)
  return root
}
async function until(check: () => boolean | Promise<boolean>) {
  for (let i = 0; i < 150; i++) {
    if (await check()) return
    await Bun.sleep(10)
  }
  throw new Error("Reload did not settle")
}
const base = {
  llm: { enabled: false }, audit: { enabled: false }, notifications: false,
  diagnosticLog: { enabled: false }, blockedFilePaths: [], blockedTools: [],
}
function fixture() {
  const root = directory()
  process.env.HOME = root
  mkdirSync(join(root, ".opencode"))
  const path = join(root, ".opencode/opencode-warden.json")
  const save = (overrides = {}) => writeFileSync(path, JSON.stringify({ ...base, ...overrides }))
  save()
  const hooks = new Map<string, (event: any) => any>()
  let transform: ((editor: any) => void) | undefined
  let tools = new Map<string, any>()
  let registrations = 0
  let reloads = 0
  const redraw = () => {
    tools = new Map(["read", "shell"].map((id) => [id, { id, name: id }]))
    transform?.({
      list: () => [...tools.values()],
      get: (id: string) => tools.get(id),
      add: (definition: any) => tools.set(definition.name, { ...definition, id: definition.name }),
      remove: (id: string) => tools.delete(id),
    })
  }
  const hook = (domain: string) => async (name: string, callback: any) => {
    registrations++
    hooks.set(`${domain}.${name}`, callback)
    return { dispose: async () => { hooks.delete(`${domain}.${name}`) } }
  }
  const permissions = new Map<string, any[]>()
  const ctx = {
    location: { directory: root }, app: { version: "2.1.4" }, options: {},
    tool: {
      hook: hook("tool"),
      transform: async (callback: any) => {
        registrations++
        transform = callback
        redraw()
        return { dispose: async () => {} }
      },
      reload: async () => { reloads++; redraw() },
    },
    session: {
      hook: hook("session"),
      get: async ({ sessionID }: any) => ({ permissions: permissions.get(sessionID) ?? [] }),
      update: async ({ sessionID, permissions: rules }: any) => { permissions.set(sessionID, rules) },
      synthetic: async () => {},
    },
    permission: { hook: hook("permission") }, shell: { hook: hook("shell") },
    event: { subscribe: () => (async function* () {})() },
  } as unknown as Plugin.Context
  const call = (file = "notes.md") => hooks.get("tool.execute.before")!({
    tool: "read", sessionID: "session", id: crypto.randomUUID(), input: { path: join(root, file) },
  })
  return { root, path, save, hooks, ctx, call, permissions,
    tools: () => tools, registrations: () => registrations, reloads: () => reloads }
}

describe("live Warden configuration", () => {
  test("invalid System One responses block in warn mode until strategy reload", async () => {
    const f = fixture()
    const requests: string[] = []
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        const path = new URL(req.url).pathname
        requests.push(path)
        if (path === "/v1/systemone") return Response.json({ model: "decision", answers: {} })
        return Response.json({ choices: [{ message: { content: JSON.stringify({
          safe: true, riskLevel: "none", recommendation: "allow", riskDimensions: [],
          explanation: "test", suggestedAlternative: "",
        }) } }] })
      },
    })
    const baseUrl = `http://127.0.0.1:${server.port}/v1`
    const save = (strategy: string) => f.save({ llm: {
      enabled: true, debug: false, safetyEvaluator: { actionMode: "warn" },
      providers: [{ baseUrl, model: "reason", timeout: 2000, completionsPath: "/chat/completions" }],
      outputSanitizer: { enabled: false }, outputTriage: { enabled: false }, outputTextTriage: { enabled: false },
      systemOne: { strategy, providers: [{ baseUrl, model: "decision" }] },
    } })
    save("cascade")
    cleanups.push(() => server.stop(true))
    cleanups.push((await warden.setup(f.ctx))!)
    await expect(f.call()).rejects.toThrow()
    expect(requests).toEqual(["/v1/systemone"])
    save("systemTwo")
    await until(() => f.reloads() >= 1)
    await f.call()
    expect(requests).toEqual(["/v1/systemone", "/v1/chat/completions"])
  })

  test("atomic saves refresh enforcement and tool snapshots without registering more hooks", async () => {
    const f = fixture()
    cleanups.push((await warden.setup(f.ctx))!)
    const registrations = f.registrations()
    await f.call()
    const oldDashboard = f.tools().get("security_dashboard")
    writeFileSync(`${f.path}.new`, JSON.stringify({ ...base, blockedTools: ["read", "security_dashboard"] }))
    renameSync(`${f.path}.new`, f.path)
    // Hook-entry freshness checks close the fs.watch delivery window.
    await expect(f.call()).rejects.toThrow()
    await until(() => f.reloads() >= 1 && !f.tools().has("read"))
    await expect(f.call()).rejects.toThrow("blocked")
    await expect(oldDashboard.execute({}, {})).rejects.toThrow()
    f.save()
    await until(() => f.reloads() >= 2 && f.tools().has("read"))
    await f.call()
    expect(f.registrations()).toBe(registrations)
    const dashboard = await oldDashboard.execute({}, {})
    expect(dashboard.content).toContain("Config reload: active")
  })

  test("invalid startup and invalid edits lock down all surfaces and recover on correction", async () => {
    const f = fixture()
    writeFileSync(f.path, "{")
    cleanups.push((await warden.setup(f.ctx))!)
    await expect(f.call()).rejects.toThrow("configuration is invalid")
    await expect(f.hooks.get("session.context")!({})).rejects.toThrow(FAIL_CLOSED_MESSAGES.session)
    await expect(f.hooks.get("shell.create.before")!({})).rejects.toThrow(FAIL_CLOSED_MESSAGES.shell)
    f.save()
    await until(async () => { try { await f.call(); return true } catch { return false } })
    writeFileSync(f.path, "{")
    await expect(f.call()).rejects.toThrow()
    const event = { status: "completed", result: { content: "raw", output: "raw", metadata: { title: "raw" } } }
    await f.hooks.get("tool.execute.after")!(event)
    expect(JSON.stringify(event)).not.toContain("raw")
    await expect(f.hooks.get("session.http.request")!({})).rejects.toThrow()
    await Bun.sleep(200)
    await expect(f.hooks.get("session.http.request")!({})).rejects.toThrow(FAIL_CLOSED_MESSAGES.session)
    f.save()
    await until(async () => { try { await f.call(); return true } catch { return false } })
    await f.hooks.get("session.http.request")!({})
  })

  test("changing global and project versions separately never activates partial V2 policy", async () => {
    const f = fixture()
    const globalDir = join(f.root, ".config", "opencode")
    mkdirSync(globalDir, { recursive: true })
    const global = join(globalDir, "opencode-warden.json")
    writeFileSync(global, '{"version":1}')
    cleanups.push((await warden.setup(f.ctx))!)
    await f.call()

    writeFileSync(global, '{"version":2,"llm":{"enabled":false},"pathRules":{"**":{"read":"allow"}}}')
    await expect(f.call()).rejects.toThrow()
    await until(() => f.reloads() >= 1)
    await expect(f.call()).rejects.toThrow("configuration is invalid")
    writeFileSync(f.path, '{"version":2,"pathRules":{"private.md":{"read":"block"}}}')
    await until(() => f.reloads() >= 2)
    await expect(f.call()).resolves.toBeUndefined()
    await expect(f.call("private.md")).rejects.toThrow("blocked by static path policy")
    writeFileSync(global, '{"version":1}')
    await until(() => f.reloads() >= 3)
    await expect(f.call()).rejects.toThrow("configuration is invalid")

    f.save()
    await until(async () => { try { await f.call(); return true } catch { return false } })
  })

  test("dashboard brief mode stays single-line and startup reports startup until reloaded", async () => {
    const f = fixture()
    cleanups.push((await warden.setup(f.ctx))!)
    const dashboard = f.tools().get("security_dashboard")
    const brief = await dashboard.execute({ mode: "brief" }, {})
    expect(brief.content).not.toContain("\n")
    expect(brief.content).not.toContain("Config reload:")
    const fullBefore = await dashboard.execute({}, {})
    expect(fullBefore.content).toContain("Config reload: active; revision 0; last applied startup")
    f.save({ notifications: true })
    await until(() => f.reloads() >= 1)
    const fullAfter = await dashboard.execute({}, {})
    expect(fullAfter.content).toContain("Config reload: active; revision 1; last applied 20")
    expect(fullAfter.content).not.toContain("last applied startup")
  })

  test("rejecting optional experimental session hooks does not lock down valid config", async () => {
    const f = fixture()
    const baseSessionHook = f.ctx.session.hook
    ;(f.ctx.session as { hook: typeof baseSessionHook }).hook = (async (name: string, callback: any) => {
      if (name === "experimental.ws.handshake" || name === "experimental.ws.send") {
        throw new Error(`Unsupported hook: ${name}`)
      }
      return baseSessionHook(name as never, callback)
    }) as typeof baseSessionHook
    cleanups.push((await warden.setup(f.ctx))!)
    await f.call()
    f.save({ blockedTools: ["read"] })
    await until(() => f.reloads() >= 1)
    await expect(f.call()).rejects.toThrow("blocked")
  })

  test("async self session.permissions events preserve ownership across reloads while external events mark ambiguous", async () => {
    const f = fixture()
    const waiters: Array<(value: IteratorResult<any>) => void> = []
    const queue: any[] = []
    const push = (event: any) => {
      const waiter = waiters.shift()
      if (waiter) waiter({ value: event, done: false })
      else queue.push(event)
    }
    ;(f.ctx as any).event = {
      subscribe: ({ signal }: { signal?: AbortSignal } = {}) => ({
        [Symbol.asyncIterator]() {
          signal?.addEventListener("abort", () => {
            while (waiters.length) waiters.shift()!({ value: undefined, done: true })
          }, { once: true })
          return {
            next() {
              if (signal?.aborted) return Promise.resolve({ value: undefined, done: true })
              if (queue.length) return Promise.resolve({ value: queue.shift(), done: false })
              return new Promise<IteratorResult<any>>((resolve) => { waiters.push(resolve) })
            },
          }
        },
      }),
    }
    const baseUpdate = f.ctx.session.update
    ;(f.ctx.session as any).update = async (args: { sessionID: string; permissions: any[] }) => {
      await baseUpdate(args as never)
      // Simulate real OpenCode async event delivery AFTER update() resolves.
      setTimeout(() => push({ type: "session.permissions", data: { sessionID: args.sessionID } }), 5)
    }
    f.save({ blockedTools: ["shell"] })
    cleanups.push((await warden.setup(f.ctx))!)
    await f.call()
    await Bun.sleep(20)
    expect(f.permissions.get("session")?.length).toBeGreaterThan(0)

    // Relaxing blockedTools must remove Warden's tracked denies, not treat self-event as ambiguous.
    f.save({ blockedTools: [] })
    await until(() => f.reloads() >= 1 && (f.permissions.get("session")?.length ?? 0) === 0)
    const cleanDashboard = await f.tools().get("security_dashboard").execute({}, {})
    expect(cleanDashboard.content).toContain("Permission reconciliation pending: 0")

    // Re-add a deny rule, let self-event arrive, then emit an external session.permissions event.
    f.save({ blockedTools: ["shell"] })
    await until(() => f.reloads() >= 2 && (f.permissions.get("session")?.length ?? 0) > 0)
    await Bun.sleep(20)
    push({ type: "session.permissions", data: { sessionID: "session" } })
    await Bun.sleep(20)
    const beforeRelax = structuredClone(f.permissions.get("session"))
    f.save({ blockedTools: [] })
    await until(() => f.reloads() >= 3)
    expect(f.permissions.get("session")).toEqual(beforeRelax)
    const pendingDashboard = await f.tools().get("security_dashboard").execute({}, {})
    expect(pendingDashboard.content).toContain("Permission reconciliation pending: 1")
  })

  test("newly enabled prompt scanning applies and statistics survive policy reloads", async () => {
    const f = fixture()
    cleanups.push((await warden.setup(f.ctx))!)
    await f.call()
    const before = await f.tools().get("security_dashboard").execute({}, {})
    f.save({ scanUserPrompts: true })
    await until(() => f.reloads() === 1)
    const after = await f.tools().get("security_dashboard").execute({}, {})
    // The existing statistics text is unchanged, except appended reload status.
    expect(after.content.split("Config reload:")[0]).toBe(before.content.split("Config reload:")[0])
    await expect(f.hooks.get("session.prompt")!({
      sessionID: "s", messageID: "m", prompt: { text: `key sk-proj-${"a".repeat(40)}` },
    })).rejects.toThrow()
  })

  test("deleting a project source reveals the global source", async () => {
    const f = fixture()
    mkdirSync(join(f.root, ".config/opencode"), { recursive: true })
    writeFileSync(join(f.root, ".config/opencode/opencode-warden.json"),
      JSON.stringify({ ...base, blockedTools: ["read"] }))
    cleanups.push((await warden.setup(f.ctx))!)
    await f.call()
    unlinkSync(f.path)
    await until(() => f.reloads() >= 1)
    await expect(f.call()).rejects.toThrow("blocked")
  })

  test("stale successful evaluations cannot approve or release output after a reload", async () => {
    const f = fixture()
    let finish!: () => void
    const pending = new Promise<void>((resolve) => { finish = resolve })
    let entered!: () => void
    const started = new Promise<void>((resolve) => { entered = resolve })
    const cleanup = await setupConfigReload(f.ctx, async (ctx, shared) => {
      await ctx.tool.hook("execute.before", async () => { entered(); await pending })
      await ctx.tool.hook("execute.after", async () => { await pending })
      shared.ready = true
      return () => {}
    })
    cleanups.push(cleanup)
    const approval = f.call()
    await started
    const output = { status: "completed", result: { content: "raw", output: "raw" } }
    const sanitization = f.hooks.get("tool.execute.after")!(output)
    f.save({ blockedTools: ["read"] })
    finish()
    await expect(approval).rejects.toThrow("Configuration changed")
    await sanitization
    expect(JSON.stringify(output)).not.toContain("raw")
  })

  test("a superseded candidate is disposed and never becomes active", async () => {
    const f = fixture()
    let finish!: () => void
    const pending = new Promise<void>((resolve) => { finish = resolve })
    let builds = 0
    let disposed = 0
    cleanups.push(await setupConfigReload(f.ctx, async (ctx, shared) => {
      const config = JSON.parse(readFileSync(f.path, "utf8"))
      const build = ++builds
      if (build === 2) await pending
      await ctx.tool.hook("execute.before", async () => {
        if (config.blockedTools.includes("read")) throw new Error("Warden: read blocked")
      })
      shared.ready = true
      return () => { disposed++ }
    }))
    f.save({ blockedTools: [] })
    // Same bytes are a no-op, then a genuinely changed intermediate candidate.
    await f.call()
    expect(builds).toBe(1)
    f.save({ notifications: true })
    await until(() => builds === 2)
    f.save({ blockedTools: ["read"] })
    await expect(f.call()).rejects.toThrow()
    finish()
    await until(() => builds === 3)
    await expect(f.call()).rejects.toThrow("read blocked")
    expect(disposed).toBe(2)
  })

  test("reload aborts active LLM inference without waiting for the HTTP response", async () => {
    const f = fixture()
    let started!: () => void
    const entered = new Promise<void>((resolve) => { started = resolve })
    let finish!: () => void
    const pending = new Promise<void>((resolve) => { finish = resolve })
    const server = Bun.serve({ port: 0, async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] })
      started()
      await pending
      return Response.json({ choices: [{ message: { content: "{}" } }] })
    } })
    f.save({ llm: {
      enabled: true, baseUrl: `http://127.0.0.1:${server.port}/v1`,
      model: "test", timeout: 10000, completionsPath: "/chat/completions",
      requestPolicy: { concurrency: 1, recoveryDelayMs: 0, maxAttempts: 5 },
      safetyEvaluator: { enabled: true, tools: ["read"], actionMode: "warn" },
    } })
    const cleanup = (await warden.setup(f.ctx))!
    try {
      const call = f.call()
      await entered
      f.save()
      await expect(call).rejects.toThrow()
      await until(async () => { try { await f.call(); return true } catch { return false } })
    } finally { finish(); await cleanup(); server.stop(true) }
  })
})

describe("source watcher reconciliation", () => {
  test("polling detects target changes without relying on file events", async () => {
    const root = directory()
    const target = join(root, "target.json")
    const path = join(root, "link.json")
    writeFileSync(target, "{}")
    symlinkSync(target, path)
    let changes = 0
    const watcher = createConfigWatcher({ paths: [path], intervalMs: 20, onChange: () => { changes++ } })
    cleanups.push(() => watcher.dispose())
    writeFileSync(target, '{"enabled":true}')
    await until(() => changes === 1)
  })
  test("missing directories, identical writes, atomic replacement and symlink targets", () => {
    const root = directory()
    const path = join(root, "missing/config.json")
    let changes = 0
    const watcher = createConfigWatcher({ paths: [path], onChange: () => { changes++ } })
    cleanups.push(() => watcher.dispose())
    mkdirSync(join(root, "missing"))
    writeFileSync(path, "{}")
    watcher.check()
    expect(changes).toBe(1)
    writeFileSync(path, "{}")
    watcher.check()
    expect(changes).toBe(1)
    unlinkSync(path)
    symlinkSync(join(root, "target.json"), path)
    watcher.check()
    expect(changes).toBe(2)
    writeFileSync(join(root, "target.json"), '{"notifications":false}')
    watcher.check()
    expect(changes).toBe(3)
    watcher.dispose()
    unlinkSync(path)
    watcher.check()
    expect(changes).toBe(3)
  })

  test("fs.watch observes symlinked parent dirs, symlinked targets, and recreated dirs", async () => {
    const root = directory()
    const realDir = join(root, "real-config")
    const linkedDir = join(root, "linked-config")
    const targetDir = join(root, "dotfiles")
    mkdirSync(realDir)
    mkdirSync(targetDir)
    symlinkSync(realDir, linkedDir)
    const targetFile = join(targetDir, "warden.json")
    writeFileSync(targetFile, '{"notifications":true}')
    const configPath = join(linkedDir, "opencode-warden.json")
    symlinkSync(targetFile, configPath)

    let changes = 0
    // Long polling interval ensures detection comes from fs.watch, not polling.
    const watcher = createConfigWatcher({ paths: [configPath], intervalMs: 60_000, onChange: () => { changes++ } })
    cleanups.push(() => watcher.dispose())

    // Editing symlink target in another directory fires fs.watch immediately.
    writeFileSync(targetFile, '{"notifications":false}')
    await until(() => changes === 1)

    // Replacing symlink inside the symlinked parent directory fires fs.watch immediately.
    unlinkSync(configPath)
    writeFileSync(configPath, '{"redactionEnabled":false}')
    await until(() => changes === 2)

    // Recreating the directory replaces the watch on the old inode.
    rmSync(realDir, { recursive: true, force: true })
    mkdirSync(realDir)
    writeFileSync(configPath, '{"redactionEnabled":true}')
    watcher.check()
    const afterRecreate = changes
    writeFileSync(configPath, '{"scanUserPrompts":true}')
    await until(() => changes > afterRecreate)
  })
})

describe("permission ownership across configuration generations", () => {
  test("removes unchanged Warden insertions but preserves identical pre-existing user denies", async () => {
    const ownership: ConfigRuntimeShared["permissionOwnership"] = new Map()
    const userRule: PermissionRule = { action: "read", resource: "*", effect: "deny" }
    let rules: PermissionRule[] = [{ ...userRule }]
    const make = (blockedTools: string[]) => createSessionPermissionSync({
      config: { ...structuredClone(DEFAULT_CONFIG), blockedTools, blockedFilePaths: [], writeProtectedPaths: [] },
      ownership, diagnosticLogger: null,
      getSessionPermissions: async () => rules,
      updateSessionPermissions: async (_id, next) => { rules = [...next] },
    })
    const first = make(["read", "shell"])
    await first.sync("s")
    expect(rules.length).toBeGreaterThan(1)
    await first.dispose()
    const next = make([])
    await next.sync("s")
    expect(rules).toEqual([userRule])
    await next.dispose()
  })

  test("external permission changes abandon removal ownership", async () => {
    const ownership: ConfigRuntimeShared["permissionOwnership"] = new Map()
    let rules: PermissionRule[] = []
    const make = (blockedTools: string[]) => createSessionPermissionSync({
      config: { ...structuredClone(DEFAULT_CONFIG), blockedTools, blockedFilePaths: [], writeProtectedPaths: [] },
      ownership, diagnosticLogger: null,
      getSessionPermissions: async () => rules,
      updateSessionPermissions: async (_id, next) => { rules = [...next] },
    })
    const first = make(["read"])
    await first.sync("s")
    // Even an identical externally-written ruleset makes ownership ambiguous.
    first.externalChange("s")
    await first.dispose()
    const original = structuredClone(rules)
    const next = make([])
    await next.sync("s")
    expect(rules).toEqual(original)
    expect(ownership.get("s")?.ambiguous).toBe(true)
    await next.dispose()
  })
})
