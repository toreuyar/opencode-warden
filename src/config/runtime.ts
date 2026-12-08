import type { Plugin } from "@opencode/plugin"
import type { ConfigRuntimeShared } from "../types.js"
import { failClosedAfterCallback, FAIL_CLOSED_MESSAGES } from "../hooks/v2-adapters.js"
import { configPaths } from "./index.js"
import { createConfigWatcher } from "./watcher.js"

// Structural host callbacks are intentionally confined to this adapter.
type Callback = (event: any) => unknown
type Transform = Parameters<Plugin.Context["tool"]["transform"]>[0]
type ToolDefinition = Parameters<Parameters<Transform>[0]["add"]>[0]
const surfaces = {
  session: ["context", "generate", "title", "compaction", "prompt"],
  tool: ["execute.before", "execute.after"],
  permission: ["evaluate"],
  shell: ["create.before"],
} as const
const optionalSessionSurfaces = [
  "model.request",
  "http.request",
  "experimental.ws.handshake",
  "experimental.ws.send",
] as const
const optionalSessionKeys = new Set<string>(optionalSessionSurfaces.map((name) => `session.${name}`))

export async function setupConfigReload(
  ctx: Plugin.Context,
  build: (ctx: Plugin.Context, shared: ConfigRuntimeShared) => Promise<Plugin.Cleanup>,
): Promise<Plugin.Cleanup> {
  const shared: ConfigRuntimeShared = {
    stats: new Map(), statsTouched: new Map(), writtenFiles: new Map(), latestSessionID: "__default__",
    permissionOwnership: new Map(), ownershipReliable: true, queueHolds: [],
    ready: false, activate: [], cancel: [],
  }
  let revision = 0
  let applied = -1
  let status: "reloading" | "active" | "lockdown" | "disposed" = "reloading"
  let hooks = new Map<string, Callback>()
  let transform: Transform | undefined
  let tools = new Map<string, ToolDefinition>()
  let cleanup: Plugin.Cleanup | undefined
  let retired: Promise<void> = Promise.resolve()
  let running: Promise<void> | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let lastReload: number | undefined
  let installed = false
  const isDisposed = () => status === "disposed"
  const isActive = () => status === "active"
  const registrations: Array<{ dispose(): Promise<void> }> = []
  const eventController = new AbortController()
  const blocked = (key: string, event: any) => {
    if (key === "tool.execute.after") return failClosedAfterCallback()(event)
    if (key === "permission.evaluate") {
      event.effect = "deny"
      event.message = FAIL_CLOSED_MESSAGES.permission
      return
    }
    if (status === "lockdown") {
      const message = key.startsWith("session.")
        ? FAIL_CLOSED_MESSAGES.session
        : key.startsWith("shell.")
          ? FAIL_CLOSED_MESSAGES.shell
          : FAIL_CLOSED_MESSAGES.tool
      throw new Error(message)
    }
    throw new Error("Warden: Configuration changed or is reloading. Retry after configuration is active.")
  }
  const retire = () => {
    for (const cancel of shared.cancel.splice(0)) {
      try { cancel() } catch { /* keep processing remaining cleanup */ }
    }
    const dispose = cleanup
    cleanup = undefined
    // Invoke immediately: request lifecycle cancellation precedes the next await.
    if (dispose) {
      try { retired = Promise.resolve(dispose()).catch(() => {}) } catch { /* cleanup is non-critical */ }
    }
  }
  const invalidate = () => {
    if (status === "disposed") return
    revision++
    status = "reloading"
    retire()
    // A fixed coalescing window cannot be extended indefinitely by save storms.
    if (!timer) {
      timer = setTimeout(() => {
        timer = undefined
        void reload()
      }, 150)
      timer.unref()
    }
  }
  const watcher = createConfigWatcher({ paths: configPaths(ctx.location.directory), onChange: invalidate })
  // One subscription survives transitions, so permission ownership and session
  // deletion cannot silently lose events while a generation is being rebuilt.
  void (async () => {
    for await (const event of ctx.event.subscribe({ signal: eventController.signal })) {
      const data = event.data as unknown as { sessionID?: string; info?: { id?: string } }
      const id = data?.sessionID ?? data?.info?.id
      if (id && event.type === "session.permissions") {
        const entry = shared.permissionOwnership.get(id)
        if (entry) {
          if (entry.pendingSelfEvents > 0) entry.pendingSelfEvents--
          else entry.ambiguous = true
        }
      }
      if (id && (event.type === "session.deleted" || event.type === "session.created")) {
        shared.stats.delete(id)
        shared.statsTouched.delete(id)
        shared.writtenFiles.delete(id)
        shared.permissionOwnership.delete(id)
        if (shared.latestSessionID === id) shared.latestSessionID = "__default__"
      }
      if (isActive()) shared.onEvent?.(event)
    }
  })().catch(() => {}).finally(() => {
    // Without lifecycle events we cannot prove ownership for subsequent removal.
    shared.ownershipReliable = false
    for (const entry of shared.permissionOwnership.values()) entry.ambiguous = true
  })
  const dispatch = async (key: string, event: any) => {
    watcher.check()
    const generation = revision
    if (status !== "active") return blocked(key, event)
    try {
      const callback = hooks.get(key)
      if (!callback) {
        if (optionalSessionKeys.has(key)) return
        return blocked(key, event)
      }
      await callback(event)
    } finally {
      watcher.check()
      if (generation !== revision || status !== "active") blocked(key, event)
    }
  }
  const draw: Transform = (editor) => {
    const next = new Map<string, ToolDefinition>()
    if (transform) transform({
      ...editor,
      remove(id) { next.delete(id); editor.remove(id) },
      add(definition) {
        next.set(definition.name, definition)
        editor.add({
          ...definition,
          async execute(input, context) {
            watcher.check()
            const generation = revision
            if (status !== "active") return blocked("tool.execute.before", {}) as never
            const current = tools.get(definition.name)
            if (!current) return blocked("tool.execute.before", {}) as never
            const result = await current.execute(input, context)
            watcher.check()
            if (generation !== revision || status !== "active") return blocked("tool.execute.before", {}) as never
            const isBriefDashboard = definition.name === "security_dashboard" &&
              (input as { mode?: unknown } | undefined)?.mode === "brief"
            if ((definition.name === "security_dashboard" && !isBriefDashboard) || definition.name === "security_config") {
              return { ...result, content: `${typeof result.content === "string" ? result.content : JSON.stringify(result.content)}\nConfig reload: ${status}; revision ${applied}; last applied ${lastReload ? new Date(lastReload).toISOString() : "startup"}\nPermission reconciliation pending: ${[...shared.permissionOwnership.values()].filter((entry) => entry.ambiguous).length}` }
            }
            return result
          },
        })
      },
    })
    tools = next
  }
  async function reload(): Promise<void> {
    if (!installed) return
    if (running) return running
    running = (async () => {
      while (status !== "disposed" && applied !== revision) {
        const generation = revision
        status = "reloading"
        retire()
        await retired
        if (isDisposed()) return
        const candidateHooks = new Map<string, Callback>()
        let candidateTransform: Transform | undefined
        const capture = (domain: keyof typeof surfaces) => async (name: string, callback: Callback) => {
          candidateHooks.set(`${domain}.${name}`, callback)
          return { dispose: async () => {} }
        }
        const candidateCtx = {
          ...ctx,
          session: { ...ctx.session, hook: capture("session") },
          permission: { ...ctx.permission, hook: capture("permission") },
          shell: { ...ctx.shell, hook: capture("shell") },
          tool: { ...ctx.tool, hook: capture("tool"), transform: async (callback: Transform) => {
            candidateTransform = callback
            return { dispose: async () => {} }
          } },
        } as Plugin.Context
        shared.ready = false
        shared.activate = []
        shared.cancel = []
        shared.onEvent = undefined
        let candidateCleanup: Plugin.Cleanup | undefined
        try {
          candidateCleanup = await build(candidateCtx, shared)
          watcher.check()
          if (generation !== revision || isDisposed()) {
            await candidateCleanup()
            continue
          }
          hooks = candidateHooks
          transform = shared.ready ? candidateTransform : undefined
          // Initial transform registration already replays; later changes must
          // invalidate the host's cached tool registry without reordering hooks.
          if (applied >= 0) await ctx.tool.reload()
          watcher.check()
          if (generation !== revision || isDisposed()) {
            await candidateCleanup()
            continue
          }
          cleanup = candidateCleanup
          applied = generation
          status = shared.ready ? "active" : "lockdown"
          if (status === "active") {
            // Old endpoint limits protect other plugin instances throughout
            // rebuilding, including failed candidates. Release only after commit.
            for (const hold of shared.queueHolds.splice(0)) hold.dispose()
            for (const activate of shared.activate.splice(0)) activate()
          }
          if (generation > 0) {
            lastReload = Date.now()
            console.info(`[warden] Configuration ${status}; revision ${generation}; temporary overrides and evaluation caches reset`)
          }
        } catch {
          try { await candidateCleanup?.() } catch { /* cleanup is non-critical */ }
          if (!isDisposed()) {
            status = "lockdown"
            applied = generation
            console.error("[warden] Configuration reload failed; lockdown active")
          }
        }
      }
    })().finally(() => { running = undefined })
    return running
  }
  try {
    // Install stable wrappers before constructing any runtime or reading config.
    let registrationFailed = false
    for (const [domain, names] of Object.entries(surfaces)) {
      for (const name of names) {
        const register = ctx[domain as keyof typeof surfaces].hook as (name: string, cb: Callback) => Promise<{ dispose(): Promise<void> }>
        try {
          registrations.push(await register(name, (event) => dispatch(`${domain}.${name}`, event)))
        } catch { registrationFailed = true }
      }
    }
    if (registrationFailed) {
      watcher.dispose()
      throw new Error("Warden: Hook registration failed")
    }
    const registerSession = ctx.session.hook as (name: string, cb: Callback) => Promise<{ dispose(): Promise<void> }>
    for (const name of optionalSessionSurfaces) {
      try {
        registrations.push(await registerSession(name, (event) => dispatch(`session.${name}`, event)))
      } catch {
        console.warn(`[warden] Optional lockdown hook session.${name} unavailable on this host; core hooks remain active`)
      }
    }
    installed = true
    await reload()
    registrations.push(await ctx.tool.transform(draw))
  } catch {
    status = "lockdown"
    installed = false
    watcher.dispose()
    retire()
    await retired
    console.error("[warden] Configuration runtime initialization failed; lockdown active")
  }
  return async () => {
    status = "disposed"
    eventController.abort()
    watcher.dispose()
    if (timer) clearTimeout(timer)
    retire()
    await retired
    await running
    for (const hold of shared.queueHolds.splice(0)) hold.dispose()
    for (const registration of registrations) {
      try { await registration?.dispose() } catch { /* host also disposes registrations */ }
    }
    shared.stats.clear()
    shared.statsTouched.clear()
    shared.writtenFiles.clear()
    shared.permissionOwnership.clear()
  }
}
