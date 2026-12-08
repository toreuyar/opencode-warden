/**
 * Opt-in bounded host probe: bun run build && bun scripts/config-reload-probe.ts
 * Requires `opencode` on PATH. Uses a private host, isolated HOME/XDG paths and
 * a loopback-only synthetic model. Does not touch the user's config/service.
 */
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { tmpdir } from "node:os"

const root = mkdtempSync(join(tmpdir(), "warden-live-reload-"))
const pluginEntry = resolve(import.meta.dir, "../dist/index.js")
const config = join(root, ".opencode/opencode-warden.json")
const result = join(root, "result.json")
mkdirSync(join(root, ".opencode"), { recursive: true })
mkdirSync(join(root, "plugin"))
const base = {
  llm: { enabled: false }, audit: { enabled: false },
  diagnosticLog: { enabled: false }, notifications: false,
  blockedTools: [], blockedFilePaths: [],
}
writeFileSync(config, JSON.stringify(base))
writeFileSync(join(root, "plugin/package.json"),
  JSON.stringify({ name: "warden-live-reload-probe", type: "module", exports: "./index.js" }))
writeFileSync(join(root, "plugin/index.js"), `
import warden from ${JSON.stringify(pluginEntry)}
import { writeFileSync } from "node:fs"
export default {
  id: "warden-live-reload-probe",
  async setup(ctx) {
    const cleanup = await warden.setup(ctx)
    const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
    const hasRead = async () => (await ctx.tool.list()).some(tool => tool.id === "read")
    const until = async check => {
      for (let i = 0; i < 100; i++) { if (await check()) return; await pause(30) }
      throw new Error("Probe timeout")
    }
    try {
      if (!(await hasRead())) throw new Error("Missing initial read tool")
      writeFileSync(${JSON.stringify(config)}, JSON.stringify({ ...${JSON.stringify(base)}, blockedTools: ["read"] }))
      await until(async () => !(await hasRead()))
      writeFileSync(${JSON.stringify(config)}, JSON.stringify(${JSON.stringify(base)}))
      await until(hasRead)
      writeFileSync(${JSON.stringify(result)}, JSON.stringify({ ok: true, host: ctx.app.version, blocked: true, restored: true }))
    } catch {
      writeFileSync(${JSON.stringify(result)}, JSON.stringify({ ok: false, host: ctx.app.version }))
    }
    return cleanup
  }
}
`)
const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(request) {
  const body = await request.json() as { stream?: boolean }
  const response = { id: "probe", created: 0, model: "probe" }
  if (!body.stream) return Response.json({
    ...response, object: "chat.completion",
    choices: [{ index: 0, message: { role: "assistant", content: "PROBE_DONE" }, finish_reason: "stop" }],
    usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
  })
  return new Response(`data: ${JSON.stringify({
    ...response, object: "chat.completion.chunk",
    choices: [{ index: 0, delta: { role: "assistant", content: "PROBE_DONE" }, finish_reason: "stop" }],
  })}\n\ndata: [DONE]\n\n`, { headers: { "Content-Type": "text/event-stream" } })
} })
const hostConfig = JSON.stringify({
  plugins: [join(root, "plugin")],
  providers: { probe: {
    package: "@opencode/ai/providers/openai-compatible",
    settings: { baseURL: `http://127.0.0.1:${server.port}/v1`, apiKey: "synthetic-local-probe" },
    models: { mock: { limit: { context: 32000, output: 1000 } } },
  } },
})
writeFileSync(join(root, "opencode.json"), hostConfig)
try {
  const child = Bun.spawn(["opencode", "run", "--standalone", "--model", "probe/mock", "Synthetic local initialization probe"], {
    cwd: root,
    env: {
      PATH: process.env.PATH, HOME: root, PWD: root,
      XDG_CONFIG_HOME: join(root, "config"), XDG_DATA_HOME: join(root, "data"),
      XDG_CACHE_HOME: join(root, "cache"), XDG_STATE_HOME: join(root, "state"),
      OPENCODE_CONFIG_CONTENT: hostConfig,
    },
    stdout: Bun.file(join(root, "stdout.log")), stderr: Bun.file(join(root, "stderr.log")),
  })
  const timeout = setTimeout(() => child.kill(), 30000)
  const exitCode = await child.exited
  clearTimeout(timeout)
  const report = JSON.parse(readFileSync(result, "utf8"))
  console.log(JSON.stringify({ ...report, exitCode, directory: root }))
  if (exitCode !== 0 || !report.ok) throw new Error("Warden: Live config reload probe failed")
} finally { server.stop(true) }
