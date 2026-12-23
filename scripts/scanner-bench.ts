// Linux: bun scripts/scanner-bench.ts > results.jsonl
import { readFileSync } from "node:fs"
import { AuditLogger } from "../src/audit/index.js"
import { DEFAULT_CONFIG as config } from "../src/config/defaults.js"
import { createDetectionEngine, DetectionEngine } from "../src/detection/index.js"
import { createOutboundSanitizer } from "../src/hooks/outbound-sanitizer.js"

const rows = {
  yaml: "---\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  color: blue\n",
  json: '{"item":"blue","count":42,"enabled":true},',
  logs: "14:21:35 INFO demo GET /catalog/items?page=4 status=200 elapsed=13ms\n",
  source: "function display(items) { return items.map(item => item.label) }\n",
  base64: Buffer.from("sample text for encoding").toString("base64"),
  dense: `demo sk-proj-${"fake".repeat(8)} ghp_${"demo".repeat(10)}\n`,
}
type Fixture = keyof typeof rows
const sizes = [102400, ...[1, 5, 10, 50].map(n => n * 1048576)]
const modes = ["engine", "patterns", "outbound", "concurrent"] as const
type Mode = typeof modes[number]

async function measure(mode: Mode, name: Fixture, bytes: number) {
  const row = rows[name]
  const body = row.repeat(Math.floor((bytes - 2) / row.length))
  const text = (name === "json" ? `[${body.slice(0, -1)}]` : body)
    .padEnd(bytes, name === "base64" ? "A" : " ")
  const engine = createDetectionEngine(config)
  const sanitize = createOutboundSanitizer({
    engine, config, policyText: "Demo policy", diagnosticLogger: null,
    auditLogger: new AuditLogger({ ...config.audit, enabled: false }),
  })
  const patterns = engine.getPatterns().map(p => ({ id: p.id, scanner: new DetectionEngine([p]) }))
  engine.scan(row)
  text.charCodeAt(bytes - 1)
  const times: Record<string, number> = {}
  let matches = 0
  const tick = new Promise<number>(resolve => setTimeout(() => resolve(performance.now()), 1))
  const start = performance.now()
  if (mode === "patterns") {
    for (const { id, scanner } of patterns) {
      const before = performance.now()
      matches += scanner.scan(text).matches.length
      times[id] = performance.now() - before
    }
  } else if (mode === "outbound") {
    for (let i = 0; i < 3; i++) {
      const part = { type: "text", text }
      await sanitize({
        sessionID: "bench", system: [],
        messages: [
          { role: "user", content: [{ type: "text", text: "Review this example" }] },
          { role: "assistant", content: [part] },
        ],
      })
      if (name === "dense" && part.text === text) throw Error("Expected outbound redaction")
    }
  } else if (mode === "concurrent") {
    await Promise.all([1, 2, 3].map(() => Promise.resolve().then(() => {
      matches += engine.scan(text).matches.length
    })))
  } else {
    matches = engine.scan(text).matches.length
  }
  const ms = performance.now() - start
  const lagMs = Math.max(0, (await tick) - start - 1)
  console.log(JSON.stringify({
    ms, lagMs, peakKiB: process.resourceUsage().maxRSS,
    matches: mode === "outbound" ? undefined : matches,
    times: mode === "patterns" ? times : undefined,
  }))
}

async function run() {
  const deadline = performance.now() + 90000
  const stopped = new Set<string>()
  const cpu = readFileSync("/proc/self/status", "utf8").match(/Cpus_allowed_list:\s*(\d+)/)![1]
  for (const bytes of sizes) {
    for (const mode of modes) {
      for (const name of Object.keys(rows) as Fixture[]) {
        if (mode === "patterns" && bytes > sizes[1]) continue
        if ((mode === "outbound" || mode === "concurrent") && name !== "logs" && name !== "dense") continue
        const key = `${mode}:${name}`
        if (stopped.has(key)) continue
        const remaining = deadline - performance.now()
        if (remaining <= 0) return console.error("Total time budget reached")
        const child = Bun.spawn([
          "nice", "-n", "10", "taskset", "-c", cpu, "prlimit", "--cpu=5",
          process.execPath, import.meta.path, "child", mode, name, String(bytes),
        ], { stdout: "pipe", stderr: "inherit" })
        let error = ""
        const kill = (reason: string) => {
          error = reason
          child.kill("SIGKILL")
        }
        const timeout = setTimeout(() => kill("wall"), Math.min(6000, remaining))
        // RLIMIT_DATA distorts Bun regex timings; monitor resident memory instead.
        const monitor = setInterval(() => {
          try {
            const status = readFileSync(`/proc/${child.pid}/status`, "utf8")
            if (Number(status.match(/VmRSS:\s*(\d+)/)?.[1]) > 384 * 1024) kill("rss")
          } catch { /* process exited */ }
        }, 20)
        const [code, output] = await Promise.all([child.exited, new Response(child.stdout).text()])
        clearTimeout(timeout)
        clearInterval(monitor)
        const result = code === 0 && output ? JSON.parse(output) : { error: error || child.signalCode || code }
        const stop = result.error != null || result.ms > 900 || result.peakKiB > 192 * 1024
        if (stop) stopped.add(key)
        console.log(JSON.stringify({ bun: Bun.version, mode, name, bytes, ...result, stop }))
      }
    }
  }
}

if (process.argv[2] === "child") {
  await measure(process.argv[3] as Mode, process.argv[4] as Fixture, Number(process.argv[5]))
} else {
  await run()
}
