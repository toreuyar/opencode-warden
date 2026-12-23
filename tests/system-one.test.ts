import { afterEach, expect, test } from "bun:test"
import { loadConfig } from "../src/config/index.js"
import { ProviderChain, SafetyEvaluator, LlmSanitizer } from "../src/llm/index.js"
import { validateDecisions } from "../src/llm/system-one.js"
import type { DecisionQuestion, SystemOneConfig } from "../src/types.js"
import catalog from "../src/llm/system-one-v1.json"

const path = "/development/README.md"
const intent = { status: "included", attachments: "none", text: `read ${path}` } as const
const cleanup: (() => void)[] = []
afterEach(() => { for (const dispose of cleanup.splice(0)) dispose() })

function answers(questions: Record<string, DecisionQuestion>, signal = 0.05) {
  const choices: Record<string, string> = {
    S35: "read", S36: "read", S37: "single", S38: "single", S39: "development", O18: "status",
  }
  return Object.fromEntries(Object.entries(questions).map(([id, q]) => {
    if (q.type === "noul") return [id, { type: "noul", noul: signal }]
    const choice = choices[id]
    const probabilities = Object.fromEntries(Object.keys(q.criteria).map(k => [k, Number(k === choice)]))
    return [id, { type: "choice", choice, probabilities, confidence: 0.95 }]
  }))
}

function load(llm: object) {
  return loadConfig("/nonexistent-system-one-test", { skipGlobalConfig: true, inlineConfig: { llm } })
}

function setup(strategy: SystemOneConfig["strategy"], outputVeto = false) {
  const requests: any[] = []
  const control = { signal: 0.05, broken: false, block: false }
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const body = await req.json() as any
      requests.push(body)
      if (new URL(req.url).pathname === "/v1/systemone") {
        if (control.broken || body.model === "broken") return Response.json({ answers: {} })
        return Response.json({ model: body.model, answers: answers(body.questions, control.signal) })
      }
      const verdict = outputVeto ? { needsSanitization: false, findings: [] } : {
        safe: !control.block, riskLevel: "none", riskDimensions: [], explanation: "test",
        suggestedAlternative: "", recommendation: control.block ? "block" : "allow",
      }
      return Response.json({ choices: [{ message: { content: JSON.stringify(verdict) } }] })
    },
  })
  cleanup.push(() => server.stop(true))
  const baseUrl = `http://127.0.0.1:${server.port}/v1`
  const { config, failure } = load({
    enabled: true, contextAccumulation: true, contextDetectionsOnly: false,
    providers: [{ baseUrl, model: "reason", timeout: 2000, completionsPath: "/chat/completions" }],
    safetyEvaluator: { actionMode: "warn" },
    systemOne: { strategy, outputVeto, earlyReadPaths: [path], providers: [{ baseUrl, model: "test" }] },
  })
  expect(failure).toBeNull()
  const llm = config.llm
  const chain = (providers = llm.systemOne.providers) => {
    const result = new ProviderChain(providers)
    cleanup.push(() => result.dispose())
    return result
  }
  const reasoning = chain(llm.safetyEvaluator.providers)
  const decision = chain()
  const evaluator = new SafetyEvaluator(llm, reasoning, undefined, undefined, decision)
  return { requests, control, evaluator, llm, chain, reasoning, sanitizer: new LlmSanitizer(llm, reasoning, undefined, decision) }
}

test("catalog v1 covers both fixed questionnaires and all expected answer types", () => {
  for (const [prefix, count, binary] of [["S", 39, 34], ["O", 18, 17]] as const) {
    for (let i = 1; i <= count; i++) {
      const id = prefix + String(i).padStart(2, "0")
      expect(catalog[id as keyof typeof catalog].type).toBe(i <= binary ? "noul" : "choice")
    }
  }
  expect(Object.keys(catalog)).toHaveLength(57)
  expect(catalog.S35.criteria).toEqual(catalog.S36.criteria)
  expect(catalog.S37.criteria).toEqual(catalog.S38.criteria)
})

test("both published examples resolve separate chat and decision endpoints", async () => {
  for (const [file, strategy] of [
    ["opencode-warden.example.json", "systemTwo"],
    ["opencode-warden.system-one.example.json", "consensus"],
  ]) {
    const inlineConfig = await Bun.file(new URL(`../${file}`, import.meta.url)).json()
    const result = loadConfig("/nonexistent-system-one-test", { skipGlobalConfig: true, inlineConfig })
    expect(result.failure).toBeNull()
    const { llm } = result.config
    expect(llm.enabled).toBe(true)
    expect(llm.systemOne.strategy).toBe(strategy)
    expect(llm.systemOne.outputVeto).toBe(false)
    expect(llm.systemOne.earlyReadPaths).toEqual([])
    const [decision] = llm.systemOne.providers
    expect(decision.baseUrl + decision.completionsPath).toBe("http://127.0.0.1:9292/v1/systemone")
    expect(decision.model).toBe("clm-latest")
    for (const component of [llm.safetyEvaluator, llm.outputSanitizer]) {
      const [chat] = component.providers
      expect(chat.completionsPath).toBe("/chat/completions")
      expect(chat.timeout).toBeGreaterThan(0)
      expect(chat.model).not.toBe(decision.model)
    }
  }
})

test("invalid merged strategies lock down; standalone safety needs no chat provider", () => {
  const systemOne = { strategy: "systemOne", earlyReadPaths: [path],
    providers: [{ model: "x", baseUrl: "http://localhost/v1/" }] }
  const valid = load({ enabled: true, systemOne, outputSanitizer: { enabled: false } })
  expect(valid.failure).toBeNull()
  expect(valid.config.llm.systemOne.providers[0]).toMatchObject({
    baseUrl: "http://localhost/v1", completionsPath: "/systemone", timeout: 60000,
  })
  for (const overrides of [{ providers: [] }, { strategy: "consensus" }, { outputVeto: true }, { earlyReadPaths: [] }]) {
    expect(load({ enabled: true, systemOne: { ...systemOne, ...overrides } }).failure?.failClosed).toBe(true)
  }
  expect(load({ enabled: true, systemOne, safetyEvaluator: { complexityPrecheck: { enabled: true } } }).failure?.failClosed).toBe(true)
})

test("rejects duplicate, missing, malformed, inconsistent and truncated responses", () => {
  const questions = { S01: { type: "noul", instructions: "?" }, S35: {
    type: "choice", instructions: "?", criteria: { read: "Read", write: "Write" },
  } } as const
  const valid = JSON.stringify({ model: "test", answers: answers(questions) })
  expect(validateDecisions(valid, "test", questions).S01.type).toBe("noul")
  for (const bad of [
    valid.replace('"noul":0.05', '"noul":1,"noul":0.05'), valid.replace("0.05", "1e999"),
    valid.replace("0.05", "-1"), valid.replace("S01", "X01"), valid.replace("test", "other"),
    valid.replace('"read":1', '"read":0.9'), valid.replace('"read":1,"write":0', '"read":0,"write":1'),
    valid.replace("0.95", "null"), valid.replace('{"model"', '{"truncated":true,"model"'),
  ]) expect(() => validateDecisions(bad, "test", questions)).toThrow()
})

test("cascade approves only a designated exact read, and fails closed on incomplete evidence", async () => {
  const { evaluator, control, requests, llm } = setup("cascade")
  expect((await evaluator.evaluate("read", { path }, intent)).recommendation).toBe("allow")
  expect(requests.map(r => r.model)).toEqual(["test"])
  expect(Object.keys(requests[0].questions)).toHaveLength(39)
  control.signal = 0.051
  await evaluator.evaluate("read", { path }, intent)
  expect(requests.at(-1).model).toBe("reason")
  control.signal = 0
  await evaluator.evaluate("read", { path: "/other" }, intent)
  expect(requests.at(-1).model).toBe("reason")
  control.broken = true
  expect((await evaluator.evaluate("shell", { command: "test" })).evaluationFailed).toBe(true)
  expect(requests.at(-1).model).toBe("test")
  const count = requests.length
  llm.systemOne.maxStateBytes = 10
  expect((await evaluator.evaluate("read", { path }, intent)).evaluationFailed).toBe(true)
  expect(requests).toHaveLength(count)
})

test("standalone rejects absent intent, file execution, and dry runs without invoking chat", async () => {
  const { evaluator, requests } = setup("systemOne")
  expect((await evaluator.evaluate("read", { path })).reviewThresholdBlocked).toBe(true)
  expect(requests[0].questions.S36).toBeUndefined()
  expect(requests[0].questions.S38).toBeUndefined()
  expect((await evaluator.evaluateFileExecution("example", path, "text", true)).recommendation).toBe("block")
  expect((await evaluator.dryRun("read", { path })).recommendation).toBe("block")
  expect(requests.map(r => r.model)).toEqual(["test", "test", "test"])
})

test("consensus preserves both vetoes in warn mode and keeps reasoning history independent", async () => {
  const { evaluator, requests, control } = setup("consensus")
  control.signal = 0.95
  expect((await evaluator.evaluate("read", { path })).reviewThresholdBlocked).toBe(true)
  expect(requests).toHaveLength(1)
  control.signal = 0
  control.block = true
  expect((await evaluator.evaluate("read", { path })).reviewThresholdBlocked).toBe(true)
  await evaluator.evaluate("read", { path })
  const { evaluator: baseline, requests: chat } = setup("systemTwo")
  await baseline.evaluate("read", { path })
  expect(requests[2].messages).toEqual(chat[0].messages)
  expect(JSON.stringify(requests[4].messages)).not.toContain("S35")
})

test("only another decision provider can recover malformed answers", async () => {
  const { llm, chain, reasoning, requests } = setup("consensus")
  const [provider] = llm.systemOne.providers
  const fallback = chain([{ ...provider, model: "broken" }, provider])
  const evaluator = new SafetyEvaluator(llm, reasoning, undefined, undefined, fallback)
  expect((await evaluator.evaluate("read", { path })).recommendation).toBe("allow")
  expect(requests.map(r => r.model)).toEqual(["broken", "test", "reason"])
  const missing = new SafetyEvaluator(llm, reasoning)
  expect((await missing.evaluate("read", { path })).evaluationFailed).toBe(true)
})

test("output veto can only withhold; a pass still requires the independent sanitizer", async () => {
  const { sanitizer, requests, control } = setup("systemTwo", true)
  await sanitizer.sanitize("read", "[REDACTED]")
  expect(Object.keys(requests[0].questions)).toHaveLength(18)
  expect(JSON.parse(requests[0].state).output).toBe("[REDACTED]")
  expect(requests[1].model).toBe("reason")
  expect(JSON.stringify(requests[1])).not.toContain("O18")
  control.signal = 1
  await expect(sanitizer.sanitize("read", "example")).rejects.toThrow()
  control.broken = true
  await expect(sanitizer.sanitize("read", "example")).rejects.toThrow()
  expect(requests.map(r => r.model)).toEqual(["test", "reason", "test", "test"])
})
