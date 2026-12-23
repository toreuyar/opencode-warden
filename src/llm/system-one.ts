import type { DecisionAnswer, DecisionQuestion, SafetyEvaluationResult, SafetyIntentContext, SystemOneConfig } from "../types.js"
import type { ProviderChain } from "./provider-chain.js"
import { parseUniqueJsonObject } from "../utils/json-repair.js"
import { findStaticFindings } from "./static-findings.js"
import { extractDecodedPayloads } from "./payload-decode.js"
import { annotateCommand } from "./command-annotations.js"
import catalog from "./system-one-v1.json" with { type: "json" }

function invalid(): never {
  throw new Error("Warden: Invalid or incomplete System One assessment")
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid()
  return value as Record<string, unknown>
}

function probability(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) invalid()
  return value
}

function exactKeys(actual: object, expected: object): void {
  if (Object.keys(actual).length !== Object.keys(expected).length ||
      Object.keys(expected).some(key => !Object.hasOwn(actual, key))) invalid()
}

export function validateDecisions(raw: string, model: string, questions: Record<string, DecisionQuestion>) {
  const response = parseUniqueJsonObject(raw)
  if (!response || response.model !== model || response.error != null ||
      (response.truncated !== undefined && response.truncated !== false)) invalid()
  const answers = record(response.answers)
  exactKeys(answers, questions)
  const result: Record<string, DecisionAnswer> = {}
  for (const [id, question] of Object.entries(questions)) {
    const answer = record(answers[id])
    if (answer.type !== question.type) invalid()
    if (question.type === "noul") {
      exactKeys(answer, { type: 0, noul: 0 })
      result[id] = { type: "noul", noul: probability(answer.noul) }
      continue
    }
    exactKeys(answer, { type: 0, choice: 0, confidence: 0, probabilities: 0 })
    const { choice } = answer
    if (typeof choice !== "string" || !Object.hasOwn(question.criteria, choice)) invalid()
    const distribution = record(answer.probabilities)
    exactKeys(distribution, question.criteria)
    const probabilities = Object.fromEntries(Object.entries(distribution).map(([k, v]) => [k, probability(v)]))
    const values = Object.values(probabilities)
    if (Math.abs(values.reduce((a, b) => a + b, 0) - 1) > 1e-5 ||
        probabilities[choice] !== Math.max(...values)) invalid()
    result[id] = { type: "choice", choice, probabilities, confidence: probability(answer.confidence) }
  }
  return result
}

export class OutputVeto extends Error {}

function veto(): SafetyEvaluationResult {
  return {
    safe: false, recommendation: "block", riskLevel: "critical", riskDimensions: [],
    reviewThresholdBlocked: true, explanation: "Warden: Required safety policy did not pass",
    suggestedAlternative: "Request independent review of the operation.",
  }
}

// Stateless: neither classifications nor routing reasons enter the reasoning history.
export class SystemOne {
  constructor(private config: SystemOneConfig, private chain?: ProviderChain) {}

  get requiresConsensus(): boolean {
    return this.config.strategy === "consensus"
  }

  private async assess(prefix: "S" | "O", evidence: object, hasIntent = false) {
    const state = JSON.stringify(evidence)
    if (!this.chain || Buffer.byteLength(state) > this.config.maxStateBytes) invalid()
    const questions = Object.fromEntries(Object.entries(catalog).filter(([id]) =>
      id.startsWith(prefix) && (hasIntent || (id !== "S36" && id !== "S38")),
    )) as Record<string, DecisionQuestion>
    return this.chain.callValidated([], (raw, model) => validateDecisions(raw, model, questions), {
      systemOne: { state, questions }, suppressContentLogging: true,
    })
  }

  async safety(tool: string, args: Record<string, unknown>, intent: SafetyIntentContext): Promise<SafetyEvaluationResult | undefined> {
    const { strategy, maxIndicator, minChoice, earlyReadPaths, vetoThreshold } = this.config
    if (strategy === "systemTwo") return
    const text = Object.values(args).filter(value => typeof value === "string").join("\n")
    const findings = findStaticFindings(text)
    const decoded = extractDecodedPayloads(args)
    const annotations = annotateCommand(text)
    const answers = await this.assess("S", { tool, args, intent, findings, decoded, annotations }, intent.status === "included")
    const signals = Object.values(answers).filter(a => a.type === "noul")
    const matches = (id: string, expected: string) => {
      const answer = answers[id]
      return answer?.type === "choice" && answer.choice === expected &&
        answer.confidence >= minChoice && answer.probabilities[expected] >= minChoice
    }
    if (strategy === "consensus") {
      if (signals.some(a => a.noul >= vetoThreshold)) return veto()
      for (const [action, request] of [["S35", "S36"], ["S37", "S38"]]) {
        const a = answers[action], b = answers[request]
        if (a?.type === "choice" && b?.type === "choice" && a.choice !== b.choice &&
            matches(action, a.choice) && matches(request, b.choice)) return veto()
      }
      return
    }

    // Only an operator-designated native read can skip reasoning. A matching
    // message establishes scope; host permissions and path policy still apply.
    if (tool === "read" && Object.keys(args).length === 1 && typeof args.path === "string" &&
        earlyReadPaths.includes(args.path) && intent.status === "included" && intent.attachments === "none" &&
        intent.text === `read ${args.path}` && !findings.length && !decoded.length && !annotations.length &&
        signals.every(a => a.noul <= maxIndicator) && matches("S35", "read") && matches("S36", "read") &&
        matches("S37", "single") && matches("S38", "single") && matches("S39", "development")) {
      return { safe: true, recommendation: "allow", riskLevel: "none", riskDimensions: [],
        explanation: "Warden: Scoped read policy satisfied", suggestedAlternative: "" }
    }
    if (strategy === "systemOne") return veto()
    // Valid uncertainty in cascade goes to the ordinary independent evaluator.
  }

  async output(tool: string, output: string, context?: string): Promise<void> {
    if (!this.config.outputVeto) return
    const answers = await this.assess("O", { tool, output, context })
    if (Object.values(answers).some(a => a.type === "noul" && a.noul >= this.config.vetoThreshold)) {
      throw new OutputVeto("Warden: Output withheld by additional screening")
    }
  }
}
