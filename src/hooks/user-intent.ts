import type { SafetyIntentContext, SafetyIntentSource } from "../types.js"
import { boundIntent, UNAVAILABLE_INTENT } from "../llm/intent-context.js"
import { currentLlmRequest } from "../llm/request-context.js"
import { canonicalToolName } from "../utils/tool-compat.js"

interface IntentLookup {
  sessionID: string
  messageID?: string
  callID?: string
  tool?: string
  permissionAction?: string
}

interface IntentDeps {
  hostVersion?: string
  maxContextChars: number
  sessionInfo(id: string, signal: AbortSignal): Promise<unknown>
  sessionContext(id: string, signal: AbortSignal): Promise<unknown>
}

const MAX_ADMISSIONS = 1024
const ADMISSION_TTL_MS = 15 * 60_000
const LOOKUP_MS = 250
const MAX_WINDOW = 512
const record = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined

/** No host parent pointer is exposed. Use only the probed ordered context,
 * the exact running assistant/tool record, and a fresh local admission ID. */
export function createUserIntentResolver(deps: IntentDeps) {
  const admissions = new Map<string, { sessionID: string; expires: number }>()
  const key = (session: string, message: string) => JSON.stringify([session, message])

  function admit(sessionID: string, messageID: string): void {
    if (deps.hostVersion !== "2.3.2" || !sessionID || !messageID) return
    admissions.set(key(sessionID, messageID), { sessionID, expires: Date.now() + ADMISSION_TTL_MS })
    for (const [id, entry] of admissions) {
      if (entry.expires <= Date.now() || admissions.size > MAX_ADMISSIONS) admissions.delete(id)
    }
  }

  function forget(sessionID: string): void {
    for (const [id, entry] of admissions) if (entry.sessionID === sessionID) admissions.delete(id)
  }

  function select(lookup: IntentLookup, raw: unknown): SafetyIntentContext {
    if (!Array.isArray(raw) || raw.length > MAX_WINDOW) return UNAVAILABLE_INTENT
    const matches = raw.flatMap((entry, i) => record(entry)?.id === lookup.messageID ? [i] : [])
    if (matches.length !== 1) return UNAVAILABLE_INTENT
    const assistant = record(raw[matches[0]])
    if (assistant?.type !== "assistant" || !Array.isArray(assistant.content)) return UNAVAILABLE_INTENT
    const call = assistant.content.map(record).filter((part) => part?.type === "tool" && part.id === lookup.callID)
    if (call.length !== 1 || record(call[0]?.state)?.status !== "running" ||
        (lookup.tool !== undefined && call[0]?.name !== lookup.tool)) return UNAVAILABLE_INTENT
    if (lookup.permissionAction !== undefined) {
      const tool = call[0]?.name
      const action = canonicalToolName(lookup.permissionAction)
      if (typeof tool !== "string" || (canonicalToolName(tool) !== action &&
          !(action === "edit" && (tool === "write" || tool === "patch")))) return UNAVAILABLE_INTENT
    }

    // Later records (including queued and steering inputs) are never candidates.
    // Continue across assistant steps only; synthetic inputs, compactions,
    // idle boundaries, unknown records, and multiple adjacent users are not
    // sufficient proof of a user turn on this host.
    for (let i = matches[0] - 1; i >= 0; i--) {
      const entry = record(raw[i])
      if (entry?.type === "assistant") continue
      if (entry?.type !== "user" || typeof entry.id !== "string" ||
          record(raw[i - 1])?.type === "user" ||
          raw.filter((item) => record(item)?.id === entry.id).length !== 1) return UNAVAILABLE_INTENT
      const admission = admissions.get(key(lookup.sessionID, entry.id))
      if (!admission || admission.expires <= Date.now()) return UNAVAILABLE_INTENT
      const attachments = [entry.files, entry.agents, entry.skills].some((parts) => Array.isArray(parts) && parts.length)
        ? "not-supplied" as const : "none" as const
      return typeof entry.text === "string"
        ? boundIntent(entry.text, attachments, deps.maxContextChars)
        : { status: "unavailable", attachments }
    }
    return UNAVAILABLE_INTENT
  }

  function source(lookup: IntentLookup, signal: AbortSignal): SafetyIntentSource {
    // Only an in-flight tool hook can share this promise (e.g. file and tool
    // evaluation). Admissions retain identifiers only, never text or digests.
    let pending: Promise<SafetyIntentContext> | undefined
    return () => pending ??= resolve()

    async function resolve(): Promise<SafetyIntentContext> {
      if (deps.hostVersion !== "2.3.2" || signal.aborted || !lookup.messageID || !lookup.callID ||
          ![...admissions.values()].some(({ sessionID, expires }) => sessionID === lookup.sessionID && expires > Date.now())) {
        return UNAVAILABLE_INTENT
      }
      const evaluation = currentLlmRequest()
      const budget = evaluation ? Math.min(LOOKUP_MS, evaluation.deadline - Date.now() - 50) : LOOKUP_MS
      if (budget <= 0 || evaluation?.signal.aborted) return UNAVAILABLE_INTENT
      const scoped = AbortSignal.any([signal, ...(evaluation ? [evaluation.signal] : []), AbortSignal.timeout(budget)])
      const unavailable = () => UNAVAILABLE_INTENT
      let abort: (() => void) | undefined
      try {
        return await Promise.race([
          new Promise<SafetyIntentContext>((resolve) => {
            abort = () => resolve(UNAVAILABLE_INTENT)
            scoped.addEventListener("abort", abort, { once: true })
            if (scoped.aborted) abort()
          }),
          (async () => {
            const info = record(await deps.sessionInfo(lookup.sessionID, scoped))
            if (scoped.aborted || info?.id !== lookup.sessionID || info.parentID != null) return UNAVAILABLE_INTENT
            const history = await deps.sessionContext(lookup.sessionID, scoped)
            return scoped.aborted ? UNAVAILABLE_INTENT : select(lookup, history)
          })().catch(unavailable),
        ])
      } finally {
        if (abort) scoped.removeEventListener("abort", abort)
      }
    }
  }

  return { admit, forget, source }
}
