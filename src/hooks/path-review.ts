import { AsyncLocalStorage } from "node:async_hooks"
import { randomUUID } from "node:crypto"
import type { Plugin } from "@opencode/plugin"
import type { PermissionEvaluationEvent } from "./v2-adapters.js"

const MARKER = "wardenPathReview"
const ACTION = "warden_tool_review"
const LIMIT = 64
const TIMEOUT_MS = 120_000

type NativePermission = Plugin.Context["permission"]
type Assertion = Parameters<NativePermission["assert"]>[0]
type ReviewCall = Pick<Assertion, "sessionID" | "agent"> & { messageID: string; id: string }

interface PendingReview {
  call: ReviewCall
  action: typeof ACTION
  resources: readonly string[]
  marker: string
  signal: AbortSignal
  askedByWarden: boolean
  message: string
  requestID?: string
  settle(approved: boolean): void
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? value as Record<string, unknown> : {}
}

function matches(review: PendingReview, event: Record<string, unknown>): boolean {
  const source = record(event.source)
  return event.sessionID === review.call.sessionID && event.action === review.action &&
    source.type === "tool" && source.messageID === review.call.messageID && source.id === review.call.id &&
    record(event.metadata)[MARKER] === review.marker &&
    Array.isArray(event.resources) && event.resources.length === review.resources.length &&
    review.resources.every((resource, index) => resource === (event.resources as unknown[])[index])
}

export function createPathReview(
  permission: NativePermission,
  version: string,
  interactive: boolean,
) {
  const owned = new AsyncLocalStorage<PendingReview>()
  const pending = new Map<string, PendingReview>()
  // This is the currently probed host, including save:[] handling and native
  // event payloads. Do not infer the protocol from the existence of assert.
  const supported = version === "2.3.2" && typeof permission.assert === "function" && typeof permission.reply === "function"

  function permissionHook(event: PermissionEvaluationEvent): boolean {
    const review = owned.getStore()
    if (event.action !== ACTION) return false
    if (!review || pending.get(review.marker) !== review || review.signal.aborted ||
        review.askedByWarden || !matches(review, record(event)) ||
        event.agent !== review.call.agent) {
      event.effect = "deny"
      event.message = "Warden: No current tool review owns this permission request."
    } else if (event.effect !== "deny") {
      event.effect = "ask"
      event.message = review.message
      review.askedByWarden = true
    }
    return true
  }

  function onEvent(type: unknown, data: unknown): void {
    const event = record(data)
    if (type === "permission.asked") {
      const marker = record(event.metadata)[MARKER]
      if (typeof marker !== "string") return
      const review = pending.get(marker)
      if (!review || !review.askedByWarden || !matches(review, event)) return
      if (review.requestID || typeof event.id !== "string" || !Array.isArray(event.save) || event.save.length !== 0) {
        review.settle(false)
        return
      }
      review.requestID = event.id
    } else if (type === "permission.replied") {
      for (const review of pending.values()) {
        if (review.requestID && review.requestID === event.requestID && review.call.sessionID === event.sessionID) {
          review.settle(event.reply === "once")
          break
        }
      }
    }
  }

  async function approve(
    call: ReviewCall,
    resources: readonly string[],
    lifecycle: AbortSignal,
    message: string,
  ): Promise<void> {
    if (!interactive) throw new Error("Warden: Tool review denied because interactive is false.")
    if (!supported || lifecycle.aborted || !call.sessionID || !call.messageID || !call.id || !call.agent || pending.size >= LIMIT) {
      throw new Error("Warden: Verified same-call approval is unavailable.")
    }
    const signal = AbortSignal.any([lifecycle, AbortSignal.timeout(TIMEOUT_MS)])
    let settle!: (approved: boolean) => void
    const evidence = new Promise<boolean>((resolve) => { settle = resolve })
    const review: PendingReview = {
      call, message, action: ACTION, resources,
      marker: randomUUID(), signal, askedByWarden: false, settle,
    }
    const abort = () => settle(false)
    signal.addEventListener("abort", abort, { once: true })
    pending.set(review.marker, review)
    let approved = false
    try {
      if (signal.aborted) throw new Error()
      const assertion = owned.run(review, () => permission.assert({
        sessionID: call.sessionID, agent: call.agent,
        source: { type: "tool", messageID: call.messageID, id: call.id },
        action: review.action, resources: [...review.resources], save: [], metadata: { [MARKER]: review.marker },
      })).then(() => {
        if (!review.askedByWarden || signal.aborted) throw new Error()
      })
      await Promise.all([assertion, evidence.then((value) => { if (!value) throw new Error() })])
      if (signal.aborted || !review.requestID) throw new Error()
      approved = true
    } catch {
      throw new Error("Warden: Tool call was not granted verified same-call approval.")
    } finally {
      pending.delete(review.marker)
      signal.removeEventListener("abort", abort)
      if (!approved && review.requestID) {
        // Best effort: the host may already have settled it. A late reply
        // cannot release the boundary after this review has been retired.
        const requestID = review.requestID as Parameters<NativePermission["reply"]>[0]["requestID"]
        void Promise.resolve().then(() => permission.reply({ sessionID: call.sessionID, requestID, decision: "reject" })).catch(() => {})
      }
    }
  }

  return { approve, permissionHook, onEvent }
}
