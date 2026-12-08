import { describe, expect, test } from "bun:test"
import { createPathReview } from "../src/hooks/path-review.js"
import type { PermissionEvaluationEvent } from "../src/hooks/v2-adapters.js"

describe("one Warden assertion per invocation", () => {
  test("identical arguments require fresh replies; native permissions retain their own effects", async () => {
    type Permission = Parameters<typeof createPathReview>[0]
    type Call = Parameters<ReturnType<typeof createPathReview>["approve"]>[0]
    const requests: string[] = []
    let decision = "once"
    const review = createPathReview({
      assert: async (request: Parameters<Permission["assert"]>[0]) => {
        const event = { ...request, effect: "allow" } as PermissionEvaluationEvent
        expect(review.permissionHook(event)).toBe(true)
        expect(event.effect).toBe("ask")
        expect(request.save).toEqual([])
        const id = `request-${requests.length}`
        requests.push(id)
        review.onEvent("permission.asked", { ...request, id })
        review.onEvent("permission.replied", { sessionID: request.sessionID, requestID: id, reply: decision })
      },
      reply: async () => {},
    } as unknown as Permission, "2.3.2", true)
    const call = { sessionID: "session", messageID: "message", id: "call-1", agent: "build" } as Call
    const args = ["shell"]
    await review.approve(call, args, new AbortController().signal, "Review this call")
    for (const effect of ["allow", "ask", "deny"] as const) {
      const host = { sessionID: call.sessionID, source: { type: "tool", id: call.id, messageID: call.messageID },
        action: "shell", resources: ["echo ordinary"], effect }
      expect(review.permissionHook(host)).toBe(false)
      expect(host.effect).toBe(effect)
    }
    decision = "reject"
    await expect(review.approve({ ...call, id: "call-2" as Call["id"] }, args, new AbortController().signal, "Review this call"))
      .rejects.toThrow("not granted")
    expect(requests).toHaveLength(2)
  })
})
