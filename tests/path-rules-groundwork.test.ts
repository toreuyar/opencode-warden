import { describe, expect, mock, test } from "bun:test"
import { DEFAULT_CONFIG } from "../src/config/defaults.js"
import { pathRulesSchema } from "../src/config/path-rules-schema.js"
import { createPathReview } from "../src/hooks/path-review.js"
import type { PathRules } from "../src/types.js"
import { composePathRuleSources, matchPathRule, matchPathRuleSources, staticPathRuleDenial } from "../src/utils/path-rules.js"

describe("static path review opt-in", () => {
  const call = { sessionID: "session", messageID: "message", id: "call", agent: "build" } as
    Parameters<ReturnType<typeof createPathReview>["approve"]>[0]
  const signal = new AbortController().signal

  test.each([DEFAULT_CONFIG.interactive, false])("does not assert with interactive=%s", async (interactive) => {
    const assert = mock(async () => {})
    const permission = { assert, reply: mock(async () => {}) } as unknown as Parameters<typeof createPathReview>[0]
    await expect(createPathReview(permission, "2.3.2", interactive)
      .approve(call, ["read", "test.txt"], signal, "review")).rejects.toThrow("interactive is false")
    expect(assert).not.toHaveBeenCalled()
  })

  test("interactive true permits the assertion but does not approve an auto-allow", async () => {
    const assert = mock(async () => {})
    const permission = { assert, reply: mock(async () => {}) } as unknown as Parameters<typeof createPathReview>[0]
    await expect(createPathReview(permission, "2.3.2", true)
      .approve(call, ["read", "test.txt"], signal, "review")).rejects.toThrow("not granted verified same-call approval")
    expect(assert).toHaveBeenCalledTimes(1)
  })
})

describe("draft path-rules shape", () => {
  test("preserves explicit values and omissions without filling in a policy", () => {
    const rules: PathRules = {
      "**/private/**": { read: "ask", write: "block" },
      "/project/docs/preview": { read: "allow" },
      "./empty": {},
    }
    expect(pathRulesSchema.parse(rules)).toEqual(rules)
    expect(pathRulesSchema.parse({})).toEqual({})
  })

  test.each([
    [],
    { "": { read: "block" } },
    { "   ": { read: "block" } },
    { "/a\0b": { read: "block" } },
    { "/some/path": { excute: "block" } },
    { "/some/path": { read: "deny" } },
    { "/some/path": { write: false } },
    { "/some/path": null },
    { "0": { read: "block" } },
    { "4294967294": { read: "block" } },
    JSON.parse('{"__proto__":{"read":"block"}}'),
  ].map((input) => [input]))("rejects malformed maps or rules: %j", (input) => {
    expect(pathRulesSchema.safeParse(input).success).toBe(false)
  })

  test.each(["allow", "block", "ask"])("rejects execute: %s even beside a valid action", (execute) => {
    expect(pathRulesSchema.safeParse({ "/some/path": { read: "allow", execute } }).success).toBe(false)
  })
})

describe("draft ordered path-rule matching", () => {
  const path = "/project/private/public.txt"
  const broad = "/project/private/**"

  test("preserves source order through JSON parsing and validation", () => {
    const rules = pathRulesSchema.parse(JSON.parse(`{
      "/project/private/10": {"read":"allow"},
      "**/10": {"read":"ask"},
      "/project/private/**": {"read":"block"},
      "4294967295": {"read":"block"},
      "01": {"read":"block"}
    }`))
    expect(Object.keys(rules)).toEqual(["/project/private/10", "**/10", broad, "4294967295", "01"])
    expect(matchPathRule(rules, ["/project/private/10"], "read")).toEqual({
      kind: "action", selector: "/project/private/10", action: "allow",
    })
  })

  test("a generic selector declared first beats a more specific one", () => {
    expect(matchPathRule({ [broad]: { read: "ask" }, [path]: { read: "block" } }, [path], "read")).toEqual({
      kind: "action", selector: broad, action: "ask",
    })
    expect(matchPathRule({ [path]: { read: "block" }, [broad]: { read: "ask" } }, [path], "read")).toEqual({
      kind: "action", selector: path, action: "block",
    })
  })

  test("uses selector order even when different candidates matched", () => {
    const real = "/canonical/same.txt"
    const lexical = "/lexical/same.txt"
    const rules = pathRulesSchema.parse({ [real]: { write: "block" }, [lexical]: { write: "ask" } })
    expect(matchPathRule(rules, [lexical, real], "write")).toEqual({
      kind: "action", selector: real, action: "block",
    })
  })

  test("skips an omitted mode but reports omission if no selector decides", () => {
    const rules = pathRulesSchema.parse({ [path]: { read: "allow" }, [broad]: { write: "block" } })
    expect(matchPathRule(rules, [path], "write")).toEqual({ kind: "action", selector: broad, action: "block" })
    expect(matchPathRule(rules, [path], "read")).toEqual({ kind: "action", selector: path, action: "allow" })
    expect(matchPathRule({ [path]: {} }, [path], "read")).toEqual({ kind: "missing-action", selector: path })
  })

  test("distinguishes no matching selector from a missing action", () => {
    expect(matchPathRule({ [broad]: { read: "block" } }, ["/project/public.txt"], "read")).toEqual({ kind: "no-match" })
    expect(matchPathRule({ [broad]: { read: "block" } }, [], "read")).toEqual({ kind: "no-match" })
    expect(matchPathRule({}, [path], "read")).toEqual({ kind: "no-match" })
  })

  test("composes project before global without merging duplicate selectors or adding built-ins", () => {
    const layers = composePathRuleSources({
      global: { [broad]: { read: "block", write: "block" }, "/global.txt": { read: "ask" } },
      project: { [path]: { read: "allow" }, [broad]: { read: "ask" } },
    })
    expect(layers).toEqual([
      { source: "project", entries: [[path, { read: "allow" }], [broad, { read: "ask" }]] },
      { source: "global", entries: [[broad, { read: "block", write: "block" }], ["/global.txt", { read: "ask" }]] },
    ])
    expect(matchPathRuleSources(layers, [path], "read")).toEqual({
      kind: "action", source: "project", selector: path, action: "allow",
    })
    expect(matchPathRuleSources(layers, ["/project/private/other"], "write")).toEqual({
      kind: "action", source: "global", selector: broad, action: "block",
    })
    expect(matchPathRuleSources(layers, ["/global.txt"], "read")).toEqual({
      kind: "action", source: "global", selector: "/global.txt", action: "ask",
    })
    expect(matchPathRuleSources(layers, ["/project/.env"], "read")).toEqual({ kind: "no-match" })
  })

  test("only block and unverified ask are static denials, not permission effects", () => {
    const layers = composePathRuleSources({
      project: { [path]: { read: "allow" }, "/review": { read: "ask" } },
      global: { [broad]: { write: "block" } },
    })
    expect(staticPathRuleDenial(matchPathRuleSources(layers, [path], "read"))).toBeUndefined()
    expect(staticPathRuleDenial(matchPathRuleSources(layers, [path], "write"))).toBe("block")
    expect(staticPathRuleDenial(matchPathRuleSources(layers, ["/review"], "read"))).toBe("approval-unavailable")
    const omission = matchPathRuleSources(layers, ["/review"], "write")
    expect(omission).toEqual({ kind: "missing-action", source: "project", selector: "/review" })
    expect(staticPathRuleDenial(omission)).toBeUndefined()
    expect(staticPathRuleDenial(matchPathRuleSources(layers, ["/unmatched"], "read"))).toBeUndefined()
  })
})
