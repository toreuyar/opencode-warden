import { describe, expect, test } from "bun:test"
import { matchesIdPattern } from "../scripts/llm-harness-filter.js"

describe("LLM harness test ID filters", () => {
  test("matches any listed ID exactly and case-sensitively", () => {
    expect(matchesIdPattern("T1.1", ["C0.1", "T1.1"])).toBe(true)
    expect(matchesIdPattern("T1.10", ["T1.1"])).toBe(false)
    expect(matchesIdPattern("T1.1", ["t1.1"])).toBe(false)
    expect(matchesIdPattern("T1.1", [])).toBe(false)
  })

  test("anchors both ends while allowing empty and repeated wildcards", () => {
    expect(matchesIdPattern("T7.12", ["C0.1", "T7.*"])).toBe(true)
    expect(matchesIdPattern("XT7.12", ["T7.*"])).toBe(false)
    expect(matchesIdPattern("T7.12", ["*.1"])).toBe(false)
    expect(matchesIdPattern("T7.12", ["T**7.*2"])).toBe(true)
    expect(matchesIdPattern("T7.12", ["*"])).toBe(true)
  })

  test("requires ordered, non-overlapping literals", () => {
    expect(matchesIdPattern("abc", ["ab*bc"])).toBe(false)
    expect(matchesIdPattern("abc", ["a*bc*c"])).toBe(false)
    expect(matchesIdPattern("abc", ["*b*a*"])).toBe(false)
    expect(matchesIdPattern("abcbc", ["a*bc*bc"])).toBe(true)
  })

  test("treats regex punctuation literally even beside wildcards", () => {
    for (const char of ".+?^$()[]{}|\\") {
      expect(matchesIdPattern(`T${char}7`, [`T${char}*`])).toBe(true)
      expect(matchesIdPattern("T7", [`T${char}*`])).toBe(false)
      expect(matchesIdPattern("TX7", [`T${char}*`])).toBe(false)
    }
  })
})
