import { describe, expect, test } from "bun:test"
import { parseRuntimeVersion, runtimeCompatibilityWarning } from "../src/index.js"

describe("runtime version parsing", () => {
  test("accepts surrounding whitespace and preserves permissive single-line suffixes", () => {
    for (const version of [
      "\t v02.01.003 \r\n",
      "2.1.3-rc.1+build.7   \n",
      "v2.1.3+local build\u00a0",
      "2.1.3-",
      "2.1.3+",
    ]) {
      expect(parseRuntimeVersion(version)).toEqual({ major: 2, minor: 1, patch: 3 })
    }
  })

  test("rejects malformed versions without issuing an advisory", () => {
    for (const version of [" ", "V2.0.17", "2.0", "2.0.17.1", "2.0.17 -rc", "2.0.17+build   \nmore"]) {
      expect(parseRuntimeVersion(version)).toBeNull()
      expect(runtimeCompatibilityWarning(version)).toBeNull()
    }
  })

  test("uses the numeric core for both advisory thresholds", () => {
    expect(runtimeCompatibilityWarning(" v2.0.17+local ")).toContain("below the supported runtime floor")
    expect(runtimeCompatibilityWarning("\t2.0.18-rc.1\n")).toContain("meets the supported runtime floor")
    expect(runtimeCompatibilityWarning("v2.0.28+build ")).toContain("older untyped")
    expect(runtimeCompatibilityWarning(" v2.0.29-rc.1 ")).toBeNull()
  })
})
