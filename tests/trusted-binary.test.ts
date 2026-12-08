import { describe, expect, test } from "bun:test"
import { createHash } from "crypto"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { securityGuardConfigSchema } from "../src/config/schema.js"
import { extractExecutedFilePaths } from "../src/utils/script-detection.js"
import { checkTrustedBinary } from "../src/utils/trusted-binary.js"

describe("exact-path SHA-256 binary trust", () => {
  test("allows only the pinned bytes via a symlink, never a prefix or changed target", () => {
    const dir = mkdtempSync(join(tmpdir(), "warden-trusted-binary-"))
    const target = join(dir, "target")
    const replacement = join(dir, "replacement")
    const link = join(dir, "llama-server")
    const lookalike = join(dir, "llama-server-test")
    const bytes = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x01])
    const digest = createHash("sha256").update(bytes).digest("hex")
    try {
      writeFileSync(target, bytes)
      writeFileSync(replacement, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]))
      writeFileSync(lookalike, bytes)
      chmodSync(target, 0o755)
      chmodSync(replacement, 0o755)
      chmodSync(lookalike, 0o755)
      symlinkSync(target, link)
      const entries = [{ path: link, sha256: digest }]

      expect(checkTrustedBinary(link, entries)).toBe("trusted")
      expect(checkTrustedBinary(lookalike, entries)).toBe("not-listed")
      expect(checkTrustedBinary(link, [{ path: link, sha256: "0".repeat(64) }])).toBe("rejected")
      writeFileSync(target, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x03]))
      expect(checkTrustedBinary(link, entries)).toBe("rejected")
      writeFileSync(target, bytes)
      chmodSync(target, 0o644)
      expect(checkTrustedBinary(link, entries)).toBe("rejected")
      chmodSync(target, 0o755)
      rmSync(link)
      symlinkSync(replacement, link)
      expect(checkTrustedBinary(link, entries)).toBe("rejected")
      rmSync(link)
      expect(checkTrustedBinary(link, entries)).toBe("rejected")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("resolves a pinned bare command in PATH order, but not an unpinned name", () => {
    const dir = mkdtempSync(join(tmpdir(), "warden-trusted-path-"))
    const shadow = join(dir, "shadow")
    const trusted = join(dir, "trusted")
    const name = "warden-test-executable"
    const oldPath = process.env.PATH
    try {
      for (const location of [shadow, trusted]) {
        mkdirSync(location)
        writeFileSync(join(location, name), Buffer.from([0x7f, 0x45, 0x4c, 0x46]))
        chmodSync(join(location, name), 0o755)
      }
      process.env.PATH = `${shadow}:${trusted}`
      const entry = { path: join(trusted, name) }
      expect(extractExecutedFilePaths(`${name} --version`, [], [entry])).toEqual([join(shadow, name)])
      expect(extractExecutedFilePaths(`${name} --version`, [])).toEqual([])
    } finally {
      if (oldPath === undefined) delete process.env.PATH
      else process.env.PATH = oldPath
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("rejects malformed, relative and duplicate entries at configuration load", () => {
    const entry = { path: "/opt/bin/llama-server", sha256: "a".repeat(64) }
    const parse = (entries: unknown[]) =>
      securityGuardConfigSchema.safeParse({ indirectExecution: { trustedBinaries: entries } }).success
    expect(parse([entry])).toBe(true)
    expect(parse([{ ...entry, path: "llama-server" }])).toBe(false)
    expect(parse([{ ...entry, path: "/opt/bin/../bin/llama-server" }])).toBe(false)
    expect(parse([{ ...entry, sha256: "not-a-hash" }])).toBe(false)
    expect(parse([entry, entry])).toBe(false)
  })
})
