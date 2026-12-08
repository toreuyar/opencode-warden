import { createHash } from "crypto"
import { closeSync, fstatSync, openSync, readSync, statSync } from "fs"
import type { TrustedBinary } from "../types.js"

export type TrustedBinaryResult = "not-listed" | "trusted" | "rejected"

/**
 * Trust only this exact command path with these exact bytes, checked for every
 * invocation. The path may be a symlink (e.g. a Homebrew bin link); openSync
 * follows it and the digest covers its target. This is a pre-execution check,
 * not an atomic guarantee about what a later shell process will execute.
 */
export function checkTrustedBinary(
  filePath: string,
  trustedBinaries: TrustedBinary[],
): TrustedBinaryResult {
  const entries = trustedBinaries.filter((entry) => entry.path === filePath)
  if (entries.length === 0) return "not-listed"
  if (entries.length !== 1) return "rejected"

  let fd: number | undefined
  try {
    fd = openSync(filePath, "r")
    const before = fstatSync(fd)
    if (!before.isFile() || before.size === 0 || (before.mode & 0o111) === 0) {
      return "rejected"
    }

    const hash = createHash("sha256")
    const buffer = Buffer.allocUnsafe(64 * 1024)
    let count: number
    while ((count = readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      hash.update(buffer.subarray(0, count))
    }

    // Catch changes during the read and a retargeted symlink before approval.
    const after = fstatSync(fd)
    const atPath = statSync(filePath)
    if (
      before.dev !== after.dev || before.ino !== after.ino ||
      before.size !== after.size || before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs ||
      after.dev !== atPath.dev || after.ino !== atPath.ino ||
      after.size !== atPath.size || after.mtimeMs !== atPath.mtimeMs ||
      after.ctimeMs !== atPath.ctimeMs
    ) {
      return "rejected"
    }
    return hash.digest("hex") === entries[0].sha256 ? "trusted" : "rejected"
  } catch {
    return "rejected"
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}
