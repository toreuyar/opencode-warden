import { describe, expect, test } from "bun:test"
import { extractRemoteFilePathsFromArgs, isRedactionExempt } from "../src/utils/paths.js"
import { isRemoteCommand, parseSshCommand } from "../src/utils/ssh.js"

describe("remote host matching", () => {
  test("SSH and SFTP preserve dotted names and permissive host aliases", () => {
    expect(parseSshCommand("ssh ops.user@web-1.example.org uptime")).toMatchObject({
      user: "ops.user", host: "web-1.example.org", innerCommand: "uptime",
    })
    expect(parseSshCommand("sftp build_node..lab.")?.host).toBe("build_node..lab.")
    expect(parseSshCommand("ssh ops@@web.example.org")).toBeNull()
  })

  for (const tool of ["scp", "rsync"]) {
    test(`${tool} preserves host scope, path colons and access modes`, () => {
      const host = "web-1.example.org"
      const path = "/data/report:latest"
      const remote = `ops.user@${host}:${path}`
      const upload = `${tool} local ${remote}`
      expect(isRemoteCommand(upload)).toBe(true)
      if (tool === "scp") {
        expect(parseSshCommand(upload)).toMatchObject({ user: "ops.user", host, scpDirection: "upload" })
      }
      const targets = extractRemoteFilePathsFromArgs("shell", { command: upload })
      expect(targets).toEqual([{ host, path, mode: "write" }])
      expect(isRedactionExempt(path, [`host:${host}:${path}`], targets[0])).toBe(true)
      expect(isRedactionExempt(path, [`host:other.example.org:${path}`, path], targets[0])).toBe(false)
      expect(extractRemoteFilePathsFromArgs("bash", { command: `${tool} ${host}:${path} local` }))
        .toEqual([{ host, path, mode: "read" }])
    })

    test(`${tool} recognizes an empty remote path without inventing a file target`, () => {
      const command = `${tool} local web.example.org:`
      expect(isRemoteCommand(command)).toBe(true)
      expect(extractRemoteFilePathsFromArgs("shell", { command })).toEqual([])
      expect(isRemoteCommand(`${tool} local ./web.example.org:file`)).toBe(false)
    })
  }
})
