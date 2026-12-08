import { resolve } from "node:path"
import type { PathAccessMode, PathRuleLayer } from "../types.js"
import { matchPathRuleSources, staticPathRuleDenial } from "../utils/path-rules.js"
import { extractFileTargets, extractRemoteFilePathsFromArgs, getPathCandidates, isDynamicPathTarget, toAbsolutePath } from "../utils/paths.js"
import { canonicalToolName } from "../utils/tool-compat.js"
import { resolveShellCwd } from "./shell-backstop.js"
import type { PermissionEvaluationEvent } from "./v2-adapters.js"

type Target = { path: string; mode: PathAccessMode; host?: string }
const FILE_TOOLS = new Set(["read", "write", "edit", "patch", "glob", "grep"])
const BLOCKED = "Warden: Path access is blocked by static path policy."
const NO_APPROVAL = "Warden: Verified same-call path approval is unavailable on this surface."
const DYNAMIC = "Warden: A dynamic shell path cannot be verified by static path policy."

export function createStaticPathPolicy(
  layers: readonly PathRuleLayer[],
  projectDir: string,
) {
  const hasRules = layers.some(({ entries }) => entries.length > 0)
  // Input provenance only: which path requirements belong to a live tool
  // invocation. Never stores commands, approval replies or a permission effect.
  type Call = { sessionID: string; messageID: string; id: string; agent?: string; tool: string }
  const key = (session: string, message: string, id: string) => JSON.stringify([session, message, id])
  const inputs = new Map<string, { agent?: string; tool: string; paths: Set<string>; signal: AbortSignal; expires: number }>()

  function track(call: Call, paths: ReadonlyMap<string, string>, signal: AbortSignal) {
    if (!paths.size) return
    for (const [id, input] of inputs) if (input.signal.aborted || input.expires <= Date.now()) inputs.delete(id)
    const id = key(call.sessionID, call.messageID, call.id)
    if (inputs.has(id) || inputs.size >= 256) throw new Error(NO_APPROVAL)
    inputs.set(id, { agent: call.agent, tool: canonicalToolName(call.tool), paths: new Set(paths.keys()), signal, expires: Date.now() + 120_000 })
  }
  function forget(call: Call) { inputs.delete(key(call.sessionID, call.messageID, call.id)) }

  function candidates(target: Target, cwd: string): string[] {
    // A remote path must not be resolved through this machine's files or cwd.
    return target.host ? [target.path] : getPathCandidates(target.path, target.mode, cwd)
  }

  function decisions(targets: readonly Target[], cwd: string, shell: boolean) {
    const asks = new Map<string, string>()
    for (const target of targets) {
      if (hasRules && shell && isDynamicPathTarget(target.path)) return { reason: DYNAMIC, asks }
      const paths = candidates(target, cwd)
      const denial = staticPathRuleDenial(matchPathRuleSources(layers, paths, target.mode))
      if (denial === "block") return { reason: BLOCKED, asks }
      if (denial === "approval-unavailable") {
        // Lexical/absolute/realpath candidates can differ for symlink aliases.
        // Include all resolved candidates, while tolerating a relative resource
        // being spelled as an absolute path by the host permission hook.
        const path = target.host ? `${target.host}:${target.path}` : toAbsolutePath(target.path, cwd)
        const canonicalKey = target.host ? JSON.stringify([target.mode, target.host, paths]) :
          JSON.stringify([target.mode, getPathCandidates(path, target.mode, cwd).sort()])
        asks.set(canonicalKey, `${target.mode} ${JSON.stringify(path)}`)
      }
    }
    return { asks }
  }

  function targets(tool: string, args: Record<string, unknown>): Target[] {
    const result: Target[] = extractFileTargets(tool, args)
    if (tool === "shell") result.push(...extractRemoteFilePathsFromArgs(tool, args))
    if (result.length === 0 && (tool === "glob" || tool === "grep")) result.push({ path: projectDir, mode: "read" })
    return result
  }

  function collect(toolName: string, args: Record<string, unknown>) {
    const tool = canonicalToolName(toolName)
    if (!hasRules || (!FILE_TOOLS.has(tool) && tool !== "shell")) return new Map<string, string>()
    const cwd = tool === "shell" ? resolveShellCwd(projectDir, args.workdir) : projectDir
    const { reason, asks } = decisions(targets(tool, args), cwd, tool === "shell")
    if (reason) throw new Error(reason)
    return asks
  }

  function permissionBefore(event: PermissionEvaluationEvent): boolean {
    const tool = canonicalToolName(event.action)
    if (!hasRules || (!FILE_TOOLS.has(tool) && tool !== "shell")) return false
    const args = event.metadata ?? {}
    const source = event.source
    const input = source?.type === "tool" && source.messageID && source.id
      ? inputs.get(key(event.sessionID, source.messageID, source.id)) : undefined
    const sameInput = input && !input.signal.aborted && input.expires > Date.now() && input.agent === event.agent &&
      (input.tool === tool || (tool === "edit" && ["write", "patch"].includes(input.tool))) ? input : undefined
    const all = targets(tool, args)
    for (const resource of event.resources) {
      if (!resource) continue
      if (tool === "shell") all.push(...targets(tool, { command: resource }))
      else if (!(sameInput && (tool === "glob" || tool === "grep"))) {
        all.push({ path: resource, mode: tool === "write" || tool === "edit" || tool === "patch" ? "write" : "read" })
      }
    }
    const cwd = tool === "shell" ? resolveShellCwd(projectDir, args.workdir) : projectDir
    const { reason, asks } = decisions(all, cwd, tool === "shell")
    if (reason || [...asks.keys()].some((key) => !sameInput?.paths.has(key))) {
      event.effect = "deny"
      event.message = reason ?? NO_APPROVAL
      return true
    }
    // Never set allow or overwrite an existing host deny.
    return false
  }

  function shellBefore(command: string, cwd: string) {
    if (!hasRules) return
    const { reason, asks } = decisions(targets("shell", { command }), resolveShellCwd(projectDir, cwd), true)
    if (reason || asks.size) throw new Error(reason ?? NO_APPROVAL)
  }

  return {
    collect,
    track,
    forget,
    permissionBefore,
    shellBefore,
    hideGlobResult: (path: string, cwd?: string) =>
      !!staticPathRuleDenial(matchPathRuleSources(layers, getPathCandidates(path, "read", resolve(projectDir, cwd ?? ".")), "read")),
  }
}
