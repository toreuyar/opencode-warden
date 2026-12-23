import type { DetectionEngine } from "../detection/engine.js"
import { ProviderOverloadError } from "../llm/request-queue.js"
import { LlmRequestError } from "../llm/request-context.js"
import { OutputVeto } from "../llm/system-one.js"
import type { AuditLogger } from "../audit/index.js"
import type { SessionStats } from "../audit/session-stats.js"
import type { LlmSanitizer } from "../llm/index.js"
import type { OutputTriageEvaluator } from "../llm/output-triage.js"
import type { OutputTextTriageEvaluator } from "../llm/output-text-triage.js"
import type { LlmSanitizeFinding } from "../types.js"
import type { DiagnosticLogger } from "../audit/diagnostic-logger.js"
import type {
  SecurityGuardConfig,
  PluginClient,
  ToastState,
  PatternCategory,
} from "../types.js"
import {
  stripSudo,
  hasDangerousMetachars,
  isPipedCommandSafe,
  matchesCommandPrefix,
} from "../utils/command-patterns.js"
import { isBlockedPath, isRedactionExempt, extractFileTargets, extractRemoteFilePathsFromArgs } from "../utils/paths.js"
import { canonicalToolName, isToolInList } from "../utils/tool-compat.js"
import { isRemoteCommand } from "../utils/ssh.js"

interface OutputRedactorDeps {
  engine: DetectionEngine
  config: SecurityGuardConfig
  auditLogger: AuditLogger
  projectDir?: string
  sessionStats?: SessionStats
  client: PluginClient
  llmSanitizer?: LlmSanitizer | null
  outputTriage: OutputTriageEvaluator | null
  outputTextTriage: OutputTextTriageEvaluator | null
  toastState?: ToastState
  diagnosticLogger: DiagnosticLogger | null
  hideGlobResult?: (path: string, cwd?: string) => boolean
  getSessionState?: (sessionID: string) => {
    sessionStats: SessionStats
    llmSanitizer: LlmSanitizer | null
    toastState: ToastState
  }
}

interface RedactionResult {
  redacted: string
  totalReplacements: number
  hasMismatch: boolean
  mismatchDetails: string[]
}

function applyRedactions(text: string, findings: LlmSanitizeFinding[]): RedactionResult {
  let redacted = text
  let totalReplacements = 0
  let hasMismatch = false
  const mismatchDetails: string[] = []

  for (const finding of findings) {
    // Count actual occurrences via indexOf loop
    let actualCount = 0
    let searchPos = 0
    while (true) {
      const idx = redacted.indexOf(finding.sensitive, searchPos)
      if (idx === -1) break
      actualCount++
      searchPos = idx + finding.sensitive.length
    }

    if (actualCount === 0) {
      // Hallucination: LLM reported a string that doesn't exist in text
      hasMismatch = true
      mismatchDetails.push(
        `Hallucination: "${finding.sensitive.substring(0, 20)}..." (category=${finding.category}) not found in output`,
      )
      continue
    }

    if (actualCount !== finding.occurrences) {
      // Miscount: LLM reported wrong occurrence count
      hasMismatch = true
      mismatchDetails.push(
        `Miscount: "${finding.sensitive.substring(0, 20)}..." (category=${finding.category}) reported=${finding.occurrences} actual=${actualCount}`,
      )
    }

    // Replace all occurrences of the sensitive string
    redacted = redacted.replaceAll(finding.sensitive, "[REDACTED]")
    totalReplacements += actualCount
  }

  return { redacted, totalReplacements, hasMismatch, mismatchDetails }
}

function canToast(state: ToastState): boolean {
  const now = Date.now()
  if (now - state.lastToastTime < state.minInterval) return false
  state.lastToastTime = now
  return true
}

export function createOutputRedactor(deps: OutputRedactorDeps) {
  const {
    engine,
    config,
    auditLogger,
    projectDir,
    client,
    outputTriage,
    outputTextTriage,
    diagnosticLogger,
    getSessionState,
  } = deps

  const getState = (sessionID: string) => {
    if (getSessionState) return getSessionState(sessionID)
    if (!deps.sessionStats || !deps.toastState) {
      throw new Error("Warden: output redactor session state is not configured")
    }
    return {
      sessionStats: deps.sessionStats,
      llmSanitizer: deps.llmSanitizer ?? null,
      toastState: deps.toastState,
    }
  }

  const outputBypassPrefixes = config.llm.outputSanitizer.bypassedCommands

  /**
   * Check if a shell command's output can bypass LLM sanitization.
   * Accepts both V2 `shell` and legacy `bash` names. Uses the same
   * sudo-stripping and pipe-chain logic as the safety evaluator, but with the
   * output sanitizer's own bypass list.
   */
  function isOutputBypassed(tool: string, args?: Record<string, unknown>): boolean {
    if (canonicalToolName(tool) !== "shell") return false
    const rawCommand = typeof args?.command === "string" ? args.command : ""
    if (!rawCommand) return false

    const command = stripSudo(rawCommand)
    if (hasDangerousMetachars(command)) return false

    // Simple prefix match (no pipes)
    if (!command.includes("|")) {
      return outputBypassPrefixes.some((prefix) =>
        matchesCommandPrefix(command, prefix),
      )
    }

    // Pipe chain: first segment must match bypass prefix, rest must be safe pipe targets
    // Pass empty compiled patterns array — output bypass only uses prefix matching
    return isPipedCommandSafe(command, outputBypassPrefixes, [])
  }

  return async (
    input: { tool: string; sessionID: string; callID: string; args?: Record<string, unknown> },
    output: { output: string; title: string; metadata: Record<string, unknown> },
  ) => {
    const hookStart = Date.now()
    const { sessionStats, llmSanitizer, toastState } = getState(input.sessionID)
    const outputLen = typeof output.output === "string" ? output.output.length : 0
    diagnosticLogger?.hookStart("output-redactor", input.tool, input.callID, input.sessionID, { outputLength: outputLen })

    const debugLog = config.llm.debug
      ? (msg: string) => {
          client.app.log({
            body: { service: "warden", level: "info", message: msg },
          }).catch(() => {})
        }
      : undefined

    const outputActionMode = config.llm.outputSanitizer.actionMode
    const canonicalTool = canonicalToolName(input.tool)

    if (deps.hideGlobResult && canonicalTool === "glob" && output.output) {
      const cwd = typeof input.args?.path === "string" ? input.args.path : undefined
      output.output = output.output.split("\n").filter((line) => !line.trim() || !deps.hideGlobResult!(line.trim(), cwd)).join("\n")
    }

    // Skip excluded tools (alias-aware: excluded "shell" also excludes legacy "bash")
    if (isToolInList(input.tool, config.excludedTools)) {
      debugLog?.(`Output hook: tool=${input.tool} → SKIPPED (excluded)`)
      diagnosticLogger?.hookEnd("output-redactor", input.tool, input.callID, Date.now() - hookStart, { outcome: "skipped", reason: "excluded tool" })
      return
    }

    // SSH-only mode: skip all non-remote commands
    if (config.sshOnlyMode) {
      if (canonicalTool === "shell") {
        const command = typeof input.args?.command === "string" ? input.args.command : ""
        if (!isRemoteCommand(command)) {
          debugLog?.(`Output hook: tool=${input.tool} → SKIPPED (sshOnlyMode: not a remote command)`)
          diagnosticLogger?.hookEnd("output-redactor", input.tool, input.callID, Date.now() - hookStart, { outcome: "skipped", reason: "sshOnlyMode: not a remote command" })
          return
        }
      } else {
        debugLog?.(`Output hook: tool=${input.tool} → SKIPPED (sshOnlyMode: non-shell tool)`)
        diagnosticLogger?.hookEnd("output-redactor", input.tool, input.callID, Date.now() - hookStart, { outcome: "skipped", reason: "sshOnlyMode: non-shell tool" })
        return
      }
    }

    // Glob output filtering: strip blocked paths from glob results
    if (canonicalTool === "glob" && typeof output.output === "string" && output.output.length > 0) {
      const lines = output.output.split("\n")
      const filtered: string[] = []
      let strippedCount = 0
      for (const line of lines) {
        const trimmed = line.trim()
        if (trimmed && isBlockedPath(trimmed, config.blockedFilePaths, config.whitelistedPaths, projectDir)) {
          strippedCount++
        } else {
          filtered.push(line)
        }
      }
      if (strippedCount > 0) {
        output.output = filtered.join("\n")
        diagnosticLogger?.step("output-redactor", `Glob filter: stripped ${strippedCount} blocked path(s)`)
      }
    }

    // Redaction exemption: skip regex + LLM redaction when reading from an
    // exempt path so users can read back source files that legitimately contain
    // API keys. File blocking has already run in input-sanitizer; this only
    // skips secret redaction.
    //
    // Covers:
    //   - `read`/`glob`/`grep` reading a local exempt path (V2 `path` or legacy
    //     `filePath`)
    //   - shell reading local exempt paths via `cat`/`head`/`tail`/`<`
    //   - shell downloading from a remote exempt path via SSH/SCP/rsync/rclone
    //
    // Also short-circuited when redactionEnabled is false (global kill switch).
    const redactionGloballyDisabled = !config.redactionEnabled

    // Collect all read targets this call touches, then check exemption. A
    // path-based exemption is all-or-nothing for multi-target commands because
    // merged shell output cannot be attributed back to individual files.
    const readTargets: Array<{ path: string; host?: string }> = extractFileTargets(
      input.tool,
      input.args ?? {},
    )
      .filter((target) => target.mode === "read")
      .map((target) => ({ path: target.path }))
    if (canonicalTool === "shell" && input.args && typeof input.args.command === "string") {
      for (const { host, path, mode } of extractRemoteFilePathsFromArgs(input.tool, input.args)) {
        if (mode === "read") readTargets.push({ path, host })
      }
    }

    const exemptedTarget = readTargets.find((t) =>
      isRedactionExempt(t.path, config.redactionExemptPaths, { cwd: projectDir, host: t.host }),
    )
    const pathExempt = readTargets.length > 0 && readTargets.every((t) =>
      isRedactionExempt(t.path, config.redactionExemptPaths, { cwd: projectDir, host: t.host }),
    )
    const redactionExempt = redactionGloballyDisabled || pathExempt

    if (redactionExempt) {
      const reason = redactionGloballyDisabled
        ? "Redaction disabled (redactionEnabled=false)"
        : exemptedTarget!.host
          ? `Redaction exempt (path matches redactionExemptPaths): [${exemptedTarget!.host}]${exemptedTarget!.path}`
          : `Redaction exempt (path matches redactionExemptPaths): ${exemptedTarget!.path}`
      debugLog?.(`Output hook: tool=${input.tool} → ${reason}`)
      diagnosticLogger?.decision("output-redactor", input.tool, reason)
    }

    let totalDetections = 0
    const allDetectionCategories: PatternCategory[] = []

    // Pass 1: Regex detection (fast, deterministic) — skipped for exempt paths
    if (
      !redactionExempt &&
      typeof output.output === "string" &&
      output.output.length > 0
    ) {
      const result = engine.scan(output.output)
      if (result.hasDetections) {
        // In "pass" mode, don't redact — just count detections
        if (outputActionMode !== "pass") {
          output.output = result.redacted
        }
        totalDetections += result.matches.length

        const categoryMap = new Map<PatternCategory, number>()
        for (const match of result.matches) {
          categoryMap.set(
            match.category,
            (categoryMap.get(match.category) || 0) + 1,
          )
          allDetectionCategories.push(match.category)
        }
        for (const [cat, count] of categoryMap) {
          sessionStats.recordDetection(
            input.tool,
            cat,
            count,
            outputActionMode === "pass"
              ? `Detected ${count} secret(s) in output (pass mode — not redacted)`
              : `Redacted ${count} secret(s) in output`,
          )
        }
      }
    }

    // Scan title too — skipped for exempt paths (titles can leak filenames, but
    // the user has explicitly marked this path as exempt)
    if (!redactionExempt && typeof output.title === "string" && output.title.length > 0) {
      const titleResult = engine.scan(output.title)
      if (titleResult.hasDetections) {
        if (outputActionMode !== "pass") {
          output.title = titleResult.redacted
        }
        totalDetections += titleResult.matches.length
      }
    }

    diagnosticLogger?.step("output-redactor", `Regex scan: ${totalDetections} detections`)

    // Pass 2: LLM sanitization (context-aware, catches novel patterns)
    // Skip LLM entirely in "pass" mode — no redaction should occur.
    // Also skip when path is redaction-exempt.
    let llmDetections = 0
    let llmBlocked = false
    let vetoed = false

    // The sanitizer component is enabled for this tool when the LLM and output
    // sanitizer are enabled and this tool is in its configured list. If that is
    // true but the sanitizer instance is null, the plugin is misconfigured:
    // withhold the output (fail-closed). Explicitly disabled LLM/components are
    // deterministic-only and must not trigger outage blocking.
    const sanitizerComponentEnabled =
      config.llm.enabled &&
      config.llm.outputSanitizer.enabled &&
      isToolInList(input.tool, config.llm.outputSanitizer.tools ?? [])

    if (
      !redactionExempt &&
      outputActionMode !== "pass" &&
      sanitizerComponentEnabled &&
      !llmSanitizer
    ) {
      debugLog?.(
        `Output hook: tool=${input.tool} → output sanitizer enabled but unavailable — BLOCKING output for safety`,
      )
      diagnosticLogger?.decision("output-redactor", input.tool, "BLOCKED: output sanitizer enabled but unavailable")
      llmBlocked = true
      output.output = "[BLOCKED] Output sanitizer unavailable — output withheld for safety"
      output.title = "[BLOCKED] Output withheld"

      if (config.notifications) {
        try {
          await client.tui.showToast({
            body: {
              message: `🛡 Output blocked: output sanitizer unavailable for ${input.tool}`,
              variant: "error" as const,
            },
          })
        } catch { /* toast failure is non-critical */ }
      }
    }

    if (
      !redactionExempt &&
      outputActionMode !== "pass" &&
      llmSanitizer &&
      llmSanitizer.shouldSanitize(input.tool)
    ) {
      // Deterministic bypass: skip LLM entirely for commands whose output is known safe
      // Check this FIRST — bypassed commands should not be subject to size limits
      let outputBypassed = false
      const requireScreening = config.llm.systemOne.outputVeto
      if (!requireScreening && isOutputBypassed(input.tool, input.args)) {
        outputBypassed = true
        debugLog?.(
          `Output hook: tool=${input.tool} → OUTPUT BYPASSED (deterministic: command output known safe)`,
        )
        diagnosticLogger?.decision("output-redactor", input.tool, "OUTPUT BYPASSED (deterministic: command output known safe)")
      }

      // Skip LLM if output exceeds maxOutputSize (0 = no limit)
      // Only applies to non-bypassed commands — bypassed output is trusted regardless of size
      if (!outputBypassed) {
        const maxOutputSize = config.llm.outputSanitizer.maxOutputSize
        const outputSize = typeof output.output === "string" ? output.output.length : 0
        if (maxOutputSize > 0 && outputSize > maxOutputSize) {
          debugLog?.(
            `Output hook: tool=${input.tool} → LLM sanitization SKIPPED (output size ${outputSize} exceeds limit ${maxOutputSize})`,
          )
          output.output =
            `[BLOCKED] Output too large for security scanning (${outputSize} chars, limit ${maxOutputSize}). ` +
            `Use more targeted commands to reduce output size:\n` +
            `  - Use head/tail with -n to limit lines (e.g., head -n 50)\n` +
            `  - Use grep to filter relevant lines\n` +
            `  - Pipe through wc -l to count instead of listing\n` +
            `  - Read specific line ranges instead of entire files`
          output.title = "[BLOCKED] Output too large for security scanning"
          llmBlocked = true

          if (config.notifications) {
            try {
              await client.tui.showToast({
                body: {
                  message: `Output blocked: too large for scanning (${outputSize} chars, limit ${maxOutputSize}) — ${input.tool}`,
                  variant: "error" as const,
                },
              })
            } catch { /* toast failure is non-critical */ }
          }
        }
      }

      // Skip LLM if regex found nothing and skipWhenRegexClean is enabled
      const shouldSkip =
        !requireScreening && !llmBlocked && !outputBypassed && config.llm.outputSanitizer.skipWhenRegexClean && totalDetections === 0

      if (shouldSkip) {
        debugLog?.(
          `Output hook: tool=${input.tool} → LLM sanitization SKIPPED (regex clean)`,
        )
      }

      if (!shouldSkip && !llmBlocked && !outputBypassed && !llmSanitizer.isAvailable()) {
        // All providers are on cooldown or unavailable — block output
        debugLog?.(
          `Output hook: tool=${input.tool} → no LLM providers available — BLOCKING output for safety`,
        )
        llmBlocked = true
        output.output = "[BLOCKED] No LLM providers available — output withheld for safety"
        output.title = "[BLOCKED] Output withheld"

        if (config.notifications) {
          try {
            await client.tui.showToast({
              body: {
                message: `🛡 Output blocked: no LLM providers available for ${input.tool}`,
                variant: "error" as const,
              },
            })
          } catch { /* toast failure is non-critical */ }
        }
      }

      // Layer 1: Command triage — ask lightweight LLM if this command's output needs sanitization
      let commandTriagedClean = false
      if (!requireScreening && !shouldSkip && !llmBlocked && !outputBypassed && outputTriage && outputTriage.isEnabled()) {
        try {
          const triageResult = await outputTriage.evaluate(input.tool, input.args || {})
          if (!triageResult.needsSanitization) {
            commandTriagedClean = true
            debugLog?.(
              `Output hook: tool=${input.tool} → COMMAND TRIAGED CLEAN: ${triageResult.reason}`,
            )
            diagnosticLogger?.decision("output-redactor", input.tool, `Command triage: CLEAN — ${triageResult.reason}`)
          } else {
            debugLog?.(
              `Output hook: tool=${input.tool} → command triage says sanitize: ${triageResult.reason}`,
            )
            diagnosticLogger?.decision("output-redactor", input.tool, `Command triage: NEEDS SANITIZATION — ${triageResult.reason}`)
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err)
          debugLog?.(
            `Output hook: tool=${input.tool} → command triage FAILED — BLOCKING output: ${errMsg}`,
          )
          llmBlocked = true
          output.output = err instanceof LlmRequestError ? `[BLOCKED] Output withheld — ${err.message}` : err instanceof ProviderOverloadError
            ? "[BLOCKED] LLM provider overloaded by concurrent requests — output withheld; retry later"
            : "[BLOCKED] Command triage failed — output withheld for safety"
          output.title = "[BLOCKED] Output withheld"

          if (config.notifications) {
            try {
              await client.tui.showToast({
                body: {
                  message: `🛡 Output blocked: command triage failed for ${input.tool}`,
                  variant: "error" as const,
                },
              })
            } catch { /* toast failure is non-critical */ }
          }
        }
      }

      // Layer 2: Text triage — scan actual output text for secrets (if command triage didn't clear it)
      let textTriagedClean = false
      if (!requireScreening && !shouldSkip && !llmBlocked && !outputBypassed && !commandTriagedClean && outputTextTriage && outputTextTriage.isEnabled()) {
        try {
          const textTriageResult = await outputTextTriage.evaluate(input.tool, input.args || {}, output.output)
          if (!textTriageResult.needsSanitization) {
            textTriagedClean = true
            debugLog?.(
              `Output hook: tool=${input.tool} → TEXT TRIAGED CLEAN: ${textTriageResult.reason}`,
            )
            diagnosticLogger?.decision("output-redactor", input.tool, `Text triage: CLEAN — ${textTriageResult.reason}`)
          } else {
            debugLog?.(
              `Output hook: tool=${input.tool} → text triage says sanitize: ${textTriageResult.reason}`,
            )
            diagnosticLogger?.decision("output-redactor", input.tool, `Text triage: NEEDS SANITIZATION — ${textTriageResult.reason}`)
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err)
          debugLog?.(
            `Output hook: tool=${input.tool} → text triage FAILED — BLOCKING output: ${errMsg}`,
          )
          llmBlocked = true
          output.output = err instanceof LlmRequestError ? `[BLOCKED] Output withheld — ${err.message}` : err instanceof ProviderOverloadError
            ? "[BLOCKED] LLM provider overloaded by concurrent requests — output withheld; retry later"
            : "[BLOCKED] Text triage failed — output withheld for safety"
          output.title = "[BLOCKED] Output withheld"

          if (config.notifications) {
            try {
              await client.tui.showToast({
                body: {
                  message: `🛡 Output blocked: text triage failed for ${input.tool}`,
                  variant: "error" as const,
                },
              })
            } catch { /* toast failure is non-critical */ }
          }
        }
      }

      // Layer 3: Sanitizer — detection-only LLM + plugin-side redaction
      const needsSanitizer = !shouldSkip && !llmBlocked && !outputBypassed && !commandTriagedClean && !textTriagedClean
      if (needsSanitizer) {
        try {
          // Build rich context from tool name, args, and title
          const contextParts: string[] = [`Tool: ${input.tool}`]
          if (input.args && Object.keys(input.args).length > 0) {
            contextParts.push(`Arguments: ${JSON.stringify(input.args)}`)
          }
          if (output.title) {
            contextParts.push(`Title: ${output.title}`)
          }
          const llmContext = contextParts.join("\n")

          const llmResult = await llmSanitizer.sanitize(
            input.tool,
            output.output,
            llmContext,
          )

          if (llmResult.findings.length > 0) {
            // Plugin-side deterministic redaction
            const redactionResult = applyRedactions(output.output, llmResult.findings)

            if (redactionResult.hasMismatch) {
              // Finding verification failed — block output for safety
              debugLog?.(
                `Output hook: tool=${input.tool} → FINDING MISMATCH — BLOCKING output:\n${redactionResult.mismatchDetails.join("\n")}`,
              )
              llmBlocked = true
              output.output = `[BLOCKED] LLM sanitizer findings could not be verified — output withheld for safety (${redactionResult.mismatchDetails.length} issue(s))`
              output.title = "[BLOCKED] Output withheld"

              if (config.notifications) {
                try {
                  await client.tui.showToast({
                    body: {
                      message: `🛡 Output blocked: sanitizer finding mismatch for ${input.tool}`,
                      variant: "error" as const,
                    },
                  })
                } catch { /* toast failure is non-critical */ }
              }
            } else {
              output.output = redactionResult.redacted
              llmDetections = redactionResult.totalReplacements
              sessionStats.recordLlmDetections(llmDetections)
              diagnosticLogger?.decision("output-redactor", input.tool, `LLM sanitization: ${llmDetections} redaction(s) from ${llmResult.findings.length} finding(s)`)
            }
          } else {
            debugLog?.(`Output hook: tool=${input.tool} → LLM verified clean`)
            diagnosticLogger?.decision("output-redactor", input.tool, "LLM verified clean")
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err)
          const isParseError = errMsg.includes("parsing failed")
          const isInconsistency = errMsg.includes("inconsistency")
          const isTimeout = errMsg.includes("timed out")

          // Fail closed: block output regardless of error type
          vetoed = err instanceof OutputVeto
          debugLog?.(
            `Output hook: tool=${input.tool} → LLM sanitization ${vetoed ? "VETO" : isTimeout ? "TIMED OUT" : isParseError ? "PARSE ERROR" : isInconsistency ? "INCONSISTENCY" : "FAILED"} — BLOCKING output for safety: ${errMsg}`,
          )
          llmBlocked = true
          output.output = vetoed ? "[BLOCKED] Output withheld by security policy"
            : err instanceof LlmRequestError ? `[BLOCKED] Output withheld — ${err.message}` : err instanceof ProviderOverloadError
            ? "[BLOCKED] LLM provider overloaded by concurrent requests — output withheld; retry later"
            : isInconsistency
            ? "[BLOCKED] LLM reported secrets but provided no findings — output withheld for safety"
            : isParseError
              ? "[BLOCKED] LLM produced unparseable response — output withheld for safety (LLM is connected)"
              : isTimeout
                ? "[BLOCKED] LLM sanitization timed out — output withheld for safety"
                : "[BLOCKED] LLM sanitization failed — output withheld for safety"
          output.title = "[BLOCKED] Output withheld"

          if (config.notifications) {
            try {
              await client.tui.showToast({
                body: {
                  message: vetoed ? `🛡 Output blocked: policy veto for ${input.tool}` : isInconsistency
                    ? `🛡 Output blocked: LLM inconsistency for ${input.tool}`
                    : isParseError
                      ? `🛡 Output blocked: LLM response unparseable for ${input.tool} (LLM connected)`
                      : `🛡 Output blocked: LLM sanitization ${isTimeout ? "timed out" : "failed"} for ${input.tool}`,
                  variant: "error" as const,
                },
              })
            } catch { /* toast failure is non-critical */ }
          }
        }
      }
    }

    // Audit log
    const regexDetections = totalDetections
    totalDetections += llmDetections

    await auditLogger.log({
      timestamp: new Date().toISOString(),
      tool: input.tool,
      hook: "after",
      sessionId: input.sessionID,
      callId: input.callID,
      detections: allDetectionCategories.map((cat) => ({
        patternId: "regex",
        category: cat,
        confidence: "high" as const,
      })),
      blocked: llmBlocked,
      blockReason: vetoed ? "System One output veto" : llmBlocked
        ? "LLM sanitizer unreachable or failed — output blocked for safety"
        : redactionExempt
          ? redactionGloballyDisabled
            ? "Redaction disabled (redactionEnabled=false)"
            : exemptedTarget!.host
              ? `Redaction exempt (path matches redactionExemptPaths): [${exemptedTarget!.host}]${exemptedTarget!.path}`
              : `Redaction exempt (path matches redactionExemptPaths): ${exemptedTarget!.path}`
          : undefined,
      redactedCount: outputActionMode === "pass" ? 0 : regexDetections,
      llmDetections: llmDetections > 0 ? llmDetections : undefined,
    })

    // Toast logic depends on action mode
    if (totalDetections > 0 && config.notifications) {
      if (outputActionMode === "warn") {
        // "warn" mode: always show detailed toast (bypass rate limiter)
        try {
          const parts: string[] = []
          if (regexDetections > 0) parts.push(`${regexDetections} by regex`)
          if (llmDetections > 0) parts.push(`${llmDetections} by LLM`)
          const categories = [...new Set(allDetectionCategories)].join(", ")
          await client.tui.showToast({
            body: {
              message: `🔒 Redacted ${totalDetections} secret(s) in ${input.tool} output (${parts.join(", ")}) [${categories}]`,
              variant: "warning" as const,
            },
          })
        } catch { /* toast failure is non-critical */ }
      } else if (outputActionMode === "pass") {
        // "pass" mode: log-only, show toast but indicate no redaction
        if (canToast(toastState)) {
          try {
            const categories = [...new Set(allDetectionCategories)].join(", ")
            await client.tui.showToast({
              body: {
                message: `⚠️ Detected ${totalDetections} secret(s) in ${input.tool} output (NOT redacted — pass mode) [${categories}]`,
                variant: "info" as const,
              },
            })
          } catch { /* toast failure is non-critical */ }
        }
      } else {
        // "redact" mode (default): rate-limited toast
        if (canToast(toastState)) {
          try {
            const parts: string[] = []
            if (regexDetections > 0) parts.push(`${regexDetections} by regex`)
            if (llmDetections > 0) parts.push(`${llmDetections} by LLM`)
            await client.tui.showToast({
              body: {
                message: `🔒 Redacted ${totalDetections} secret(s) in ${input.tool} output (${parts.join(", ")})`,
                variant: "warning" as const,
              },
            })
          } catch { /* toast failure is non-critical */ }
        }
      }
    }

    if (totalDetections === 0) {
      sessionStats.recordPass(input.tool)
    }

    diagnosticLogger?.hookEnd("output-redactor", input.tool, input.callID, Date.now() - hookStart, {
      outcome: llmBlocked ? "blocked" : totalDetections > 0 ? "redacted" : "pass",
      regexDetections: regexDetections,
      llmDetections,
    })
  }
}
