import type { SessionStats } from "../audit/session-stats.js"
import type { SecurityGuardConfig, PatternCategory } from "../types.js"
import type { LlmSanitizer } from "../llm/index.js"
import { providerQueueID, providerQueueStats } from "../llm/request-queue.js"

interface DashboardDeps {
  sessionStats?: SessionStats
  getSessionStats?: () => SessionStats
  config: SecurityGuardConfig
  llmSanitizer?: LlmSanitizer | null
  getLlmSanitizer?: () => LlmSanitizer | null
}

export function createSecurityDashboardTool(deps: DashboardDeps) {
  const { config } = deps
  const getSessionStats = () => {
    const stats = deps.getSessionStats?.() ?? deps.sessionStats
    if (!stats) throw new Error("Warden: dashboard session stats are not configured")
    return stats
  }
  const getLlmSanitizer = () => deps.getLlmSanitizer?.() ?? deps.llmSanitizer ?? null

  return {
    description:
      "View Warden status and detection statistics for the current session",
    args: {
      mode: {
        type: "string" as const,
        optional: true,
        description: 'Display mode: "full" (default) or "brief" (one-line status)',
      },
    },
    async execute(args: { mode?: string }): Promise<string> {
      const sessionStats = getSessionStats()
      const llmSanitizer = getLlmSanitizer()
      const summary = sessionStats.getSummary()

      if (args.mode === "brief") {
        const hasIssues = summary.blockedAttempts > 0 || summary.safetyBlocks > 0
        const status = hasIssues ? "ALERT" : "OK"
        const llmStatus = llmSanitizer
          ? (llmSanitizer.isAvailable() ? "available" : "cooldown")
          : (config.llm.enabled ? "no providers" : "disabled")
        return `Warden: ${status} | ${summary.totalToolCalls} calls | ${summary.totalDetections} detections | ${summary.blockedAttempts} blocks | LLM: ${llmStatus}`
      }

      const activeCategories = (
        Object.entries(config.categories) as [PatternCategory, boolean][]
      )
        .filter(([, enabled]) => enabled)
        .map(([cat]) => cat)

      const lines: string[] = []
      lines.push("=== Warden Dashboard ===")
      lines.push("")

      // Status
      lines.push("--- Status ---")
      lines.push(`Active Categories: ${activeCategories.length}`)
      lines.push(`  ${activeCategories.join(", ")}`)
      if (llmSanitizer) {
        const providerInfo = llmSanitizer.getProviderChain().getProviderInfo()
        if (providerInfo.length === 0) {
          lines.push(`LLM Sanitizer: No providers configured`)
        } else {
          lines.push(`LLM Sanitizer: ${llmSanitizer.isAvailable() ? "Available" : "All providers on cooldown"}`)
          for (const p of providerInfo) {
            const status = p.onCooldown ? `cooldown (${Math.ceil(p.cooldownRemaining / 1000)}s remaining)` : "ready"
            lines.push(`  - ${p.name}: ${status}`)
          }
        }
      } else {
        lines.push(`LLM Sanitizer: ${config.llm.enabled ? "Enabled (no providers)" : "Disabled"}`)
      }
      lines.push(`LLM Safety Evaluator: ${config.llm.safetyEvaluator.enabled ? "Enabled" : "Disabled"}`)
      lines.push(`Notifications: ${config.notifications ? "On" : "Off"}`)
      lines.push("")

      if (config.llm.enabled) {
        lines.push("--- Process-wide LLM Queues ---")
        for (const component of ["safetyEvaluator", "outputSanitizer", "outputTriage", "outputTextTriage", "systemOne"] as const) {
          if (component === "systemOne" && config.llm.systemOne.strategy === "systemTwo" && !config.llm.systemOne.outputVeto) continue
          if ((component === "outputTriage" || component === "outputTextTriage") &&
            (config.llm.systemOne.outputVeto || !config.llm[component].enabled)) continue
          for (const [index, provider] of config.llm[component].providers.entries()) {
            const id = providerQueueID(provider)
            if (id) lines.push(`  ${component} provider #${index + 1}: queue ${id}`)
          }
        }
        for (const queue of providerQueueStats()) {
          lines.push(`Queue ${queue.id}: active ${queue.active}/${queue.concurrency ?? "unlimited"}, waiting ${queue.waiting}/${queue.maxQueueSize ?? "unlimited"}`)
          lines.push(`  Oldest wait: ${queue.oldestWaitMs}ms | recovery pause: ${queue.recoveryRemainingMs}ms`)
          lines.push(`  Queue full: ${queue.queueFullCount} | queue timeouts: ${queue.queueTimeoutCount} | cancelled waiters: ${queue.cancelledCount}`)
          for (const retry of queue.retries) {
            lines.push(`  Request ${retry.requestID}: attempt ${retry.attempt}, retry in ${retry.delayRemainingMs}ms`)
          }
        }
        lines.push("")
      }

      // Stats
      lines.push("--- Session Statistics ---")
      lines.push(`Total Tool Calls: ${summary.totalToolCalls}`)
      lines.push(`Total Detections: ${summary.totalDetections}`)
      lines.push(`Blocked Attempts: ${summary.blockedAttempts}`)
      lines.push(`Secrets Redacted: ${summary.redactedCount}`)
      lines.push(`LLM Detections: ${summary.llmDetections}`)
      lines.push(`Safety Blocks: ${summary.safetyBlocks}`)
      lines.push(`Safety Warnings: ${summary.safetyWarnings}`)

      // Category breakdown (only non-zero)
      const activeDetections = Object.entries(summary.detectionsByCategory)
        .filter(([, count]) => count > 0)
        .sort(([, a], [, b]) => b - a)

      if (activeDetections.length > 0) {
        lines.push("")
        lines.push("--- Detections by Category ---")
        for (const [cat, count] of activeDetections) {
          lines.push(`  ${cat}: ${count}`)
        }
      }

      // Blocked paths
      if (summary.blockedFilePaths.length > 0) {
        lines.push("")
        lines.push("--- Blocked File Access ---")
        for (const p of summary.blockedFilePaths) {
          lines.push(`  ${p}`)
        }
      }

      // Recent events (last 10)
      if (summary.timeline.length > 0) {
        const recent = summary.timeline.slice(-10)
        lines.push("")
        lines.push("--- Recent Events ---")
        for (const event of recent) {
          const icon =
            event.type === "block"
              ? "BLOCK"
              : event.type === "detection"
                ? "DETECT"
                : event.type === "safety-block"
                  ? "SAFETY-BLOCK"
                  : event.type === "safety-warn"
                    ? "SAFETY-WARN"
                    : "PASS"
          lines.push(`  [${event.timestamp}] ${icon} ${event.tool}: ${event.details}`)
        }
      }

      lines.push("")
      lines.push("=== End Dashboard ===")
      return lines.join("\n")
    },
  }
}
