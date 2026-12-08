import type { PathAccessMode, PathRuleEntry, PathRuleLayer, PathRuleMatch, PathRules, PathRuleSource } from "../types.js"
import { matchGlob } from "./paths.js"

type SourcedMatch = Exclude<PathRuleMatch, { kind: "no-match" }> & { source: PathRuleSource }

/** Do not flatten duplicate selectors across layers or append built-ins. */
export function composePathRuleSources(
  sources: Partial<Record<PathRuleSource, PathRules>>,
): readonly PathRuleLayer[] {
  return (["project", "global"] as const).flatMap((source) => {
    const rules = sources[source]
    return rules === undefined ? [] : [{ source, entries: Object.entries(rules) }]
  })
}

function matchEntries(
  entries: readonly PathRuleEntry[],
  candidates: readonly string[],
  mode: PathAccessMode,
): PathRuleMatch {
  let firstMissing: string | undefined
  for (const [selector, rule] of entries) {
    if (!candidates.some((candidate) => matchGlob(candidate, selector))) continue
    const action = rule[mode]
    if (action !== undefined) return { kind: "action", selector, action }
    firstMissing ??= selector
  }
  return firstMissing === undefined ? { kind: "no-match" } : { kind: "missing-action", selector: firstMissing }
}

/**
 * Match one validated draft map against the caller's path candidates. Selector
 * order takes precedence over candidate order, specificity, and action value.
 * Report the first applicable action, skipping selectors with omitted actions.
 * If none decide, retain the first omitted selector for diagnostics only.
 */
export function matchPathRule(
  rules: PathRules,
  candidates: readonly string[],
  mode: PathAccessMode,
): PathRuleMatch {
  return matchEntries(Object.entries(rules), candidates, mode)
}

export function matchPathRuleSources(
  layers: readonly PathRuleLayer[],
  candidates: readonly string[],
  mode: PathAccessMode,
): Extract<PathRuleMatch, { kind: "no-match" }> | SourcedMatch {
  let firstMissing: SourcedMatch | undefined
  for (const { source, entries } of layers) {
    const match = matchEntries(entries, candidates, mode)
    if (match.kind === "action") return { ...match, source }
    if (match.kind === "missing-action") firstMissing ??= { ...match, source }
  }
  return firstMissing ?? { kind: "no-match" }
}

/**
 * Denial-only projection for surfaces without proof of same-call approval.
 * No denial is not approval: the caller must continue all other checks.
 */
export function staticPathRuleDenial(match: PathRuleMatch): "block" | "approval-unavailable" | undefined {
  if (match.kind !== "action") return
  if (match.action === "block") return "block"
  if (match.action === "ask") return "approval-unavailable"
}
