/** Match whole test IDs. Only '*' has special meaning. */
export function matchesIdPattern(id: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => {
    if (!pattern.includes("*")) return id === pattern

    const parts = pattern.split("*")
    const prefix = parts[0]
    const suffix = parts[parts.length - 1]
    if (!id.startsWith(prefix) || !id.endsWith(suffix)) return false

    // Reserve the suffix and consume each interior literal at its earliest match.
    const end = id.length - suffix.length
    let cursor = prefix.length
    for (let i = 1; i < parts.length - 1; i++) {
      const start = id.indexOf(parts[i], cursor)
      if (start === -1) return false
      cursor = start + parts[i].length
    }
    return cursor <= end
  })
}
