import type { DetectionPattern } from "../../types.js"

// Walk each line once. Looking backwards across preceding YAML keys can
// cause exponential backtracking even when the document has no data block.
function* findSecretValues(input: string, valuePattern: RegExp) {
  let blockIndent = -1
  let pendingKeyIndent = -1
  for (const line of input.matchAll(/[^\n]+/g)) {
    const text = line[0].trimStart()
    if (!text || text.startsWith("#")) continue
    const indent = line[0].length - text.length
    if (indent <= blockIndent) {
      blockIndent = -1
      pendingKeyIndent = -1
    }
    if (blockIndent < 0) {
      const header = /^(-[ \t]+)?data:[ \t]*(?:#.*)?\r?$/.exec(text)
      if (header) blockIndent = indent + (header[1]?.length ?? 0)
      continue
    }

    const key = /^[\w.-]+:[ \t]*/.exec(text)
    const continued = pendingKeyIndent >= 0 && indent > pendingKeyIndent
    pendingKeyIndent = -1
    if (!key && !continued) continue
    const start = key?.[0].length ?? 0
    const value = text.slice(start)
    if (key && !value.trim()) {
      pendingKeyIndent = indent
      continue
    }
    valuePattern.lastIndex = 0
    const match = valuePattern.exec(value)
    if (match) yield { index: line.index + indent + start, 0: match[0] }
  }
}

export const kubernetesPatterns: DetectionPattern[] = [
  {
    id: "k8s-secret-data-value",
    name: "Kubernetes Secret Data Value",
    category: "kubernetes",
    pattern: /^[A-Za-z0-9+/=]{20,}/g,
    findMatches: findSecretValues,
    redact: () => "[REDACTED]",
    confidence: "medium",
  },
  {
    id: "kubeconfig-token",
    name: "Kubeconfig Token",
    category: "kubernetes",
    pattern: /(?<=token:\s*)[A-Za-z0-9_.-]{20,}/g,
    redact: () => "[REDACTED]",
    confidence: "medium",
  },
  {
    id: "kubeconfig-client-key-data",
    name: "Kubeconfig Client Key Data",
    category: "kubernetes",
    pattern: /(?<=client-key-data:\s*)[A-Za-z0-9+/=\n]{50,}/g,
    redact: () => "[REDACTED]",
    confidence: "high",
  },
  {
    id: "kubeconfig-client-cert-data",
    name: "Kubeconfig Client Certificate Data",
    category: "kubernetes",
    pattern: /(?<=client-certificate-data:\s*)[A-Za-z0-9+/=\n]{50,}/g,
    redact: () => "[REDACTED]",
    confidence: "high",
  },
  {
    id: "helm-set-secret",
    name: "Helm Set Secret Value",
    category: "kubernetes",
    pattern: /(?<=helm\s+.*--set\s+(?:[a-zA-Z._]*(?:secret|password|token|key|credential|auth)[a-zA-Z._]*)=)[^\s,]+/gi,
    redact: () => "[REDACTED]",
    confidence: "high",
  },
  {
    id: "k8s-service-account-token",
    name: "K8s Service Account Token",
    category: "kubernetes",
    pattern: /(?<=serviceAccountToken:\s*['"]?)[A-Za-z0-9_.-]{50,}/g,
    redact: () => "[REDACTED]",
    confidence: "high",
  },
]
