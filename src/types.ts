import type { SessionStats } from "./audit/session-stats.js"

export interface ConfigRuntimeShared {
  stats: Map<string, SessionStats>
  statsTouched: Map<string, number>
  writtenFiles: Map<string, Map<string, WrittenFileMetadata>>
  latestSessionID: string
  permissionOwnership: Map<string, {
    written: PermissionRule[]
    added: PermissionRule[]
    ambiguous: boolean
    pendingSelfEvents: number
  }>
  ready: boolean
  activate: Array<() => void>
  cancel: Array<() => void>
  onEvent?: (event: unknown) => void
  ownershipReliable: boolean
  queueHolds: Array<{ dispose(): void }>
}

// ─── SSH Types ───

export type SshCommandType = "ssh" | "scp" | "sftp"

export interface ParsedSshCommand {
  type: SshCommandType
  rawCommand: string
  user?: string
  host: string
  port?: number
  innerCommand?: string
  scpSources?: string[]
  scpDestination?: string
  scpDirection?: "upload" | "download"
  options?: string[]
  identityFile?: string
}

// ─── Pattern Categories ───

export type PatternCategory =
  | "api-keys"
  | "credentials"
  | "private-keys"
  | "docker"
  | "kubernetes"
  | "cloud"
  | "pii-email"
  | "pii-phone"
  | "pii-ssn"
  | "pii-credit-card"
  | "pii-ip-address"

// ─── Detection Types ───

export type ConfidenceLevel = "low" | "medium" | "high"
export type PatternSource = "builtin" | "user" | "ai"

export interface DetectionPattern {
  id: string
  name: string
  category: PatternCategory
  pattern: RegExp
  /** Optional contextual scanner. Offsets refer to the full input. */
  findMatches?: (input: string, regex: RegExp) => Iterable<{ index: number; 0: string }>
  redact: (match: string) => string
  confidence: ConfidenceLevel
  source?: PatternSource
}

export interface DetectionMatch {
  patternId: string
  patternName: string
  category: PatternCategory
  confidence: ConfidenceLevel
  original: string
  redacted: string
  startIndex: number
  endIndex: number
}

export interface ScanResult {
  redacted: string
  matches: DetectionMatch[]
  hasDetections: boolean
}

// ─── Written File Registry Types ───

export interface WrittenFileMetadata {
  timestamp: string
  tool: string
  filePath: string
  hasExecutableExtension: boolean
}

// ─── Indirect Execution Config ───

export interface TrustedBinary {
  path: string
  sha256: string
}

export interface IndirectExecutionConfig {
  enabled: boolean
  scriptExtensions: string[]
  systemPaths: string[]
  trustedBinaries: TrustedBinary[]
  maxContentSize: number
  blockBinaries: boolean
  interpreters: string[]
  systemPrompt: string
  promptTemplate: string
}

// ─── Configuration Types ───

export interface EnvSanitizerConfig {
  enabled: boolean
  stripPatterns: string[]
}

export type RiskLevel = "none" | "low" | "medium" | "high" | "critical"

// ─── Action Mode Types ───

export type SafetyActionMode = "block" | "permission" | "warn"
export type OutputActionMode = "redact" | "warn" | "pass"

// ─── OpenCode Permission Rules ───

/**
 * Structural subset of OpenCode's `Permission.Rule` (2.0.18+). Warden writes
 * session-scoped narrowing rules as defense-in-depth; it never treats a failed
 * sync as enforcement.
 */
export type PermissionEffect = "allow" | "deny" | "ask"

export interface PermissionRule {
  action: string
  resource: string
  effect: PermissionEffect
}

/**
 * Permission input accepts both the legacy V1 hook shape (`type`, `pattern`,
 * `title`) and the V2 PermissionEvaluation shape (`action`, `resources`,
 * `tool`, `message`). V2 fields win when both are present.
 */
export interface PermissionInput {
  id: string
  /** Legacy V1 permission type (usually the tool name). */
  type?: string
  /** V2 PermissionEvaluation action (canonical tool name). */
  action?: string
  /** V2 SDK PermissionRequest spelling for the same value. */
  permission?: string
  pattern?: string | Array<string>
  /** V2 SDK PermissionRequest patterns. */
  patterns?: string[]
  /** V2 PermissionEvaluation resources (paths, command patterns, …). */
  resources?: string[]
  sessionID: string
  messageID?: string
  callID?: string
  title?: string
  metadata?: Record<string, unknown>
  /** V2 PermissionEvaluation denial/explanation message. */
  message?: string
  /** V2 permission source identity. */
  tool?: { messageID?: string; callID?: string; id?: string }
  time?: { created: number }
}

/**
 * Mutable decision object passed to the permission handler. `message` is the
 * V2 PermissionEvaluation denial message; the caller adapter must forward it
 * onto the event. Legacy callers may ignore it.
 */
export interface PermissionDecision {
  status: "ask" | "deny" | "allow"
  message?: string
}

// ─── Configuration Load Types ───

export type ConfigSource = "inline" | "global" | "project"
export type ConfigFailureKind = "invalid" | "unreadable"

export interface ConfigValidationIssue {
  /** Dot-separated field path; empty for the document root. */
  path: string
  code: string
  /** Sanitized explanation — never contains a configured value. */
  message: string
}

/**
 * Explicit configuration failure signal. `failure` being non-null is a hard
 * stop: the caller must not run with the returned config as if it were the
 * user's configuration. A setup-time throw is NOT a sufficient fail-closed
 * signal in OpenCode: a failed plugin setup deactivates this plugin and its
 * hooks, leaving the runtime with no Warden protection at all.
 */
export interface ConfigLoadFailure {
  code: "WARDEN_CONFIG_INVALID" | "WARDEN_CONFIG_UNREADABLE"
  kind: ConfigFailureKind
  source: ConfigSource
  /** File path for file sources; absent for inline plugin options. */
  path?: string
  /** Sanitized summary — never contains a configured value. */
  message: string
  issues: ConfigValidationIssue[]
  /** Callers MUST treat this as a hard stop and refuse to run unprotected. */
  failClosed: true
}

export interface LoadConfigResult {
  pathRuleLayers?: readonly PathRuleLayer[]
  config: SecurityGuardConfig
  warnings: string[]
  /**
   * null when configuration is valid. Non-null means the caller MUST treat the
   * configuration as failed and wire fail-closed blocking hooks; the returned
   * config is only a safe deterministic shell, not the user's configuration.
   */
  failure: ConfigLoadFailure | null
}

/**
 * Sanitized failure shape accepted by the config-failure lockdown hooks.
 * Loader issue values are intentionally excluded.
 */
export interface FailClosedFailure {
  readonly source: string
  readonly code?: string
  readonly path?: string
  readonly message?: string
  /** Sanitized loader issues; values are never included by the loader. */
  readonly issues?: ReadonlyArray<{
    readonly path?: string
    readonly code?: string
    readonly message?: string
  }>
}

// ─── Operational Profiles ───

export interface OperationalProfileConfig {
  enabled: boolean
  additionalPatterns?: string[]
}

export type OperationalProfileValue = boolean | OperationalProfileConfig

// ─── LLM Endpoint Config (shared shape for each component) ───

export interface LlmEndpointConfig {
  requestPolicy?: LlmRequestPolicy
  baseUrl: string
  model: string
  apiKey: string
  timeout: number
  temperature: number
  /** Generation cap sent as max_tokens; binds runaways to a finite failure (fail-closed). */
  maxTokens?: number
  headers: Record<string, string>
  healthCheckPath: string
  completionsPath: string
}

// ─── LLM Provider Config (endpoint + fallback chain metadata) ───

export interface LlmProviderConfig extends LlmEndpointConfig {
  name: string
  cooldown: number
}

export interface SystemOneConfig {
  strategy: "systemTwo" | "consensus" | "cascade" | "systemOne"
  outputVeto: boolean
  providers: LlmProviderConfig[]
  maxStateBytes: number
  earlyReadPaths: string[]
  maxIndicator: number
  minChoice: number
  vetoThreshold: number
}

export type DecisionQuestion =
  | { type: "noul"; instructions: string }
  | { type: "choice"; instructions: string; criteria: Record<string, string> }

export interface DecisionRequest {
  state: string
  questions: Record<string, DecisionQuestion>
}

export type DecisionAnswer =
  | { type: "noul"; noul: number }
  | { type: "choice"; choice: string; confidence: number; probabilities: Record<string, number> }

export interface LlmRequestPolicy {
  /** Entire evaluation budget across queueing, attempts and fallback. */
  totalTimeoutMs?: number
  /** Endpoint-wide admission pause after an interrupted inference request. */
  recoveryDelayMs?: number
  /** 0 means unlimited. Shared across chains at the same endpoint, not per session/model. */
  concurrency?: number
  maxQueueSize?: number
  queueTimeoutMs?: number
  /** Total attempts per provider, including the first; 1 disables retries. */
  maxAttempts?: number
  initialDelayMs?: number
  maxDelayMs?: number
}

export type LlmRequestFailure = "cancelled" | "deadline"

export interface ProviderQueueStats {
  id: string
  active: number
  concurrency: number | null
  waiting: number
  maxQueueSize: number | null
  oldestWaitMs: number
  recoveryRemainingMs: number
  queueFullCount: number
  queueTimeoutCount: number
  cancelledCount: number
  retries: Array<{ requestID: string; attempt: number; delayRemainingMs: number }>
}

export interface AuditConfig {
  enabled: boolean
  filePath: string
  maxFileSize: number
  maxFiles: number
  verbosity: "quiet" | "normal" | "verbose"
}

export interface DiagnosticLogConfig {
  enabled: boolean
  filePath: string
  maxFileSize: number
  maxFiles: number
}

export interface CustomPatternConfig {
  id: string
  name: string
  category: PatternCategory
  pattern: string
  redactTemplate: string
  confidence: ConfidenceLevel
}

/** Draft path policy vocabulary; not part of the active configuration yet. */
export type PathAccessMode = "read" | "write"
export type PathRuleAction = "allow" | "block" | "ask"
export type PathRules = Record<string, Partial<Record<PathAccessMode, PathRuleAction>>>
export type PathRuleSource = "project" | "global"
export type PathRuleEntry = readonly [selector: string, rule: PathRules[string]]
export type PathRuleLayer = { source: PathRuleSource; entries: readonly PathRuleEntry[] }
export type PathRuleMatch =
  | { kind: "no-match" }
  | { kind: "missing-action"; selector: string }
  | { kind: "action"; selector: string; action: PathRuleAction }

export interface SecurityGuardConfig {
  categories: Record<PatternCategory, boolean>
  disabledPatterns: string[]
  customPatterns: CustomPatternConfig[]
  whitelistedPaths: string[]
  blockedFilePaths: string[]
  writeProtectedPaths: string[]
  // When false, secret redaction is skipped for write/edit/patch tool inputs
  // (the file content is written as-is). Default true — only disable when the
  // project legitimately embeds real API keys in source code and you accept
  // the trade-off. File blocking, write-protection, and LLM safety evaluation
  // still apply. For scoped exemptions, prefer redactionExemptPaths.
  redactOnWrite: boolean
  // Glob patterns of files where secret redaction is skipped entirely
  // (both write-input deepScan and read-output regex/LLM redaction).
  // Lets users keep legitimate API keys in source code. File blocking,
  // write-protection, and LLM safety evaluation still apply.
  redactionExemptPaths: string[]
  excludedTools: string[]
  blockedTools: string[]
  /** Default false. True permits verified same-call prompts for eligible static path asks. */
  interactive: boolean
  sshOnlyMode: boolean
  notifications: boolean
  // Master kill switch for in-place secret redaction. When false, Warden
  // skips deepScan on tool inputs AND regex+LLM redaction on tool outputs
  // for ALL tools. File blocking, write-protection, LLM safety evaluation,
  // env-var stripping, and audit logging remain enabled. Per-path/per-direction
  // knobs (redactOnWrite, redactionExemptPaths) are ignored when this is false.
  redactionEnabled: boolean
  // When true, incoming user prompts (and subtask prompts) are scanned via
  // the chat.message hook BEFORE they reach the LLM or session storage. If a
  // detected secret is found, message creation is blocked by throwing.
  // Default false (opt-in) because the OpenCode TUI surfaces a generic
  // "Session error" toast on blocked prompts — enable only if you accept
  // that UX trade-off in exchange for the extra defense layer.
  scanUserPrompts: boolean
  audit: AuditConfig
  diagnosticLog: DiagnosticLogConfig
  env: EnvSanitizerConfig
  indirectExecution: IndirectExecutionConfig
  llm: {
    systemOne: SystemOneConfig
    enabled: boolean
    debug: boolean
    retryCount: number
    contextAccumulation: boolean
    contextDetectionsOnly: boolean
    maxContextPairs: number
    maxContextChars: number
    providers: LlmProviderConfig[]
    safetyEvaluator: LlmEndpointConfig & {
      enabled: boolean
      providers: LlmProviderConfig[]
      tools: string[]
      blockThreshold: RiskLevel
      askThreshold: RiskLevel
      warnThreshold: RiskLevel
      bypassedCommands: string[]
      allowedOperations: string[]
      operationalProfiles: Record<string, OperationalProfileValue>
      systemPrompt: string
      promptTemplate: string
      actionMode: SafetyActionMode
      complexityPrecheck: { enabled: boolean }
    }
    outputTriage: LlmEndpointConfig & {
      enabled: boolean
      providers: LlmProviderConfig[]
      systemPrompt: string
      promptTemplate: string
    }
    outputTextTriage: LlmEndpointConfig & {
      enabled: boolean
      providers: LlmProviderConfig[]
      systemPrompt: string
      promptTemplate: string
    }
    outputSanitizer: LlmEndpointConfig & {
      enabled: boolean
      providers: LlmProviderConfig[]
      retryCount?: number
      tools: string[]
      bypassedCommands: string[]
      skipWhenRegexClean: boolean
      maxOutputSize: number
      systemPrompt: string
      promptTemplate: string
      actionMode: OutputActionMode
    }
  }
}

// ─── Audit Types ───

export interface AuditEntry {
  timestamp: string
  tool: string
  hook:
    | "before"
    | "after"
    | "env"
    | "compaction"
    | "permission"
    | "chat.message"
    | "context"
    | "title"
    | "generate"
    | "shell"
  sessionId: string
  callId: string
  detections: Array<{
    patternId: string
    category: PatternCategory
    confidence: ConfidenceLevel
  }>
  blocked: boolean
  blockReason?: string
  redactedCount: number
  llmDetections?: number
  safetyEvaluation?: SafetyEvaluationResult
}

// ─── LLM Types ───

export interface LlmMessage {
  role: "system" | "user" | "assistant"
  content: string
}

export type SafetyIntentContext =
  | { status: "included"; attachments: "none" | "not-supplied"; text: string }
  | { status: "omitted-too-large"; attachments: "none" | "not-supplied" }
  | { status: "unavailable"; attachments: "none" | "not-supplied" | "unknown" }

export type SafetyIntentSource = () => Promise<SafetyIntentContext>

export interface LlmSanitizeFinding {
  sensitive: string
  category: string
  occurrences: number
}

export interface LlmSanitizeResult {
  needsSanitization: boolean
  findings: LlmSanitizeFinding[]
}

export type RiskDimension =
  | "exfiltration"
  | "destruction"
  | "service-disruption"
  | "system-tampering"
  | "excessive-collection"
  | "privilege-escalation"
  | "persistence"
  | "resource-abuse"
  | "network-manipulation"
  | "supply-chain"
  | "remote-execution"
  | "indirect-execution"

export interface SafetyEvaluation {
  safe: boolean
  riskLevel: RiskLevel
  riskDimensions: RiskDimension[]
  explanation: string
  suggestedAlternative: string
  recommendation: "allow" | "warn" | "ask" | "block"
}

/**
 * Safety verdict plus a failure marker. `evaluationFailed` is set only for
 * infrastructure/parsing failures (provider outage, timeout, unparseable or
 * structurally invalid response) — never for a successfully parsed model
 * verdict. Callers must block/deny on it regardless of `actionMode`.
 */
export interface SafetyEvaluationResult extends SafetyEvaluation {
  /** A block in a mandatory review/deny tier cannot be downgraded in warn mode. */
  reviewThresholdBlocked?: true
  evaluationFailed?: boolean
  providerOverloaded?: boolean
  requestFailure?: LlmRequestFailure
  staticBlock?: "shell-sequence"
  complexityPrecheck?: "simplify" | "unavailable"
}

// ─── Session Stats Types ───

export interface SessionStatsData {
  sessionId: string
  startedAt: string
  totalToolCalls: number
  totalDetections: number
  detectionsByCategory: Record<PatternCategory, number>
  blockedAttempts: number
  redactedCount: number
  blockedFilePaths: string[]
  llmDetections: number
  safetyBlocks: number
  safetyWarnings: number
  timeline: TimelineEvent[]
}

export interface TimelineEvent {
  timestamp: string
  type: "detection" | "block" | "pass" | "safety-block" | "safety-warn"
  tool: string
  details: string
  category?: PatternCategory
}

// ─── Toast Rate Limiter ───

export interface ToastState {
  lastToastTime: number
  minInterval: number
}

// ─── Plugin Client Types ───

export type LogLevel = "debug" | "info" | "warn" | "error"
export type ToastVariant = "info" | "success" | "warning" | "error"

/**
 * Minimal interface for the OpenCode SDK client methods we use.
 * Compatible with the actual SDK client — we only access these methods.
 */
export interface PluginClient {
  app: {
    log: (opts: {
      body: { service: string; level: LogLevel; message: string }
    }) => Promise<unknown>
  }
  session: {
    prompt: (opts: {
      path: { id: string }
      body: {
        noReply?: boolean
        parts: Array<{ type: string; text: string }>
      }
    }) => Promise<unknown>
  }
  tui: {
    showToast: (opts: {
      body: { message: string; variant: ToastVariant }
    }) => Promise<unknown>
  }
}
