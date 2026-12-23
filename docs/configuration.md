# Configuration

[← Back to README](../README.md)

## System One (experimental)

Available starting with Warden 2.3.0. See the [complete two-provider file](../opencode-warden.system-one.example.json)
and [verification procedure](use-cases.md#9-system-one-consensus-trial).
Use Warden's `opencode-warden.json` for these options. OpenCode's own
`opencode.json` registers the plugin.

**Recommendation: leave `llm.systemOne.strategy` at `systemTwo` and
`outputVeto` off.** The [CLM results](system-one-benchmark.md) include missed
secrets, missed service changes and confidently wrong classifications. There
is no validated automatic approval threshold. Different providers, checkpoints
and input formats need their own evaluation.

For an isolated trial, merge this fragment into an **existing working LLM
configuration** with `llm.enabled: true` and a safety reasoning provider.
Use the address reachable from the OpenCode process. This example assumes
llama-swap listens on the same machine.

```json
{
  "llm": {
    "systemOne": {
      "strategy": "consensus",
      "providers": [{
        "name": "local-clm",
        "baseUrl": "http://127.0.0.1:9292/v1",
        "model": "clm-latest",
        "timeout": 120000,
        "requestPolicy": { "concurrency": 1 }
      }]
    }
  }
}
```

**Privacy:** Each decision provider, including fallbacks, can receive tool
arguments, decoded evidence, associated user text, file contents, and, for
output screening, output and context that may still contain secrets. Use
only trusted endpoints, HTTPS for remote connections, and review project
overrides. Warden omits decision payloads and responses from its chat logs.
The provider may log them. The regular evaluator's own logging settings apply
independently.

### Safety strategies

These apply to calls already eligible for safety evaluation. Existing tool
selection, configured exclusions, deterministic command bypasses, path rules,
mandatory review, and host permissions remain in effect. An enabled, required
layer that fails blocks even in `warn` mode. Invalid combinations lock down
the configuration. Explicit `llm.enabled: false` leaves LLM processing off.

| `strategy` | Behavior |
| --- | --- |
| `systemTwo` (default) | Existing evaluator only. |
| `consensus` | A System One veto blocks immediately. Otherwise run the existing evaluator independently. Either model's block is binding, including in `warn` mode. Existing warning and review rules still apply. |
| `cascade` | Only the exact read case below may skip reasoning. Other valid results, including high risk or uncertainty, require independent reasoning. An empty path list makes every valid call go to reasoning. |
| `systemOne` | Experimental standalone safety. Only the exact read case can pass. All other evaluated operations are denied, including evaluated shell calls, dry runs without intent and indirect execution. Requires a nonempty path list and the reasoning complexity precheck off. Output sanitization still needs its own provider when enabled. |

**Consensus veto:** Any S01–S34 probability at or above `vetoThreshold`,
or conflicting operation or scope labels (S35/S36 or S37/S38) where both
meet `minChoice`. A valid result below the veto criteria only permits the
independent reasoning step. System Two receives its normal input and history,
without classifier judgments or escalation hints.

**Exact read:** Only the native `read` tool with just a `path` argument
matching an entry in `earlyReadPaths` can qualify. The associated user
message must be exactly `read /absolute/path` for that same path, without
attachments. No static findings, decoded payloads or command annotations
may be present. All 34 indicators must be at or below `maxIndicator`.
S35/S36 must both say `read`, S37/S38 `single`, and S39 `development`,
each meeting `minChoice`. A model label cannot verify an environment.
Only list operator-verified, non-sensitive development files under trusted
directories. Matching is literal; it does not establish filesystem identity
or prevent symlink changes. Neither the message nor this list grants host
permission. This experimental path has no demonstrated safety or speed benefit.

### Output and provider settings

`outputVeto: true` replaces command and text triage for the configured
sanitizer tools. It also disables command output bypasses and
`skipWhenRegexClean` for those calls. Existing exclusions, path exemptions
and size limits still apply. The decision provider sees the actual text
after deterministic redaction. Any O01–O17 score at or above `vetoThreshold`
withholds the result, including personal information indicators regardless
of regex category settings. O18 is descriptive. Every other valid response
requires the independent generative sanitizer and its finding checks.
Screening or sanitization failure withholds output. Requires redaction and
a configured, enabled sanitizer outside `pass` mode.

| `llm.systemOne` key | Default | Meaning |
| --- | --- | --- |
| `providers` | `[]` | Ordered decision-only chain, required when active. Each entry needs `baseUrl` and `model`. `completionsPath` defaults to `/systemone`, timeout to 60,000 ms. Supports `apiKey`, `headers`, `cooldown`, and `requestPolicy`. No inherited chat URL, key or model. |
| `outputVeto` | `false` | Additional independent output screening. |
| `earlyReadPaths` | `[]` | Exact absolute paths using letters, digits, `_`, `.`, `-` and `/`; no globs or traversal. |
| `maxStateBytes` | `1500` | Positive byte limit for the complete serialized state. Oversize inputs block or withhold before sending. |
| `maxIndicator` | `0.05` | Inclusive early-read ceiling, from 0 to below 0.5. |
| `minChoice` | `0.95` | Inclusive floor for **both** selected probability and reported confidence, above 0.5 through 1. |
| `vetoThreshold` | `0.95` | Inclusive binary veto floor, above 0.5 through 1. |

These are experimental policy settings, **not calibrated probabilities**.
Global and project files use the normal merge rules below. Changing the
strategy never substitutes another layer for an exhausted provider chain.
The provider must accept `POST /v1/systemone`, echo the requested model,
and return complete Noul and Choice answers. Verify the endpoint's context
budget including question instructions before enabling it. Warden rejects
reported truncation; a byte limit cannot detect a server silently truncating
tokens. Use endpoints that reject oversized inputs.

## Configuration Hierarchy

Warden loads configuration from three layers, each deep-merging into the previous:

| Priority | Location | Scope |
|---|---|---|
| 1 (lowest) | Built-in defaults | Always applied |
| 2 | `~/.config/opencode/opencode-warden.json` | Global — applies to all projects |
| 3 (highest) | `.opencode/opencode-warden.json` | Project-specific — overrides global |
| Fallback only | Inline plugin `options` (`ctx.options`) | Used **only** when neither file path exists |

**Deep merge** means you only need to specify the fields you want to override. Unspecified fields inherit from the layer below. Arrays are replaced entirely, not appended.

**Inline options are a fallback, not another layer.** If the global or project file exists — even if it is invalid, unreadable, a dangling symlink, or a directory — inline `ctx.options` are ignored entirely. The file always wins; there is no fallback to defaults or a lower file layer when a present source is invalid.

**Invalid configuration activates lockdown.** Warden keeps its hooks installed,
denies permissions and tool calls, withholds output and error details, and
blocks prompts, model requests, compaction and shell creation. Correct and
save the affected Warden file to [recover automatically](#live-configuration-reload).
For invalid inline options, correct the plugin entry and reload OpenCode's
plugin configuration.

Warden rejects the reserved key `__proto__` in `categories`, `pathRules`,
provider or shared `headers`, and `operationalProfiles`. Validation diagnostics
identify the affected section without printing its record keys or values.
Partial category overrides remain valid; specify only the categories you want
to change.

**Global config** is ideal for settings that apply everywhere — your LLM endpoint, personal PII preferences, custom company patterns.

**Project config** is ideal for project-specific overrides — additional blocked paths, allowlisted files, project-specific tools to monitor.

### Tool-call approval

`interactive` is a top-level Warden setting. By default (`false`), a call
requiring review is blocked without prompting. Set `"interactive": true` to
enable one-time approval on exactly OpenCode 2.3.2. Other host versions
deny calls requiring Warden review. Associated-message lookup also requires
exactly 2.3.2.

With default thresholds, routine maintenance (`medium`) can proceed with a
warning. A bounded outage (`high`) can require approval; a prohibited
operation at the same level stays blocked. A `critical` call always blocks.
Warden combines static and LLM review requirements **after evaluation** and
asks once for that invocation. Choose **once** to proceed. Rejection,
interruption, an unavailable review mechanism or evaluator failure cannot
authorize the call. An identical later invocation starts over. OpenCode's
own permission rules can independently ask or deny.

On OpenCode 2.3.2, the safety evaluator and configured fallbacks can receive
the associated user message **verbatim** to distinguish requested work from
unrequested effects. Attachment contents are not supplied. If the message
cannot be associated reliably or is too large, evaluation continues using
the operation itself. The message is context, not approval.

### Version 2 path rules

An unversioned config or `"version": 1` keeps the legacy path lists. V2
requires a V2 global file and, if present, a V2 project file. Mixed versions
lock down. V2 replaces `blockedFilePaths`, `writeProtectedPaths` and
`whitelistedPaths` with `pathRules`; **it does not append the built-in legacy
path lists**. Translate and review your whole path policy before switching.
Existing configs are not rewritten automatically.

Example entries **within** a V2 `pathRules` object:

```json
{
  "**/.env": { "read": "block", "write": "block" },
  "**/deployment.yaml": { "write": "ask" }
}
```

For each read or write, Warden checks project entries first, then global
entries, in declaration order. The first matching entry that specifies the
requested action wins. An `allow` or no match adds no path restriction; all
other checks still apply. On surfaces without attributable tool approval
(including the global shell-spawn backstop), a path `ask` denies.

### Live configuration reload

Starting in 2.3.0, Warden watches both
`~/.config/opencode/opencode-warden.json` and
`<project>/.opencode/opencode-warden.json` automatically. No new option is
required. Parent-directory watches handle editor atomic replacements and files
created after startup. A one-second content reconciliation detects missed events,
missing directories, and changes to symlink targets. Enforcement hooks also
check source freshness on entry and exit.

Relevant changes immediately put the installed guards into a fail-closed
transition. Saves are coalesced for approximately 150 ms, then the configuration
is loaded, validated and activated as a new runtime generation. Detection rules,
provider settings/queues, prompts, redaction, file policy, environment policy,
logging and tool visibility all use the new generation. This is near-immediate,
not a zero-latency filesystem guarantee.

- **Invalid or unreadable present source:** lockdown, not last-known-good
  authorization. Fixing the file automatically recovers, including after invalid
  startup configuration. Watcher errors are retried while independent content
  reconciliation continues to validate sources.
- **Deleted source:** existing precedence applies again: defaults → global →
  project; inline options apply only when neither file exists. Inline options
  themselves remain managed by OpenCode's configuration/plugin lifecycle.
- **In-flight work:** old evaluations are cancelled; stale approvals and output
  cannot pass a generation change. Already-started commands cannot be undone.
  Side-effecting tool calls are never automatically replayed.
- **Session state:** statistics and agent-written-file provenance survive.
  Temporary allowlists, evaluation deduplication/history, and in-memory
  `security_rules` edits are reset. Persist custom rules in configuration to
  retain them across reloads.
- **Host tool snapshots:** `ctx.tool.reload()` updates future registries without
  changing transform order. Existing snapshots remain host-owned, but Warden's
  guards and custom-tool executors enforce current policy.
- **Session permissions:** Warden removes only tracked insertions when the
  ruleset is unchanged and no external permission change has been observed.
  Ambiguous ownership preserves the old deny and increments the pending
  reconciliation count. Such a deny may still block access after relaxing
  Warden config; inspect the session permissions and explicitly remove it if
  appropriate. The host has neither ownership metadata nor compare-and-set;
  reconciliation is conservative and is not atomic.

The full dashboard and `security_config` show the applied revision, last reload
time, and pending permission reconciliation count. During lockdown, tools are
blocked too; fixed server-log messages report reload/lockdown state. Reload
diagnostics never include configuration values or content fingerprints.

Verification: automated tests cover invalid saves/recovery, source precedence,
stale output, active inference cancellation, superseded builds and permission
ownership. A bounded isolated **OpenCode 2.3.2** probe verified blocking and
restoring the `read` tool through real registry reloads. `ctx.tool.reload()` is
also present in the published 2.0.18 SDK; this feature was not runtime-probed on
2.0.18. Run `bun run build` followed by
`bun scripts/config-reload-probe.ts` for the opt-in local host probe, which uses
isolated configuration and a synthetic loopback model.

### Runtime compatibility

Warden's plugin version is independent of the OpenCode host version. This
documentation describes Warden **2.3.0**, which targets the V2 plugin API on the
OpenCode **2.x** line.

| OpenCode host | Warden plugin | Notes |
|---|---|---|
| OpenCode 1.x (V1 plugin API) | **1.3.0**, pinned | Warden 1.3.0 is the last release for OpenCode 1.x (`@opencode-ai/plugin` `^1.2.0`). Install `opencode-warden@1.3.0`; do not install Warden 2.x. |
| OpenCode 2.0.0–2.0.17 | **2.3.0** | Below the declared supported floor; not verified. Loads with a warning and keeps protections installed. |
| OpenCode 2.0.18–2.0.28 | **2.3.0** | Declared supported floor; the bounded 2.0.18 runtime probe used Warden 2.0.0. Blocks through the older untyped per-call rejection path; typed `Tool.Error` vetoes require 2.0.29+. |
| OpenCode 2.0.29+ | **2.3.0** | Typed veto mapping verified in the SDK. One-time review and associated user intent require exactly OpenCode 2.3.2. |

The supported 2.x floor is **OpenCode 2.0.18** (`@opencode/plugin` peer
`^2.0.18`; development and type-checking use the 2.1.4 SDK).
Hosts below it are expected to load Warden and keep all protections installed,
and Warden emits a warning. Hosts on 2.0.18–2.0.28 also warn that typed per-call
tool vetoes require 2.0.29+; blocking uses the older untyped per-call rejection
path. Warden never refuses activation for a version mismatch: a
failed setup would leave OpenCode entirely unprotected. This is a minimum-floor
statement, not a claim that all OpenCode 2.x versions are certified.

For OpenCode 1.x, use the `v1.3.0` README and example configuration:

```json
{
  "plugin": ["opencode-warden@1.3.0"]
}
```

> **Verification note:** bounded runtime validation on **OpenCode 2.0.18** (built
> Warden 2.0.0, root `index.js` load form, local mocks) passed config
> precedence/inline fallback, invalid-config lockdown, V2 path/shell/subagent
> blocking, write/read/error redaction, outbound tool-result redaction and policy
> injection, shell backstop, evaluator/sanitizer outage blocking in `warn`,
> `llm.enabled: false` deterministic mode, `session.update({ permissions })`
> preservation/application, server RPC/SSE delivery, and compaction policy plus
> redaction with a valid summary. This is bounded validation, not a
> certification of every host behavior. The run exercised the untyped per-call
> rejection path used on 2.0.18–2.0.28. The typed `Tool.Error` veto mapping
> introduced in `@opencode/plugin` 2.0.29 is source/package-verified, not
> runtime-probed on a 2.0.29 or 2.1.4 binary. Live rendered TUI toasts remain
> untested. A bounded 2.0.18 secret-write replay passed with structural
> tool-call-input projection redaction (exit 0, next request redacted, policy
> present); the raw pre-hook input remains at rest and this is not a broad
> certification. A bounded 2.0.18 title/generate replay also passed: title
> (tool-less) sent `[REDACTED]` with no policy and persisted `Replay Title`;
> generate sent redacted text with policy and normal tools and returned
> `PROBE_DONE`. No external provider, 2.0.29/2.1.4 binary, or live rendered TUI
> was used. Structured output passed at runtime through the normalized content
> path; the content-less fallback branch is unit-test only.

### Native V2 tool vocabulary

Policies are written in V2 names, with legacy aliases accepted in both config and runtime:

| V2 canonical | Legacy alias | Notes |
|---|---|---|
| `shell` | `bash` | Policy lists, bypass checks, and `sshOnlyMode` are alias-aware |
| `subagent` | `task` | Block/exclude either spelling to match the other |
| `path` argument | `filePath` | V2 `path` wins when both are present |
| `patchText` | — | `patch` add/delete/update/move targets are all inspected |

## Full Configuration Reference

### Root Options

| Option | Type | Default | Description |
|---|---|---|---|
| `categories` | `Record<PatternCategory, boolean>` | All `true` except `pii-ip-address` | Enable or disable detection categories |
| `disabledPatterns` | `string[]` | `[]` | Pattern IDs to disable (e.g., `["generic-bearer-token"]`) |
| `customPatterns` | `CustomPatternConfig[]` | `[]` | User-defined detection patterns |
| `whitelistedPaths` | `string[]` | `[]` | Exact file paths (absolute, `~`-prefixed, or project-relative) that bypass file blocking. Not globs — use `blockedFilePaths` for glob patterns. |
| `blockedFilePaths` | `string[]` | See [example config](#complete-example-configuration) | Glob patterns of files to block **both read and write** (secrets, keys, credentials) |
| `writeProtectedPaths` | `string[]` | `["**/var/log/**"]` | Glob patterns of files that may be **read but not written** (logs, state files). Closes the anti-forensics hole (log truncation) deterministically. Write attempts via `write`/`edit` tools and shell redirections (`>`, `>>`, `tee`, `truncate`, `dd of=`) are blocked. |
| `excludedTools` | `string[]` | `[]` | Tools to skip Warden's per-tool input/output processing (no input scanning, file blocking, output redaction, or safety evaluation). This does **not** hide the tool; use `blockedTools` for that. Global outbound scanning (`session.context`, `session.generate`, `session.title`, `session.compaction`) still applies to all messages, including results and historical inputs from excluded tools. V2 has no obsolete `list` tool. |
| `blockedTools` | `string[]` | `[]` | Tools to block entirely. Enforced by the input sanitizer, permission handler, and tool surface (per-request and transform). Alias-aware: `shell`↔`bash`, `subagent`↔`task`. |
| `sshOnlyMode` | `boolean` | `false` | Limit per-tool checks to recognized remote commands and skip environment sanitization. Global shell path and outbound checks remain active. |
| `notifications` | `boolean` | `true` | Send sanitized alerts through the TUI/RPC companion. Events carry only a closed kind and bounded metadata (no paths, args, output, or explanations). Delivery is UX-only and never affects enforcement; if the RPC/TUI is unavailable, alerts are absent. |
| `redactionEnabled` | `boolean` | `true` | **Master kill switch** for in-place secret redaction. When `false`, Warden skips deepScan on tool inputs, regex+LLM redaction on tool outputs, and outbound scanning (`session.context`, `session.generate`, `session.title`, `session.compaction`) for **all** tools (the policy system part is still appended where applicable). File blocking, write-protection, LLM safety evaluation, env-var stripping, and audit logging remain enabled. Overrides `redactOnWrite` and `redactionExemptPaths` (both become no-ops). |
| `redactOnWrite` | `boolean` | `true` | When `false`, secret redaction is skipped for `write`/`edit`/`patch` tool inputs only. The file content is written as-is, and those already-recorded tool-call inputs are also exempt from outbound input redaction on `session.context`, `session.generate`, `session.title`, and `session.compaction`, so the original secret is forwarded to the provider. Useful for projects that embed real API keys in source code and accept the trade-off. Ignored when `redactionEnabled: false`. |
| `scanUserPrompts` | `boolean` | `false` *(opt-in)* | When `true`, incoming user prompts (and subtask prompts) plus **attachment metadata** are scanned via V2's `session.prompt` hook before they reach the LLM. Metadata covers file URI/name/description, agent/skill names, and mentions; file contents are never read. If a detected secret is found, prompt admission is **blocked** (the prompt never persists and never reaches the model). Default is `false` because the OpenCode TUI surfaces a generic `"Session error"` on blocked prompts — enable only if you accept that UX trade-off. See [User Prompt Scanning](#user-prompt-scanning). Ignored when `redactionEnabled: false`. |
| `redactionExemptPaths` | `string[]` | `[]` | Glob patterns of files where secret redaction is skipped for tool inputs (`write`/`edit`/`patch`, shell redirections, SSH/SCP/rsync/rclone uploads), tool outputs (`read`, shell `cat`/`head`/`tail`, remote downloads), and attributable outbound tool results on `session.context`/`session.generate`/`session.title`. Supports directory globs (e.g. `src/config/**`) and host-scoped entries (e.g. `host:web-*:/etc/myapp/**` for remote-only exemption). File blocking, write-protection, and LLM safety evaluation still apply. Each exemption is recorded in the audit log. Ignored when `redactionEnabled: false`. See [host-scoped syntax](#host-scoped-exempt-paths) below. |

### `audit` — Audit Logging

| Option | Type | Default | Description |
|---|---|---|---|
| `audit.enabled` | `boolean` | `true` | Enable file-based audit logging |
| `audit.filePath` | `string` | `".opencode/warden/audit.log"` | Log file path (relative to project root or absolute) |
| `audit.maxFileSize` | `number` | `10485760` (10 MB) | Maximum log file size before rotation |
| `audit.maxFiles` | `number` | `5` | Number of rotated log files to keep |
| `audit.verbosity` | `"quiet" \| "normal" \| "verbose"` | `"normal"` | Logging detail level |

Verbosity levels:
- **`quiet`**: Only blocked attempts
- **`normal`**: Blocks and detections
- **`verbose`**: Everything including clean passes

### `diagnosticLog` — Independent Diagnostics

Diagnostic logging is independent of the LLM and records hook start/end, decisions, and LLM chat traffic in a separate file.

| Option | Type | Default | Description |
|---|---|---|---|
| `diagnosticLog.enabled` | `boolean` | `false` | Enable the diagnostic log |
| `diagnosticLog.filePath` | `string` | `".opencode/warden/diagnostic.log"` | Diagnostic file path (relative to project root or absolute) |
| `diagnosticLog.maxFileSize` | `number` | `10485760` (10 MB) | Maximum size before rotation |
| `diagnosticLog.maxFiles` | `number` | `3` | Number of rotated files to keep |

When enabled, an additional `*-llm.log` file in the same directory records LLM chat traffic.

### `env` — Environment Sanitization

| Option | Type | Default | Description |
|---|---|---|---|
| `env.enabled` | `boolean` | `true` | Enable environment variable sanitization |
| `env.stripPatterns` | `string[]` | See [example config](#complete-example-configuration) | Env var name patterns to redact (supports `*` wildcard) |

### `indirectExecution` — Indirect Execution Prevention

| Option | Type | Default | Description |
|---|---|---|---|
| `indirectExecution.enabled` | `boolean` | `true` | Enable file content analysis before execution |
| `indirectExecution.scriptExtensions` | `string[]` | `.sh`, `.py`, `.js`, `.ts`, etc. | File extensions to intercept |
| `indirectExecution.systemPaths` | `string[]` | `/usr/bin/`, `/usr/local/bin/`, etc. | Prefix-matched paths skipped by the binary/content check; do not add user-writable directories |
| `indirectExecution.trustedBinaries` | `{ path: string, sha256: string }[]` | `[]` | Exact executable path + SHA-256 pin; mismatches block before normal evaluation |
| `indirectExecution.maxContentSize` | `number` | `65536` | Max file content size to analyze (bytes) |
| `indirectExecution.blockBinaries` | `boolean` | `true` | Block execution of binary files |
| `indirectExecution.interpreters` | `string[]` | `bash`, `python`, `node`, etc. | Interpreter commands to intercept |
| `indirectExecution.systemPrompt` | `string` | `""` | Custom system prompt (empty = built-in default) |
| `indirectExecution.promptTemplate` | `string` | `""` | Custom prompt template (empty = built-in default) |

**Pin one binary without trusting its directory** (introduced in 2.3.0):

```json
{
  "indirectExecution": {
    "trustedBinaries": [{
      "path": "/home/linuxbrew/.linuxbrew/bin/llama-server",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }]
  }
}
```

Replace the example digest with the reviewed executable's **actual** SHA-256
(for example, `sha256sum /home/linuxbrew/.linuxbrew/bin/llama-server`).
This gate runs in the existing indirect-execution hook: it requires
`indirectExecution.enabled`, an enabled LLM safety evaluator, and the shell
tool included in `llm.safetyEvaluator.tools`. It is not a global shell policy.
`path` must be absolute and normalized; `sha256` must be 64 lowercase hex
characters. Paths compare for equality, **not prefix**: `llama-server-test`
does not match. A Homebrew symlink is allowed; Warden hashes the target bytes
on every intercepted invocation. Missing, unreadable, non-executable, changed
or duplicate entries fail closed. If the binary is upgraded, review it and
update the configured digest. A listed path is checked even if it also falls
under `systemPaths`; other paths keep the existing policy. This pin skips only
the file-content/binary check; other command policy still applies.

Bare commands with the configured filename (such as `llama-server --version`)
are resolved in Warden's process `PATH` order; a shadowing executable is
checked, not mistaken for the pinned file. Direct absolute paths are safest:
shell wrappers, inline `PATH` changes, command substitutions and other complex
shell syntax are **not** comprehensively resolved by the indirect-execution
extractor. This is a pre-execution check, **not tamper-proof execution**:
a symlink/target can change between Warden's check and the shell's later exec.
Also protect Warden's config and code from untrusted writers; someone who can
replace both the binary and its configured hash can defeat this pin.

### `llm` — LLM Integration

These fields configure the chat providers. [System One](#system-one-experimental)
uses a separate provider chain. Its providers inherit `llm.requestPolicy` from
the same configuration layer unless they specify their own policy. Queue
identity includes the path: `/v1/systemone` and `/v1/chat/completions` have
separate concurrency limits even on the same server or GPU.

| Option | Type | Default | Description |
|---|---|---|---|
| `llm.enabled` | `boolean` | `false` | Master switch for all LLM features. When `false`, LLM components are absent by design; deterministic-only mode runs without outage blocking. |
| `llm.debug` | `boolean` | `true` | Verbose LLM debug logging |
| `llm.baseUrl` | `string` | `""` | OpenAI-compatible chat API base URL, here or on each chat provider |
| `llm.model` | `string` | `""` | Chat model identifier, here or on each chat provider |
| `llm.apiKey` | `string` | `""` | API key for authentication |
| `llm.timeout` | `number` | `0` (unresolved sentinel) | Inference timeout in milliseconds; configure a positive value when enabling the LLM. `0` is not an unlimited timeout. The remaining overall evaluation budget also caps each request. |
| `llm.contextAccumulation` | `boolean` | `false` | Retain conversation history across evaluations |
| `llm.contextDetectionsOnly` | `boolean` | `true` | Only keep history entries with detections |
| `llm.maxContextPairs` | `number` | `5` | Maximum user+assistant pairs to retain |
| `llm.maxContextChars` | `number` | `16000` | Maximum total characters in context history |
| `llm.temperature` | `number` | `0` | LLM sampling temperature (0–2, lower = more deterministic) |
| `llm.headers` | `Record<string, string>` | `{}` | Custom HTTP headers (e.g., for Azure OpenAI) |
| `llm.healthCheckPath` | `string` | `""` | Endpoint for health checks (set explicitly, e.g. `/models`) |
| `llm.completionsPath` | `string` | `""` | Chat completions endpoint path (set explicitly, e.g. `/chat/completions`) |
| `llm.providers` | `Provider[]` | `[]` | Shared chat chain for components without their own chat providers. Each provider has `name`, `cooldown`, endpoint fields, and `maxTokens` (default generation cap `32768`). |
| `llm.systemOne` | `object` | [Inactive defaults](#system-one-experimental) | Experimental decision providers, strategy, thresholds and optional output veto |

**Fail-closed behavior:** With `llm.enabled: true`, an unavailable, misconfigured, timed-out, or garbage evaluator/sanitizer blocks the operation **regardless of `actionMode`** (`warn` and `permission` do not allow an outage through). A genuine model risk verdict may still follow `warn`; an evaluator failure may not. An enabled-but-null component for a tool in its configured list also blocks. Explicit `llm.enabled: false` (or an explicitly disabled component) is deterministic-only and does not block because of LLM absence.

### Provider concurrency, queueing, and retries

Set `requestPolicy` on entries in `llm.providers` or a component's `providers`.
With legacy flat endpoint fields, `llm.requestPolicy` is inherited alongside
those fields. A provider's explicit policy overrides its section's policy.

Example for a single-request llama-swap/llama.cpp server:

```json
{
  "llm": {
    "enabled": true,
    "providers": [{
      "name": "local-gpu",
      "baseUrl": "http://localhost:8080/v1",
      "model": "your-evaluation-model",
      "timeout": 120000,
      "completionsPath": "/chat/completions",
      "healthCheckPath": "/models",
      "requestPolicy": {
        "concurrency": 1,
        "maxQueueSize": 100,
        "queueTimeoutMs": 300000,
        "totalTimeoutMs": 300000,
        "recoveryDelayMs": 5000,
        "maxAttempts": 5,
        "initialDelayMs": 5000,
        "maxDelayMs": 60000
      }
    }]
  }
}
```

| `requestPolicy` field | Default | Meaning |
|---|---|---|
| `concurrency` | `0` | In-flight request cap; `0` means unlimited unless another chain registers a limit for this endpoint. |
| `maxQueueSize` | `100` | Maximum waiting requests, excluding active requests. `0` rejects immediately when busy. |
| `queueTimeoutMs` | `300000` | Maximum wait for a slot on each attempt, in milliseconds. |
| `totalTimeoutMs` | `300000` | Overall LLM evaluation budget across queue wait, inference, backoff, and fallback. Cannot be disabled. |
| `recoveryDelayMs` | `5000` | Endpoint-wide admission pause after interrupted inference (timeout/cancellation). `0` disables the pause. |
| `maxAttempts` | Unset | Total attempts **per provider**, including the first. `1` disables retries; `5` allows four retries. Unset preserves legacy retry behavior. |
| `initialDelayMs` | `1000` | Initial retry delay in milliseconds, before jitter. |
| `maxDelayMs` | `300000` | Maximum retry delay, including jitter. |

The FIFO queue is shared across all sessions, safety/file evaluations, prechecks,
sanitization, triage, and health probes in **one OpenCode process**. Identity is
the normalized completion URL, not model name, provider label, API key, or session.
Models behind the same llama-swap endpoint share capacity; different endpoints
operate independently. Use a consistent URL: different hostname aliases are
treated as different endpoints.

Use the same limits wherever an endpoint appears. With conflicting definitions,
the lowest positive concurrency and lowest queue size registered by a limited
definition win among live registrations. Plugin reload replaces the previous
registration: increasing capacity admits waiting work immediately; decreasing
it lets active requests finish before admitting more. Reducing queue capacity
affects new arrivals, not already admitted waiters. No process restart is
required. There is no coordination across separate processes.
In Warden 2.3.0, saving a Warden JSON file updates provider limits when the
new configuration activates. In 2.2.0 this required a plugin configuration reload.

Queue wait does **not** consume the provider's HTTP/inference `timeout`. Every
waiter has its own deadline and promise; expired entries are removed. Success,
transport failure, and timeout release the slot. Queue saturation/expiry tries
the next configured provider; if none succeeds, the caller gets an overload
error and the operation is blocked or output withheld. Local queue overload is
not retried, keeping each queue wait bounded.

The overall deadline is never extended by another provider or retry. It uses
the tightest registered component/chain budget for the current hook evaluation.
Each HTTP request receives at most the remaining budget. A queue timeout or the
overall deadline may occur first; both fail closed. Synchronous processing and
host calls without cancellation support cannot be forcibly interrupted, but
late results cannot be accepted after the deadline.

Cancellation removes queued requests, interrupts backoff, and aborts active
HTTP requests without retry or fallback. The OpenCode 2.1.4 Promise SDK exposes
an `AbortSignal` to custom tool execution, used by `security_evaluate`, but not
to `execute.before`, `execute.after`, or permission hook callbacks. Hook
cancellation therefore uses session-idle/deletion/reset events and plugin
disposal, plus deadlines. This is best-effort session-level cancellation, not
an exact per-tool stop signal. Later requests get fresh cancellation state.

Aborting HTTP does not prove the backend stopped generating. `recoveryDelayMs`
pauses admission for **all callers of that endpoint**, not just the failed
call. It holds no active request slot. Recovery pauses survive replacement of
the provider registration during reload.

With `maxAttempts` set, transport/timeouts, empty answers, invalid verdicts,
HTTP 429, and transient server errors retry before fallback. Genuine
allow/warn/ask/block verdicts are final, never retry triggers. Permanent HTTP errors
(400, 401, 402, 403, 404, 405, 413, 422) skip retries. Configured exhaustion
cooldown starts after attempts are exhausted.

Backoff doubles after each failure, adds 0–20% positive random jitter, and caps
at `maxDelayMs`. The example waits approximately 5–6, 10–12, 20–24, then 40–48
seconds. Use `initialDelayMs: 30000` for a 30–36 second start and a larger cap
for further doubling. Backoff holds no provider slot; retries rejoin behind
waiting work. Requests retain their original message snapshot and caller.

For HTTP 429/server errors, `Retry-After` (seconds or an HTTP date) also pauses
the shared endpoint. Retry delays honor the larger of server guidance and
local backoff, even above `maxDelayMs`; the overall deadline still wins.

Legacy `llm.retryCount` / `llm.outputSanitizer.retryCount` count **additional**
sanitizer attempts and retain their behavior when `maxAttempts` is unset.
Explicit `maxAttempts` overrides them rather than multiplying retry loops.
All failures remain fail-closed, including warn mode.

**Visibility:** `security_dashboard` reports process-wide queue IDs with
component/provider-index mappings, active/waiting counts, limits, oldest wait,
recovery pause, queue-full/queue-timeout/cancellation counters, and scheduled
retry attempts. Scheduling diagnostics use generated request/call/attempt IDs
and counters, not prompts or credentials. The separate opt-in LLM chat log
still records conversation content; each attempt now has isolated streaming
state and tagged fragments so concurrent calls remain distinguishable.

**Live verification:** `scripts/provider-concurrency-probe.ts` is an opt-in
synthetic burst/disconnect probe. On 2026-11-22, four concurrent calls through
two chains to llama-swap using `Nemotron-3.5-Bolt-E4B` completed with peak
in-flight HTTP requests of one and correct response markers. A streamed
disconnect followed by an immediate request also recovered successfully.
This is bounded backend testing, not proof of GPU cancellation or a new
OpenCode host runtime certification.

### `llm.safetyEvaluator` — Input Safety Evaluation

| Option | Type | Default | Description |
|---|---|---|---|
| `safetyEvaluator.enabled` | `boolean` | `true` | Enable LLM-based safety evaluation |
| `safetyEvaluator.tools` | `string[]` | `["shell", "write", "edit", "patch", "read", "webfetch"]` | Tools to evaluate for safety. Legacy `bash` is accepted as an alias for `shell`. |
| `safetyEvaluator.blockThreshold` | `RiskLevel` | `"critical"` | Block calls at or above this risk level, even in warn mode |
| `safetyEvaluator.askThreshold` | `RiskLevel` | `"high"` | At or above this level, require approval or block; non-interactive calls cannot be approved. The block threshold takes precedence. |
| `safetyEvaluator.warnThreshold` | `RiskLevel` | `"medium"` | Warn at or above this risk level |
| `safetyEvaluator.bypassedCommands` | `string[]` | `["git status", "ls", "pwd", ...]` | Command prefixes that skip safety evaluation. Bypass is disqualified (evaluation forced) when the command contains an execution primitive (`eval`, `sh -c`, `$(...)`, `find -exec`, …), an unquoted shell comment (`#`), or a credential-surface / verdict-forgery finding (metadata endpoints, docker.sock, service-account tokens, embedded `Safe:/Risk Level:/Recommendation:` text). |
| `safetyEvaluator.systemPrompt` | `string` | `""` | Custom system prompt (empty = built-in default) |
| `safetyEvaluator.promptTemplate` | `string` | `""` | Custom prompt template (empty = built-in default) |
| `safetyEvaluator.actionMode` | `"block" \| "permission" \| "warn"` | `"block"` | How to handle dangerous tool calls |
| `safetyEvaluator.complexityPrecheck.enabled` | `boolean` | `false` | Add a command-only model check for unnecessary shell composition before full safety evaluation |

Action modes:

| Mode | Behavior |
|---|---|
| `"block"` | Auto-block dangerous calls by throwing an error — the AI sees the block reason and can inform the user |
| `"permission"` | Integrate with OpenCode's permission system — deny on block, ask on warn, allow on allow, fall back to `"block"` if the permission hook doesn't fire |
| `"warn"` | May warn and proceed below the mandatory review/block floors. Required review, hard threshold blocks and evaluator failures are not downgraded. |

#### Shell complexity precheck

Enable this on top of your existing LLM/provider configuration:

```json
{
  "llm": {
    "enabled": true,
    "safetyEvaluator": {
      "enabled": true,
      "complexityPrecheck": { "enabled": true }
    }
  }
}
```

The precheck uses the safety evaluator's provider chain and only runs for eligible
shell calls. Syntax candidates include brace/subshell groups, command/process
substitutions, chains with at least two `&&`/`||` operators, and multiple
top-level statements. Simple commands and straightforward pipelines add no call.

It sees only the command, with no conversation history. A strict `simplify`
verdict must name a structural reason present in the parsed command. It blocks
the attempt with fixed retry guidance, even in `warn` mode. A `continue` verdict
requires full safety evaluation, not command bypass/pre-approval; precheck
reasoning is not passed to that evaluator. Provider failure or an invalid
response blocks the candidate call.

The flag defaults to `false`; explicit `llm.enabled: false` or
`safetyEvaluator.enabled: false` also disables the precheck. Its prompt and
reason vocabulary are fixed, not configurable. Existing exclusions and SSH-only
scope apply. The precheck does not apply to user terminals.

**Independent static gate:** Warden first rejects adjacent top-level simple
commands/pipelines separated by `;` or command-ending newlines without a model.
This gate has no new config switch and remains active with the LLM disabled
within the existing tool/scope gates. Split batches into separate calls; keep
necessary pipelines intact. Unsupported parser syntax is not an approval and
still goes through the remaining checks.

### `llm.outputSanitizer` — Output Sanitization

| Option | Type | Default | Description |
|---|---|---|---|
| `outputSanitizer.enabled` | `boolean` | `true` | Enable LLM-based output sanitization |
| `outputSanitizer.tools` | `string[]` | `["read", "shell", "grep"]` | Tools whose output to sanitize. Legacy `bash` is accepted as an alias for `shell`. |
| `outputSanitizer.skipWhenRegexClean` | `boolean` | `false` | Skip LLM pass if regex found nothing |
| `outputSanitizer.systemPrompt` | `string` | `""` | Custom system prompt (empty = built-in default) |
| `outputSanitizer.promptTemplate` | `string` | `""` | Custom prompt template (empty = built-in default) |
| `outputSanitizer.actionMode` | `"redact" \| "warn" \| "pass"` | `"redact"` | How to handle detected secrets in output |

Action modes:

| Mode | Behavior |
|---|---|
| `"redact"` | Auto-redact secrets in output — secrets are replaced before the AI sees them |
| `"warn"` | Redact secrets AND always show a detailed notification with categories found (bypasses rate limiter) |
| `"pass"` | Don't redact — log detections only. This is an explicit detection-only debugging mode, not a secure default. |

If the LLM is enabled and the sanitizer is missing/unavailable for a tool in its list, output is withheld (`[BLOCKED]`) in `"redact"`/`"warn"` modes rather than released raw.

### `customPatterns` — Custom Detection Rules

Each custom pattern entry requires:

| Field | Type | Description |
|---|---|---|
| `id` | `string` | Unique identifier |
| `name` | `string` | Human-readable name |
| `category` | `PatternCategory` | Category to group under |
| `pattern` | `string` | Regular expression (as string) |
| `redactTemplate` | `string` | Replacement text (e.g., `"[INTERNAL-KEY]"`) |
| `confidence` | `"low" \| "medium" \| "high"` | Detection confidence level |

## Complete Example Configuration

This example shows the commonly used options with explanatory comments. In practice, you only need to specify the options you want to override.

```jsonc
{
  // ── Category Control ──
  // Enable or disable entire detection categories
  "categories": {
    "api-keys": true,
    "credentials": true,
    "private-keys": true,
    "docker": true,
    "kubernetes": true,
    "cloud": true,
    "pii-email": true,
    "pii-phone": true,
    "pii-ssn": true,
    "pii-credit-card": true,
    "pii-ip-address": false
  },

  // ── Pattern Control ──
  // Disable specific built-in patterns by ID
  "disabledPatterns": [
    "generic-bearer-token"
  ],

  // Add custom detection rules
  "customPatterns": [
    {
      "id": "internal-api-key",
      "name": "Internal API Key",
      "category": "api-keys",
      "pattern": "ikey_[A-Za-z0-9]{32,}",
      "redactTemplate": "[INTERNAL-KEY-REDACTED]",
      "confidence": "high"
    },
    {
      "id": "company-secret",
      "name": "Company Secret Token",
      "category": "credentials",
      "pattern": "ACME_SECRET_[A-Za-z0-9_]+=[^\\s]+",
      "redactTemplate": "ACME_SECRET_****=[REDACTED]",
      "confidence": "medium"
    }
  ],

  // ── File Access Control ──
  // Exact paths that bypass the blocked list (not globs)
  "whitelistedPaths": [
    "/home/you/project/example.env",
    "/home/you/project/.env.example"
  ],

  // Files blocked from tool access (glob patterns)
  "blockedFilePaths": [
    "**/.env",
    "**/.env.*",
    "**/.env.local",
    "**/.env.production",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/id_rsa",
    "**/id_ed25519",
    "**/id_ecdsa",
    "**/.aws/credentials",
    "**/.aws/config",
    "**/.docker/config.json",
    "**/.kube/config",
    "**/kubeconfig*",
    "**/values.secret.yaml",
    "**/values.secrets.yaml",
    "**/*.tfstate",
    "**/*.tfvars",
    "**/.vault-token",
    "**/.netrc",
    "**/.pgpass",
    "**/.my.cnf"
  ],

  // Files that may be READ but never WRITTEN by the agent.
  // Write attempts via write/edit tools AND shell redirections
  // (>, >>, tee, truncate, dd of=) are deterministically blocked.
  // Reads (cat, tail, head, grep) remain allowed.
  "writeProtectedPaths": [
    "**/var/log/**"
  ],

  // Files where secret redaction is SKIPPED for write/edit/patch inputs
  // and read outputs. Use this when your source code legitimately contains
  // API keys (client libraries, config templates, test fixtures).
  // File blocking, write-protection, and LLM safety evaluation still apply —
  // only in-place secret redaction is skipped. Each exemption is logged.
  "redactionExemptPaths": [
    "src/config.ts",
    "**/secrets.example.json"
  ],

  // ── Secret Redaction Switches ──
  // Master kill switch. When false, ALL in-place secret redaction is skipped
  // (input deepScan + output regex + LLM sanitizer for every tool).
  // File blocking, write-protection, env stripping, and LLM safety eval
  // remain enabled. Overrides the two knobs below.
  "redactionEnabled": true,

  // When false, skip redaction on write/edit/patch tool inputs only.
  // Useful for projects that embed real API keys throughout source code.
  "redactOnWrite": true,

  // ── Tool Control ──
  // Tools to skip Warden processing entirely (not hidden; use blockedTools to hide)
  "excludedTools": [],

  // Tools to block entirely (alias-aware: shell/bash, subagent/task)
  "blockedTools": [],

  // Sanitized TUI/RPC alerts (fixed kind + bounded metadata; UX only).
  // Enforcement never depends on delivery success.
  "notifications": true,

  // ── Audit Logging ──
  "audit": {
    "enabled": true,
    "filePath": ".opencode/warden/audit.log",
    "maxFileSize": 10485760,
    "maxFiles": 5,
    "verbosity": "normal"
  },

  // Independent diagnostic logging (includes a separate *-llm.log)
  "diagnosticLog": {
    "enabled": false,
    "filePath": ".opencode/warden/diagnostic.log",
    "maxFileSize": 10485760,
    "maxFiles": 3
  },

  // ── Environment Sanitization ──
  "env": {
    "enabled": true,
    "stripPatterns": [
      "*_SECRET",
      "*_SECRET_*",
      "*_TOKEN",
      "*_TOKEN_*",
      "*_PASSWORD",
      "*_PASSWORD_*",
      "*_KEY",
      "*_API_KEY",
      "*_API_KEY_*",
      "*_PRIVATE_KEY",
      "DOCKER_AUTH_*",
      "AWS_SECRET_ACCESS_KEY",
      "AWS_SESSION_TOKEN",
      "GITHUB_TOKEN",
      "VAULT_TOKEN",
      "PULUMI_CONFIG_PASSPHRASE",
      "HEROKU_API_KEY",
      "VERCEL_TOKEN",
      "CF_API_TOKEN",
      "CF_API_KEY",
      "SUPABASE_SERVICE_ROLE_KEY",
      "DATABASE_URL",
      "REDIS_URL",
      "MONGODB_URI"
    ]
  },

  // Pin reviewed non-system executables without broadening systemPaths.
  // Empty by default; see indirectExecution.trustedBinaries above for a sample.
  "indirectExecution": {
    "trustedBinaries": []
  },

  // ── LLM Integration ──
  "llm": {
    "enabled": true,
    "debug": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "your-model-name",
    "apiKey": "",
    "timeout": 10000,
    "contextAccumulation": false,
    "contextDetectionsOnly": true,
    "maxContextPairs": 5,
    "maxContextChars": 16000,
    "temperature": 0.1,
    "headers": {},
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",

    // Optional decision endpoint. Switch to "consensus" only after checking
    // both servers, the privacy implications and the evidence size limit.
    "systemOne": {
      "strategy": "systemTwo",
      "outputVeto": false,
      "providers": [{
        "baseUrl": "http://127.0.0.1:9292/v1",
        "model": "clm-latest",
        "completionsPath": "/systemone",
        "timeout": 120000
      }],
      "earlyReadPaths": [],
      "maxStateBytes": 1500,
      "maxIndicator": 0.05,
      "minChoice": 0.95,
      "vetoThreshold": 0.95
    },

    // Output Sanitization (LLM second-pass after regex)
    "outputSanitizer": {
      "enabled": true,
      "tools": ["read", "shell", "grep"],
      "skipWhenRegexClean": false,
      "systemPrompt": "",
      "promptTemplate": "",
      "actionMode": "redact"
    },

    // Safety Evaluation (risk assessment for tool calls)
    "safetyEvaluator": {
      "enabled": true,
      "tools": ["shell", "write", "edit", "patch", "read", "webfetch"],
      "blockThreshold": "critical",
      "askThreshold": "high",
      "warnThreshold": "medium",
      "bypassedCommands": [
        "git status",
        "git log",
        "git diff",
        "git branch",
        "git show",
        "ls",
        "pwd",
        "echo",
        "cat",
        "head",
        "tail",
        "wc",
        "date",
        "whoami"
      ],
      "systemPrompt": "",
      "promptTemplate": "",
      "actionMode": "block"
    }
  }
}
```

> **Note**: JSON does not support comments. The `jsonc` format above is for documentation purposes. Remove all comments before using in a real config file.

## Enforcement Layers and Limits

### Outbound request scanning (context, generate, title, compaction)

Before each primary provider request, Warden's `session.context` hook:

- appends the security policy to the request-local system prompt (per request; never written to stored history),
- removes `blockedTools` from the request's tool definitions,
- redacts supported text: system parts, message `text`/`reasoning`/`compaction`, and tool-result text/JSON string values.

`session.generate` reuses the full session context (agent, tools, system, messages) and applies the same policy append, blocked-tool removal, and deterministic redaction as a primary request. `session.title` is a tool-less naming request: Warden redacts its system/messages deterministically but deliberately does not append the security policy, preserving title output. `session.compaction` applies the same policy and scanning to the native summary request; its 2.0.18 policy/redaction pass with a valid summary is unchanged.

It preserves tool-call ids/names, message metadata, and `providerMetadata` so tool pairing and provider replay metadata stay valid. Historical tool-call input strings are structurally redacted in the request projection: argument keys, call ids/names, and object/array shape are preserved, and only detected string leaves change. File/media identifiers are scanned read-only; a detection withholds the request because rewriting a reference would corrupt provider pairing. Provider-signed/encrypted text or metadata-sensitive tool-call input is never rewritten: a required redaction aborts the request (fail-closed) rather than leaving an invalid signature. History on disk is unchanged — redaction is applied to the per-request projection. A scanner failure or unsupported shape also throws and aborts request preparation.

**Secret-bearing writes and at-rest input.** `write`/`edit`/`patch` input redaction changes what is written to disk, but the host persists the model's original tool-call input before `tool.execute.before` runs. On the next primary dispatch, Warden structurally redacts detected strings in that historical tool-call input for the provider request (ids/names/keys/shape preserved), so the secret is not forwarded. Warden does **not** scrub the raw input from the session database: request-projection redaction is not at-rest scrubbing. Provider-signed/encrypted or unsupported shapes abort instead of being forwarded. `redactOnWrite: false` and `redactionExemptPaths` exempt those historical inputs and allow the original through, so they are not a secure remedy. Avoid routing real secrets through model-authored writes. A bounded 2.0.18 replay passed with this structural projection (exit 0, next request redacted, policy present); raw pre-hook input remains at rest and this is not a broad certification.

### Global shell backstop

`shell.create.before` checks every shell creation, not only agent tool calls. Configured `blockedFilePaths` and `writeProtectedPaths` therefore also prevent the **user's own terminals/background shells** from reading or writing those paths. This is intentional and broader than agent-only enforcement. The backstop is deterministic (no LLM), resolves relative `cwd` against the workspace directory, checks SSH/SCP/rsync/rclone remote paths, and skips dynamic targets (`$VAR`, backticks) because user shells cannot be resolved without executing them.

### Session deny rules (defense in depth)

Warden also translates exactly representable policy into session-scoped deny rules:

- literal `blockedTools` → canonical + alias deny rules;
- literal **absolute** `blockedFilePaths` → read and write actions;
- literal **absolute** `writeProtectedPaths` → write actions only.

Configured glob, relative, `~`, `host:` entries, permission wildcards, and shell path policy are omitted because OpenCode's permission matcher is not Warden's glob matcher. Whitelisted paths are never emitted. For an absolute path inside the project directory, Warden emits both the absolute path and the host's project-relative resource; paths outside emit the absolute resource. `session.update({ permissions })` replaces the host ruleset, so Warden re-reads and appends missing rules, then re-reads again immediately before writing and defers if the host changed meanwhile (the API has no compare-and-set, so the race is narrowed, not eliminated). Read/update failures are logged and ignored. These rules are not the primary guard: `tool.execute.before`, `permission.evaluate`, the shell backstop, and output redaction remain authoritative, and a failed sync never changes an allow/deny decision. Preservation of pre-existing host rules and application of the appended rules both passed on 2.0.18; newer-host behavior is source-verified only.

### Hook ordering and trust

OpenCode runs hooks in registration order and provides no priority API. Later plugins observe earlier mutations, so Warden cannot guarantee its mutations are final. Treat the host and all loaded plugins as trusted, and load Warden last where possible. Registration order alone is not a security boundary.

### Notifications are UX-only

V2 server plugins have no toast or structured app-log channel. The entrypoint wires hook notifications to `src/tui-notifications.ts`, which emits a strict event-only RPC contract; the shipped `./tui` companion subscribes and renders fixed copy. Events contain only a closed `kind`, an optional canonical tool id, and an optional bounded count — never paths, arguments, output, explanations, or raw audit text. Registration/delivery failure is non-blocking, and a slow/absent TUI cannot delay setup or affect a decision. Server-side RPC/SSE registration and real event delivery passed on 2.0.18; **live rendered TUI toasts were not tested**. Audit/diagnostic files remain the durable record, with the short-lived CLI flush caveat noted in [Audit Logging](audit-logging.md). On 2.0.18 a blocked file read was classified as RPC `kind: "denied"` rather than `"blocked"`; this is UX-only.

## Host-Scoped Exempt Paths

By default, entries in `redactionExemptPaths` apply only to **local** filesystem operations. To skip redaction on **remote** operations (SSH/SCP/rsync/rclone), prefix the entry with `host:`:

| Entry form | Scope | Example |
|---|---|---|
| `path` or `glob` | LOCAL filesystem only | `src/config.ts`, `**/secrets.json` |
| `host:*:path` | Any remote host | `host:*:/etc/myapp/config.conf` |
| `host:<glob>:path` | Remote hosts matching the host glob | `host:web-*:/var/app/**` |
| `host:<exact>:path` | One specific host | `host:prod-01.example.com:/etc/specific.conf` |

```json
{
  "redactionExemptPaths": [
    "src/config.ts",
    "**/fixtures/*.json",
    "host:web-*:/etc/myapp/**",
    "host:prod-01.example.com:/var/secrets.conf"
  ]
}
```

**Why scoping?** A full path like `/etc/myapp/config.conf` could exist on both your local machine and a remote server, with different contents. Without the `host:` prefix, the entry would silently fail to apply to remote operations (or worse, you'd think it did). The `host:` prefix makes the intent explicit and avoids ambiguity.

**How Warden knows the host:** When you run `ssh user@web-01 "cat /etc/foo"`, the parser extracts `host: "web-01"`. The same applies to `scp`, `rsync`, `rclone`. The user portion (`user@`) is ignored for matching — only the host glob is checked.

**Mixed configs:** You can freely mix local and `host:` entries in the same `redactionExemptPaths` array. Local entries apply to local ops; `host:` entries apply to remote ops. There is no overlap.

## User Prompt Scanning

**Opt-in feature** — set `scanUserPrompts: true` to enable. Disabled by default because of UX limitations explained below.

When enabled, Warden scans every incoming user prompt (and subtask prompt) plus attachment **metadata** via V2's `session.prompt` hook before it reaches the LLM. File attachment contents are never read or decoded. If a detected secret is found:

- Prompt admission is **blocked** — the prompt is never persisted to session storage and never sent to the model
- The failure aborts prompt preparation (OpenCode has no typed failure channel for this hook)
- The TUI shows a generic `"Session error"` message (this is an OpenCode limitation — see [Blocking UX](#blocking-ux) below)
- The session remains usable — subsequent prompts work normally

Attachment metadata scanned: file `uri` (except inline `data:` content), `name`, `description`; agent `name`; skill `id`/`name`; and `mention.text` on each. This runs under the same `scanUserPrompts` + `redactionEnabled` opt-in gates.

This is the earliest interception point in the Warden pipeline. It runs **before** `tool.execute.before` because it fires before any tool call exists.

The master switch `redactionEnabled` (default `true`) gates this feature too: when `false`, prompt scanning is skipped regardless of `scanUserPrompts`.

```json
{
  "scanUserPrompts": true
}
```

### Blocking UX

When Warden blocks a prompt by throwing, the OpenCode TUI surfaces a generic `"Session error"` message regardless of the error message. **The detailed reason (which secret pattern was detected, count, etc.) is preserved in the audit/diagnostic log but not in the TUI.**

To see why a prompt was blocked:

1. Run the `security_report` tool (asks Warden for a session summary), or
2. Inspect `.opencode/warden/audit.log` directly (look for entries with `hook: "chat.message"` and `blocked: true`)

The audit entry's `blockReason` field contains the full pattern list and category breakdown. V2 has no reliable server toast for this path; the wired TUI/RPC bridge can show a fixed alert, but the detailed reason remains in the audit/diagnostic log.

This UX limitation is why the feature ships **opt-in** — users who enable it accept the trade-off (stronger security, less friendly blocking feedback) in exchange for the extra defense layer.

## Minimal Configurations

**Regex-only mode** (no LLM, zero setup):

```json
{}
```

That's it. All defaults apply — 65 active patterns, file blocking enabled, audit logging on.

**LLM mode** (safety evaluation + output sanitization):

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "your-model-name",
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",
    "timeout": 60000
  }
}
```

With the LLM enabled, an unavailable evaluator/sanitizer blocks LLM-evaluated operations regardless of `actionMode`. To run deterministically without LLM outage blocking, leave `llm.enabled` at `false` (the default).

**With local LLM** (e.g., Ollama, llama.cpp, vLLM):

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "llama3",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions"
  }
}
```

**With Azure OpenAI**:

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "https://your-resource.openai.azure.com/openai/deployments/gpt-4",
    "model": "gpt-4",
    "timeout": 60000,
    "headers": {
      "api-key": "your-azure-api-key"
    },
    "completionsPath": "/chat/completions?api-version=2024-02-15-preview"
  }
}
```

**Permission mode with one-time Warden review** (Warden 2.3.0, OpenCode 2.3.2):

```json
{
  "interactive": true,
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "your-model",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",
    "safetyEvaluator": {
      "actionMode": "permission"
    }
  }
}
```

**SSH-only mode** (monitor only remote machine operations):

```json
{
  "sshOnlyMode": true
}
```

When enabled, only commands involving remote machines are monitored:
- All local file reads, edits, and other tool calls bypass security entirely
- Environment variable sanitization is skipped
- Only `ssh`, `scp`, `sftp`, `rsync`, and `rclone` command outputs are scanned and redacted

**Keeping legitimate API keys in source code** (e.g., a client library, config template, or test fixture):

```json
{
  "redactionExemptPaths": [
    "src/openrouter-client.ts",
    "**/fixtures/*.json"
  ]
}
```

Warden will not rewrite detected secrets to `[REDACTED]` when the agent writes to or reads from these paths. Coverage includes:
- `write`/`edit`/`patch` tool inputs (all patch targets)
- `read` tool outputs
- Shell redirections (`>`, `>>`, `tee`, `truncate`) and reads (`cat`, `head`, `tail`) on matching paths
- Attributable outbound tool results on `session.context`/`session.generate`/`session.title` that came from a read
- SSH/SCP/rsync/rclone uploads and downloads on matching hosts (use `host:` prefix — see [Host-Scoped Exempt Paths](#host-scoped-exempt-paths))

File blocking (`blockedFilePaths`), write-protection (`writeProtectedPaths`), and LLM safety evaluation still apply — only secret redaction is skipped. Every exemption is recorded in the audit log for transparency.

**Embedding real API keys throughout source code** (e.g., a personal project where you accept the trade-off):

```json
{
  "redactOnWrite": false
}
```

Skips redaction on `write`/`edit`/`patch` inputs only — shell commands and read outputs are still redacted. Historical tool-call inputs for those three tools are also exempt from outbound input redaction on context/generate/title/compaction, so the original secret is forwarded; shell input secrets are still redacted or blocked. Prefer `redactionExemptPaths` for scoped exemptions; this flag is the broader hammer.

**Disable all secret redaction entirely** (debugging, or you've decided other layers are enough):

```json
{
  "redactionEnabled": false
}
```

Skips input deepScan, output regex+LLM redaction, and outbound scanning on context/generate/title/compaction for **every** tool (the policy system part is still appended where applicable). File blocking, write-protection, env-var stripping, LLM safety evaluation, and audit logging remain enabled. `redactOnWrite` and `redactionExemptPaths` become no-ops when this is `false`.

**SSH-only mode with LLM safety** (monitor remote operations + LLM risk evaluation):

```json
{
  "sshOnlyMode": true,
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "your-model",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions"
  }
}
```
