# Built-in Tools

[← Back to README](../README.md)

Warden provides 7 built-in tools that the AI (or you) can invoke during a session. These tools give you and the AI real-time visibility into security state, session history, audit records, and rule management — without leaving your workflow.

In Warden 2.x the tools are registered through the OpenCode V2 `tool.transform`
surface. Configured `blockedTools` removes matching tools from the request and
registered list (alias-aware for `shell`/`bash` and `subagent`/`task`). Tool
arguments and outputs are still subject to Warden's normal hook processing.

**Invocation through Code Mode.** OpenCode places plugin tools in Code Mode by
default, so these seven tools are **not** exposed in the native provider tool
list. The AI calls them through the `execute` tool, for example:

```js
return await tools.security_help({})
```

This was verified on OpenCode 2.0.18: the native tool list contained `execute`
but no `security_*` names, while `tools.security_help` returned the full tool
list. Warden does not currently opt the tools out of Code Mode, so native direct
visibility is not claimed. `blockedTools` still removes Code Mode tools because
it filters the effective registry.

## `security_help`

Parametric tool discovery — lists available Warden tools and their arguments.

Pass `topic` for help on a particular tool, or omit it for a short list.

## `security_dashboard`

Displays a real-time security overview of the current session.

**Arguments:**
- `mode`: `"full"` (default) or `"brief"`

**Full mode shows:**
- Active detection categories and their status
- Session statistics (total calls, detections, blocks)
- Detection breakdown by category
- Blocked file access attempts
- Last 10 security events
- Sanitizer provider availability and cooldown status. This is not a live
  connectivity check for the decision provider.
- Process-wide provider queues: component/provider-index mappings, active and
  waiting counts, limits, oldest wait, recovery pause, queue-full and timeout
  counters, and pending retry attempts (when the LLM is enabled)
- `systemOne provider #…` queue mappings when decision screening is active.
  Queue presence alone does not indicate a successful evaluation.

**Brief mode shows:**
- A compact summary: total calls, detections, blocks, and LLM status
- Suitable for quick status checks mid-session

## `security_report`

Generates a comprehensive session security report.

**Arguments:**
- `format`: `"summary"` (default) or `"detailed"`

**Summary format** includes:
- Session duration and total tool calls
- Detection counts by category
- Block count and reasons
- LLM evaluation statistics (if LLM is enabled)

**Detailed format** includes everything in summary, plus:
- Full chronological event timeline
- Per-event tool name, hook, detections, and block reasons
- Useful for post-session review or audit export

## `security_audit`

Queries the audit log file with optional filters, returning matching entries.

**Arguments:**
- `limit`: Maximum number of entries to return (default: 20)
- `tool`: Filter by tool name (e.g., `"shell"`, `"read"`; legacy `"bash"` entries remain valid)
- `eventType`: `"block"`, `"detection"`, `"pass"`, `"safety-block"`, or `"safety-warn"`
- `category`: Filter by detection category (e.g., `"api-keys"`, `"credentials"`)

Returns parsed JSON log entries from `.opencode/warden/audit.log`. Useful for the AI to investigate past security events without requiring external tools.

## `security_evaluate`

Dry-run safety evaluation — evaluates a hypothetical tool call without executing it.

**Arguments:**
- `tool`: The tool to evaluate (e.g., `"shell"`, `"write"`; legacy `"bash"` is accepted as an alias)
- `command`: Shell command string, or use `args` for other tools
- `args`: JSON-encoded string containing the tool arguments

Returns the LLM safety evaluation result: risk level, risk dimensions, explanation, and recommendation. Does not execute the tool or log to the audit trail.

Useful for the AI to pre-check whether a command it is considering would be blocked, so it can adjust its approach before attempting execution.

The dry run uses the same provider queues, retry policy, and evaluation deadline
as other LLM work. Its custom-tool execution context supplies a real cancellation
signal; cancelling stops queued/backoff/HTTP work without retry.

The [configured strategy](configuration.md#safety-strategies) applies to
eligible dry runs. Dry runs have no associated user message, so S36 and S38
are omitted. They cannot qualify for an early read approval. `cascade`
requires reasoning after a valid assessment and `systemOne` denies the
evaluated call. A dry run cannot grant permission for a later invocation.

## `security_config`

Takes no arguments. Returns a read-only summary of the effective configuration,
including LLM enablement, safety strategy and System One output veto.
It masks API key fields and omits decision provider details. Chat provider
URLs and model names may be visible; keep credentials out of URLs.
Use [the consensus trial](use-cases.md#9-system-one-consensus-trial) to check dispatch.

## `security_rules`

Manages custom detection patterns at runtime using a three-layer architecture.

**Arguments:**
- `action`: `"list"`, `"test"`, `"add"`, `"edit"`, or `"remove"`
- `pattern`: Regex pattern string (for `test` / `add` / `edit`)
- `testString`: Sample string to test against (for `test`)
- `name`: Rule name (for `add` / `edit`)
- `category`: Detection category (defaults to `"api-keys"` on `add`)
- `id`: Rule ID (required for `edit` / `remove`)
- `redactTemplate`: Replacement text (for `add` / `edit`)

### Three-Layer Rule Architecture

Rules are organized into three layers with different persistence and management semantics:

| Layer | Who manages it | Where stored | Persisted |
|---|---|---|---|
| `builtin` | Warden itself | Compiled into the plugin | No (read-only) |
| `user` | You (human) | `.opencode/opencode-warden.json` `customPatterns` | Yes |
| `ai` | The AI agent | In memory | No |

- **`list`** — show all three layers
- **`test`** — test a regex pattern against a sample string to verify it works before adding
- **`add`**, **`edit`**, **`remove`** — manage only in-memory `ai` rules. Built-in and user-configured rules are read-only through this tool.

Runtime rules take effect immediately and reset on configuration reload or
restart. Use `customPatterns` in a Warden configuration file for persistent rules.
