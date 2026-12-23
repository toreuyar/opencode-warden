# Example Use Cases

[← Back to README](../README.md)

## 1. Solo Developer — Regex-Only Protection

You're a solo developer who wants basic secret protection without running an LLM. No config file needed:

```json
{}
```

What happens:
- 65 active regex patterns scan every tool input and output
- `.env`, `*.pem`, `*.key`, and 20+ other sensitive file patterns are blocked
- The global shell backstop applies the same path policy to agent and user shells
- Environment variables with secret-like names are stripped
- Audit log captures all events
- Sanitized TUI/RPC alerts appear when secrets are detected (UX-only; enforcement does not depend on delivery)

## 2. Team Project — Custom Patterns and Blocked Files

Your team has internal API key formats and additional sensitive files.
The path lists below **replace** the defaults. Retain any existing protections
you need when adapting them.

**`.opencode/opencode-warden.json`:**

```json
{
  "customPatterns": [
    {
      "id": "acme-api-key",
      "name": "ACME Internal API Key",
      "category": "api-keys",
      "pattern": "acme_sk_[A-Za-z0-9]{40}",
      "redactTemplate": "acme_sk_[REDACTED]",
      "confidence": "high"
    }
  ],
  "blockedFilePaths": [
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/secrets/**",
    "**/internal-config.yaml"
  ],
  "whitelistedPaths": [
    "/home/you/project/.env.example",
    "/home/you/project/secrets/README.md"
  ]
}
```

## 3. Security-Conscious Workflow — LLM Safety with User Prompts

Enable one-time Warden review for eligible operations on OpenCode 2.3.2
with the unreleased build:

```json
{
  "interactive": true,
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "llama3",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",
    "safetyEvaluator": {
      "actionMode": "permission",
      "blockThreshold": "critical",
      "warnThreshold": "low"
    }
  }
}
```

What happens:
- When the AI tries to run `shell` (legacy `bash`) with `rm -rf important_dir/`:
  - A `critical` verdict denies the operation without prompting.
- When the AI tries to run `shell` with `npm install some-unknown-package`:
  - A `medium` verdict can warn. A high-risk verdict eligible for review requires one-time approval. OpenCode's own permission checks remain independent.
- When the AI runs `git status`:
  - Bypassed command → no evaluation, proceeds normally
- If the LLM is enabled but unreachable, the call is denied rather than
  allowed through because the configured mode is `permission`

## 4. CI/CD Auditing Mode — Warn Below Mandatory Thresholds

Use warnings for eligible risk verdicts while retaining mandatory controls:

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "http://internal-llm:8080/v1",
    "model": "safety-model",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",
    "safetyEvaluator": {
      "actionMode": "warn"
    },
    "outputSanitizer": {
      "actionMode": "warn"
    }
  },
  "audit": {
    "verbosity": "verbose"
  }
}
```

What happens:
- Mandatory review without interaction, hard blocks and consensus vetoes still stop the call.
- **An LLM outage is still fail-closed** when `llm.enabled` is true: the call is
  blocked/denied regardless of `actionMode`
- Output secrets are redacted, and `warn` mode bypasses the notification rate
  limiter for detailed alerts
- Verbose audit logging captures every event including clean passes
- Review the audit log after the run to identify potential issues

## 5. Debugging Secret Detection — Pass Mode

You're testing your custom patterns and want to see what gets detected without any redaction:

```json
{
  "llm": {
    "enabled": false,
    "outputSanitizer": {
      "actionMode": "pass"
    }
  }
}
```

What happens:
- Regex scans still run and detections are logged
- No secrets are redacted in output — you see the raw text
- Sanitized TUI/RPC alerts tell you that a detection occurred (they do not carry
  the matched value or location)
- `pass` is a detection-only debugging mode, not a secure production default
- Useful for tuning `disabledPatterns` and `customPatterns`

## 6. Remote Server Administration — SSH-Only Mode

You use OpenCode primarily to administer remote servers and want security monitoring only for remote operations:

```json
{
  "sshOnlyMode": true
}
```

What happens:
- Local tools skip per-tool input and output checks. Global outbound request scanning still applies.
- When the AI runs `ssh user@server "cat /etc/config"` - the command and output are fully scanned and redacted
- When the AI runs `scp user@server:/home/user/.env ./local/` - blocked (remote `.env` access)
- When the AI runs `rsync -avz user@server:/data/ ./backup/` - remote file paths are checked
- The global shell path backstop still checks local commands.
- Environment variable sanitization is skipped entirely

## 7. Enterprise — Azure OpenAI with Full Lockdown

Corporate environment with Azure OpenAI, strict blocking, and comprehensive auditing:

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "https://corp-resource.openai.azure.com/openai/deployments/gpt-4o",
    "model": "gpt-4o",
    "timeout": 60000,
    "apiKey": "",
    "headers": {
      "api-key": "your-azure-api-key"
    },
    "completionsPath": "/chat/completions?api-version=2024-10-21",
    "healthCheckPath": "/health",
    "safetyEvaluator": {
      "actionMode": "block",
      "blockThreshold": "medium",
      "warnThreshold": "low",
      "tools": ["shell", "write", "edit", "patch", "webfetch", "read"]
    },
    "outputSanitizer": {
      "actionMode": "warn",
      "tools": ["read", "shell", "grep", "write", "edit"]
    }
  },
  "categories": {
    "pii-ip-address": true
  },
  "audit": {
    "enabled": true,
    "verbosity": "verbose",
    "maxFileSize": 52428800,
    "maxFiles": 10
  },
  "env": {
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
      "CORP_*",
      "INTERNAL_*"
    ]
  }
}
```

## 8. Global Developer Settings

Settings that apply to all your projects — your LLM endpoint, personal preferences:

**`~/.config/opencode/opencode-warden.json`:**

```json
{
  "llm": {
    "enabled": true,
    "baseUrl": "http://localhost:11434/v1",
    "model": "llama3",
    "timeout": 60000,
    "healthCheckPath": "/models",
    "completionsPath": "/chat/completions",
    "safetyEvaluator": {
      "actionMode": "permission"
    }
  },
  "categories": {
    "pii-phone": false,
    "pii-ssn": false
  },
  "notifications": true,
  "audit": {
    "verbosity": "normal"
  }
}
```

Then in a specific project that needs stricter settings:

**`.opencode/opencode-warden.json`:**

```json
{
  "llm": {
    "safetyEvaluator": {
      "blockThreshold": "medium"
    }
  },
  "blockedFilePaths": [
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/production-secrets/**"
  ]
}
```

The project config merges into the global config. The project inherits the global LLM endpoint and permission mode, but overrides the block threshold to be more strict.

## 9. System One consensus trial

Use an isolated project with synthetic inputs. The [CLM study](system-one-benchmark.md)
found missed indicators and high-probability mistakes. Keep `systemTwo` for
normal use. This trial adds a second check and can increase latency and blocks.

1. [Build and load the source plugin](../README.md#install-from-source).
   Published Warden 2.2.0 lacks this feature. Avoid loading both copies.
2. Start with [the two-provider JSON example](../opencode-warden.system-one.example.json).
   Replace `your-reasoning-model`, check the CLM model name and set addresses
   reachable **from OpenCode**. The reasoning endpoint must serve chat
   completions. The decision endpoint must accept `POST /v1/systemone`.
3. Review [what the providers receive](configuration.md#system-one-experimental).
   Save the example as `.opencode/opencode-warden.json` in the test project.
   Merge with existing policy if present; provider arrays replace prior arrays.
4. Inspect `security_config` for `LLM Enabled: true`, `Safety strategy:
   consensus` and `System One output veto: false`. Check the dry run below
   through OpenCode Code Mode. It sends synthetic evidence without reading the file.

   ```js
   return await tools.security_evaluate({
     tool: "read",
     args: JSON.stringify({ path: "/development/README.md" })
   })
   ```

5. Verify dispatch in the providers' request counts. A valid decision pass
   should precede a chat evaluation. A veto or failure stops before chat.
   A single dry run cannot establish model accuracy. The example keeps output
   screening off; enabling `outputVeto` also sends potentially sensitive
   regex-processed output to the decision chain.
6. To end the trial, set `strategy` to `systemTwo` and `outputVeto` to `false`.
   Check `security_config` after reload. If the file is invalid, correct it
   before retrying; Warden locks down during invalid configuration.
