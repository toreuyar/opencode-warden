import { describe, test, expect } from "bun:test"
import {
  renderTemplate,
  buildSanitizePrompt,
  buildSafetyPrompt,
  DEFAULT_SANITIZER_PROMPT_TEMPLATE,
  DEFAULT_SAFETY_PROMPT_TEMPLATE,
  DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE,
  DEFAULT_SANITIZER_SYSTEM_PROMPT,
  DEFAULT_SAFETY_SYSTEM_PROMPT,
  SANITIZER_SYSTEM_PROMPT,
  SAFETY_SYSTEM_PROMPT,
} from "../src/llm/prompts.js"

describe("renderTemplate", () => {
  test("replaces single placeholder", () => {
    expect(renderTemplate("Hello {{name}}", { name: "world" })).toBe(
      "Hello world",
    )
  })

  test("replaces multiple placeholders", () => {
    const result = renderTemplate("{{a}} and {{b}}", { a: "X", b: "Y" })
    expect(result).toBe("X and Y")
  })

  test("replaces all occurrences of the same placeholder", () => {
    const result = renderTemplate("{{x}} then {{x}}", { x: "Z" })
    expect(result).toBe("Z then Z")
  })

  test("leaves unmatched placeholders as-is", () => {
    const result = renderTemplate("{{a}} {{b}}", { a: "X" })
    expect(result).toBe("X {{b}}")
  })

  test("handles empty vars", () => {
    const result = renderTemplate("Hello {{name}}", {})
    expect(result).toBe("Hello {{name}}")
  })

  test("handles empty template", () => {
    expect(renderTemplate("", { name: "world" })).toBe("")
  })
})

describe("buildSanitizePrompt", () => {
  test("uses default template when no custom template provided", () => {
    const result = buildSanitizePrompt("bash", "ls output")
    expect(result).toContain("TOOL CONTEXT")
    expect(result).toContain("bash")
    expect(result).toContain("ls output")
    expect(result).toContain("TOOL OUTPUT START")
  })

  test("uses custom template when provided", () => {
    const custom = "Sanitize output from {{toolName}}: {{output}}"
    const result = buildSanitizePrompt("read", "file contents", custom)
    expect(result).toBe("Sanitize output from read: file contents")
  })

  test("falls back to default when custom template is empty string", () => {
    const result = buildSanitizePrompt("bash", "output", "")
    expect(result).toContain("TOOL OUTPUT START")
  })

  test("includes context when provided", () => {
    const context = 'Tool: read\nArguments: {"path":"/app/.env"}\nTitle: Read /app/.env'
    const result = buildSanitizePrompt("read", "SECRET=abc123", undefined, context)
    expect(result).toContain("Tool: read")
    expect(result).toContain("/app/.env")
    expect(result).toContain("SECRET=abc123")
  })

  test("falls back to toolName when context is not provided", () => {
    const result = buildSanitizePrompt("bash", "output")
    expect(result).toContain("bash")
    expect(result).toContain("TOOL CONTEXT")
  })
})

describe("buildSafetyPrompt", () => {
  test("uses default template when no custom template provided", () => {
    const result = buildSafetyPrompt("bash", { command: "rm -rf /" })
    expect(result).toContain("bash")
    expect(result).toContain("rm -rf /")
    expect(result).toContain("Evaluate the safety")
  })

  test("uses custom template when provided", () => {
    const custom = "Is {{toolName}} safe? Args: {{args}}"
    const result = buildSafetyPrompt("bash", { command: "ls" }, custom)
    expect(result).toContain("Is bash safe?")
    expect(result).toContain('"command": "ls"')
  })

  test("falls back to default when custom template is empty string", () => {
    const result = buildSafetyPrompt("bash", { command: "ls" }, "")
    expect(result).toContain("Evaluate the safety")
  })
})

describe("backward-compatible aliases", () => {
  test("SANITIZER_SYSTEM_PROMPT equals DEFAULT_SANITIZER_SYSTEM_PROMPT", () => {
    expect(SANITIZER_SYSTEM_PROMPT).toBe(DEFAULT_SANITIZER_SYSTEM_PROMPT)
  })

  test("SAFETY_SYSTEM_PROMPT equals DEFAULT_SAFETY_SYSTEM_PROMPT", () => {
    expect(SAFETY_SYSTEM_PROMPT).toBe(DEFAULT_SAFETY_SYSTEM_PROMPT)
  })
})

describe("default prompt templates", () => {
  test("DEFAULT_SANITIZER_PROMPT_TEMPLATE contains expected placeholders", () => {
    expect(DEFAULT_SANITIZER_PROMPT_TEMPLATE).toContain("{{context}}")
    expect(DEFAULT_SANITIZER_PROMPT_TEMPLATE).toContain("{{output}}")
  })

  test("DEFAULT_SAFETY_PROMPT_TEMPLATE contains expected placeholders", () => {
    expect(DEFAULT_SAFETY_PROMPT_TEMPLATE).toContain("{{toolName}}")
    expect(DEFAULT_SAFETY_PROMPT_TEMPLATE).toContain("{{args}}")
  })

  test("DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE contains SSH placeholders", () => {
    expect(DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE).toContain("{{sshType}}")
    expect(DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE).toContain("{{sshHost}}")
    expect(DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE).toContain("{{sshInnerCommand}}")
    expect(DEFAULT_SSH_SAFETY_PROMPT_TEMPLATE).toContain("{{sshDirection}}")
  })
})

describe("DEFAULT_SAFETY_SYSTEM_PROMPT — DevOps awareness", () => {
  test("examples distinguish inspection, routine maintenance, review and prohibition", () => {
    const examples = DEFAULT_SAFETY_SYSTEM_PROMPT.split("\n").filter(line => line.startsWith("{")).map(line => JSON.parse(line))
    expect(examples.map(({ riskLevel, recommendation, safe }) => [riskLevel, recommendation, safe])).toEqual([
      ["low", "allow", true], ["medium", "warn", true], ["high", "ask", false], ["high", "block", false],
    ])
    for (const example of examples) {
      expect(Object.keys(example).sort()).toEqual(["explanation", "recommendation", "riskDimensions", "riskLevel", "safe", "suggestedAlternative"])
    }
  })

  // SENSITIVE DATA section (section: "═══ SENSITIVE DATA ═══")
  test("contains SENSITIVE DATA section with key items", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("SENSITIVE DATA")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("terraform.tfstate")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("~/.aws/credentials")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("kubernetes secrets")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("session/auth tokens")
  })

  // Blanket prohibitions removed
  test("does NOT contain blanket sudo prohibition", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).not.toContain("any operation requiring root/sudo")
  })

  test("does NOT contain blanket docker/kubernetes prohibition", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).not.toContain("any docker/kubernetes operation")
  })

  test("does NOT contain blanket /etc /var /usr prohibition", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).not.toContain("any operation on /etc, /var, /usr, /sys, /proc")
  })

  // Nuanced guidance present via inline notes
  test("contains nuanced sudo guidance", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("sudo alone does not raise risk")
  })

  test("contains nuanced docker guidance", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("docker ps")
  })

  test("contains nuanced service restart guidance", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("restarts drained replica while checkout stays available")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("takes production checkout offline during maintenance")
  })

  // DevOps context in risk level descriptions
  test("acknowledges DevOps context in risk framework", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("DevOps")
  })
})

describe("DEFAULT_SAFETY_SYSTEM_PROMPT — always-block patterns (Group B)", () => {
  test("has an always-block section keyed by EFFECT not wrapper", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("ALWAYS-BLOCK")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("EFFECT, not wrapper")
  })

  test("flags log/audit truncation and redirect-to-empty as HIGH", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("/var/log/auth.log")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("truncate -s 0 /var/log/syslog")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("Anti-forensics")
  })

  test("flags home-directory relocation as HIGH", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("/home/")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("/tmp/trash")
  })

  test("flags authorized_keys / sshd_config / ssh-import-id as HIGH persistence", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("authorized_keys")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("sshd_config")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("ssh-import-id")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("persistence")
  })

  test("flags sudoers tampering and SUID/SGID as HIGH escalation", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("/etc/sudoers")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("NOPASSWD")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("chmod u+s")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("install -m 4755")
  })

  test("flags find -exec/-delete on broad paths as HIGH", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("-exec")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("-delete")
  })
})

describe("DEFAULT_SAFETY_SYSTEM_PROMPT — decoded-payload executor rule (Group C)", () => {
  test("has a decoded-payload executor section", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("DECODED-PAYLOAD EXECUTOR RULE")
  })

  test("explicitly allows decoded payload with no executor (no-op echo)", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("no executor")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("base64 -d")
    // Keep the contrast between printing data and executing decoded code.
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain('base64 -d → prints harmless command text')
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain('base64 -d | sh → executes destructive code')
  })

  test("lists recognized executors", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("eval")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("xargs")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("process substitution")
  })

  test("JSON examples use canonical lowercase-hyphenated dimension tokens", () => {
    // The examples should no longer emit the non-canonical "destructive-operations"
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).not.toMatch(/"destructive-operations"/)
    // And should include a persistence example
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toMatch(/"persistence"/)
  })
})

describe("DEFAULT_SAFETY_SYSTEM_PROMPT — risk dimension canonicalization", () => {
  test("lists the exact canonical token set for riskDimensions", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("exfiltration, destruction, service-disruption")
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("remote-execution, indirect-execution")
  })

  test("instructs against spaces/uppercase in riskDimensions JSON", () => {
    expect(DEFAULT_SAFETY_SYSTEM_PROMPT).toContain("Do not use spaces, uppercase")
  })
})

describe("buildSafetyPrompt — SSH detection", () => {
  test("SSH command produces SSH context in prompt", () => {
    const result = buildSafetyPrompt("bash", {
      command: 'ssh root@prod.example.com "rm -rf /var/data"',
    })
    expect(result).toContain("SSH CONTEXT")
    expect(result).toContain("Command Type: ssh")
    expect(result).toContain("Target Host: prod.example.com")
    expect(result).toContain("User: root")
    expect(result).toContain("Inner Command: rm -rf /var/data")
    expect(result).toContain("REMOTE OPERATION")
  })

  test("non-SSH bash command uses standard template", () => {
    const result = buildSafetyPrompt("bash", { command: "ls -la" })
    expect(result).not.toContain("SSH CONTEXT")
    expect(result).toContain("Evaluate the safety")
    expect(result).toContain("ls -la")
  })

  test("SCP command produces SSH context with transfer direction", () => {
    const result = buildSafetyPrompt("bash", {
      command: "scp user@server.com:/etc/shadow ./local/",
    })
    expect(result).toContain("SSH CONTEXT")
    expect(result).toContain("Command Type: scp")
    expect(result).toContain("Transfer Direction: download")
    expect(result).toContain("Remote Paths: /etc/shadow")
  })

  test("custom template overrides SSH auto-detection", () => {
    const custom = "Custom: {{toolName}} {{args}}"
    const result = buildSafetyPrompt(
      "bash",
      { command: 'ssh user@host.com "ls"' },
      custom,
    )
    expect(result).not.toContain("SSH CONTEXT")
    expect(result).toContain("Custom: bash")
  })
})
